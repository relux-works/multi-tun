package cli

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/diag"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
)

const (
	coexistenceCmdTimeout   = 2 * time.Second
	coexistenceProbeTimeout = 1500 * time.Millisecond
	coexistenceMaxProbes    = 32
	coexistenceProbeWorkers = 8
)

type coexistenceHostIO struct {
	goos             string
	homeDir          func() (string, error)
	statFile         func(string) (os.FileInfo, error)
	runCommand       func(ctx context.Context, name string, args ...string) ([]byte, error)
	resolveIP        func(ctx context.Context, host string) ([]netip.Addr, error)
	activeDNSHandoff func(cfg config.ProjectConfig) (service string, expected []string, active bool)
}

func defaultCoexistenceHostIO(resolveIP func(context.Context, string) ([]netip.Addr, error)) coexistenceHostIO {
	return coexistenceHostIO{
		goos:     runtime.GOOS,
		homeDir:  os.UserHomeDir,
		statFile: os.Lstat,
		runCommand: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cctx, cancel := context.WithTimeout(ctx, coexistenceCmdTimeout)
			defer cancel()
			return exec.CommandContext(cctx, name, args...).Output()
		},
		resolveIP:        resolveIP,
		activeDNSHandoff: loadActiveEgressDNSHandoff,
	}
}

func collectCoexistenceHealth(
	ctx context.Context,
	cfg config.ProjectConfig,
	cfgPresent bool,
	resolverFiles []string,
	resolveIP func(context.Context, string) ([]netip.Addr, error),
) diag.CoexistenceHealth {
	return collectCoexistenceWithIO(ctx, cfg, cfgPresent, resolverFiles, defaultCoexistenceHostIO(resolveIP))
}

func collectCoexistenceWithIO(
	ctx context.Context,
	cfg config.ProjectConfig,
	cfgPresent bool,
	resolverFiles []string,
	hio coexistenceHostIO,
) diag.CoexistenceHealth {
	if hio.goos != "darwin" {
		return diag.CoexistenceHealth{Available: false}
	}
	snap := diag.CoexistenceSnapshot{Available: true}

	runCmd := func(name string, args ...string) ([]byte, error) {
		if hio.runCommand == nil {
			return nil, os.ErrInvalid
		}
		return hio.runCommand(ctx, name, args...)
	}

	if out, err := runCmd("/usr/bin/systemextensionsctl", "list"); err != nil {
		snap.SystemExtensionsError = "systemextensionsctl unavailable"
	} else {
		snap.SystemExtensionsRaw = string(out)
	}

	if out, err := runCmd("/usr/sbin/scutil", "--proxy"); err == nil {
		snap.ScutilProxyRaw = string(out)
	}

	if out, err := runCmd("/bin/ps", "-eo", "comm"); err == nil {
		snap.ProcessCommandsRaw = string(out)
	}

	if cfgPresent {
		if policy, err := cfg.FailClosedPolicy(); err == nil {
			for _, svc := range policy.Services {
				if name := strings.TrimSpace(svc.Name); name != "" {
					snap.ExtraAgentTargets = append(snap.ExtraAgentTargets, name)
				}
			}
		}
	}

	if hio.homeDir != nil {
		if home, err := hio.homeDir(); err == nil && home != "" {
			plistPath := filepath.Join(home, "Library", "Preferences", "com.adguard.mac.adguard.plist")
			if isRegularFile(hio.statFile, plistPath) {
				if out, err := runCmd("/usr/bin/plutil", "-convert", "xml1", "-o", "-", plistPath); err != nil {
					snap.AdGuardPrefs.Present = true
					snap.AdGuardPrefsError = "adguard preferences plist could not be converted"
				} else if prefs, parseErr := diag.ParseAdGuardPreferencesXML(out); parseErr != nil {
					snap.AdGuardPrefs.Present = true
					snap.AdGuardPrefsError = "adguard preferences plist could not be parsed"
				} else {
					snap.AdGuardPrefs = prefs
				}
			}

			dnsDBPath := filepath.Join(
				home,
				"Library", "Group Containers", "TC3Q7MAJXF.com.adguard.mac",
				"Library", "Application Support", "com.adguard.mac.adguard",
				"dns-filters", "agflm_dns.db",
			)
			if isRegularFile(hio.statFile, dnsDBPath) {
				if out, err := runCmd(
					"/usr/bin/sqlite3",
					"-readonly",
					dnsDBPath,
					"SELECT title FROM filter WHERE filter_id > 0 AND is_enabled = 1 ORDER BY filter_id;",
				); err == nil {
					for _, line := range bytes.Split(out, []byte("\n")) {
						if title := strings.TrimSpace(string(line)); title != "" {
							snap.AdGuardDNSFilters = append(snap.AdGuardDNSFilters, title)
						}
					}
				}
			}
		}
	}

	adguardNEActive := false
	for _, ext := range diag.ParseSystemExtensionsList(snap.SystemExtensionsRaw) {
		if ext.Kind == "adguard" && ext.Active && ext.Enabled {
			adguardNEActive = true
			break
		}
	}

	if adguardNEActive && hio.resolveIP != nil {
		var bypassDomains []string
		if cfgPresent {
			bypassDomains = cfg.NormalizedBypassSuffixes()
		}
		probeCoexistenceDNS(ctx, &snap, resolverFiles, bypassDomains, hio.resolveIP)
	}

	if cfgPresent && hio.activeDNSHandoff != nil {
		if svc, expected, active := hio.activeDNSHandoff(cfg); active && len(expected) > 0 {
			snap.DNSHandoffActive = true
			snap.DNSHandoffService = svc
			snap.DNSHandoffExpected = append([]string(nil), expected...)
			if svc != "" {
				if out, err := runCmd("/usr/sbin/networksetup", "-getdnsservers", svc); err == nil {
					actual, isAuto := parseNetworksetupDNSOutput(string(out))
					snap.DNSHandoffActual = actual
					snap.DNSHandoffActualAuto = isAuto
				}
			}
			if hio.resolveIP != nil {
				probeCriticalHostsDNS(ctx, &snap, criticalDNSProbeHosts(cfg, watchdogDNSProbeMaxHosts, false), hio.resolveIP)
			}
		}
	}

	return diag.EvaluateCoexistence(snap)
}

func loadActiveEgressDNSHandoff(cfg config.ProjectConfig) (string, []string, bool) {
	checkDir := func(cacheDir string) (string, []string, bool) {
		cur, err := session.LoadCurrent(cacheDir)
		if err != nil || cur.Mode != config.RenderModeTun || len(cur.DNSHandoffServers) == 0 || cur.PID <= 0 {
			return "", nil, false
		}
		alive, perr := session.ProcessAlive(cur.PID)
		if perr != nil || !alive {
			return "", nil, false
		}
		return strings.TrimSpace(cur.DNSHandoffService), append([]string(nil), cur.DNSHandoffServers...), true
	}
	if len(cfg.Servers) == 0 {
		return checkDir(cfg.CacheDir)
	}
	names := make([]string, 0, len(cfg.Servers))
	for name := range cfg.Servers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		eff, _, err := cfg.Effective(config.SelectionOptions{Server: name, AllowMissingProfile: true})
		if err != nil || eff.EngineType() == config.EngineOpenConnect {
			continue
		}
		if svc, expected, ok := checkDir(eff.CacheDir); ok {
			return svc, expected, true
		}
	}
	return "", nil, false
}

func parseNetworksetupDNSOutput(output string) ([]string, bool) {
	var lines []string
	for _, raw := range strings.Split(output, "\n") {
		if line := strings.TrimSpace(raw); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 || strings.Contains(lines[0], "There aren't any DNS Servers set on") {
		return nil, true
	}
	return lines, false
}

func probeCriticalHostsDNS(
	ctx context.Context,
	snap *diag.CoexistenceSnapshot,
	hosts []string,
	resolveIP func(context.Context, string) ([]netip.Addr, error),
) {
	if len(hosts) == 0 || resolveIP == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, coexistenceProbeTimeout)
	defer cancel()

	snap.CriticalHostProbes = make(map[string][]netip.Addr, len(hosts))
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for _, host := range hosts {
		h := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			var (
				addrs []netip.Addr
				err   error
			)
			if pctx.Err() == nil {
				addrs, err = resolveIP(pctx, h)
			}
			mu.Lock()
			if err == nil && len(addrs) > 0 {
				snap.CriticalHostProbes[h] = addrs
			} else {
				snap.CriticalHostProbes[h] = nil
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
}

func isRegularFile(statFn func(string) (os.FileInfo, error), path string) bool {
	if statFn == nil {
		return false
	}
	info, err := statFn(path)
	return err == nil && info != nil && info.Mode().IsRegular()
}

func normalizeProbeDomain(raw string) string {
	name := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if name == "" || !strings.Contains(name, ".") {
		return ""
	}
	if strings.ContainsAny(name, " /\\\t\r\n") {
		return ""
	}
	return name
}

func coexistenceProbeDomains(resolverFiles []string, bypassSuffixes []string, limit int) []string {
	seen := map[string]struct{}{}
	collect := func(raws []string, baseOnly bool) []string {
		var list []string
		for _, raw := range raws {
			candidate := raw
			if baseOnly {
				candidate = filepath.Base(raw)
				if strings.HasPrefix(strings.TrimSpace(candidate), ".") {
					continue
				}
			}
			name := normalizeProbeDomain(candidate)
			if name == "" {
				continue
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			list = append(list, name)
		}
		sort.Strings(list)
		return list
	}
	// Prioritize /etc/resolver/* overlay domains first, then configured multi-label bypass domains.
	out := append(collect(resolverFiles, true), collect(bypassSuffixes, false)...)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func probeCoexistenceDNS(
	ctx context.Context,
	snap *diag.CoexistenceSnapshot,
	resolverFiles []string,
	bypassSuffixes []string,
	resolveIP func(context.Context, string) ([]netip.Addr, error),
) {
	pctx, cancel := context.WithTimeout(ctx, coexistenceProbeTimeout)
	defer cancel()

	domains := coexistenceProbeDomains(resolverFiles, bypassSuffixes, coexistenceMaxProbes)
	snap.DNSProbeResults = make(map[string][]netip.Addr, len(domains))

	type job struct {
		domain   string
		isCanary bool
	}
	jobs := make(chan job, len(domains)+1)
	jobs <- job{domain: diag.GenericCanaryDNSBlockDomain, isCanary: true}
	for _, dom := range domains {
		jobs <- job{domain: dom}
	}
	close(jobs)

	workers := coexistenceProbeWorkers
	if total := len(domains) + 1; total < workers {
		workers = total
	}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if pctx.Err() != nil {
					return
				}
				addrs, err := resolveIP(pctx, j.domain)
				mu.Lock()
				if j.isCanary {
					snap.CanaryProbed = true
					if err == nil && len(addrs) > 0 {
						if diag.IsSinkholedAddrs(addrs) {
							snap.CanarySinkholed = true
						} else {
							snap.CanaryResolvedLive = true
						}
					}
				} else if err == nil && len(addrs) > 0 {
					snap.DNSProbeResults[j.domain] = addrs
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
}
