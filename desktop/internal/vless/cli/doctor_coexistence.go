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

	"multi-tun/desktop/internal/diag"
	"multi-tun/desktop/internal/vless/config"
)

const (
	coexistenceCmdTimeout   = 2 * time.Second
	coexistenceProbeTimeout = 1500 * time.Millisecond
	coexistenceMaxProbes    = 32
	coexistenceProbeWorkers = 8
)

type coexistenceHostIO struct {
	goos       string
	homeDir    func() (string, error)
	statFile   func(string) (os.FileInfo, error)
	runCommand func(ctx context.Context, name string, args ...string) ([]byte, error)
	resolveIP  func(ctx context.Context, host string) ([]netip.Addr, error)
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
		resolveIP: resolveIP,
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

	return diag.EvaluateCoexistence(snap)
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
