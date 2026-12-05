package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/processidentity"
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/awg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
)

const (
	watchdogDaemonCommand    = "_watchdog"
	watchdogPIDFileName      = "watchdog-pid.json"
	watchdogStateFileName    = "watchdog-state.json"
	watchdogLockFileName     = "watchdog.lock"
	watchdogLogFileName      = "watchdog.log"
	watchdogDNSProbeMaxHosts = 6
)

type watchdogProcessRecord struct {
	PID          int       `json:"pid"`
	ConfigPath   string    `json:"config_path,omitempty"`
	ProcessComm  string    `json:"process_comm,omitempty"`
	ProcessStart time.Time `json:"process_start,omitempty"`
	StartedAt    time.Time `json:"started_at"`
}

// Injectable seams so CLI unit tests never spawn real background watchdogs or
// probe host interfaces/resolvers.
var (
	ensureWatchdogRunningFunc     = ensureWatchdogRunning
	stopWatchdogFunc              = stopWatchdog
	readWatchdogProcessStatusFunc = readWatchdogProcessStatus
	watchdogDialContextFunc       = func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	watchdogInterfaceHealthFunc   = checkInterfaceUpWithIPv4
	watchdogGOOS                  = runtime.GOOS
	watchdogNowFunc               = func() time.Time { return time.Now().UTC() }
	watchdogDNSProbeInterval      = 15 * time.Second
	watchdogDNSProbeTimeout       = 3 * time.Second
	watchdogProxyProbeTimeout     = 3 * time.Second
	watchdogCurrentDNSServersFunc = session.CurrentServiceDNSServers
	watchdogResolveIPFunc         = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	}
	watchdogProxyProbeFunc = func(ctx context.Context, proxyAddr, targetAddr string) error {
		return session.ProbeSOCKS5TCPWithDialer(ctx, watchdogDialContextFunc, proxyAddr, targetAddr)
	}
	watchdogHealSystemDNSFunc     = session.HealSystemDNSHandoff
	watchdogHasPhysicalUplinkFunc = hasPhysicalUplink
)

func watchdogPIDPath(cacheDir string) string {
	return filepath.Join(cacheDir, watchdogPIDFileName)
}

func watchdogStatePath(cacheDir string) string {
	return filepath.Join(cacheDir, watchdogStateFileName)
}

func watchdogLockPath(cacheDir string) string {
	return filepath.Join(cacheDir, watchdogLockFileName)
}

func watchdogLogPath(cacheDir string) string {
	return filepath.Join(cacheDir, watchdogLogFileName)
}

// reloadingMonitorCoordinator reloads config.json on every TrackedMembers /
// ReconnectMember call so live `wave-tun config` changes (routing rules, DNS,
// TUN excludes, fail-closed guards, new servers/profiles) are never overwritten
// by a stale config snapshot captured when the watchdog first started.
type reloadingMonitorCoordinator struct {
	app          *App
	configPath   string
	fallbackCfg  config.ProjectConfig
	fallbackPath string
}

func (r *reloadingMonitorCoordinator) currentCoordinator() (*stack.Coordinator, error) {
	cfg, err := loadConfig(r.configPath)
	if err != nil {
		cfg = r.fallbackCfg
	}
	// Disable multi-attempt start retries inside watchdog reconnects: watchdog
	// already marks the dead endpoint+server before reconnecting (so attempt 1
	// switches to an uncooled sibling immediately) and must reach cross-provider
	// failover promptly if the provider remains dead.
	return r.app.buildStackCoordinatorWithOptions(cfg, r.fallbackPath, false, false)
}

func (r *reloadingMonitorCoordinator) TrackedMembers(ctx context.Context) ([]stack.MemberState, error) {
	coord, err := r.currentCoordinator()
	if err != nil {
		return nil, err
	}
	return coord.TrackedMembers(ctx)
}

func (r *reloadingMonitorCoordinator) ReconnectMember(ctx context.Context, selector string, opts stack.ReconnectOptions) (stack.StackReport, error) {
	coord, err := r.currentCoordinator()
	if err != nil {
		return stack.StackReport{}, err
	}
	return coord.ReconnectMember(ctx, selector, opts)
}

func (r *reloadingMonitorCoordinator) FailoverEgress(ctx context.Context, failedSelector, replacementSelector string, opts stack.ReconnectOptions) (stack.StackReport, error) {
	// Reload config once and fail closed on load error; revalidate replacement
	// against the live fail_closed.allowed_tunnels policy before stopping anything.
	liveCfg, err := loadConfig(r.configPath)
	if err != nil {
		return stack.StackReport{Verdict: stack.VerdictRefuse}, fmt.Errorf("reload config for failover policy check: %w", err)
	}
	allowed := egressFailoverCandidates(liveCfg, failedSelector)
	permitted := false
	for _, cand := range allowed {
		if strings.EqualFold(cand, strings.TrimSpace(replacementSelector)) {
			permitted = true
			break
		}
	}
	if !permitted {
		return stack.StackReport{Verdict: stack.VerdictRefuse}, fmt.Errorf("failover candidate %s is not permitted by fail_closed.allowed_tunnels", replacementSelector)
	}
	coord, err := r.app.buildStackCoordinatorWithOptions(liveCfg, r.fallbackPath, false, false)
	if err != nil {
		return stack.StackReport{}, err
	}
	return coord.FailoverEgress(ctx, failedSelector, replacementSelector, opts)
}

// egressFailoverCandidates returns ordered alternate configured egress selectors
// from fail_closed.allowed_tunnels (only when fail_closed.enabled is true),
// accepting server/profile, server-profile, bare server, and server-prefixed
// profile IDs while excluding failedSelector and overlays, and preferring
// same-country candidates ahead of cross-country candidates.
func egressFailoverCandidates(cfg config.ProjectConfig, failedSelector string) []string {
	policy, err := cfg.FailClosedPolicy()
	if err != nil || !policy.Enabled || len(policy.AllowedTunnels) == 0 {
		return nil
	}
	failedCanonical, failedCountry := resolveFailoverTarget(cfg, failedSelector)
	seen := map[string]bool{}
	if failedCanonical != "" {
		seen[strings.ToLower(failedCanonical)] = true
	}
	var sameCountry, otherCountry []string
	for _, raw := range policy.AllowedTunnels {
		cand, candCountry := resolveFailoverTarget(cfg, raw)
		if cand == "" {
			continue
		}
		lower := strings.ToLower(cand)
		if seen[lower] {
			continue
		}
		seen[lower] = true
		if failedCountry != "" && candCountry != "" && strings.EqualFold(failedCountry, candCountry) {
			sameCountry = append(sameCountry, cand)
		} else {
			otherCountry = append(otherCountry, cand)
		}
	}
	return append(sameCountry, otherCountry...)
}

func resolveFailoverTarget(cfg config.ProjectConfig, raw string) (string, string) {
	token := strings.TrimSpace(raw)
	if token == "" {
		return "", ""
	}
	trySelection := func(server, profile string) (string, string) {
		srv, ok := cfg.Servers[server]
		if !ok || isOpenConnectServerCLI(srv) {
			return "", ""
		}
		_, sel, err := cfg.Effective(config.SelectionOptions{Server: server, Profile: profile})
		if err != nil {
			return "", ""
		}
		canon := sel.Server
		if sel.Profile != "" {
			canon += "/" + sel.Profile
		}
		country := inferProfileCountry(srv.Profiles[sel.Profile], sel.Profile)
		return canon, country
	}
	// 1. Direct "server/profile" or bare "server".
	if parsed, err := stack.ParseSelector(token); err == nil {
		if canon, cc := trySelection(parsed.Server, parsed.Profile); canon != "" {
			return canon, cc
		}
	}
	// 2. Dashed form "server-profile" or configured server-prefixed profile selector (e.g. "amnezia-us-west").
	lowerTok := strings.ToLower(token)
	srvNames := make([]string, 0, len(cfg.Servers))
	for name := range cfg.Servers {
		srvNames = append(srvNames, name)
	}
	sort.Strings(srvNames)
	for _, srvName := range srvNames {
		srv := cfg.Servers[srvName]
		if isOpenConnectServerCLI(srv) {
			continue
		}
		srvLower := strings.ToLower(srvName)
		profNames := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profNames = append(profNames, p)
		}
		sort.Strings(profNames)
		for _, profName := range profNames {
			prof := srv.Profiles[profName]
			if lowerTok == srvLower+"-"+strings.ToLower(profName) ||
				lowerTok == srvLower+"/"+strings.ToLower(profName) ||
				(strings.TrimSpace(prof.Selector) != "" && strings.EqualFold(prof.Selector, token)) ||
				(strings.TrimSpace(prof.ProfileSelector) != "" && strings.EqualFold(prof.ProfileSelector, token)) {
				if canon, cc := trySelection(srvName, profName); canon != "" {
					return canon, cc
				}
			}
		}
	}
	return "", ""
}

func inferProfileCountry(prof config.ProfileConfig, alias string) string {
	if prof.Match != nil && len(strings.TrimSpace(prof.Match.Country)) == 2 {
		return strings.ToUpper(strings.TrimSpace(prof.Match.Country))
	}
	a := strings.TrimSpace(alias)
	if len(a) == 2 {
		return strings.ToUpper(a)
	}
	if prefix, _, ok := strings.Cut(a, "-"); ok && len(prefix) == 2 {
		return strings.ToUpper(prefix)
	}
	return ""
}

func (a *App) runWatchdog(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s watchdog status|start|stop|run [--config path] [--json|--once|--interval duration]\n", a.programName)
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "status":
		fs := flag.NewFlagSet("watchdog status", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintf(a.stderr, "usage: %s watchdog status [--config path] [--json]\n", a.programName)
			return 2
		}
		resolvedPath, err := config.ResolveLoadPath(*configPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog status failed: %v\n", err)
			return 1
		}
		cfg, err := loadConfig(resolvedPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog status failed: %v\n", err)
			return 1
		}
		rec, alive := readWatchdogProcessStatus(cfg.CacheDir)
		snap, snapErr := stack.ReadWatchdogSnapshot(watchdogStatePath(cfg.CacheDir))
		payload := map[string]any{
			"running":     alive,
			"config_path": resolvedPath,
			"cache_dir":   cfg.CacheDir,
			"log_path":    watchdogLogPath(cfg.CacheDir),
			"policy":      formatAutoReconnectPolicyView(cfg.AutoReconnectPolicy()),
		}
		if alive && rec != nil {
			payload["pid"] = rec.PID
			payload["started_at"] = rec.StartedAt
		}
		if snapErr == nil {
			payload["snapshot"] = snap
		}
		if *asJSON {
			return writeConfigJSON(a.stdout, payload)
		}
		if alive && rec != nil {
			fmt.Fprintf(a.stdout, "watchdog: running (pid=%d started=%s)\n", rec.PID, rec.StartedAt.Format(time.RFC3339))
		} else {
			fmt.Fprintln(a.stdout, "watchdog: stopped")
		}
		fmt.Fprintf(a.stdout, "log: %s\n", watchdogLogPath(cfg.CacheDir))
		if snapErr == nil && len(snap.Members) > 0 {
			for _, m := range snap.Members {
				backoff := "-"
				if m.CurrentBackoff != "" {
					backoff = m.CurrentBackoff
				}
				if m.DNSHealAttempts > 0 {
					fmt.Fprintf(a.stdout, "  %-22s auto_reconnect=%-5t healthy=%-5t failures=%d reconnects=%d/%d dns_heals=%d/%d backoff=%s",
						m.Selector, m.AutoReconnect, m.Healthy, m.ConsecutiveFailures, m.ReconnectSuccesses, m.ReconnectAttempts, m.DNSHealSuccesses, m.DNSHealAttempts, backoff)
				} else {
					fmt.Fprintf(a.stdout, "  %-22s auto_reconnect=%-5t healthy=%-5t failures=%d reconnects=%d/%d backoff=%s",
						m.Selector, m.AutoReconnect, m.Healthy, m.ConsecutiveFailures, m.ReconnectSuccesses, m.ReconnectAttempts, backoff)
				}
				if from := strings.TrimSpace(m.FailoverFrom); from != "" {
					fmt.Fprintf(a.stdout, " failover_from=%s", from)
				}
				fmt.Fprintln(a.stdout)
			}
		}
		return 0

	case "start":
		fs := flag.NewFlagSet("watchdog start", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintf(a.stderr, "usage: %s watchdog start [--config path] [--json]\n", a.programName)
			return 2
		}
		resolvedPath, err := config.ResolveLoadPath(*configPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog start failed: %v\n", err)
			return 1
		}
		cfg, err := loadConfig(resolvedPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog start failed: %v\n", err)
			return 1
		}
		pid, alreadyRunning, err := ensureWatchdogRunningFunc(cfg, resolvedPath, true)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog start failed: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeConfigJSON(a.stdout, map[string]any{
				"running":         true,
				"pid":             pid,
				"already_running": alreadyRunning,
				"config_path":     resolvedPath,
				"log_path":        watchdogLogPath(cfg.CacheDir),
			})
		}
		if alreadyRunning {
			fmt.Fprintf(a.stdout, "watchdog: already running (pid=%d)\n", pid)
		} else {
			fmt.Fprintf(a.stdout, "watchdog: started (pid=%d log=%s)\n", pid, watchdogLogPath(cfg.CacheDir))
		}
		return 0

	case "stop":
		fs := flag.NewFlagSet("watchdog stop", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintf(a.stderr, "usage: %s watchdog stop [--config path] [--json]\n", a.programName)
			return 2
		}
		resolvedPath, err := config.ResolveLoadPath(*configPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog stop failed: %v\n", err)
			return 1
		}
		cfg, err := loadConfig(resolvedPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog stop failed: %v\n", err)
			return 1
		}
		stopped, err := stopWatchdogFunc(cfg)
		if err != nil {
			fmt.Fprintf(a.stderr, "watchdog stop failed: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeConfigJSON(a.stdout, map[string]any{"stopped": stopped, "config_path": resolvedPath})
		}
		if stopped {
			fmt.Fprintln(a.stdout, "watchdog: stopped")
		} else {
			fmt.Fprintln(a.stdout, "watchdog: not running")
		}
		return 0

	case "run":
		return a.runWatchdogLoop(rest, false)

	default:
		fmt.Fprintf(a.stderr, "unknown watchdog subcommand %q; use status, start, stop, or run\n", sub)
		return 2
	}
}

func (a *App) runWatchdogDaemon(args []string) int {
	return a.runWatchdogLoop(args, true)
}

func (a *App) runWatchdogLoop(args []string, daemonMode bool) int {
	fs := flag.NewFlagSet("watchdog run", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	once := fs.Bool("once", false, "Run a single health check pass and exit")
	keepAlive := fs.Bool("keep-alive", false, "Stay running even when no auto_reconnect tunnels are currently tracked")
	intervalOverride := fs.Duration("interval", 0, "Override check interval")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(a.stderr, "usage: %s watchdog run [--config path] [--once] [--interval duration]\n", a.programName)
		return 2
	}
	resolvedPath, err := config.ResolveLoadPath(*configPath)
	if err != nil {
		fmt.Fprintf(a.stderr, "watchdog failed: %v\n", err)
		return 1
	}
	cfg, err := loadConfig(resolvedPath)
	if err != nil {
		fmt.Fprintf(a.stderr, "watchdog failed: %v\n", err)
		return 1
	}

	var unlock func()
	if !*once {
		unlock, err = acquireWatchdogSingletonLock(cfg.CacheDir)
		if err != nil {
			if daemonMode {
				// Another watchdog instance already owns this cache dir; exit cleanly.
				return 0
			}
			fmt.Fprintf(a.stderr, "watchdog already running for %s: %v\n", cfg.CacheDir, err)
			return 1
		}
		defer unlock()
		_ = writeWatchdogProcessRecord(cfg.CacheDir, resolvedPath)
		defer func() { _ = os.Remove(watchdogPIDPath(cfg.CacheDir)) }()
	}

	var logWriter io.Writer = a.stderr
	if daemonMode {
		if err := os.MkdirAll(cfg.CacheDir, 0o700); err == nil {
			if f, ferr := os.OpenFile(watchdogLogPath(cfg.CacheDir), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); ferr == nil {
				defer f.Close()
				logWriter = f
			}
		}
	}

	coord := &reloadingMonitorCoordinator{
		app:          a,
		configPath:   resolvedPath,
		fallbackCfg:  cfg,
		fallbackPath: resolvedPath,
	}

	monitor := stack.NewMonitor(stack.MonitorOptions{
		Coordinator:  coord,
		ConfigPath:   resolvedPath,
		StatePath:    watchdogStatePath(cfg.CacheDir),
		Log:          logWriter,
		StopWhenIdle: daemonMode && !*keepAlive,
		Policy: func() stack.MonitorPolicy {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			p := liveCfg.AutoReconnectPolicy()
			mp := stack.MonitorPolicy{
				CheckInterval:    p.CheckInterval,
				InitialBackoff:   p.InitialBackoff,
				MaxBackoff:       p.MaxBackoff,
				FailureThreshold: p.FailureThreshold,
				StableResetAfter: p.StableResetAfter,
			}
			if *intervalOverride > 0 {
				mp.CheckInterval = *intervalOverride
			}
			return mp
		},
		IsAutoReconnectEnabled: func(selector string) bool {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			enabled, _, _, rerr := liveCfg.AutoReconnectFor(selector)
			if rerr != nil {
				return false
			}
			return enabled
		},
		FailoverCandidates: func(failedSelector string) []string {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			return egressFailoverCandidates(liveCfg, failedSelector)
		},
		HealthCheck: func(ctx context.Context, member stack.MemberState, cursor *stack.LogCursor) stack.HealthResult {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			return checkTunnelMemberHealth(ctx, liveCfg, member, cursor)
		},
		SelfHeal: func(ctx context.Context, member stack.MemberState, reason string) (stack.SelfHealResult, error) {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			return healTunnelMemberDNS(ctx, liveCfg, member)
		},
		OnOverlayReconnected: func(member stack.MemberState) {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			if liveCfg.FlushWebKitNetworking() {
				// Pass maxLines=0 so logtail uses plain O_APPEND and NEVER unlinks
				// the live inode openconnect holds open for its session log.
				session.FlushWebKitNetworking(member.LogPath, 0)
			}
		},
		OnReconnectStarting: func(member stack.MemberState, reason string) {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			markMemberAWGEndpointDeadIfClassified(liveCfg, member, reason)
		},
		OnMemberHealthy: func(member stack.MemberState) {
			liveCfg, lerr := loadConfig(resolvedPath)
			if lerr != nil {
				liveCfg = cfg
			}
			clearMemberAWGEndpointCooldown(liveCfg, member)
		},
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		if _, err := monitor.CheckOnce(ctx); err != nil {
			fmt.Fprintf(a.stderr, "watchdog check failed: %v\n", err)
			return 1
		}
		return 0
	}
	if err := monitor.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(logWriter, "watchdog exited with error: %v\n", err)
		return 1
	}
	return 0
}

// checkInterfaceUpWithIPv4 verifies that the named utun interface exists, has
// FlagUp set, and carries at least one non-link-local IPv4 address.
func checkInterfaceUpWithIPv4(name string) (up bool, hasIPv4 bool, err error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return false, false, err
	}
	if iface.Flags&net.FlagUp == 0 {
		return false, false, nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return true, false, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			unmapped := addr.Unmap()
			if unmapped.Is4() && !unmapped.IsLinkLocalUnicast() && !unmapped.IsUnspecified() {
				hasIPv4 = true
				break
			}
		}
	}
	return true, hasIPv4, nil
}

// checkTunnelMemberHealth augments stack.DefaultMemberHealthCheck with live
// interface UP + IPv4 checks, sidecar PID+identity liveness, sidecar log error
// scanning, and context-aware loopback SOCKS5 reachability for AmneziaWG/Xray.
func checkTunnelMemberHealth(ctx context.Context, cfg config.ProjectConfig, member stack.MemberState, cursor *stack.LogCursor) stack.HealthResult {
	base := stack.DefaultMemberHealthCheck(ctx, member, cursor)
	if !base.Healthy {
		return base
	}
	if ifaceName := strings.TrimSpace(member.Interface); ifaceName != "" {
		up, hasIPv4, err := watchdogInterfaceHealthFunc(ifaceName)
		if err != nil || !up {
			return stack.HealthResult{Healthy: false, Immediate: false, Reason: "interface_down:" + ifaceName}
		}
		if !hasIPv4 {
			return stack.HealthResult{Healthy: false, Immediate: false, Reason: "interface_no_ipv4:" + ifaceName}
		}
	}
	if member.Spec.Role == "egress" {
		effective, _, err := cfg.Effective(config.SelectionOptions{
			Server:              member.Spec.Server,
			Profile:             member.Spec.Profile,
			AllowMissingProfile: true,
		})
		if err == nil {
			engineType := effective.EngineType()
			var (
				curSession        session.CurrentSession
				hasCurrentSession bool
			)
			if cur, loadErr := session.LoadCurrent(effective.CacheDir); loadErr == nil && (member.SessionID == "" || cur.ID == member.SessionID) {
				curSession = cur
				hasCurrentSession = true
				if strings.TrimSpace(cur.Engine) != "" {
					engineType = cur.Engine
				}
				for _, sc := range cur.Sidecars {
					alive, perr := session.ProcessAlive(sc.PID)
					if perr == nil && !alive {
						return stack.HealthResult{Healthy: false, Immediate: true, Reason: "sidecar_exited:" + sc.Name}
					}
					if alive {
						comm, started, idErr := processidentity.Read(sc.PID)
						if idErr == nil && !processidentity.Matches(comm, started, sc.ProcessComm, sc.ProcessStart, sc.Name) {
							return stack.HealthResult{Healthy: false, Immediate: true, Reason: "sidecar_pid_reused:" + sc.Name}
						}
					}
					if cursor != nil && strings.TrimSpace(sc.LogPath) != "" {
						if lower := stack.ScanAppendedLog(sc.LogPath, cur.ID+":"+sc.Name, &cursor.SidecarSessionID, &cursor.SidecarOffset); lower != "" {
							for _, pat := range stack.SidecarDegradedLogPatterns {
								if strings.Contains(lower, pat) {
									return stack.HealthResult{Healthy: false, Immediate: false, Reason: "sidecar_log:" + pat}
								}
							}
						}
					}
				}
			}
			// Verify loopback SOCKS5 listener on sidecar engines (AmneziaWG / Xray).
			socksAddr := sidecarSocksAddr(effective, engineType)
			proxyTarget := proxyDNSProbeTarget(effective, engineType)
			if socksAddr != "" {
				dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
				conn, derr := watchdogDialContextFunc(dialCtx, "tcp", socksAddr)
				cancel()
				if derr != nil {
					return stack.HealthResult{Healthy: false, Immediate: false, Reason: "sidecar_socks_unreachable:" + socksAddr}
				}
				_ = conn.Close()
			}
			// Verify macOS system DNS handoff integrity, live resolution of
			// critical egress hosts, and end-to-end SOCKS5 proxy dataplane
			// reachability on active TUN sessions.
			if hasCurrentSession && curSession.Mode == config.RenderModeTun && len(curSession.DNSHandoffServers) > 0 {
				now := watchdogNowFunc()
				due := cursor == nil || cursor.ForceDNSProbe || cursor.LastDNSProbeAt.IsZero() || now.Sub(cursor.LastDNSProbeAt) >= watchdogDNSProbeInterval
				if due {
					dnsRes := checkEgressSystemDNSHealth(ctx, effective, curSession, socksAddr, proxyTarget)
					if !dnsRes.Healthy {
						// Leave LastDNSProbeAt cleared so consecutive ticks re-probe
						// immediately without resetting ConsecutiveFailures.
						if cursor != nil {
							cursor.LastDNSProbeAt = time.Time{}
						}
						return dnsRes
					}
					if cursor != nil {
						cursor.LastDNSProbeAt = now
					}
				}
			}
		}
	}
	return stack.HealthResult{Healthy: true}
}

func hasPhysicalUplink() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(iface.Name))
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "lo") || strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				u := addr.Unmap()
				if !u.IsLoopback() && !u.IsLinkLocalUnicast() && !u.IsUnspecified() {
					return true
				}
			}
		}
	}
	return false
}

func markMemberAWGEndpointDeadIfClassified(cfg config.ProjectConfig, member stack.MemberState, reason string) {
	if member.Spec.Role != "egress" {
		return
	}
	reasonCode := ""
	switch {
	case strings.HasPrefix(reason, "sidecar_log:"):
		if watchdogHasPhysicalUplinkFunc != nil && !watchdogHasPhysicalUplinkFunc() {
			return
		}
		reasonCode = "sidecar_log_handshake"
	case strings.HasPrefix(reason, "proxy_dataplane_unreachable:"):
		if watchdogHasPhysicalUplinkFunc != nil && !watchdogHasPhysicalUplinkFunc() {
			return
		}
		reasonCode = "proxy_dataplane_unreachable"
	default:
		return
	}
	effective, _, err := cfg.Effective(config.SelectionOptions{
		Server:              member.Spec.Server,
		Profile:             member.Spec.Profile,
		AllowMissingProfile: true,
	})
	if err != nil {
		return
	}
	cur, err := session.LoadCurrent(effective.CacheDir)
	if err != nil {
		return
	}
	if member.SessionID != "" && cur.ID != member.SessionID {
		return
	}
	engineType := effective.EngineType()
	if strings.TrimSpace(cur.Engine) != "" {
		engineType = cur.Engine
	}
	if engineType != config.EngineAWG {
		return
	}
	markActiveAWGEndpointDead(effective, cur, reasonCode)
}

func clearMemberAWGEndpointCooldown(cfg config.ProjectConfig, member stack.MemberState) {
	if member.Spec.Role != "egress" {
		return
	}
	effective, _, err := cfg.Effective(config.SelectionOptions{
		Server:              member.Spec.Server,
		Profile:             member.Spec.Profile,
		AllowMissingProfile: true,
	})
	if err != nil {
		return
	}
	cur, err := session.LoadCurrent(effective.CacheDir)
	if err != nil {
		return
	}
	if member.SessionID != "" && cur.ID != member.SessionID {
		return
	}
	if strings.TrimSpace(cur.Engine) != config.EngineAWG && effective.EngineType() != config.EngineAWG {
		return
	}
	ep := strings.TrimSpace(cur.ProfileEndpoint)
	if ep == "" {
		ep = awg.EndpointFromRuntimeFile(effective.AWGConfigPath())
	}
	now := watchdogNowFunc()
	if ep != "" {
		_ = awg.ClearEndpointCooldown(effective.CacheDir, ep, now)
	}
	if code, ok := strings.CutPrefix(strings.TrimSpace(cur.ProfileID), "amnezia-"); ok && code != "" {
		_ = awg.ClearServerCooldown(effective.CacheDir, code, now)
	}
}

func markActiveAWGEndpointDead(effective config.ProjectConfig, cur session.CurrentSession, reason string) {
	// Prefer the session-bound ProfileEndpoint so an unrelated concurrent `render`
	// overwriting awg.json never poisons a different endpoint.
	endpoint := strings.TrimSpace(cur.ProfileEndpoint)
	if endpoint == "" {
		endpoint = awg.EndpointFromRuntimeFile(effective.AWGConfigPath())
	}
	scope := firstNonEmptyLocal(cur.ResolvedServer+"/"+cur.ResolvedAlias, cur.ResolvedAlias, cur.ResolvedServer)
	if cur.ResolvedServer == "" || cur.ResolvedAlias == "" {
		scope = firstNonEmptyLocal(cur.ResolvedAlias, cur.ResolvedServer)
	}
	now := watchdogNowFunc()
	if endpoint != "" {
		_ = awg.MarkEndpointDead(effective.CacheDir, endpoint, scope, reason, awg.DefaultDeadEndpointCooldown, now)
	}
	if code, ok := strings.CutPrefix(strings.TrimSpace(cur.ProfileID), "amnezia-"); ok && code != "" {
		_ = awg.MarkServerDead(effective.CacheDir, code, scope, reason, awg.DefaultDeadEndpointCooldown, now)
	}
}

func normalizeDNSIPv4List(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		unmapped := addr.Unmap()
		if !unmapped.Is4() {
			continue
		}
		s := unmapped.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// criticalDNSProbeHosts returns one concrete multi-label hostname per enabled
// fail_closed service (e.g. daily-cloudcode-pa.googleapis.com, api.anthropic.com,
// chatgpt.com) so system DNS probes catch per-qname wedged mDNSResponder
// queriers on high-frequency protected agent endpoints.
func criticalDNSProbeHosts(cfg config.ProjectConfig, limit int, fallbackDefault bool) []string {
	seen := map[string]struct{}{}
	var hosts []string
	if policy, err := cfg.FailClosedPolicy(); err == nil && policy.Enabled {
		for _, svc := range policy.Services {
			picked := ""
			for _, candidate := range append(append([]string(nil), svc.Hosts...), svc.Domains...) {
				norm := normalizeProbeDomain(candidate)
				if norm == "" || strings.HasPrefix(norm, "*") {
					continue
				}
				picked = norm
				break
			}
			if picked == "" {
				continue
			}
			if _, dup := seen[picked]; dup {
				continue
			}
			seen[picked] = struct{}{}
			hosts = append(hosts, picked)
		}
	}
	sort.Strings(hosts)
	if len(hosts) == 0 && fallbackDefault {
		return []string{"cloudflare.com"}
	}
	if limit > 0 && len(hosts) > limit {
		hosts = hosts[:limit]
	}
	return hosts
}

func formatFailedDNSHosts(prefix string, failedHosts []string) string {
	if len(failedHosts) == 0 {
		return prefix
	}
	if len(failedHosts) == 1 {
		return prefix + ":" + failedHosts[0]
	}
	return fmt.Sprintf("%s:%s(+%d)", prefix, failedHosts[0], len(failedHosts)-1)
}

func checkEgressSystemDNSHealth(ctx context.Context, effective config.ProjectConfig, cur session.CurrentSession, socksAddr, proxyTarget string) stack.HealthResult {
	expected := normalizeDNSIPv4List(cur.DNSHandoffServers)
	if watchdogGOOS == "darwin" &&
		(cur.DNSHandoffMode == "networksetup" || (cur.DNSHandoffMode == "" && strings.TrimSpace(cur.DNSHandoffService) != "")) &&
		strings.TrimSpace(cur.DNSHandoffService) != "" &&
		len(expected) > 0 &&
		watchdogCurrentDNSServersFunc != nil {
		service := strings.TrimSpace(cur.DNSHandoffService)
		if actual, isAuto, err := watchdogCurrentDNSServersFunc(service); err == nil {
			if isAuto || !slices.Equal(normalizeDNSIPv4List(actual), expected) {
				return stack.HealthResult{
					Healthy:        false,
					Immediate:      false,
					SelfHealable:   true,
					PartialFailure: false,
					Reason:         "dns_handoff_drift:" + service,
				}
			}
		}
	}

	probeSidecarProxy := func() error {
		if socksAddr == "" || proxyTarget == "" || watchdogProxyProbeFunc == nil {
			return nil
		}
		pctx, pcancel := context.WithTimeout(ctx, watchdogProxyProbeTimeout)
		defer pcancel()
		return watchdogProxyProbeFunc(pctx, socksAddr, proxyTarget)
	}

	proxyFailureResult := func() stack.HealthResult {
		if watchdogHasPhysicalUplinkFunc != nil && !watchdogHasPhysicalUplinkFunc() {
			return stack.HealthResult{
				Healthy:      false,
				Immediate:    false,
				SelfHealable: false,
				Reason:       "uplink_offline",
			}
		}
		return stack.HealthResult{
			Healthy:      false,
			Immediate:    false,
			SelfHealable: false,
			Reason:       "proxy_dataplane_unreachable:" + socksAddr + "->" + proxyTarget,
		}
	}

	if watchdogResolveIPFunc == nil {
		if perr := probeSidecarProxy(); perr != nil {
			return proxyFailureResult()
		}
		return stack.HealthResult{Healthy: true}
	}
	hosts := criticalDNSProbeHosts(effective, watchdogDNSProbeMaxHosts, true)
	if len(hosts) == 0 {
		if perr := probeSidecarProxy(); perr != nil {
			return proxyFailureResult()
		}
		return stack.HealthResult{Healthy: true}
	}
	probeCtx, cancel := context.WithTimeout(ctx, watchdogDNSProbeTimeout)
	defer cancel()

	var (
		mu             sync.Mutex
		wg             sync.WaitGroup
		failedHosts    []string
		succeededCount int
	)
	for _, host := range hosts {
		h := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := watchdogResolveIPFunc(probeCtx, h)
			mu.Lock()
			if err != nil || len(addrs) == 0 {
				failedHosts = append(failedHosts, h)
			} else {
				succeededCount++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(failedHosts) == 0 {
		// Even when DNS resolves (e.g. from mDNSResponder cache), verify the
		// sidecar SOCKS5 upstream dataplane actually reaches dns-proxy.
		if perr := probeSidecarProxy(); perr != nil {
			return proxyFailureResult()
		}
		return stack.HealthResult{Healthy: true}
	}
	sort.Strings(failedHosts)

	if succeededCount == 0 {
		// All critical proxy-routed hosts failed: probe the sidecar SOCKS5
		// upstream directly (bypassing mDNSResponder) to distinguish a dead
		// proxy dataplane (non-self-healable) from a wedged macOS resolver
		// (keep SelfHealable=true so Stage-1 DNS self-heal runs).
		if socksAddr != "" && proxyTarget != "" && watchdogProxyProbeFunc != nil {
			if perr := probeSidecarProxy(); perr != nil {
				return proxyFailureResult()
			}
		}
	}

	return stack.HealthResult{
		Healthy:        false,
		Immediate:      false,
		SelfHealable:   true,
		PartialFailure: succeededCount > 0,
		Reason:         formatFailedDNSHosts("system_dns_probe_failed", failedHosts),
	}
}

func healTunnelMemberDNS(ctx context.Context, cfg config.ProjectConfig, member stack.MemberState) (stack.SelfHealResult, error) {
	if member.Spec.Role != "egress" || watchdogHealSystemDNSFunc == nil {
		return stack.SelfHealResult{}, nil
	}
	effective, _, err := cfg.Effective(config.SelectionOptions{
		Server:              member.Spec.Server,
		Profile:             member.Spec.Profile,
		AllowMissingProfile: true,
	})
	if err != nil {
		return stack.SelfHealResult{}, err
	}
	cur, err := session.LoadCurrent(effective.CacheDir)
	if err != nil {
		return stack.SelfHealResult{}, err
	}
	if member.SessionID != "" && cur.ID != member.SessionID {
		return stack.SelfHealResult{}, nil
	}
	excludes := append([]string(nil), effective.TunRouteExcludeAddresses()...)
	if directExcl := strings.TrimSpace(effective.DirectResolver().RouteExcludeCIDR); directExcl != "" {
		excludes = append(excludes, directExcl)
	}
	res, err := watchdogHealSystemDNSFunc(ctx, cur, excludes)
	if err != nil {
		return stack.SelfHealResult{}, err
	}
	return stack.SelfHealResult{
		Applied: res.Applied,
		Method:  res.Method,
	}, nil
}

func acquireWatchdogSingletonLock(cacheDir string) (func(), error) {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(watchdogLockPath(cacheDir), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func writeWatchdogProcessRecord(cacheDir, configPath string) error {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}
	pid := os.Getpid()
	comm, started, _ := processidentity.Read(pid)
	rec := watchdogProcessRecord{
		PID:          pid,
		ConfigPath:   configPath,
		ProcessComm:  comm,
		ProcessStart: started,
		StartedAt:    time.Now().UTC(),
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(cacheDir, ".watchdog-pid-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, watchdogPIDPath(cacheDir))
}

func readWatchdogProcessStatus(cacheDir string) (*watchdogProcessRecord, bool) {
	data, err := os.ReadFile(watchdogPIDPath(cacheDir))
	if err != nil {
		return nil, false
	}
	var rec watchdogProcessRecord
	if err := json.Unmarshal(data, &rec); err != nil || rec.PID <= 0 {
		return nil, false
	}
	alive, err := session.ProcessAlive(rec.PID)
	if err != nil || !alive {
		return &rec, false
	}
	comm, started, idErr := processidentity.Read(rec.PID)
	if idErr != nil {
		if errors.Is(idErr, processidentity.ErrUnsupported) {
			return &rec, true
		}
		// Fail closed: never claim or signal an unverified PID.
		return &rec, false
	}
	if !processidentity.Matches(comm, started, rec.ProcessComm, rec.ProcessStart, "wave-tun") &&
		!processidentity.Matches(comm, started, rec.ProcessComm, rec.ProcessStart, "tun-wave") &&
		!processidentity.Matches(comm, started, rec.ProcessComm, rec.ProcessStart, "vless-tun") {
		return &rec, false
	}
	return &rec, true
}

func ensureWatchdogRunning(cfg config.ProjectConfig, configPath string, keepAlive bool) (int, bool, error) {
	if rec, alive := readWatchdogProcessStatus(cfg.CacheDir); alive && rec != nil {
		return rec.PID, true, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return 0, false, fmt.Errorf("resolve executable for watchdog: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		return 0, false, err
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, false, err
	}
	defer devNull.Close()

	args := []string{watchdogDaemonCommand, "--config", configPath}
	if keepAlive {
		args = append(args, "--keep-alive")
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, false, fmt.Errorf("start watchdog: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()

	// Wait briefly for the daemon to acquire watchdog.lock and publish watchdog-pid.json
	// so an immediate `watchdog status` observes running state and concurrent starts coalesce.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if rec, alive := readWatchdogProcessStatus(cfg.CacheDir); alive && rec != nil {
			return rec.PID, false, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return pid, false, nil
}

func stopWatchdog(cfg config.ProjectConfig) (bool, error) {
	rec, alive := readWatchdogProcessStatus(cfg.CacheDir)
	if !alive || rec == nil {
		_ = os.Remove(watchdogPIDPath(cfg.CacheDir))
		return false, nil
	}
	if err := syscall.Kill(rec.PID, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return false, err
	}
	// Allow up to 15s for any in-flight reconnect to complete cleanly before SIGKILL.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, stillAlive := readWatchdogProcessStatus(cfg.CacheDir); !stillAlive {
			_ = os.Remove(watchdogPIDPath(cfg.CacheDir))
			return true, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Re-verify process identity before escalating to SIGKILL.
	if recNow, stillAlive := readWatchdogProcessStatus(cfg.CacheDir); stillAlive && recNow != nil && recNow.PID == rec.PID {
		_ = syscall.Kill(rec.PID, syscall.SIGKILL)
	}
	_ = os.Remove(watchdogPIDPath(cfg.CacheDir))
	return true, nil
}

// anyMemberAutoReconnect reports whether any tracked member (active, failover,
// or currently reconnecting/backing off) has effective auto_reconnect=true.
func anyMemberAutoReconnect(cfg config.ProjectConfig, members []stack.MemberState) bool {
	for _, m := range members {
		sel := stack.CanonicalMemberSelector(m.Spec)
		if enabled, _, _, err := cfg.AutoReconnectFor(sel); err == nil && enabled {
			return true
		}
		if from := strings.TrimSpace(m.FailoverFrom); from != "" {
			if enabled, _, _, err := cfg.AutoReconnectFor(from); err == nil && enabled {
				return true
			}
		}
	}
	return false
}
