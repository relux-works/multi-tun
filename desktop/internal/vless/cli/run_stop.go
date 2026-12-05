package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/amnezia"
	"github.com/relux-works/wave-tun/desktop/internal/vless/awg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
	"github.com/relux-works/wave-tun/desktop/internal/vless/singbox"
	"github.com/relux-works/wave-tun/desktop/internal/vless/subscription"
	"github.com/relux-works/wave-tun/desktop/internal/vless/xray"
)

type startOptions struct {
	routingFragment *stack.RoutingFragment
	renderOptions   *singbox.RenderOptions
	configPath      string
	serverName      string
	configProfile   string
	profileSelector string
	transport       string
	outputPath      string
	refresh         bool
	refreshSet      bool
	reuseActiveAWG  bool
	disableAWGRetry bool
	match           *config.ProfileMatch
	pick            string
}

type sessionTarget struct {
	label    string
	cacheDir string
	launch   config.PrivilegedLaunchConfig
}

type stopSessionResult struct {
	target  sessionTarget
	stopped *session.CurrentSession
	state   string
}

var stopCurrentSessionFunc = stopCurrentSession
var startSessionFunc = session.Start
var (
	sessionStoppedFunc      = session.SessionStopped
	loadCurrentFunc         = session.LoadCurrent
	stopCurrentIfFunc       = session.StopIfCurrent
	stopReturnedFunc        = session.StopReturned
	saveCurrentIfAbsentFunc = session.SaveCurrentIfAbsent
)
var lookPathFunc = exec.LookPath
var profileProbeDialContext = (&net.Dialer{}).DialContext
var currentSessionStateForSelection = currentSessionState

// preflightReplacement checks what session start needs and can be verified
// without touching the network or the running tunnel, so reconnect fails
// before it stops anything. Route checks cannot run here: while the old
// tunnel is up the new upstream legitimately routes through it.
var (
	resolveLaunchModeCLI    = session.ResolveLaunchMode
	validateHelperConfigCLI = vpncore.ValidateSingBoxConfig
	readFileCLI             = os.ReadFile
	writeRestoredConfigCLI  = writePrivateAtomicFile
	removeRenderedConfigCLI = func(path string) error {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
)

func writePrivateAtomicFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".wave-tun-restore-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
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
	return os.Rename(tmp, path)
}

// acquireLegacySessionLock serializes legacy single-session start, stop, and
// default-path render operations so a retry loop cannot race with an explicit
// stop or overwrite artifacts concurrently rendered by another process.
func acquireLegacySessionLock(ctx context.Context, cacheDir string) (func(), error) {
	cacheDir = strings.TrimSpace(cacheDir)
	if cacheDir == "" {
		return func() {}, nil
	}
	dir := filepath.Join(cacheDir, "runtime")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime lock dir: %w", err)
	}
	lockPath := filepath.Join(dir, "legacy-session.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open legacy session lock: %w", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("lock legacy session: %w", err)
		}
		if ctx != nil && ctx.Err() != nil {
			_ = f.Close()
			return nil, ctx.Err()
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// preflightHelperSchema refuses, before anything is stopped, a rendered
// sing-box config that the vpn-core helper would refuse to start. launchMode is
// the mode resolved once for this reconnect; for every engine the sing-box
// config at prepared.target (the full config, or the Xray engine's TUN
// frontend) is what the helper launches.
func preflightHelperSchema(launchMode string, prepared preparedStart) error {
	if launchMode != config.LaunchModeHelper {
		return nil
	}
	data, err := readFileCLI(prepared.target)
	if err != nil {
		return fmt.Errorf("read rendered config for the helper check: %w", err)
	}
	if err := validateHelperConfigCLI(data); err != nil {
		return fmt.Errorf("the vpn-core helper would refuse the new config: %w", err)
	}
	return nil
}

// fileSnapshot is a config file's state before rendering.
type fileSnapshot struct {
	path    string
	data    []byte
	existed bool
}

// snapshotFiles records the current bytes (or absence) of each distinct path.
// A read failure other than absence is returned: such a file could not be put
// back after a refused replacement.
func snapshotFiles(paths ...string) ([]fileSnapshot, error) {
	seen := map[string]bool{}
	var out []fileSnapshot
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		data, err := readFileCLI(p)
		switch {
		case err == nil:
			out = append(out, fileSnapshot{path: p, data: data, existed: true})
		case errors.Is(err, os.ErrNotExist):
			out = append(out, fileSnapshot{path: p})
		default:
			return nil, fmt.Errorf("cannot read the current config %s: %w", p, err)
		}
	}
	return out, nil
}

// restoreFiles puts every snapshotted file back and reports each failure.
func restoreFiles(snaps []fileSnapshot) error {
	var errs []error
	for _, s := range snaps {
		if !s.existed {
			if _, err := readFileCLI(s.path); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		if err := restoreRenderedTarget(s.path, s.data, s.existed); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.path, err))
		}
	}
	return errors.Join(errs...)
}

// restoreRenderedTarget puts the replacement's target back to its state before
// rendering: the previous bytes, or no file when none existed.
func restoreRenderedTarget(target string, previous []byte, existed bool) error {
	if existed {
		return writeRestoredConfigCLI(target, previous)
	}
	return removeRenderedConfigCLI(target)
}

// restorePreviousSession brings the stopped session back after a refused
// replacement start. It restarts the single stopped sing-box session with its
// own recorded start options (mode, launch mode, interface, bypass list, TUN
// addresses, overlay and system DNS, log limit, resolution) in its own cache
// dir. A record without recorded start options (written by an older build),
// sidecars or several sessions are reported for a manual start.
func (a *App) restorePreviousSession(cfg config.ProjectConfig, stopped []stopSessionResult, previousTarget string, previousConfig []byte, previousExisted bool) {
	if len(stopped) == 0 {
		fmt.Fprintln(a.stderr, "no previous session was running")
		return
	}
	prev := stopped[0].stopped
	if len(stopped) != 1 || prev == nil || prev.Engine != config.EngineSingbox || prev.ConfigPath != previousTarget || !previousExisted || len(prev.Sidecars) != 0 || !prev.StartOptionsRecorded {
		fmt.Fprintln(a.stderr, "the previous session was stopped and could not be restored automatically; start it with `vless-tun start`")
		return
	}
	if err := writeRestoredConfigCLI(previousTarget, previousConfig); err != nil {
		fmt.Fprintf(a.stderr, "restore previous config failed: %v; start it with `vless-tun start`\n", err)
		return
	}
	profile := model.Profile{ID: prev.ProfileID, Name: prev.ProfileName}
	if host, port, err := net.SplitHostPort(prev.ProfileEndpoint); err == nil {
		profile.Host = host
		profile.Port, _ = strconv.Atoi(port)
	}
	opts := restoreStartOptions(cfg, prev)
	// The restored tunnel gets the same fail-closed protection as any start: the policy is applied
	// before it starts and refreshed after.
	a.applyFailClosedBeforeStart(cfg)
	restored, err := startSessionFunc(stopped[0].target.cacheDir, previousTarget, profile, opts)
	if err != nil {
		fmt.Fprintf(a.stderr, "restore of the previous session failed: %v; start it with `vless-tun start`\n", err)
		return
	}
	fmt.Fprintf(a.stderr, "previous session restored as %s (pid=%d, profile %s)\n", restored.ID, restored.PID, restored.ProfileName)
	if usesVPNCoreHelper(restored.LaunchMode) {
		policy, perr := cfg.FailClosedPolicy()
		a.refreshFailClosedAfterStart(policy, perr, opts.TunAddresses)
	}
}

// restoreStartOptions builds the restart options entirely from the stopped
// session's record (callers require StartOptionsRecorded); only the
// privileged launch label and plist come from the config.
func restoreStartOptions(cfg config.ProjectConfig, prev *session.CurrentSession) session.StartOptions {
	launch := cfg.LaunchOrDefault()
	if prev.LaunchMode != "" {
		launch.Mode = prev.LaunchMode
	}
	return session.StartOptions{
		Mode:                  prev.Mode,
		Engine:                config.EngineSingbox,
		BypassSuffixes:        append([]string(nil), prev.BypassSuffixes...),
		InterfaceName:         prev.InterfaceName,
		TunAddresses:          append([]string(nil), prev.TunAddresses...),
		OverlayDNSActive:      prev.OverlayDNSActive,
		OverlayDNSDomains:     append([]string(nil), prev.OverlayDNSDomains...),
		SystemDNSServers:      append([]string(nil), prev.SystemDNSServers...),
		FlushWebKitNetworking: prev.FlushWebKitNetworking,
		PrivilegedLaunch:      launch,
		LogMaxLines:           prev.LogMaxLines,
		ResolvedServer:        prev.ResolvedServer,
		ResolvedAlias:         prev.ResolvedAlias,
		ResolvedName:          prev.ResolvedProfileName,
		ResolvedID:            prev.ResolvedProfileID,
		ResolutionReason:      prev.ResolutionReason,
		SnapshotFetchedAt:     prev.SnapshotFetchedAt,
	}
}

func preflightReplacement(prepared preparedStart) error {
	if _, err := lookPathFunc("sing-box"); err != nil {
		return fmt.Errorf("sing-box executable not found: %w", err)
	}
	for _, sidecar := range prepared.sidecars {
		if _, err := lookPathFunc(sidecar.Executable); err != nil {
			return fmt.Errorf("%s executable not found: %w", sidecar.Name, err)
		}
	}
	return nil
}

func (a *App) runStart(args []string) int {
	return a.runStartCommand("start", args)
}

func (a *App) runRun(args []string) int {
	return a.runStartCommand("run", args)
}

func (a *App) runStartCommand(commandName string, args []string) int {
	if handled, code := a.maybeStackStart(args); handled {
		return code
	}
	options, exitCode, err := a.parseStartOptions(commandName, args, true)
	if err != nil {
		return exitCode
	}

	cfg, selection, err := loadEffectiveConfig(options.configPath, config.SelectionOptions{
		Server:    options.serverName,
		Profile:   options.configProfile,
		Selector:  options.profileSelector,
		Transport: options.transport,
	})
	if err != nil {
		fmt.Fprintf(a.stderr, "%s failed: %v\n", commandName, err)
		return 1
	}
	options = options.withEffectiveSelection(selection)
	if warning := runtimeLoggingPerformanceWarning(cfg); warning != "" {
		fmt.Fprintf(a.stderr, "warning: %s\n", warning)
	}
	launchCfg := cfg.LaunchOrDefault()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	unlock, lockErr := acquireLegacySessionLock(ctx, cfg.CacheDir)
	if lockErr != nil {
		fmt.Fprintf(a.stderr, "%s failed: %v\n", commandName, lockErr)
		a.warnIfFailClosedBlocking(cfg)
		return 1
	}
	defer unlock()

	if current, state, alive, err := currentSessionState(cfg.CacheDir, launchCfg); err == nil && current != nil && alive {
		fmt.Fprintf(a.stderr, "%s failed: vless-tun session %s is already %s (pid=%d)\n", commandName, current.ID, state, current.PID)
		return 1
	}

	prepared, err := a.prepareStartContext(ctx, cfg, options)
	if err != nil {
		fmt.Fprintf(a.stderr, "%s failed: %v\n", commandName, err)
		a.warnIfFailClosedBlocking(cfg)
		return 1
	}

	if current, state, alive, err := currentSessionState(cfg.CacheDir, launchCfg); err == nil && current != nil && !alive {
		if err := cleanupStaleCurrentSession(cfg.CacheDir, launchCfg); err != nil {
			fmt.Fprintf(a.stderr, "%s failed: cleanup stale session: %v\n", commandName, err)
			a.warnIfFailClosedBlocking(cfg)
			return 1
		}
	} else if err == nil && current != nil && alive {
		fmt.Fprintf(a.stderr, "%s failed: vless-tun session %s is already %s (pid=%d)\n", commandName, current.ID, state, current.PID)
		return 1
	}

	started, err := a.startPreparedContext(ctx, cfg, prepared)
	if err != nil {
		fmt.Fprintf(a.stderr, "%s failed: %v\n", commandName, err)
		a.warnIfFailClosedBlocking(cfg)
		return 1
	}
	if strings.TrimSpace(started.ProfileID) != "" && started.ProfileID != prepared.profile.ID {
		prepared.profile.ID = strings.TrimSpace(started.ProfileID)
		if strings.TrimSpace(started.ProfileName) != "" {
			prepared.profile.Name = strings.TrimSpace(started.ProfileName)
		}
	}

	fmt.Fprintf(a.stdout, "started vless-tun session %s\n", started.ID)
	printProfileResolution(a.stdout, prepared)
	fmt.Fprintf(a.stdout, "pid=%d profile=%s (%s)\n", started.PID, started.ProfileName, started.ProfileID)
	fmt.Fprintf(a.stdout, "engine=%s\n", started.Engine)
	fmt.Fprintf(a.stdout, "mode=%s\n", started.Mode)
	fmt.Fprintf(a.stdout, "launch_mode=%s\n", started.LaunchMode)
	fmt.Fprintf(a.stdout, "config=%s\n", started.ConfigPath)
	if prepared.xrayTarget != "" {
		fmt.Fprintf(a.stdout, "xray_config=%s\n", prepared.xrayTarget)
	}
	if prepared.awgTarget != "" {
		fmt.Fprintf(a.stdout, "awg_config=%s\n", prepared.awgTarget)
	}
	printSidecarStarts(a.stdout, started.Sidecars)
	fmt.Fprintf(a.stdout, "log=%s\n", started.LogPath)
	fmt.Fprintln(a.stdout, "use `vless-tun status` to inspect state and `vless-tun stop` to stop it")
	if usesVPNCoreHelper(started.LaunchMode) {
		policy, perr := cfg.FailClosedPolicy()
		a.refreshFailClosedAfterStart(policy, perr, cfg.TunAddresses())
	}
	return 0
}

// usesVPNCoreHelper reports whether the session runs through the shared
// vpn-core helper, which is the only component that enforces fail_closed.
func usesVPNCoreHelper(launchMode string) bool {
	return launchMode == "helper" || launchMode == "launchd"
}

func (a *App) runReconnect(args []string) int {
	return a.runReconnectWithOptions(args, false)
}

func (a *App) runReconnectWithOptions(args []string, reuseActiveAWG bool) int {
	fs := flag.NewFlagSet("reconnect", flag.ContinueOnError)
	fs.SetOutput(a.stderr)

	configPath := fs.String("config", "", "Path to config file")
	serverName := fs.String("server", "", "Configured VLESS server name")
	profileName := fs.String("profile", "", "Configured VLESS profile alias; in legacy flat configs this remains a profile selector")
	profileSelector := fs.String("selector", "", "Subscription profile selector by id, name, endpoint, transport, or substring")
	transport := fs.String("transport", "", "Subscription profile transport: tcp or grpc")
	outputPath := fs.String("output", "", "Override render.output_path")
	refresh := fs.Bool("refresh", true, "Fetch subscription before rendering and reconnecting")
	force := fs.Bool("force", false, "Escalate from SIGTERM to SIGKILL if sing-box does not stop in time")
	timeout := fs.Duration("timeout", 5*time.Second, "How long to wait after SIGTERM before failing or forcing")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	selectionOptions, err := commandServerProfileSelection(*serverName, *profileName, *profileSelector, fs.Args())
	if err != nil {
		fmt.Fprintf(a.stderr, "reconnect failed: %v\n", err)
		return 2
	}
	selectionOptions.Transport = strings.TrimSpace(*transport)

	cfg, selection, err := loadEffectiveConfig(*configPath, selectionOptions)
	if err != nil {
		fmt.Fprintf(a.stderr, "reconnect failed: %v\n", err)
		return 1
	}
	if warning := runtimeLoggingPerformanceWarning(cfg); warning != "" {
		fmt.Fprintf(a.stderr, "warning: %s\n", warning)
	}

	// Keep the config the running session was started from: rendering the
	// replacement overwrites that file, and a refused start must be able to
	// bring the previous session back.
	previousTarget := cfg.SingboxConfigPath()
	if *outputPath != "" {
		previousTarget = *outputPath
	}
	// Snapshot every config file rendering may overwrite (the sing-box config and
	// the Xray and AWG configs), so any refusal before the stop can put them back.
	snaps, snapErr := snapshotFiles(previousTarget, cfg.XrayConfigPath(), cfg.AWGConfigPath())
	if snapErr != nil {
		fmt.Fprintf(a.stderr, "reconnect failed: %v\n", snapErr)
		fmt.Fprintln(a.stderr, "running sessions were left untouched")
		return 1
	}
	previousConfig, previousExisted := snaps[0].data, snaps[0].existed
	refuseBeforeStop := func(err error) int {
		fmt.Fprintf(a.stderr, "reconnect failed: %v\n", err)
		fmt.Fprintln(a.stderr, "running sessions were left untouched")
		if rerr := restoreFiles(snaps); rerr != nil {
			fmt.Fprintf(a.stderr, "but restoring the previous config files failed: %v\n", rerr)
		}
		return 1
	}
	// Resolve the launch mode once; the preflight and the start use the same
	// mode, so a helper that appears or disappears in between cannot slip a
	// config past the schema check.
	launch := cfg.LaunchOrDefault()
	launchMode, launchModeErr := resolveLaunchModeCLI(cfg.NetworkMode(), launch)
	if launchModeErr != nil {
		// Without a resolved mode the helper check cannot be done; stop nothing.
		fmt.Fprintf(a.stderr, "reconnect failed: cannot resolve the launch mode: %v\n", launchModeErr)
		fmt.Fprintln(a.stderr, "running sessions were left untouched")
		return 1
	}
	launch.Mode = launchMode

	// Prepare the replacement before stopping anything: a refresh that drops the
	// selected profile, or any render error, must leave the running tunnel alone.
	prepared, err := a.prepareStart(cfg, startOptions{
		configPath:      *configPath,
		serverName:      selectionOptions.Server,
		configProfile:   selectionOptions.Profile,
		profileSelector: selectionOptions.Selector,
		transport:       firstNonEmptyLocal(selectionOptions.Transport, *transport),
		outputPath:      *outputPath,
		refresh:         *refresh,
		refreshSet:      true,
		reuseActiveAWG:  reuseActiveAWG,
	}.withEffectiveSelection(selection))
	if err != nil {
		return refuseBeforeStop(err)
	}
	if err := preflightReplacement(prepared); err != nil {
		return refuseBeforeStop(err)
	}
	if err := preflightHelperSchema(launchMode, prepared); err != nil {
		return refuseBeforeStop(err)
	}

	stoppedSessions, err := stopConfiguredSessions(*configPath, *force, *timeout)
	if err != nil {
		fmt.Fprintf(a.stderr, "reconnect failed: %v\n", err)
		for _, result := range stoppedSessions {
			if result.stopped != nil && result.stopped.LogPath != "" {
				fmt.Fprintf(a.stderr, "log=%s\n", result.stopped.LogPath)
			}
		}
		return 1
	}

	a.applyFailClosedBeforeStart(cfg)
	proxyProbeAddr, proxyProbeTarget := startupProxyProbeSpec(cfg, prepared.engine)
	startOpts := session.StartOptions{
		Mode:                  cfg.NetworkMode(),
		Engine:                prepared.engine,
		BypassSuffixes:        cfg.BypassSuffixes(),
		InterfaceName:         cfg.TunInterfaceName(),
		TunAddresses:          cfg.TunAddresses(),
		OverlayDNSActive:      prepared.renderOptions.OverlayDNS != nil,
		OverlayDNSDomains:     overlayDNSDomains(prepared.renderOptions),
		SystemDNSServers:      systemDNSServers(cfg),
		ReadinessHosts:        startupReadinessHostsForConfig(cfg, prepared.renderOptions.TunnelIdent),
		ProxyProbeAddr:        proxyProbeAddr,
		ProxyProbeTarget:      proxyProbeTarget,
		FlushWebKitNetworking: cfg.FlushWebKitNetworking(),
		PrivilegedLaunch:      launch,
		Sidecars:              prepared.sidecars,
		LogMaxLines:           cfg.LogMaxLines(),
		ResolvedServer:        prepared.resolvedServer(),
		ResolvedAlias:         prepared.resolvedAlias(),
		ResolvedName:          prepared.resolvedName(),
		ResolvedID:            prepared.resolvedID(),
		ResolutionReason:      prepared.resolution.Reason,
		SnapshotFetchedAt:     prepared.snapshotFetchedAt,
	}
	started, err := startSessionFunc(cfg.CacheDir, prepared.target, prepared.profile, startOpts)
	if err != nil {
		if prepared.engine == config.EngineAWG && !errors.Is(err, session.ErrNothingStarted) {
			if reasonCode := classifyAWGEndpointFailure(err); reasonCode != "" && (watchdogHasPhysicalUplinkFunc == nil || watchdogHasPhysicalUplinkFunc()) {
				now := watchdogNowFunc()
				scope := awgCooldownScope(prepared)
				if failedEP := preparedAWGEndpoint(prepared); failedEP != "" {
					_ = awg.MarkEndpointDead(cfg.CacheDir, failedEP, scope, reasonCode, awg.DefaultDeadEndpointCooldown, now)
				}
				if srvCode := amnezia.GatewayServerCountryCode(prepared.profile); srvCode != "" {
					_ = awg.MarkServerDead(cfg.CacheDir, srvCode, scope, reasonCode, awg.DefaultDeadEndpointCooldown, now)
				}
			}
		}
		fmt.Fprintf(a.stderr, "reconnect failed: %v\n", err)
		// A failed start can still leave a replacement running or recorded (for
		// example when its liveness is unknown). Stop whatever it left before
		// bringing the previous session back; if that cannot be confirmed, do not
		// start a second session.
		if serr := stopFailedReplacement(cfg.CacheDir, launch, started, err, *timeout); serr != nil {
			fmt.Fprintf(a.stderr, "the replacement may still be running (%v); the previous session was not restored; inspect with `vless-tun status`\n", serr)
			a.warnIfFailClosedBlocking(cfg)
			return 1
		}
		a.restorePreviousSession(cfg, stoppedSessions, previousTarget, previousConfig, previousExisted)
		a.warnIfFailClosedBlocking(cfg)
		return 1
	}
	if prepared.engine == config.EngineAWG {
		now := watchdogNowFunc()
		if activeEP := preparedAWGEndpoint(prepared); activeEP != "" {
			_ = awg.ClearEndpointCooldown(cfg.CacheDir, activeEP, now)
		}
		if srvCode := amnezia.GatewayServerCountryCode(prepared.profile); srvCode != "" {
			_ = awg.ClearServerCooldown(cfg.CacheDir, srvCode, now)
		}
		saveAWGLastKnownGood(cfg, prepared)
	}

	fmt.Fprintf(a.stdout, "reconnected vless-tun session %s\n", started.ID)
	printProfileResolution(a.stdout, prepared)
	if len(stoppedSessions) == 0 {
		fmt.Fprintln(a.stdout, "previous_session: none")
	} else {
		for _, result := range stoppedSessions {
			label := result.target.label
			if label == "" {
				fmt.Fprintf(a.stdout, "previous_session: %s (%s)\n", result.stopped.ID, result.state)
				continue
			}
			fmt.Fprintf(a.stdout, "previous_session: %s %s (%s)\n", label, result.stopped.ID, result.state)
		}
	}
	fmt.Fprintf(a.stdout, "pid=%d profile=%s (%s)\n", started.PID, started.ProfileName, started.ProfileID)
	fmt.Fprintf(a.stdout, "engine=%s\n", started.Engine)
	fmt.Fprintf(a.stdout, "mode=%s\n", started.Mode)
	fmt.Fprintf(a.stdout, "launch_mode=%s\n", started.LaunchMode)
	fmt.Fprintf(a.stdout, "config=%s\n", started.ConfigPath)
	if prepared.xrayTarget != "" {
		fmt.Fprintf(a.stdout, "xray_config=%s\n", prepared.xrayTarget)
	}
	if prepared.awgTarget != "" {
		fmt.Fprintf(a.stdout, "awg_config=%s\n", prepared.awgTarget)
	}
	printSidecarStarts(a.stdout, started.Sidecars)
	fmt.Fprintf(a.stdout, "log=%s\n", started.LogPath)
	fmt.Fprintln(a.stdout, "use `vless-tun status` to inspect state and `vless-tun stop` to stop it")
	if usesVPNCoreHelper(started.LaunchMode) {
		policy, perr := cfg.FailClosedPolicy()
		a.refreshFailClosedAfterStart(policy, perr, cfg.TunAddresses())
	}
	return 0
}

func (a *App) runStop(args []string) int {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(a.stderr)

	configPath := fs.String("config", "", "Path to config file")
	serverName := fs.String("server", "", "Configured VLESS server name")
	force := fs.Bool("force", false, "Escalate from SIGTERM to SIGKILL if sing-box does not stop in time")
	timeout := fs.Duration("timeout", 5*time.Second, "How long to wait after SIGTERM before failing or forcing")

	if err := fs.Parse(reorderStackFlags(args)); err != nil {
		return 2
	}
	stackTimeout := *timeout
	timeoutExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			timeoutExplicit = true
		}
	})
	if !timeoutExplicit {
		stackTimeout = 20 * time.Second
	}
	if handled, code := a.maybeStackStop(*configPath, *serverName, fs.Args(), *force, stackTimeout); handled {
		return code
	}
	selectionOptions, err := commandServerSelection(*serverName, fs.Args())
	if err != nil {
		fmt.Fprintf(a.stderr, "stop failed: %v\n", err)
		return 2
	}

	targets, err := sessionTargetsForConfig(*configPath, selectionOptions.Server)
	if err != nil {
		fmt.Fprintf(a.stderr, "stop failed: %v\n", err)
		return 1
	}
	loadedCfg, loadedCfgErr := loadConfig(*configPath)
	if selectionOptions.Server == "" && loadedCfgErr == nil {
		_, _ = stopWatchdogFunc(loadedCfg)
	}

	stoppedAny := false
	for _, target := range targets {
		unlock, lerr := acquireLegacySessionLock(context.Background(), target.cacheDir)
		if lerr != nil {
			fmt.Fprintf(a.stderr, "stop failed: %v\n", lerr)
			if loadedCfgErr == nil {
				a.warnIfFailClosedBlocking(loadedCfg)
			}
			return 1
		}
		stopped, state, err := stopCurrentSessionFunc(target.cacheDir, target.launch, *force, *timeout)
		unlock()
		if err != nil {
			fmt.Fprintf(a.stderr, "stop failed")
			if target.label != "" {
				fmt.Fprintf(a.stderr, " for %s", target.label)
			}
			fmt.Fprintf(a.stderr, ": %v\n", err)
			if stopped != nil && stopped.LogPath != "" {
				fmt.Fprintf(a.stderr, "log=%s\n", stopped.LogPath)
			}
			if loadedCfgErr == nil {
				a.warnIfFailClosedBlocking(loadedCfg)
			}
			return 1
		}
		if stopped == nil {
			continue
		}
		stoppedAny = true
		printStopResult(a.stdout, target.label, stopped, state)
	}

	if !stoppedAny {
		fmt.Fprintln(a.stdout, "no current session file found")
	}
	if loadedCfgErr == nil {
		a.warnIfFailClosedBlocking(loadedCfg)
	}
	return 0
}

type awgStartRetryContext struct {
	selectedProfile model.Profile
	eligibleCatalog []model.Profile
	serverName      string
	configProfile   string
}

type preparedStart struct {
	tunAddresses      []string
	systemServers     []string
	profile           model.Profile
	engine            string
	target            string
	xrayTarget        string
	awgTarget         string
	awgRuntime        *awg.RuntimeConfig
	awgRetry          *awgStartRetryContext
	eligibleCatalog   []model.Profile
	sourceRef         string
	sidecars          []session.SidecarOptions
	renderOptions     singbox.RenderOptions
	resolution        subscription.ProfileResolution
	resolutionServer  string
	resolutionAlias   string
	routingFragment   *stack.RoutingFragment
	snapshotFetchedAt *time.Time
}

func (a *App) parseStartOptions(name string, args []string, refreshDefault bool) (startOptions, int, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)

	configPath := fs.String("config", "", "Path to config file")
	serverName := fs.String("server", "", "Configured VLESS server name")
	profileName := fs.String("profile", "", "Configured VLESS profile alias; in legacy flat configs this remains a profile selector")
	profileSelector := fs.String("selector", "", "Subscription profile selector by id, name, endpoint, transport, or substring")
	transport := fs.String("transport", "", "Subscription profile transport: tcp or grpc")
	outputPath := fs.String("output", "", "Override render.output_path")
	refresh := fs.Bool("refresh", refreshDefault, "Fetch subscription before rendering and starting")

	if err := fs.Parse(args); err != nil {
		return startOptions{}, 2, err
	}
	refreshSet := false
	fs.Visit(func(flag *flag.Flag) {
		if flag.Name == "refresh" {
			refreshSet = true
		}
	})
	selectionOptions, err := commandServerProfileSelection(*serverName, *profileName, *profileSelector, fs.Args())
	if err != nil {
		fmt.Fprintf(a.stderr, "%s failed: %v\n", name, err)
		return startOptions{}, 2, err
	}

	return startOptions{
		configPath:      *configPath,
		serverName:      selectionOptions.Server,
		configProfile:   selectionOptions.Profile,
		profileSelector: selectionOptions.Selector,
		transport:       firstNonEmptyLocal(selectionOptions.Transport, *transport),
		outputPath:      *outputPath,
		refresh:         *refresh,
		refreshSet:      refreshSet,
	}, 0, nil
}

func (a *App) prepareStart(cfg config.ProjectConfig, options startOptions) (preparedStart, error) {
	return a.prepareStartContext(context.Background(), cfg, options)
}

func (a *App) prepareStartContext(ctx context.Context, cfg config.ProjectConfig, options startOptions) (preparedStart, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	snapshot, refreshed, err := a.loadStartSnapshot(cfg, effectiveStartRefresh(cfg, options))
	if err != nil {
		return preparedStart{}, err
	}

	policy, err := probeSelectionPolicy(options.configPath, options.serverName, options.configProfile, options.match, options.pick)
	if err != nil {
		return preparedStart{}, err
	}
	if options.match != nil && strings.EqualFold(strings.TrimSpace(options.pick), "probe") && !policy.skipProbe && amneziaShouldSkipTCPProbe(snapshot.Profiles, options.match) {
		policy.skipProbe = true
		policy.skipReason = "AWG/gateway UDP endpoint negotiated on connect"
	}
	resolution, err := resolveProfileWithPolicy(snapshot.Profiles, cfg.DefaultProfileSelector(), cfg.DefaultProfileTransport(), options.match, options.pick, policy)
	if err != nil {
		if cfg.SourceMode() == config.SourceModeAmnezia && options.match != nil && errors.Is(err, subscription.ErrNoMatchingProfiles) {
			return preparedStart{}, amnezia.WrapRefusal(amnezia.CodeRegionUnmatched, "No Amnezia profiles match the configured region", err)
		}
		return preparedStart{}, formatProfileSelectionError(err, snapshot.Profiles, cfg.DefaultProfileSelector(), cfg.DefaultProfileTransport(), options, refreshed)
	}
	selectedProfile := resolution.Profile
	profile := selectedProfile

	var renderOptions singbox.RenderOptions
	if options.renderOptions != nil {
		renderOptions = *options.renderOptions
	} else {
		renderOptions = resolveRenderOptionsCLI(cfg.NetworkMode())
	}
	target := cfg.SingboxConfigPath()
	if options.outputPath != "" {
		target = options.outputPath
	}
	engine := cfg.EngineType()
	sourceRef := amneziaSourceRef(cfg)
	var data []byte
	var xrayData []byte
	var xrayTarget string
	var awgTarget string
	var sidecars []session.SidecarOptions
	var awgCfg *amnezia.AWGConfig
	var reusedAWGRuntime *awg.RuntimeConfig
	var renderedAWGRuntime *awg.RuntimeConfig
	var retryCtxInfo *awgStartRetryContext
	var eligibleCatalog []model.Profile
	if cfg.SourceMode() == config.SourceModeAmnezia && (selectedProfile.Protocol == "amnezia-awg" || amnezia.IsGatewayCatalogProfile(selectedProfile)) {
		isAWGSelected := selectedProfile.Protocol == "amnezia-awg" || amnezia.GatewayServiceProtocol(selectedProfile) == "awg"
		eligibleCatalog = eligibleAWGCatalog(cfg, snapshot.Profiles, selectedProfile, options)
		if !options.disableAWGRetry && isAWGSelected && amnezia.IsGatewayCatalogProfile(selectedProfile) {
			retryCtxInfo = &awgStartRetryContext{
				selectedProfile: selectedProfile,
				eligibleCatalog: eligibleCatalog,
				serverName:      options.serverName,
				configProfile:   options.configProfile,
			}
		}
		if engine != config.EngineXray && isAWGSelected {
			if reusedProfile, reusedCfg, ok := tryReuseActiveAWGRuntime(cfg, selectedProfile, options, eligibleCatalog); ok {
				profile = reusedProfile
				reusedAWGRuntime = reusedCfg
				resolution.Profile = profile
			}
		}
		if reusedAWGRuntime == nil {
			negCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			resolvedProfile, resolvedAWG, negErr := resolveAmneziaRuntimeWithCatalog(negCtx, cfg, selectedProfile, eligibleCatalog, options.serverName, options.configProfile)
			if negErr != nil {
				if isAWGSelected && isLKGEligibleNegotiateError(negErr) {
					if lkgProfile, lkgCfg, ok := tryLoadLastKnownGoodAWGRuntime(cfg, selectedProfile, options, eligibleCatalog, sourceRef); ok {
						profile = lkgProfile
						reusedAWGRuntime = lkgCfg
						negErr = nil
					}
				}
				if negErr != nil {
					return preparedStart{}, negErr
				}
			} else {
				profile = resolvedProfile
				awgCfg = resolvedAWG
			}
			resolution.Profile = profile
		}
	}
	// Construct TunnelIdent AFTER resolving the actual running/negotiated/LKG
	// profile so fail_closed and DSL rules evaluate strictly against the active identity.
	if len(renderOptions.TunnelIdent) == 0 {
		renderOptions.TunnelIdent = buildTunnelIdent(options.serverName, options.configProfile, profile.ID)
	}
	if awgCfg != nil || reusedAWGRuntime != nil {
		if engine == config.EngineXray {
			return preparedStart{}, amnezia.NewRefusal(amnezia.CodeEngineUnavailable, "incompatible engine for amnezia-awg")
		}
		engine = config.EngineAWG
	} else if engine == config.EngineAWG {
		return preparedStart{}, amnezia.NewRefusal(amnezia.CodeEngineUnavailable, "amnezia-awg engine requires an AmneziaWG profile")
	}
	switch engine {
	case config.EngineAWG:
		awgTarget = cfg.AWGConfigPath()
		var runtimeCfg awg.RuntimeConfig
		if reusedAWGRuntime != nil {
			runtimeCfg = *reusedAWGRuntime
		} else {
			var buildErr error
			runtimeCfg, buildErr = buildAWGRuntimeConfig(cfg, awgCfg)
			if buildErr != nil {
				return preparedStart{}, buildErr
			}
		}
		rtCopy := runtimeCfg
		renderedAWGRuntime = &rtCopy
		data, err = singbox.RenderAWGFrontendWithOptions(cfg, profile, renderOptions)
		if err != nil {
			return preparedStart{}, err
		}
		selfExe, exeErr := awgSidecarExecutableFunc()
		if exeErr != nil {
			return preparedStart{}, amnezia.NewRefusal(amnezia.CodeEngineUnavailable, "AmneziaWG sidecar executable unavailable")
		}
		if err := awg.WriteRuntimeConfig(awgTarget, runtimeCfg); err != nil {
			return preparedStart{}, err
		}
		sidecars = []session.SidecarOptions{{Name: "amnezia-awg", Executable: selfExe, Args: []string{"_awg-proxy", "-c", awgTarget}}}
	case config.EngineSingbox:
		data, err = singbox.RenderWithOptions(cfg, profile, renderOptions)
	case config.EngineXray:
		xrayTarget = cfg.XrayConfigPath()
		xrayData, err = xray.Render(cfg, profile)
		if err != nil {
			return preparedStart{}, err
		}
		data, err = singbox.RenderXrayFrontendWithOptions(cfg, profile, renderOptions)
		if err != nil {
			return preparedStart{}, err
		}
		if err := xray.Write(xrayTarget, xrayData); err != nil {
			return preparedStart{}, err
		}
		sidecars = []session.SidecarOptions{
			{
				Name:       "xray",
				Executable: cfg.XrayExecutable(),
				Args:       []string{"run", "-c", xrayTarget},
			},
		}
	default:
		err = fmt.Errorf("unsupported engine %q", engine)
	}
	if err != nil {
		return preparedStart{}, err
	}
	var tunAddresses []string
	if options.routingFragment != nil {
		data, tunAddresses, err = applyCoordinatedRouting(data, *options.routingFragment)
		if err != nil {
			return preparedStart{}, err
		}
	}
	if err := singbox.Write(target, data); err != nil {
		return preparedStart{}, err
	}

	prepared := preparedStart{
		tunAddresses:     tunAddresses,
		profile:          profile,
		engine:           engine,
		target:           target,
		xrayTarget:       xrayTarget,
		awgTarget:        awgTarget,
		awgRuntime:       renderedAWGRuntime,
		awgRetry:         retryCtxInfo,
		eligibleCatalog:  eligibleCatalog,
		sourceRef:        sourceRef,
		sidecars:         sidecars,
		renderOptions:    renderOptions,
		resolution:       resolution,
		resolutionServer: options.serverName,
		resolutionAlias:  options.configProfile,
		routingFragment:  options.routingFragment,
	}
	if resolution.Matched && !snapshot.FetchedAt.IsZero() {
		fetchedAt := snapshot.FetchedAt
		prepared.snapshotFetchedAt = &fetchedAt
	}
	return prepared, nil
}

func (options startOptions) withEffectiveSelection(selection config.EffectiveSelection) startOptions {
	if strings.TrimSpace(options.serverName) == "" {
		options.serverName = selection.Server
	}
	if strings.TrimSpace(options.configProfile) == "" {
		options.configProfile = selection.Profile
	}
	if strings.TrimSpace(options.profileSelector) == "" {
		options.profileSelector = selection.Selector
	}
	if strings.TrimSpace(options.transport) == "" {
		options.transport = selection.Transport
	}
	if options.match == nil {
		options.match = selection.Match
	}
	if strings.TrimSpace(options.pick) == "" {
		options.pick = selection.Pick
	}
	return options
}

func subscriptionMatch(match *config.ProfileMatch) *subscription.ProfileMatch {
	if match == nil {
		return nil
	}
	return &subscription.ProfileMatch{
		Country:     match.Country,
		NamePattern: match.NamePattern,
		Exclude:     append([]string(nil), match.Exclude...),
		Transport:   match.Transport,
	}
}

type profileSelectionPolicy struct {
	skipProbe  bool
	stickyID   string
	skipReason string
}

func resolveProfileWithPolicy(profiles []model.Profile, selector, transport string, match *config.ProfileMatch, pick string, policy profileSelectionPolicy) (subscription.ProfileResolution, error) {
	return subscription.ResolveProfileWithOptions(profiles, subscription.SelectOptions{
		Selector:   selector,
		Transport:  transport,
		Match:      subscriptionMatch(match),
		Pick:       pick,
		SkipProbe:  policy.skipProbe,
		StickyID:   policy.stickyID,
		SkipReason: policy.skipReason,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return profileProbeDialContext(ctx, network, address)
		},
	})
}

func probeSelectionPolicy(configPath, serverName, alias string, match *config.ProfileMatch, pick string) (profileSelectionPolicy, error) {
	if match == nil || !strings.EqualFold(strings.TrimSpace(pick), "probe") {
		return profileSelectionPolicy{}, nil
	}
	targets, err := sessionTargetsForConfig(configPath, "")
	if err != nil {
		return profileSelectionPolicy{}, err
	}

	policy := profileSelectionPolicy{}
	for _, target := range targets {
		current, _, alive, err := currentSessionStateForSelection(target.cacheDir, target.launch)
		if err != nil {
			return profileSelectionPolicy{}, fmt.Errorf("inspect running vless-tun session in %s: %w", target.cacheDir, err)
		}
		if !alive {
			continue
		}
		policy.skipProbe = true
		policy.skipReason = "probe skipped while a tunnel is up"
		if current != nil && current.ResolvedServer == serverName && current.ResolvedAlias == alias {
			policy.stickyID = current.ResolvedProfileID
		}
	}
	return policy, nil
}

func printProfileResolution(out io.Writer, prepared preparedStart) {
	if !prepared.resolution.Matched {
		return
	}
	fmt.Fprintf(out, "resolved: %s/%s -> %s (%s) via %s\n", prepared.resolutionServer, prepared.resolutionAlias, prepared.profile.DisplayName(), prepared.profile.ID, prepared.resolution.Reason)
}

func (prepared preparedStart) resolvedName() string {
	if !prepared.resolution.Matched {
		return ""
	}
	return prepared.profile.DisplayName()
}

func (prepared preparedStart) resolvedServer() string {
	if !prepared.resolution.Matched {
		return ""
	}
	return prepared.resolutionServer
}

func (prepared preparedStart) resolvedAlias() string {
	if !prepared.resolution.Matched {
		return ""
	}
	return prepared.resolutionAlias
}

func (prepared preparedStart) resolvedID() string {
	if !prepared.resolution.Matched {
		return ""
	}
	return prepared.profile.ID
}

func formatProfileSelectionError(cause error, profiles []model.Profile, selector string, transport string, options startOptions, refreshed bool) error {
	var builder strings.Builder
	sourceLabel := "cached"
	if refreshed {
		sourceLabel = "refreshed"
	}
	serverName := strings.TrimSpace(options.serverName)
	configProfile := strings.TrimSpace(options.configProfile)
	if serverName != "" && configProfile != "" {
		fmt.Fprintf(&builder, "configured profile %q for server %q did not match any %s subscription profile", configProfile, serverName, sourceLabel)
	} else if serverName != "" {
		fmt.Fprintf(&builder, "configured server %q did not match any %s subscription profile", serverName, sourceLabel)
	} else {
		fmt.Fprintf(&builder, "profile selection did not match any %s subscription profile", sourceLabel)
	}
	trimmedSelector := strings.TrimSpace(selector)
	if trimmedSelector != "" {
		fmt.Fprintf(&builder, "\nselector: %s", trimmedSelector)
	}
	trimmedTransport := strings.TrimSpace(transport)
	if trimmedTransport != "" {
		fmt.Fprintf(&builder, "\ntransport: %s", trimmedTransport)
	}
	if options.match != nil {
		if encoded, err := json.Marshal(options.match); err == nil {
			fmt.Fprintf(&builder, "\nmatch: %s", encoded)
		}
		fmt.Fprintf(&builder, "\npick: %s", firstNonEmptyLocal(options.pick, "only"))
	}
	if cause != nil {
		fmt.Fprintf(&builder, "\nreason: %v", cause)
	}
	if len(profiles) > 0 {
		builder.WriteString("\n\navailable profiles:")
		for idx, profile := range profiles {
			if idx >= 20 {
				fmt.Fprintf(&builder, "\n- ... %d more", len(profiles)-idx)
				break
			}
			fmt.Fprintf(&builder, "\n- %s", formatProfile(profile))
		}
	}
	if serverName != "" && configProfile != "" {
		if options.match != nil {
			fmt.Fprintf(&builder, "\n\nupdate config: servers.%s.profiles.%s.match or servers.%s.profiles.%s.pick", serverName, configProfile, serverName, configProfile)
		} else {
			fmt.Fprintf(&builder, "\n\nupdate config: servers.%s.profiles.%s.transport = \"tcp\" or \"grpc\", and add selector when transport is ambiguous", serverName, configProfile)
			fmt.Fprintf(&builder, "\nor update config: servers.%s.profiles.%s.selector = \"<id, name, endpoint, transport, or substring from available profiles>\"", serverName, configProfile)
		}
	} else {
		builder.WriteString("\n\nupdate the selected profile selector or transport in config")
	}
	if serverName != "" {
		fmt.Fprintf(&builder, "\nor run: vless-tun list %s", serverName)
	} else {
		builder.WriteString("\nor run: vless-tun list")
	}
	return errors.New(builder.String())
}

func effectiveStartRefresh(cfg config.ProjectConfig, options startOptions) bool {
	if options.refreshSet {
		return options.refresh
	}
	if cfg.SourceMode() == config.SourceModeAmnezia && strings.TrimSpace(cfg.CacheDir) != "" {
		if snap, err := subscription.LoadCache(cfg.CacheDir); err == nil && len(snap.Profiles) > 0 {
			return false
		}
	}
	return true
}

// stopFailedReplacement decides whether the previous session may start again after the
// replacement start failed, and stops what that start left when it can do so safely. It returns
// nil only when nothing of the replacement can still run:
//   - the start error carries session.ErrNothingStarted; or
//   - the start returned its session, and that session's main process and sidecars are confirmed
//     gone, at once or after stopping them through the replacement's own record or its own handle.
//
// A start that returned no session without that marker (for example a lost helper reply after
// the helper may have started sing-box) has an unknown outcome and blocks the restore. A current
// record of another session is never stopped or overwritten. When the replacement cannot be
// stopped here, it is recorded only if no record exists, so `vless-tun stop` can stop it later.
func stopFailedReplacement(cacheDir string, launch config.PrivilegedLaunchConfig, replacement session.CurrentSession, startErr error, timeout time.Duration) error {
	if replacement.ID == "" && replacement.PID == 0 && len(replacement.Sidecars) == 0 {
		if errors.Is(startErr, session.ErrNothingStarted) {
			return nil
		}
		return errors.New("the failed start returned no session, so whether it left a process running is unknown; check `vless-tun status` and `vpn-core status`")
	}
	if stopped, err := sessionStoppedFunc(replacement); err == nil && stopped {
		return nil
	}
	record, err := loadCurrentFunc(cacheDir)
	recorded := err == nil && session.SameSession(record, replacement)
	switch {
	case recorded:
		_, _, err = stopCurrentIfFunc(cacheDir, replacement, launch, true, timeout)
	case err == nil:
		return fmt.Errorf("replacement session %s (pid %d) may still be running, and the current record belongs to another session (%s, pid %d), which is left alone", replacement.ID, replacement.PID, record.ID, record.PID)
	case errors.Is(err, os.ErrNotExist):
		err = stopReturnedFunc(replacement)
	}
	if err != nil {
		if recorded {
			return fmt.Errorf("replacement session %s (pid %d) may still be running and could not be stopped (%v); it is recorded, stop it with `vless-tun stop`", replacement.ID, replacement.PID, err)
		}
		if saveErr := saveCurrentIfAbsentFunc(cacheDir, replacement); saveErr == nil {
			return fmt.Errorf("replacement session %s (pid %d) may still be running and could not be stopped (%v); it is now recorded, stop it with `vless-tun stop`", replacement.ID, replacement.PID, err)
		}
		return fmt.Errorf("replacement session %s (pid %d) may still be running and could not be stopped (%v)", replacement.ID, replacement.PID, err)
	}
	stopped, err := sessionStoppedFunc(replacement)
	if err != nil {
		return fmt.Errorf("replacement session %s (pid %d) was stopped, but whether it and its sidecars are gone is unknown: %w", replacement.ID, replacement.PID, err)
	}
	if !stopped {
		return fmt.Errorf("replacement session %s (pid %d) or one of its sidecars is still running after the stop", replacement.ID, replacement.PID)
	}
	return nil
}

func stopCurrentSession(cacheDir string, launch config.PrivilegedLaunchConfig, force bool, timeout time.Duration) (*session.CurrentSession, string, error) {
	stopped, state, err := session.Stop(cacheDir, launch, force, timeout)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "none", nil
	}
	if err != nil {
		return &stopped, state, err
	}
	return &stopped, state, nil
}

func cleanupStaleCurrentSession(cacheDir string, launch config.PrivilegedLaunchConfig) error {
	_, _, err := stopCurrentSessionFunc(cacheDir, launch, true, 1500*time.Millisecond)
	return err
}

func stopConfiguredSessions(configPath string, force bool, timeout time.Duration) ([]stopSessionResult, error) {
	targets, err := sessionTargetsForConfig(configPath, "")
	if err != nil {
		return nil, err
	}

	results := make([]stopSessionResult, 0, len(targets))
	for _, target := range targets {
		stopped, state, err := stopCurrentSessionFunc(target.cacheDir, target.launch, force, timeout)
		if stopped != nil {
			results = append(results, stopSessionResult{
				target:  target,
				stopped: stopped,
				state:   state,
			})
		}
		if err != nil {
			label := target.label
			if label == "" {
				return results, err
			}
			return results, fmt.Errorf("%s: %w", label, err)
		}
	}
	return results, nil
}

func sessionTargetsForConfig(configPath, serverName string) ([]sessionTarget, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return nil, err
	}
	launch := cfg.LaunchOrDefault()
	if len(cfg.Servers) == 0 {
		if strings.TrimSpace(serverName) != "" {
			return nil, errors.New("server selection requires a config with servers")
		}
		effective, _, err := cfg.Effective(config.SelectionOptions{})
		if err != nil {
			return nil, err
		}
		return []sessionTarget{{
			cacheDir: effective.CacheDir,
			launch:   launch,
		}}, nil
	}

	if strings.TrimSpace(serverName) != "" {
		server, ok := cfg.Servers[strings.TrimSpace(serverName)]
		if !ok {
			return nil, errors.New("selected server " + strings.TrimSpace(serverName) + " is not configured")
		}
		cacheDir := firstNonEmptyLocal(server.CacheDir, cfg.CacheDir)
		if cacheDir == "" {
			return nil, errors.New("selected server " + strings.TrimSpace(serverName) + " has no cache_dir")
		}
		return []sessionTarget{{
			label:    strings.TrimSpace(serverName),
			cacheDir: cacheDir,
			launch:   launch,
		}}, nil
	}

	targets := make([]sessionTarget, 0, len(cfg.Servers))
	seen := map[string]struct{}{}
	for name, server := range cfg.Servers {
		if isOpenConnectServerCLI(server) {
			continue
		}
		cacheDir := firstNonEmptyLocal(server.CacheDir, cfg.CacheDir)
		if cacheDir == "" {
			continue
		}
		if _, ok := seen[cacheDir]; ok {
			continue
		}
		seen[cacheDir] = struct{}{}
		targets = append(targets, sessionTarget{
			label:    name,
			cacheDir: cacheDir,
			launch:   launch,
		})
	}
	if len(targets) == 0 && len(cfg.Servers) == 0 {
		return nil, errors.New("no vless session cache directories are configured")
	}
	return targets, nil
}

func stopTargetsForConfig(configPath, serverName string) ([]sessionTarget, error) {
	return sessionTargetsForConfig(configPath, serverName)
}

func firstNonEmptyLocal(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func printStopResult(out io.Writer, label string, stopped *session.CurrentSession, state string) {
	if label != "" {
		fmt.Fprintf(out, "server: %s\n", label)
	}
	switch state {
	case "stopped", "killed":
		fmt.Fprintf(out, "%s vless-tun session %s (pid=%d)\n", state, stopped.ID, stopped.PID)
	case "stale":
		fmt.Fprintf(out, "cleared stale session %s (pid=%d)\n", stopped.ID, stopped.PID)
	default:
		fmt.Fprintf(out, "stop result=%s for session %s (pid=%d)\n", state, stopped.ID, stopped.PID)
	}
	if stopped.LogPath != "" {
		fmt.Fprintf(out, "log=%s\n", stopped.LogPath)
	}
}

func printSidecarStarts(out io.Writer, sidecars []session.SidecarSession) {
	for _, sidecar := range sidecars {
		fmt.Fprintf(out, "sidecar=%s pid=%d", sidecar.Name, sidecar.PID)
		if sidecar.LogPath != "" {
			fmt.Fprintf(out, " log=%s", sidecar.LogPath)
		}
		fmt.Fprintln(out)
	}
}

func systemDNSServers(cfg config.ProjectConfig) []string {
	values := []string{cfg.ProxyResolver().Address}
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func overlayDNSDomains(options singbox.RenderOptions) []string {
	if options.OverlayDNS == nil {
		return nil
	}
	return append([]string(nil), options.OverlayDNS.Domains...)
}

// tryReuseActiveAWGRuntime returns the currently active session's validated
// AWG RuntimeConfig during fragment-only reconciliation so route/DNS updates
// never call NegotiateConfig() to mint a new keypair or switch server ports.
// When the active session is running an alternate sibling profile (e.g.
// amnezia-us-east while alias default resolved to amnezia-us-west), it
// resolves the active ID against eligibleCatalog so exclusions are honored
// and the active profile's real identity is carried through rendering/recovery.
func tryReuseActiveAWGRuntime(cfg config.ProjectConfig, profile model.Profile, options startOptions, eligibleCatalog []model.Profile) (model.Profile, *awg.RuntimeConfig, bool) {
	if !options.reuseActiveAWG {
		return model.Profile{}, nil, false
	}
	current, _, alive, err := currentSessionStateForSelection(cfg.CacheDir, cfg.LaunchOrDefault())
	if err != nil || !alive || current == nil || current.Engine != config.EngineAWG {
		return model.Profile{}, nil, false
	}
	curServer := strings.TrimSpace(current.ResolvedServer)
	curAlias := strings.TrimSpace(current.ResolvedAlias)
	curProfileID := strings.TrimSpace(current.ProfileID)
	if curServer == "" && curProfileID == "" {
		return model.Profile{}, nil, false
	}
	if srv := strings.TrimSpace(options.serverName); srv != "" && curServer != "" && curServer != srv {
		return model.Profile{}, nil, false
	}
	if alias := strings.TrimSpace(options.configProfile); alias != "" && curAlias != "" && curAlias != alias {
		return model.Profile{}, nil, false
	}
	if curProfileID != "" && curProfileID != strings.TrimSpace(profile.ID) {
		if len(eligibleCatalog) > 0 {
			matched, ok := findProfileByID(eligibleCatalog, curProfileID)
			if !ok {
				// Active profile is no longer admitted by current matcher/exclusions.
				return model.Profile{}, nil, false
			}
			profile = matched
		} else {
			sameAliasCountry := strings.TrimSpace(options.configProfile) != "" &&
				curAlias == strings.TrimSpace(options.configProfile) &&
				sameAmneziaProfileCountry(curProfileID, profile.CountryCode)
			if !sameAliasCountry {
				return model.Profile{}, nil, false
			}
			profile.ID = curProfileID
			if strings.TrimSpace(current.ProfileName) != "" {
				profile.Name = strings.TrimSpace(current.ProfileName)
			}
			if code, ok := strings.CutPrefix(strings.ToLower(curProfileID), "amnezia-"); ok && code != "" {
				q := make(map[string]string, len(profile.Query)+1)
				for k, v := range profile.Query {
					q[k] = v
				}
				q["amnezia_server_country_code"] = code
				profile.Query = q
			}
		}
	}
	for _, sc := range current.Sidecars {
		if sc.PID > 0 {
			if scAlive, perr := session.ProcessAlive(sc.PID); perr == nil && !scAlive {
				return model.Profile{}, nil, false
			}
		}
	}
	awgPath := cfg.AWGConfigPath()
	runtimeCfg, err := awg.ReadPrivateRuntimeConfig(awgPath)
	if err != nil {
		return model.Profile{}, nil, false
	}
	if curEP := strings.TrimSpace(current.ProfileEndpoint); curEP != "" && curEP != strings.TrimSpace(runtimeCfg.Endpoint) {
		// Reject mutable awg.json overwritten by an unrelated render.
		return model.Profile{}, nil, false
	}
	if cfg.CacheDir != "" && awg.IsEndpointOnCooldown(cfg.CacheDir, runtimeCfg.Endpoint, watchdogNowFunc()) {
		return model.Profile{}, nil, false
	}
	runtimeCfg.Listen = net.JoinHostPort(cfg.AWGSocksListen(), strconv.Itoa(cfg.AWGSocksPort()))
	if err := awg.ValidateRuntimeConfig(runtimeCfg); err != nil {
		return model.Profile{}, nil, false
	}
	epHost, epPortStr, err := net.SplitHostPort(runtimeCfg.Endpoint)
	if err != nil || strings.TrimSpace(epHost) == "" {
		return model.Profile{}, nil, false
	}
	epPort, err := strconv.Atoi(epPortStr)
	if err != nil || epPort < 1 || epPort > 65535 {
		return model.Profile{}, nil, false
	}
	profile.Host = epHost
	profile.Port = epPort
	profile.Protocol = "amnezia-awg"
	profile.Network = "udp"
	if profile.Name == "" && strings.TrimSpace(current.ProfileName) != "" {
		profile.Name = strings.TrimSpace(current.ProfileName)
	}
	return profile, &runtimeCfg, true
}

func startupReadinessHostsForConfig(cfg config.ProjectConfig, activeTunnels []string) []string {
	candidates := append(criticalDNSProbeHosts(cfg, 4, false), "cloudflare.com", "example.com")
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, 2)
	for _, host := range candidates {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		eval, err := cfg.EvalHost(host, nil, activeTunnels)
		if err != nil {
			continue
		}
		if eval.DNSServer == "dns-proxy" && eval.Action != config.RoutingActionReject && eval.Action != "block" {
			out = append(out, host)
			if len(out) >= 2 {
				break
			}
		}
	}
	return out
}

func sidecarSocksAddr(cfg config.ProjectConfig, engine string) string {
	switch engine {
	case config.EngineAWG:
		return net.JoinHostPort(cfg.AWGSocksListen(), strconv.Itoa(cfg.AWGSocksPort()))
	case config.EngineXray:
		return net.JoinHostPort(cfg.XraySocksListen(), strconv.Itoa(cfg.XraySocksPort()))
	default:
		return ""
	}
}

// proxyDNSProbeTarget returns the effective upstream IP:port that sing-box
// dials over outbound "proxy" for dns-proxy, mirroring singbox/render.go.
func proxyDNSProbeTarget(cfg config.ProjectConfig, engine string) string {
	pr := cfg.ProxyResolver()
	addr := strings.TrimSpace(pr.Address)
	if addr == "" {
		return ""
	}
	proxyType := strings.ToLower(strings.TrimSpace(pr.Type))
	if engine == config.EngineAWG && proxyType == "" && (addr == "1.1.1.1" || addr == "8.8.8.8") {
		addr = "8.8.4.4"
	}
	port := pr.Port
	switch proxyType {
	case "udp":
		// UDP-only DNS upstream cannot be verified with a SOCKS5 TCP CONNECT probe.
		return ""
	case "tcp":
		if port <= 0 {
			port = 53
		}
	case "tls":
		if port <= 0 {
			port = 853
		}
	default:
		if engine == config.EngineAWG {
			port = 53
		} else if port <= 0 {
			port = 853
		}
	}
	return net.JoinHostPort(addr, strconv.Itoa(port))
}

func startupProxyProbeSpec(cfg config.ProjectConfig, engine string) (string, string) {
	socksAddr := sidecarSocksAddr(cfg, engine)
	if socksAddr == "" {
		return "", ""
	}
	return socksAddr, proxyDNSProbeTarget(cfg, engine)
}

// startPrepared is shared by legacy start and the unified provider adapter.
func (a *App) startPrepared(cfg config.ProjectConfig, prepared preparedStart) (session.CurrentSession, error) {
	return a.startPreparedContext(context.Background(), cfg, prepared)
}

func (a *App) startPreparedContext(ctx context.Context, cfg config.ProjectConfig, prepared preparedStart) (session.CurrentSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addresses := cfg.TunAddresses()
	if len(prepared.tunAddresses) > 0 {
		addresses = prepared.tunAddresses
	}
	servers := systemDNSServers(cfg)
	if len(prepared.systemServers) > 0 {
		servers = prepared.systemServers
	}

	a.applyFailClosedBeforeStart(cfg)
	proxyProbeAddr, proxyProbeTarget := startupProxyProbeSpec(cfg, prepared.engine)
	startOpts := session.StartOptions{
		Mode:                  cfg.NetworkMode(),
		Engine:                prepared.engine,
		BypassSuffixes:        cfg.BypassSuffixes(),
		InterfaceName:         cfg.TunInterfaceName(),
		TunAddresses:          addresses,
		OverlayDNSActive:      prepared.renderOptions.OverlayDNS != nil,
		OverlayDNSDomains:     overlayDNSDomains(prepared.renderOptions),
		SystemDNSServers:      servers,
		ReadinessHosts:        startupReadinessHostsForConfig(cfg, prepared.renderOptions.TunnelIdent),
		ProxyProbeAddr:        proxyProbeAddr,
		ProxyProbeTarget:      proxyProbeTarget,
		FlushWebKitNetworking: cfg.FlushWebKitNetworking(),
		PrivilegedLaunch:      cfg.LaunchOrDefault(),
		Sidecars:              prepared.sidecars,
		LogMaxLines:           cfg.LogMaxLines(),
		ResolvedServer:        prepared.resolvedServer(),
		ResolvedAlias:         prepared.resolvedAlias(),
		ResolvedName:          prepared.resolvedName(),
		ResolvedID:            prepared.resolvedID(),
		ResolutionReason:      prepared.resolution.Reason,
		SnapshotFetchedAt:     prepared.snapshotFetchedAt,
	}
	started, err := startSessionFunc(cfg.CacheDir, prepared.target, prepared.profile, startOpts)
	if err == nil {
		if prepared.engine == config.EngineAWG {
			now := watchdogNowFunc()
			if activeEP := preparedAWGEndpoint(prepared); activeEP != "" {
				_ = awg.ClearEndpointCooldown(cfg.CacheDir, activeEP, now)
			}
			if srvCode := amnezia.GatewayServerCountryCode(prepared.profile); srvCode != "" {
				_ = awg.ClearServerCooldown(cfg.CacheDir, srvCode, now)
			}
			saveAWGLastKnownGood(cfg, prepared)
		}
		return started, nil
	}
	if prepared.engine == config.EngineAWG {
		now := watchdogNowFunc()
		failedEP := preparedAWGEndpoint(prepared)
		failedServerCode := amnezia.GatewayServerCountryCode(prepared.profile)
		scope := awgCooldownScope(prepared)
		uplinkUp := watchdogHasPhysicalUplinkFunc == nil || watchdogHasPhysicalUplinkFunc()
		reasonCode := ""
		if !errors.Is(err, session.ErrNothingStarted) && uplinkUp {
			reasonCode = classifyAWGEndpointFailure(err)
		}
		// Only recover after confirming the failed launch is completely torn down.
		cleanupErr := stopFailedReplacement(cfg.CacheDir, cfg.LaunchOrDefault(), started, err, 5*time.Second)
		if cleanupErr != nil {
			// Do not poison/revoke/retry when session teardown or launch outcome is unknown.
			return started, err
		}
		if reasonCode == "" {
			// Local launch failure, helper refusal, or offline uplink: never
			// poison remote cooldowns, revoke, launch LKG, or negotiate retries.
			return started, err
		}
		if failedEP != "" {
			_ = awg.MarkEndpointDead(cfg.CacheDir, failedEP, scope, reasonCode, awg.DefaultDeadEndpointCooldown, now)
		}
		if failedServerCode != "" {
			_ = awg.MarkServerDead(cfg.CacheDir, failedServerCode, scope, reasonCode, awg.DefaultDeadEndpointCooldown, now)
		}

		attemptsUsed := 1
		lastStarted, lastErr := started, err
		if attemptsUsed < maxAWGStartAttempts && ctx.Err() == nil {
			lkgRes := a.tryStartLastKnownGoodAWG(ctx, cfg, prepared, startOpts, failedEP, failedServerCode, scope, now)
			if lkgRes.tried {
				attemptsUsed++
				if lkgRes.err == nil {
					return lkgRes.started, nil
				}
				lastStarted, lastErr = lkgRes.started, lkgRes.err
				if lkgRes.stopFurtherRetries {
					return lastStarted, lastErr
				}
			}
		}
		// Bounded automatic start-time retry (strictly <= 3 total startSessionFunc
		// attempts including initial + LKG) when a negotiated gateway AWG endpoint
		// fails remote handshake/readiness with physical uplink up.
		if prepared.awgRetry != nil && attemptsUsed < maxAWGStartAttempts && ctx.Err() == nil {
			if failedServerCode != "" {
				revokeAWGServerConfigBestEffort(ctx, cfg, prepared.awgRetry.serverName, prepared.awgRetry.configProfile, prepared.profile.ID, failedServerCode, failedEP, now)
			}
			retryStarted, retryErr, retryOK := a.tryRetryGatewayAWGStart(ctx, cfg, prepared, startOpts, attemptsUsed, scope)
			if retryOK {
				return retryStarted, nil
			}
			if retryErr != nil {
				return retryStarted, retryErr
			}
		}
		return lastStarted, lastErr
	}
	return started, err
}

const maxAWGStartAttempts = 3

type awgLKGStartResult struct {
	started            session.CurrentSession
	err                error
	tried              bool
	stopFurtherRetries bool
}

func (a *App) tryRetryGatewayAWGStart(ctx context.Context, cfg config.ProjectConfig, prepared preparedStart, startOpts session.StartOptions, attemptsUsed int, scope string) (session.CurrentSession, error, bool) {
	retry := prepared.awgRetry
	if retry == nil || strings.TrimSpace(prepared.awgTarget) == "" || strings.TrimSpace(prepared.target) == "" {
		return session.CurrentSession{}, nil, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return session.CurrentSession{}, nil, false
	}
	snaps, snapErr := snapshotFiles(prepared.awgTarget, prepared.target)
	if snapErr != nil {
		return session.CurrentSession{}, snapErr, false
	}
	var lastStarted session.CurrentSession
	var lastErr error
	for attempt := attemptsUsed + 1; attempt <= maxAWGStartAttempts; attempt++ {
		if ctx.Err() != nil {
			break
		}
		negCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		retryProfile, retryAWGCfg, negErr := resolveAmneziaRuntimeWithCatalog(negCtx, cfg, retry.selectedProfile, retry.eligibleCatalog, retry.serverName, retry.configProfile)
		cancel()
		if negErr != nil || retryAWGCfg == nil {
			break
		}
		runtimeCfg, buildErr := buildAWGRuntimeConfig(cfg, retryAWGCfg)
		if buildErr != nil {
			break
		}
		retryRenderOptions := prepared.renderOptions
		retryRenderOptions.TunnelIdent = buildTunnelIdent(retry.serverName, retry.configProfile, retryProfile.ID)
		retryStartOpts := startOpts
		retryStartOpts.ReadinessHosts = startupReadinessHostsForConfig(cfg, retryRenderOptions.TunnelIdent)
		if prepared.resolution.Matched {
			retryStartOpts.ResolvedID = retryProfile.ID
			retryStartOpts.ResolvedName = retryProfile.DisplayName()
		}
		data, renderErr := singbox.RenderAWGFrontendWithOptions(cfg, retryProfile, retryRenderOptions)
		if renderErr != nil {
			break
		}
		if prepared.routingFragment != nil {
			var tunAddrs []string
			data, tunAddrs, renderErr = applyCoordinatedRouting(data, *prepared.routingFragment)
			if renderErr != nil {
				break
			}
			if len(tunAddrs) > 0 {
				retryStartOpts.TunAddresses = tunAddrs
			}
		}
		if writeErr := awg.WriteRuntimeConfig(prepared.awgTarget, runtimeCfg); writeErr != nil {
			restoreErr := restoreFiles(snaps)
			return lastStarted, errors.Join(lastErr, fmt.Errorf("write retry AWG config %s: %w", prepared.awgTarget, writeErr), restoreErr), false
		}
		if writeErr := singbox.Write(prepared.target, data); writeErr != nil {
			restoreErr := restoreFiles(snaps)
			return lastStarted, errors.Join(lastErr, fmt.Errorf("write retry sing-box config %s: %w", prepared.target, writeErr), restoreErr), false
		}
		retryEP := strings.TrimSpace(runtimeCfg.Endpoint)
		retryServerCode := amnezia.GatewayServerCountryCode(retryProfile)
		if a != nil && a.stderr != nil {
			fmt.Fprintf(a.stderr, "awg_start_retry attempt=%d/%d profile=%s endpoint=%s\n", attempt, maxAWGStartAttempts, retryProfile.ID, retryEP)
		}
		started, err := startSessionFunc(cfg.CacheDir, prepared.target, retryProfile, retryStartOpts)
		if err == nil {
			okNow := watchdogNowFunc()
			if retryEP != "" {
				_ = awg.ClearEndpointCooldown(cfg.CacheDir, retryEP, okNow)
			}
			if retryServerCode != "" {
				_ = awg.ClearServerCooldown(cfg.CacheDir, retryServerCode, okNow)
			}
			rtCopy := runtimeCfg
			okPrep := prepared
			okPrep.profile = retryProfile
			okPrep.awgRuntime = &rtCopy
			saveAWGLastKnownGood(cfg, okPrep)
			return started, nil, true
		}
		lastStarted, lastErr = started, err
		// Confirm teardown FIRST before revoking, restoring files, or retrying.
		if cleanErr := stopFailedReplacement(cfg.CacheDir, cfg.LaunchOrDefault(), started, err, 5*time.Second); cleanErr != nil {
			return started, errors.Join(err, cleanErr), false
		}
		failNow := watchdogNowFunc()
		uplinkUp := watchdogHasPhysicalUplinkFunc == nil || watchdogHasPhysicalUplinkFunc()
		rc := ""
		if !errors.Is(err, session.ErrNothingStarted) && uplinkUp {
			rc = classifyAWGEndpointFailure(err)
		}
		if rc == "" {
			// Local error, ErrNothingStarted, or dropped uplink: stop immediately
			// without poisoning cooldowns or triggering another remote negotiation.
			break
		}
		if retryEP != "" {
			_ = awg.MarkEndpointDead(cfg.CacheDir, retryEP, scope, rc, awg.DefaultDeadEndpointCooldown, failNow)
		}
		if retryServerCode != "" {
			_ = awg.MarkServerDead(cfg.CacheDir, retryServerCode, scope, rc, awg.DefaultDeadEndpointCooldown, failNow)
			revokeAWGServerConfigBestEffort(ctx, cfg, retry.serverName, retry.configProfile, retryProfile.ID, retryServerCode, retryEP, failNow)
		}
	}
	if restoreErr := restoreFiles(snaps); restoreErr != nil {
		return lastStarted, errors.Join(lastErr, fmt.Errorf("restore AWG artifacts after retry failure: %w", restoreErr)), false
	}
	return lastStarted, lastErr, false
}

func findProfileByID(profiles []model.Profile, id string) (model.Profile, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return model.Profile{}, false
	}
	for _, p := range profiles {
		if p.ID == id {
			return p, true
		}
	}
	return model.Profile{}, false
}

func configuredAliasMatch(cfg config.ProjectConfig, serverName, aliasName string) *config.ProfileMatch {
	srv, ok := cfg.Servers[strings.TrimSpace(serverName)]
	if !ok {
		return nil
	}
	prof, ok := srv.Profiles[strings.TrimSpace(aliasName)]
	if !ok || prof.Match == nil {
		return nil
	}
	return prof.Match
}

func buildTunnelIdent(serverName, configProfile, profileID string) []string {
	var idents []string
	if srv := strings.TrimSpace(serverName); srv != "" {
		if prof := strings.TrimSpace(configProfile); prof != "" {
			idents = append(idents, srv+"/"+prof)
		}
		idents = append(idents, srv)
	}
	if pid := strings.TrimSpace(profileID); pid != "" {
		idents = append(idents, pid)
	}
	return idents
}

// eligibleAWGCatalog constrains alternate gateway negotiation and LKG/reuse
// eligibility to profiles admitted by the active matcher. When options.match is
// nil (explicit single-server selector such as selector: "amnezia-us-west"),
// same-country gateway AWG siblings (e.g. amnezia-us-east) are included behind
// selected while still honoring any configured alias match/exclude policy.
func eligibleAWGCatalog(cfg config.ProjectConfig, catalog []model.Profile, selected model.Profile, options startOptions) []model.Profile {
	if options.match == nil {
		if !amnezia.IsGatewayCatalogProfile(selected) || amnezia.GatewayServiceProtocol(selected) != "awg" {
			return []model.Profile{selected}
		}
		siblings := sameCountryAWGCandidates(selected, catalog)
		aliasMatch := configuredAliasMatch(cfg, options.serverName, options.configProfile)
		if aliasMatch == nil {
			return siblings
		}
		var filter *subscription.ProfileMatch
		if aliasMatch.Country == "" || strings.EqualFold(strings.TrimSpace(aliasMatch.Country), strings.TrimSpace(selected.CountryCode)) {
			filter = subscriptionMatch(aliasMatch)
		} else if len(aliasMatch.Exclude) > 0 {
			filter = &subscription.ProfileMatch{Exclude: append([]string(nil), aliasMatch.Exclude...)}
		}
		if filter == nil {
			return siblings
		}
		out := []model.Profile{selected}
		for _, p := range siblings[1:] {
			if _, err := subscription.ResolveProfileWithOptions([]model.Profile{p}, subscription.SelectOptions{
				Match: filter,
				Pick:  "first",
			}); err != nil {
				continue
			}
			out = append(out, p)
		}
		return out
	}
	match := subscriptionMatch(options.match)
	out := []model.Profile{selected}
	seen := map[string]bool{selected.ID: true}
	for _, p := range catalog {
		if seen[p.ID] {
			continue
		}
		if _, err := subscription.ResolveProfileWithOptions([]model.Profile{p}, subscription.SelectOptions{
			Match: match,
			Pick:  "first",
		}); err != nil {
			continue
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	return out
}

func isLKGEligibleNegotiateError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return amnezia.IsRefusalCode(err, amnezia.CodeGatewayError)
}

// classifyAWGEndpointFailure returns a bounded reason code ONLY for classified
// remote-peer handshake or proxy dataplane readiness failures. Local launch,
// permission, binary, helper refusal, scutil DNS handoff, process exit, or
// filesystem failures return "" so a healthy remote endpoint is never poisoned
// or revoked.
func classifyAWGEndpointFailure(err error) string {
	if err == nil {
		return ""
	}
	var srErr *session.StartupReadinessError
	if errors.As(err, &srErr) {
		switch srErr.Cause {
		case session.ReadinessCauseLocalDNSHandoff:
			return ""
		case session.ReadinessCauseProxyDataplane:
			return "proxy_dataplane_unreachable"
		case session.ReadinessCauseDNSResolution:
			return "startup_readiness_failed"
		}
	}
	lower := strings.ToLower(err.Error())
	// Explicitly exclude local host / process-inspection / DNS-handoff faults
	// before inspecting remote-failure substrings.
	if strings.Contains(lower, "scutil") ||
		strings.Contains(lower, "check sing-box during startup readiness") ||
		strings.Contains(lower, "sing-box exited during startup readiness") ||
		strings.Contains(lower, "exited before readiness") {
		return ""
	}
	switch {
	case strings.Contains(lower, "handshake timeout"):
		return "awg_handshake_timeout"
	case strings.Contains(lower, "handshake stale"):
		return "awg_handshake_stale"
	case strings.Contains(lower, "proxy dataplane"), strings.Contains(lower, "proxy_dataplane"):
		return "proxy_dataplane_unreachable"
	case strings.Contains(lower, "socks5"),
		strings.Contains(lower, "startup readiness failed"),
		strings.Contains(lower, "timed out waiting for public dns readiness"),
		strings.Contains(lower, "did not resolve"):
		return "startup_readiness_failed"
	default:
		return ""
	}
}

func sameAmneziaProfileCountry(profileID, countryCode string) bool {
	cc := strings.ToLower(strings.TrimSpace(countryCode))
	if len(cc) != 2 {
		return false
	}
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(profileID)), "amnezia-")
	if !ok || len(rest) < 2 {
		return false
	}
	prefix := rest
	if cut, _, hasDash := strings.Cut(rest, "-"); hasDash {
		prefix = cut
	}
	return prefix == cc
}

func lkgProfileAllowedByCatalog(lkgProfileID string, eligibleCatalog []model.Profile) bool {
	if strings.TrimSpace(lkgProfileID) == "" || len(eligibleCatalog) == 0 {
		return true
	}
	for _, p := range eligibleCatalog {
		if p.ID == lkgProfileID {
			return true
		}
	}
	return false
}

func tryLoadLastKnownGoodAWGRuntime(cfg config.ProjectConfig, selected model.Profile, options startOptions, eligibleCatalog []model.Profile, sourceRef string) (model.Profile, *awg.RuntimeConfig, bool) {
	if strings.TrimSpace(cfg.CacheDir) == "" || cfg.EngineType() == config.EngineXray {
		return model.Profile{}, nil, false
	}
	lkg, err := awg.LoadLastKnownGood(cfg.CacheDir, awg.LastKnownGoodQuery{
		Server:      options.serverName,
		Alias:       options.configProfile,
		ProfileID:   selected.ID,
		CountryCode: selected.CountryCode,
		SourceRef:   sourceRef,
	})
	if err != nil {
		return model.Profile{}, nil, false
	}
	if !lkgProfileAllowedByCatalog(lkg.ProfileID, eligibleCatalog) {
		return model.Profile{}, nil, false
	}
	lkgEP := strings.TrimSpace(lkg.Runtime.Endpoint)
	if lkgEP == "" || awg.IsEndpointOnCooldown(cfg.CacheDir, lkgEP, watchdogNowFunc()) {
		return model.Profile{}, nil, false
	}
	lkg.Runtime.Listen = net.JoinHostPort(cfg.AWGSocksListen(), strconv.Itoa(cfg.AWGSocksPort()))
	if err := awg.ValidateRuntimeConfig(lkg.Runtime); err != nil {
		return model.Profile{}, nil, false
	}
	epHost, epPortStr, err := net.SplitHostPort(lkgEP)
	if err != nil || strings.TrimSpace(epHost) == "" {
		return model.Profile{}, nil, false
	}
	epPort, err := strconv.Atoi(epPortStr)
	if err != nil || epPort < 1 || epPort > 65535 {
		return model.Profile{}, nil, false
	}
	profile := buildLKGProfile(selected, lkg, epHost, epPort)
	return profile, &lkg.Runtime, true
}

func buildLKGProfile(base model.Profile, lkg awg.LastKnownGoodRecord, epHost string, epPort int) model.Profile {
	profile := base
	if strings.TrimSpace(lkg.ProfileID) != "" {
		profile.ID = strings.TrimSpace(lkg.ProfileID)
	}
	if strings.TrimSpace(lkg.ProfileName) != "" {
		profile.Name = strings.TrimSpace(lkg.ProfileName)
	}
	if strings.TrimSpace(lkg.CountryCode) != "" {
		profile.CountryCode = strings.TrimSpace(lkg.CountryCode)
	}
	if strings.TrimSpace(lkg.ServerCountryCode) != "" {
		q := make(map[string]string, len(base.Query)+2)
		for k, v := range base.Query {
			q[k] = v
		}
		q["amnezia_server_country_code"] = strings.TrimSpace(lkg.ServerCountryCode)
		profile.Query = q
	}
	profile.Host = epHost
	profile.Port = epPort
	profile.Protocol = "amnezia-awg"
	profile.Network = "udp"
	return profile
}

func preparedAWGEndpoint(prepared preparedStart) string {
	if prepared.awgRuntime != nil && strings.TrimSpace(prepared.awgRuntime.Endpoint) != "" {
		return strings.TrimSpace(prepared.awgRuntime.Endpoint)
	}
	if host := strings.TrimSpace(prepared.profile.Host); host != "" && prepared.profile.Port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(prepared.profile.Port))
	}
	if prepared.awgTarget != "" {
		return awg.EndpointFromRuntimeFile(prepared.awgTarget)
	}
	return ""
}

func awgCooldownScope(prepared preparedStart) string {
	srv := firstNonEmptyLocal(prepared.resolutionServer, prepared.resolvedServer())
	alias := firstNonEmptyLocal(prepared.resolutionAlias, prepared.resolvedAlias())
	if srv != "" && alias != "" {
		return srv + "/" + alias
	}
	return firstNonEmptyLocal(alias, srv, amnezia.GatewayServerCountryCode(prepared.profile))
}

func saveAWGLastKnownGood(cfg config.ProjectConfig, prepared preparedStart) {
	if prepared.engine != config.EngineAWG {
		return
	}
	var rt awg.RuntimeConfig
	if prepared.awgRuntime != nil {
		rt = *prepared.awgRuntime
	} else if strings.TrimSpace(prepared.awgTarget) != "" {
		var err error
		rt, err = awg.ReadPrivateRuntimeConfig(prepared.awgTarget)
		if err != nil {
			return
		}
	} else {
		return
	}
	_ = awg.SaveLastKnownGood(cfg.CacheDir, awg.LastKnownGoodRecord{
		Server:            firstNonEmptyLocal(prepared.resolutionServer, prepared.resolvedServer()),
		Alias:             firstNonEmptyLocal(prepared.resolutionAlias, prepared.resolvedAlias()),
		ProfileID:         prepared.profile.ID,
		ProfileName:       prepared.profile.DisplayName(),
		CountryCode:       prepared.profile.CountryCode,
		ServerCountryCode: amnezia.GatewayServerCountryCode(prepared.profile),
		SourceRef:         firstNonEmptyLocal(prepared.sourceRef, amneziaSourceRef(cfg)),
		SavedAt:           watchdogNowFunc(),
		Runtime:           rt,
	})
}

func (a *App) tryStartLastKnownGoodAWG(ctx context.Context, cfg config.ProjectConfig, prepared preparedStart, startOpts session.StartOptions, failedEP, failedServerCode, scope string, now time.Time) awgLKGStartResult {
	if strings.TrimSpace(prepared.awgTarget) == "" || strings.TrimSpace(prepared.target) == "" {
		return awgLKGStartResult{}
	}
	srv := firstNonEmptyLocal(prepared.resolutionServer, prepared.resolvedServer())
	alias := firstNonEmptyLocal(prepared.resolutionAlias, prepared.resolvedAlias())
	lkg, err := awg.LoadLastKnownGood(cfg.CacheDir, awg.LastKnownGoodQuery{
		Server:      srv,
		Alias:       alias,
		ProfileID:   prepared.profile.ID,
		CountryCode: prepared.profile.CountryCode,
		SourceRef:   firstNonEmptyLocal(prepared.sourceRef, amneziaSourceRef(cfg)),
	})
	if err != nil {
		return awgLKGStartResult{}
	}
	if !lkgProfileAllowedByCatalog(lkg.ProfileID, prepared.eligibleCatalog) {
		return awgLKGStartResult{}
	}
	lkgEP := strings.TrimSpace(lkg.Runtime.Endpoint)
	if lkgEP == "" || lkgEP == failedEP || awg.IsEndpointOnCooldown(cfg.CacheDir, lkgEP, now) {
		return awgLKGStartResult{}
	}
	lkg.Runtime.Listen = net.JoinHostPort(cfg.AWGSocksListen(), strconv.Itoa(cfg.AWGSocksPort()))
	if err := awg.ValidateRuntimeConfig(lkg.Runtime); err != nil {
		return awgLKGStartResult{}
	}
	epHost, epPortStr, err := net.SplitHostPort(lkgEP)
	if err != nil || strings.TrimSpace(epHost) == "" {
		return awgLKGStartResult{}
	}
	epPort, err := strconv.Atoi(epPortStr)
	if err != nil || epPort < 1 || epPort > 65535 {
		return awgLKGStartResult{}
	}
	lkgProfile := buildLKGProfile(prepared.profile, lkg, epHost, epPort)
	lkgServerCode := amnezia.GatewayServerCountryCode(lkgProfile)
	lkgRenderOptions := prepared.renderOptions
	lkgRenderOptions.TunnelIdent = buildTunnelIdent(srv, alias, lkgProfile.ID)
	lkgStartOpts := startOpts
	lkgStartOpts.ReadinessHosts = startupReadinessHostsForConfig(cfg, lkgRenderOptions.TunnelIdent)
	if prepared.resolution.Matched {
		lkgStartOpts.ResolvedID = lkgProfile.ID
		lkgStartOpts.ResolvedName = lkgProfile.DisplayName()
	}

	data, err := singbox.RenderAWGFrontendWithOptions(cfg, lkgProfile, lkgRenderOptions)
	if err != nil {
		return awgLKGStartResult{}
	}
	if prepared.routingFragment != nil {
		var tunAddrs []string
		data, tunAddrs, err = applyCoordinatedRouting(data, *prepared.routingFragment)
		if err != nil {
			return awgLKGStartResult{}
		}
		if len(tunAddrs) > 0 {
			lkgStartOpts.TunAddresses = tunAddrs
		}
	}
	snaps, snapErr := snapshotFiles(prepared.awgTarget, prepared.target)
	if snapErr != nil {
		return awgLKGStartResult{}
	}
	if writeErr := awg.WriteRuntimeConfig(prepared.awgTarget, lkg.Runtime); writeErr != nil {
		_ = restoreFiles(snaps)
		return awgLKGStartResult{}
	}
	if writeErr := singbox.Write(prepared.target, data); writeErr != nil {
		_ = restoreFiles(snaps)
		return awgLKGStartResult{}
	}
	lkgStarted, lkgErr := startSessionFunc(cfg.CacheDir, prepared.target, lkgProfile, lkgStartOpts)
	if lkgErr != nil {
		if cleanupErr := stopFailedReplacement(cfg.CacheDir, cfg.LaunchOrDefault(), lkgStarted, lkgErr, 5*time.Second); cleanupErr != nil {
			return awgLKGStartResult{started: lkgStarted, err: errors.Join(lkgErr, cleanupErr), tried: true, stopFurtherRetries: true}
		}
		failNow := watchdogNowFunc()
		uplinkUp := watchdogHasPhysicalUplinkFunc == nil || watchdogHasPhysicalUplinkFunc()
		lkgReason := ""
		if !errors.Is(lkgErr, session.ErrNothingStarted) && uplinkUp {
			lkgReason = classifyAWGEndpointFailure(lkgErr)
		}
		if lkgReason != "" {
			_ = awg.MarkEndpointDead(cfg.CacheDir, lkgEP, scope, lkgReason, awg.DefaultDeadEndpointCooldown, failNow)
			if lkgServerCode != "" {
				_ = awg.MarkServerDead(cfg.CacheDir, lkgServerCode, scope, lkgReason, awg.DefaultDeadEndpointCooldown, failNow)
				revokeAWGServerConfigBestEffort(ctx, cfg, srv, alias, lkgProfile.ID, lkgServerCode, lkgEP, failNow)
			}
		}
		if restoreErr := restoreFiles(snaps); restoreErr != nil {
			return awgLKGStartResult{started: lkgStarted, err: errors.Join(lkgErr, fmt.Errorf("restore AWG artifacts after LKG failure: %w", restoreErr)), tried: true, stopFurtherRetries: true}
		}
		return awgLKGStartResult{
			started:            lkgStarted,
			err:                lkgErr,
			tried:              true,
			stopFurtherRetries: lkgReason == "",
		}
	}
	okNow := watchdogNowFunc()
	_ = awg.ClearEndpointCooldown(cfg.CacheDir, lkgEP, okNow)
	if lkgServerCode != "" {
		_ = awg.ClearServerCooldown(cfg.CacheDir, lkgServerCode, okNow)
	}
	// Clean up the dead initial gateway assignment even when LKG succeeded on a
	// different server code (protected by shouldRevokeAWGServerCode).
	if failedServerCode != "" && !strings.EqualFold(failedServerCode, lkgServerCode) {
		revokeAWGServerConfigBestEffort(ctx, cfg, srv, alias, prepared.profile.ID, failedServerCode, failedEP, okNow)
	}
	if a != nil && a.stderr != nil {
		fmt.Fprintf(a.stderr, "awg_lkg_rollback endpoint=%s profile=%s\n", lkgEP, lkgProfile.ID)
	}
	return awgLKGStartResult{started: lkgStarted, err: nil, tried: true}
}
