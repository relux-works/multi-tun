package cli

import (
	"flag"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

type tunnelAutoReconnectEntry struct {
	Selector            string `json:"selector"`
	Server              string `json:"server"`
	Profile             string `json:"profile,omitempty"`
	Role                string `json:"role"`
	Engine              string `json:"engine"`
	InStack             bool   `json:"in_stack"`
	AutoReconnect       bool   `json:"auto_reconnect"`
	AutoReconnectSource string `json:"auto_reconnect_source"`
}

func (a *App) runConfigTunnel(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s tunnel list | get [selector] | set <selector> --auto-reconnect <true|false> | auto-reconnect set <selector> <true|false>\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list", "get", "status", "show":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config tunnel "+sub, flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if fs.NArg() > 1 {
			fmt.Fprintf(a.stderr, "usage: %s tunnel %s [selector] [--config path] [--json]\n", a.configCmdPrefix(), sub)
			return 2
		}
		resolvedPath, err := config.ResolveLoadPath(*configPath)
		if err != nil {
			return a.emitRefusal(*asJSON, "", err)
		}
		cfg, err := config.Load(resolvedPath)
		if err != nil {
			return a.emitRefusal(*asJSON, resolvedPath, err)
		}
		if fs.NArg() == 1 {
			sel := strings.TrimSpace(fs.Arg(0))
			view, verr := buildSingleTunnelView(resolvedPath, cfg, sel)
			if verr != nil {
				return a.emitRefusal(*asJSON, resolvedPath, verr)
			}
			if *asJSON {
				return writeConfigJSON(a.stdout, view)
			}
			entry := view["tunnel"].(tunnelAutoReconnectEntry)
			fmt.Fprintf(a.stdout, "config: %s\n", resolvedPath)
			fmt.Fprintf(a.stdout, "tunnel: %s (role=%s engine=%s in_stack=%t)\n", entry.Selector, entry.Role, entry.Engine, entry.InStack)
			fmt.Fprintf(a.stdout, "auto_reconnect: %t (source=%s)\n", entry.AutoReconnect, entry.AutoReconnectSource)
			return 0
		}
		view := buildTunnelAutoReconnectList(resolvedPath, cfg)
		if *asJSON {
			return writeConfigJSON(a.stdout, view)
		}
		policy := cfg.AutoReconnectPolicy()
		fmt.Fprintf(a.stdout, "config: %s\n", resolvedPath)
		fmt.Fprintf(a.stdout, "policy: check_interval=%s initial_backoff=%s max_backoff=%s failure_threshold=%d stable_reset=%s\n",
			policy.CheckInterval, policy.InitialBackoff, policy.MaxBackoff, policy.FailureThreshold, policy.StableResetAfter)
		entries := view["tunnels"].([]tunnelAutoReconnectEntry)
		if len(entries) == 0 {
			fmt.Fprintln(a.stdout, "tunnels: (none)")
			return 0
		}
		for _, e := range entries {
			stackMark := ""
			if e.InStack {
				stackMark = " [stack]"
			}
			fmt.Fprintf(a.stdout, "- %-24s [%-7s %-11s] auto_reconnect=%-5t (source=%s)%s\n",
				e.Selector, e.Role, e.Engine, e.AutoReconnect, e.AutoReconnectSource, stackMark)
		}
		return 0

	case "auto-reconnect", "auto_reconnect":
		if len(rest) == 0 {
			fmt.Fprintf(a.stderr, "usage: %s tunnel auto-reconnect set <selector> <true|false> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		action := strings.ToLower(strings.TrimSpace(rest[0]))
		argTail := rest
		switch action {
		case "set":
			argTail = rest[1:]
		case "get", "list", "show":
			return a.runConfigTunnel(append([]string{"get"}, rest[1:]...))
		}
		norm, err := normalizeConfigArgs(argTail, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config tunnel auto-reconnect set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if fs.NArg() != 2 {
			fmt.Fprintf(a.stderr, "usage: %s tunnel auto-reconnect set <selector> <true|false> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		selector := strings.TrimSpace(fs.Arg(0))
		enabled, perr := parseConfigBoolValue(fs.Arg(1), "auto_reconnect")
		if perr != nil {
			resolvedForErr, _ := config.ResolveLoadPath(*configPath)
			return a.emitRefusal(*asJSON, resolvedForErr, perr)
		}
		op := mutateOpWire{
			Op:            "tunnels.auto_reconnect.set",
			Tunnel:        selector,
			AutoReconnect: &enabled,
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "tunnels_auto_reconnect_set", *noApply, *dryRun, *asJSON)

	case "set":
		norm, err := normalizeConfigArgs(rest, map[string]bool{
			"config":         true,
			"auto-reconnect": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config tunnel set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		autoReconnectFlag := fs.String("auto-reconnect", "", "Enable or disable per-tunnel auto_reconnect: true|false")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if fs.NArg() != 1 || strings.TrimSpace(*autoReconnectFlag) == "" {
			fmt.Fprintf(a.stderr, "usage: %s tunnel set <selector> --auto-reconnect <true|false> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		enabled, perr := parseConfigBoolValue(*autoReconnectFlag, "auto_reconnect")
		if perr != nil {
			resolvedForErr, _ := config.ResolveLoadPath(*configPath)
			return a.emitRefusal(*asJSON, resolvedForErr, perr)
		}
		op := mutateOpWire{
			Op:            "tunnels.auto_reconnect.set",
			Tunnel:        strings.TrimSpace(fs.Arg(0)),
			AutoReconnect: &enabled,
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "tunnels_auto_reconnect_set", *noApply, *dryRun, *asJSON)

	default:
		fmt.Fprintf(a.stderr, "unknown tunnel subcommand %q; use list, get, set, or auto-reconnect\n", sub)
		return 2
	}
}

func parseConfigBoolValue(raw, field string) (bool, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "true", "on", "1", "yes":
		return true, nil
	case "false", "off", "0", "no":
		return false, nil
	default:
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid boolean %q for %s (use true or false)", raw, field))
		}
		return b, nil
	}
}

func resolveTunnelEngineLabel(srv config.ServerConfig, profName string) string {
	if isOpenConnectServerCLI(srv) {
		return config.EngineOpenConnect
	}
	if profName != "" {
		if prof, ok := srv.Profiles[profName]; ok && prof.Engine != nil && strings.TrimSpace(prof.Engine.Type) != "" {
			return strings.TrimSpace(prof.Engine.Type)
		}
	}
	if srv.Engine != nil && strings.TrimSpace(srv.Engine.Type) != "" {
		return strings.TrimSpace(srv.Engine.Type)
	}
	return config.EngineSingbox
}

func buildSingleTunnelView(configPath string, cfg config.ProjectConfig, selector string) (map[string]any, error) {
	srvName, profName, err := cfg.ResolveTunnelSelector(selector)
	if err != nil {
		return nil, err
	}
	enabled, source, canonical, err := cfg.AutoReconnectFor(selector)
	if err != nil {
		return nil, err
	}
	srv := cfg.Servers[srvName]
	role := "egress"
	if isOpenConnectServerCLI(srv) {
		role = "overlay"
	}
	engine := resolveTunnelEngineLabel(srv, profName)
	inStack := slices.Contains(cfg.Stack, canonical) || slices.Contains(cfg.Stack, srvName)
	return map[string]any{
		"config_path": configPath,
		"tunnel": tunnelAutoReconnectEntry{
			Selector:            canonical,
			Server:              srvName,
			Profile:             profName,
			Role:                role,
			Engine:              engine,
			InStack:             inStack,
			AutoReconnect:       enabled,
			AutoReconnectSource: source,
		},
		"auto_reconnect_policy": formatAutoReconnectPolicyView(cfg.AutoReconnectPolicy()),
	}, nil
}

func buildTunnelAutoReconnectList(configPath string, cfg config.ProjectConfig) map[string]any {
	srvNames := make([]string, 0, len(cfg.Servers))
	for n := range cfg.Servers {
		srvNames = append(srvNames, n)
	}
	sort.Strings(srvNames)

	entries := make([]tunnelAutoReconnectEntry, 0, len(srvNames)*2)
	for _, srvName := range srvNames {
		srv := cfg.Servers[srvName]
		role := "egress"
		if isOpenConnectServerCLI(srv) {
			role = "overlay"
		}
		if len(srv.Profiles) == 0 {
			enabled, source, canonical, _ := cfg.AutoReconnectFor(srvName)
			entries = append(entries, tunnelAutoReconnectEntry{
				Selector:            canonical,
				Server:              srvName,
				Role:                role,
				Engine:              resolveTunnelEngineLabel(srv, ""),
				InStack:             slices.Contains(cfg.Stack, canonical),
				AutoReconnect:       enabled,
				AutoReconnectSource: source,
			})
			continue
		}
		profNames := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profNames = append(profNames, p)
		}
		sort.Strings(profNames)
		for _, p := range profNames {
			sel := srvName + "/" + p
			enabled, source, canonical, _ := cfg.AutoReconnectFor(sel)
			entries = append(entries, tunnelAutoReconnectEntry{
				Selector:            canonical,
				Server:              srvName,
				Profile:             p,
				Role:                role,
				Engine:              resolveTunnelEngineLabel(srv, p),
				InStack:             slices.Contains(cfg.Stack, canonical) || slices.Contains(cfg.Stack, srvName),
				AutoReconnect:       enabled,
				AutoReconnectSource: source,
			})
		}
	}
	return map[string]any{
		"config_path":           configPath,
		"stack":                 cfg.Stack,
		"auto_reconnect_policy": formatAutoReconnectPolicyView(cfg.AutoReconnectPolicy()),
		"tunnels":               entries,
	}
}

func formatAutoReconnectPolicyView(p config.AutoReconnectPolicy) map[string]any {
	return map[string]any{
		"check_interval":     p.CheckInterval.String(),
		"initial_backoff":    p.InitialBackoff.String(),
		"max_backoff":        p.MaxBackoff.String(),
		"failure_threshold":  p.FailureThreshold,
		"stable_reset_after": p.StableResetAfter.String(),
	}
}
