package cli

import (
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func (a *App) runConfigDNS(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s dns get | direct set ... | proxy set ... | strategy set <strategy> | webkit-flush set <true|false>\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "get", "status", "show":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config dns get", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" dns get [--config path] [--json]") {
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
		view := buildDNSView(resolvedPath, cfg)
		if *asJSON {
			return writeConfigJSON(a.stdout, view)
		}
		direct := cfg.DirectResolver()
		proxy := cfg.ProxyResolver()
		proxyType := strings.TrimSpace(proxy.Type)
		if proxyType == "" {
			proxyType = "auto (tls; tcp:53 on awg)"
		}
		strategy := cfg.DNSStrategy()
		if strategy == "" {
			strategy = "auto (prefer_ipv4; ipv4_only on awg)"
		}
		fmt.Fprintf(a.stdout, "config: %s\n", resolvedPath)
		fmt.Fprintf(a.stdout, "dns.direct_resolver: type=%s address=%s port=%d route_exclude_cidr=%s\n",
			direct.Type, direct.Address, direct.Port, direct.RouteExcludeCIDR)
		fmt.Fprintf(a.stdout, "dns.proxy_resolver:  type=%s address=%s port=%d tls_server_name=%s\n",
			proxyType, proxy.Address, proxy.Port, proxy.TLSServerName)
		fmt.Fprintf(a.stdout, "dns.strategy:        %s\n", strategy)
		fmt.Fprintf(a.stdout, "dns.flush_webkit_networking: %t\n", cfg.FlushWebKitNetworking())
		return 0

	case "direct":
		if len(rest) == 0 || strings.ToLower(strings.TrimSpace(rest[0])) != "set" {
			fmt.Fprintf(a.stderr, "usage: %s dns direct set [--address ip] [--port n] [--type udp|tcp] [--route-exclude-cidr cidr] [--clear-route-exclude] [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		norm, err := normalizeConfigArgs(rest[1:], map[string]bool{
			"config":             true,
			"address":            true,
			"port":               true,
			"type":               true,
			"route-exclude-cidr": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config dns direct set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		address := fs.String("address", "", "Direct DNS IP literal (default 77.88.8.8)")
		port := fs.Int("port", 0, "Direct DNS port (default 53)")
		resolverType := fs.String("type", "", "Direct DNS transport: udp or tcp (local is forbidden)")
		routeExclude := fs.String("route-exclude-cidr", "", "Optional CIDR containing direct DNS address excluded from TUN")
		clearRouteExclude := fs.Bool("clear-route-exclude", false, "Clear explicit route_exclude_cidr to auto-derive <address>/32 or /128")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" dns direct set [--address ip] [--port n] [--type udp|tcp] [--route-exclude-cidr cidr]") {
			return 2
		}
		op := mutateOpWire{Op: "dns.direct.set"}
		anySet := false
		hasRouteExcludeFlag := false
		hasClearRouteExcludeFlag := false
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "address":
				v := strings.TrimSpace(*address)
				op.Address = &v
				anySet = true
			case "port":
				v := *port
				op.Port = &v
				anySet = true
			case "type":
				v := strings.TrimSpace(*resolverType)
				op.ResolverType = &v
				anySet = true
			case "route-exclude-cidr":
				v := strings.TrimSpace(*routeExclude)
				op.RouteExcludeCIDR = &v
				hasRouteExcludeFlag = true
				anySet = true
			case "clear-route-exclude":
				if *clearRouteExclude {
					empty := ""
					op.RouteExcludeCIDR = &empty
					hasClearRouteExcludeFlag = true
					anySet = true
				}
			}
		})
		if hasRouteExcludeFlag && hasClearRouteExcludeFlag {
			resolvedForErr, _ := config.ResolveLoadPath(*configPath)
			return a.emitRefusal(*asJSON, resolvedForErr, dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns direct set: --route-exclude-cidr and --clear-route-exclude are mutually exclusive"))
		}
		if !anySet {
			resolvedForErr, _ := config.ResolveLoadPath(*configPath)
			return a.emitRefusal(*asJSON, resolvedForErr, dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns direct set requires at least one of --address, --port, --type, --route-exclude-cidr, or --clear-route-exclude"))
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "dns_direct_set", *noApply, *dryRun, *asJSON)

	case "proxy":
		if len(rest) == 0 || strings.ToLower(strings.TrimSpace(rest[0])) != "set" {
			fmt.Fprintf(a.stderr, "usage: %s dns proxy set [--address ip] [--port n] [--type tls|tcp|udp|auto] [--tls-server-name name] [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		norm, err := normalizeConfigArgs(rest[1:], map[string]bool{
			"config":          true,
			"address":         true,
			"port":            true,
			"type":            true,
			"tls-server-name": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config dns proxy set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		address := fs.String("address", "", "Proxy DNS address")
		port := fs.Int("port", 0, "Proxy DNS port")
		resolverType := fs.String("type", "", "Proxy DNS transport: tls, tcp, udp, or auto for backend default")
		tlsServerName := fs.String("tls-server-name", "", "DoT TLS server name")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" dns proxy set [--address ip] [--port n] [--type tls|tcp|udp|auto] [--tls-server-name name]") {
			return 2
		}
		op := mutateOpWire{Op: "dns.proxy.set"}
		anySet := false
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "address":
				v := strings.TrimSpace(*address)
				op.Address = &v
				anySet = true
			case "port":
				v := *port
				op.Port = &v
				anySet = true
			case "type":
				v := strings.TrimSpace(*resolverType)
				if strings.EqualFold(v, "auto") {
					v = ""
				}
				op.ResolverType = &v
				anySet = true
			case "tls-server-name":
				v := strings.TrimSpace(*tlsServerName)
				op.TLSServerName = &v
				anySet = true
			}
		})
		if !anySet {
			resolvedForErr, _ := config.ResolveLoadPath(*configPath)
			return a.emitRefusal(*asJSON, resolvedForErr, dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns proxy set requires at least one of --address, --port, --type, or --tls-server-name"))
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "dns_proxy_set", *noApply, *dryRun, *asJSON)

	case "strategy":
		if len(rest) == 0 || strings.ToLower(strings.TrimSpace(rest[0])) != "set" {
			fmt.Fprintf(a.stderr, "usage: %s dns strategy set <prefer_ipv4|ipv4_only|ipv6_only|prefer_ipv6|auto> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		norm, err := normalizeConfigArgs(rest[1:], map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config dns strategy set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintf(a.stderr, "usage: %s dns strategy set <prefer_ipv4|ipv4_only|ipv6_only|prefer_ipv6|auto> [--config path]\n", a.configCmdPrefix())
			return 2
		}
		val := strings.TrimSpace(fs.Arg(0))
		if strings.EqualFold(val, "auto") {
			val = ""
		}
		op := mutateOpWire{Op: "dns.strategy.set", Strategy: &val}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "dns_strategy_set", *noApply, *dryRun, *asJSON)

	case "webkit-flush", "flush-webkit-networking":
		if len(rest) == 0 || strings.ToLower(strings.TrimSpace(rest[0])) != "set" {
			fmt.Fprintf(a.stderr, "usage: %s dns webkit-flush set <true|false> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		norm, err := normalizeConfigArgs(rest[1:], map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config dns webkit-flush set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintf(a.stderr, "usage: %s dns webkit-flush set <true|false> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix())
			return 2
		}
		rawBool := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
		var enabled bool
		switch rawBool {
		case "true", "on", "1":
			enabled = true
		case "false", "off", "0":
			enabled = false
		default:
			parsed, perr := strconv.ParseBool(rawBool)
			if perr != nil {
				resolvedForErr, _ := config.ResolveLoadPath(*configPath)
				return a.emitRefusal(*asJSON, resolvedForErr, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid boolean %q for dns.flush_webkit_networking (use true or false)", fs.Arg(0))))
			}
			enabled = parsed
		}
		op := mutateOpWire{Op: "dns.webkit_flush.set", FlushWebKitNetworking: &enabled}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "dns_webkit_flush_set", *noApply, *dryRun, *asJSON)

	default:
		fmt.Fprintf(a.stderr, "unknown dns subcommand %q; use get, direct, proxy, strategy, or webkit-flush\n", sub)
		return 2
	}
}

func (a *App) runConfigTUN(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s tun get | set [--mtu n] [--stack ...] [--fallback-address cidr] | exclude list|add|remove <cidr...>\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "get", "status", "show":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config tun get", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" tun get [--config path] [--json]") {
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
		view := buildTUNView(resolvedPath, cfg)
		if *asJSON {
			return writeConfigJSON(a.stdout, view)
		}
		stackVal := cfg.TunStack()
		if stackVal == "" {
			stackVal = "default"
		}
		fmt.Fprintf(a.stdout, "config: %s\n", resolvedPath)
		fmt.Fprintf(a.stdout, "interface: %s\n", cfg.TunInterfaceName())
		fmt.Fprintf(a.stdout, "addresses: %s\n", joinOrNone(cfg.TunAddresses()))
		fmt.Fprintf(a.stdout, "mtu: %d\n", cfg.TunMTU())
		fmt.Fprintf(a.stdout, "stack: %s\n", stackVal)
		fmt.Fprintf(a.stdout, "fallback_address: %s\n", cfg.TunFallbackAddress())
		fmt.Fprintf(a.stdout, "explicit_route_excludes: %s\n", joinOrNone(cfg.TunRouteExcludeAddresses()))
		fmt.Fprintf(a.stdout, "effective_route_excludes: %s\n", joinOrNone(effectiveStaticRouteExcludes(cfg)))
		fmt.Fprintf(a.stdout, "direct_process_names: %s\n", joinOrNone(cfg.NormalizedDirectProcessNames()))
		return 0

	case "set":
		norm, err := normalizeConfigArgs(rest, map[string]bool{
			"config":           true,
			"mtu":              true,
			"stack":            true,
			"fallback-address": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config tun set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		mtu := fs.Int("mtu", 0, "TUN interface MTU (576..65535; 0 resets to default 1400)")
		stackVal := fs.String("stack", "", "TUN stack: system, gvisor, mixed, or auto")
		fallbackAddr := fs.String("fallback-address", "", "Fallback IPv4 CIDR when TUN address collides with excluded CIDR")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" tun set [--mtu n] [--stack system|gvisor|mixed|auto] [--fallback-address cidr]") {
			return 2
		}
		op := mutateOpWire{Op: "tun.set"}
		anySet := false
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "mtu":
				v := *mtu
				op.MTU = &v
				anySet = true
			case "stack":
				v := strings.TrimSpace(*stackVal)
				if strings.EqualFold(v, "auto") {
					v = ""
				}
				op.Stack = &v
				anySet = true
			case "fallback-address":
				v := strings.TrimSpace(*fallbackAddr)
				op.FallbackAddress = &v
				anySet = true
			}
		})
		if !anySet {
			resolvedForErr, _ := config.ResolveLoadPath(*configPath)
			return a.emitRefusal(*asJSON, resolvedForErr, dsl.NewRefusal(dsl.RefusalInvalidDSL, "tun set requires at least one of --mtu, --stack, or --fallback-address"))
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "tun_set", *noApply, *dryRun, *asJSON)

	case "exclude", "excludes":
		if len(rest) == 0 {
			fmt.Fprintf(a.stderr, "usage: %s tun exclude list | add <cidr...> | remove <cidr...>\n", a.configCmdPrefix())
			return 2
		}
		exSub := strings.ToLower(strings.TrimSpace(rest[0]))
		exRest := rest[1:]
		switch exSub {
		case "list":
			norm, err := normalizeConfigArgs(exRest, map[string]bool{"config": true})
			if err != nil {
				fmt.Fprintln(a.stderr, err)
				return 2
			}
			fs := flag.NewFlagSet("config tun exclude list", flag.ContinueOnError)
			fs.SetOutput(a.stderr)
			configPath := fs.String("config", "", "Path to config file")
			asJSON := fs.Bool("json", false, "Output JSON")
			if err := fs.Parse(norm); err != nil {
				return 2
			}
			if a.rejectExtraArgs(fs, a.configCmdPrefix()+" tun exclude list [--config path] [--json]") {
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
			if *asJSON {
				return writeConfigJSON(a.stdout, buildTUNView(resolvedPath, cfg))
			}
			fmt.Fprintf(a.stdout, "explicit:  %s\n", joinOrNone(cfg.TunRouteExcludeAddresses()))
			fmt.Fprintf(a.stdout, "effective: %s\n", joinOrNone(effectiveStaticRouteExcludes(cfg)))
			return 0

		case "add", "remove", "rm":
			norm, err := normalizeConfigArgs(exRest, map[string]bool{"config": true})
			if err != nil {
				fmt.Fprintln(a.stderr, err)
				return 2
			}
			fs := flag.NewFlagSet("config tun exclude "+exSub, flag.ContinueOnError)
			fs.SetOutput(a.stderr)
			configPath := fs.String("config", "", "Path to config file")
			noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
			dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
			asJSON := fs.Bool("json", false, "Output JSON")
			if err := fs.Parse(norm); err != nil {
				return 2
			}
			cidrs := fs.Args()
			if len(cidrs) == 0 {
				fmt.Fprintf(a.stderr, "usage: %s tun exclude %s <cidr...> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix(), exSub)
				return 2
			}
			opName := "tun.exclude.add"
			reason := "tun_exclude_add"
			if exSub != "add" {
				opName = "tun.exclude.remove"
				reason = "tun_exclude_remove"
			}
			return a.executeConfigMutation(*configPath, []mutateOpWire{{Op: opName, CIDRs: cidrs}}, reason, *noApply, *dryRun, *asJSON)

		default:
			fmt.Fprintf(a.stderr, "unknown tun exclude subcommand %q; use list, add, or remove\n", exSub)
			return 2
		}

	default:
		fmt.Fprintf(a.stderr, "unknown tun subcommand %q; use get, set, or exclude\n", sub)
		return 2
	}
}

func buildDNSView(configPath string, cfg config.ProjectConfig) map[string]any {
	return map[string]any{
		"config_path":             configPath,
		"direct_resolver":         cfg.DirectResolver(),
		"proxy_resolver":          cfg.ProxyResolver(),
		"strategy":                cfg.DNSStrategy(),
		"flush_webkit_networking": cfg.FlushWebKitNetworking(),
		"raw":                     cfg.DNS,
	}
}

func buildTUNView(configPath string, cfg config.ProjectConfig) map[string]any {
	return map[string]any{
		"config_path":              configPath,
		"interface_name":           cfg.TunInterfaceName(),
		"addresses":                cfg.TunAddresses(),
		"mtu":                      cfg.TunMTU(),
		"stack":                    cfg.TunStack(),
		"fallback_address":         cfg.TunFallbackAddress(),
		"route_exclude_address":    cfg.TunRouteExcludeAddresses(),
		"direct_dns_route_exclude": cfg.DirectResolver().RouteExcludeCIDR,
		"direct_routes":            cfg.NormalizedRoutes(),
		"effective_route_excludes": effectiveStaticRouteExcludes(cfg),
		"direct_process_names":     cfg.NormalizedDirectProcessNames(),
	}
}

func effectiveStaticRouteExcludes(cfg config.ProjectConfig) []string {
	var all []string
	all = append(all, cfg.NormalizedRoutes()...)
	all = append(all, cfg.TunRouteExcludeAddresses()...)
	if excl := cfg.DirectResolver().RouteExcludeCIDR; excl != "" {
		all = append(all, excl)
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(all))
	for _, raw := range all {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(v); err == nil {
			v = pfx.Masked().String()
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func normalizeCIDRListForMutation(raws []string) ([]string, error) {
	if len(raws) == 0 {
		return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "at least one CIDR is required")
	}
	out := make([]string, 0, len(raws))
	for _, raw := range raws {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid CIDR %q: %v", raw, err))
		}
		norm := pfx.Masked().String()
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out, nil
}
