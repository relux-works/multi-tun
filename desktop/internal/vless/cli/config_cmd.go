package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/relux-works/wave-tun/desktop/internal/core/failclosed"
	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
	"github.com/relux-works/wave-tun/desktop/internal/vless/singbox"
)

const configuratorSchemaVersion = "wave-tun-configurator/v1"

// configStdin is replaceable in tests for piping `-` payloads.
var configStdin io.Reader = os.Stdin

func (a *App) runConfig(args []string) int {
	if len(args) == 0 {
		a.printConfigUsage()
		return 0
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "help", "-h", "--help":
		a.printConfigUsage()
		return 0
	case "guide":
		return a.runConfigGuide(rest)
	case "schema":
		return a.runConfigSchema(rest)
	case "query", "q":
		return a.runConfigQuery(rest)
	case "eval":
		return a.runConfigEval(rest)
	case "mutate", "m":
		return a.runConfigMutate(rest, false)
	case "batch":
		return a.runConfigMutate(rest, true)
	case "rule", "rules":
		return a.runConfigRule(rest)
	case "catalog":
		return a.runConfigCatalog(rest)
	case "guard", "guards":
		return a.runConfigGuard(rest)
	case "dns":
		return a.runConfigDNS(rest)
	case "tun":
		return a.runConfigTUN(rest)
	case "tunnel", "tunnels":
		return a.runConfigTunnel(rest)
	case "validate":
		return a.runConfigValidate(rest)
	case "preview":
		return a.runConfigPreview(rest)
	default:
		fmt.Fprintf(a.stderr, "unknown config subcommand %q\n\n", args[0])
		a.printConfigUsage()
		return 2
	}
}

func (a *App) configCmdPrefix() string {
	if isConfiguratorProgramName(a.programName) {
		return a.programName
	}
	return a.programName + " config"
}

func (a *App) printConfigUsage() {
	prefix := a.configCmdPrefix()
	fmt.Fprintf(a.stdout, "%s — agent-facing single-source-of-truth configurator & predicate DSL CLI\n\n", prefix)
	fmt.Fprintln(a.stdout, "Usage:")
	fmt.Fprintf(a.stdout, "  %s guide [--with-status] [--config path] [--json]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s schema [--config path]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s query <config.get|rules.list|catalog.list|guards.list|tunnels.list|tunnel.get|dns.get|tun.get|rules.eval> [json] [--host host] [--ip ip] [--tunnel id] [--config path]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s eval <host> [--ip ip] [--tunnel id] [--config path] [--json]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s mutate <json|-> [--config path] [--no-apply] [--dry-run] [--json]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s batch <json|-> [--config path] [--no-apply] [--dry-run] [--json]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s rule list|upsert|delete|eval ...\n", prefix)
	fmt.Fprintf(a.stdout, "  %s catalog list|upsert|delete ...\n", prefix)
	fmt.Fprintf(a.stdout, "  %s guard list|upsert|delete ...\n", prefix)
	fmt.Fprintf(a.stdout, "  %s dns get | direct set ... | proxy set ... | strategy set <strategy> | webkit-flush set <true|false>\n", prefix)
	fmt.Fprintf(a.stdout, "  %s tun get | set ... | exclude list|add|remove <cidr...>\n", prefix)
	fmt.Fprintf(a.stdout, "  %s tunnel list | get [selector] | set <selector> --auto-reconnect <true|false> | auto-reconnect set <selector> <true|false>\n", prefix)
	fmt.Fprintf(a.stdout, "  %s validate [--strict] [--config path] [--json]\n", prefix)
	fmt.Fprintf(a.stdout, "  %s preview [--tunnel id] [--config path] [--json]\n", prefix)
}

func normalizeConfigArgs(args []string, valueFlags map[string]bool) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			pos = append(pos, arg)
			continue
		}
		flags = append(flags, arg)
		name, _, hasEquals := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if valueFlags[name] && !hasEquals {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("flag needs a value: %s", arg)
			}
			i++
			flags = append(flags, args[i])
		}
	}
	return append(append(flags, "--"), pos...), nil
}

func writeConfigJSON(w io.Writer, value any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return 1
	}
	return 0
}

type refusalOutput struct {
	Verdict     string `json:"verdict"`
	RefusalCode string `json:"refusal_code"`
	Message     string `json:"message"`
	ConfigPath  string `json:"config_path,omitempty"`
}

func (a *App) emitRefusal(asJSON bool, configPath string, err error) int {
	code, ok := dsl.RefusalCode(err)
	if !ok {
		code = "refusal_validation_failed"
	}
	if asJSON {
		writeConfigJSON(a.stdout, refusalOutput{
			Verdict:     "Refuse",
			RefusalCode: code,
			Message:     err.Error(),
			ConfigPath:  configPath,
		})
		return 1
	}
	fmt.Fprintf(a.stderr, "REFUSED [%s]: %v\n", code, err)
	return 1
}

func (a *App) rejectExtraArgs(fs *flag.FlagSet, usage string) bool {
	if fs.NArg() > 0 {
		fmt.Fprintf(a.stderr, "unexpected argument %q\nusage: %s\n", fs.Arg(0), usage)
		return true
	}
	return false
}

func (a *App) runConfigGuide(args []string) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{"config": true})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("config guide", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	withStatus := fs.Bool("with-status", false, "Include live config status, catalog, rules, and guards")
	asJSON := fs.Bool("json", false, "Emit guide as JSON")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	if a.rejectExtraArgs(fs, a.configCmdPrefix()+" guide [--with-status] [--config path] [--json]") {
		return 2
	}

	resolvedPath, _ := config.ResolveLoadPath(*configPath)
	prefix := a.configCmdPrefix()

	type guideStatus struct {
		ConfigPath            string                 `json:"config_path"`
		ConfigPresent         bool                   `json:"config_present"`
		Valid                 bool                   `json:"valid"`
		ValidationError       string                 `json:"validation_error,omitempty"`
		RefusalCode           string                 `json:"refusal_code,omitempty"`
		CatalogCount          int                    `json:"catalog_count"`
		CatalogIDs            []string               `json:"catalog_ids,omitempty"`
		RulesCount            int                    `json:"rules_count"`
		Rules                 []config.RoutingRule   `json:"rules,omitempty"`
		BypassSuffixes        int                    `json:"bypass_suffixes"`
		DirectRoutes          int                    `json:"direct_routes"`
		GuardEnabled          bool                   `json:"guard_enabled"`
		GuardServices         []string               `json:"guard_services,omitempty"`
		AllowedTunnels        []string               `json:"allowed_tunnels,omitempty"`
		KnownTunnels          []string               `json:"known_tunnels,omitempty"`
		DirectDNS             config.DirectDNSConfig `json:"direct_dns"`
		ProxyDNS              config.ProxyDNSConfig  `json:"proxy_dns"`
		DNSStrategy           string                 `json:"dns_strategy,omitempty"`
		FlushWebKitNetworking bool                   `json:"flush_webkit_networking"`
		TunMTU                int                    `json:"tun_mtu"`
		TunRouteExcludes      []string               `json:"tun_route_excludes,omitempty"`
	}

	var status *guideStatus
	if *withStatus {
		st := &guideStatus{ConfigPath: resolvedPath}
		cfg, lerr := config.Load(*configPath)
		if lerr != nil {
			if !errors.Is(lerr, os.ErrNotExist) {
				st.ConfigPresent = true
				st.ValidationError = lerr.Error()
				if code, ok := dsl.RefusalCode(lerr); ok {
					st.RefusalCode = code
				}
			}
		} else {
			st.ConfigPresent = true
			if verr := cfg.ValidateDSL(true); verr != nil {
				st.ValidationError = verr.Error()
				if code, ok := dsl.RefusalCode(verr); ok {
					st.RefusalCode = code
				}
			} else {
				st.Valid = true
			}
			st.CatalogCount = len(cfg.Catalog)
			for id := range cfg.Catalog {
				st.CatalogIDs = append(st.CatalogIDs, id)
			}
			sort.Strings(st.CatalogIDs)
			st.Rules = cfg.RoutingRules()
			st.RulesCount = len(st.Rules)
			st.BypassSuffixes = len(cfg.NormalizedBypassSuffixes())
			st.DirectRoutes = len(cfg.NormalizedRoutes())
			st.KnownTunnels = cfg.KnownTunnels()
			st.DirectDNS = cfg.DirectResolver()
			st.ProxyDNS = cfg.ProxyResolver()
			st.DNSStrategy = cfg.DNSStrategy()
			st.FlushWebKitNetworking = cfg.FlushWebKitNetworking()
			st.TunMTU = cfg.TunMTU()
			st.TunRouteExcludes = effectiveStaticRouteExcludes(cfg)
			if fc, ferr := cfg.FailClosedPolicy(); ferr == nil {
				st.GuardEnabled = fc.Enabled
				st.AllowedTunnels = fc.AllowedTunnels
				for _, svc := range fc.Services {
					st.GuardServices = append(st.GuardServices, svc.Name)
				}
			}
		}
		status = st
	}

	if *asJSON {
		payload := map[string]any{
			"schema_version": configuratorSchemaVersion,
			"command_prefix": prefix,
			"config_path":    resolvedPath,
			"operators":      dsl.SchemaOperators(),
			"examples": []string{
				`satisfiesAll(hasSuffix(".com"), labelPrefix("fin-", "banka"))`,
				`satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(labelPrefix("fin-", "banka", "bankb", "fina", "finb", "finx", "shopa"), contains("banka", "fin-static", "bankb", "fina-online", "finb-online")))`,
				`satisfiesAll(ref("ai-providers"), not(inTunnel("amnezia/us", "phantombot/us")))`,
			},
			"refusal_codes": []string{
				dsl.RefusalInvalidDSL,
				dsl.RefusalUnknownRef,
				dsl.RefusalCycleDetected,
				dsl.RefusalUnknownTunnel,
			},
		}
		if status != nil {
			payload["status"] = status
		}
		return writeConfigJSON(a.stdout, payload)
	}

	fmt.Fprintf(a.stdout, "# WaveTun Configurator Operating Guide (%s)\n\n", configuratorSchemaVersion)
	fmt.Fprintf(a.stdout, "- **Single Source of Truth Config:** `%s`\n", resolvedPath)
	fmt.Fprintln(a.stdout, "- **Resolution Precedence:** `--config <path>` -> `$WAVE_TUN_CONFIG` (fallback `$TUN_WAVE_CONFIG`, `$VLESS_TUN_CONFIG`) -> `~/.config/wave-tun/config.json` (fallback `~/.config/tun-wave/config.json`, `~/.config/vless-tun/config.json`)")
	fmt.Fprintln(a.stdout, "- **Mutation Guarantees:** Strict DSL & acyclic ref validation -> preview -> atomic `0600` write -> automatic hot-reconcile (unless `--no-apply` or `--dry-run`).")
	fmt.Fprintf(a.stdout, "- **Refusal Codes:** `%s`, `%s`, `%s`, `%s`\n\n",
		dsl.RefusalInvalidDSL, dsl.RefusalUnknownRef, dsl.RefusalCycleDetected, dsl.RefusalUnknownTunnel)

	fmt.Fprintln(a.stdout, "## Predicate DSL Operators")
	for _, op := range dsl.SchemaOperators() {
		aliasText := ""
		if len(op.Aliases) > 0 {
			aliasText = " (aliases: " + strings.Join(op.Aliases, ", ") + ")"
		}
		fmt.Fprintf(a.stdout, "- `%s`%s [%s]: %s\n  Example: `%s`\n", op.Name, aliasText, op.Category, op.Description, op.Example)
	}
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "## Composite Examples")
	fmt.Fprintln(a.stdout, "- `satisfiesAll(hasSuffix(\".com\"), labelPrefix(\"fin-\", \"banka\"))`")
	fmt.Fprintln(a.stdout, "- `satisfiesAll(hasSuffix(\".com\", \".st\"), satisfiesAny(labelPrefix(\"fin-\", \"banka\", \"bankb\", \"fina\", \"finb\", \"finx\", \"shopa\"), contains(\"banka\", \"fin-static\", \"bankb\", \"fina-online\", \"finb-online\")))`")
	fmt.Fprintln(a.stdout, "- `satisfiesAll(ref(\"ai-providers\"), not(inTunnel(\"amnezia/us\", \"phantombot/us\")))`")
	fmt.Fprintln(a.stdout)

	fmt.Fprintln(a.stdout, "## Commands")
	fmt.Fprintf(a.stdout, "- Discover schema: `%s schema`\n", prefix)
	fmt.Fprintf(a.stdout, "- Query state: `%s query <config.get|rules.list|catalog.list|guards.list|tunnels.list|tunnel.get|dns.get|tun.get|rules.eval>`\n", prefix)
	fmt.Fprintf(a.stdout, "- Evaluate host: `%s eval <host> [--tunnel amnezia/us] [--json]`\n", prefix)
	fmt.Fprintf(a.stdout, "- Configure direct/proxy DNS & WebKit flush: `%s dns get` | `%s dns direct set --address <ip> --port 53 --type udp` | `%s dns proxy set ...` | `%s dns strategy set <strategy>` | `%s dns webkit-flush set <true|false>`\n", prefix, prefix, prefix, prefix, prefix)
	fmt.Fprintf(a.stdout, "- Configure TUN MTU & route excludes: `%s tun get` | `%s tun set --mtu 1400` | `%s tun exclude add|remove <cidr...>`\n", prefix, prefix, prefix)
	fmt.Fprintf(a.stdout, "- Configure per-tunnel auto_reconnect: `%s tunnel list` | `%s tunnel auto-reconnect set <server|server/profile> <true|false>`\n", prefix, prefix)
	fmt.Fprintf(a.stdout, "- Upsert rule: `%s rule upsert --id <id> --when \"<dsl>\" --action direct|proxy|reject [--description \"...\"] [--no-apply] [--dry-run]`\n", prefix)
	fmt.Fprintf(a.stdout, "- Delete rule: `%s rule delete --id <id> [--no-apply]`\n", prefix)
	fmt.Fprintf(a.stdout, "- Upsert catalog ref: `%s catalog upsert --id <id> --when \"<dsl>\" [--no-apply]`\n", prefix)
	fmt.Fprintf(a.stdout, "- Upsert guard rule: `%s guard upsert --name <name> --when \"<dsl>\" [--allowed-tunnels \"amnezia/us,phantombot/us\"] [--no-apply]`\n", prefix)
	fmt.Fprintf(a.stdout, "- Transactional JSON mutate/batch: `%s mutate '<json>'` | `%s batch '[...]'`\n", prefix, prefix)
	fmt.Fprintf(a.stdout, "- Validate & preview sing-box rules: `%s validate --strict` | `%s preview [--json]`\n", prefix, prefix)

	if status != nil {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "## Live Config Status")
		fmt.Fprintf(a.stdout, "- **Present:** `%t` | **Strict Valid:** `%t`\n", status.ConfigPresent, status.Valid)
		if status.ValidationError != "" {
			fmt.Fprintf(a.stdout, "- **Validation Error:** `%s` (%s)\n", status.ValidationError, status.RefusalCode)
		}
		fmt.Fprintf(a.stdout, "- **Catalog Refs (%d):** %s\n", status.CatalogCount, joinOrNone(status.CatalogIDs))
		fmt.Fprintf(a.stdout, "- **DSL Routing Rules (%d):**\n", status.RulesCount)
		if len(status.Rules) == 0 {
			fmt.Fprintln(a.stdout, "  - (none)")
		} else {
			for _, r := range status.Rules {
				fmt.Fprintf(a.stdout, "  - `%s` [enabled=%t action=%s]: `%s`\n", r.ID, r.IsEnabled(), r.NormalizedAction(), r.When)
			}
		}
		fmt.Fprintf(a.stdout, "- **Direct DNS:** `%s %s:%d` (TUN route exclude: `%s`)\n",
			status.DirectDNS.Type, status.DirectDNS.Address, status.DirectDNS.Port, status.DirectDNS.RouteExcludeCIDR)
		fmt.Fprintf(a.stdout, "- **Proxy DNS:** `%s:%d` (type=%s, tls_server_name=%s, strategy=%s, flush_webkit_networking=%t)\n",
			status.ProxyDNS.Address, status.ProxyDNS.Port,
			defaultIfEmpty(status.ProxyDNS.Type, "auto"),
			defaultIfEmpty(status.ProxyDNS.TLSServerName, "none"),
			defaultIfEmpty(status.DNSStrategy, "auto"),
			status.FlushWebKitNetworking)
		fmt.Fprintf(a.stdout, "- **TUN:** mtu=%d, effective_route_excludes=[%s]\n", status.TunMTU, joinOrNone(status.TunRouteExcludes))
		fmt.Fprintf(a.stdout, "- **Legacy Routing:** bypass_suffixes=%d, direct_routes=%d\n", status.BypassSuffixes, status.DirectRoutes)
		fmt.Fprintf(a.stdout, "- **Fail-Closed Guard:** enabled=%t, services=[%s], allowed_tunnels=[%s]\n",
			status.GuardEnabled, joinOrNone(status.GuardServices), joinOrNone(status.AllowedTunnels))
		fmt.Fprintf(a.stdout, "- **Configured Tunnels (%d):** %s\n", len(status.KnownTunnels), joinOrNone(status.KnownTunnels))
	}
	return 0
}

func (a *App) runConfigSchema(args []string) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{"config": true})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("config schema", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	if a.rejectExtraArgs(fs, a.configCmdPrefix()+" schema [--config path]") {
		return 2
	}
	resolvedPath, _ := config.ResolveLoadPath(*configPath)

	schema := map[string]any{
		"schema_version": configuratorSchemaVersion,
		"config_path":    resolvedPath,
		"config_path_precedence": []string{
			"--config <path>",
			"$WAVE_TUN_CONFIG",
			"$TUN_WAVE_CONFIG",
			"$VLESS_TUN_CONFIG",
			"~/.config/wave-tun/config.json",
			"~/.config/tun-wave/config.json",
			"~/.config/vless-tun/config.json",
		},
		"dsl": map[string]any{
			"supports_string_expr": true,
			"supports_json_ast":    true,
			"max_parse_depth":      dsl.MaxParseDepth,
			"max_resolve_depth":    dsl.MaxResolveDepth,
			"max_resolved_nodes":   dsl.MaxResolvedNodes,
			"operators":            dsl.SchemaOperators(),
		},
		"config_fields": map[string]any{
			"catalog": map[string]any{
				"type":        "map<id, string | json_ast | {when?, tunnels?, description?}>",
				"description": "Shared reusable named DSL predicates or tunnel groups referenced via ref(\"<id>\").",
			},
			"routing.rules": map[string]any{
				"type": "array<{id, when, action, outbound?, dns_server?, enabled?, description?}>",
				"actions": []string{
					config.RoutingActionDirect,
					config.RoutingActionProxy,
					config.RoutingActionReject,
				},
				"allowed_outbounds":   []string{"direct", "proxy", "block"},
				"allowed_dns_servers": []string{"dns-direct", "dns-proxy"},
				"description":         "Ordered algebraic DSL routing rules compiled to both Go evaluator and native sing-box DNS/route rules.",
			},
			"routing.bypass_suffixes":         "Legacy domain suffixes routed direct (preserved for backward compatibility).",
			"routing.bypass_exclude_suffixes": "Domain suffixes forced through proxy even when matching bypasses.",
			"routing.routes":                  "Legacy CIDR prefixes routed direct and excluded from TUN routes.",
			"routing.direct_process_names":    "Extra local process names bypassed directly around the TUN.",
			"dns.direct_resolver": map[string]any{
				"fields":      []string{"type", "address", "port", "route_exclude_cidr"},
				"defaults":    map[string]any{"type": config.DefaultDirectDNSType, "address": config.DefaultDirectDNSAddress, "port": config.DefaultDirectDNSPort, "route_exclude_cidr": config.DefaultDirectDNSRouteExclude},
				"description": "Loop-free plain UDP/TCP resolver for dns-direct (local is forbidden; route_exclude_cidr defaults to <address>/32 or /128 and must contain address).",
			},
			"dns.proxy_resolver": map[string]any{
				"fields":      []string{"type", "address", "port", "tls_server_name"},
				"description": "In-tunnel resolver for dns-proxy (type tls|tcp|udp|auto; also overridable per servers.<name>.dns and servers.<name>.profiles.<profile>.dns).",
			},
			"dns.strategy":                "Optional sing-box DNS strategy override: prefer_ipv4, ipv4_only, ipv6_only, prefer_ipv6, or auto.",
			"dns.flush_webkit_networking": "Optional boolean (default false). When true on macOS, flushes DNS cache and restarts com.apple.WebKit.Networking right after DNS handoff on tunnel start/reconnect.",
			"network.tun": map[string]any{
				"fields":      []string{"interface_name", "addresses", "stack", "mtu", "route_exclude_address", "fallback_address"},
				"defaults":    map[string]any{"mtu": config.DefaultTunMTU, "fallback_address": config.DefaultTunFallbackAddress},
				"description": "Declarative TUN inbound settings and kernel-level route_exclude_address CIDRs.",
			},
			"fail_closed": map[string]any{
				"fields":      []string{"enabled", "tunnel_interface", "allowed_tunnels", "catalog", "services", "rules"},
				"rule_fields": []string{"name", "domains", "hosts", "cidrs", "allowed_tunnels", "when"},
				"description": "Fail-closed guard definitions supporting optional `when` DSL predicates.",
			},
			"auto_reconnect":                                   "Optional root default boolean (default false) inherited by servers/profiles that omit auto_reconnect.",
			"servers.<name>.auto_reconnect":                    "Per-tunnel boolean toggle (default false) enabling automatic health monitoring and bounded exponential backoff reconnect for this server.",
			"servers.<name>.profiles.<profile>.auto_reconnect": "Optional per-profile boolean override for auto_reconnect (takes precedence over server and root auto_reconnect).",
			"auto_reconnect_policy": map[string]any{
				"fields":      []string{"check_interval", "initial_backoff", "max_backoff", "failure_threshold", "stable_reset_after"},
				"defaults":    formatAutoReconnectPolicyView(config.Default().AutoReconnectPolicy()),
				"description": "Optional health check cadence and bounded exponential backoff parameters shared by per-tunnel monitors.",
			},
		},
		"refusal_codes": map[string]string{
			dsl.RefusalInvalidDSL:    "Invalid DSL syntax, unknown operator, invalid argument, invalid regex/CIDR, or schema violation.",
			dsl.RefusalUnknownRef:    "Catalog ref(\"<id>\") does not exist in config.json -> catalog.",
			dsl.RefusalCycleDetected: "Direct or transitive cycle detected in catalog ref(\"<id>\") graph.",
			dsl.RefusalUnknownTunnel: "Tunnel identifier in inTunnel(...) or allowed_tunnels is not configured in servers.",
		},
		"query_ops": map[string]any{
			"config.get":   map[string]any{"description": "Return redacted single-source-of-truth config summary."},
			"rules.list":   map[string]any{"description": "List DSL routing.rules and legacy bypass_suffixes/routes."},
			"catalog.list": map[string]any{"description": "List all catalog entries with canonical expressions and dependency refs."},
			"guards.list":  map[string]any{"description": "List fail_closed guard policy, services, and DSL rules."},
			"tunnels.list": map[string]any{"description": "List configured tunnel servers, profiles, auto_reconnect state, current selection, and stack."},
			"tunnel.get":   map[string]any{"params": []string{"tunnel|selector?"}, "description": "Inspect one tunnel's effective auto_reconnect state and policy (or list all tunnels when omitted)."},
			"dns.get":      map[string]any{"description": "Inspect effective direct_resolver, proxy_resolver, and DNS strategy."},
			"tun.get":      map[string]any{"description": "Inspect TUN interface, MTU, stack, fallback_address, and explicit/effective route_exclude_address."},
			"rules.eval":   map[string]any{"params": []string{"host", "ips?", "tunnels?"}, "description": "Evaluate host/IP/tunnel through guards, DSL rules, and legacy routing with full ExplainTrace."},
		},
		"mutate_ops": map[string]any{
			"rules.upsert":               map[string]any{"params": []string{"id", "when", "action", "outbound?", "dns_server?", "enabled?", "description?"}},
			"rules.delete":               map[string]any{"params": []string{"id"}},
			"catalog.upsert":             map[string]any{"params": []string{"id", "when?", "tunnels?", "description?"}},
			"catalog.delete":             map[string]any{"params": []string{"id"}},
			"guards.upsert":              map[string]any{"params": []string{"name", "when?", "domains?", "hosts?", "cidrs?", "allowed_tunnels?"}},
			"guards.delete":              map[string]any{"params": []string{"name"}},
			"dns.direct.set":             map[string]any{"params": []string{"address?", "port?", "type?", "route_exclude_cidr?"}},
			"dns.proxy.set":              map[string]any{"params": []string{"address?", "port?", "type?", "tls_server_name?"}},
			"dns.strategy.set":           map[string]any{"params": []string{"strategy"}},
			"dns.webkit_flush.set":       map[string]any{"params": []string{"flush_webkit_networking|enabled"}},
			"tun.set":                    map[string]any{"params": []string{"mtu?", "stack?", "fallback_address?"}},
			"tun.exclude.add":            map[string]any{"params": []string{"cidrs"}},
			"tun.exclude.remove":         map[string]any{"params": []string{"cidrs"}},
			"routing.processes.set":      map[string]any{"params": []string{"process_names"}},
			"tunnels.auto_reconnect.set": map[string]any{"params": []string{"tunnel|selector", "auto_reconnect|enabled"}},
			"tx.batch":                   map[string]any{"params": []string{"ops"}},
		},
	}
	return writeConfigJSON(a.stdout, schema)
}

func (a *App) runConfigQuery(args []string) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{
		"config": true,
		"host":   true,
		"ip":     true,
		"tunnel": true,
	})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("config query", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	hostFlag := fs.String("host", "", "Target hostname or IP for rules.eval")
	ipFlag := fs.String("ip", "", "Optional comma-separated resolved IP(s) for rules.eval")
	tunnelFlag := fs.String("tunnel", "", "Optional comma-separated active tunnel identifier(s) for rules.eval")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) == 0 || len(pos) > 2 {
		fmt.Fprintf(a.stderr, "usage: %s query <config.get|rules.list|catalog.list|guards.list|tunnels.list|tunnel.get|dns.get|tun.get|rules.eval> [json] [--host host] [--tunnel id] [--config path]\n", a.configCmdPrefix())
		return 2
	}
	op := strings.ToLower(strings.TrimSpace(pos[0]))
	var rawParams []byte
	if len(pos) > 1 {
		rawParams = []byte(strings.TrimSpace(pos[1]))
	}
	resolvedPath, err := config.ResolveLoadPath(*configPath)
	if err != nil {
		return a.emitRefusal(true, "", err)
	}
	cfg, err := config.Load(resolvedPath)
	if err != nil {
		return a.emitRefusal(true, resolvedPath, err)
	}

	switch op {
	case "config.get":
		return writeConfigJSON(a.stdout, redactedConfigView(resolvedPath, cfg))
	case "rules.list":
		return writeConfigJSON(a.stdout, map[string]any{
			"config_path":             resolvedPath,
			"rules":                   cfg.RoutingRules(),
			"top_level_rules":         cfg.Routing.Rules,
			"bypass_suffixes":         cfg.NormalizedBypassSuffixes(),
			"bypass_exclude_suffixes": cfg.NormalizedBypassExcludes(),
			"routes":                  cfg.NormalizedRoutes(),
		})
	case "catalog.list":
		entries, cerr := buildCatalogListView(cfg)
		if cerr != nil {
			return a.emitRefusal(true, resolvedPath, cerr)
		}
		return writeConfigJSON(a.stdout, map[string]any{
			"config_path": resolvedPath,
			"entries":     entries,
		})
	case "guards.list":
		return writeConfigJSON(a.stdout, buildGuardsView(resolvedPath, cfg))
	case "tunnels.list":
		return writeConfigJSON(a.stdout, buildTunnelsView(resolvedPath, cfg))
	case "tunnel.get":
		sel := strings.TrimSpace(*tunnelFlag)
		if len(rawParams) > 0 {
			var p struct {
				Tunnel   string `json:"tunnel"`
				Selector string `json:"selector"`
			}
			dec := json.NewDecoder(bytes.NewReader(rawParams))
			dec.DisallowUnknownFields()
			if derr := dec.Decode(&p); derr != nil {
				return a.emitRefusal(true, resolvedPath, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid tunnel.get params: %v", derr)))
			}
			var trailing any
			if terr := dec.Decode(&trailing); !errors.Is(terr, io.EOF) {
				return a.emitRefusal(true, resolvedPath, dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token in tunnel.get params"))
			}
			if strings.TrimSpace(p.Tunnel) != "" {
				sel = strings.TrimSpace(p.Tunnel)
			} else if strings.TrimSpace(p.Selector) != "" {
				sel = strings.TrimSpace(p.Selector)
			}
		}
		if sel == "" {
			return writeConfigJSON(a.stdout, buildTunnelAutoReconnectList(resolvedPath, cfg))
		}
		view, verr := buildSingleTunnelView(resolvedPath, cfg, sel)
		if verr != nil {
			return a.emitRefusal(true, resolvedPath, verr)
		}
		return writeConfigJSON(a.stdout, view)
	case "dns.get":
		return writeConfigJSON(a.stdout, buildDNSView(resolvedPath, cfg))
	case "tun.get":
		return writeConfigJSON(a.stdout, buildTUNView(resolvedPath, cfg))
	case "rules.eval":
		host := strings.TrimSpace(*hostFlag)
		ips := splitCommaList(*ipFlag)
		tunnels := splitCommaList(*tunnelFlag)
		if len(rawParams) > 0 {
			var p struct {
				Host    string   `json:"host"`
				IPs     []string `json:"ips"`
				Tunnels []string `json:"tunnels"`
			}
			dec := json.NewDecoder(bytes.NewReader(rawParams))
			dec.DisallowUnknownFields()
			if derr := dec.Decode(&p); derr != nil {
				return a.emitRefusal(true, resolvedPath, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid rules.eval params: %v", derr)))
			}
			var trailing any
			if terr := dec.Decode(&trailing); !errors.Is(terr, io.EOF) {
				return a.emitRefusal(true, resolvedPath, dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token in rules.eval params"))
			}
			if p.Host != "" {
				host = p.Host
			}
			ips = append(ips, p.IPs...)
			tunnels = append(tunnels, p.Tunnels...)
		}
		if host == "" {
			return a.emitRefusal(true, resolvedPath, dsl.NewRefusal(dsl.RefusalInvalidDSL, "rules.eval requires --host <host> or {\"host\": \"...\"}"))
		}
		parsedIPs, ierr := parseIPList(ips)
		if ierr != nil {
			return a.emitRefusal(true, resolvedPath, ierr)
		}
		res, eerr := cfg.EvalHost(host, parsedIPs, tunnels)
		if eerr != nil {
			return a.emitRefusal(true, resolvedPath, eerr)
		}
		return writeConfigJSON(a.stdout, map[string]any{
			"config_path": resolvedPath,
			"result":      res,
		})
	default:
		return a.emitRefusal(true, resolvedPath, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("unknown query op %q", op)))
	}
}

func (a *App) runConfigEval(args []string) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{
		"config": true,
		"host":   true,
		"ip":     true,
		"tunnel": true,
	})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("config eval", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	hostFlag := fs.String("host", "", "Target hostname or IP")
	ipFlag := fs.String("ip", "", "Optional comma-separated IP(s)")
	tunnelFlag := fs.String("tunnel", "", "Optional comma-separated active tunnel identifier(s)")
	asJSON := fs.Bool("json", false, "Output structured JSON")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	host := strings.TrimSpace(*hostFlag)
	if host == "" && fs.NArg() == 1 {
		host = strings.TrimSpace(fs.Arg(0))
	} else if (host != "" && fs.NArg() > 0) || fs.NArg() > 1 {
		fmt.Fprintf(a.stderr, "usage: %s eval <host> [--ip ip] [--tunnel id] [--config path] [--json]\n", a.configCmdPrefix())
		return 2
	}
	if host == "" {
		fmt.Fprintf(a.stderr, "usage: %s eval <host> [--ip ip] [--tunnel id] [--config path] [--json]\n", a.configCmdPrefix())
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
	parsedIPs, err := parseIPList(splitCommaList(*ipFlag))
	if err != nil {
		return a.emitRefusal(*asJSON, resolvedPath, err)
	}
	tunnels := splitCommaList(*tunnelFlag)
	res, err := cfg.EvalHost(host, parsedIPs, tunnels)
	if err != nil {
		return a.emitRefusal(*asJSON, resolvedPath, err)
	}
	if *asJSON {
		return writeConfigJSON(a.stdout, map[string]any{
			"config_path": resolvedPath,
			"result":      res,
		})
	}
	fmt.Fprintf(a.stdout, "host: %s\n", res.Host)
	if len(res.IPs) > 0 {
		fmt.Fprintf(a.stdout, "ips: %s\n", strings.Join(res.IPs, ", "))
	}
	if len(res.ActiveTunnels) > 0 {
		fmt.Fprintf(a.stdout, "active_tunnels: %s\n", strings.Join(res.ActiveTunnels, ", "))
	}
	fmt.Fprintf(a.stdout, "action: %s\n", res.Action)
	fmt.Fprintf(a.stdout, "outbound: %s\n", res.Outbound)
	fmt.Fprintf(a.stdout, "dns_server: %s\n", res.DNSServer)
	fmt.Fprintf(a.stdout, "matched_source: %s\n", res.MatchedSource)
	if res.MatchedRuleID != "" {
		fmt.Fprintf(a.stdout, "matched_rule_id: %s\n", res.MatchedRuleID)
	}
	if res.MatchedDetail != "" {
		fmt.Fprintf(a.stdout, "matched_detail: %s\n", res.MatchedDetail)
	}
	fmt.Fprintf(a.stdout, "guard: enabled=%t protected=%t blocked=%t", res.Guard.Enabled, res.Guard.Protected, res.Guard.Blocked)
	if res.Guard.MatchedService != "" {
		fmt.Fprintf(a.stdout, " service=%s", res.Guard.MatchedService)
	}
	fmt.Fprintln(a.stdout)
	if res.WinningTrace != nil {
		fmt.Fprintln(a.stdout, "trace:")
		printExplainTrace(a.stdout, *res.WinningTrace, "  ")
	}
	return 0
}

func printExplainTrace(w io.Writer, t dsl.ExplainTrace, indent string) {
	refPart := ""
	if t.RefID != "" {
		refPart = fmt.Sprintf(" [ref:%s]", t.RefID)
	}
	valPart := ""
	if len(t.Values) > 0 {
		valPart = fmt.Sprintf("(%s)", strings.Join(t.Values, ", "))
	}
	fmt.Fprintf(w, "%s- %s%s%s => %t (%s)\n", indent, t.Op, valPart, refPart, t.Matched, t.Reason)
	for _, c := range t.Children {
		printExplainTrace(w, c, indent+"  ")
	}
}

type mutateOpWire struct {
	Op string `json:"op"`

	// Rule fields (nested or flat)
	Rule        *config.RoutingRule `json:"rule,omitempty"`
	ID          string              `json:"id,omitempty"`
	When        string              `json:"when,omitempty"`
	Action      string              `json:"action,omitempty"`
	Outbound    string              `json:"outbound,omitempty"`
	DNSServer   string              `json:"dns_server,omitempty"`
	Enabled     *bool               `json:"enabled,omitempty"`
	Description string              `json:"description,omitempty"`

	// Catalog fields (nested or flat)
	Entry   *config.CatalogEntry `json:"entry,omitempty"`
	Tunnels []string             `json:"tunnels,omitempty"`

	// Guard fields (nested or flat)
	Guard          *failclosed.Service `json:"guard,omitempty"`
	Name           string              `json:"name,omitempty"`
	Domains        []string            `json:"domains,omitempty"`
	Hosts          []string            `json:"hosts,omitempty"`
	CIDRs          []string            `json:"cidrs,omitempty"`
	AllowedTunnels []string            `json:"allowed_tunnels,omitempty"`

	// DNS / TUN / Process bypass / Tunnel auto_reconnect fields
	Address               *string  `json:"address,omitempty"`
	Port                  *int     `json:"port,omitempty"`
	ResolverType          *string  `json:"type,omitempty"`
	TLSServerName         *string  `json:"tls_server_name,omitempty"`
	RouteExcludeCIDR      *string  `json:"route_exclude_cidr,omitempty"`
	Strategy              *string  `json:"strategy,omitempty"`
	FlushWebKitNetworking *bool    `json:"flush_webkit_networking,omitempty"`
	MTU                   *int     `json:"mtu,omitempty"`
	Stack                 *string  `json:"stack,omitempty"`
	FallbackAddress       *string  `json:"fallback_address,omitempty"`
	ProcessNames          []string `json:"process_names,omitempty"`
	Tunnel                string   `json:"tunnel,omitempty"`
	Selector              string   `json:"selector,omitempty"`
	AutoReconnect         *bool    `json:"auto_reconnect,omitempty"`

	// Batch ops
	Ops []mutateOpWire `json:"ops,omitempty"`
}

// UnmarshalJSON decodes mutateOpWire strictly while accepting either a DSL string
// or a native JSON AST object for `when`.
func (m *mutateOpWire) UnmarshalJSON(data []byte) error {
	var raw struct {
		Op                    string               `json:"op"`
		Rule                  *config.RoutingRule  `json:"rule,omitempty"`
		ID                    string               `json:"id,omitempty"`
		When                  json.RawMessage      `json:"when,omitempty"`
		Action                string               `json:"action,omitempty"`
		Outbound              string               `json:"outbound,omitempty"`
		DNSServer             string               `json:"dns_server,omitempty"`
		Enabled               *bool                `json:"enabled,omitempty"`
		Description           string               `json:"description,omitempty"`
		Entry                 *config.CatalogEntry `json:"entry,omitempty"`
		Tunnels               []string             `json:"tunnels,omitempty"`
		Guard                 *failclosed.Service  `json:"guard,omitempty"`
		Name                  string               `json:"name,omitempty"`
		Domains               []string             `json:"domains,omitempty"`
		Hosts                 []string             `json:"hosts,omitempty"`
		CIDRs                 []string             `json:"cidrs,omitempty"`
		AllowedTunnels        []string             `json:"allowed_tunnels,omitempty"`
		Address               *string              `json:"address,omitempty"`
		Port                  *int                 `json:"port,omitempty"`
		ResolverType          *string              `json:"type,omitempty"`
		TLSServerName         *string              `json:"tls_server_name,omitempty"`
		RouteExcludeCIDR      *string              `json:"route_exclude_cidr,omitempty"`
		Strategy              *string              `json:"strategy,omitempty"`
		FlushWebKitNetworking *bool                `json:"flush_webkit_networking,omitempty"`
		MTU                   *int                 `json:"mtu,omitempty"`
		Stack                 *string              `json:"stack,omitempty"`
		FallbackAddress       *string              `json:"fallback_address,omitempty"`
		ProcessNames          []string             `json:"process_names,omitempty"`
		Tunnel                string               `json:"tunnel,omitempty"`
		Selector              string               `json:"selector,omitempty"`
		AutoReconnect         *bool                `json:"auto_reconnect,omitempty"`
		Ops                   []mutateOpWire       `json:"ops,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token in mutation op")
	}
	whenStr, err := dsl.UnmarshalDSLString(raw.When)
	if err != nil {
		return err
	}
	*m = mutateOpWire{
		Op:                    raw.Op,
		Rule:                  raw.Rule,
		ID:                    raw.ID,
		When:                  whenStr,
		Action:                raw.Action,
		Outbound:              raw.Outbound,
		DNSServer:             raw.DNSServer,
		Enabled:               raw.Enabled,
		Description:           raw.Description,
		Entry:                 raw.Entry,
		Tunnels:               raw.Tunnels,
		Guard:                 raw.Guard,
		Name:                  raw.Name,
		Domains:               raw.Domains,
		Hosts:                 raw.Hosts,
		CIDRs:                 raw.CIDRs,
		AllowedTunnels:        raw.AllowedTunnels,
		Address:               raw.Address,
		Port:                  raw.Port,
		ResolverType:          raw.ResolverType,
		TLSServerName:         raw.TLSServerName,
		RouteExcludeCIDR:      raw.RouteExcludeCIDR,
		Strategy:              raw.Strategy,
		FlushWebKitNetworking: raw.FlushWebKitNetworking,
		MTU:                   raw.MTU,
		Stack:                 raw.Stack,
		FallbackAddress:       raw.FallbackAddress,
		ProcessNames:          raw.ProcessNames,
		Tunnel:                raw.Tunnel,
		Selector:              raw.Selector,
		AutoReconnect:         raw.AutoReconnect,
		Ops:                   raw.Ops,
	}
	return nil
}

func (a *App) runConfigMutate(args []string, batchMode bool) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{"config": true})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	name := "config mutate"
	if batchMode {
		name = "config batch"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	noApply := fs.Bool("no-apply", false, "Save config without hot-applying via reconcile")
	dryRun := fs.Bool("dry-run", false, "Validate and preview changes without mutating config.json")
	asJSON := fs.Bool("json", false, "Output structured JSON")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(a.stderr, "usage: %s %s <json|-> [--config path] [--no-apply] [--dry-run] [--json]\n", a.configCmdPrefix(), strings.TrimPrefix(name, "config "))
		return 2
	}
	resolvedForErr, _ := config.ResolveLoadPath(*configPath)
	rawArg := strings.TrimSpace(fs.Arg(0))
	var payload []byte
	if rawArg == "-" {
		var rerr error
		payload, rerr = io.ReadAll(io.LimitReader(configStdin, 2<<20))
		if rerr != nil {
			return a.emitRefusal(*asJSON, resolvedForErr, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("read stdin: %v", rerr)))
		}
	} else {
		payload = []byte(rawArg)
	}

	ops, perr := parseMutationOps(payload, batchMode)
	if perr != nil {
		return a.emitRefusal(*asJSON, resolvedForErr, perr)
	}
	reason := "mutate"
	if batchMode || len(ops) > 1 {
		reason = "batch"
	} else if len(ops) == 1 {
		reason = strings.ReplaceAll(ops[0].Op, ".", "_")
	}
	return a.executeConfigMutation(*configPath, ops, reason, *noApply, *dryRun, *asJSON)
}

func parseMutationOps(raw []byte, batchMode bool) ([]mutateOpWire, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "empty mutation JSON payload")
	}
	if trimmed[0] == '[' {
		var ops []mutateOpWire
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ops); err != nil {
			return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid batch JSON array: %v", err))
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token after batch JSON array")
		}
		if len(ops) == 0 {
			return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "batch ops array cannot be empty")
		}
		return flattenBatchOps(ops)
	}
	var single mutateOpWire
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&single); err != nil {
		return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid mutation JSON: %v", err))
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token in mutation JSON")
	}
	if batchMode && single.Op == "" && len(single.Ops) > 0 {
		single.Op = "tx.batch"
	}
	return flattenBatchOps([]mutateOpWire{single})
}

func flattenBatchOps(ops []mutateOpWire) ([]mutateOpWire, error) {
	var out []mutateOpWire
	for _, op := range ops {
		opName := strings.ToLower(strings.TrimSpace(op.Op))
		if opName == "tx.batch" {
			if len(op.Ops) == 0 {
				return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "tx.batch requires non-empty ops array")
			}
			nested, err := flattenBatchOps(op.Ops)
			if err != nil {
				return nil, err
			}
			out = append(out, nested...)
			continue
		}
		if opName == "" {
			return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, "mutation op is required")
		}
		op.Op = opName
		out = append(out, op)
	}
	return out, nil
}

func (a *App) runConfigRule(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s rule list|upsert|delete|eval ...\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config rule list", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" rule list [--config path] [--json]") {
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
		rules := cfg.RoutingRules()
		if *asJSON {
			return writeConfigJSON(a.stdout, map[string]any{"config_path": resolvedPath, "rules": rules})
		}
		if len(rules) == 0 {
			fmt.Fprintln(a.stdout, "routing.rules: (none)")
			return 0
		}
		for _, r := range rules {
			fmt.Fprintf(a.stdout, "- %s [enabled=%t action=%s]: %s\n", r.ID, r.IsEnabled(), r.NormalizedAction(), r.When)
			if r.Description != "" {
				fmt.Fprintf(a.stdout, "    description: %s\n", r.Description)
			}
		}
		return 0

	case "eval":
		return a.runConfigEval(rest)

	case "upsert":
		norm, err := normalizeConfigArgs(rest, map[string]bool{
			"config":      true,
			"id":          true,
			"when":        true,
			"action":      true,
			"outbound":    true,
			"dns-server":  true,
			"description": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config rule upsert", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		id := fs.String("id", "", "Rule ID")
		when := fs.String("when", "", "DSL predicate expression")
		action := fs.String("action", "", "Action: direct|proxy|reject")
		outbound := fs.String("outbound", "", "Optional explicit sing-box outbound tag")
		dnsServer := fs.String("dns-server", "", "Optional explicit sing-box DNS server tag")
		enabledFlag := fs.Bool("enabled", true, "Whether the rule is enabled")
		description := fs.String("description", "", "Optional human description")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" rule upsert --id <id> --when \"<dsl>\" --action direct|proxy|reject [--config path]") {
			return 2
		}
		var enabledPtr *bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "enabled" {
				v := *enabledFlag
				enabledPtr = &v
			}
		})
		op := mutateOpWire{
			Op:          "rules.upsert",
			ID:          strings.TrimSpace(*id),
			When:        strings.TrimSpace(*when),
			Action:      strings.TrimSpace(*action),
			Outbound:    strings.TrimSpace(*outbound),
			DNSServer:   strings.TrimSpace(*dnsServer),
			Enabled:     enabledPtr,
			Description: strings.TrimSpace(*description),
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "rules_upsert", *noApply, *dryRun, *asJSON)

	case "delete", "rm":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true, "id": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config rule delete", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		id := fs.String("id", "", "Rule ID to delete")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		ruleID := strings.TrimSpace(*id)
		if ruleID == "" && fs.NArg() == 1 {
			ruleID = strings.TrimSpace(fs.Arg(0))
		} else if (ruleID != "" && fs.NArg() > 0) || fs.NArg() > 1 {
			fmt.Fprintf(a.stderr, "usage: %s rule delete --id <id> [--config path]\n", a.configCmdPrefix())
			return 2
		}
		op := mutateOpWire{Op: "rules.delete", ID: ruleID}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "rules_delete", *noApply, *dryRun, *asJSON)

	default:
		fmt.Fprintf(a.stderr, "unknown rule subcommand %q; use list, upsert, delete, or eval\n", sub)
		return 2
	}
}

func (a *App) runConfigCatalog(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s catalog list|upsert|delete ...\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config catalog list", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" catalog list [--config path] [--json]") {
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
		entries, err := buildCatalogListView(cfg)
		if err != nil {
			return a.emitRefusal(*asJSON, resolvedPath, err)
		}
		if *asJSON {
			return writeConfigJSON(a.stdout, map[string]any{"config_path": resolvedPath, "entries": entries})
		}
		if len(entries) == 0 {
			fmt.Fprintln(a.stdout, "catalog: (none)")
			return 0
		}
		for _, e := range entries {
			fmt.Fprintf(a.stdout, "- %s: %s\n", e.ID, e.When)
			if e.Description != "" {
				fmt.Fprintf(a.stdout, "    description: %s\n", e.Description)
			}
		}
		return 0

	case "upsert":
		norm, err := normalizeConfigArgs(rest, map[string]bool{
			"config":      true,
			"id":          true,
			"when":        true,
			"tunnels":     true,
			"description": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config catalog upsert", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		id := fs.String("id", "", "Catalog ID")
		when := fs.String("when", "", "DSL predicate expression")
		tunnels := fs.String("tunnels", "", "Optional comma-separated tunnel list (alternative to --when)")
		description := fs.String("description", "", "Optional description")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" catalog upsert --id <id> --when \"<dsl>\" [--config path]") {
			return 2
		}
		op := mutateOpWire{
			Op:          "catalog.upsert",
			ID:          strings.TrimSpace(*id),
			When:        strings.TrimSpace(*when),
			Tunnels:     splitCommaList(*tunnels),
			Description: strings.TrimSpace(*description),
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "catalog_upsert", *noApply, *dryRun, *asJSON)

	case "delete", "rm":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true, "id": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config catalog delete", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		id := fs.String("id", "", "Catalog ID to delete")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		catID := strings.TrimSpace(*id)
		if catID == "" && fs.NArg() == 1 {
			catID = strings.TrimSpace(fs.Arg(0))
		} else if (catID != "" && fs.NArg() > 0) || fs.NArg() > 1 {
			fmt.Fprintf(a.stderr, "usage: %s catalog delete --id <id> [--config path]\n", a.configCmdPrefix())
			return 2
		}
		op := mutateOpWire{Op: "catalog.delete", ID: catID}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "catalog_delete", *noApply, *dryRun, *asJSON)

	default:
		fmt.Fprintf(a.stderr, "unknown catalog subcommand %q; use list, upsert, or delete\n", sub)
		return 2
	}
}

func (a *App) runConfigGuard(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s guard list|upsert|delete ...\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config guard list", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" guard list [--config path] [--json]") {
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
		view := buildGuardsView(resolvedPath, cfg)
		if *asJSON {
			return writeConfigJSON(a.stdout, view)
		}
		fc, _ := cfg.FailClosedPolicy()
		fmt.Fprintf(a.stdout, "fail_closed: enabled=%t allowed_tunnels=[%s]\n", fc.Enabled, joinOrNone(fc.AllowedTunnels))
		for _, svc := range fc.Services {
			fmt.Fprintf(a.stdout, "- %s domains=%d hosts=%d cidrs=%d", svc.Name, len(svc.Domains), len(svc.Hosts), len(svc.CIDRs))
			if svc.When != "" {
				fmt.Fprintf(a.stdout, " when=%q", svc.When)
			}
			if len(svc.AllowedTunnels) > 0 {
				fmt.Fprintf(a.stdout, " allowed_tunnels=[%s]", strings.Join(svc.AllowedTunnels, ", "))
			}
			fmt.Fprintln(a.stdout)
		}
		return 0

	case "upsert":
		norm, err := normalizeConfigArgs(rest, map[string]bool{
			"config":          true,
			"name":            true,
			"when":            true,
			"domains":         true,
			"hosts":           true,
			"cidrs":           true,
			"allowed-tunnels": true,
		})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config guard upsert", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		name := fs.String("name", "", "Fail-closed guard rule name")
		when := fs.String("when", "", "Optional DSL predicate expression")
		domains := fs.String("domains", "", "Optional comma-separated domain suffixes")
		hosts := fs.String("hosts", "", "Optional comma-separated exact hosts")
		cidrs := fs.String("cidrs", "", "Optional comma-separated CIDRs")
		allowedTunnels := fs.String("allowed-tunnels", "", "Optional comma-separated allowed tunnels")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if a.rejectExtraArgs(fs, a.configCmdPrefix()+" guard upsert --name <name> [--when \"<dsl>\"] [--config path]") {
			return 2
		}
		op := mutateOpWire{
			Op:             "guards.upsert",
			Name:           strings.TrimSpace(*name),
			When:           strings.TrimSpace(*when),
			Domains:        splitCommaList(*domains),
			Hosts:          splitCommaList(*hosts),
			CIDRs:          splitCommaList(*cidrs),
			AllowedTunnels: splitCommaList(*allowedTunnels),
		}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "guards_upsert", *noApply, *dryRun, *asJSON)

	case "delete", "rm":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true, "name": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config guard delete", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		name := fs.String("name", "", "Fail-closed guard rule name to delete")
		noApply := fs.Bool("no-apply", false, "Save without hot-reconcile")
		dryRun := fs.Bool("dry-run", false, "Validate and preview without saving")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		ruleName := strings.TrimSpace(*name)
		if ruleName == "" && fs.NArg() == 1 {
			ruleName = strings.TrimSpace(fs.Arg(0))
		} else if (ruleName != "" && fs.NArg() > 0) || fs.NArg() > 1 {
			fmt.Fprintf(a.stderr, "usage: %s guard delete --name <name> [--config path]\n", a.configCmdPrefix())
			return 2
		}
		op := mutateOpWire{Op: "guards.delete", Name: ruleName}
		return a.executeConfigMutation(*configPath, []mutateOpWire{op}, "guards_delete", *noApply, *dryRun, *asJSON)

	default:
		fmt.Fprintf(a.stderr, "unknown guard subcommand %q; use list, upsert, or delete\n", sub)
		return 2
	}
}

func (a *App) runConfigValidate(args []string) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{"config": true})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	strict := fs.Bool("strict", false, "Enable strict tunnel & sing-box compilation validation")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	if a.rejectExtraArgs(fs, a.configCmdPrefix()+" validate [--strict] [--config path] [--json]") {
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
	if err := cfg.ValidateDSL(*strict); err != nil {
		return a.emitRefusal(*asJSON, resolvedPath, err)
	}
	if err := verifySingBoxRenderConformance(cfg); err != nil {
		return a.emitRefusal(*asJSON, resolvedPath, err)
	}
	if *asJSON {
		return writeConfigJSON(a.stdout, map[string]any{
			"verdict":       "Admit",
			"valid":         true,
			"strict":        *strict,
			"config_path":   resolvedPath,
			"catalog_count": len(cfg.Catalog),
			"rules_count":   len(cfg.RoutingRules()),
		})
	}
	fmt.Fprintf(a.stdout, "validate (%s): OK (strict=%t catalog=%d rules=%d)\n", resolvedPath, *strict, len(cfg.Catalog), len(cfg.RoutingRules()))
	return 0
}

func (a *App) runConfigPreview(args []string) int {
	norm, err := normalizeConfigArgs(args, map[string]bool{"config": true, "tunnel": true})
	if err != nil {
		fmt.Fprintln(a.stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("config preview", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	tunnelFlag := fs.String("tunnel", "", "Optional comma-separated active tunnel identifier(s)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(norm); err != nil {
		return 2
	}
	if a.rejectExtraArgs(fs, a.configCmdPrefix()+" preview [--tunnel id] [--config path] [--json]") {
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
	tunnels := splitCommaList(*tunnelFlag)
	if len(tunnels) == 0 {
		tunnels = defaultPreviewTunnels(cfg)
	}
	bundle, err := singbox.CompileConfigDSL(cfg, tunnels, true)
	if err != nil {
		return a.emitRefusal(*asJSON, resolvedPath, err)
	}
	directDNS := cfg.DirectResolver()
	proxyDNS := cfg.ProxyResolver()
	tunExcludes := effectiveStaticRouteExcludes(cfg)
	payload := map[string]any{
		"config_path":                 resolvedPath,
		"active_tunnels":              tunnels,
		"dns_direct":                  directDNS,
		"dns_proxy":                   proxyDNS,
		"dns_strategy":                cfg.DNSStrategy(),
		"dns_flush_webkit_networking": cfg.FlushWebKitNetworking(),
		"tun_mtu":                     cfg.TunMTU(),
		"tun_route_exclude_address":   tunExcludes,
		"compiled_guard_dns":          bundle.GuardBlockDNSRules,
		"compiled_guard_route":        bundle.GuardBlockRouteRules,
		"compiled_guard_exc_dns":      bundle.GuardProxyDNSRules,
		"compiled_guard_exc_route":    bundle.GuardProxyRouteRules,
		"compiled_dns_rules":          bundle.RoutingDNSRules,
		"compiled_route_rules":        bundle.RoutingRouteRules,
		"rules":                       bundle.Preview,
	}
	if *asJSON {
		return writeConfigJSON(a.stdout, payload)
	}
	fmt.Fprintf(a.stdout, "preview (%s) active_tunnels=[%s]\n", resolvedPath, joinOrNone(tunnels))
	fmt.Fprintf(a.stdout, "  dns-direct: %s %s:%d (tun exclude: %s)\n", directDNS.Type, directDNS.Address, directDNS.Port, directDNS.RouteExcludeCIDR)
	fmt.Fprintf(a.stdout, "  dns-proxy:  %s:%d (type=%s, strategy=%s, flush_webkit_networking=%t)\n", proxyDNS.Address, proxyDNS.Port, defaultIfEmpty(proxyDNS.Type, "auto"), defaultIfEmpty(cfg.DNSStrategy(), "auto"), cfg.FlushWebKitNetworking())
	fmt.Fprintf(a.stdout, "  tun:        mtu=%d route_exclude_address=[%s]\n", cfg.TunMTU(), joinOrNone(tunExcludes))
	if len(bundle.Preview) == 0 {
		fmt.Fprintln(a.stdout, "  (no DSL routing or guard rules configured)")
		return 0
	}
	for _, p := range bundle.Preview {
		fmt.Fprintf(a.stdout, "- [%s] %s action=%s enabled=%t", p.Kind, p.ID, p.Action, p.Enabled)
		if p.Skipped != "" {
			fmt.Fprintf(a.stdout, " skipped=%s", p.Skipped)
		}
		fmt.Fprintln(a.stdout)
		if p.DNSRule != nil {
			b, _ := json.Marshal(p.DNSRule)
			fmt.Fprintf(a.stdout, "    dns.rule:   %s\n", string(b))
		}
		if p.RouteRule != nil {
			b, _ := json.Marshal(p.RouteRule)
			fmt.Fprintf(a.stdout, "    route.rule: %s\n", string(b))
		}
	}
	return 0
}

func defaultPreviewTunnels(cfg config.ProjectConfig) []string {
	var tunnels []string
	if cfg.Current != nil && strings.TrimSpace(cfg.Current.Server) != "" {
		srv := strings.TrimSpace(cfg.Current.Server)
		if prof := strings.TrimSpace(cfg.Current.Profile); prof != "" {
			tunnels = append(tunnels, srv+"/"+prof)
		}
		tunnels = append(tunnels, srv)
		return tunnels
	}
	for _, sel := range cfg.Stack {
		srv, prof, ok := strings.Cut(strings.TrimSpace(sel), "/")
		if srv == "" {
			continue
		}
		if s, exists := cfg.Servers[srv]; exists && isOpenConnectServerCLI(s) {
			continue
		}
		if ok && prof != "" {
			tunnels = append(tunnels, srv+"/"+prof)
		}
		tunnels = append(tunnels, srv)
		break
	}
	return tunnels
}

// acquireConfigMutationLock obtains an advisory flock on a sidecar lock file
// so concurrent agent mutations serialize without losing updates.
func acquireConfigMutationLock(configPath string) (func(), error) {
	lockPath := configPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

type mutatedSections struct {
	catalog             bool
	rules               bool
	directProcesses     bool
	failClosed          bool
	dnsDirect           bool
	dnsProxy            bool
	dnsStrategy         bool
	dnsFlushWebKit      bool
	tunMTU              bool
	tunStack            bool
	tunFallback         bool
	tunExcludes         bool
	tunnelAutoReconnect map[string]bool
}

func (m mutatedSections) needsDataPlaneReconcile() bool {
	return m.catalog || m.rules || m.directProcesses || m.failClosed ||
		m.dnsDirect || m.dnsProxy || m.dnsStrategy || m.dnsFlushWebKit ||
		m.tunMTU || m.tunStack || m.tunFallback || m.tunExcludes
}

// patchConfigRawJSON surgically updates only the mutated sections inside the
// original JSON document, preserving untouched keys, explicit empty slices ([]),
// and unknown fields verbatim.
func patchConfigRawJSON(rawBytes []byte, candidate config.ProjectConfig, dirty mutatedSections) ([]byte, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(rawBytes, &root); err != nil {
		return nil, err
	}
	if root == nil {
		root = map[string]json.RawMessage{}
	}
	if dirty.catalog {
		if len(candidate.Catalog) == 0 {
			delete(root, "catalog")
		} else {
			b, err := json.Marshal(candidate.Catalog)
			if err != nil {
				return nil, err
			}
			root["catalog"] = b
		}
	}
	if dirty.rules || dirty.directProcesses {
		routingObj := map[string]json.RawMessage{}
		if existing, ok := root["routing"]; ok && len(bytes.TrimSpace(existing)) > 0 && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
			if err := json.Unmarshal(existing, &routingObj); err != nil {
				return nil, err
			}
		}
		if dirty.rules {
			if len(candidate.Routing.Rules) == 0 {
				delete(routingObj, "rules")
			} else {
				b, err := json.Marshal(candidate.Routing.Rules)
				if err != nil {
					return nil, err
				}
				routingObj["rules"] = b
			}
		}
		if dirty.directProcesses {
			if len(candidate.Routing.DirectProcessNames) == 0 {
				delete(routingObj, "direct_process_names")
			} else {
				b, err := json.Marshal(candidate.Routing.DirectProcessNames)
				if err != nil {
					return nil, err
				}
				routingObj["direct_process_names"] = b
			}
		}
		if len(routingObj) == 0 {
			delete(root, "routing")
		} else {
			b, err := json.Marshal(routingObj)
			if err != nil {
				return nil, err
			}
			root["routing"] = b
		}
	}
	if dirty.dnsDirect || dirty.dnsProxy || dirty.dnsStrategy || dirty.dnsFlushWebKit {
		dnsObj := map[string]json.RawMessage{}
		if existing, ok := root["dns"]; ok && len(bytes.TrimSpace(existing)) > 0 && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
			if err := json.Unmarshal(existing, &dnsObj); err != nil {
				return nil, err
			}
		}
		if dirty.dnsDirect {
			dr := candidate.DNS.DirectResolver
			if dr.Type == "" && dr.Address == "" && dr.Port == 0 && dr.RouteExcludeCIDR == "" {
				delete(dnsObj, "direct_resolver")
			} else {
				b, err := json.Marshal(dr)
				if err != nil {
					return nil, err
				}
				dnsObj["direct_resolver"] = b
			}
		}
		if dirty.dnsProxy {
			pr := candidate.DNS.ProxyResolver
			if pr.Type == "" && pr.Address == "" && pr.Port == 0 && pr.TLSServerName == "" {
				delete(dnsObj, "proxy_resolver")
			} else {
				b, err := json.Marshal(pr)
				if err != nil {
					return nil, err
				}
				dnsObj["proxy_resolver"] = b
			}
		}
		if dirty.dnsStrategy {
			if strings.TrimSpace(candidate.DNS.Strategy) == "" {
				delete(dnsObj, "strategy")
			} else {
				b, err := json.Marshal(candidate.DNS.Strategy)
				if err != nil {
					return nil, err
				}
				dnsObj["strategy"] = b
			}
		}
		if dirty.dnsFlushWebKit {
			if candidate.DNS.FlushWebKitNetworking == nil {
				delete(dnsObj, "flush_webkit_networking")
			} else {
				b, err := json.Marshal(*candidate.DNS.FlushWebKitNetworking)
				if err != nil {
					return nil, err
				}
				dnsObj["flush_webkit_networking"] = b
			}
		}
		if len(dnsObj) == 0 {
			delete(root, "dns")
		} else {
			b, err := json.Marshal(dnsObj)
			if err != nil {
				return nil, err
			}
			root["dns"] = b
		}
	}
	if dirty.tunMTU || dirty.tunStack || dirty.tunFallback || dirty.tunExcludes {
		netObj := map[string]json.RawMessage{}
		if existing, ok := root["network"]; ok && len(bytes.TrimSpace(existing)) > 0 && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
			if err := json.Unmarshal(existing, &netObj); err != nil {
				return nil, err
			}
		}
		tunObj := map[string]json.RawMessage{}
		if existing, ok := netObj["tun"]; ok && len(bytes.TrimSpace(existing)) > 0 && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
			if err := json.Unmarshal(existing, &tunObj); err != nil {
				return nil, err
			}
		}
		if dirty.tunMTU {
			if candidate.Network.TUN.MTU == 0 {
				delete(tunObj, "mtu")
			} else {
				b, err := json.Marshal(candidate.Network.TUN.MTU)
				if err != nil {
					return nil, err
				}
				tunObj["mtu"] = b
			}
		}
		if dirty.tunStack {
			if strings.TrimSpace(candidate.Network.TUN.Stack) == "" {
				delete(tunObj, "stack")
			} else {
				b, err := json.Marshal(candidate.Network.TUN.Stack)
				if err != nil {
					return nil, err
				}
				tunObj["stack"] = b
			}
		}
		if dirty.tunFallback {
			if strings.TrimSpace(candidate.Network.TUN.FallbackAddress) == "" {
				delete(tunObj, "fallback_address")
			} else {
				b, err := json.Marshal(candidate.Network.TUN.FallbackAddress)
				if err != nil {
					return nil, err
				}
				tunObj["fallback_address"] = b
			}
		}
		if dirty.tunExcludes {
			if len(candidate.Network.TUN.RouteExcludeAddress) == 0 {
				delete(tunObj, "route_exclude_address")
			} else {
				b, err := json.Marshal(candidate.Network.TUN.RouteExcludeAddress)
				if err != nil {
					return nil, err
				}
				tunObj["route_exclude_address"] = b
			}
		}
		if len(tunObj) == 0 {
			delete(netObj, "tun")
		} else {
			b, err := json.Marshal(tunObj)
			if err != nil {
				return nil, err
			}
			netObj["tun"] = b
		}
		if len(netObj) == 0 {
			delete(root, "network")
		} else {
			b, err := json.Marshal(netObj)
			if err != nil {
				return nil, err
			}
			root["network"] = b
		}
	}
	if dirty.failClosed {
		if candidate.FailClosed == nil {
			delete(root, "fail_closed")
		} else {
			fcObj := map[string]json.RawMessage{}
			if existing, ok := root["fail_closed"]; ok && len(bytes.TrimSpace(existing)) > 0 && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
				if err := json.Unmarshal(existing, &fcObj); err != nil {
					return nil, err
				}
			}
			if len(candidate.FailClosed.Rules) == 0 {
				delete(fcObj, "rules")
			} else {
				b, err := json.Marshal(candidate.FailClosed.Rules)
				if err != nil {
					return nil, err
				}
				fcObj["rules"] = b
			}
			if candidate.FailClosed.Services != nil {
				b, err := json.Marshal(candidate.FailClosed.Services)
				if err != nil {
					return nil, err
				}
				fcObj["services"] = b
			}
			b, err := json.Marshal(fcObj)
			if err != nil {
				return nil, err
			}
			root["fail_closed"] = b
		}
	}
	if len(dirty.tunnelAutoReconnect) > 0 {
		serversObj := map[string]json.RawMessage{}
		if existing, ok := root["servers"]; ok && len(bytes.TrimSpace(existing)) > 0 && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
			if err := json.Unmarshal(existing, &serversObj); err != nil {
				return nil, err
			}
		}
		for key, enabled := range dirty.tunnelAutoReconnect {
			srvName, profName, hasProf := strings.Cut(key, "/")
			srvObj := map[string]json.RawMessage{}
			if existingSrv, ok := serversObj[srvName]; ok && len(bytes.TrimSpace(existingSrv)) > 0 && !bytes.Equal(bytes.TrimSpace(existingSrv), []byte("null")) {
				if err := json.Unmarshal(existingSrv, &srvObj); err != nil {
					return nil, err
				}
			}
			bVal, err := json.Marshal(enabled)
			if err != nil {
				return nil, err
			}
			if !hasProf || profName == "" {
				srvObj["auto_reconnect"] = bVal
			} else {
				profilesObj := map[string]json.RawMessage{}
				if existingProfs, ok := srvObj["profiles"]; ok && len(bytes.TrimSpace(existingProfs)) > 0 && !bytes.Equal(bytes.TrimSpace(existingProfs), []byte("null")) {
					if err := json.Unmarshal(existingProfs, &profilesObj); err != nil {
						return nil, err
					}
				}
				profObj := map[string]json.RawMessage{}
				if existingProf, ok := profilesObj[profName]; ok && len(bytes.TrimSpace(existingProf)) > 0 && !bytes.Equal(bytes.TrimSpace(existingProf), []byte("null")) {
					if err := json.Unmarshal(existingProf, &profObj); err != nil {
						return nil, err
					}
				}
				profObj["auto_reconnect"] = bVal
				pb, err := json.Marshal(profObj)
				if err != nil {
					return nil, err
				}
				profilesObj[profName] = pb
				psb, err := json.Marshal(profilesObj)
				if err != nil {
					return nil, err
				}
				srvObj["profiles"] = psb
			}
			sb, err := json.Marshal(srvObj)
			if err != nil {
				return nil, err
			}
			serversObj[srvName] = sb
		}
		b, err := json.Marshal(serversObj)
		if err != nil {
			return nil, err
		}
		root["servers"] = b
	}
	formatted, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(formatted, '\n'), nil
}

func (a *App) executeConfigMutation(configPath string, ops []mutateOpWire, reason string, noApply, dryRun, asJSON bool) int {
	resolvedPath, err := config.ResolveLoadPath(configPath)
	if err != nil {
		return a.emitRefusal(asJSON, "", err)
	}
	if !dryRun {
		unlock, lerr := acquireConfigMutationLock(resolvedPath)
		if lerr == nil {
			defer unlock()
		}
	}

	cfg, rawBefore, resolvedPath, err := config.LoadForEdit(resolvedPath)
	if err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}

	// Mutate an isolated clone so refusal never mutates original state.
	var candidate config.ProjectConfig
	if err := json.Unmarshal(rawBefore, &candidate); err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}
	_ = cfg

	var changes []string
	var dirty mutatedSections
	for _, op := range ops {
		change, aerr := applySingleMutationOp(&candidate, op, &dirty)
		if aerr != nil {
			return a.emitRefusal(asJSON, resolvedPath, aerr)
		}
		changes = append(changes, change)
	}

	patchedBytes, err := patchConfigRawJSON(rawBefore, candidate, dirty)
	if err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}

	// Stage 1-3: parse_dsl -> resolve_refs_acyclic -> validate_strict on the EXACT output bytes.
	loadedAfter, err := config.ValidateRawForPath(patchedBytes, resolvedPath, true)
	if err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}
	if err := verifySingBoxRenderConformance(loadedAfter); err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}
	previewBundle, err := singbox.CompileConfigDSL(loadedAfter, defaultPreviewTunnels(loadedAfter), true)
	if err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}

	// Stage 4: dry-run stops before touching disk.
	if dryRun {
		if asJSON {
			return writeConfigJSON(a.stdout, map[string]any{
				"verdict":     "Admit",
				"dry_run":     true,
				"saved":       false,
				"applied":     false,
				"config_path": resolvedPath,
				"changes":     changes,
				"preview":     previewBundle.Preview,
			})
		}
		fmt.Fprintf(a.stdout, "DRY-RUN ADMIT (%s): %s\n", resolvedPath, strings.Join(changes, "; "))
		return 0
	}

	// Stage 5: atomic write of exact validated bytes with 0600 permissions.
	if err := config.WriteRawAtomic0600(resolvedPath, patchedBytes); err != nil {
		return a.emitRefusal(asJSON, resolvedPath, err)
	}

	// Stage 6: hot-reconcile unless --no-apply or the mutation only updated
	// control-plane metadata (such as per-tunnel auto_reconnect) that the
	// watchdog hot-reloads without restarting active tunnels.
	verdict := "Admit"
	applied := false
	var reconcileOut, reconcileErr string
	if !noApply && !dirty.needsDataPlaneReconcile() && len(dirty.tunnelAutoReconnect) > 0 && loadedAfter.AnyAutoReconnectEnabled() {
		// Control-plane only apply: if active-stack.json tracks active tunnels that now
		// have auto_reconnect=true, ensure the singleton watchdog is running without
		// restarting any live tunnel.
		if fileExists(filepath.Join(loadedAfter.CacheDir, "active-stack.json")) {
			if coord, cerr := a.buildStackCoordinator(loadedAfter, resolvedPath, false); cerr == nil {
				if tracked, terr := coord.TrackedMembers(context.Background()); terr == nil && anyMemberAutoReconnect(loadedAfter, tracked) {
					if pid, already, werr := ensureWatchdogRunningFunc(loadedAfter, resolvedPath, false); werr == nil {
						applied = true
						verdict = "Close"
						if already {
							reconcileOut = fmt.Sprintf("watchdog already running (pid=%d); hot-reloading auto_reconnect", pid)
						} else {
							reconcileOut = fmt.Sprintf("watchdog started (pid=%d) for auto_reconnect", pid)
						}
					}
				}
			}
		}
	}
	if !noApply && dirty.needsDataPlaneReconcile() {
		var recOutBuf, recErrBuf bytes.Buffer
		child := NewWithName(&recOutBuf, &recErrBuf, a.programName)
		recArgs := []string{"--force", "--reason", "configurator_" + reason, "--config", resolvedPath}
		recCode := child.runReconcile(recArgs)
		reconcileOut = strings.TrimSpace(recOutBuf.String())
		reconcileErr = strings.TrimSpace(recErrBuf.String())
		if recCode != 0 {
			if asJSON {
				writeConfigJSON(a.stdout, map[string]any{
					"verdict":          "Admit",
					"saved":            true,
					"applied":          false,
					"config_path":      resolvedPath,
					"changes":          changes,
					"reconcile_output": reconcileOut,
					"reconcile_error":  reconcileErr,
				})
				return recCode
			}
			fmt.Fprintf(a.stdout, "saved %s (%s)\n", resolvedPath, strings.Join(changes, "; "))
			if reconcileErr != "" {
				fmt.Fprintln(a.stderr, reconcileErr)
			}
			return recCode
		}
		if !strings.Contains(reconcileOut, "no active session") {
			applied = true
			verdict = "Close"
		}
	}

	if asJSON {
		out := map[string]any{
			"verdict":     verdict,
			"saved":       true,
			"applied":     applied,
			"config_path": resolvedPath,
			"changes":     changes,
			"preview":     previewBundle.Preview,
		}
		if reconcileOut != "" {
			out["reconcile_output"] = reconcileOut
		}
		return writeConfigJSON(a.stdout, out)
	}
	fmt.Fprintf(a.stdout, "%s: saved %s (%s)\n", verdict, resolvedPath, strings.Join(changes, "; "))
	if reconcileOut != "" {
		fmt.Fprintln(a.stdout, reconcileOut)
	}
	return 0
}

func applySingleMutationOp(cfg *config.ProjectConfig, op mutateOpWire, dirty *mutatedSections) (string, error) {
	switch op.Op {
	case "rules.upsert":
		var rule config.RoutingRule
		if op.Rule != nil {
			rule = *op.Rule
		} else {
			rule = config.RoutingRule{
				ID:          op.ID,
				When:        op.When,
				Action:      op.Action,
				Outbound:    op.Outbound,
				DNSServer:   op.DNSServer,
				Enabled:     op.Enabled,
				Description: op.Description,
			}
		}
		rule.ID = strings.TrimSpace(rule.ID)
		rule.When = strings.TrimSpace(rule.When)
		rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
		rule.Outbound = strings.TrimSpace(rule.Outbound)
		rule.DNSServer = strings.TrimSpace(rule.DNSServer)
		rule.Description = strings.TrimSpace(rule.Description)
		if rule.ID == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "rules.upsert requires non-empty id")
		}
		if rule.When == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "rules.upsert requires non-empty when DSL expression")
		}
		if rule.Action == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "rules.upsert requires action (direct|proxy|reject)")
		}
		dirty.rules = true
		updated := false
		for i := range cfg.Routing.Rules {
			if cfg.Routing.Rules[i].ID == rule.ID {
				cfg.Routing.Rules[i] = rule
				updated = true
				break
			}
		}
		if !updated {
			cfg.Routing.Rules = append(cfg.Routing.Rules, rule)
			return fmt.Sprintf("rules.upsert(created:%s)", rule.ID), nil
		}
		return fmt.Sprintf("rules.upsert(updated:%s)", rule.ID), nil

	case "rules.delete":
		id := strings.TrimSpace(op.ID)
		if id == "" && op.Rule != nil {
			id = strings.TrimSpace(op.Rule.ID)
		}
		if id == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "rules.delete requires non-empty id")
		}
		before := len(cfg.Routing.Rules)
		cfg.Routing.Rules = slices.DeleteFunc(cfg.Routing.Rules, func(r config.RoutingRule) bool {
			return r.ID == id
		})
		if len(cfg.Routing.Rules) == before {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("routing rule %q not found in top-level routing.rules", id))
		}
		dirty.rules = true
		return fmt.Sprintf("rules.delete(%s)", id), nil

	case "catalog.upsert":
		id := strings.TrimSpace(op.ID)
		if !dsl.ValidCatalogID(id) {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid catalog id %q", op.ID))
		}
		var entry config.CatalogEntry
		if op.Entry != nil {
			entry = *op.Entry
		} else {
			entry = config.CatalogEntry{
				When:        strings.TrimSpace(op.When),
				Description: strings.TrimSpace(op.Description),
				Tunnels:     op.Tunnels,
			}
		}
		if cfg.Catalog == nil {
			cfg.Catalog = map[string]config.CatalogEntry{}
		}
		_, existed := cfg.Catalog[id]
		cfg.Catalog[id] = entry
		dirty.catalog = true
		if existed {
			return fmt.Sprintf("catalog.upsert(updated:%s)", id), nil
		}
		return fmt.Sprintf("catalog.upsert(created:%s)", id), nil

	case "catalog.delete":
		id := strings.TrimSpace(op.ID)
		if id == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "catalog.delete requires non-empty id")
		}
		if _, ok := cfg.Catalog[id]; !ok {
			return "", dsl.NewRefusal(dsl.RefusalUnknownRef, fmt.Sprintf("catalog entry %q not found", id))
		}
		delete(cfg.Catalog, id)
		dirty.catalog = true
		return fmt.Sprintf("catalog.delete(%s)", id), nil

	case "guards.upsert":
		var svc failclosed.Service
		if op.Guard != nil {
			svc = *op.Guard
		} else {
			svc = failclosed.Service{
				Name:           strings.TrimSpace(op.Name),
				Domains:        op.Domains,
				Hosts:          op.Hosts,
				CIDRs:          op.CIDRs,
				AllowedTunnels: op.AllowedTunnels,
				When:           strings.TrimSpace(op.When),
			}
		}
		if svc.Name == "" {
			svc.Name = strings.TrimSpace(op.ID)
		}
		if svc.Name == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "guards.upsert requires non-empty name")
		}
		if cfg.FailClosed == nil {
			// Preserve default fail-closed protection (e.g. codex) when initializing
			// a previously absent fail_closed section so adding a guard never weakens it.
			cfg.FailClosed = &config.FailClosedConfig{}
			for _, defName := range failclosed.DefaultEnabled {
				if defName != svc.Name {
					cfg.FailClosed.Services = append(cfg.FailClosed.Services, config.FailClosedServiceRef{Name: defName})
				}
			}
		} else if cfg.FailClosed.Services == nil && len(cfg.FailClosed.Rules) == 0 {
			for _, defName := range failclosed.DefaultEnabled {
				if defName != svc.Name {
					cfg.FailClosed.Services = append(cfg.FailClosed.Services, config.FailClosedServiceRef{Name: defName})
				}
			}
		}
		// Deduplicate against fail_closed.services if overriding a catalog service by name.
		if len(cfg.FailClosed.Services) > 0 {
			cfg.FailClosed.Services = slices.DeleteFunc(cfg.FailClosed.Services, func(ref config.FailClosedServiceRef) bool {
				return strings.TrimSpace(ref.Name) == svc.Name
			})
		}
		dirty.failClosed = true
		updated := false
		for i := range cfg.FailClosed.Rules {
			if cfg.FailClosed.Rules[i].Name == svc.Name {
				cfg.FailClosed.Rules[i] = svc
				updated = true
				break
			}
		}
		if !updated {
			cfg.FailClosed.Rules = append(cfg.FailClosed.Rules, svc)
			return fmt.Sprintf("guards.upsert(created:%s)", svc.Name), nil
		}
		return fmt.Sprintf("guards.upsert(updated:%s)", svc.Name), nil

	case "guards.delete":
		name := strings.TrimSpace(op.Name)
		if name == "" {
			name = strings.TrimSpace(op.ID)
		}
		if name == "" && op.Guard != nil {
			name = strings.TrimSpace(op.Guard.Name)
		}
		if name == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "guards.delete requires non-empty name")
		}
		if cfg.FailClosed == nil {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("guard rule %q not found", name))
		}
		removed := false
		beforeRules := len(cfg.FailClosed.Rules)
		cfg.FailClosed.Rules = slices.DeleteFunc(cfg.FailClosed.Rules, func(s failclosed.Service) bool {
			return s.Name == name
		})
		if len(cfg.FailClosed.Rules) != beforeRules {
			removed = true
		}
		beforeSvcs := len(cfg.FailClosed.Services)
		cfg.FailClosed.Services = slices.DeleteFunc(cfg.FailClosed.Services, func(ref config.FailClosedServiceRef) bool {
			return strings.TrimSpace(ref.Name) == name
		})
		if len(cfg.FailClosed.Services) != beforeSvcs {
			removed = true
		}
		if !removed {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("guard rule %q not found", name))
		}
		dirty.failClosed = true
		return fmt.Sprintf("guards.delete(%s)", name), nil

	case "dns.direct.set":
		changed := false
		if op.Address != nil {
			cfg.DNS.DirectResolver.Address = strings.TrimSpace(*op.Address)
			changed = true
		}
		if op.Port != nil {
			cfg.DNS.DirectResolver.Port = *op.Port
			changed = true
		}
		if op.ResolverType != nil {
			cfg.DNS.DirectResolver.Type = strings.ToLower(strings.TrimSpace(*op.ResolverType))
			changed = true
		}
		if op.RouteExcludeCIDR != nil {
			cfg.DNS.DirectResolver.RouteExcludeCIDR = strings.TrimSpace(*op.RouteExcludeCIDR)
			changed = true
		}
		if !changed {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns.direct.set requires at least one of address, port, type, or route_exclude_cidr")
		}
		dirty.dnsDirect = true
		return "dns.direct.set", nil

	case "dns.proxy.set":
		changed := false
		prevType := strings.ToLower(strings.TrimSpace(cfg.DNS.ProxyResolver.Type))
		prevAddr := strings.TrimSpace(cfg.DNS.ProxyResolver.Address)
		if op.ResolverType != nil {
			v := strings.ToLower(strings.TrimSpace(*op.ResolverType))
			if v == "auto" {
				v = ""
			}
			prevPlain := prevType == "tcp" || prevType == "udp"
			newPlain := v == "tcp" || v == "udp"
			if op.Port == nil && prevPlain != newPlain {
				if (newPlain && cfg.DNS.ProxyResolver.Port == config.DefaultProxyDNSTLSPort) || (!newPlain && cfg.DNS.ProxyResolver.Port == config.DefaultProxyDNSPlainPort) {
					cfg.DNS.ProxyResolver.Port = 0
				}
			}
			cfg.DNS.ProxyResolver.Type = v
			changed = true
		}
		if op.Address != nil {
			v := strings.TrimSpace(*op.Address)
			if op.TLSServerName == nil && v != prevAddr && cfg.DNS.ProxyResolver.TLSServerName == config.DefaultProxyDNSTLSServerName {
				cfg.DNS.ProxyResolver.TLSServerName = ""
			}
			cfg.DNS.ProxyResolver.Address = v
			changed = true
		}
		if op.Port != nil {
			cfg.DNS.ProxyResolver.Port = *op.Port
			changed = true
		}
		if op.TLSServerName != nil {
			cfg.DNS.ProxyResolver.TLSServerName = strings.TrimSpace(*op.TLSServerName)
			changed = true
		}
		if !changed {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns.proxy.set requires at least one of address, port, type, or tls_server_name")
		}
		dirty.dnsProxy = true
		return "dns.proxy.set", nil

	case "dns.strategy.set":
		if op.Strategy == nil {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns.strategy.set requires strategy field")
		}
		v := strings.ToLower(strings.TrimSpace(*op.Strategy))
		if v == "auto" {
			v = ""
		}
		cfg.DNS.Strategy = v
		dirty.dnsStrategy = true
		return fmt.Sprintf("dns.strategy.set(%s)", defaultIfEmpty(cfg.DNS.Strategy, "auto")), nil

	case "dns.webkit_flush.set":
		val := op.FlushWebKitNetworking
		if val == nil {
			val = op.Enabled
		}
		if val == nil {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "dns.webkit_flush.set requires flush_webkit_networking (or enabled) boolean field")
		}
		v := *val
		cfg.DNS.FlushWebKitNetworking = &v
		dirty.dnsFlushWebKit = true
		return fmt.Sprintf("dns.webkit_flush.set(%t)", v), nil

	case "tun.set":
		changed := false
		if op.MTU != nil {
			cfg.Network.TUN.MTU = *op.MTU
			dirty.tunMTU = true
			changed = true
		}
		if op.Stack != nil {
			v := strings.ToLower(strings.TrimSpace(*op.Stack))
			if v == "auto" {
				v = ""
			}
			cfg.Network.TUN.Stack = v
			dirty.tunStack = true
			changed = true
		}
		if op.FallbackAddress != nil {
			cfg.Network.TUN.FallbackAddress = strings.TrimSpace(*op.FallbackAddress)
			dirty.tunFallback = true
			changed = true
		}
		if !changed {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "tun.set requires at least one of mtu, stack, or fallback_address")
		}
		return "tun.set", nil

	case "tun.exclude.add":
		cidrs, err := normalizeCIDRListForMutation(op.CIDRs)
		if err != nil {
			return "", err
		}
		existingNorm := make(map[string]struct{}, len(cfg.Network.TUN.RouteExcludeAddress))
		for _, existing := range cfg.Network.TUN.RouteExcludeAddress {
			trimmed := strings.TrimSpace(existing)
			if pfx, perr := netip.ParsePrefix(trimmed); perr == nil {
				trimmed = pfx.Masked().String()
			}
			if trimmed != "" {
				existingNorm[trimmed] = struct{}{}
			}
		}
		for _, cidr := range cidrs {
			if _, ok := existingNorm[cidr]; !ok {
				cfg.Network.TUN.RouteExcludeAddress = append(cfg.Network.TUN.RouteExcludeAddress, cidr)
				existingNorm[cidr] = struct{}{}
			}
		}
		dirty.tunExcludes = true
		return fmt.Sprintf("tun.exclude.add(%s)", strings.Join(cidrs, ",")), nil

	case "tun.exclude.remove":
		cidrs, err := normalizeCIDRListForMutation(op.CIDRs)
		if err != nil {
			return "", err
		}
		var removedCIDRs []string
		cfg.Network.TUN.RouteExcludeAddress = slices.DeleteFunc(cfg.Network.TUN.RouteExcludeAddress, func(existing string) bool {
			trimmed := strings.TrimSpace(existing)
			if pfx, perr := netip.ParsePrefix(trimmed); perr == nil {
				trimmed = pfx.Masked().String()
			}
			if slices.Contains(cidrs, trimmed) {
				if !slices.Contains(removedCIDRs, trimmed) {
					removedCIDRs = append(removedCIDRs, trimmed)
				}
				return true
			}
			return false
		})
		if len(removedCIDRs) == 0 {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("none of %v found in network.tun.route_exclude_address", cidrs))
		}
		dirty.tunExcludes = true
		return fmt.Sprintf("tun.exclude.remove(%s)", strings.Join(removedCIDRs, ",")), nil

	case "routing.processes.set":
		cfg.Routing.DirectProcessNames = append([]string(nil), op.ProcessNames...)
		dirty.directProcesses = true
		return fmt.Sprintf("routing.processes.set(%d)", len(cfg.Routing.DirectProcessNames)), nil

	case "tunnels.auto_reconnect.set":
		rawSel := strings.TrimSpace(op.Tunnel)
		if rawSel == "" {
			rawSel = strings.TrimSpace(op.Selector)
		}
		if rawSel == "" {
			rawSel = strings.TrimSpace(op.ID)
		}
		val := op.AutoReconnect
		if val == nil {
			val = op.Enabled
		}
		if val == nil {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "tunnels.auto_reconnect.set requires auto_reconnect (or enabled) boolean field")
		}
		srvName, profName, err := cfg.ResolveTunnelSelector(rawSel)
		if err != nil {
			return "", err
		}
		bVal := *val
		srv := cfg.Servers[srvName]
		key := srvName
		if profName == "" {
			srv.AutoReconnect = &bVal
		} else {
			key = srvName + "/" + profName
			if srv.Profiles == nil {
				srv.Profiles = map[string]config.ProfileConfig{}
			}
			prof := srv.Profiles[profName]
			prof.AutoReconnect = &bVal
			srv.Profiles[profName] = prof
		}
		cfg.Servers[srvName] = srv
		if dirty.tunnelAutoReconnect == nil {
			dirty.tunnelAutoReconnect = map[string]bool{}
		}
		dirty.tunnelAutoReconnect[key] = bVal
		return fmt.Sprintf("tunnels.auto_reconnect.set(%s=%t)", key, bVal), nil

	default:
		return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("unknown mutation op %q", op.Op))
	}
}

func verifySingBoxRenderConformance(cfg config.ProjectConfig) error {
	knownTunnels := cfg.KnownTunnels()
	tunnelSets := [][]string{nil}
	for _, t := range knownTunnels {
		tunnelSets = append(tunnelSets, []string{t})
	}
	dummyProfile := model.Profile{
		ID:       "configurator-validate",
		Name:     "configurator-validate",
		Protocol: "vless",
		UUID:     "00000000-0000-0000-0000-000000000001",
		Host:     "203.0.113.10",
		Port:     443,
		Network:  "tcp",
		Security: "tls",
	}

	renderAndCheck := func(targetCfg config.ProjectConfig, active []string) error {
		if targetCfg.EngineType() == config.EngineOpenConnect || targetCfg.SourceMode() == config.SourceModeOpenConnect {
			return nil
		}
		if err := singbox.ValidateSingBoxDSLCompilation(targetCfg, active); err != nil {
			return err
		}
		synth := config.Default()
		synth.Catalog = targetCfg.Catalog
		synth.Routing = targetCfg.Routing
		synth.FailClosed = targetCfg.FailClosed
		synth.Engine = targetCfg.Engine
		synth.DNS = targetCfg.DNS
		synth.Network = targetCfg.Network
		if strings.TrimSpace(synth.Network.Mode) == "" {
			synth.Network.Mode = config.RenderModeTun
		}
		if strings.TrimSpace(synth.Network.TUN.InterfaceName) == "" {
			synth.Network.TUN.InterfaceName = config.Default().Network.TUN.InterfaceName
		}
		if len(synth.Network.TUN.Addresses) == 0 {
			synth.Network.TUN.Addresses = config.Default().Network.TUN.Addresses
		}
		opts := singbox.RenderOptions{TunnelIdent: active}
		var (
			rendered []byte
			err      error
		)
		switch targetCfg.EngineType() {
		case config.EngineAWG:
			rendered, err = singbox.RenderAWGFrontendWithOptions(synth, dummyProfile, opts)
		case config.EngineXray:
			rendered, err = singbox.RenderXrayFrontendWithOptions(synth, dummyProfile, opts)
		default:
			rendered, err = singbox.RenderWithOptions(synth, dummyProfile, opts)
		}
		if err != nil {
			return err
		}
		if err := vpncore.ValidateSingBoxConfig(rendered); err != nil {
			return err
		}
		return singbox.ValidateDirectDNSContract(rendered, synth.DirectResolver())
	}

	if len(cfg.Servers) == 0 {
		for _, active := range tunnelSets {
			if err := renderAndCheck(cfg, active); err != nil {
				return err
			}
		}
		return nil
	}

	serverNames := make([]string, 0, len(cfg.Servers))
	for name := range cfg.Servers {
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)
	checkedAny := false
	for _, srvName := range serverNames {
		srv := cfg.Servers[srvName]
		if isOpenConnectServerCLI(srv) {
			continue
		}
		checkedAny = true
		eff, _, err := cfg.Effective(config.SelectionOptions{Server: srvName, AllowMissingProfile: true})
		if err != nil {
			return err
		}
		for _, active := range tunnelSets {
			if err := renderAndCheck(eff, active); err != nil {
				return err
			}
		}
		profileNames := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profileNames = append(profileNames, p)
		}
		sort.Strings(profileNames)
		for _, profName := range profileNames {
			effProf, _, err := cfg.Effective(config.SelectionOptions{Server: srvName, Profile: profName})
			if err != nil {
				return err
			}
			for _, active := range tunnelSets {
				if err := renderAndCheck(effProf, active); err != nil {
					return err
				}
			}
		}
	}
	if !checkedAny {
		for _, active := range tunnelSets {
			if err := renderAndCheck(cfg, active); err != nil {
				return err
			}
		}
	}
	return nil
}

type catalogEntryView struct {
	ID          string   `json:"id"`
	When        string   `json:"when"`
	Canonical   string   `json:"canonical"`
	Description string   `json:"description,omitempty"`
	Tunnels     []string `json:"tunnels,omitempty"`
	Refs        []string `json:"refs,omitempty"`
}

func buildCatalogListView(cfg config.ProjectConfig) ([]catalogEntryView, error) {
	keys := make([]string, 0, len(cfg.Catalog))
	for id := range cfg.Catalog {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	out := make([]catalogEntryView, 0, len(keys))
	for _, id := range keys {
		entry := cfg.Catalog[id]
		rawWhen, err := entry.EffectiveWhen()
		if err != nil {
			return nil, dsl.WithPath(err, "catalog."+id)
		}
		parsed, err := dsl.Parse(rawWhen)
		if err != nil {
			return nil, dsl.WithPath(err, "catalog."+id)
		}
		out = append(out, catalogEntryView{
			ID:          id,
			When:        rawWhen,
			Canonical:   parsed.String(),
			Description: entry.Description,
			Tunnels:     entry.Tunnels,
			Refs:        parsed.ReferencedIDs(),
		})
	}
	return out, nil
}

func buildGuardsView(configPath string, cfg config.ProjectConfig) map[string]any {
	out := map[string]any{
		"config_path": configPath,
	}
	if fc, err := cfg.FailClosedPolicy(); err == nil {
		out["enabled"] = fc.Enabled
		out["tunnel_interface"] = fc.TunnelInterface
		out["allowed_tunnels"] = fc.AllowedTunnels
		out["resolved_services"] = fc.Services
	}
	if cfg.FailClosed != nil {
		out["rules"] = cfg.FailClosed.Rules
		out["catalog"] = cfg.FailClosed.Catalog
		out["services"] = cfg.FailClosed.Services
	}
	return out
}

func buildTunnelsView(configPath string, cfg config.ProjectConfig) map[string]any {
	servers := map[string]any{}
	names := make([]string, 0, len(cfg.Servers))
	for n := range cfg.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		srv := cfg.Servers[n]
		profiles := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profiles = append(profiles, p)
		}
		sort.Strings(profiles)
		engineType := ""
		if srv.Engine != nil {
			engineType = srv.Engine.Type
		}
		profileAuto := map[string]bool{}
		for _, p := range profiles {
			enabled, _, _, _ := cfg.AutoReconnectFor(n + "/" + p)
			profileAuto[p] = enabled
		}
		srvAuto, _, _, _ := cfg.AutoReconnectFor(n)
		entry := map[string]any{
			"engine":                 engineType,
			"source_mode":            srv.Source.Mode,
			"profiles":               profiles,
			"auto_reconnect":         srvAuto,
			"profile_auto_reconnect": profileAuto,
		}
		servers[n] = entry
	}
	return map[string]any{
		"config_path":           configPath,
		"current":               cfg.Current,
		"stack":                 cfg.Stack,
		"known_tunnels":         cfg.KnownTunnels(),
		"auto_reconnect_policy": formatAutoReconnectPolicyView(cfg.AutoReconnectPolicy()),
		"servers":               servers,
	}
}

// redactedConfigView returns a safe configuration projection that never leaks
// secrets, subscription URLs, or auth headers.
func redactedConfigView(configPath string, cfg config.ProjectConfig) map[string]any {
	servers := map[string]any{}
	for name, srv := range cfg.Servers {
		profiles := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profiles = append(profiles, p)
		}
		sort.Strings(profiles)
		engineType := ""
		if srv.Engine != nil {
			engineType = srv.Engine.Type
		}
		authMode := ""
		if srv.Source.Auth != nil {
			authMode = srv.Source.Auth.Mode
		} else if srv.Source.Keychain != nil {
			authMode = "keychain"
		} else if srv.Source.URL != "" {
			authMode = "url_redacted"
		}
		entry := map[string]any{
			"engine":      engineType,
			"source_mode": srv.Source.Mode,
			"auth_mode":   authMode,
			"profiles":    profiles,
		}
		if srv.Routing != nil {
			entry["routing"] = srv.Routing
		}
		if srv.DNS != nil {
			entry["dns"] = srv.DNS
		}
		profileDNS := map[string]*config.DNSConfig{}
		for pName, prof := range srv.Profiles {
			if prof.DNS != nil {
				profileDNS[pName] = prof.DNS
			}
		}
		if len(profileDNS) > 0 {
			entry["profile_dns"] = profileDNS
		}
		if srv.AutoReconnect != nil {
			entry["auto_reconnect"] = *srv.AutoReconnect
		}
		profileAuto := map[string]bool{}
		for pName, prof := range srv.Profiles {
			if prof.AutoReconnect != nil {
				profileAuto[pName] = *prof.AutoReconnect
			}
		}
		if len(profileAuto) > 0 {
			entry["profile_auto_reconnect"] = profileAuto
		}
		servers[name] = entry
	}
	return map[string]any{
		"config_path":           configPath,
		"current":               cfg.Current,
		"stack":                 cfg.Stack,
		"network":               cfg.Network,
		"dns":                   cfg.DNS,
		"logging":               cfg.Logging,
		"auto_reconnect":        cfg.AutoReconnect,
		"auto_reconnect_policy": formatAutoReconnectPolicyView(cfg.AutoReconnectPolicy()),
		"catalog":               cfg.Catalog,
		"routing":               cfg.Routing,
		"fail_closed":           cfg.FailClosed,
		"servers":               servers,
		"known_tunnels":         cfg.KnownTunnels(),
	}
}

func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		v := strings.TrimSpace(part)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseIPList(raws []string) ([]netip.Addr, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(raws))
	for _, raw := range raws {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return nil, dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid IP address %q: %v", raw, err))
		}
		out = append(out, addr.Unmap())
	}
	return out, nil
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "(none)"
	}
	return strings.Join(values, ", ")
}

func defaultIfEmpty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}
