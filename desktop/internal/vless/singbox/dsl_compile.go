package singbox

import (
	"fmt"
	"strings"

	"multi-tun/desktop/internal/vless/config"
	"multi-tun/desktop/internal/vless/dsl"
)

// DSLPreviewRule records the compilation outcome of a single routing or guard DSL rule.
type DSLPreviewRule struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"` // "routing" or "fail_closed"
	Action    string         `json:"action"`
	When      string         `json:"when"`
	Enabled   bool           `json:"enabled"`
	Skipped   string         `json:"skipped,omitempty"`
	DNSRule   map[string]any `json:"dns_rule,omitempty"`
	RouteRule map[string]any `json:"route_rule,omitempty"`
}

// DSLCompileBundle holds all compiled sing-box rules produced from config.json DSL rules.
type DSLCompileBundle struct {
	GuardBlockDNSRules   []any
	GuardBlockRouteRules []any
	GuardProxyDNSRules   []any
	GuardProxyRouteRules []any
	RoutingDNSRules      []any
	RoutingRouteRules    []any
	NeedsDirectDNS       bool
	Preview              []DSLPreviewRule
}

// CompileConfigDSL resolves and compiles all fail_closed `when` rules and
// routing.rules into native sing-box logical/atomic DNS and route rules.
func CompileConfigDSL(cfg config.ProjectConfig, activeIdents []string, includeDNS bool) (DSLCompileBundle, error) {
	var bundle DSLCompileBundle
	rules := cfg.RoutingRules()
	hasGuardWhen := false
	if cfg.FailClosed != nil {
		fcPolicy, fcErr := cfg.FailClosedPolicy()
		if fcErr != nil {
			return DSLCompileBundle{}, fcErr
		}
		if fcPolicy.Enabled {
			for _, svc := range fcPolicy.Services {
				if strings.TrimSpace(svc.When) != "" {
					hasGuardWhen = true
					break
				}
			}
		}
	}
	if len(rules) == 0 && !hasGuardWhen {
		return bundle, nil
	}

	resolvedCatalog, err := cfg.ResolvedCatalog()
	if err != nil {
		return DSLCompileBundle{}, err
	}
	compileOpts := dsl.CompileOptions{ActiveTunnels: activeIdents}

	// 1. Compile fail_closed services carrying a `when` DSL predicate.
	if hasGuardWhen {
		fcPolicy, fcErr := cfg.FailClosedPolicy()
		if fcErr != nil {
			return DSLCompileBundle{}, fcErr
		}
		for _, svc := range fcPolicy.Services {
			if strings.TrimSpace(svc.When) == "" {
				continue
			}
			parsed, perr := dsl.Parse(svc.When)
			if perr != nil {
				return DSLCompileBundle{}, dsl.WithPath(perr, "fail_closed."+svc.Name+".when")
			}
			resolved, rerr := dsl.Resolve(parsed, resolvedCatalog)
			if rerr != nil {
				return DSLCompileBundle{}, dsl.WithPath(rerr, "fail_closed."+svc.Name+".when")
			}
			isBlock := false
			isProxyExc := false
			if len(svc.AllowedTunnels) > 0 {
				if len(activeIdents) > 0 && !svc.AllowsTunnel(activeIdents...) {
					isBlock = true
				} else {
					isProxyExc = true
				}
			} else {
				// Pure `when` guard rule (e.g. embeds not(inTunnel(...))): reject when matched.
				isBlock = true
			}

			action := config.RoutingActionReject
			if isProxyExc {
				action = config.RoutingActionProxy
			}
			prev := DSLPreviewRule{
				ID:      svc.Name,
				Kind:    "fail_closed",
				Action:  action,
				When:    svc.When,
				Enabled: true,
			}

			routeCompiled, cerr := dsl.CompileSingBoxRoute(resolved, compileOpts)
			if cerr != nil {
				return DSLCompileBundle{}, dsl.WithPath(cerr, "fail_closed."+svc.Name+".when")
			}
			if !routeCompiled.NeverMatch {
				ruleMap := attachRouteAction(routeCompiled, action, outboundForAction(action, ""))
				prev.RouteRule = ruleMap
				if isBlock {
					bundle.GuardBlockRouteRules = append(bundle.GuardBlockRouteRules, ruleMap)
				} else if isProxyExc {
					bundle.GuardProxyRouteRules = append(bundle.GuardProxyRouteRules, ruleMap)
				}
			} else {
				prev.Skipped = "folded_false_for_active_tunnel"
			}

			if includeDNS {
				dnsCompiled, derr := dsl.CompileSingBoxDNS(resolved, compileOpts)
				if derr != nil {
					return DSLCompileBundle{}, dsl.WithPath(derr, "fail_closed."+svc.Name+".when")
				}
				if !dnsCompiled.NeverMatch {
					dnsMap := attachDNSAction(dnsCompiled, action, dnsServerForAction(action, ""))
					prev.DNSRule = dnsMap
					if isBlock {
						bundle.GuardBlockDNSRules = append(bundle.GuardBlockDNSRules, dnsMap)
					} else if isProxyExc {
						bundle.GuardProxyDNSRules = append(bundle.GuardProxyDNSRules, dnsMap)
					}
				}
			}
			bundle.Preview = append(bundle.Preview, prev)
		}
	}

	// 2. Compile routing.rules in configured order.
	for _, r := range rules {
		action := r.NormalizedAction()
		prev := DSLPreviewRule{
			ID:      r.ID,
			Kind:    "routing",
			Action:  action,
			When:    r.When,
			Enabled: r.IsEnabled(),
		}
		if !r.IsEnabled() {
			prev.Skipped = "disabled"
			bundle.Preview = append(bundle.Preview, prev)
			continue
		}
		parsed, perr := dsl.Parse(r.When)
		if perr != nil {
			return DSLCompileBundle{}, dsl.WithPath(perr, "routing.rules."+r.ID+".when")
		}
		resolved, rerr := dsl.Resolve(parsed, resolvedCatalog)
		if rerr != nil {
			return DSLCompileBundle{}, dsl.WithPath(rerr, "routing.rules."+r.ID+".when")
		}

		routeCompiled, cerr := dsl.CompileSingBoxRoute(resolved, compileOpts)
		if cerr != nil {
			return DSLCompileBundle{}, dsl.WithPath(cerr, "routing.rules."+r.ID+".when")
		}
		if !routeCompiled.NeverMatch {
			outbound := outboundForAction(action, r.Outbound)
			routeMap := attachRouteAction(routeCompiled, action, outbound)
			prev.RouteRule = routeMap
			bundle.RoutingRouteRules = append(bundle.RoutingRouteRules, routeMap)
		} else {
			prev.Skipped = "folded_false_for_active_tunnel"
		}

		if includeDNS {
			dnsCompiled, derr := dsl.CompileSingBoxDNS(resolved, compileOpts)
			if derr != nil {
				return DSLCompileBundle{}, dsl.WithPath(derr, "routing.rules."+r.ID+".when")
			}
			if !dnsCompiled.NeverMatch {
				server := dnsServerForAction(action, r.DNSServer)
				if server == "dns-direct" {
					bundle.NeedsDirectDNS = true
				}
				dnsMap := attachDNSAction(dnsCompiled, action, server)
				prev.DNSRule = dnsMap
				bundle.RoutingDNSRules = append(bundle.RoutingDNSRules, dnsMap)
			}
		}
		bundle.Preview = append(bundle.Preview, prev)
	}

	return bundle, nil
}

func outboundForAction(action, explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	switch action {
	case config.RoutingActionDirect:
		return "direct"
	case config.RoutingActionProxy:
		return "proxy"
	default:
		return ""
	}
}

func dnsServerForAction(action, explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	switch action {
	case config.RoutingActionDirect:
		return "dns-direct"
	case config.RoutingActionProxy:
		return "dns-proxy"
	default:
		return ""
	}
}

func attachRouteAction(compiled dsl.CompiledSingBoxRule, action, outbound string) map[string]any {
	var out map[string]any
	if compiled.AlwaysMatch {
		// Emit an explicit universal condition accepted by sing-box 1.13 (which
		// rejects conditionless route rules with "missing conditions") and by
		// diag.EvaluateSingBoxConfig.
		out = map[string]any{
			"type": "logical",
			"mode": "or",
			"rules": []any{
				map[string]any{"domain_regex": []string{".*"}},
				map[string]any{"ip_cidr": []string{"0.0.0.0/0", "::/0"}},
			},
		}
	} else {
		out = cloneSingBoxMap(compiled.Rule)
		if out == nil {
			out = map[string]any{}
		}
	}
	switch action {
	case config.RoutingActionReject:
		out["action"] = "reject"
	default:
		out["action"] = "route"
		out["outbound"] = outbound
	}
	return out
}

func attachDNSAction(compiled dsl.CompiledSingBoxRule, action, server string) map[string]any {
	var out map[string]any
	if compiled.AlwaysMatch {
		out = map[string]any{
			"domain_regex": []string{".*"},
		}
	} else {
		out = cloneSingBoxMap(compiled.Rule)
		if out == nil {
			out = map[string]any{}
		}
	}
	switch action {
	case config.RoutingActionReject:
		out["action"] = "reject"
	default:
		out["action"] = "route"
		out["server"] = server
	}
	return out
}

func cloneSingBoxMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = cloneSingBoxMap(tv)
		case []any:
			cp := make([]any, len(tv))
			for i, item := range tv {
				if m, ok := item.(map[string]any); ok {
					cp[i] = cloneSingBoxMap(m)
				} else {
					cp[i] = item
				}
			}
			out[k] = cp
		case []string:
			out[k] = append([]string(nil), tv...)
		default:
			out[k] = v
		}
	}
	return out
}

// ValidateSingBoxDSLCompilation compiles all DSL rules against activeIdents and
// checks that none fail compilation.
func ValidateSingBoxDSLCompilation(cfg config.ProjectConfig, activeIdents []string) error {
	if _, err := CompileConfigDSL(cfg, activeIdents, true); err != nil {
		return fmt.Errorf("compile sing-box DSL rules: %w", err)
	}
	return nil
}
