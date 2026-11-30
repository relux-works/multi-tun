package singbox

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
)

// Default direct DNS constants mirror config.DefaultDirectDNS*. Runtime rendering
// reads the effective declarative values from cfg.DirectResolver(), defaulting
// to plain UDP 77.88.8.8:53 with 77.88.8.8/32 excluded from the TUN routes so
// dns-direct never re-enters macOS's TUN-directed system resolver.
const (
	directDNSServer       = config.DefaultDirectDNSAddress
	directDNSRouteExclude = config.DefaultDirectDNSRouteExclude
)

type OverlayDNS struct {
	Domains       []string
	BypassDomains []string
	Nameservers   []string
	RouteExcludes []string
	Interface     string
}

type RenderOptions struct {
	OverlayDNS  *OverlayDNS
	TunnelIdent []string
}

func Render(cfg config.ProjectConfig, profile model.Profile) ([]byte, error) {
	return RenderWithOptions(cfg, profile, RenderOptions{})
}

func RenderWithOptions(cfg config.ProjectConfig, profile model.Profile, options RenderOptions) ([]byte, error) {
	proxyOutbound, err := buildVLESSOutbound(cfg, profile)
	if err != nil {
		return nil, err
	}
	return renderWithProxyOutbound(cfg, profile, options, proxyRenderBackend{
		Outbound:              proxyOutbound,
		UpstreamRouteExcludes: upstreamRouteExcludeCIDRs(profile),
	})
}

func RenderXrayFrontendWithOptions(cfg config.ProjectConfig, profile model.Profile, options RenderOptions) ([]byte, error) {
	proxyOutbound := map[string]any{
		"type":        "socks",
		"tag":         "proxy",
		"server":      cfg.XraySocksListen(),
		"server_port": cfg.XraySocksPort(),
		"version":     "5",
	}
	return renderWithProxyOutbound(cfg, profile, options, proxyRenderBackend{
		Outbound:           proxyOutbound,
		DirectProcessNames: cfg.XrayProcessNames(),
	})
}

// RenderAWGFrontendWithOptions preserves endpoint and process loop protections.
func RenderAWGFrontendWithOptions(cfg config.ProjectConfig, profile model.Profile, options RenderOptions) ([]byte, error) {
	return renderWithProxyOutbound(cfg, profile, options, proxyRenderBackend{
		Outbound:              map[string]any{"type": "socks", "tag": "proxy", "server": cfg.AWGSocksListen(), "server_port": cfg.AWGSocksPort(), "version": "5"},
		UpstreamRouteExcludes: upstreamRouteExcludeCIDRs(profile),
		DirectProcessNames:    cfg.AWGProcessNames(),
		AWG:                   true,
	})
}

type proxyRenderBackend struct {
	Outbound              map[string]any
	UpstreamRouteExcludes []string
	DirectProcessNames    []string
	AWG                   bool
}

func renderWithProxyOutbound(cfg config.ProjectConfig, profile model.Profile, options RenderOptions, backend proxyRenderBackend) ([]byte, error) {
	mode := cfg.NetworkMode()
	bypassSuffixes := cfg.NormalizedBypassSuffixes()
	bypassExcludes := cfg.NormalizedBypassExcludes()
	directRoutes := cfg.NormalizedRoutes()
	activeIdents := append([]string(nil), options.TunnelIdent...)
	if strings.TrimSpace(profile.ID) != "" {
		activeIdents = append(activeIdents, strings.TrimSpace(profile.ID))
	}
	var guardBlockDomains, guardBlockCIDRs []string
	if cfg.FailClosed != nil {
		if fcPolicy, fcErr := cfg.FailClosedPolicy(); fcErr == nil && fcPolicy.Enabled {
			for _, svc := range fcPolicy.Services {
				if len(svc.AllowedTunnels) == 0 {
					continue
				}
				if len(activeIdents) > 0 && !svc.AllowsTunnel(activeIdents...) {
					guardBlockDomains = appendUniqueStrings(guardBlockDomains, svc.Domains...)
					guardBlockDomains = appendUniqueStrings(guardBlockDomains, svc.Hosts...)
					guardBlockCIDRs = appendUniqueStrings(guardBlockCIDRs, svc.CIDRs...)
				} else {
					bypassExcludes = appendUniqueStrings(bypassExcludes, svc.Domains...)
					bypassExcludes = appendUniqueStrings(bypassExcludes, svc.Hosts...)
				}
			}
		}
	}
	dslBundle, err := CompileConfigDSL(cfg, activeIdents, mode == config.RenderModeTun)
	if err != nil {
		return nil, err
	}
	useGuardBlock := len(guardBlockDomains) > 0 || len(guardBlockCIDRs) > 0
	overlayDNS := normalizeOverlayDNS(options.OverlayDNS)
	useOverlayDNS := mode == config.RenderModeTun && overlayDNS != nil
	proxyResolver := cfg.ProxyResolver()
	proxyType := strings.ToLower(strings.TrimSpace(proxyResolver.Type))
	if backend.AWG && proxyType == "" && (proxyResolver.Address == "1.1.1.1" || proxyResolver.Address == "8.8.8.8") {
		proxyResolver.Address = "8.8.4.4"
	}
	directResolver := cfg.DirectResolver()
	if err := config.ValidateDirectResolver(directResolver); err != nil {
		return nil, err
	}

	if backend.Outbound == nil {
		return nil, fmt.Errorf("proxy outbound is required")
	}
	proxyOutbound := backend.Outbound

	useBypassRules := len(bypassSuffixes) > 0
	useBypassExcludes := len(bypassExcludes) > 0
	useDirectRoutes := len(directRoutes) > 0
	useBypassDNSRules := mode == config.RenderModeTun && useBypassRules
	useBypassExcludeDNSRules := mode == config.RenderModeTun && useBypassExcludes
	useOverlayBypassDNSRules := useOverlayDNS && len(overlayDNS.BypassDomains) > 0
	upstreamRouteExcludes := normalizeRouteExcludes(backend.UpstreamRouteExcludes)

	var dnsProxyServer map[string]any
	switch proxyType {
	case "tcp", "udp":
		port := proxyResolver.Port
		if port <= 0 {
			port = 53
		}
		dnsProxyServer = map[string]any{
			"type":        proxyType,
			"tag":         "dns-proxy",
			"server":      proxyResolver.Address,
			"server_port": port,
			"detour":      "proxy",
		}
	case "tls":
		dnsProxyServer = map[string]any{
			"type":        "tls",
			"tag":         "dns-proxy",
			"server":      proxyResolver.Address,
			"server_port": proxyResolver.Port,
			"detour":      "proxy",
			"tls": map[string]any{
				"enabled":     true,
				"server_name": proxyResolver.TLSServerName,
			},
		}
	default:
		if backend.AWG {
			// Inside the encrypted AmneziaWG tunnel, default to TCP port 53 over SOCKS5
			// so in-tunnel DNS unblocking is preserved unless dns.proxy_resolver.type
			// explicitly overrides the transport.
			dnsProxyServer = map[string]any{
				"type":        "tcp",
				"tag":         "dns-proxy",
				"server":      proxyResolver.Address,
				"server_port": 53,
				"detour":      "proxy",
			}
		} else {
			dnsProxyServer = map[string]any{
				"type":        "tls",
				"tag":         "dns-proxy",
				"server":      proxyResolver.Address,
				"server_port": proxyResolver.Port,
				"detour":      "proxy",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": proxyResolver.TLSServerName,
				},
			}
		}
	}
	// dns-direct is always rendered from declarative cfg.DirectResolver(): the
	// direct outbound resolves through it in every mode, including while an
	// overlay (corporate) resolver is active.
	dnsServers := []any{
		map[string]any{
			"type":        directResolver.Type,
			"tag":         "dns-direct",
			"server":      directResolver.Address,
			"server_port": directResolver.Port,
			"detour":      "direct",
		},
		dnsProxyServer,
	}
	if useOverlayDNS {
		dnsOverlayServer := map[string]any{
			"type":        "udp",
			"tag":         "dns-overlay",
			"server":      overlayDNS.Nameservers[0],
			"server_port": 53,
		}
		if overlayDNS.Interface != "" {
			dnsOverlayServer["bind_interface"] = overlayDNS.Interface
		} else {
			dnsOverlayServer["detour"] = "direct"
		}
		dnsServers = append(dnsServers, dnsOverlayServer)
	}
	dnsRules := []any{}
	if useGuardBlock && len(guardBlockDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"rule_set": []string{"guard-block"},
			"action":   "reject",
		})
	}
	if len(dslBundle.GuardBlockDNSRules) > 0 {
		dnsRules = append(dnsRules, dslBundle.GuardBlockDNSRules...)
	}
	if useBypassExcludeDNSRules {
		dnsRules = append(dnsRules, map[string]any{
			"rule_set": []string{"proxy-exceptions"},
			"action":   "route",
			"server":   "dns-proxy",
		})
	}
	if len(dslBundle.GuardProxyDNSRules) > 0 {
		dnsRules = append(dnsRules, dslBundle.GuardProxyDNSRules...)
	}
	if useOverlayDNS {
		if useOverlayBypassDNSRules {
			dnsRules = append(dnsRules, map[string]any{
				"domain_suffix": overlayDNS.BypassDomains,
				"action":        "route",
				"server":        "dns-direct",
			})
		}
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": overlayDNS.Domains,
			"action":        "route",
			"server":        "dns-overlay",
		})
	}
	if len(dslBundle.RoutingDNSRules) > 0 {
		dnsRules = append(dnsRules, dslBundle.RoutingDNSRules...)
	}
	if useBypassDNSRules {
		dnsRules = append(dnsRules, map[string]any{
			"rule_set": []string{"ru-direct"},
			"action":   "route",
			"server":   "dns-direct",
		})
	}
	dnsRules = append(dnsRules, map[string]any{"action": "route", "server": "dns-proxy"})
	routeRuleSet := []any{}
	directProcessNames := append([]string(nil), backend.DirectProcessNames...)
	if mode == config.RenderModeTun {
		directProcessNames = append(directProcessNames, "openconnect")
	}
	directProcessNames = append(directProcessNames, cfg.NormalizedDirectProcessNames()...)
	routeRules := append(processNameDirectRules(directProcessNames), baseRouteRules(cfg, mode)...)

	if len(upstreamRouteExcludes) > 0 {
		routeRuleSet = append(routeRuleSet, map[string]any{
			"type": "inline",
			"tag":  "upstream-direct",
			"rules": []any{
				map[string]any{
					"ip_cidr": upstreamRouteExcludes,
				},
			},
		})
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"upstream-direct"},
			"action":   "route",
			"outbound": "direct",
		})
	}

	if useGuardBlock {
		ruleEntry := map[string]any{}
		if len(guardBlockDomains) > 0 {
			ruleEntry["domain_suffix"] = guardBlockDomains
		}
		if len(guardBlockCIDRs) > 0 {
			ruleEntry["ip_cidr"] = guardBlockCIDRs
		}
		routeRuleSet = append(routeRuleSet, map[string]any{
			"type":  "inline",
			"tag":   "guard-block",
			"rules": []any{ruleEntry},
		})
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"guard-block"},
			"action":   "reject",
		})
	}
	if len(dslBundle.GuardBlockRouteRules) > 0 {
		routeRules = append(routeRules, dslBundle.GuardBlockRouteRules...)
	}

	if useBypassExcludes {
		routeRuleSet = append([]any{
			map[string]any{
				"type": "inline",
				"tag":  "proxy-exceptions",
				"rules": []any{
					map[string]any{
						"domain_suffix": bypassExcludes,
					},
				},
			},
		}, routeRuleSet...)
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"proxy-exceptions"},
			"action":   "route",
			"outbound": "proxy",
		})
	}
	if len(dslBundle.GuardProxyRouteRules) > 0 {
		routeRules = append(routeRules, dslBundle.GuardProxyRouteRules...)
	}

	if useOverlayDNS {
		domains := append(append([]string(nil), overlayDNS.Domains...), overlayDNS.BypassDomains...)
		routeRuleSet = append(routeRuleSet, map[string]any{
			"type": "inline",
			"tag":  "overlay-direct",
			"rules": []any{
				map[string]any{"domain_suffix": normalizeOverlayDomains(domains)},
			},
		})
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"overlay-direct"},
			"action":   "route",
			"outbound": "direct",
		})
	}

	if len(dslBundle.RoutingRouteRules) > 0 {
		routeRules = append(routeRules, dslBundle.RoutingRouteRules...)
	}

	if useBypassRules {
		routeRuleSet = append(routeRuleSet, map[string]any{
			"type": "inline",
			"tag":  "ru-direct",
			"rules": []any{
				map[string]any{
					"domain_suffix": bypassSuffixes,
				},
			},
		})
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"ru-direct"},
			"action":   "route",
			"outbound": "direct",
		})
	}

	if useDirectRoutes {
		routeRuleSet = append(routeRuleSet, map[string]any{
			"type": "inline",
			"tag":  "direct-routes",
			"rules": []any{
				map[string]any{
					"ip_cidr": directRoutes,
				},
			},
		})
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"direct-routes"},
			"action":   "route",
			"outbound": "direct",
		})
	}

	inbounds, err := buildInbounds(cfg, overlayDNS, upstreamRouteExcludes)
	if err != nil {
		return nil, err
	}
	dnsStrategy := cfg.DNSStrategy()
	if dnsStrategy == "" {
		dnsStrategy = "prefer_ipv4"
		if backend.AWG {
			dnsStrategy = "ipv4_only"
		}
	}
	if backend.AWG {
		if len(inbounds) > 0 {
			if inb, ok := inbounds[0].(map[string]any); ok {
				addrs, _ := inb["address"].([]string)
				if len(addrs) == 0 {
					addrs = cfg.TunAddresses()
				}
				var v4 []string
				for _, a := range addrs {
					if p, err := netip.ParsePrefix(strings.TrimSpace(a)); err == nil && p.Addr().Is4() {
						v4 = append(v4, a)
					}
				}
				if len(v4) > 0 {
					inb["address"] = v4
				}
			}
		}
	}

	root := map[string]any{
		"log": map[string]any{
			"level": cfg.LogLevel(),
		},
		"dns": map[string]any{
			"servers":         dnsServers,
			"rules":           dnsRules,
			"final":           "dns-proxy",
			"strategy":        dnsStrategy,
			"reverse_mapping": true,
		},
		"inbounds": inbounds,
		"outbounds": []any{
			proxyOutbound,
			map[string]any{
				"type":            "direct",
				"tag":             "direct",
				"domain_resolver": "dns-direct",
			},
			map[string]any{
				"type": "block",
				"tag":  "block",
			},
		},
		"route": map[string]any{
			"auto_detect_interface": true,
			"default_domain_resolver": map[string]any{
				"server":   "dns-proxy",
				"strategy": dnsStrategy,
			},
			"rule_set": routeRuleSet,
			"rules":    routeRules,
			"final":    "proxy",
		},
	}

	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func normalizeOverlayDNS(overlay *OverlayDNS) *OverlayDNS {
	if overlay == nil {
		return nil
	}

	domains := normalizeOverlayDomains(overlay.Domains)

	nameservers := make([]string, 0, len(overlay.Nameservers))
	seenNameservers := map[string]struct{}{}
	for _, nameserver := range overlay.Nameservers {
		nameserver = strings.TrimSpace(nameserver)
		if nameserver == "" {
			continue
		}
		if _, ok := seenNameservers[nameserver]; ok {
			continue
		}
		seenNameservers[nameserver] = struct{}{}
		nameservers = append(nameservers, nameserver)
	}

	if len(domains) == 0 || len(nameservers) == 0 {
		return nil
	}

	routeExcludes := make([]string, 0, len(overlay.RouteExcludes))
	seenRouteExcludes := map[string]struct{}{}
	for _, route := range overlay.RouteExcludes {
		route = strings.TrimSpace(route)
		if route == "" {
			continue
		}
		if _, ok := seenRouteExcludes[route]; ok {
			continue
		}
		seenRouteExcludes[route] = struct{}{}
		routeExcludes = append(routeExcludes, route)
	}

	return &OverlayDNS{
		Domains:       domains,
		BypassDomains: normalizeOverlayDomains(overlay.BypassDomains),
		Nameservers:   nameservers,
		RouteExcludes: routeExcludes,
		Interface:     strings.TrimSpace(overlay.Interface),
	}
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		exists := false
		for _, cur := range dst {
			if strings.EqualFold(cur, v) {
				exists = true
				break
			}
		}
		if !exists {
			dst = append(dst, v)
		}
	}
	return dst
}

func normalizeOverlayDomains(values []string) []string {
	var domains []string
	seen := map[string]struct{}{}
	for _, domain := range values {
		domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
		if domain == "" {
			continue
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}

func upstreamRouteExcludeCIDRs(profile model.Profile) []string {
	host := strings.TrimSpace(profile.Host)
	if host == "" {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return []string{netip.PrefixFrom(addr, bits).String()}
}

func upstreamHostNeedsDirectDNS(profile model.Profile) bool {
	host := strings.TrimSpace(profile.Host)
	if host == "" {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

func baseRouteRules(cfg config.ProjectConfig, mode string) []any {
	rules := []any{
		map[string]any{
			"ip_is_private": true,
			"action":        "route",
			"outbound":      "direct",
		},
	}
	if mode == config.RenderModeTun {
		rules = append([]any{
			map[string]any{
				"protocol": "dns",
				"action":   "hijack-dns",
			},
		}, rules...)
	}
	if cfg.SniffEnabled() {
		rules = append([]any{buildSniffRule(cfg)}, rules...)
	}
	return rules
}

func buildSniffRule(cfg config.ProjectConfig) map[string]any {
	rule := map[string]any{
		"action": "sniff",
	}
	if sniffers := cfg.NormalizedSniffers(); len(sniffers) > 0 {
		rule["sniffer"] = sniffers
	}
	if timeout := cfg.SniffTimeout(); timeout != "" {
		rule["timeout"] = timeout
	}
	return rule
}

func buildInbounds(cfg config.ProjectConfig, overlayDNS *OverlayDNS, upstreamRouteExcludes []string) ([]any, error) {
	if cfg.NetworkMode() != config.RenderModeTun {
		return nil, fmt.Errorf("unsupported render mode %q", cfg.NetworkMode())
	}

	inbound := map[string]any{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": cfg.TunInterfaceName(),
		"address":        cfg.TunAddresses(),
		"auto_route":     true,
		"strict_route":   true,
		"mtu":            cfg.TunMTU(),
	}
	if stack := cfg.TunStack(); stack != "" {
		inbound["stack"] = stack
	}
	routeExcludes := append([]string(nil), upstreamRouteExcludes...)
	if overlayDNS != nil && len(overlayDNS.RouteExcludes) > 0 {
		routeExcludes = append(routeExcludes, overlayDNS.RouteExcludes...)
	}
	routeExcludes = append(routeExcludes, cfg.NormalizedRoutes()...)
	routeExcludes = append(routeExcludes, cfg.TunRouteExcludeAddresses()...)
	if excl := cfg.DirectResolver().RouteExcludeCIDR; excl != "" {
		routeExcludes = append(routeExcludes, excl)
	}
	normExcludes := normalizeRouteExcludes(routeExcludes)
	inbound["route_exclude_address"] = normExcludes
	inbound["address"] = avoidExcludedTunAddresses(cfg.TunAddresses(), normExcludes, cfg.TunFallbackAddress())
	return []any{inbound}, nil
}

func avoidExcludedTunAddresses(addresses, excludes []string, fallback string) []string {
	var exPrefixes []netip.Prefix
	for _, raw := range excludes {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			exPrefixes = append(exPrefixes, p)
		}
	}
	if len(exPrefixes) == 0 {
		return addresses
	}
	if strings.TrimSpace(fallback) == "" {
		fallback = config.DefaultTunFallbackAddress
	}
	out := make([]string, len(addresses))
	for i, raw := range addresses {
		out[i] = raw
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().Is4() {
			continue
		}
		for _, ex := range exPrefixes {
			if p.Overlaps(ex) {
				out[i] = fallback
				break
			}
		}
	}
	return out
}

func normalizeRouteExcludes(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(value); err == nil {
			value = pfx.Masked().String()
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

// ValidateDirectDNSContract verifies the loop-free direct-DNS invariants on a
// rendered sing-box JSON document against the expected DirectDNSConfig.
func ValidateDirectDNSContract(rendered []byte, want config.DirectDNSConfig) error {
	var root map[string]any
	if err := json.Unmarshal(rendered, &root); err != nil {
		return fmt.Errorf("parse rendered sing-box config: %w", err)
	}
	dns, ok := root["dns"].(map[string]any)
	if !ok {
		return fmt.Errorf("rendered sing-box config missing dns section")
	}
	servers, ok := dns["servers"].([]any)
	if !ok {
		return fmt.Errorf("rendered sing-box config missing dns.servers")
	}
	tags := map[string]int{}
	for _, raw := range servers {
		server, _ := raw.(map[string]any)
		tag, _ := server["tag"].(string)
		tags[tag]++
		if server["type"] == "local" {
			return fmt.Errorf("dns server %q uses forbidden local system resolver: %v", tag, server)
		}
		if tag == "dns-direct" {
			if server["type"] != want.Type || server["server"] != want.Address || server["server_port"] != float64(want.Port) || server["detour"] != "direct" {
				return fmt.Errorf("dns-direct = %v, want %s %s:%d via direct", server, want.Type, want.Address, want.Port)
			}
		}
	}
	if tags["dns-direct"] != 1 {
		return fmt.Errorf("dns-direct rendered %d times, want 1", tags["dns-direct"])
	}
	var refs []string
	if finalRef, ok := dns["final"].(string); ok && finalRef != "" {
		refs = append(refs, finalRef)
	}
	if route, ok := root["route"].(map[string]any); ok {
		if defRes, ok := route["default_domain_resolver"].(map[string]any); ok {
			if srvRef, ok := defRes["server"].(string); ok && srvRef != "" {
				refs = append(refs, srvRef)
			}
		}
	}
	directOutboundFound := false
	if outbounds, ok := root["outbounds"].([]any); ok {
		for _, raw := range outbounds {
			ob, _ := raw.(map[string]any)
			if ref, ok := ob["domain_resolver"].(string); ok && ref != "" {
				refs = append(refs, ref)
			}
			if ob["tag"] == "direct" {
				directOutboundFound = true
				if ob["domain_resolver"] != "dns-direct" {
					return fmt.Errorf("direct outbound domain_resolver = %v, want dns-direct", ob["domain_resolver"])
				}
			}
		}
	}
	if !directOutboundFound {
		return fmt.Errorf("rendered sing-box config missing direct outbound")
	}
	if rules, ok := dns["rules"].([]any); ok {
		for _, raw := range rules {
			if ref, ok := raw.(map[string]any)["server"].(string); ok && ref != "" {
				refs = append(refs, ref)
			}
		}
	}
	for _, ref := range refs {
		if tags[ref] == 0 {
			return fmt.Errorf("resolver %q referenced but not rendered", ref)
		}
	}
	inbounds, ok := root["inbounds"].([]any)
	if !ok || len(inbounds) == 0 {
		return fmt.Errorf("rendered sing-box config missing tun inbound")
	}
	tun, _ := inbounds[0].(map[string]any)
	if tun["type"] == "tun" {
		excludes, _ := tun["route_exclude_address"].([]any)
		found := 0
		for _, raw := range excludes {
			if raw == want.RouteExcludeCIDR {
				found++
			}
		}
		if found != 1 {
			return fmt.Errorf("route_exclude_address = %v, want %s exactly once", excludes, want.RouteExcludeCIDR)
		}
	}
	return nil
}

func Write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func buildVLESSOutbound(cfg config.ProjectConfig, profile model.Profile) (map[string]any, error) {
	transport, err := buildTransport(profile)
	if err != nil {
		return nil, err
	}

	proxyOutbound := map[string]any{
		"type":        "vless",
		"tag":         "proxy",
		"server":      profile.Host,
		"server_port": profile.Port,
		"uuid":        profile.UUID,
	}
	if flow := singboxFlow(profile.Flow); flow != "" {
		proxyOutbound["flow"] = flow
	}
	if tlsConfig := buildTLS(cfg, profile); tlsConfig != nil {
		proxyOutbound["tls"] = tlsConfig
	}
	if transport != nil {
		proxyOutbound["transport"] = transport
	}
	if upstreamHostNeedsDirectDNS(profile) {
		proxyOutbound["domain_resolver"] = "dns-direct"
	}
	return proxyOutbound, nil
}

func singboxFlow(flow string) string {
	// Xray treats the -udp443 suffix as a client-side option. sing-box exposes
	// the equivalent mode as plain Vision and rejects the suffixed spelling.
	if flow == "xtls-rprx-vision-udp443" {
		return "xtls-rprx-vision"
	}
	return flow
}

func processNameDirectRules(processNames []string) []any {
	processNames = configNormalStrings(processNames)
	if len(processNames) == 0 {
		return nil
	}
	return []any{
		map[string]any{
			"process_name": processNames,
			"action":       "route",
			"outbound":     "direct",
		},
	}
}

func configNormalStrings(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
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

func buildTransport(profile model.Profile) (map[string]any, error) {
	switch profile.Network {
	case "", "tcp":
		return nil, nil
	case "grpc":
		transport := map[string]any{
			"type": "grpc",
		}
		if profile.ServiceName != "" {
			transport["service_name"] = profile.ServiceName
		}
		return transport, nil
	default:
		return nil, fmt.Errorf("unsupported network type %q", profile.Network)
	}
}

func buildTLS(cfg config.ProjectConfig, profile model.Profile) map[string]any {
	switch profile.Security {
	case "", "none":
		return nil
	case "tls":
		tlsConfig := map[string]any{
			"enabled": true,
		}
		if profile.SNI != "" {
			tlsConfig["server_name"] = profile.SNI
		}
		if profile.Fingerprint != "" {
			tlsConfig["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": profile.Fingerprint,
			}
		}
		applyTLSClientOptions(cfg, tlsConfig)
		return tlsConfig
	case "reality":
		tlsConfig := map[string]any{
			"enabled": true,
			"reality": map[string]any{
				"enabled":    true,
				"public_key": profile.PublicKey,
			},
		}
		if profile.SNI != "" {
			tlsConfig["server_name"] = profile.SNI
		}
		if profile.Fingerprint != "" {
			tlsConfig["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": profile.Fingerprint,
			}
		}
		if profile.ShortID != "" {
			reality := tlsConfig["reality"].(map[string]any)
			reality["short_id"] = profile.ShortID
		}
		applyTLSClientOptions(cfg, tlsConfig)
		return tlsConfig
	default:
		tlsConfig := map[string]any{
			"enabled": true,
		}
		applyTLSClientOptions(cfg, tlsConfig)
		return tlsConfig
	}
}

func applyTLSClientOptions(cfg config.ProjectConfig, tlsConfig map[string]any) {
	options := cfg.TLSOptions()
	if options.Fragment != nil {
		tlsConfig["fragment"] = *options.Fragment
	}
	if options.FragmentFallbackDelay != "" {
		tlsConfig["fragment_fallback_delay"] = options.FragmentFallbackDelay
	}
	if options.RecordFragment != nil {
		tlsConfig["record_fragment"] = *options.RecordFragment
	}
	if curvePreferences := cfg.NormalizedCurvePreferences(); len(curvePreferences) > 0 {
		tlsConfig["curve_preferences"] = curvePreferences
	}
}
