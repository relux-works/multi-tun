package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

const (
	DefaultDirectDNSType         = "udp"
	DefaultDirectDNSAddress      = "77.88.8.8"
	DefaultDirectDNSPort         = 53
	DefaultDirectDNSRouteExclude = DefaultDirectDNSAddress + "/32"

	DefaultProxyDNSAddress       = "1.1.1.1"
	DefaultProxyDNSTLSPort       = 853
	DefaultProxyDNSPlainPort     = 53
	DefaultProxyDNSTLSServerName = "cloudflare-dns.com"

	DefaultTunMTU             = 1400
	DefaultTunFallbackAddress = "198.18.0.1/30"
)

var (
	allowedDirectDNSTypes = []string{"udp", "tcp"}
	allowedProxyDNSTypes  = []string{"tls", "tcp", "udp"}
	allowedDNSStrategies  = []string{"prefer_ipv4", "ipv4_only", "ipv6_only", "prefer_ipv6"}
)

// DirectDNSConfig configures the loop-free dns-direct resolver used for direct
// domains and direct outbound bootstrapping. Using "local" is strictly forbidden
// because macOS DNS handoff points the system resolver back into the TUN.
type DirectDNSConfig struct {
	Type             string `json:"type,omitempty"`
	Address          string `json:"address,omitempty"`
	Port             int    `json:"port,omitempty"`
	RouteExcludeCIDR string `json:"route_exclude_cidr,omitempty"`
}

func isPlainProxyDNSType(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	return t == "tcp" || t == "udp"
}

func mergeDNSConfig(base DNSConfig, override *DNSConfig) DNSConfig {
	if override == nil {
		return base
	}
	result := base
	if v := strings.TrimSpace(override.Strategy); v != "" {
		result.Strategy = v
	}

	prevProxyType := strings.ToLower(strings.TrimSpace(result.ProxyResolver.Type))
	prevProxyAddr := strings.TrimSpace(result.ProxyResolver.Address)
	if v := strings.TrimSpace(override.ProxyResolver.Type); v != "" {
		newType := strings.ToLower(v)
		if isPlainProxyDNSType(newType) != isPlainProxyDNSType(prevProxyType) && override.ProxyResolver.Port == 0 {
			// Do not carry a DoT port (853) into plain tcp/udp or port 53 into tls.
			result.ProxyResolver.Port = 0
		}
		result.ProxyResolver.Type = v
	}
	if v := strings.TrimSpace(override.ProxyResolver.Address); v != "" {
		if v != prevProxyAddr && strings.TrimSpace(override.ProxyResolver.TLSServerName) == "" {
			// Do not inherit a mismatched SNI from another resolver IP.
			result.ProxyResolver.TLSServerName = ""
		}
		result.ProxyResolver.Address = v
	}
	if override.ProxyResolver.Port != 0 {
		result.ProxyResolver.Port = override.ProxyResolver.Port
	}
	if v := strings.TrimSpace(override.ProxyResolver.TLSServerName); v != "" {
		result.ProxyResolver.TLSServerName = v
	}

	if v := strings.TrimSpace(override.DirectResolver.Type); v != "" {
		result.DirectResolver.Type = v
	}
	if v := strings.TrimSpace(override.DirectResolver.Address); v != "" {
		result.DirectResolver.Address = v
	}
	if override.DirectResolver.Port != 0 {
		result.DirectResolver.Port = override.DirectResolver.Port
	}
	if v := strings.TrimSpace(override.DirectResolver.RouteExcludeCIDR); v != "" {
		result.DirectResolver.RouteExcludeCIDR = v
	}
	if override.FlushWebKitNetworking != nil {
		v := *override.FlushWebKitNetworking
		result.FlushWebKitNetworking = &v
	}
	return result
}

// resolveProxyDNS applies transport-aware defaults lazily without leaking
// DoT defaults (port 853, cloudflare-dns.com) onto partial tcp/udp or custom-IP configs.
func resolveProxyDNS(raw ProxyDNSConfig) ProxyDNSConfig {
	out := ProxyDNSConfig{
		Type:          strings.ToLower(strings.TrimSpace(raw.Type)),
		Address:       strings.TrimSpace(raw.Address),
		Port:          raw.Port,
		TLSServerName: strings.TrimSpace(raw.TLSServerName),
	}
	if out.Type == "" && out.Address == "" && out.Port == 0 && out.TLSServerName == "" {
		return ProxyDNSConfig{
			Address:       DefaultProxyDNSAddress,
			Port:          DefaultProxyDNSTLSPort,
			TLSServerName: DefaultProxyDNSTLSServerName,
		}
	}
	if out.Address == "" {
		out.Address = DefaultProxyDNSAddress
	}
	if addr, err := netip.ParseAddr(out.Address); err == nil && addr.Zone() == "" {
		out.Address = addr.Unmap().String()
	}
	if out.Port == 0 {
		if isPlainProxyDNSType(out.Type) {
			out.Port = DefaultProxyDNSPlainPort
		} else {
			out.Port = DefaultProxyDNSTLSPort
		}
	}
	if !isPlainProxyDNSType(out.Type) && out.TLSServerName == "" && out.Address == DefaultProxyDNSAddress {
		out.TLSServerName = DefaultProxyDNSTLSServerName
	}
	return out
}

// DirectResolver returns the resolved effective direct DNS resolver with defaults
// applied and RouteExcludeCIDR derived automatically from Address when omitted.
func (c ProjectConfig) DirectResolver() DirectDNSConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.DirectResolver()
	}
	return resolveDirectDNS(c.DNS.DirectResolver)
}

func resolveDirectDNS(raw DirectDNSConfig) DirectDNSConfig {
	out := DirectDNSConfig{
		Type:             strings.ToLower(strings.TrimSpace(raw.Type)),
		Address:          strings.TrimSpace(raw.Address),
		Port:             raw.Port,
		RouteExcludeCIDR: strings.TrimSpace(raw.RouteExcludeCIDR),
	}
	if out.Type == "" {
		out.Type = DefaultDirectDNSType
	}
	if out.Address == "" {
		out.Address = DefaultDirectDNSAddress
	}
	if out.Port == 0 {
		out.Port = DefaultDirectDNSPort
	}
	if addr, err := netip.ParseAddr(out.Address); err == nil && addr.Zone() == "" {
		unmapped := addr.Unmap()
		out.Address = unmapped.String()
		if out.RouteExcludeCIDR == "" {
			bits := 128
			if unmapped.Is4() {
				bits = 32
			}
			out.RouteExcludeCIDR = netip.PrefixFrom(unmapped, bits).String()
		} else if pfx, perr := netip.ParsePrefix(out.RouteExcludeCIDR); perr == nil {
			out.RouteExcludeCIDR = pfx.Masked().String()
		}
	}
	return out
}

// ValidateDirectResolver enforces the loop-free direct-DNS invariants on a
// resolved DirectDNSConfig (used by both config validation and sing-box render).
func ValidateDirectResolver(d DirectDNSConfig) error {
	typ := strings.ToLower(strings.TrimSpace(d.Type))
	if typ == "local" {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			`dns.direct_resolver.type "local" is forbidden because macOS DNS handoff points the system resolver back into the TUN; use "udp" or "tcp"`),
			"dns.direct_resolver.type")
	}
	if !slices.Contains(allowedDirectDNSTypes, typ) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.type %q must be one of: %s", d.Type, strings.Join(allowedDirectDNSTypes, ", "))),
			"dns.direct_resolver.type")
	}
	addrStr := strings.TrimSpace(d.Address)
	addr, err := netip.ParseAddr(addrStr)
	if err != nil || addr.Zone() != "" {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.address %q must be a valid IP literal (hostnames cannot bootstrap dns-direct)", d.Address)),
			"dns.direct_resolver.address")
	}
	unmapped := addr.Unmap()
	if unmapped.IsLoopback() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.address %q must not be loopback, unspecified, or multicast", d.Address)),
			"dns.direct_resolver.address")
	}
	if d.Port < 1 || d.Port > 65535 {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.port %d must be between 1 and 65535", d.Port)),
			"dns.direct_resolver.port")
	}
	excl := strings.TrimSpace(d.RouteExcludeCIDR)
	pfx, perr := netip.ParsePrefix(excl)
	if perr != nil {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.route_exclude_cidr %q is not a valid CIDR: %v", d.RouteExcludeCIDR, perr)),
			"dns.direct_resolver.route_exclude_cidr")
	}
	if pfx.Bits() == 0 {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.route_exclude_cidr %q must not be /0", d.RouteExcludeCIDR)),
			"dns.direct_resolver.route_exclude_cidr")
	}
	if !pfx.Contains(unmapped) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.route_exclude_cidr %q must contain dns.direct_resolver.address %s to preserve loop-free TUN bypass", d.RouteExcludeCIDR, unmapped.String())),
			"dns.direct_resolver.route_exclude_cidr")
	}
	return nil
}

// DNSStrategy returns the explicitly configured sing-box DNS strategy, or ""
// to preserve backend defaults (ipv4_only for AWG, prefer_ipv4 otherwise).
func (c ProjectConfig) DNSStrategy() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.DNSStrategy()
	}
	return strings.ToLower(strings.TrimSpace(c.DNS.Strategy))
}

// FlushWebKitNetworking reports whether macOS DNS cache flushing and
// com.apple.WebKit.Networking XPC restart should run after DNS handoff on
// tunnel start/reconnect (default false).
func (c ProjectConfig) FlushWebKitNetworking() bool {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.FlushWebKitNetworking()
	}
	return c.DNS.FlushWebKitNetworking != nil && *c.DNS.FlushWebKitNetworking
}

// TunMTU returns the configured TUN MTU, or DefaultTunMTU (1400) when unset.
func (c ProjectConfig) TunMTU() int {
	if c.Network.TUN.MTU > 0 {
		return c.Network.TUN.MTU
	}
	return DefaultTunMTU
}

// TunRouteExcludeAddresses returns normalized explicit CIDR prefixes excluded
// from the TUN inbound at the OS routing-table level.
func (c ProjectConfig) TunRouteExcludeAddresses() []string {
	if len(c.Network.TUN.RouteExcludeAddress) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(c.Network.TUN.RouteExcludeAddress))
	for _, raw := range c.Network.TUN.RouteExcludeAddress {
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

// TunFallbackAddress returns the fallback IPv4 TUN prefix used when a configured
// TUN IPv4 address collides with an excluded CIDR.
func (c ProjectConfig) TunFallbackAddress() string {
	if v := strings.TrimSpace(c.Network.TUN.FallbackAddress); v != "" {
		return v
	}
	return DefaultTunFallbackAddress
}

// DirectProcessNames returns configured extra process names routed direct.
func (c ProjectConfig) DirectProcessNames() []string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.DirectProcessNames()
	}
	return cloneStrings(c.Routing.DirectProcessNames)
}

// NormalizedDirectProcessNames returns deduplicated trimmed process names routed direct.
func (c ProjectConfig) NormalizedDirectProcessNames() []string {
	return normalizeStrings(c.DirectProcessNames())
}

// validateDNSBlock validates a raw DNSConfig block at pathPrefix (e.g. "dns",
// "servers.egress.dns", "servers.egress.profiles.us.dns"). When partial is true,
// omitted fields are allowed (inheritance), while any explicitly present field
// is strictly validated so profile/server overrides can never hide invalid values.
func validateDNSBlock(dnsCfg DNSConfig, pathPrefix string, partial bool) error {
	// Direct resolver checks
	rawDirectType := strings.ToLower(strings.TrimSpace(dnsCfg.DirectResolver.Type))
	if rawDirectType != "" {
		if rawDirectType == "local" {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf(`%s.direct_resolver.type "local" is forbidden because macOS DNS handoff points the system resolver back into the TUN; use "udp" or "tcp"`, pathPrefix)),
				pathPrefix+".direct_resolver.type")
		}
		if !slices.Contains(allowedDirectDNSTypes, rawDirectType) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.direct_resolver.type %q must be one of: %s", pathPrefix, dnsCfg.DirectResolver.Type, strings.Join(allowedDirectDNSTypes, ", "))),
				pathPrefix+".direct_resolver.type")
		}
	}

	rawDirectAddr := strings.TrimSpace(dnsCfg.DirectResolver.Address)
	var directAddr netip.Addr
	hasDirectAddr := false
	if rawDirectAddr != "" || !partial {
		effAddrStr := firstNonEmpty(rawDirectAddr, DefaultDirectDNSAddress)
		addr, err := netip.ParseAddr(effAddrStr)
		if err != nil || addr.Zone() != "" {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.direct_resolver.address %q must be a valid IP literal (hostnames cannot bootstrap dns-direct)", pathPrefix, effAddrStr)),
				pathPrefix+".direct_resolver.address")
		}
		unmapped := addr.Unmap()
		if unmapped.IsLoopback() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.direct_resolver.address %q must not be loopback, unspecified, or multicast", pathPrefix, effAddrStr)),
				pathPrefix+".direct_resolver.address")
		}
		directAddr = unmapped
		hasDirectAddr = true
	}

	if dnsCfg.DirectResolver.Port != 0 && (dnsCfg.DirectResolver.Port < 1 || dnsCfg.DirectResolver.Port > 65535) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("%s.direct_resolver.port %d must be between 1 and 65535", pathPrefix, dnsCfg.DirectResolver.Port)),
			pathPrefix+".direct_resolver.port")
	}

	if rawExcl := strings.TrimSpace(dnsCfg.DirectResolver.RouteExcludeCIDR); rawExcl != "" {
		pfx, perr := netip.ParsePrefix(rawExcl)
		if perr != nil {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.direct_resolver.route_exclude_cidr %q is not a valid CIDR: %v", pathPrefix, rawExcl, perr)),
				pathPrefix+".direct_resolver.route_exclude_cidr")
		}
		if pfx.Bits() == 0 {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.direct_resolver.route_exclude_cidr %q must not be /0", pathPrefix, rawExcl)),
				pathPrefix+".direct_resolver.route_exclude_cidr")
		}
		if hasDirectAddr && !pfx.Contains(directAddr) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.direct_resolver.route_exclude_cidr %q must contain %s.direct_resolver.address %s to preserve loop-free TUN bypass", pathPrefix, rawExcl, pathPrefix, directAddr.String())),
				pathPrefix+".direct_resolver.route_exclude_cidr")
		}
	}

	// Proxy resolver checks
	rawProxyType := strings.ToLower(strings.TrimSpace(dnsCfg.ProxyResolver.Type))
	if rawProxyType != "" && !slices.Contains(allowedProxyDNSTypes, rawProxyType) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("%s.proxy_resolver.type %q must be one of: %s", pathPrefix, dnsCfg.ProxyResolver.Type, strings.Join(allowedProxyDNSTypes, ", "))),
			pathPrefix+".proxy_resolver.type")
	}
	if rawProxyAddr := strings.TrimSpace(dnsCfg.ProxyResolver.Address); rawProxyAddr != "" {
		pAddr, err := netip.ParseAddr(rawProxyAddr)
		if err != nil || pAddr.Zone() != "" {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.proxy_resolver.address %q must be a valid IP literal", pathPrefix, dnsCfg.ProxyResolver.Address)),
				pathPrefix+".proxy_resolver.address")
		}
		unmapped := pAddr.Unmap()
		if unmapped.IsLoopback() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.proxy_resolver.address %q must not be loopback, unspecified, or multicast", pathPrefix, dnsCfg.ProxyResolver.Address)),
				pathPrefix+".proxy_resolver.address")
		}
	}
	if dnsCfg.ProxyResolver.Port != 0 && (dnsCfg.ProxyResolver.Port < 1 || dnsCfg.ProxyResolver.Port > 65535) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("%s.proxy_resolver.port %d must be between 1 and 65535", pathPrefix, dnsCfg.ProxyResolver.Port)),
			pathPrefix+".proxy_resolver.port")
	}

	// Strategy check
	if rawStrategy := strings.ToLower(strings.TrimSpace(dnsCfg.Strategy)); rawStrategy != "" {
		if !slices.Contains(allowedDNSStrategies, rawStrategy) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s.strategy %q must be one of: %s", pathPrefix, dnsCfg.Strategy, strings.Join(allowedDNSStrategies, ", "))),
				pathPrefix+".strategy")
		}
	}
	return nil
}

func validateDirectProcessNames(names []string, pathPrefix string) error {
	for i, proc := range names {
		if strings.TrimSpace(proc) == "" || strings.ContainsFunc(proc, unicode.IsControl) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s[%d] %q is empty or contains control characters", pathPrefix, i, proc)),
				fmt.Sprintf("%s[%d]", pathPrefix, i))
		}
	}
	return nil
}

// validateAllScopedDNSAndProcesses checks raw server-level and profile-level
// DNS/process overrides so profile overrides can never shadow an invalid server block.
func (c ProjectConfig) validateAllScopedDNSAndProcesses() error {
	for serverName, server := range c.Servers {
		srvPrefix := "servers." + serverName
		if server.DNS != nil {
			if err := validateDNSBlock(*server.DNS, srvPrefix+".dns", true); err != nil {
				return err
			}
			mergedSrv := mergeDNSConfig(c.DNS, server.DNS)
			if err := validateDNSBlock(mergedSrv, srvPrefix+".dns", false); err != nil {
				return err
			}
		}
		if server.Routing != nil {
			if err := validateDirectProcessNames(server.Routing.DirectProcessNames, srvPrefix+".routing.direct_process_names"); err != nil {
				return err
			}
		}
		for profileName, profile := range server.Profiles {
			profPrefix := srvPrefix + ".profiles." + profileName
			if profile.DNS != nil {
				if err := validateDNSBlock(*profile.DNS, profPrefix+".dns", true); err != nil {
					return err
				}
			}
			if profile.Routing != nil {
				if err := validateDirectProcessNames(profile.Routing.DirectProcessNames, profPrefix+".routing.direct_process_names"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c ProjectConfig) validateDirectDNSAndTUN() error {
	// 1. Validate DNS block (direct_resolver, proxy_resolver, strategy)
	if err := validateDNSBlock(c.DNS, "dns", false); err != nil {
		return err
	}
	resolvedDirect := resolveDirectDNS(c.DNS.DirectResolver)
	if err := ValidateDirectResolver(resolvedDirect); err != nil {
		return err
	}

	// Validate resolved proxy_resolver IP literal, port, and TLS SNI
	resolvedProxy := resolveProxyDNS(c.DNS.ProxyResolver)
	if strings.TrimSpace(c.DNS.ProxyResolver.Address) == "" && strings.TrimSpace(c.DNS.ProxyResolver.Type) == "" && c.DNS.ProxyResolver.Port == 0 && strings.TrimSpace(c.DNS.ProxyResolver.TLSServerName) == "" && c.Render != nil {
		resolvedProxy = resolveProxyDNS(c.Render.ProxyDNS)
	}
	proxyAddr, pErr := netip.ParseAddr(strings.TrimSpace(resolvedProxy.Address))
	if pErr != nil || proxyAddr.Zone() != "" {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.proxy_resolver.address %q must be a valid IP literal", resolvedProxy.Address)),
			"dns.proxy_resolver.address")
	}
	proxyAddr = proxyAddr.Unmap()
	if proxyAddr.IsLoopback() || proxyAddr.IsUnspecified() || proxyAddr.IsMulticast() {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.proxy_resolver.address %q must not be loopback, unspecified, or multicast", resolvedProxy.Address)),
			"dns.proxy_resolver.address")
	}
	if resolvedProxy.Port < 1 || resolvedProxy.Port > 65535 {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.proxy_resolver.port %d must be between 1 and 65535", resolvedProxy.Port)),
			"dns.proxy_resolver.port")
	}
	if !isPlainProxyDNSType(resolvedProxy.Type) && strings.TrimSpace(resolvedProxy.TLSServerName) == "" {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			"dns.proxy_resolver.tls_server_name is required when dns.proxy_resolver.type is tls or default"),
			"dns.proxy_resolver.tls_server_name")
	}

	// 2. Enforce macOS DNS handoff anti-leak invariant: direct_resolver.route_exclude_cidr
	// MUST NOT cover dns.proxy_resolver.address, or macOS DNS handoff bypasses the TUN completely.
	directExclPfx, _ := netip.ParsePrefix(resolvedDirect.RouteExcludeCIDR)
	if directExclPfx.IsValid() && directExclPfx.Contains(proxyAddr) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("dns.direct_resolver.route_exclude_cidr %q covers dns.proxy_resolver.address %s, which would bypass macOS TUN DNS hijack; use distinct direct and proxy resolver IPs", resolvedDirect.RouteExcludeCIDR, proxyAddr.String())),
			"dns.direct_resolver.route_exclude_cidr")
	}

	// 3. Validate network.tun.mtu, route_exclude_address, fallback_address
	if c.Network.TUN.MTU != 0 && (c.Network.TUN.MTU < 576 || c.Network.TUN.MTU > 65535) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("network.tun.mtu %d must be between 576 and 65535", c.Network.TUN.MTU)),
			"network.tun.mtu")
	}
	var staticExcludes []netip.Prefix
	if directExclPfx.IsValid() {
		staticExcludes = append(staticExcludes, directExclPfx)
	}
	for i, raw := range c.Network.TUN.RouteExcludeAddress {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, "network.tun.route_exclude_address cannot contain empty entries"),
				fmt.Sprintf("network.tun.route_exclude_address[%d]", i))
		}
		pfx, perr := netip.ParsePrefix(trimmed)
		if perr != nil {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.route_exclude_address[%d] %q is not a valid CIDR: %v", i, raw, perr)),
				fmt.Sprintf("network.tun.route_exclude_address[%d]", i))
		}
		if pfx.Bits() == 0 {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.route_exclude_address[%d] %q must not be /0", i, raw)),
				fmt.Sprintf("network.tun.route_exclude_address[%d]", i))
		}
		if pfx.Contains(proxyAddr) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.route_exclude_address[%d] %q covers dns.proxy_resolver.address %s, which would bypass macOS TUN DNS hijack", i, raw, proxyAddr.String())),
				fmt.Sprintf("network.tun.route_exclude_address[%d]", i))
		}
		staticExcludes = append(staticExcludes, pfx.Masked())
	}
	for i, raw := range c.Routing.Routes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if pfx, perr := netip.ParsePrefix(trimmed); perr == nil && pfx.Bits() > 0 {
			if pfx.Contains(proxyAddr) {
				return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
					fmt.Sprintf("routing.routes[%d] %q covers dns.proxy_resolver.address %s, which would bypass macOS TUN DNS hijack", i, raw, proxyAddr.String())),
					fmt.Sprintf("routing.routes[%d]", i))
			}
			staticExcludes = append(staticExcludes, pfx.Masked())
		}
	}

	if fb := strings.TrimSpace(c.Network.TUN.FallbackAddress); fb != "" {
		pfx, perr := netip.ParsePrefix(fb)
		if perr != nil || !pfx.Addr().Is4() || pfx.Bits() == 0 {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.fallback_address %q must be a valid non-/0 IPv4 CIDR prefix", fb)),
				"network.tun.fallback_address")
		}
		fbAddr := pfx.Addr()
		if fbAddr.IsLoopback() || fbAddr.IsUnspecified() || fbAddr.IsMulticast() {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.fallback_address %q must not be loopback, unspecified, or multicast", fb)),
				"network.tun.fallback_address")
		}
		if pfx.Bits() < 31 && fbAddr == pfx.Masked().Addr() {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.fallback_address %q must specify a host address (not the network address)", fb)),
				"network.tun.fallback_address")
		}
		for _, ex := range staticExcludes {
			if pfx.Overlaps(ex) {
				return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
					fmt.Sprintf("network.tun.fallback_address %q overlaps excluded CIDR %s", fb, ex.String())),
					"network.tun.fallback_address")
			}
		}
	} else if len(staticExcludes) > 0 {
		// If any primary IPv4 TUN address collides with a static exclude, the
		// effective default fallback address must not also collide.
		primaryCollides := false
		for _, rawAddr := range c.TunAddresses() {
			if p, err := netip.ParsePrefix(strings.TrimSpace(rawAddr)); err == nil && p.Addr().Is4() {
				for _, ex := range staticExcludes {
					if p.Overlaps(ex) {
						primaryCollides = true
						break
					}
				}
			}
			if primaryCollides {
				break
			}
		}
		if primaryCollides {
			if defFB, err := netip.ParsePrefix(DefaultTunFallbackAddress); err == nil {
				for _, ex := range staticExcludes {
					if defFB.Overlaps(ex) {
						return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
							fmt.Sprintf("default network.tun.fallback_address %s overlaps excluded CIDR %s while primary TUN address also collides; set an explicit non-overlapping network.tun.fallback_address", DefaultTunFallbackAddress, ex.String())),
							"network.tun.fallback_address")
					}
				}
			}
		}
	}

	// 4. Validate routing.direct_process_names
	if err := validateDirectProcessNames(c.Routing.DirectProcessNames, "routing.direct_process_names"); err != nil {
		return err
	}
	return nil
}
