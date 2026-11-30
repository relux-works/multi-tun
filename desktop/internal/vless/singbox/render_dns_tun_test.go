package singbox

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
)

func TestRenderDeclarativeDirectDNSProxyDNSTUNAndProcesses(t *testing.T) {
	t.Parallel()

	profile := model.Profile{
		ID:       "egress-us",
		Name:     "Egress US",
		Protocol: "vless",
		UUID:     "00000000-0000-0000-0000-000000000001",
		Host:     "203.0.113.10",
		Port:     443,
		Network:  "tcp",
		Security: "tls",
	}

	var renderedForSingBoxCheck [][]byte

	t.Run("custom TCP IPv4 direct_resolver, custom subnet exclude, custom MTU, custom excludes, custom processes, explicit strategy", func(t *testing.T) {
		cfg := config.Default()
		cfg.DNS.Strategy = "ipv4_only"
		cfg.DNS.DirectResolver = config.DirectDNSConfig{
			Type:             "tcp",
			Address:          "198.51.100.53",
			Port:             5353,
			RouteExcludeCIDR: "198.51.100.0/24",
		}
		cfg.DNS.ProxyResolver = config.ProxyDNSConfig{
			Type:    "udp",
			Address: "9.9.9.9",
			Port:    53,
		}
		cfg.Network.TUN.MTU = 1360
		// Include unmasked host bits in routing.routes to verify canonical dedup with network.tun.route_exclude_address
		cfg.Routing.Routes = []string{"192.0.2.5/24"}
		cfg.Network.TUN.RouteExcludeAddress = []string{"192.0.2.0/24"}
		cfg.Routing.DirectProcessNames = []string{"corp-sync", "openconnect", "corp-sync"}

		data, err := RenderWithOptions(cfg, profile, RenderOptions{})
		if err != nil {
			t.Fatalf("RenderWithOptions() error: %v", err)
		}
		if err := vpncore.ValidateSingBoxConfig(data); err != nil {
			t.Fatalf("ValidateSingBoxConfig() refused config: %v", err)
		}
		if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
			t.Fatalf("ValidateDirectDNSContract() failed: %v", err)
		}
		renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatal(err)
		}

		// Verify dns.strategy & dns-proxy
		dnsObj := root["dns"].(map[string]any)
		if dnsObj["strategy"] != "ipv4_only" {
			t.Fatalf("dns.strategy = %v, want ipv4_only", dnsObj["strategy"])
		}
		foundProxy := false
		for _, raw := range dnsObj["servers"].([]any) {
			srv := raw.(map[string]any)
			if srv["tag"] == "dns-proxy" {
				foundProxy = true
				if srv["type"] != "udp" || srv["server"] != "9.9.9.9" || srv["server_port"] != float64(53) || srv["detour"] != "proxy" {
					t.Fatalf("unexpected dns-proxy server: %v", srv)
				}
				if _, hasTLS := srv["tls"]; hasTLS {
					t.Fatalf("udp dns-proxy should not include tls block: %v", srv)
				}
			}
		}
		if !foundProxy {
			t.Fatal("dns-proxy server missing")
		}

		// Verify TUN MTU and canonical deduplicated route_exclude_address
		tun := root["inbounds"].([]any)[0].(map[string]any)
		if tun["mtu"] != float64(1360) {
			t.Fatalf("tun.mtu = %v, want 1360", tun["mtu"])
		}
		excludes := tun["route_exclude_address"].([]any)
		count192 := 0
		for _, raw := range excludes {
			if raw == "192.0.2.0/24" {
				count192++
			}
		}
		if count192 != 1 {
			t.Fatalf("expected 192.0.2.0/24 once after canonical dedup, got %d in %v", count192, excludes)
		}
		for _, wantCIDR := range []string{"203.0.113.10/32", "192.0.2.0/24", "198.51.100.0/24"} {
			if !slices.Contains(excludes, any(wantCIDR)) {
				t.Fatalf("tun.route_exclude_address = %v, missing %s", excludes, wantCIDR)
			}
		}

		// Verify deduplicated direct process_name rule
		firstRule := root["route"].(map[string]any)["rules"].([]any)[0].(map[string]any)
		procNames := firstRule["process_name"].([]any)
		if !slices.Equal(procNames, []any{"openconnect", "corp-sync"}) {
			t.Fatalf("direct process_name = %v, want [openconnect corp-sync]", procNames)
		}
	})

	t.Run("IPv6 direct_resolver auto-derives /128 exclude and custom TUN fallback triggers on prefix overlap", func(t *testing.T) {
		cfg := config.Default()
		cfg.DNS.DirectResolver = config.DirectDNSConfig{
			Type:    "udp",
			Address: "2001:db8::53",
		}
		// Give TUN a /24 and exclude a /32 inside that /24 to test p.Overlaps(ex) relocation.
		cfg.Network.TUN.Addresses = []string{"172.19.0.1/24", "fdfe:dcba:9876::1/126"}
		cfg.Network.TUN.RouteExcludeAddress = []string{"172.19.0.53/32"}
		cfg.Network.TUN.FallbackAddress = "198.18.42.1/30"

		data, err := RenderWithOptions(cfg, profile, RenderOptions{})
		if err != nil {
			t.Fatalf("RenderWithOptions() error: %v", err)
		}
		if err := vpncore.ValidateSingBoxConfig(data); err != nil {
			t.Fatalf("ValidateSingBoxConfig() refused config: %v", err)
		}
		if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
			t.Fatalf("ValidateDirectDNSContract() failed: %v", err)
		}
		renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatal(err)
		}
		tun := root["inbounds"].([]any)[0].(map[string]any)
		addrs := tun["address"].([]any)
		if !slices.Contains(addrs, any("198.18.42.1/30")) {
			t.Fatalf("expected overlapped TUN address to relocate to 198.18.42.1/30, got %v", addrs)
		}
		if slices.Contains(addrs, any("172.19.0.1/24")) {
			t.Fatalf("overlapped TUN address 172.19.0.1/24 should have been replaced, got %v", addrs)
		}
	})

	t.Run("AWG explicit proxy_resolver.type=tls overrides default AWG tcp:53 remap", func(t *testing.T) {
		cfg := config.Default()
		cfg.Engine = &config.EngineConfig{Type: config.EngineAWG}
		cfg.DNS.Strategy = "prefer_ipv4"
		cfg.DNS.ProxyResolver = config.ProxyDNSConfig{
			Type:          "tls",
			Address:       "1.1.1.1",
			Port:          853,
			TLSServerName: "cloudflare-dns.com",
		}
		data, err := RenderAWGFrontendWithOptions(cfg, model.Profile{Host: "192.0.2.42", Port: 51820}, RenderOptions{})
		if err != nil {
			t.Fatalf("RenderAWGFrontendWithOptions() error: %v", err)
		}
		if err := vpncore.ValidateSingBoxConfig(data); err != nil {
			t.Fatalf("ValidateSingBoxConfig() refused AWG config: %v", err)
		}
		if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
			t.Fatalf("ValidateDirectDNSContract(AWG) failed: %v", err)
		}
		renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatal(err)
		}
		dnsObj := root["dns"].(map[string]any)
		if dnsObj["strategy"] != "prefer_ipv4" {
			t.Fatalf("AWG explicit dns.strategy = %v, want prefer_ipv4", dnsObj["strategy"])
		}
		for _, raw := range dnsObj["servers"].([]any) {
			srv := raw.(map[string]any)
			if srv["tag"] == "dns-proxy" {
				if srv["type"] != "tls" || srv["server"] != "1.1.1.1" || srv["server_port"] != float64(853) {
					t.Fatalf("AWG explicit tls dns-proxy = %v", srv)
				}
			}
		}
	})

	t.Run("renderer enforces loop-free direct-DNS invariants even on unvalidated configs", func(t *testing.T) {
		badLocal := config.Default()
		badLocal.DNS.DirectResolver.Type = "local"
		if _, err := RenderWithOptions(badLocal, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse direct_resolver.type=local")
		}

		badHost := config.Default()
		badHost.DNS.DirectResolver.Address = "dns.example.invalid"
		if _, err := RenderWithOptions(badHost, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse hostname direct_resolver.address")
		}
	})

	if sbBin, lookErr := exec.LookPath("sing-box"); lookErr == nil {
		dir := t.TempDir()
		for i, data := range renderedForSingBoxCheck {
			p := filepath.Join(dir, fmt.Sprintf("cfg-%d.json", i))
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			out, cerr := exec.Command(sbBin, "check", "-c", p).CombinedOutput()
			if cerr != nil {
				t.Fatalf("sing-box check cfg-%d failed: %v\noutput: %s\nconfig:\n%s", i, cerr, string(out), string(data))
			}
		}
	}
}
