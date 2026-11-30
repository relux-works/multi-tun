package config

import (
	"slices"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func TestDeclarativeDirectDNSAndTUNDefaultsAndMerging(t *testing.T) {
	t.Parallel()

	t.Run("defaults", func(t *testing.T) {
		cfg := Default()
		direct := cfg.DirectResolver()
		if direct.Type != DefaultDirectDNSType || direct.Address != DefaultDirectDNSAddress || direct.Port != DefaultDirectDNSPort || direct.RouteExcludeCIDR != DefaultDirectDNSRouteExclude {
			t.Fatalf("unexpected default DirectResolver: %+v", direct)
		}
		if cfg.DNSStrategy() != "" {
			t.Fatalf("expected empty default DNSStrategy, got %q", cfg.DNSStrategy())
		}
		if cfg.FlushWebKitNetworking() {
			t.Fatal("expected default FlushWebKitNetworking=false")
		}
		if cfg.TunMTU() != DefaultTunMTU {
			t.Fatalf("TunMTU() = %d, want %d", cfg.TunMTU(), DefaultTunMTU)
		}
		if cfg.TunFallbackAddress() != DefaultTunFallbackAddress {
			t.Fatalf("TunFallbackAddress() = %q, want %q", cfg.TunFallbackAddress(), DefaultTunFallbackAddress)
		}
		if len(cfg.TunRouteExcludeAddresses()) != 0 {
			t.Fatalf("expected empty default TunRouteExcludeAddresses, got %v", cfg.TunRouteExcludeAddresses())
		}
		if len(cfg.NormalizedDirectProcessNames()) != 0 {
			t.Fatalf("expected empty default DirectProcessNames, got %v", cfg.NormalizedDirectProcessNames())
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("default Validate() error: %v", err)
		}
	})

	t.Run("custom IPv4, IPv6 auto-exclude, and broader route_exclude_cidr", func(t *testing.T) {
		cfg := Default()
		cfg.DNS.DirectResolver = DirectDNSConfig{
			Type:    "tcp",
			Address: "9.9.9.9",
			Port:    5353,
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() custom IPv4 error: %v", err)
		}
		got := cfg.DirectResolver()
		if got.Type != "tcp" || got.Address != "9.9.9.9" || got.Port != 5353 || got.RouteExcludeCIDR != "9.9.9.9/32" {
			t.Fatalf("unexpected custom IPv4 DirectResolver: %+v", got)
		}

		// IPv6 literal auto-derives /128
		cfg.DNS.DirectResolver = DirectDNSConfig{
			Type:    "udp",
			Address: "2001:db8::53",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() custom IPv6 error: %v", err)
		}
		got = cfg.DirectResolver()
		if got.Address != "2001:db8::53" || got.Port != 53 || got.RouteExcludeCIDR != "2001:db8::53/128" {
			t.Fatalf("unexpected custom IPv6 DirectResolver: %+v", got)
		}

		// Explicit broader CIDR containing address (with host bits masked)
		cfg.DNS.DirectResolver = DirectDNSConfig{
			Address:          "198.51.100.53",
			RouteExcludeCIDR: "198.51.100.53/24",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() broader CIDR error: %v", err)
		}
		got = cfg.DirectResolver()
		if got.RouteExcludeCIDR != "198.51.100.0/24" {
			t.Fatalf("RouteExcludeCIDR = %q, want 198.51.100.0/24", got.RouteExcludeCIDR)
		}
	})

	t.Run("proxy resolver tcp/udp does not require tls_server_name", func(t *testing.T) {
		for _, typ := range []string{"tcp", "udp"} {
			cfg := Default()
			cfg.DNS.ProxyResolver = ProxyDNSConfig{
				Type:    typ,
				Address: "8.8.4.4",
				Port:    53,
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() with proxy type=%s without tls_server_name: %v", typ, err)
			}
		}
		// Default 1.1.1.1 auto-resolves its canonical DoT SNI cloudflare-dns.com
		cfgDefaultTLS := Default()
		cfgDefaultTLS.DNS.ProxyResolver = ProxyDNSConfig{
			Type:    "tls",
			Address: "1.1.1.1",
			Port:    853,
		}
		if err := cfgDefaultTLS.Validate(); err != nil {
			t.Fatalf("Validate() default 1.1.1.1 tls error: %v", err)
		}
		if got := cfgDefaultTLS.ProxyResolver(); got.TLSServerName != DefaultProxyDNSTLSServerName {
			t.Fatalf("1.1.1.1 tls TLSServerName = %q, want %q", got.TLSServerName, DefaultProxyDNSTLSServerName)
		}

		// Any custom IP with type=tls MUST specify tls_server_name
		cfg := Default()
		cfg.DNS.ProxyResolver = ProxyDNSConfig{
			Type:    "tls",
			Address: "9.9.9.9",
			Port:    853,
		}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("expected refusal_invalid_dsl when custom-IP proxy type=tls omits tls_server_name, got %v", err)
		}
	})

	t.Run("server and profile DNS overrides merge cleanly in Effective()", func(t *testing.T) {
		cfg := Default()
		cfg.Source = SourceConfig{}
		cfg.DNS.Strategy = "prefer_ipv4"
		cfg.DNS.DirectResolver = DirectDNSConfig{
			Type:    "udp",
			Address: "77.88.8.8",
			Port:    53,
		}
		cfg.Network.TUN.MTU = 1380
		cfg.Network.TUN.FallbackAddress = "198.18.0.5/30"
		cfg.Network.TUN.RouteExcludeAddress = []string{"192.0.2.5/24", "192.0.2.0/24", "198.51.100.0/24"}
		cfg.Routing.DirectProcessNames = []string{"corp-agent", " corp-agent ", "backup-sync"}
		cfg.Servers = map[string]ServerConfig{
			"egress": {
				Source: SourceConfig{Mode: SourceModeProxy, URL: "https://example.invalid/sub"},
				Engine: &EngineConfig{Type: EngineSingbox},
				DNS: &DNSConfig{
					DirectResolver: DirectDNSConfig{Type: "tcp", Address: "77.88.8.1"},
					ProxyResolver:  ProxyDNSConfig{Type: "tcp", Address: "8.8.4.4", Port: 53},
				},
				Profiles: map[string]ProfileConfig{
					"us": {
						Selector: "US",
						DNS: &DNSConfig{
							Strategy:       "ipv4_only",
							DirectResolver: DirectDNSConfig{Port: 5353},
						},
					},
				},
			},
		}
		cfg.Current = &CurrentConfig{Server: "egress", Profile: "us"}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() merged server/profile config error: %v", err)
		}
		// Accessors on multi-server config must resolve through Effective()
		if got := cfg.DirectResolver(); got.Type != "tcp" || got.Address != "77.88.8.1" || got.Port != 5353 || got.RouteExcludeCIDR != "77.88.8.1/32" {
			t.Fatalf("effective DirectResolver = %+v", got)
		}
		if got := cfg.ProxyResolver(); got.Type != "tcp" || got.Address != "8.8.4.4" || got.Port != 53 {
			t.Fatalf("effective ProxyResolver = %+v", got)
		}
		if got := cfg.DNSStrategy(); got != "ipv4_only" {
			t.Fatalf("effective DNSStrategy = %q, want ipv4_only", got)
		}
		if got := cfg.TunMTU(); got != 1380 {
			t.Fatalf("TunMTU = %d, want 1380", got)
		}
		if got := cfg.TunFallbackAddress(); got != "198.18.0.5/30" {
			t.Fatalf("TunFallbackAddress = %q", got)
		}
		if got := cfg.TunRouteExcludeAddresses(); !slices.Equal(got, []string{"192.0.2.0/24", "198.51.100.0/24"}) {
			t.Fatalf("TunRouteExcludeAddresses = %v", got)
		}
		if got := cfg.NormalizedDirectProcessNames(); !slices.Equal(got, []string{"corp-agent", "backup-sync"}) {
			t.Fatalf("NormalizedDirectProcessNames = %v", got)
		}
	})
}

func TestDeclarativeDirectDNSAndTUNValidationRefusals(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*ProjectConfig)
	}{
		{
			name: "forbids dns.direct_resolver.type=local",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Type = "local"
			},
		},
		{
			name: "forbids unknown direct_resolver.type",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Type = "https"
			},
		},
		{
			name: "forbids hostname in direct_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "dns.example.com"
			},
		},
		{
			name: "forbids loopback direct_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "127.0.0.1"
			},
		},
		{
			name: "forbids unspecified direct_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "0.0.0.0"
			},
		},
		{
			name: "forbids multicast direct_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "224.0.0.251"
			},
		},
		{
			name: "forbids zoned IPv6 direct_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "fe80::1%en0"
			},
		},
		{
			name: "forbids out-of-range direct_resolver.port",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Port = 70000
			},
		},
		{
			name: "forbids negative direct_resolver.port",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Port = -5
			},
		},
		{
			name: "forbids invalid direct_resolver.route_exclude_cidr",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.RouteExcludeCIDR = "not-a-cidr"
			},
		},
		{
			name: "forbids /0 direct_resolver.route_exclude_cidr",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.RouteExcludeCIDR = "0.0.0.0/0"
			},
		},
		{
			name: "forbids route_exclude_cidr not containing address",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "77.88.8.8"
				c.DNS.DirectResolver.RouteExcludeCIDR = "198.51.100.0/24"
			},
		},
		{
			name: "forbids invalid proxy_resolver.type",
			mutate: func(c *ProjectConfig) {
				c.DNS.ProxyResolver.Type = "local"
			},
		},
		{
			name: "forbids hostname in proxy_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.ProxyResolver.Address = "dns.example.com"
			},
		},
		{
			name: "forbids loopback in proxy_resolver.address",
			mutate: func(c *ProjectConfig) {
				c.DNS.ProxyResolver.Address = "127.0.0.1"
			},
		},
		{
			name: "forbids direct_resolver matching proxy_resolver (DNS handoff leak)",
			mutate: func(c *ProjectConfig) {
				c.DNS.DirectResolver.Address = "1.1.1.1"
			},
		},
		{
			name: "forbids tun route_exclude_address covering proxy_resolver (DNS handoff leak)",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.RouteExcludeAddress = []string{"1.0.0.0/8"}
			},
		},
		{
			name: "forbids routing.routes covering proxy_resolver (DNS handoff leak)",
			mutate: func(c *ProjectConfig) {
				c.Routing.Routes = []string{"1.1.1.1/32"}
			},
		},
		{
			name: "forbids invalid dns.strategy",
			mutate: func(c *ProjectConfig) {
				c.DNS.Strategy = "dual_stack_magic"
			},
		},
		{
			name: "forbids invalid tun stack with refusal_invalid_dsl",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.Stack = "badstack"
			},
		},
		{
			name: "forbids MTU below 576",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.MTU = 500
			},
		},
		{
			name: "forbids MTU above 65535",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.MTU = 70000
			},
		},
		{
			name: "forbids invalid tun route_exclude_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.RouteExcludeAddress = []string{"bad-cidr"}
			},
		},
		{
			name: "forbids empty tun route_exclude_address element",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.RouteExcludeAddress = []string{"  "}
			},
		},
		{
			name: "forbids /0 tun route_exclude_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.RouteExcludeAddress = []string{"0.0.0.0/0"}
			},
		},
		{
			name: "forbids IPv6 tun fallback_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.FallbackAddress = "fd00::1/126"
			},
		},
		{
			name: "forbids /0 tun fallback_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.FallbackAddress = "0.0.0.0/0"
			},
		},
		{
			name: "forbids loopback tun fallback_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.FallbackAddress = "127.0.0.1/30"
			},
		},
		{
			name: "forbids network-address zero-host-bits tun fallback_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.FallbackAddress = "198.18.0.0/30"
			},
		},
		{
			name: "forbids tun fallback_address overlapping excluded CIDR",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.RouteExcludeAddress = []string{"198.18.0.0/16"}
				c.Network.TUN.FallbackAddress = "198.18.1.1/30"
			},
		},
		{
			name: "forbids invalid tun fallback_address",
			mutate: func(c *ProjectConfig) {
				c.Network.TUN.FallbackAddress = "not-an-ip"
			},
		},
		{
			name: "forbids empty direct_process_names element",
			mutate: func(c *ProjectConfig) {
				c.Routing.DirectProcessNames = []string{""}
			},
		},
		{
			name: "forbids control characters in direct_process_names",
			mutate: func(c *ProjectConfig) {
				c.Routing.DirectProcessNames = []string{"bad\nproc"}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation refusal for %s, got nil", tc.name)
			}
			if !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
				t.Fatalf("expected %s, got %v", dsl.RefusalInvalidDSL, err)
			}
		})
	}
}

func TestScopedDNSAndPartialProxyResolverRegressions(t *testing.T) {
	t.Parallel()

	t.Run("partial JSON proxy_resolver tcp defaults to port 53 not 853", func(t *testing.T) {
		raw := []byte(`{
			"source": {"mode": "proxy", "url": "https://example.invalid/sub"},
			"dns": {"proxy_resolver": {"type": "tcp"}}
		}`)
		loaded, err := ValidateRawForPath(raw, "configs/local.json", false)
		if err != nil {
			t.Fatalf("ValidateRawForPath(tcp) unexpected error: %v", err)
		}
		got := loaded.ProxyResolver()
		if got.Type != "tcp" || got.Address != "1.1.1.1" || got.Port != 53 {
			t.Fatalf("partial tcp ProxyResolver = %+v, want tcp 1.1.1.1:53", got)
		}
	})

	t.Run("partial JSON proxy_resolver tls custom IP without SNI is refused", func(t *testing.T) {
		raw := []byte(`{
			"source": {"mode": "proxy", "url": "https://example.invalid/sub"},
			"dns": {"proxy_resolver": {"type": "tls", "address": "9.9.9.9"}}
		}`)
		_, err := ValidateRawForPath(raw, "configs/local.json", false)
		if !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("expected refusal_invalid_dsl when tls custom IP omits tls_server_name, got %v", err)
		}
	})

	t.Run("profile override cannot mask server dns.direct_resolver.type=local or negative port", func(t *testing.T) {
		cfg := Default()
		cfg.Source = SourceConfig{}
		cfg.Servers = map[string]ServerConfig{
			"egress": {
				Source: SourceConfig{Mode: SourceModeProxy, URL: "https://example.invalid/sub"},
				Engine: &EngineConfig{Type: EngineSingbox},
				DNS:    &DNSConfig{DirectResolver: DirectDNSConfig{Type: "local"}},
				Profiles: map[string]ProfileConfig{
					"us": {
						Selector: "US",
						DNS:      &DNSConfig{DirectResolver: DirectDNSConfig{Type: "udp"}},
					},
				},
			},
		}
		cfg.Current = &CurrentConfig{Server: "egress", Profile: "us"}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("expected refusal_invalid_dsl for shadowed server direct_resolver.type=local, got %v", err)
		}

		// Negative port in server DNS override must also be refused.
		cfg.Servers["egress"] = ServerConfig{
			Source: SourceConfig{Mode: SourceModeProxy, URL: "https://example.invalid/sub"},
			Engine: &EngineConfig{Type: EngineSingbox},
			DNS:    &DNSConfig{DirectResolver: DirectDNSConfig{Port: -5}},
			Profiles: map[string]ProfileConfig{
				"us": {Selector: "US"},
			},
		}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("expected refusal_invalid_dsl for server negative port, got %v", err)
		}
	})

	t.Run("openconnect server cannot bypass dns.direct_resolver validation", func(t *testing.T) {
		cfg := Default()
		cfg.Source = SourceConfig{}
		cfg.Servers = map[string]ServerConfig{
			"corp": {
				Source:      SourceConfig{Mode: SourceModeOpenConnect},
				Engine:      &EngineConfig{Type: EngineOpenConnect},
				OpenConnect: &OpenConnectServerConfig{ServerURL: "https://vpn.corp.example"},
				DNS:         &DNSConfig{DirectResolver: DirectDNSConfig{Type: "local"}},
			},
		}
		cfg.Current = &CurrentConfig{Server: "corp"}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("expected refusal_invalid_dsl for openconnect server direct_resolver.type=local, got %v", err)
		}
	})

	t.Run("dns.flush_webkit_networking merges across root, server, and profile overrides", func(t *testing.T) {
		trueVal, falseVal := true, false
		cfg := Default()
		cfg.Source = SourceConfig{}
		cfg.DNS.FlushWebKitNetworking = &trueVal
		cfg.Servers = map[string]ServerConfig{
			"egress": {
				Source: SourceConfig{Mode: SourceModeProxy, URL: "https://example.invalid/sub"},
				Engine: &EngineConfig{Type: EngineSingbox},
				Profiles: map[string]ProfileConfig{
					"us": {Selector: "US"},
					"eu": {Selector: "EU", DNS: &DNSConfig{FlushWebKitNetworking: &falseVal}},
				},
			},
		}
		cfg.Current = &CurrentConfig{Server: "egress", Profile: "us"}
		if !cfg.FlushWebKitNetworking() {
			t.Fatal("expected egress/us to inherit root FlushWebKitNetworking=true")
		}
		effEU, _, err := cfg.Effective(SelectionOptions{Server: "egress", Profile: "eu"})
		if err != nil {
			t.Fatalf("Effective(eu) error: %v", err)
		}
		if effEU.FlushWebKitNetworking() {
			t.Fatal("expected egress/eu profile override FlushWebKitNetworking=false")
		}
	})
}
