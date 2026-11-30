package config

import (
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func TestAutoReconnectConfigPrecedenceSelectorsAndPolicy(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }

	base := func() ProjectConfig {
		cfg := Default()
		cfg.Source = SourceConfig{}
		cfg.Servers = map[string]ServerConfig{
			"corp-overlay": {
				Source:      SourceConfig{Mode: SourceModeOpenConnect},
				Engine:      &EngineConfig{Type: EngineOpenConnect},
				OpenConnect: &OpenConnectServerConfig{ServerURL: "https://vpn.corp.example"},
				Profiles: map[string]ProfileConfig{
					"outside":      {AutoReconnect: boolPtr(true)},
					"backup-entry": {},
				},
			},
			"egress-us": {
				Source:        SourceConfig{Mode: SourceModeAmnezia},
				Engine:        &EngineConfig{Type: EngineSingbox},
				AutoReconnect: boolPtr(true),
				Profiles: map[string]ProfileConfig{
					"primary": {},
					"manual":  {AutoReconnect: boolPtr(false)},
				},
			},
			"egress-eu": {
				Source: SourceConfig{Mode: SourceModeProxy, URL: "https://example.invalid/sub"},
				Engine: &EngineConfig{Type: EngineSingbox},
				Profiles: map[string]ProfileConfig{
					"nl": {},
				},
			},
		}
		cfg.Current = &CurrentConfig{Server: "egress-us", Profile: "primary"}
		cfg.Stack = []string{"corp-overlay/outside", "egress-us/primary"}
		return cfg
	}

	t.Run("precedence profile -> server -> root -> default", func(t *testing.T) {
		cfg := base()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		// Profile-level explicit true
		enabled, src, canon, err := cfg.AutoReconnectFor("corp-overlay/outside")
		if err != nil || !enabled || src != "profile" || canon != "corp-overlay/outside" {
			t.Fatalf("corp-overlay/outside = (%t, %q, %q, %v)", enabled, src, canon, err)
		}
		// Inherited from server-level true
		enabled, src, canon, err = cfg.AutoReconnectFor("egress-us/primary")
		if err != nil || !enabled || src != "server" || canon != "egress-us/primary" {
			t.Fatalf("egress-us/primary = (%t, %q, %q, %v)", enabled, src, canon, err)
		}
		// Profile-level explicit false overrides server-level true
		enabled, src, canon, err = cfg.AutoReconnectFor("egress-us/manual")
		if err != nil || enabled || src != "profile" || canon != "egress-us/manual" {
			t.Fatalf("egress-us/manual = (%t, %q, %q, %v)", enabled, src, canon, err)
		}
		// Unset defaults to false
		enabled, src, canon, err = cfg.AutoReconnectFor("egress-eu/nl")
		if err != nil || enabled || src != "default" || canon != "egress-eu/nl" {
			t.Fatalf("egress-eu/nl = (%t, %q, %q, %v)", enabled, src, canon, err)
		}
		// Shorthand "<server>-<profile>" and unique profile name resolve cleanly
		srv, prof, err := cfg.ResolveTunnelSelector("egress-us-primary")
		if err != nil || srv != "egress-us" || prof != "primary" {
			t.Fatalf("ResolveTunnelSelector(egress-us-primary) = (%q, %q, %v)", srv, prof, err)
		}
		srv, prof, err = cfg.ResolveTunnelSelector("outside")
		if err != nil || srv != "corp-overlay" || prof != "outside" {
			t.Fatalf("ResolveTunnelSelector(outside) = (%q, %q, %v)", srv, prof, err)
		}

		// Effective() carries auto_reconnect properly
		effPrimary, _, err := cfg.Effective(SelectionOptions{Server: "egress-us", Profile: "primary"})
		if err != nil || !effPrimary.AutoReconnectEnabled() {
			t.Fatalf("Effective(egress-us/primary) AutoReconnectEnabled=%t err=%v", effPrimary.AutoReconnectEnabled(), err)
		}
		effManual, _, err := cfg.Effective(SelectionOptions{Server: "egress-us", Profile: "manual"})
		if err != nil || effManual.AutoReconnectEnabled() {
			t.Fatalf("Effective(egress-us/manual) AutoReconnectEnabled=%t err=%v", effManual.AutoReconnectEnabled(), err)
		}
		if !cfg.AnyAutoReconnectEnabled() {
			t.Fatal("expected AnyAutoReconnectEnabled() = true")
		}
	})

	t.Run("unknown and ambiguous tunnel selectors refuse cleanly", func(t *testing.T) {
		cfg := base()
		if _, _, err := cfg.ResolveTunnelSelector("nonexistent"); !dsl.IsRefusal(err, dsl.RefusalUnknownTunnel) {
			t.Fatalf("unknown server got %v, want %s", err, dsl.RefusalUnknownTunnel)
		}
		if _, _, err := cfg.ResolveTunnelSelector("egress-us/bogus"); !dsl.IsRefusal(err, dsl.RefusalUnknownTunnel) {
			t.Fatalf("unknown profile got %v, want %s", err, dsl.RefusalUnknownTunnel)
		}
		// Add a second profile named "outside" on another server to verify ambiguity refusal
		eu := cfg.Servers["egress-eu"]
		eu.Profiles["outside"] = ProfileConfig{}
		cfg.Servers["egress-eu"] = eu
		if _, _, err := cfg.ResolveTunnelSelector("outside"); !dsl.IsRefusal(err, dsl.RefusalUnknownTunnel) {
			t.Fatalf("ambiguous shorthand got %v, want %s", err, dsl.RefusalUnknownTunnel)
		}
	})

	t.Run("policy defaults and validation refusals", func(t *testing.T) {
		cfg := base()
		pol := cfg.AutoReconnectPolicy()
		if pol.CheckInterval != DefaultAutoReconnectCheckInterval || pol.InitialBackoff != DefaultAutoReconnectInitialBackoff || pol.MaxBackoff != DefaultAutoReconnectMaxBackoff || pol.FailureThreshold != DefaultAutoReconnectFailureThreshold {
			t.Fatalf("unexpected default AutoReconnectPolicy: %+v", pol)
		}

		cfg.AutoReconnectPolicyConfig = &AutoReconnectPolicyConfig{
			CheckInterval:    "10s",
			InitialBackoff:   "3s",
			MaxBackoff:       "45s",
			FailureThreshold: 3,
			StableResetAfter: "2m",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("valid policy refused: %v", err)
		}
		pol = cfg.AutoReconnectPolicy()
		if pol.CheckInterval != 10*time.Second || pol.InitialBackoff != 3*time.Second || pol.MaxBackoff != 45*time.Second || pol.FailureThreshold != 3 || pol.StableResetAfter != 2*time.Minute {
			t.Fatalf("unexpected custom AutoReconnectPolicy: %+v", pol)
		}

		badPolicies := []AutoReconnectPolicyConfig{
			{CheckInterval: "200ms"},
			{CheckInterval: "not-a-duration"},
			{InitialBackoff: "100ms"},
			{InitialBackoff: "10s", MaxBackoff: "5s"},
			{FailureThreshold: 99},
			{FailureThreshold: -1},
			{StableResetAfter: "1s"},
		}
		for _, bad := range badPolicies {
			c := base()
			cp := bad
			c.AutoReconnectPolicyConfig = &cp
			if err := c.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
				t.Fatalf("expected %s for policy %+v, got %v", dsl.RefusalInvalidDSL, bad, err)
			}
		}
	})
}
