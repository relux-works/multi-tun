package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/failclosed"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func TestCatalogAndRoutingRulesValidationAndRefusalCodes(t *testing.T) {
	t.Parallel()

	base := func() ProjectConfig {
		cfg := Default()
		cfg.Servers = map[string]ServerConfig{
			"amnezia": {
				Source: SourceConfig{Mode: SourceModeAmnezia},
				Engine: &EngineConfig{Type: EngineSingbox},
				Profiles: map[string]ProfileConfig{
					"us": {Selector: "amnezia-us-west"},
				},
			},
			"phantombot": {
				Source: SourceConfig{Mode: SourceModeProxy, URL: "https://example.invalid/sub"},
				Engine: &EngineConfig{Type: EngineSingbox},
				Profiles: map[string]ProfileConfig{
					"us": {Selector: "US"},
				},
			},
		}
		cfg.Current = &CurrentConfig{Server: "amnezia", Profile: "us"}
		cfg.Source = SourceConfig{}
		return cfg
	}

	t.Run("valid catalog, routing.rules, and fail_closed when", func(t *testing.T) {
		cfg := base()
		cfg.Catalog = map[string]CatalogEntry{
			"ru-banks-labels": {When: `labelPrefix("t-", "banka", "bankb", "fina", "alfa", "finx")`},
			"trusted-us":      {Tunnels: []string{"amnezia/us", "phantombot/us"}, Description: "Trusted US egress"},
		}
		cfg.Routing.Rules = []RoutingRule{
			{
				ID:          "ru-banks-com",
				When:        `satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(ref("ru-banks-labels"), contains("fin-static")))`,
				Action:      RoutingActionDirect,
				Description: "Route Russian bank .com/.st domains direct",
			},
		}
		cfg.FailClosed = &FailClosedConfig{
			Rules: []failclosed.Service{
				{
					Name: "custom-ai",
					When: `satisfiesAll(hasSuffix("secret-ai.example"), not(ref("trusted-us")))`,
				},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if err := cfg.ValidateDSL(true); err != nil {
			t.Fatalf("ValidateDSL(strict) unexpected error: %v", err)
		}
		// Effective() must retain KnownTunnels and Catalog across Validate()
		eff, _, err := cfg.Effective(SelectionOptions{Server: "amnezia", Profile: "us"})
		if err != nil {
			t.Fatalf("Effective() error: %v", err)
		}
		if err := eff.Validate(); err != nil {
			t.Fatalf("effective.Validate() error: %v", err)
		}
	})

	t.Run("refusal_invalid_dsl", func(t *testing.T) {
		cfg := base()
		cfg.Routing.Rules = []RoutingRule{{ID: "bad", When: `unknownOp("x")`, Action: RoutingActionDirect}}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("got %v, want %s", err, dsl.RefusalInvalidDSL)
		}
	})

	t.Run("refusal_unknown_ref", func(t *testing.T) {
		cfg := base()
		cfg.Routing.Rules = []RoutingRule{{ID: "r1", When: `ref("missing")`, Action: RoutingActionDirect}}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalUnknownRef) {
			t.Fatalf("got %v, want %s", err, dsl.RefusalUnknownRef)
		}
	})

	t.Run("refusal_cycle_detected", func(t *testing.T) {
		cfg := base()
		cfg.Catalog = map[string]CatalogEntry{
			"a": {When: `ref("b")`},
			"b": {When: `ref("a")`},
		}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalCycleDetected) {
			t.Fatalf("got %v, want %s", err, dsl.RefusalCycleDetected)
		}
	})

	t.Run("refusal_unknown_tunnel", func(t *testing.T) {
		cfg := base()
		cfg.Routing.Rules = []RoutingRule{{ID: "r1", When: `inTunnel("bogus/mars")`, Action: RoutingActionProxy}}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalUnknownTunnel) {
			t.Fatalf("got %v, want %s", err, dsl.RefusalUnknownTunnel)
		}
	})

	t.Run("reject action forbids outbound or dns_server", func(t *testing.T) {
		cfg := base()
		cfg.Routing.Rules = []RoutingRule{{ID: "r1", When: `hasSuffix(".bad")`, Action: RoutingActionReject, Outbound: "direct"}}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("got %v, want %s", err, dsl.RefusalInvalidDSL)
		}
	})

	t.Run("unknown outbound and dns_server tags refused", func(t *testing.T) {
		cfg := base()
		cfg.Routing.Rules = []RoutingRule{{ID: "r1", When: `hasSuffix(".com")`, Action: RoutingActionDirect, Outbound: "bogus"}}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("bogus outbound got %v, want %s", err, dsl.RefusalInvalidDSL)
		}
		cfg.Routing.Rules = []RoutingRule{{ID: "r1", When: `hasSuffix(".com")`, Action: RoutingActionDirect, DNSServer: "dns-missing"}}
		if err := cfg.Validate(); !dsl.IsRefusal(err, dsl.RefusalInvalidDSL) {
			t.Fatalf("bogus dns_server got %v, want %s", err, dsl.RefusalInvalidDSL)
		}
	})

	t.Run("native JSON AST objects accepted in catalog, routing.rules, and fail_closed.rules", func(t *testing.T) {
		raw := `{
			"catalog": {
				"com-ast": {"op": "hasSuffix", "values": [".com"]},
				"nested-ast": {"when": {"op": "labelPrefix", "values": ["banka"]}, "description": "JSON AST entry"}
			},
			"routing": {
				"rules": [
					{
						"id": "ast-rule",
						"when": {"op": "satisfiesAll", "args": [{"op": "ref", "id": "com-ast"}, {"op": "ref", "id": "nested-ast"}]},
						"action": "direct"
					}
				]
			},
			"fail_closed": {
				"rules": [
					{
						"name": "ast-guard",
						"when": {"op": "hasSuffix", "values": ["secret.example"]}
					}
				]
			}
		}`
		cfg := Default()
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("unmarshal native JSON AST config: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate native JSON AST config: %v", err)
		}
		ev, err := cfg.EvalHost("secure.banka-online.com", nil, nil)
		if err != nil || ev.Action != RoutingActionDirect || ev.MatchedRuleID != "ast-rule" {
			t.Fatalf("unexpected eval for native JSON AST rule: %+v %v", ev, err)
		}
	})
}

func TestCatalogEntryJSONRoundTrip(t *testing.T) {
	t.Parallel()

	raw := `{
		"simple": "hasSuffix(\".com\")",
		"structured": {"when": "labelPrefix(\"t-\")", "description": "T-Bank labels"},
		"tunnels_group": {"tunnels": ["amnezia/us", "phantombot/us"], "description": "US tunnels"}
	}`
	var cat map[string]CatalogEntry
	if err := json.Unmarshal([]byte(raw), &cat); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cat["simple"].When != `hasSuffix(".com")` {
		t.Fatalf("simple = %+v", cat["simple"])
	}
	effWhen, err := cat["tunnels_group"].EffectiveWhen()
	if err != nil || effWhen != `inTunnel("amnezia/us", "phantombot/us")` {
		t.Fatalf("tunnels_group EffectiveWhen = %q, %v", effWhen, err)
	}
	encoded, err := json.Marshal(cat)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var roundTripped map[string]CatalogEntry
	if err := json.Unmarshal(encoded, &roundTripped); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if roundTripped["simple"].When != cat["simple"].When || roundTripped["structured"].Description != "T-Bank labels" {
		t.Fatalf("round-trip mismatch: %+v", roundTripped)
	}
}

func TestSaveConfigAtomicPermissions0600(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	if _, err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("permissions = %o, want 0600", got)
	}
}

func TestEvalHostPrecedenceAndExplainTrace(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.Routing.BypassSuffixes = []string{".ru"}
	cfg.Routing.BypassExcludes = []string{"t.me"}
	cfg.Routing.Rules = []RoutingRule{
		{
			ID:     "ru-banks-com",
			When:   `satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(labelPrefix("t-", "banka", "bankb", "fina", "alfa", "finx", "shopa"), contains("banka", "fin-static", "bankb", "fina-online", "finb-online")))`,
			Action: RoutingActionDirect,
		},
	}
	cfg.FailClosed = &FailClosedConfig{
		AllowedTunnels: []string{"amnezia/us"},
		Services:       []FailClosedServiceRef{{Name: "codex"}},
	}

	res, err := cfg.EvalHost("secure.banka-online.com", nil, []string{"amnezia/us"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != RoutingActionDirect || res.Outbound != "direct" || res.DNSServer != "dns-direct" || res.MatchedRuleID != "ru-banks-com" || res.WinningTrace == nil || !res.WinningTrace.Matched {
		t.Fatalf("unexpected eval result for secure.banka-online.com: %+v", res)
	}

	blocked, err := cfg.EvalHost("api.openai.com", nil, []string{"fortinetz/tr"})
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Action != RoutingActionReject || !blocked.Guard.Blocked || blocked.Guard.MatchedService != "codex" {
		t.Fatalf("expected codex blocked on fortinetz/tr, got %+v", blocked)
	}
}
