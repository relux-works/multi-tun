package singbox

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/failclosed"
	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/diag"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
)

func TestRenderCompilesCompositeDSLRulesToNativeSingBoxAndParity(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Catalog = map[string]config.CatalogEntry{
		"bank-labels":   {When: `labelPrefix("t-", "banka", "bankb", "fina", "alfa", "finx", "shopa")`},
		"bank-keywords": {When: `contains("banka", "fin-static", "bankb", "fina-online", "finb-online")`},
	}
	cfg.Routing.Rules = []config.RoutingRule{
		{
			ID:     "ru-banks-com",
			When:   `satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(ref("bank-labels"), ref("bank-keywords")))`,
			Action: config.RoutingActionDirect,
		},
		{
			ID:     "force-proxy-special-ru",
			When:   `equals("special.example.ru")`,
			Action: config.RoutingActionProxy,
		},
		{
			ID:     "block-bad-com",
			When:   `satisfiesAll(hasSuffix(".com"), hasPrefix("ads."))`,
			Action: config.RoutingActionReject,
		},
		{
			ID:     "direct-bank-cidr",
			When:   `inCIDR("91.77.167.0/24")`,
			Action: config.RoutingActionDirect,
		},
	}
	cfg.FailClosed = &config.FailClosedConfig{
		Rules: []failclosed.Service{
			{
				Name: "dsl-ai-guard",
				When: `satisfiesAll(hasSuffix("secret-ai.example"), not(inTunnel("amnezia/us", "phantombot/us")))`,
			},
		},
	}

	profile := model.Profile{
		ID:       "amnezia-us-west",
		Name:     "amnezia-us-west",
		Protocol: "vless",
		UUID:     "00000000-0000-0000-0000-000000000001",
		Host:     "203.0.113.10",
		Port:     443,
		Network:  "tcp",
		Security: "tls",
	}

	// 1. Render on allowed tunnel amnezia/us
	renderedAllowed, err := RenderWithOptions(cfg, profile, RenderOptions{
		TunnelIdent: []string{"amnezia/us", "amnezia"},
	})
	if err != nil {
		t.Fatalf("RenderWithOptions(amnezia/us): %v", err)
	}
	if err := vpncore.ValidateSingBoxConfig(renderedAllowed); err != nil {
		t.Fatalf("ValidateSingBoxConfig(amnezia/us): %v", err)
	}

	// Verify native logical rule structure in both dns.rules and route.rules.
	var root map[string]any
	if err := json.Unmarshal(renderedAllowed, &root); err != nil {
		t.Fatal(err)
	}
	if !hasLogicalRuleWithMode(root["dns"].(map[string]any)["rules"].([]any), "and") {
		t.Fatalf("expected native logical AND rule in dns.rules:\n%s", string(renderedAllowed))
	}
	if !hasLogicalRuleWithMode(root["route"].(map[string]any)["rules"].([]any), "and") {
		t.Fatalf("expected native logical AND rule in route.rules:\n%s", string(renderedAllowed))
	}

	// Dual-implementation parity check: config.EvalHost MUST match diag.EvaluateSingBoxConfig!
	vectors := []struct {
		host         string
		ips          []netip.Addr
		wantOutbound string
		wantDNS      string
	}{
		{"secure.banka-online.com", nil, "direct", "dns-direct"},
		{"secure.fin-static-online.com", nil, "direct", "dns-direct"},
		{"cdn.shopa.st", nil, "direct", "dns-direct"},
		{"special.example.ru", nil, "proxy", "dns-proxy"},
		{"ads.tracker.com", nil, "reject", "reject"},
		{"example.com", nil, "proxy", "dns-proxy"},
		{"secret-ai.example", nil, "proxy", "dns-proxy"}, // allowed on amnezia/us
		{"ip-only.example", []netip.Addr{netip.MustParseAddr("91.77.167.5")}, "direct", "dns-proxy"},
	}
	for _, v := range vectors {
		sbMatch, err := diag.EvaluateSingBoxConfig(renderedAllowed, "mem", v.host, v.ips)
		if err != nil {
			t.Fatalf("EvaluateSingBoxConfig(%s): %v", v.host, err)
		}
		ev, err := cfg.EvalHost(v.host, v.ips, []string{"amnezia/us"})
		if err != nil {
			t.Fatalf("EvalHost(%s): %v", v.host, err)
		}
		if sbMatch.Outbound != v.wantOutbound || sbMatch.DNSServerTag != v.wantDNS {
			t.Fatalf("sing-box eval(%s) = outbound:%s dns:%s, want outbound:%s dns:%s", v.host, sbMatch.Outbound, sbMatch.DNSServerTag, v.wantOutbound, v.wantDNS)
		}
		if ev.Outbound != v.wantOutbound || ev.DNSServer != v.wantDNS {
			t.Fatalf("EvalHost(%s) = outbound:%s dns:%s, want outbound:%s dns:%s", v.host, ev.Outbound, ev.DNSServer, v.wantOutbound, v.wantDNS)
		}
	}

	// 2. Render on disallowed tunnel fortinetz/tr -> dsl-ai-guard MUST block secret-ai.example
	renderedBlocked, err := RenderWithOptions(cfg, model.Profile{
		ID:       "fortinetz-tr",
		UUID:     "00000000-0000-0000-0000-000000000001",
		Host:     "203.0.113.10",
		Port:     443,
		Network:  "tcp",
		Security: "tls",
	}, RenderOptions{
		TunnelIdent: []string{"fortinetz/tr", "fortinetz"},
	})
	if err != nil {
		t.Fatalf("RenderWithOptions(fortinetz/tr): %v", err)
	}
	sbBlocked, err := diag.EvaluateSingBoxConfig(renderedBlocked, "mem", "secret-ai.example", nil)
	if err != nil {
		t.Fatalf("EvaluateSingBoxConfig(blocked): %v", err)
	}
	if sbBlocked.Outbound != "reject" || sbBlocked.DNSServerTag != "reject" {
		t.Fatalf("expected secret-ai.example rejected on fortinetz/tr, got outbound=%s dns=%s", sbBlocked.Outbound, sbBlocked.DNSServerTag)
	}

	// 3. When overlay DNS is active and bypass_suffixes is empty, a direct DSL rule must still emit dns-direct server.
	overlayCfg := config.Default()
	overlayCfg.Routing.BypassSuffixes = nil
	overlayCfg.Routing.Rules = []config.RoutingRule{
		{ID: "bank", When: `satisfiesAll(hasSuffix(".com"), labelPrefix("banka"))`, Action: config.RoutingActionDirect},
	}
	renderedOverlay, err := RenderWithOptions(overlayCfg, profile, RenderOptions{
		OverlayDNS: &OverlayDNS{Domains: []string{"corp-a.ru"}, Nameservers: []string{"10.73.16.4"}},
	})
	if err != nil {
		t.Fatalf("RenderWithOptions(overlay): %v", err)
	}
	var overlayRoot map[string]any
	if err := json.Unmarshal(renderedOverlay, &overlayRoot); err != nil {
		t.Fatal(err)
	}
	foundDirectServer := false
	for _, rawSrv := range overlayRoot["dns"].(map[string]any)["servers"].([]any) {
		if rawSrv.(map[string]any)["tag"] == "dns-direct" {
			foundDirectServer = true
		}
	}
	if !foundDirectServer {
		t.Fatal("expected dns-direct server in dns.servers when DSL rule targets dns-direct under overlay DNS")
	}

	// 3b. AlwaysMatch rule (inTunnel("amnezia/us") on amnezia/us) must emit valid sing-box conditions.
	alwaysCfg := config.Default()
	alwaysCfg.Routing.Rules = []config.RoutingRule{
		{ID: "tunnel-always", When: `inTunnel("amnezia/us")`, Action: config.RoutingActionDirect},
	}
	renderedAlways, err := RenderWithOptions(alwaysCfg, profile, RenderOptions{
		TunnelIdent: []string{"amnezia/us"},
	})
	if err != nil {
		t.Fatalf("RenderWithOptions(always): %v", err)
	}
	if err := vpncore.ValidateSingBoxConfig(renderedAlways); err != nil {
		t.Fatalf("ValidateSingBoxConfig(always): %v", err)
	}
	sbAlways, err := diag.EvaluateSingBoxConfig(renderedAlways, "mem", "example.com", nil)
	if err != nil || sbAlways.Outbound != "direct" || sbAlways.DNSServerTag != "dns-direct" {
		t.Fatalf("AlwaysMatch sing-box eval = %+v, err=%v", sbAlways, err)
	}

	// 4. If real sing-box binary is available in PATH, run `sing-box check -c` on all rendered configs!
	if sbBin, lookErr := exec.LookPath("sing-box"); lookErr == nil {
		dir := t.TempDir()
		for name, data := range map[string][]byte{
			"allowed.json": renderedAllowed,
			"blocked.json": renderedBlocked,
			"overlay.json": renderedOverlay,
			"always.json":  renderedAlways,
		} {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			out, cerr := exec.Command(sbBin, "check", "-c", p).CombinedOutput()
			if cerr != nil {
				t.Fatalf("sing-box check %s failed: %v\noutput: %s\nconfig:\n%s", name, cerr, string(out), string(data))
			}
		}
	}
}

func hasLogicalRuleWithMode(rules []any, mode string) bool {
	for _, r := range rules {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if m["type"] == "logical" && m["mode"] == mode {
			return true
		}
	}
	return false
}
