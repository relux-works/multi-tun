package diag

import (
	"context"
	"net/netip"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/failclosed"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func TestEvaluateSingBoxLogicalAndRegexAndRejectRules(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
		"inbounds": [{"type": "tun", "interface_name": "utun233", "address": ["198.18.0.1/30"]}],
		"dns": {
			"servers": [
				{"tag": "dns-direct", "type": "local", "detour": "direct"},
				{"tag": "dns-proxy", "type": "tls", "server": "1.1.1.1", "detour": "proxy"}
			],
			"rules": [
				{"domain_suffix": ["blocked.example"], "action": "reject"},
				{
					"type": "logical",
					"mode": "and",
					"rules": [
						{"domain_suffix": [".com", ".st"]},
						{
							"type": "logical",
							"mode": "or",
							"rules": [
								{"domain_regex": ["(^|\\.)(t-|banka|bankb|fina|alfa|finx|shopa)[^.]*"]},
								{"domain_keyword": ["banka", "fin-static"]}
							]
						}
					],
					"action": "route",
					"server": "dns-direct"
				},
				{"action": "route", "server": "dns-proxy"}
			],
			"final": "dns-proxy"
		},
		"route": {
			"rules": [
				{"domain_suffix": ["blocked.example"], "action": "reject"},
				{
					"type": "logical",
					"mode": "and",
					"rules": [
						{"domain_suffix": [".com", ".st"]},
						{
							"type": "logical",
							"mode": "or",
							"rules": [
								{"domain_regex": ["(^|\\.)(t-|banka|bankb|fina|alfa|finx|shopa)[^.]*"]},
								{"domain_keyword": ["banka", "fin-static"]}
							]
						}
					],
					"action": "route",
					"outbound": "direct"
				}
			],
			"final": "proxy"
		}
	}`)

	for _, host := range []string{"secure.banka-online.com", "secure.fin-static-online.com", "cdn.shopa.st"} {
		m, err := EvaluateSingBoxConfig(raw, "mem", host, nil)
		if err != nil {
			t.Fatalf("EvaluateSingBoxConfig(%s): %v", host, err)
		}
		if m.DNSServerTag != "dns-direct" || m.Outbound != "direct" {
			t.Fatalf("%s: got dns=%s outbound=%s, want dns-direct/direct", host, m.DNSServerTag, m.Outbound)
		}
	}

	mBlocked, err := EvaluateSingBoxConfig(raw, "mem", "api.blocked.example", nil)
	if err != nil {
		t.Fatalf("EvaluateSingBoxConfig(blocked): %v", err)
	}
	if mBlocked.DNSServerTag != "reject" || mBlocked.Outbound != "reject" {
		t.Fatalf("blocked: got dns=%s outbound=%s, want reject/reject", mBlocked.DNSServerTag, mBlocked.Outbound)
	}

	mProxy, err := EvaluateSingBoxConfig(raw, "mem", "example.com", nil)
	if err != nil {
		t.Fatalf("EvaluateSingBoxConfig(example.com): %v", err)
	}
	if mProxy.DNSServerTag != "dns-proxy" || mProxy.Outbound != "proxy" {
		t.Fatalf("example.com: got dns=%s outbound=%s, want dns-proxy/proxy", mProxy.DNSServerTag, mProxy.Outbound)
	}

	// Leading-dot domain_suffix must NOT match apex, and IP literals must NOT match domain_regex/keyword.
	rawParity := []byte(`{
		"inbounds": [{"type": "tun", "interface_name": "utun233", "address": ["198.18.0.1/30"]}],
		"dns": {"servers": [{"tag": "dns-direct", "type": "local"}, {"tag": "dns-proxy", "type": "tls", "server": "1.1.1.1"}], "rules": [{"domain_suffix": [".example.com"], "action": "route", "server": "dns-direct"}, {"domain_regex": [".*"], "action": "route", "server": "dns-direct"}], "final": "dns-proxy"},
		"route": {"rules": [{"domain_suffix": [".example.com"], "action": "route", "outbound": "direct"}, {"domain_keyword": ["1.1"], "action": "route", "outbound": "direct"}], "final": "proxy"}
	}`)
	if mApex, err := EvaluateSingBoxConfig(rawParity, "mem", "example.com", nil); err != nil || mApex.Outbound != "proxy" {
		t.Fatalf("apex example.com should not match leading-dot .example.com: %+v %v", mApex, err)
	}
	if mSub, err := EvaluateSingBoxConfig(rawParity, "mem", "sub.example.com", nil); err != nil || mSub.Outbound != "direct" {
		t.Fatalf("sub.example.com should match leading-dot .example.com: %+v %v", mSub, err)
	}
	if mIP, err := EvaluateSingBoxConfig(rawParity, "mem", "1.1.1.1", nil); err != nil || mIP.Outbound != "proxy" || mIP.DNSServerTag != "dns-proxy" {
		t.Fatalf("IP literal 1.1.1.1 must not match domain predicates: %+v %v", mIP, err)
	}
}

func TestTraceEvaluatesFailClosedWhenAndDSLRule(t *testing.T) {
	t.Parallel()

	cat, err := dsl.ParseAndResolveCatalog(map[string]string{
		"secret-ai": `hasSuffix("secret-ai.example")`,
	})
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{
		Configuration: func(context.Context) Configuration {
			return Configuration{
				Present: true,
				Policy: failclosed.Policy{
					Enabled: true,
					Services: []failclosed.Service{
						{Name: "dsl-guard", When: `ref("secret-ai")`},
					},
				},
				Catalog: cat,
				EvalDSL: func(host string, ips []netip.Addr, activeTunnels []string) *DSLTraceMatch {
					return &DSLTraceMatch{
						Action:        "direct",
						Outbound:      "direct",
						DNSServer:     "dns-direct",
						MatchedSource: "routing.rules",
						MatchedRuleID: "ru-banks-com",
					}
				},
			}
		},
		ResolveIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		},
		RouteGet: func(context.Context, string) (string, error) {
			return "interface: utun233\n", nil
		},
	}
	report, err := Trace(context.Background(), deps, TraceOptions{Host: "api.secret-ai.example", SkipHTTP: true})
	if err != nil {
		t.Fatalf("Trace: %v", err)
	}
	if !report.Guard.HostProtected || report.Guard.MatchedService != "dsl-guard" {
		t.Fatalf("expected fail_closed when match in Trace, got %+v", report.Guard)
	}
	if report.DSLRule == nil || report.DSLRule.MatchedRuleID != "ru-banks-com" {
		t.Fatalf("expected DSLRule populated in Trace, got %+v", report.DSLRule)
	}
}
