package dsl

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseOperatorsAliasesAndOptionalTarget(t *testing.T) {
	t.Parallel()

	cases := []struct {
		expr      string
		canonical string
	}{
		{`hasSuffix(".com")`, `hasSuffix(".com")`},
		{`hasSuffix(host, ".com")`, `hasSuffix(".com")`},
		{`suffix(".com", ".st")`, `hasSuffix(".com", ".st")`},
		{`hasSuffix(".РФ")`, `hasSuffix(".xn--p1ai")`},
		{`hasSuffix(".рф.")`, `hasSuffix(".xn--p1ai")`},
		{`hasPrefix("secure.")`, `hasPrefix("secure.")`},
		{`prefix(host, "Secure.")`, `hasPrefix("secure.")`},
		{`labelPrefix("fin-", "banka")`, `labelPrefix("fin-", "banka")`},
		{`labelPrefix(host, "fin-", "Banka")`, `labelPrefix("fin-", "banka")`},
		{`contains("banka", "fin-static")`, `contains("banka", "fin-static")`},
		{`keyword(host, "banka")`, `contains("banka")`},
		{`equals("secure.banka-online.com.")`, `equals("secure.banka-online.com")`},
		{`domain(host, "T.ME")`, `equals("t.me")`},
		{`matches("^secure\\.banka.*\\.com$")`, `matches("^secure\\.banka.*\\.com$")`},
		{`regex(host, 'banka\.com$')`, `matches("banka\\.com$")`},
		{`inCIDR("91.77.167.5/24")`, `inCIDR("91.77.167.0/24")`},
		{`cidr(ip, "198.206.134.106/32")`, `inCIDR("198.206.134.106/32")`},
		{`inTunnel("amnezia/us", "phantombot/us")`, `inTunnel("amnezia/us", "phantombot/us")`},
		{`inTunnel(tunnel, "Amnezia/US")`, `inTunnel("amnezia/us")`},
		{`ref("ru-banks")`, `ref("ru-banks")`},
		{`all(hasSuffix(".com"), any(labelPrefix("fin-"), contains("banka")), not(equals("evil.com")))`,
			`satisfiesAll(hasSuffix(".com"), satisfiesAny(labelPrefix("fin-"), contains("banka")), not(equals("evil.com")))`},
	}

	for _, tc := range cases {
		parsed, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("Parse(%s) unexpected error: %v", tc.expr, err)
		}
		if got := parsed.String(); got != tc.canonical {
			t.Fatalf("Parse(%s).String() = %q, want %q", tc.expr, got, tc.canonical)
		}
		// JSON AST round-trip must preserve exact canonical form.
		rawJSON, err := json.Marshal(parsed)
		if err != nil {
			t.Fatalf("Marshal(%s): %v", tc.expr, err)
		}
		fromJSON, err := Parse(string(rawJSON))
		if err != nil {
			t.Fatalf("Parse(JSON %s): %v", string(rawJSON), err)
		}
		if got := fromJSON.String(); got != tc.canonical {
			t.Fatalf("JSON round-trip for %s = %q, want %q", tc.expr, got, tc.canonical)
		}
	}
}

func TestParseJSONASTErgonomicForms(t *testing.T) {
	t.Parallel()

	raw := `{
		"op": "all",
		"args": [
			{"op": "suffix", "values": [".com", ".st"]},
			{"op": "not", "expr": {"op": "ref", "id": "blocked-hosts"}}
		]
	}`
	parsed, err := ParseJSON([]byte(raw))
	if err != nil {
		t.Fatalf("ParseJSON failed: %v", err)
	}
	want := `satisfiesAll(hasSuffix(".com", ".st"), not(ref("blocked-hosts")))`
	if got := parsed.String(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseRefusalInvalidDSL(t *testing.T) {
	t.Parallel()

	badCases := []string{
		``,
		`   `,
		`unknownFunc("a")`,
		`hasSuffix()`,
		`hasSuffix(host)`,
		`hasSuffix(other, ".com")`,
		`hasSuffix("")`,
		`hasSuffix(".")`,
		`hasSuffix("..com")`,
		`hasSuffix(".com",)`,
		`hasSuffix(".com") trailing`,
		`hasSuffix(".com"`,
		`hasSuffix("unterminated)`,
		`labelPrefix("a.b")`,
		`equals(".leading-dot.com")`,
		`equals("foo..bar")`,
		`equals("example.com..")`,
		`matches("[unclosed")`,
		`inCIDR("not-a-cidr")`,
		`not()`,
		`not(hasSuffix(".com"), hasSuffix(".ru"))`,
		`satisfiesAll()`,
		`satisfiesAny()`,
		`ref()`,
		`ref("a", "b")`,
		`ref("bad id with spaces")`,
		`ref(host, "a")`,
		`{"op":"unknown","values":["x"]}`,
		`{"op":"hasSuffix","values":[".com"],"extra":true}`,
		`{"op":"not","args":[]}`,
		`{"op":"hasSuffix","values":[".com"]} {"op":"hasSuffix","values":[".ru"]}`,
		`{"op":"hasSuffix","values":[".com"]} )`,
	}

	for _, raw := range badCases {
		if _, err := Parse(raw); !IsRefusal(err, RefusalInvalidDSL) {
			t.Fatalf("Parse(%q) err = %v, want %s", raw, err, RefusalInvalidDSL)
		}
	}

	// Nesting depth cap
	deep := `hasSuffix(".com")`
	for i := 0; i < MaxParseDepth+5; i++ {
		deep = "not(" + deep + ")"
	}
	if _, err := Parse(deep); !IsRefusal(err, RefusalInvalidDSL) {
		t.Fatalf("excessive depth err = %v, want %s", err, RefusalInvalidDSL)
	}
}

func TestCatalogResolveCyclesDiamondAndUnknownRef(t *testing.T) {
	t.Parallel()

	// Valid diamond DAG: a -> (b, c), b -> d, c -> d
	cat, err := ParseAndResolveCatalog(map[string]string{
		"d": `hasSuffix(".com")`,
		"b": `satisfiesAll(ref("d"), labelPrefix("fin-"))`,
		"c": `satisfiesAll(ref("d"), contains("banka"))`,
		"a": `satisfiesAny(ref("b"), ref("c"))`,
	})
	if err != nil {
		t.Fatalf("diamond DAG rejected: %v", err)
	}
	ok, trace := cat["a"].Eval(EvalContext{Host: "secure.banka-online.com"})
	if !ok || trace.RefID != "a" {
		t.Fatalf("diamond eval failed: ok=%t trace=%+v", ok, trace)
	}

	// Direct self cycle
	if _, err := ParseAndResolveCatalog(map[string]string{"self": `ref("self")`}); !IsRefusal(err, RefusalCycleDetected) {
		t.Fatalf("self cycle err = %v, want %s", err, RefusalCycleDetected)
	}

	// Multi-hop cycle
	if _, err := ParseAndResolveCatalog(map[string]string{
		"a": `ref("b")`,
		"b": `satisfiesAll(hasSuffix(".com"), ref("c"))`,
		"c": `not(ref("a"))`,
	}); !IsRefusal(err, RefusalCycleDetected) {
		t.Fatalf("3-hop cycle err = %v, want %s", err, RefusalCycleDetected)
	}

	// Missing ref in catalog
	if _, err := ParseAndResolveCatalog(map[string]string{
		"a": `ref("missing")`,
	}); !IsRefusal(err, RefusalUnknownRef) {
		t.Fatalf("missing catalog ref err = %v, want %s", err, RefusalUnknownRef)
	}

	// Missing ref in top-level expression
	expr, err := Parse(`satisfiesAll(hasSuffix(".com"), ref("nope"))`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(expr, cat); !IsRefusal(err, RefusalUnknownRef) {
		t.Fatalf("Resolve missing ref err = %v, want %s", err, RefusalUnknownRef)
	}

	// Billion-laughs exponential DAG DoS MUST be refused cleanly within node budget.
	bomb := map[string]string{"c0": `hasSuffix(".com")`}
	for i := 1; i <= 16; i++ {
		prev := "c" + string(rune('0'+i-1))
		if i-1 >= 10 {
			prev = "c1" + string(rune('0'+(i-1)-10))
		}
		cur := "c" + string(rune('0'+i))
		if i >= 10 {
			cur = "c1" + string(rune('0'+i-10))
		}
		bomb[cur] = `satisfiesAny(ref("` + prev + `"), ref("` + prev + `"))`
	}
	if _, err := ParseAndResolveCatalog(bomb); !IsRefusal(err, RefusalInvalidDSL) {
		t.Fatalf("exponential DAG err = %v, want %s", err, RefusalInvalidDSL)
	}
}

func TestValidateTunnels(t *testing.T) {
	t.Parallel()

	expr, err := Parse(`satisfiesAll(hasSuffix("openai.com"), not(inTunnel("amnezia/us", "phantombot/us")))`)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTunnels(expr, []string{"amnezia", "amnezia/us", "phantombot", "phantombot/us"}); err != nil {
		t.Fatalf("valid tunnels rejected: %v", err)
	}
	if err := ValidateTunnels(expr, []string{"amnezia/us"}); !IsRefusal(err, RefusalUnknownTunnel) {
		t.Fatalf("unknown tunnel err = %v, want %s", err, RefusalUnknownTunnel)
	}
}

func TestEvalCompositeFounderBankVectors(t *testing.T) {
	t.Parallel()

	finCom, err := Parse(`satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(labelPrefix("fin-", "banka", "bankb", "fina", "finb", "finx", "shopa"), contains("banka", "fin-static", "bankb", "fina-online", "finb-online")))`)
	if err != nil {
		t.Fatal(err)
	}
	positives := []string{
		"secure.fin-static-online.com",
		"secure.banka-online.com",
		"cdn.bankb-pay.com",
		"online.fina-business.com",
		"id.finb-auth.com",
		"api.finx-online.com",
		"img.shopa.st",
		"fin-static.com",
	}
	for _, host := range positives {
		ok, trace := finCom.Eval(EvalContext{Host: host})
		if !ok || !trace.Matched {
			t.Fatalf("expected %q to match fin-com, trace=%+v", host, trace)
		}
	}
	negatives := []string{
		"example.com",
		"api.openai.com",
		"gemini.google.com",
		"mybank.com",
		"banka.org",
		"secure.banka-online.net",
		"1.1.1.1",
	}
	for _, host := range negatives {
		ok, _ := finCom.Eval(EvalContext{Host: host})
		if ok {
			t.Fatalf("expected %q NOT to match fin-com", host)
		}
	}

	// Verify labelPrefix strictly anchors at label boundaries (does NOT match "nonbanka.com"),
	// unlike contains("banka").
	labelOnly, err := Parse(`satisfiesAll(hasSuffix(".com"), labelPrefix("fin-", "banka"))`)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := labelOnly.Eval(EvalContext{Host: "nonbanka.com"}); ok {
		t.Fatal(`expected labelPrefix("fin-", "banka") NOT to match "nonbanka.com"`)
	}
	if ok, _ := labelOnly.Eval(EvalContext{Host: "secure.fin-static-online.com"}); !ok {
		t.Fatal(`expected labelPrefix("fin-", "banka") to match "secure.fin-static-online.com"`)
	}
}

func TestEvalNetworkAndContextPredicates(t *testing.T) {
	t.Parallel()

	expr, err := Parse(`satisfiesAll(inCIDR("91.77.167.0/24"), inTunnel("amnezia/us", "phantombot/us"))`)
	if err != nil {
		t.Fatal(err)
	}
	ok, _ := expr.Eval(EvalContext{
		Host:          "91.77.167.42",
		ActiveTunnels: []string{"amnezia-us-west"},
	})
	if !ok {
		t.Fatal("expected IP literal + amnezia-us-west to match")
	}
	ok, _ = expr.Eval(EvalContext{
		Host:          "bank.example",
		IPs:           []netip.Addr{netip.MustParseAddr("91.77.167.42")},
		ActiveTunnels: []string{"fortinetz/tr"},
	})
	if ok {
		t.Fatal("expected fortinetz/tr NOT to match inTunnel(amnezia/us, phantombot/us)")
	}
}

func TestCompileSingBoxLogicalRulesAndExactRegex(t *testing.T) {
	t.Parallel()

	// Exact founder prompt example:
	expr, err := Parse(`satisfiesAll(hasSuffix(".com"), labelPrefix("fin-", "banka", "bankb", "fina", "finb", "finx"))`)
	if err != nil {
		t.Fatal(err)
	}
	wantRule := map[string]any{
		"type": "logical",
		"mode": "and",
		"rules": []any{
			map[string]any{"domain_suffix": []string{".com"}},
			map[string]any{"domain_regex": []string{`(^|\.)(fin-|banka|bankb|fina|finb|finx)[^.]*`}},
		},
	}
	for _, stage := range []string{"route", "dns"} {
		var compiled CompiledSingBoxRule
		if stage == "route" {
			compiled, err = CompileSingBoxRoute(expr, CompileOptions{})
		} else {
			compiled, err = CompileSingBoxDNS(expr, CompileOptions{})
		}
		if err != nil || compiled.NeverMatch || compiled.AlwaysMatch {
			t.Fatalf("%s compile failed: %+v %v", stage, compiled, err)
		}
		if !reflect.DeepEqual(compiled.Rule, wantRule) {
			gotJSON, _ := json.Marshal(compiled.Rule)
			wantJSON, _ := json.Marshal(wantRule)
			t.Fatalf("%s rule mismatch:\ngot:  %s\nwant: %s", stage, gotJSON, wantJSON)
		}
	}
}

func TestCompileSingBoxTunnelPartialEvalAndKleeneDNSProjection(t *testing.T) {
	t.Parallel()

	// Tunnel conditional guard:
	guardExpr, err := Parse(`satisfiesAll(hasSuffix("openai.com"), not(inTunnel("amnezia/us", "phantombot/us")))`)
	if err != nil {
		t.Fatal(err)
	}
	onAllowed, err := CompileSingBoxRoute(guardExpr, CompileOptions{ActiveTunnels: []string{"amnezia/us"}})
	if err != nil || !onAllowed.NeverMatch {
		t.Fatalf("expected guard folded to NeverMatch on amnezia/us, got %+v %v", onAllowed, err)
	}
	onDisallowed, err := CompileSingBoxRoute(guardExpr, CompileOptions{ActiveTunnels: []string{"fortinetz/tr"}})
	if err != nil || onDisallowed.NeverMatch || onDisallowed.AlwaysMatch {
		t.Fatalf("expected active guard on fortinetz/tr, got %+v %v", onDisallowed, err)
	}
	if !reflect.DeepEqual(onDisallowed.Rule, map[string]any{"domain_suffix": []string{"openai.com"}}) {
		t.Fatalf("unexpected compiled rule: %+v", onDisallowed.Rule)
	}

	// Polarity-aware Kleene 3-valued DNS projection for inCIDR:
	// 1. pure inCIDR -> omitted in DNS, emitted in route
	pureCIDR, _ := Parse(`inCIDR("91.77.167.0/24")`)
	if c, err := CompileSingBoxDNS(pureCIDR, CompileOptions{}); err != nil || !c.NeverMatch {
		t.Fatalf("pure inCIDR DNS should be NeverMatch: %+v %v", c, err)
	}
	if c, err := CompileSingBoxRoute(pureCIDR, CompileOptions{}); err != nil || c.NeverMatch || c.Rule["ip_cidr"] == nil {
		t.Fatalf("pure inCIDR route should emit ip_cidr: %+v %v", c, err)
	}

	// 2. any(hasSuffix(".ru"), inCIDR(...)) -> DNS keeps hasSuffix(".ru")
	orCIDR, _ := Parse(`satisfiesAny(hasSuffix(".ru"), inCIDR("91.77.167.0/24"))`)
	if c, err := CompileSingBoxDNS(orCIDR, CompileOptions{}); err != nil || c.NeverMatch || !reflect.DeepEqual(c.Rule, map[string]any{"domain_suffix": []string{".ru"}}) {
		t.Fatalf("any(suffix, cidr) DNS = %+v %v", c, err)
	}

	// 3. all(hasSuffix(".com"), inCIDR(...)) -> DNS omits (NeverMatch)
	andCIDR, _ := Parse(`satisfiesAll(hasSuffix(".com"), inCIDR("91.77.167.0/24"))`)
	if c, err := CompileSingBoxDNS(andCIDR, CompileOptions{}); err != nil || !c.NeverMatch {
		t.Fatalf("all(suffix, cidr) DNS should be NeverMatch: %+v %v", c, err)
	}

	// 4. not(any(hasSuffix(".com"), inCIDR(...))) -> DNS MUST omit (no De Morgan over-match!)
	notOrCIDR, _ := Parse(`not(satisfiesAny(hasSuffix(".com"), inCIDR("91.77.167.0/24")))`)
	if c, err := CompileSingBoxDNS(notOrCIDR, CompileOptions{}); err != nil || !c.NeverMatch {
		t.Fatalf("not(any(suffix, cidr)) DNS MUST be NeverMatch, got %+v %v", c, err)
	}

	// 5. not(all(hasSuffix(".com"), inCIDR(...))) -> DNS soundly projects to invert(hasSuffix(".com"))
	notAndCIDR, _ := Parse(`not(satisfiesAll(hasSuffix(".com"), inCIDR("91.77.167.0/24")))`)
	if c, err := CompileSingBoxDNS(notAndCIDR, CompileOptions{}); err != nil || c.NeverMatch || !reflect.DeepEqual(c.Rule, map[string]any{"domain_suffix": []string{".com"}, "invert": true}) {
		t.Fatalf("not(all(suffix, cidr)) DNS = %+v %v", c, err)
	}

	// 6. Double negation cancels out cleanly
	dblNeg, _ := Parse(`not(not(hasPrefix("secure.")))`)
	if c, err := CompileSingBoxRoute(dblNeg, CompileOptions{}); err != nil || c.Rule["invert"] != nil || !strings.HasPrefix(c.Rule["domain_regex"].([]string)[0], "^secure\\.") {
		t.Fatalf("double negation = %+v %v", c, err)
	}
}
