package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func setupConfiguratorFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Source = config.SourceConfig{
		Mode: config.SourceModeProxy,
		URL:  "https://secret.example.invalid/connect?key=TOP_SECRET_VALUE",
		Headers: map[string]string{
			"Authorization": "Bearer TOP_SECRET_TOKEN",
		},
	}
	cfg.Servers = map[string]config.ServerConfig{
		"amnezia": {
			Source:   config.SourceConfig{Mode: config.SourceModeAmnezia},
			CacheDir: filepath.Join(dir, "cache", "amnezia"),
			Engine:   &config.EngineConfig{Type: config.EngineSingbox},
			Profiles: map[string]config.ProfileConfig{
				"us": {Selector: "amnezia-us-west"},
			},
		},
		"phantombot": {
			Source:   config.SourceConfig{Mode: config.SourceModeProxy, URL: "https://secret.example.invalid/pb?key=ANOTHER_SECRET"},
			CacheDir: filepath.Join(dir, "cache", "phantombot"),
			Engine:   &config.EngineConfig{Type: config.EngineSingbox},
			Profiles: map[string]config.ProfileConfig{
				"us": {Selector: "US"},
			},
		},
	}
	cfg.Current = &config.CurrentConfig{Server: "amnezia", Profile: "us"}
	cfg.FailClosed = &config.FailClosedConfig{
		AllowedTunnels: []string{"amnezia/us", "phantombot/us"},
		Services:       []config.FailClosedServiceRef{{Name: "codex"}},
	}
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("save fixture config: %v", err)
	}
	return cfgPath
}

func TestConfiguratorGuideSchemaQueryAndRedaction(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)
	t.Setenv(config.EnvConfigPath, cfgPath)

	// Invoke via both wave-tun-configurator and legacy tun-wave-configurator symlink names (using WAVE_TUN_CONFIG SSOT without --config!).
	for _, prog := range []string{"wave-tun-configurator", "tun-wave-configurator"} {
		var stdout, stderr bytes.Buffer
		app := NewWithName(&stdout, &stderr, prog)

		if code := app.Run([]string{"guide", "--with-status"}); code != 0 {
			t.Fatalf("%s guide code=%d stderr=%s", prog, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "satisfiesAll") || !strings.Contains(stdout.String(), "labelPrefix") || !strings.Contains(stdout.String(), cfgPath) {
			t.Fatalf("%s guide missing expected content:\n%s", prog, stdout.String())
		}
	}

	var stdout, stderr bytes.Buffer
	app := NewWithName(&stdout, &stderr, "wave-tun-configurator")

	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"schema"}); code != 0 {
		t.Fatalf("schema code=%d stderr=%s", code, stderr.String())
	}
	var schema map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &schema); err != nil {
		t.Fatalf("schema invalid JSON: %v\n%s", err, stdout.String())
	}
	if schema["schema_version"] != configuratorSchemaVersion {
		t.Fatalf("unexpected schema_version: %v", schema["schema_version"])
	}

	// config.get MUST NOT leak plaintext URLs or auth headers!
	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"query", "config.get"}); code != 0 {
		t.Fatalf("query config.get code=%d stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "TOP_SECRET") || strings.Contains(stdout.String(), "ANOTHER_SECRET") {
		t.Fatalf("config.get leaked secret material:\n%s", stdout.String())
	}

	// tunnels.list
	stdout.Reset()
	if code := app.Run([]string{"query", "tunnels.list"}); code != 0 {
		t.Fatalf("query tunnels.list code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "amnezia/us") || !strings.Contains(stdout.String(), "phantombot/us") {
		t.Fatalf("tunnels.list missing expected tunnels:\n%s", stdout.String())
	}
}

func TestConfiguratorMutationsRefusalsDryRunAnd0600Perms(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)

	run := func(name string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		app := NewWithName(&stdout, &stderr, name)
		code := app.Run(args)
		return code, stdout.String(), stderr.String()
	}

	// 1. Dry-run admits valid rule without touching file on disk.
	beforeBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("wave-tun", "config", "rule", "upsert",
		"--config", cfgPath,
		"--id", "ru-banks-com",
		"--when", `satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(labelPrefix("t-", "banka", "bankb", "fina", "alfa", "finx", "shopa"), contains("banka", "fin-static", "bankb", "fina-online", "finb-online")))`,
		"--action", "direct",
		"--description", "RU banks on .com/.st",
		"--dry-run", "--json")
	if code != 0 || !strings.Contains(out, `"verdict": "Admit"`) || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	afterDryBytes, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(beforeBytes, afterDryBytes) {
		t.Fatal("dry-run mutated config file on disk")
	}

	// 2. Real atomic upsert via `wave-tun config rule upsert --no-apply`
	code, out, errOut = run("wave-tun", "config", "rule", "upsert",
		"--config", cfgPath,
		"--id", "ru-banks-com",
		"--when", `satisfiesAll(hasSuffix(".com", ".st"), satisfiesAny(labelPrefix("t-", "banka", "bankb", "fina", "alfa", "finx", "shopa"), contains("banka", "fin-static", "bankb", "fina-online", "finb-online")))`,
		"--action", "direct",
		"--description", "RU banks on .com/.st",
		"--no-apply")
	if code != 0 {
		t.Fatalf("rule upsert failed: code=%d out=%s err=%s", code, out, errOut)
	}
	info, err := os.Stat(cfgPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions after mutation = %o (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// 3. Evaluate secure.banka-online.com and secure.fin-static-online.com
	for _, host := range []string{"secure.banka-online.com", "secure.fin-static-online.com"} {
		code, out, errOut = run("wave-tun", "config", "eval", host, "--config", cfgPath, "--json")
		if code != 0 {
			t.Fatalf("eval %s failed: code=%d err=%s", host, code, errOut)
		}
		var env struct {
			Result config.HostEvalResult `json:"result"`
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("eval JSON decode: %v\n%s", err, out)
		}
		if env.Result.Action != "direct" || env.Result.Outbound != "direct" || env.Result.DNSServer != "dns-direct" || env.Result.MatchedRuleID != "ru-banks-com" {
			t.Fatalf("eval %s unexpected result: %+v", host, env.Result)
		}
	}

	// 4. Transactional batch: catalog + rule using ref() + guard rule
	batchJSON := `[
		{"op":"catalog.upsert","id":"trusted-us","tunnels":["amnezia/us","phantombot/us"],"description":"Trusted US tunnels"},
		{"op":"catalog.upsert","id":"ai-extra","when":"hasSuffix(\"secret-ai.example\")"},
		{"op":"guards.upsert","name":"secret-ai","when":"satisfiesAll(ref(\"ai-extra\"), not(ref(\"trusted-us\")))"}
	]`
	code, out, errOut = run("wave-tun", "configurator", "batch", batchJSON, "--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("batch failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify guard rule blocks secret-ai.example on fortinetz/tr, allows on amnezia/us
	code, out, errOut = run("wave-tun", "config", "eval", "api.secret-ai.example", "--tunnel", "fortinetz/tr", "--config", cfgPath, "--json")
	if code != 0 || !strings.Contains(out, `"action": "reject"`) || !strings.Contains(out, `"blocked": true`) {
		t.Fatalf("expected reject on fortinetz/tr: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = run("wave-tun", "config", "eval", "api.secret-ai.example", "--tunnel", "amnezia/us", "--config", cfgPath, "--json")
	if code != 0 || !strings.Contains(out, `"action": "proxy"`) || !strings.Contains(out, `"blocked": false`) {
		t.Fatalf("expected proxy on amnezia/us: code=%d out=%s err=%s", code, out, errOut)
	}

	// 5. All 4 deterministic refusal codes MUST refuse with ZERO config bytes mutated!
	snapshot, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	refusals := []struct {
		name     string
		args     []string
		wantCode string
	}{
		{
			name:     "invalid_dsl",
			args:     []string{"config", "rule", "upsert", "--config", cfgPath, "--id", "bad", "--when", `bogusFn("x")`, "--action", "direct", "--no-apply", "--json"},
			wantCode: dsl.RefusalInvalidDSL,
		},
		{
			name:     "unknown_ref",
			args:     []string{"config", "rule", "upsert", "--config", cfgPath, "--id", "badref", "--when", `ref("nonexistent")`, "--action", "direct", "--no-apply", "--json"},
			wantCode: dsl.RefusalUnknownRef,
		},
		{
			name:     "dangling_catalog_delete",
			args:     []string{"config", "catalog", "delete", "--config", cfgPath, "--id", "ai-extra", "--no-apply", "--json"},
			wantCode: dsl.RefusalUnknownRef,
		},
		{
			name:     "cycle_detected",
			args:     []string{"config", "batch", `[{"op":"catalog.upsert","id":"cyc1","when":"ref(\"cyc2\")"},{"op":"catalog.upsert","id":"cyc2","when":"ref(\"cyc1\")"}]`, "--config", cfgPath, "--no-apply", "--json"},
			wantCode: dsl.RefusalCycleDetected,
		},
		{
			name:     "unknown_tunnel",
			args:     []string{"config", "rule", "upsert", "--config", cfgPath, "--id", "badtun", "--when", `inTunnel("mars/base")`, "--action", "proxy", "--no-apply", "--json"},
			wantCode: dsl.RefusalUnknownTunnel,
		},
	}
	for _, tc := range refusals {
		code, out, errOut = run("wave-tun", tc.args...)
		if code == 0 {
			t.Fatalf("%s: expected non-zero exit code, got 0 (out=%s)", tc.name, out)
		}
		if !strings.Contains(out, tc.wantCode) {
			t.Fatalf("%s: expected %s in output, got out=%s err=%s", tc.name, tc.wantCode, out, errOut)
		}
		cur, _ := os.ReadFile(cfgPath)
		if !bytes.Equal(snapshot, cur) {
			t.Fatalf("%s: refused mutation altered config file on disk!", tc.name)
		}
	}

	// 6. validate --strict and preview --json
	code, out, errOut = run("wave-tun", "config", "validate", "--strict", "--config", cfgPath, "--json")
	if code != 0 || !strings.Contains(out, `"valid": true`) {
		t.Fatalf("validate --strict failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = run("wave-tun", "config", "preview", "--config", cfgPath, "--json")
	if code != 0 || !strings.Contains(out, `"type": "logical"`) || !strings.Contains(out, `"domain_regex"`) {
		t.Fatalf("preview failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 7. Delete rule cleanly
	code, out, errOut = run("wave-tun", "config", "rule", "delete", "--config", cfgPath, "--id", "ru-banks-com", "--no-apply")
	if code != 0 {
		t.Fatalf("rule delete failed: code=%d out=%s err=%s", code, out, errOut)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.RoutingRules()) != 0 {
		t.Fatalf("expected 0 routing rules after delete, got %d", len(loaded.RoutingRules()))
	}

	// 8. Mutate with native JSON AST object & verify lossless preservation of explicit empty slices
	emptyDir := t.TempDir()
	emptyCfgPath := filepath.Join(emptyDir, "minimal.json")
	minimalRaw := `{
  "cache_dir": "` + filepath.Join(emptyDir, "cache") + `",
  "source": {
    "mode": "amnezia"
  },
  "routing": {
    "bypass_suffixes": []
  },
  "x_custom_future_field": "preserve-me"
}
`
	if err := os.WriteFile(emptyCfgPath, []byte(minimalRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	astMutate := `{"op":"rules.upsert","id":"ast-bank","when":{"op":"satisfiesAll","args":[{"op":"hasSuffix","values":[".com"]},{"op":"labelPrefix","values":["banka"]}]},"action":"direct"}`
	code, out, errOut = run("wave-tun", "config", "mutate", astMutate, "--config", emptyCfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("AST mutate on minimal amnezia config failed: code=%d out=%s err=%s", code, out, errOut)
	}
	savedRaw, _ := os.ReadFile(emptyCfgPath)
	if !strings.Contains(string(savedRaw), `"bypass_suffixes": []`) || !strings.Contains(string(savedRaw), `"x_custom_future_field": "preserve-me"`) {
		t.Fatalf("lossless edit dropped empty slice or unknown field:\n%s", string(savedRaw))
	}
	// Adding a guard when fail_closed was absent MUST preserve default codex protection!
	code, out, errOut = run("wave-tun", "config", "guard", "upsert", "--name", "custom-ai", "--when", `hasSuffix("custom-ai.example")`, "--config", emptyCfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("guard upsert on absent fail_closed failed: code=%d out=%s err=%s", code, out, errOut)
	}
	loadedMin, err := config.Load(emptyCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fcPol, err := loadedMin.FailClosedPolicy()
	if err != nil {
		t.Fatal(err)
	}
	foundCodex, foundCustom := false, false
	for _, svc := range fcPol.Services {
		if svc.Name == "codex" {
			foundCodex = true
		}
		if svc.Name == "custom-ai" {
			foundCustom = true
		}
	}
	if !foundCodex || !foundCustom {
		t.Fatalf("expected both codex (default preserved) and custom-ai in fail_closed policy, got %+v", fcPol.Services)
	}
}
