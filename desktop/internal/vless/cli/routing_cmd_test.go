package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func TestRunRoutingBypassAndRouteAddRemove(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	app := New(&stdout, &stderr)

	if code := app.Run([]string{"bypass", "add", "--config", cfgPath, "--no-apply", "shopa.st", ".shopa.st"}); code != 0 {
		t.Fatalf("bypass add code=%d stderr=%s", code, stderr.String())
	}
	if code := app.Run([]string{"route", "add", "--config", cfgPath, "--no-apply", "91.77.167.0/24"}); code != 0 {
		t.Fatalf("route add code=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	if code := app.Run([]string{"routing", "status", "--config", cfgPath}); code != 0 {
		t.Fatalf("routing status code=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "shopa.st") || !strings.Contains(out, "91.77.167.0/24") {
		t.Fatalf("expected shopa.st and 91.77.167.0/24 in status output:\n%s", out)
	}

	if code := app.Run([]string{"bypass", "remove", "--config", cfgPath, "--no-apply", "shopa.st", ".shopa.st"}); code != 0 {
		t.Fatalf("bypass remove code=%d stderr=%s", code, stderr.String())
	}
	if code := app.Run([]string{"route", "remove", "--config", cfgPath, "--no-apply", "91.77.167.0/24"}); code != 0 {
		t.Fatalf("route remove code=%d stderr=%s", code, stderr.String())
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	for _, s := range loaded.NormalizedBypassSuffixes() {
		if s == "shopa.st" || s == ".shopa.st" {
			t.Fatalf("expected shopa.st removed, still present: %v", loaded.NormalizedBypassSuffixes())
		}
	}
	for _, r := range loaded.NormalizedRoutes() {
		if r == "91.77.167.0/24" {
			t.Fatalf("expected route removed, still present: %v", loaded.NormalizedRoutes())
		}
	}
}
