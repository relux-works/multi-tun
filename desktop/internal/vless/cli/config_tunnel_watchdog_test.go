package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"multi-tun/desktop/internal/processidentity"
	"multi-tun/desktop/internal/stack"
	"multi-tun/desktop/internal/vless/config"
	"multi-tun/desktop/internal/vless/dsl"
	"multi-tun/desktop/internal/vless/session"
)

func TestConfiguratorTunnelAutoReconnectCLIAndLosslessPatching(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)

	// Add an OpenConnect server + custom extension key + explicit empty slice to verify lossless patching.
	rawInit, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var rootInit map[string]any
	if err := json.Unmarshal(rawInit, &rootInit); err != nil {
		t.Fatal(err)
	}
	rootInit["custom_keep"] = "preserve-me"
	servers := rootInit["servers"].(map[string]any)
	servers["corp"] = map[string]any{
		"source":      map[string]any{"mode": "openconnect"},
		"engine":      map[string]any{"type": "openconnect"},
		"openconnect": map[string]any{"server_url": "https://vpn.corp.example"},
		"profiles": map[string]any{
			"outside": map[string]any{"name": "outside"},
		},
	}
	rootInit["stack"] = []any{"corp/outside", "amnezia/us"}
	seeded, err := json.MarshalIndent(rootInit, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(seeded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(name string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		app := NewWithName(&stdout, &stderr, name)
		code := app.Run(args)
		return code, stdout.String(), stderr.String()
	}

	// 1. List defaults (all auto_reconnect=false)
	code, out, errOut := run("tun-wave", "config", "tunnel", "list", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("tunnel list code=%d stderr=%s", code, errOut)
	}
	var listView map[string]any
	if err := json.Unmarshal([]byte(out), &listView); err != nil {
		t.Fatalf("tunnel list invalid JSON: %v", err)
	}
	if len(listView["tunnels"].([]any)) == 0 {
		t.Fatalf("expected non-empty tunnels list: %s", out)
	}

	// 2. Refusal on unknown tunnel leaves zero bytes modified on disk
	beforeRefusal, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run("tun-wave", "config", "tunnel", "auto-reconnect", "set", "bogus/tunnel", "true", "--config", cfgPath, "--json")
	if code == 0 || (!strings.Contains(out, string(dsl.RefusalUnknownTunnel)) && !strings.Contains(errOut, string(dsl.RefusalUnknownTunnel))) {
		t.Fatalf("expected refusal_unknown_tunnel: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	afterRefusal, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeRefusal, afterRefusal) {
		t.Fatal("refused tunnel auto-reconnect mutation modified config.json!")
	}

	// 3. Enable auto_reconnect on BOTH tunnels (without --no-apply: must NOT trigger disruptive data-plane reconcile!)
	code, out, errOut = run("tun-wave", "config", "tunnel", "auto-reconnect", "set", "corp/outside", "true", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("set corp/outside true code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = run("tun-wave-configurator", "tunnel", "set", "amnezia/us", "--auto-reconnect", "true", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("set amnezia/us true code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// 4. Query via tunnel.get and tunnels.list + JSON mutate op disabling one tunnel and re-enabling via batch
	code, out, errOut = run("tun-wave", "config", "query", "tunnel.get", "--tunnel", "corp/outside", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, `"auto_reconnect": true`) {
		t.Fatalf("query tunnel.get unexpected output: code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	batchPayload := `[
		{"op":"tunnels.auto_reconnect.set","tunnel":"amnezia/us","auto_reconnect":false},
		{"op":"tunnels.auto_reconnect.set","tunnel":"amnezia/us","auto_reconnect":true}
	]`
	code, out, errOut = run("tun-wave-configurator", "batch", batchPayload, "--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("batch auto_reconnect code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// 5. Verify 0600 permissions, loaded effective toggles, and lossless preservation of untouched keys/secrets
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o, want 0600", info.Mode().Perm())
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load() after tunnel edits error: %v", err)
	}
	if on, src, _, err := cfg.AutoReconnectFor("corp/outside"); err != nil || !on || src != "profile" {
		t.Fatalf("corp/outside auto_reconnect = (%t, %q, %v)", on, src, err)
	}
	if on, src, _, err := cfg.AutoReconnectFor("amnezia/us"); err != nil || !on || src != "profile" {
		t.Fatalf("amnezia/us auto_reconnect = (%t, %q, %v)", on, src, err)
	}
	if on, _, _, err := cfg.AutoReconnectFor("phantombot/us"); err != nil || on {
		t.Fatalf("untouched phantombot/us should remain false, got (%t, %v)", on, err)
	}

	rawAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAfter), "preserve-me") || !strings.Contains(string(rawAfter), "TOP_SECRET_TOKEN") {
		t.Fatal("surgical tunnel auto_reconnect patch lost untouched keys or credentials!")
	}

	// config.get MUST still redact secrets while exposing auto_reconnect
	code, out, errOut = run("tun-wave-configurator", "query", "config.get", "--config", cfgPath)
	if code != 0 || strings.Contains(out, "TOP_SECRET") || !strings.Contains(out, "profile_auto_reconnect") {
		t.Fatalf("config.get redaction/projection issue: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
}

func TestWatchdogCLISubcommandsAndSidecarHealthChecks(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)

	prevStart, prevStop, prevDial, prevIface := ensureWatchdogRunningFunc, stopWatchdogFunc, watchdogDialContextFunc, watchdogInterfaceHealthFunc
	t.Cleanup(func() {
		ensureWatchdogRunningFunc = prevStart
		stopWatchdogFunc = prevStop
		watchdogDialContextFunc = prevDial
		watchdogInterfaceHealthFunc = prevIface
	})

	startCalled, stopCalled := 0, 0
	gotKeepAlive := false
	ensureWatchdogRunningFunc = func(cfg config.ProjectConfig, path string, keepAlive bool) (int, bool, error) {
		startCalled++
		gotKeepAlive = keepAlive
		return 4242, false, nil
	}
	stopWatchdogFunc = func(cfg config.ProjectConfig) (bool, error) {
		stopCalled++
		return true, nil
	}

	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		app := NewWithName(&stdout, &stderr, "tun-wave")
		code := app.Run(args)
		return code, stdout.String(), stderr.String()
	}

	if code, out, errOut := run("watchdog", "start", "--config", cfgPath, "--json"); code != 0 || startCalled != 1 || !gotKeepAlive || !strings.Contains(out, "4242") {
		t.Fatalf("watchdog start code=%d called=%d keepAlive=%t out=%s err=%s", code, startCalled, gotKeepAlive, out, errOut)
	}
	if code, out, errOut := run("watchdog", "status", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, `"running": false`) {
		t.Fatalf("watchdog status code=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := run("watchdog", "stop", "--config", cfgPath, "--json"); code != 0 || stopCalled != 1 || !strings.Contains(out, `"stopped": true`) {
		t.Fatalf("watchdog stop code=%d called=%d out=%s err=%s", code, stopCalled, out, errOut)
	}

	// Verify checkTunnelMemberHealth detects interface_down, interface_no_ipv4,
	// sidecar log errors, and unreachable AWG SOCKS5 listener.
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := cfg.Servers["amnezia"]
	srv.Engine = &config.EngineConfig{Type: config.EngineAWG}
	tr := true
	prof := srv.Profiles["us"]
	prof.AutoReconnect = &tr
	srv.Profiles["us"] = prof
	cfg.Servers["amnezia"] = srv

	// 1. Interface down
	watchdogInterfaceHealthFunc = func(name string) (bool, bool, error) {
		return false, false, nil
	}
	res := checkTunnelMemberHealth(context.Background(), cfg, stack.MemberState{
		Spec:      stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
		Active:    true,
		Status:    "active",
		Interface: "utun233",
	}, &stack.LogCursor{})
	if res.Healthy || !strings.Contains(res.Reason, "interface_down") {
		t.Fatalf("expected interface_down health failure, got %+v", res)
	}

	// 2. Interface UP without IPv4 address
	watchdogInterfaceHealthFunc = func(name string) (bool, bool, error) {
		return true, false, nil
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, stack.MemberState{
		Spec:      stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
		Active:    true,
		Status:    "active",
		Interface: "utun233",
	}, &stack.LogCursor{})
	if res.Healthy || !strings.Contains(res.Reason, "interface_no_ipv4") {
		t.Fatalf("expected interface_no_ipv4 health failure, got %+v", res)
	}

	// 3. Sidecar PID reuse AND sidecar log degraded detection
	effective, _, err := cfg.Effective(config.SelectionOptions{Server: "amnezia", Profile: "us"})
	if err != nil {
		t.Fatal(err)
	}
	sidecarLogPath := filepath.Join(t.TempDir(), "awg-proxy.log")
	if err := os.WriteFile(sidecarLogPath, []byte("awg-proxy started\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	selfComm, selfStart, _ := processidentity.Read(os.Getpid())
	curSess := session.CurrentSession{
		ID:     "sess-sidecar-1",
		Engine: config.EngineAWG,
		Sidecars: []session.SidecarSession{
			{
				Name:         "awg-proxy",
				PID:          os.Getpid(),
				ProcessComm:  selfComm,
				ProcessStart: selfStart,
				LogPath:      sidecarLogPath,
			},
		},
	}
	if err := session.SaveCurrent(effective.CacheDir, curSess); err != nil {
		t.Fatal(err)
	}
	watchdogInterfaceHealthFunc = func(name string) (bool, bool, error) {
		return true, true, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	watchdogDialContextFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		return net.Dial(network, ln.Addr().String())
	}
	cursor := &stack.LogCursor{}
	member := stack.MemberState{
		Spec:      stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
		Active:    true,
		Status:    "active",
		SessionID: "sess-sidecar-1",
		Interface: "utun233",
	}
	// First pass attaches at EOF (healthy)
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if !res.Healthy {
		t.Fatalf("expected healthy initial sidecar pass, got %+v", res)
	}
	// Appended sidecar error line triggers degraded health
	f, err := os.OpenFile(sidecarLogPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("awg-proxy device error: handshake failed\n")
	_ = f.Close()
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if res.Healthy || !strings.Contains(res.Reason, "sidecar_log:") {
		t.Fatalf("expected sidecar_log health failure, got %+v", res)
	}
	// Mismatched ProcessComm triggers immediate sidecar_pid_reused
	curSess.Sidecars[0].ProcessComm = "totally-different-proc"
	if err := session.SaveCurrent(effective.CacheDir, curSess); err != nil {
		t.Fatal(err)
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if res.Healthy || !res.Immediate || !strings.Contains(res.Reason, "sidecar_pid_reused") {
		t.Fatalf("expected immediate sidecar_pid_reused, got %+v", res)
	}

	// 4. Unreachable loopback SOCKS5 listener
	if err := session.ClearCurrent(effective.CacheDir); err != nil {
		t.Fatal(err)
	}
	watchdogDialContextFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, stack.MemberState{
		Spec:      stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
		Active:    true,
		Status:    "active",
		Interface: "utun233",
	}, &stack.LogCursor{})
	if res.Healthy || !strings.Contains(res.Reason, "sidecar_socks_unreachable") {
		t.Fatalf("expected sidecar_socks_unreachable health failure, got %+v", res)
	}

	// 5. anyMemberAutoReconnect must return true even for inactive/reconnecting tracked members!
	if !anyMemberAutoReconnect(cfg, []stack.MemberState{
		{
			Spec:   stack.MemberSpec{Selector: "amnezia", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
			Active: false,
			Status: "reconnecting",
		},
	}) {
		t.Fatal("anyMemberAutoReconnect returned false for inactive/reconnecting member with profile auto_reconnect=true")
	}
}
