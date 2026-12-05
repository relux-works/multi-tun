package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/diag"
	"github.com/relux-works/wave-tun/desktop/internal/processidentity"
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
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
	code, out, errOut := run("wave-tun", "config", "tunnel", "list", "--config", cfgPath, "--json")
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
	code, out, errOut = run("wave-tun", "config", "tunnel", "auto-reconnect", "set", "bogus/tunnel", "true", "--config", cfgPath, "--json")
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
	code, out, errOut = run("wave-tun", "config", "tunnel", "auto-reconnect", "set", "corp/outside", "true", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("set corp/outside true code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = run("wave-tun-configurator", "tunnel", "set", "amnezia/us", "--auto-reconnect", "true", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("set amnezia/us true code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// 4. Query via tunnel.get and tunnels.list + JSON mutate op disabling one tunnel and re-enabling via batch
	code, out, errOut = run("wave-tun", "config", "query", "tunnel.get", "--tunnel", "corp/outside", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, `"auto_reconnect": true`) {
		t.Fatalf("query tunnel.get unexpected output: code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	batchPayload := `[
		{"op":"tunnels.auto_reconnect.set","tunnel":"amnezia/us","auto_reconnect":false},
		{"op":"tunnels.auto_reconnect.set","tunnel":"amnezia/us","auto_reconnect":true}
	]`
	code, out, errOut = run("wave-tun-configurator", "batch", batchPayload, "--config", cfgPath, "--no-apply", "--json")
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
	code, out, errOut = run("wave-tun-configurator", "query", "config.get", "--config", cfgPath)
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
		app := NewWithName(&stdout, &stderr, "wave-tun")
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

func TestWatchdogSystemDNSProbeSelfHealAndDoctorCoexistence(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	tr := true
	cfg.FailClosed = &config.FailClosedConfig{
		Enabled: &tr,
		Services: []config.FailClosedServiceRef{
			{Name: "antigravity"},
			{Name: "claude"},
		},
	}
	cfg.Network.TUN.RouteExcludeAddress = []string{"192.0.2.0/24"}
	srv := cfg.Servers["amnezia"]
	srv.Engine = &config.EngineConfig{Type: config.EngineAWG}
	cfg.Servers["amnezia"] = srv

	effective, _, err := cfg.Effective(config.SelectionOptions{Server: "amnezia", Profile: "us"})
	if err != nil {
		t.Fatal(err)
	}
	curSess := session.CurrentSession{
		ID:                "sess-dns-1",
		Mode:              config.RenderModeTun,
		Engine:            config.EngineAWG,
		DNSHandoffMode:    "networksetup",
		DNSHandoffService: "Wi-Fi",
		DNSHandoffServers: []string{"8.8.4.4"},
	}
	if err := session.SaveCurrent(effective.CacheDir, curSess); err != nil {
		t.Fatal(err)
	}

	prevIface := watchdogInterfaceHealthFunc
	prevDial := watchdogDialContextFunc
	prevGOOS := watchdogGOOS
	prevNow := watchdogNowFunc
	prevInterval := watchdogDNSProbeInterval
	prevCurDNS := watchdogCurrentDNSServersFunc
	prevResolve := watchdogResolveIPFunc
	prevHeal := watchdogHealSystemDNSFunc
	prevProxy := watchdogProxyProbeFunc
	t.Cleanup(func() {
		watchdogInterfaceHealthFunc = prevIface
		watchdogDialContextFunc = prevDial
		watchdogGOOS = prevGOOS
		watchdogNowFunc = prevNow
		watchdogDNSProbeInterval = prevInterval
		watchdogCurrentDNSServersFunc = prevCurDNS
		watchdogResolveIPFunc = prevResolve
		watchdogHealSystemDNSFunc = prevHeal
		watchdogProxyProbeFunc = prevProxy
	})

	watchdogGOOS = "darwin"
	watchdogDNSProbeInterval = 15 * time.Second
	now := time.Date(2026, 11, 30, 17, 10, 0, 0, time.UTC)
	watchdogNowFunc = func() time.Time { return now }
	watchdogInterfaceHealthFunc = func(name string) (bool, bool, error) { return true, true, nil }

	var socksReply atomic.Int32
	socksReply.Store(0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var hdr [2]byte
				if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, rerr := io.ReadFull(conn, methods); rerr != nil {
					return
				}
				if _, werr := conn.Write([]byte{5, 0}); werr != nil {
					return
				}
				var req [4]byte
				if _, rerr := io.ReadFull(conn, req[:]); rerr != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				drain := 6
				if req[3] == 4 {
					drain = 18
				} else if req[3] == 3 {
					var n [1]byte
					if _, rerr := io.ReadFull(conn, n[:]); rerr != nil {
						return
					}
					drain = int(n[0]) + 2
				}
				if _, rerr := io.CopyN(io.Discard, conn, int64(drain)); rerr != nil {
					return
				}
				_, _ = conn.Write([]byte{5, byte(socksReply.Load()), 0, 1, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()
	watchdogDialContextFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		return net.Dial(network, ln.Addr().String())
	}

	member := stack.MemberState{
		Spec:      stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
		Active:    true,
		Status:    "active",
		SessionID: "sess-dns-1",
		Interface: "utun233",
	}

	// 1. DNS handoff drift detected immediately as SelfHealable, non-partial failure.
	watchdogCurrentDNSServersFunc = func(service string) ([]string, bool, error) {
		return nil, true, nil // automatic/LAN DHCP
	}
	watchdogResolveIPFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
	}
	cursor := &stack.LogCursor{}
	res := checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if res.Healthy || !res.SelfHealable || res.PartialFailure || res.Reason != "dns_handoff_drift:Wi-Fi" {
		t.Fatalf("expected dns_handoff_drift:Wi-Fi, got %+v", res)
	}
	if !cursor.LastDNSProbeAt.IsZero() {
		t.Fatalf("failed DNS probe must leave LastDNSProbeAt zero so consecutive ticks re-probe immediately")
	}

	// 2. Per-qname wedged mDNSResponder socket (daily-cloudcode-pa fails, api.anthropic.com resolves).
	watchdogCurrentDNSServersFunc = func(service string) ([]string, bool, error) {
		return []string{"8.8.4.4"}, false, nil
	}
	watchdogResolveIPFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "daily-cloudcode-pa.googleapis.com" {
			return nil, errors.New("lookup daily-cloudcode-pa.googleapis.com: no such host")
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.2")}, nil
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if res.Healthy || !res.SelfHealable || !res.PartialFailure || res.Reason != "system_dns_probe_failed:daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("expected partial system_dns_probe_failed for daily-cloudcode-pa, got %+v", res)
	}

	// 3. Total DNS blackout marks PartialFailure=false so Monitor escalates if self-heal doesn't fix it.
	watchdogResolveIPFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, context.DeadlineExceeded
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if res.Healthy || !res.SelfHealable || res.PartialFailure || !strings.HasPrefix(res.Reason, "system_dns_probe_failed:") {
		t.Fatalf("expected non-partial system_dns_probe_failed on total blackout, got %+v", res)
	}

	// 4. Healthy DNS updates LastDNSProbeAt and throttles until watchdogDNSProbeInterval elapses.
	var resolveCalls atomic.Int64
	watchdogResolveIPFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
		resolveCalls.Add(1)
		return []netip.Addr{netip.MustParseAddr("198.51.100.3")}, nil
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if !res.Healthy || cursor.LastDNSProbeAt.IsZero() || resolveCalls.Load() == 0 {
		t.Fatalf("expected healthy DNS check with timestamp recorded, res=%+v calls=%d", res, resolveCalls.Load())
	}
	prevCalls := resolveCalls.Load()
	now = now.Add(5 * time.Second)
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	if !res.Healthy || resolveCalls.Load() != prevCalls {
		t.Fatalf("expected DNS probe to throttle within interval, calls before=%d after=%d", prevCalls, resolveCalls.Load())
	}
	// ForceDNSProbe bypasses throttle (used right after SelfHeal).
	cursor.ForceDNSProbe = true
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	cursor.ForceDNSProbe = false
	if !res.Healthy || resolveCalls.Load() <= prevCalls {
		t.Fatalf("expected ForceDNSProbe to bypass throttle, calls before=%d after=%d", prevCalls, resolveCalls.Load())
	}

	// 5. healTunnelMemberDNS forwards both TunRouteExcludeAddresses and direct resolver exclude CIDR.
	var gotExcludes []string
	watchdogHealSystemDNSFunc = func(ctx context.Context, cur session.CurrentSession, routeExcludes []string) (session.SystemDNSHealResult, error) {
		gotExcludes = append([]string(nil), routeExcludes...)
		return session.SystemDNSHealResult{Applied: true, Method: "networksetup_cycle"}, nil
	}
	healRes, err := healTunnelMemberDNS(context.Background(), cfg, member)
	if err != nil || !healRes.Applied || healRes.Method != "networksetup_cycle" {
		t.Fatalf("healTunnelMemberDNS() = %+v, err=%v", healRes, err)
	}
	if !slices.Contains(gotExcludes, "192.0.2.0/24") || !slices.Contains(gotExcludes, effective.DirectResolver().RouteExcludeCIDR) {
		t.Fatalf("expected both TUN and direct-DNS exclude CIDRs forwarded to HealSystemDNSHandoff, got %v", gotExcludes)
	}

	// 6. Doctor CoexistenceHealth collector detects wedged critical host via activeDNSHandoff seam.
	h := collectCoexistenceWithIO(context.Background(), cfg, true, nil, coexistenceHostIO{
		goos: "darwin",
		runCommand: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/sbin/networksetup" {
				return []byte("8.8.4.4\n"), nil
			}
			return nil, nil
		},
		resolveIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "daily-cloudcode-pa.googleapis.com" {
				return nil, errors.New("no such host")
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.4")}, nil
		},
		activeDNSHandoff: func(config.ProjectConfig) (string, []string, bool) {
			return "Wi-Fi", []string{"8.8.4.4"}, true
		},
	})
	if h.DNSHandoffDrifted || len(h.UnresolvedCriticalHosts) != 1 || h.UnresolvedCriticalHosts[0] != "daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("expected doctor coexistence to detect wedged daily-cloudcode-pa, got %+v", h)
	}
	if len(h.Findings) != 1 || h.Findings[0].Code != diag.FindingDNSResolverWedged {
		t.Fatalf("expected dns_resolver_wedged finding, got %+v", h.Findings)
	}

	// 7. Dead SOCKS5 upstream (reply code 5 = connection refused) reports
	// proxy_dataplane_unreachable with SelfHealable=false even when DNS resolves from cache.
	socksReply.Store(5)
	cursor.ForceDNSProbe = true
	watchdogResolveIPFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.5")}, nil
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	cursor.ForceDNSProbe = false
	if res.Healthy || res.SelfHealable || !strings.HasPrefix(res.Reason, "proxy_dataplane_unreachable:") {
		t.Fatalf("expected non-self-healable proxy_dataplane_unreachable on SOCKS5 code=5, got %+v", res)
	}

	// 8. When sidecar SOCKS5 upstream succeeds while critical proxy hosts fail and
	// direct control resolves, keep SelfHealable=true so a wedged macOS mDNSResponder
	// still gets Stage-1 self-heal.
	socksReply.Store(0)
	cursor.ForceDNSProbe = true
	watchdogResolveIPFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "yandex.ru" || host == "github.com" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.6")}, nil
		}
		return nil, context.DeadlineExceeded
	}
	res = checkTunnelMemberHealth(context.Background(), cfg, member, cursor)
	cursor.ForceDNSProbe = false
	if res.Healthy || !res.SelfHealable || !strings.HasPrefix(res.Reason, "system_dns_probe_failed:") {
		t.Fatalf("expected SelfHealable system_dns_probe_failed when SOCKS5 upstream is healthy, got %+v", res)
	}

	// 9. Without a sidecar SOCKS5 probe (native sing-box), keep SelfHealable=true so
	// a wedged macOS mDNSResponder still gets Stage-1 self-heal before reconnect escalation.
	nativeRes := checkEgressSystemDNSHealth(context.Background(), effective, curSess, "", "")
	if nativeRes.Healthy || !nativeRes.SelfHealable || nativeRes.PartialFailure || !strings.HasPrefix(nativeRes.Reason, "system_dns_probe_failed:") {
		t.Fatalf("expected SelfHealable system_dns_probe_failed on native egress, got %+v", nativeRes)
	}
}

func TestStartupReadinessHostsForConfigSelectsProxyRoutedHosts(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	tr := true
	cfg.Routing.BypassSuffixes = append(cfg.Routing.BypassSuffixes, "github.com", ".ru")
	cfg.FailClosed = &config.FailClosedConfig{
		Enabled:        &tr,
		AllowedTunnels: []string{"egress-a/us"},
		Services: []config.FailClosedServiceRef{
			{Name: "claude"},
			{Name: "antigravity"},
		},
	}

	// Allowed tunnel: selects proxy-routed critical hosts (never github.com / yandex.ru).
	hosts := startupReadinessHostsForConfig(cfg, []string{"egress-a/us"})
	if len(hosts) == 0 {
		t.Fatalf("expected non-empty proxy-routed readiness hosts")
	}
	for _, h := range hosts {
		if h == "github.com" || h == "yandex.ru" {
			t.Fatalf("bypassed direct host %q must not be selected for proxy readiness: %v", h, hosts)
		}
		eval, err := cfg.EvalHost(h, nil, []string{"egress-a/us"})
		if err != nil || eval.DNSServer != "dns-proxy" {
			t.Fatalf("selected host %q did not evaluate to dns-proxy: eval=%+v err=%v", h, eval, err)
		}
	}

	// Disallowed tunnel (guard-block blocks claude/antigravity): falls back to
	// unblocked dns-proxy host (cloudflare.com) instead of deadlocking startup.
	fallbackHosts := startupReadinessHostsForConfig(cfg, []string{"other-egress/de"})
	if len(fallbackHosts) == 0 || !slices.Contains(fallbackHosts, "cloudflare.com") {
		t.Fatalf("expected cloudflare.com fallback for guard-blocked tunnel, got %v", fallbackHosts)
	}
}

func TestStackStatusSurfacesDegradedWatchdogMember(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	effective, _, err := cfg.Effective(config.SelectionOptions{Server: "amnezia", Profile: "us"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(effective.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Simulate an active egress session owned by current test process.
	selfPID := os.Getpid()
	selfComm, selfStart, err := processidentity.Read(selfPID)
	if err != nil {
		t.Skipf("processidentity unavailable: %v", err)
	}
	if err := session.SaveCurrent(effective.CacheDir, session.CurrentSession{
		ID:             "sess-status-1",
		PID:            selfPID,
		ProcessComm:    selfComm,
		ProcessStart:   selfStart,
		InterfaceName:  "utun233",
		Mode:           config.RenderModeTun,
		Engine:         config.EngineAWG,
		ResolvedServer: "amnezia",
		ResolvedAlias:  "us",
	}); err != nil {
		t.Fatal(err)
	}
	// Persist active-stack.json so maybeStackStatus handles the coordinated stack.
	if err := os.WriteFile(filepath.Join(cfg.CacheDir, "active-stack.json"), []byte(`{"Version":1,"Members":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Persist running watchdog PID matching current process identity.
	if err := writeWatchdogProcessRecord(cfg.CacheDir, cfgPath); err != nil {
		t.Fatal(err)
	}
	// Persist watchdog snapshot marking amnezia/us unhealthy.
	snapData, err := json.MarshalIndent(stack.WatchdogSnapshot{
		Version:   1,
		PID:       selfPID,
		UpdatedAt: time.Now().UTC(),
		Members: []stack.MemberMonitorStatus{{
			Selector:            "amnezia/us",
			Server:              "amnezia",
			Profile:             "us",
			Role:                "egress",
			Healthy:             false,
			ConsecutiveFailures: 2,
			LastReason:          "proxy_dataplane_unreachable:127.0.0.1:20809->8.8.4.4:53",
		}},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(watchdogStatePath(cfg.CacheDir), snapData, 0o600); err != nil {
		t.Fatal(err)
	}

	prevIfaceStatus := interfaceStateStatus
	prevStackRead := readWatchdogProcessStatusFunc
	t.Cleanup(func() {
		interfaceStateStatus = prevIfaceStatus
		readWatchdogProcessStatusFunc = prevStackRead
	})
	interfaceStateStatus = func(name string) (bool, []string, error) { return true, []string{"198.18.0.1/30"}, nil }
	readWatchdogProcessStatusFunc = func(dir string) (*watchdogProcessRecord, bool) {
		return &watchdogProcessRecord{PID: selfPID, StartedAt: time.Now().UTC()}, true
	}

	var stdout, stderr bytes.Buffer
	app := &App{stdout: &stdout, stderr: &stderr}
	handled, code := app.maybeStackStatus(cfgPath, "", "", nil)
	if !handled || code != 0 {
		t.Fatalf("maybeStackStatus() = (%t, %d), stderr=%s", handled, code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "stack: degraded (1 active, 1 unhealthy)") ||
		!strings.Contains(out, "health=degraded") ||
		!strings.Contains(out, "reason=proxy_dataplane_unreachable:127.0.0.1:20809->8.8.4.4:53") {
		t.Fatalf("expected degraded status output from watchdog snapshot, got:\n%s", out)
	}

	// Negative control: stale snapshot (>5m old) or mismatched PID must NOT falsely mark active stack degraded.
	staleSnap, _ := json.MarshalIndent(stack.WatchdogSnapshot{
		Version:   1,
		PID:       selfPID,
		UpdatedAt: time.Now().UTC().Add(-10 * time.Minute),
		Members: []stack.MemberMonitorStatus{{
			Selector:   "amnezia/us",
			Server:     "amnezia",
			Profile:    "us",
			Healthy:    false,
			LastReason: "stale_reason",
		}},
	}, "", "  ")
	if err := os.WriteFile(watchdogStatePath(cfg.CacheDir), staleSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	handled, code = app.maybeStackStatus(cfgPath, "", "", nil)
	if !handled || code != 0 || strings.Contains(stdout.String(), "degraded") {
		t.Fatalf("stale watchdog snapshot must not mark stack degraded, got:\n%s", stdout.String())
	}

	// 3. Positive: healthy failover member surfaces failover_from=... in wave-tun status.
	failoverSnap, _ := json.MarshalIndent(stack.WatchdogSnapshot{
		Version:   1,
		PID:       selfPID,
		UpdatedAt: time.Now().UTC(),
		Members: []stack.MemberMonitorStatus{{
			Selector:       "amnezia/us",
			Server:         "amnezia",
			Profile:        "us",
			Role:           "egress",
			Healthy:        true,
			FailoverFrom:   "primary-egress/us",
			FailoverReason: "proxy_dataplane_unreachable",
		}},
	}, "", "  ")
	if err := os.WriteFile(watchdogStatePath(cfg.CacheDir), failoverSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	handled, code = app.maybeStackStatus(cfgPath, "", "", nil)
	if !handled || code != 0 || !strings.Contains(stdout.String(), "failover_from=primary-egress/us") || strings.Contains(stdout.String(), "stack: degraded") {
		t.Fatalf("expected healthy status with failover_from=primary-egress/us, got:\n%s", stdout.String())
	}

	// 4. Negative: inactive TRACKED egress whose failover exhausted MUST still surface stack: degraded
	// even if watchdog snapshot expired; conversely an UNTRACKED inactive egress must NOT falsely show degraded.
	_ = session.ClearCurrent(effective.CacheDir)
	trackedState, _ := json.MarshalIndent(stack.ActiveStackState{
		Version: 1,
		Members: []stack.MemberState{{
			Spec:   stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"},
			Active: false,
			Status: "reconnecting",
			Error:  "proxy_dataplane_unreachable",
		}},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(cfg.CacheDir, "active-stack.json"), trackedState, 0o600); err != nil {
		t.Fatal(err)
	}
	exhaustedSnap, _ := json.MarshalIndent(stack.WatchdogSnapshot{
		Version:   1,
		PID:       selfPID,
		UpdatedAt: time.Now().UTC(),
		Members: []stack.MemberMonitorStatus{{
			Selector:   "amnezia/us",
			Server:     "amnezia",
			Profile:    "us",
			Role:       "egress",
			Healthy:    false,
			LastReason: "proxy_dataplane_unreachable",
		}},
	}, "", "  ")
	if err := os.WriteFile(watchdogStatePath(cfg.CacheDir), exhaustedSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	handled, code = app.maybeStackStatus(cfgPath, "", "", nil)
	if !handled || code != 0 || !strings.Contains(stdout.String(), "stack: degraded (0 active, 1 unhealthy)") || !strings.Contains(stdout.String(), "health=degraded") {
		t.Fatalf("expected degraded status for inactive tracked egress, got:\n%s", stdout.String())
	}

	// Negative: explicitly stopped (untracked) member must NOT falsely surface stale watchdog unhealthy status.
	if err := os.WriteFile(filepath.Join(cfg.CacheDir, "active-stack.json"), []byte(`{"Version":1,"Members":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	handled, code = app.maybeStackStatus(cfgPath, "", "", nil)
	if !handled || code != 0 || strings.Contains(stdout.String(), "stack: degraded") {
		t.Fatalf("untracked inactive member must NOT mark idle stack degraded, got:\n%s", stdout.String())
	}
}

func TestEgressFailoverCandidatesFromFailClosedAllowedTunnels(t *testing.T) {
	tr := true
	fl := false
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(t.TempDir(), "cache")
	cfg.Servers = map[string]config.ServerConfig{
		"corp-overlay": {
			Engine:   &config.EngineConfig{Type: config.EngineOpenConnect},
			Profiles: map[string]config.ProfileConfig{"outside": {}},
		},
		"amnezia": {
			Engine:   &config.EngineConfig{Type: config.EngineAWG},
			Profiles: map[string]config.ProfileConfig{"us": {Selector: "us-west"}},
		},
		"backup-vless": {
			Engine:   &config.EngineConfig{Type: config.EngineVLESS},
			Profiles: map[string]config.ProfileConfig{"nl": {Selector: "backup-vless-nl"}},
		},
		"phantombot": {
			Engine:   &config.EngineConfig{Type: config.EngineVLESS},
			Profiles: map[string]config.ProfileConfig{"us": {Selector: "US"}},
		},
	}
	cfg.FailClosed = &config.FailClosedConfig{
		Enabled:        &tr,
		AllowedTunnels: []string{"amnezia/us", "corp-overlay/outside", "unknown/us", "backup-vless-nl", "phantombot-us", "PHANTOMBOT/US"},
	}

	// Same-country (US) candidate is preferred ahead of cross-country (NL), accepting dashed and selector forms.
	got := egressFailoverCandidates(cfg, "amnezia/us")
	want := []string{"phantombot/us", "backup-vless/nl"}
	if !slices.Equal(got, want) {
		t.Fatalf("egressFailoverCandidates() = %v, want %v", got, want)
	}

	// Negative 1: fail_closed.enabled=false disables automatic failover candidates.
	cfg.FailClosed.Enabled = &fl
	if got := egressFailoverCandidates(cfg, "amnezia/us"); len(got) != 0 {
		t.Fatalf("expected no failover candidates when fail_closed.enabled=false, got %v", got)
	}

	// Negative 2: empty allowed_tunnels yields nil.
	cfg.FailClosed.Enabled = &tr
	cfg.FailClosed.AllowedTunnels = nil
	if got := egressFailoverCandidates(cfg, "amnezia/us"); len(got) != 0 {
		t.Fatalf("expected no candidates when allowed_tunnels empty, got %v", got)
	}
}

func TestEgressHealthReturnsUplinkOfflineWhenPhysicalUplinkDown(t *testing.T) {
	prevUplink := watchdogHasPhysicalUplinkFunc
	prevProxy := watchdogProxyProbeFunc
	prevResolve := watchdogResolveIPFunc
	t.Cleanup(func() {
		watchdogHasPhysicalUplinkFunc = prevUplink
		watchdogProxyProbeFunc = prevProxy
		watchdogResolveIPFunc = prevResolve
	})
	watchdogHasPhysicalUplinkFunc = func() bool { return false }
	watchdogProxyProbeFunc = func(context.Context, string, string) error { return errors.New("network is down") }
	watchdogResolveIPFunc = nil

	res := checkEgressSystemDNSHealth(context.Background(), config.Default(), session.CurrentSession{}, "127.0.0.1:20809", "8.8.4.4:53")
	if res.Healthy || res.Reason != "uplink_offline" {
		t.Fatalf("expected uplink_offline when physical uplink is down, got %+v", res)
	}
}
