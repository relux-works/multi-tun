package openconnect

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDetectStateCancelsHangingCommandWithinConfiguredTimeout(t *testing.T) {
	// Proves a vpn state command that hangs until context cancellation returns before the shortened Cisco timeout plus margin.
	originalCandidates := vpnBinaryCandidates
	originalPathStat := pathStat
	originalRunCommand := runCommand
	originalTimeout := cmdTimeout
	t.Cleanup(func() {
		vpnBinaryCandidates = originalCandidates
		pathStat = originalPathStat
		runCommand = originalRunCommand
		cmdTimeout = originalTimeout
	})

	vpnBinaryCandidates = []string{"/fake/cisco/vpn"}
	pathStat = func(string) (os.FileInfo, error) { return nil, nil }
	cmdTimeout = 25 * time.Millisecond
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != vpnBinaryCandidates[0] || len(args) != 1 || args[0] != "state" {
			t.Fatalf("runCommand(%q, %q), want vpn state", name, args)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}

	startedAt := time.Now()
	state, vpnBinary, err := DetectState()
	elapsed := time.Since(startedAt)

	if state != StateUnknown {
		t.Fatalf("DetectState() state = %q, want %q", state, StateUnknown)
	}
	if vpnBinary != vpnBinaryCandidates[0] {
		t.Fatalf("DetectState() vpnBinary = %q, want %q", vpnBinary, vpnBinaryCandidates[0])
	}
	if err == nil || !strings.Contains(err.Error(), "vpn state timed out after 25ms") {
		t.Fatalf("DetectState() error = %v, want shortened timeout", err)
	}
	if elapsed >= cmdTimeout+200*time.Millisecond {
		t.Fatalf("DetectState() elapsed = %s, want < %s", elapsed, cmdTimeout+200*time.Millisecond)
	}
}

func TestParseStateConnected(t *testing.T) {
	if got := parseState("  >> state: Connected"); got != StateConnected {
		t.Fatalf("parseState() = %q, want %q", got, StateConnected)
	}
}

func TestParseStateDisconnected(t *testing.T) {
	if got := parseState("  >> state: Disconnected"); got != StateDisconnected {
		t.Fatalf("parseState() = %q, want %q", got, StateDisconnected)
	}
}

func TestParseStats(t *testing.T) {
	output := `
[ Connection Information ]
    Connection State:            Connected
    Duration:                    01:23:45
    Tunnel Mode (IPv4):          Split Tunnel
[ Address Information ]
    Client Address (IPv4):       10.255.0.42
    Server Address:              vpn-gw2.corp.example
[ Bytes ]
    Bytes Sent:                  12345678
    Bytes Received:              87654321
`
	info := parseStats(output)
	if info.State != StateConnected {
		t.Fatalf("State = %q, want %q", info.State, StateConnected)
	}
	if info.ServerAddr != "vpn-gw2.corp.example" {
		t.Fatalf("ServerAddr = %q", info.ServerAddr)
	}
	if info.ClientAddr != "10.255.0.42" {
		t.Fatalf("ClientAddr = %q", info.ClientAddr)
	}
	if info.TunnelMode != "Split Tunnel" {
		t.Fatalf("TunnelMode = %q", info.TunnelMode)
	}
}

func TestParseHosts(t *testing.T) {
	output := `
[hosts]:
> 1. Region A Base
>> 2. Work Base
`
	profiles := parseHosts(output)
	if len(profiles) != 2 {
		t.Fatalf("len(profiles) = %d, want 2", len(profiles))
	}
	if profiles[0].Name != "Region A Base" {
		t.Fatalf("profiles[0].Name = %q", profiles[0].Name)
	}
	if profiles[1].Name != "Work Base" {
		t.Fatalf("profiles[1].Name = %q", profiles[1].Name)
	}
}

func TestParseAuthenticateOutput(t *testing.T) {
	output := "COOKIE='abc'\nHOST='vpn-gw2.corp.example'\nCONNECT_URL='https://vpn-gw2.corp.example/outside'\n"
	result, err := parseAuthenticateOutput(output)
	if err != nil {
		t.Fatalf("parseAuthenticateOutput() error = %v", err)
	}
	if result.Cookie != "abc" {
		t.Fatalf("Cookie = %q", result.Cookie)
	}
	if result.Host != "vpn-gw2.corp.example" {
		t.Fatalf("Host = %q", result.Host)
	}
}

func TestDestToCIDR(t *testing.T) {
	if got := destToCIDR("198.51.100"); got != "198.51.100.0/24" {
		t.Fatalf("destToCIDR = %q", got)
	}
	if got := destToCIDR("198.51.100.128"); got != "198.51.100.128/32" {
		t.Fatalf("destToCIDR = %q", got)
	}
}
