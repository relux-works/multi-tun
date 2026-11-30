package openconnect

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
)

func TestWritePreStopSnapshotIncludesStatusFields(t *testing.T) {
	var buf bytes.Buffer

	writePreStopSnapshot(&buf, CurrentSession{
		ID:        "20260327T143405Z",
		Mode:      ConnectModeSplitInclude,
		Server:    "vpn-gw2.corp.example/outside",
		Interface: "utun8",
	}, stopSnapshot{
		VPNBinary:  "/opt/cisco/anyconnect/bin/vpn",
		CiscoState: StateDisconnected,
		Info: &ConnectionInfo{
			State:      StateConnected,
			ServerAddr: "198.51.100.241",
			ClientAddr: "172.18.194.4",
			TunnelMode: "Split Include",
			Duration:   "00:57",
		},
		Runtime: &RuntimeStatus{
			PID:       22497,
			Interface: "utun8",
			Uptime:    "00:57",
		},
		Routes:     []string{"10.23.16.4/32", "10.23.0.23/32"},
		ScutilDNS:  "DNS configuration\nresolver #1",
		RouteTable: "Routing tables\nInternet:",
	})

	got := buf.String()
	for _, needle := range []string{
		"=== pre-stop snapshot ===",
		"pre_stop_session_id: 20260327T143405Z",
		"pre_stop_session_mode: split-include",
		"pre_stop_session_server: vpn-gw2.corp.example/outside",
		"pre_stop_vpn_binary: /opt/cisco/anyconnect/bin/vpn",
		"pre_stop_cisco_state: disconnected",
		"pre_stop_state: connected",
		"pre_stop_server_addr: 198.51.100.241",
		"pre_stop_client_addr: 172.18.194.4",
		"pre_stop_tunnel_mode: Split Include",
		"pre_stop_openconnect_pid: 22497",
		"pre_stop_openconnect_interface: utun8",
		"pre_stop_live_routes: 10.23.16.4/32, 10.23.0.23/32",
		"pre_stop_scutil_dns_begin",
		"DNS configuration",
		"pre_stop_route_table_begin",
		"Routing tables",
		"=== end pre-stop snapshot ===",
	} {
		if !strings.Contains(got, needle) {
			t.Fatalf("snapshot missing %q:\n%s", needle, got)
		}
	}

	if !strings.Contains(got, "captured_at: ") {
		t.Fatalf("snapshot missing captured_at:\n%s", got)
	}
	if _, err := time.Parse(time.RFC3339, extractLineValue(got, "captured_at: ")); err != nil {
		t.Fatalf("captured_at is not RFC3339: %v\n%s", err, got)
	}
}

func extractLineValue(body string, prefix string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// A matching live OpenConnect identity exposes the expanded overlay DNS domains and routes.
func TestActiveOverlayDNSReturnsExpandedDomainsForLiveSession(t *testing.T) {
	withIdentitySeams(t, "openconnect", time.Now(), nil)
	cacheDir := t.TempDir()
	current := CurrentSession{
		ID:             "20260328T194252Z",
		PID:            os.Getpid(),
		Mode:           ConnectModeSplitInclude,
		Server:         "vpn-gw2.corp.example/outside",
		VPNDomains:     []string{"corp.example", "bypass.corp.example"},
		BypassSuffixes: []string{"bypass.corp.example"},
		VPNNameservers: []string{"10.23.16.4", "10.23.0.23"},
	}
	if err := SaveCurrent(cacheDir, current); err != nil {
		t.Fatalf("SaveCurrent() error = %v", err)
	}

	overlay, err := ActiveOverlayDNS(cacheDir)
	if err != nil {
		t.Fatalf("ActiveOverlayDNS() error = %v", err)
	}
	if overlay == nil {
		t.Fatal("ActiveOverlayDNS() = nil, want overlay data")
	}
	for _, domain := range []string{"corp.example", "inside.corp.example", "region.corp.example", "branch.example"} {
		if !containsString(overlay.Domains, domain) {
			t.Fatalf("overlay.Domains = %#v, want %q", overlay.Domains, domain)
		}
	}
	if containsString(overlay.Domains, "bypass.corp.example") {
		t.Fatalf("overlay.Domains = %#v, want bypass.corp.example excluded by bypass", overlay.Domains)
	}
	if !containsString(overlay.Nameservers, "10.23.16.4") || !containsString(overlay.Nameservers, "10.23.0.23") {
		t.Fatalf("overlay.Nameservers = %#v, want Corp nameservers", overlay.Nameservers)
	}
	if !containsString(overlay.RouteExcludes, "10.23.16.4/32") || !containsString(overlay.RouteExcludes, "10.23.0.23/32") {
		t.Fatalf("overlay.RouteExcludes = %#v, want Corp DNS host routes", overlay.RouteExcludes)
	}
}

func TestConnectConvergenceExpectationsForSplitIncludeSession(t *testing.T) {
	expect := connectConvergenceExpectationsForSession(CurrentSession{
		Mode:           ConnectModeSplitInclude,
		Server:         "vpn-gw2.corp.example/outside",
		IncludeRoutes:  []string{"10.0.0.0/8"},
		VPNDomains:     []string{"corp.example"},
		VPNNameservers: []string{"10.23.16.4", "10.23.0.23"},
	})
	if !expect.RouteOverrides || !expect.DNSShim {
		t.Fatalf("expect = %#v, want route and dns readiness checks enabled", expect)
	}
	if expect.ProbeSync {
		t.Fatalf("expect.ProbeSync = true, want false because probe warmup is no longer a hard connect gate: %#v", expect)
	}
}

func TestReadConnectConvergenceStateUsesConnectEventNotPreInit(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "openconnect.log")
	logBody := strings.Join([]string{
		"vpnc_wrapper_reason: pre-init",
		"vpnc_wrapper_base_exit: 0",
		"vpnc_wrapper_reason: connect",
		"vpnc_wrapper_route_override: begin utun9",
		"vpnc_wrapper_dns_shim: apply split-include",
		"vpnc_wrapper_probe_route_sync_begin: apply gitlab.services.corp.example utun9",
		"vpnc_wrapper_probe_route_sync: apply gitlab.services.corp.example 203.0.113.27 -> utun9",
		"vpnc_wrapper_probe_route_sync_end: apply gitlab.services.corp.example utun9",
		"vpnc_wrapper_base_exit: 0",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(logBody), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	state, err := readConnectConvergenceState(logPath)
	if err != nil {
		t.Fatalf("readConnectConvergenceState() error = %v", err)
	}
	if !state.ConnectEventSeen || !state.ConnectExitSeen {
		t.Fatalf("state = %#v, want connect event and exit", state)
	}
	if !state.RouteOverrideSeen || !state.DNSShimSeen || !state.ProbeSyncSeen || !state.ProbeSyncSuccess {
		t.Fatalf("state = %#v, want route override, dns shim, and probe sync markers", state)
	}
	ready, err := state.ready(connectConvergenceExpectations{
		RouteOverrides: true,
		DNSShim:        true,
	})
	if err != nil {
		t.Fatalf("state.ready() error = %v", err)
	}
	if !ready {
		t.Fatalf("state.ready() = false, want true for converged connect event: %#v", state)
	}
}

func TestReadConnectConvergenceStateIgnoresPendingProbeSyncForConnectReadiness(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "openconnect.log")
	logBody := strings.Join([]string{
		"vpnc_wrapper_reason: connect",
		"vpnc_wrapper_route_override: begin utun9",
		"vpnc_wrapper_dns_shim: apply split-include",
		"vpnc_wrapper_probe_route_sync_begin: apply gitlab.services.corp.example utun9",
		"vpnc_wrapper_base_exit: 0",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(logBody), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	state, err := readConnectConvergenceState(logPath)
	if err != nil {
		t.Fatalf("readConnectConvergenceState() error = %v", err)
	}
	ready, err := state.ready(connectConvergenceExpectations{
		RouteOverrides: true,
		DNSShim:        true,
	})
	if err != nil {
		t.Fatalf("state.ready() error = %v", err)
	}
	if !ready {
		t.Fatalf("state.ready() = false, want true because pending probe sync no longer blocks connect readiness: %#v", state)
	}
}

func TestReadConnectConvergenceStateStaysNotReadyAfterProbeResolveFailure(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "openconnect.log")
	logBody := strings.Join([]string{
		"vpnc_wrapper_reason: connect",
		"vpnc_wrapper_route_override: begin utun9",
		"vpnc_wrapper_dns_shim: apply split-include",
		"vpnc_wrapper_probe_route_sync_begin: apply gitlab.services.corp.example utun9",
		"vpnc_wrapper_probe_route_sync_resolve_failed: apply gitlab.services.corp.example",
		"vpnc_wrapper_probe_route_sync_end: apply gitlab.services.corp.example utun9",
		"vpnc_wrapper_base_exit: 0",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(logBody), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	state, err := readConnectConvergenceState(logPath)
	if err != nil {
		t.Fatalf("readConnectConvergenceState() error = %v", err)
	}
	ready, err := state.ready(connectConvergenceExpectations{
		RouteOverrides: true,
		DNSShim:        true,
	})
	if err != nil {
		t.Fatalf("state.ready() error = %v", err)
	}
	if !ready {
		t.Fatalf("state.ready() = false, want true because unresolved probe sync no longer blocks connect convergence: %#v", state)
	}
}

func TestProbeRouteWarmupReadyTracksApplySuccessPerHost(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "openconnect.log")
	logBody := strings.Join([]string{
		"vpnc_wrapper_probe_route_sync_begin: apply gitlab.services.corp.example utun9",
		"vpnc_wrapper_probe_route_sync_retry: apply gitlab.services.corp.example remaining=5",
		"vpnc_wrapper_probe_route_sync: apply gitlab.services.corp.example 203.0.113.27 -> utun9",
		"vpnc_wrapper_probe_route_sync_end: apply gitlab.services.corp.example utun9",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(logBody), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	ready, err := probeRouteWarmupReady(logPath, []string{"gitlab.services.corp.example"})
	if err != nil {
		t.Fatalf("probeRouteWarmupReady() error = %v", err)
	}
	if !ready {
		t.Fatalf("probeRouteWarmupReady() = false, want true")
	}
}

func TestStopCleansOrphanedResolverStateWithoutCurrentSession(t *testing.T) {
	cacheDir := t.TempDir()
	if err := SaveCurrent(cacheDir, CurrentSession{}); err != nil {
		t.Fatalf("SaveCurrent() error = %v", err)
	}

	prevCleanup := cleanupOrphanedResolverStateOpenConnect
	cleanupOrphanedResolverStateOpenConnect = func(cacheDir string) (bool, error) {
		return true, nil
	}
	t.Cleanup(func() {
		cleanupOrphanedResolverStateOpenConnect = prevCleanup
	})

	current, state, err := Stop(cacheDir, time.Second)
	if err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if state != "cleaned_orphaned" {
		t.Fatalf("state = %q, want cleaned_orphaned", state)
	}
	if current.PID != 0 {
		t.Fatalf("current.PID = %d, want 0", current.PID)
	}
}

func TestOrphanedResolverArtifactsPresentDetectsManagedResolversByMarker(t *testing.T) {
	// Proves a historical domain with a first-line DNS shim marker is detected while unrelated names are ignored.
	cacheDir := t.TempDir()
	session := CurrentSession{
		ID:             "20260413T102417Z",
		Server:         "vpn3.example.com/outside",
		Mode:           ConnectModeSplitInclude,
		VPNDomains:     []string{"example.com", "corp-a-it.example"},
		BypassSuffixes: []string{"vpn3.example.com", "obs.example.com"},
		VPNNameservers: []string{"10.73.16.4", "10.73.0.23"},
	}
	if err := os.MkdirAll(SessionsDir(cacheDir), 0o755); err != nil {
		t.Fatalf("MkdirAll(SessionsDir) error = %v", err)
	}
	if err := SaveMetadata(CurrentSession{
		ID:             session.ID,
		MetadataPath:   filepath.Join(SessionsDir(cacheDir), metadataFilePrefix+session.ID+".json"),
		Server:         session.Server,
		Mode:           session.Mode,
		VPNDomains:     session.VPNDomains,
		BypassSuffixes: session.BypassSuffixes,
		VPNNameservers: session.VPNNameservers,
	}); err != nil {
		t.Fatalf("SaveMetadata() error = %v", err)
	}

	resolverDir := t.TempDir()
	prevResolverDir := resolverDirOpenConnect
	resolverDirOpenConnect = resolverDir
	t.Cleanup(func() {
		resolverDirOpenConnect = prevResolverDir
	})

	if err := os.WriteFile(filepath.Join(resolverDir, "example.com"), []byte("# Added by openconnect-tun DNS shim\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(example.com) error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(resolverDir, "search.tailscale"), []byte("# Added by tailscaled\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(search.tailscale) error = %v", err)
	}

	if !orphanedResolverArtifactsPresent(cacheDir) {
		t.Fatal("orphanedResolverArtifactsPresent() = false, want true")
	}
}

func TestCleanupOrphanedResolverStateUsesTypedHelperAction(t *testing.T) {
	// This proves a reachable vpn-core handles resolver cleanup without invoking the legacy shell/sudo lane.
	cacheDir := t.TempDir()
	if err := os.MkdirAll(SessionsDir(cacheDir), 0o755); err != nil {
		t.Fatal(err)
	}
	metadata := CurrentSession{
		ID: "fixture", MetadataPath: filepath.Join(SessionsDir(cacheDir), metadataFilePrefix+"fixture.json"),
		Server: "vpn.example.test/outside", Mode: ConnectModeSplitInclude,
		VPNDomains: []string{"example.test"}, VPNNameservers: []string{"192.0.2.53"},
	}
	if err := SaveMetadata(metadata); err != nil {
		t.Fatal(err)
	}
	resolverDir := t.TempDir()
	resolverPath := filepath.Join(resolverDir, "example.test")
	if err := os.WriteFile(resolverPath, []byte("# Added by openconnect-tun DNS shim\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	previousResolver := resolverDirOpenConnect
	previousAvailable := vpnCoreAvailableOpenConnect
	previousCleanup := vpnCoreCleanupResolversOpenConnect
	previousPathStat := pathStat
	previousExec := execCommandOpenConnect
	resolverDirOpenConnect = resolverDir
	vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return true }
	called := false
	vpnCoreCleanupResolversOpenConnect = func(vpncore.ServiceConfig) error {
		called = true
		return os.Remove(resolverPath)
	}
	pathStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	execCommandOpenConnect = func(string, ...string) *exec.Cmd { t.Fatal("legacy command lane was invoked"); return nil }
	t.Cleanup(func() {
		resolverDirOpenConnect = previousResolver
		vpnCoreAvailableOpenConnect = previousAvailable
		vpnCoreCleanupResolversOpenConnect = previousCleanup
		pathStat = previousPathStat
		execCommandOpenConnect = previousExec
	})

	cleaned, err := cleanupOrphanedResolverState(cacheDir)
	if err != nil || !cleaned || !called {
		t.Fatalf("cleaned=%t called=%t err=%v", cleaned, called, err)
	}
}

func TestStopClearsStartingSessionAndCleansOrphanedResolverState(t *testing.T) {
	cacheDir := t.TempDir()
	if err := SaveCurrent(cacheDir, CurrentSession{ID: "20260402T111926Z"}); err != nil {
		t.Fatalf("SaveCurrent() error = %v", err)
	}

	prevCleanup := cleanupOrphanedResolverStateOpenConnect
	cleanupOrphanedResolverStateOpenConnect = func(cacheDir string) (bool, error) {
		return true, nil
	}
	t.Cleanup(func() {
		cleanupOrphanedResolverStateOpenConnect = prevCleanup
	})

	current, state, err := Stop(cacheDir, time.Second)
	if err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if state != "cleared_starting_cleaned" {
		t.Fatalf("state = %q, want cleared_starting_cleaned", state)
	}
	if current.ID != "20260402T111926Z" {
		t.Fatalf("current.ID = %q, want session id preserved", current.ID)
	}
	if _, err := LoadCurrent(cacheDir); !os.IsNotExist(err) {
		t.Fatalf("LoadCurrent() error = %v, want os.ErrNotExist", err)
	}
}
