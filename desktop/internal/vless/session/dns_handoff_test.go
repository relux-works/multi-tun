package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func TestNormalizeDNSServerList(t *testing.T) {
	t.Parallel()

	got := normalizeDNSServerList([]string{"1.1.1.1", "8.8.8.8", "1.1.1.1", "fdfe::1", "not-an-ip"})
	if len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "8.8.8.8" {
		t.Fatalf("normalizeDNSServerList() = %#v, want 1.1.1.1 and 8.8.8.8", got)
	}
}

func TestParseDefaultInterface(t *testing.T) {
	t.Parallel()

	out := `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`

	got, err := parseDefaultInterface(out)
	if err != nil {
		t.Fatalf("parseDefaultInterface() error = %v", err)
	}
	if got != "en0" {
		t.Fatalf("parseDefaultInterface() = %q, want %q", got, "en0")
	}
}

func TestParseNetworkServiceOrder(t *testing.T) {
	t.Parallel()

	out := `An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en7)
`

	got, err := parseNetworkServiceOrder(out, "en0")
	if err != nil {
		t.Fatalf("parseNetworkServiceOrder() error = %v", err)
	}
	if got != "Wi-Fi" {
		t.Fatalf("parseNetworkServiceOrder() = %q, want %q", got, "Wi-Fi")
	}
}

func TestParseDNSServersAutomatic(t *testing.T) {
	t.Parallel()

	got, automatic, err := parseDNSServers("There aren't any DNS Servers set on Wi-Fi.\n", "Wi-Fi")
	if err != nil {
		t.Fatalf("parseDNSServers() error = %v", err)
	}
	if !automatic {
		t.Fatal("parseDNSServers() automatic = false, want true")
	}
	if len(got) != 0 {
		t.Fatalf("parseDNSServers() servers = %#v, want none", got)
	}
}

func TestParseDNSServersExplicit(t *testing.T) {
	t.Parallel()

	got, automatic, err := parseDNSServers("10.23.16.4\n10.23.0.23\n", "Wi-Fi")
	if err != nil {
		t.Fatalf("parseDNSServers() error = %v", err)
	}
	if automatic {
		t.Fatal("parseDNSServers() automatic = true, want false")
	}
	if len(got) != 2 || got[0] != "10.23.16.4" || got[1] != "10.23.0.23" {
		t.Fatalf("parseDNSServers() servers = %#v, want explicit list", got)
	}
}

// Every host operation is replaced, including those the selected path must not use.
// These tests prove the command and restore contract, not macOS resolver selection.
func stubDNSHandoffHost(t *testing.T) {
	t.Helper()
	t.Setenv("VLESS_TUN_ENABLE_DNS_HANDOFF", "")
	prevRoute, prevOrder, prevGet := defaultRouteGetSession, networkServiceOrderSession, networkDNSServersSession
	prevSet, prevScutil := setDNSServersPrivilegedSession, runScutilPrivilegedSession
	prevFlushDNS, prevRestartWebKit := flushMacOSDNSCacheSession, restartWebKitNetworkingSession
	t.Cleanup(func() {
		defaultRouteGetSession, networkServiceOrderSession, networkDNSServersSession = prevRoute, prevOrder, prevGet
		setDNSServersPrivilegedSession, runScutilPrivilegedSession = prevSet, prevScutil
		flushMacOSDNSCacheSession, restartWebKitNetworkingSession = prevFlushDNS, prevRestartWebKit
	})
	flushMacOSDNSCacheSession = func() {
		t.Fatal("unexpected macOS DNS cache flush")
	}
	restartWebKitNetworkingSession = func() {
		t.Fatal("unexpected WebKit networking restart")
	}
	defaultRouteGetSession = func() ([]byte, error) { return []byte("  interface: en0\n"), nil }
	networkServiceOrderSession = func() ([]byte, error) {
		return []byte("(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"), nil
	}
	networkDNSServersSession = func(service string) ([]byte, error) {
		if service != "Wi-Fi" {
			t.Fatalf("DNS read service = %q", service)
		}
		return []byte("There aren't any DNS Servers set on Wi-Fi.\n"), nil
	}
	setDNSServersPrivilegedSession = func(string, string, int, string, []string) error {
		t.Fatal("unexpected networksetup write")
		return errors.New("unexpected networksetup write")
	}
	runScutilPrivilegedSession = func(string, string, int, string) error {
		t.Fatal("unexpected scutil write")
		return errors.New("unexpected scutil write")
	}
}

func dnsHandoffFixture(t *testing.T, overlay bool) (CurrentSession, StartOptions) {
	t.Helper()
	return CurrentSession{ID: "test-dns", LogPath: t.TempDir() + "/session.log", LaunchMode: config.LaunchModeHelper, Mode: config.RenderModeTun},
		StartOptions{Mode: config.RenderModeTun, InterfaceName: "utun233", TunAddresses: []string{"172.19.0.1/30"},
			OverlayDNSActive: overlay, OverlayDNSDomains: []string{"corp.example"}, SystemDNSServers: []string{"1.1.1.1", "8.8.8.8"}}
}

func TestApplyAndRestoreSystemDNSHandoffPrefersNetworkService(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS-specific DNS handoff")
	}
	for _, overlay := range []bool{false, true} {
		for _, explicit := range []bool{false, true} {
			t.Run(fmt.Sprintf("overlay=%t/explicit=%t", overlay, explicit), func(t *testing.T) {
				stubDNSHandoffHost(t)
				var restore []string
				if explicit {
					restore = []string{"9.9.9.9", "8.8.4.4"}
					networkDNSServersSession = func(string) ([]byte, error) { return []byte(strings.Join(restore, "\n")), nil }
				}
				var calls [][]string
				setDNSServersPrivilegedSession = func(mode, logPath string, maxLines int, service string, servers []string) error {
					if mode != config.LaunchModeHelper || service != "Wi-Fi" {
						t.Fatalf("unexpected target: %s %s", mode, service)
					}
					calls = append(calls, append([]string(nil), servers...))
					return nil
				}
				current, options := dnsHandoffFixture(t, overlay)
				if err := applySystemDNSHandoff(&current, options); err != nil {
					t.Fatal(err)
				}
				if current.DNSHandoffMode != dnsHandoffModeFallback || current.DNSHandoffService != "Wi-Fi" || current.DNSHandoffServiceID != "" || current.DNSHandoffRestoreAuto == explicit {
					t.Fatalf("unexpected handoff record: %+v", current)
				}
				if !slices.Equal(current.DNSHandoffRestoreServers, restore) {
					t.Fatalf("restore servers = %v", current.DNSHandoffRestoreServers)
				}
				if err := restoreSystemDNSHandoff(current); err != nil {
					t.Fatal(err)
				}
				if len(calls) != 2 || !slices.Equal(calls[0], options.SystemDNSServers) || !slices.Equal(calls[1], restore) {
					t.Fatalf("DNS apply/restore calls = %v", calls)
				}
			})
		}
	}
}

func TestApplyAndRestoreSystemDNSHandoffFallsBackToScutilWithoutSearchDomains(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS-specific DNS handoff")
	}
	for _, overlay := range []bool{false, true} {
		for _, failure := range []string{"route", "service", "getdns", "setdns"} {
			t.Run(fmt.Sprintf("overlay=%t/failure=%s", overlay, failure), func(t *testing.T) {
				stubDNSHandoffHost(t)
				errUnavailable := errors.New("network service unavailable")
				switch failure {
				case "route":
					defaultRouteGetSession = func() ([]byte, error) { return nil, errUnavailable }
				case "service":
					networkServiceOrderSession = func() ([]byte, error) { return nil, errUnavailable }
				case "getdns":
					networkDNSServersSession = func(string) ([]byte, error) { return nil, errUnavailable }
				case "setdns":
					setDNSServersPrivilegedSession = func(string, string, int, string, []string) error { return errUnavailable }
				}
				var calls []string
				runScutilPrivilegedSession = func(mode, logPath string, maxLines int, input string) error {
					if mode != config.LaunchModeHelper {
						t.Fatalf("mode = %s", mode)
					}
					calls = append(calls, input)
					return nil
				}
				current, options := dnsHandoffFixture(t, overlay)
				if err := applySystemDNSHandoff(&current, options); err != nil {
					t.Fatal(err)
				}
				if current.DNSHandoffMode != dnsHandoffModeScutil || current.DNSHandoffServiceID == "" || current.DNSHandoffService != "" || current.DNSHandoffInterface != "utun233" {
					t.Fatalf("unexpected scoped handoff: %+v", current)
				}
				if !slices.Equal(current.DNSHandoffServers, options.SystemDNSServers) {
					t.Fatalf("servers = %v", current.DNSHandoffServers)
				}
				if len(calls) != 1 {
					t.Fatalf("apply calls = %v", calls)
				}
				for _, want := range []string{"d.add InterfaceName utun233", "d.add ServerAddresses * 1.1.1.1 8.8.8.8", "d.add Addresses * 172.19.0.1", "set State:/Network/Service/" + current.DNSHandoffServiceID + "/DNS", "set State:/Network/Service/" + current.DNSHandoffServiceID + "/IPv4"} {
					if !strings.Contains(calls[0], want) {
						t.Fatalf("missing %q in %s", want, calls[0])
					}
				}
				if err := restoreSystemDNSHandoff(current); err != nil {
					t.Fatal(err)
				}
				if len(calls) != 2 {
					t.Fatalf("restore calls = %v", calls)
				}
				for _, suffix := range []string{"/DNS", "/IPv4"} {
					if !strings.Contains(calls[1], "remove State:/Network/Service/"+current.DNSHandoffServiceID+suffix) {
						t.Fatalf("missing remove %s: %s", suffix, calls[1])
					}
				}
				for _, call := range calls {
					for _, forbidden := range []string{"DomainName", "SearchDomains", "SupplementalMatchDomains", "corp.example"} {
						if strings.Contains(call, forbidden) {
							t.Fatalf("search-domain leakage %q: %s", forbidden, call)
						}
					}
				}
			})
		}
	}
}

func TestSystemDNSHandoffReportsApplyAndRestoreFailures(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS-specific DNS handoff")
	}
	stubDNSHandoffHost(t)
	defaultRouteGetSession = func() ([]byte, error) { return nil, errors.New("route failed") }
	refused := errors.New("scutil refused")
	runScutilPrivilegedSession = func(string, string, int, string) error { return refused }
	current, options := dnsHandoffFixture(t, true)
	if err := applySystemDNSHandoff(&current, options); !errors.Is(err, refused) || !strings.Contains(err.Error(), "route failed") {
		t.Fatalf("apply error = %v", err)
	}
	if current.DNSHandoffMode != "" || len(current.DNSHandoffServers) != 0 {
		t.Fatalf("failed apply recorded success: %+v", current)
	}
	current.DNSHandoffMode, current.DNSHandoffServiceID, current.DNSHandoffServers = dnsHandoffModeScutil, "test-service", []string{"1.1.1.1"}
	if err := restoreSystemDNSHandoff(current); !errors.Is(err, refused) {
		t.Fatalf("scutil restore error = %v", err)
	}
	current.DNSHandoffMode, current.DNSHandoffServiceID, current.DNSHandoffService = dnsHandoffModeFallback, "", "Wi-Fi"
	setDNSServersPrivilegedSession = func(string, string, int, string, []string) error { return refused }
	if err := restoreSystemDNSHandoff(current); !errors.Is(err, refused) {
		t.Fatalf("networksetup restore error = %v", err)
	}
}

func TestShouldApplySystemDNSHandoffDefaultsOnAndRespectsDisableEnv(t *testing.T) {
	t.Setenv("VLESS_TUN_ENABLE_DNS_HANDOFF", "")
	want := runtime.GOOS == "darwin"
	if got := shouldApplySystemDNSHandoff(config.RenderModeTun, StartOptions{OverlayDNSActive: true, SystemDNSServers: []string{"1.1.1.1"}}); got != want {
		t.Fatalf("shouldApplySystemDNSHandoff(overlay) = %v, want %v", got, want)
	}
	if got := shouldApplySystemDNSHandoff(config.RenderModeTun, StartOptions{OverlayDNSActive: false, SystemDNSServers: []string{"1.1.1.1"}}); got != want {
		t.Fatalf("shouldApplySystemDNSHandoff(standalone) = %v, want %v", got, want)
	}
	if shouldApplySystemDNSHandoff(config.RenderModeTun, StartOptions{OverlayDNSActive: false}) {
		t.Fatal("shouldApplySystemDNSHandoff() = true without configured system DNS servers")
	}

	t.Setenv("VLESS_TUN_ENABLE_DNS_HANDOFF", "0")
	if shouldApplySystemDNSHandoff(config.RenderModeTun, StartOptions{OverlayDNSActive: true, SystemDNSServers: []string{"1.1.1.1"}}) {
		t.Fatal("shouldApplySystemDNSHandoff() = true with explicit disable env")
	}
}

func TestSystemDNSHandoffWebKitNetworkingFlush(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS-specific DNS handoff")
	}
	for _, method := range []string{"networksetup", "scutil"} {
		t.Run("enabled/"+method, func(t *testing.T) {
			stubDNSHandoffHost(t)
			var order []string
			if method == "networksetup" {
				setDNSServersPrivilegedSession = func(string, string, int, string, []string) error {
					order = append(order, "dns_handoff")
					return nil
				}
			} else {
				setDNSServersPrivilegedSession = func(string, string, int, string, []string) error {
					return errors.New("networksetup unavailable")
				}
				runScutilPrivilegedSession = func(string, string, int, string) error {
					order = append(order, "dns_handoff")
					return nil
				}
			}
			flushMacOSDNSCacheSession = func() {
				order = append(order, "flush_dns_cache")
			}
			restartWebKitNetworkingSession = func() {
				order = append(order, "restart_webkit")
			}
			current, options := dnsHandoffFixture(t, false)
			options.FlushWebKitNetworking = true
			if err := applySystemDNSHandoff(&current, options); err != nil {
				t.Fatalf("applySystemDNSHandoff() error = %v", err)
			}
			if !slices.Equal(order, []string{"dns_handoff", "flush_dns_cache", "restart_webkit"}) {
				t.Fatalf("execution order = %v, want [dns_handoff flush_dns_cache restart_webkit]", order)
			}
			logBytes, err := os.ReadFile(current.LogPath)
			if err != nil {
				t.Fatalf("read session log: %v", err)
			}
			logText := string(logBytes)
			idxHandoff := strings.Index(logText, "dns_handoff_apply_ok")
			idxFlush := strings.Index(logText, "[info] webkit_networking_flush_ok")
			if idxHandoff < 0 || idxFlush < 0 || idxFlush <= idxHandoff {
				t.Fatalf("expected [info] webkit_networking_flush_ok after dns_handoff_apply_ok in log:\n%s", logText)
			}
		})
	}

	t.Run("disabled_does_not_flush", func(t *testing.T) {
		stubDNSHandoffHost(t)
		setDNSServersPrivilegedSession = func(string, string, int, string, []string) error { return nil }
		// stubDNSHandoffHost fails the test if flushMacOSDNSCacheSession or restartWebKitNetworkingSession is called.
		current, options := dnsHandoffFixture(t, false)
		options.FlushWebKitNetworking = false
		if err := applySystemDNSHandoff(&current, options); err != nil {
			t.Fatalf("applySystemDNSHandoff() error = %v", err)
		}
		logBytes, err := os.ReadFile(current.LogPath)
		if err != nil {
			t.Fatalf("read session log: %v", err)
		}
		if strings.Contains(string(logBytes), "webkit_networking_flush_ok") {
			t.Fatalf("unexpected webkit_networking_flush_ok when disabled:\n%s", string(logBytes))
		}
	})
}

func TestHealSystemDNSHandoff(t *testing.T) {
	stubHealEnv := func(t *testing.T) {
		t.Helper()
		stubDNSHandoffHost(t)
		prevGOOS, prevPause := dnsHandoffGOOS, dnsHandoffCyclePauseSession
		dnsHandoffGOOS = "darwin"
		dnsHandoffCyclePauseSession = 0
		t.Cleanup(func() {
			dnsHandoffGOOS = prevGOOS
			dnsHandoffCyclePauseSession = prevPause
		})
	}

	t.Run("networksetup_drift_reapplies_directly", func(t *testing.T) {
		stubHealEnv(t)
		networkDNSServersSession = func(service string) ([]byte, error) {
			return []byte("There aren't any DNS Servers set on Wi-Fi.\n"), nil
		}
		var calls [][]string
		setDNSServersPrivilegedSession = func(launchMode, logPath string, maxLines int, service string, servers []string) error {
			if maxLines != 0 {
				t.Fatalf("expected maxLines=0 to protect live log inode, got %d", maxLines)
			}
			calls = append(calls, append([]string(nil), servers...))
			return nil
		}
		flushed := 0
		flushMacOSDNSCacheSession = func() { flushed++ }

		cur, _ := dnsHandoffFixture(t, false)
		cur.DNSHandoffMode = dnsHandoffModeFallback
		cur.DNSHandoffService = "Wi-Fi"
		cur.DNSHandoffServers = []string{"8.8.4.4"}

		res, err := HealSystemDNSHandoff(context.Background(), cur, nil)
		if err != nil {
			t.Fatalf("HealSystemDNSHandoff() error = %v", err)
		}
		if !res.Applied || res.Method != "networksetup_reapply" || res.Bounce != "" || flushed != 1 {
			t.Fatalf("unexpected heal result: %+v flushed=%d", res, flushed)
		}
		if len(calls) != 1 || !slices.Equal(calls[0], []string{"8.8.4.4"}) {
			t.Fatalf("setDNS calls = %v, want [[8.8.4.4]]", calls)
		}
	})

	t.Run("networksetup_wedged_cycles_non_excluded_bounce_and_restores", func(t *testing.T) {
		stubHealEnv(t)
		networkDNSServersSession = func(service string) ([]byte, error) {
			return []byte("8.8.4.4\n"), nil
		}
		var calls [][]string
		setDNSServersPrivilegedSession = func(launchMode, logPath string, maxLines int, service string, servers []string) error {
			calls = append(calls, append([]string(nil), servers...))
			return nil
		}
		flushed := 0
		flushMacOSDNSCacheSession = func() { flushed++ }

		cur, _ := dnsHandoffFixture(t, false)
		cur.DNSHandoffMode = dnsHandoffModeFallback
		cur.DNSHandoffService = "Wi-Fi"
		cur.DNSHandoffServers = []string{"8.8.4.4"}

		// Exclude 8.8.8.8/32 so bounce skips 8.8.8.8 and picks 1.1.1.1 (zero DNS leak!).
		res, err := HealSystemDNSHandoff(context.Background(), cur, []string{"8.8.8.8/32"})
		if err != nil {
			t.Fatalf("HealSystemDNSHandoff() error = %v", err)
		}
		if !res.Applied || res.Method != "networksetup_cycle" || res.Bounce != "1.1.1.1" || flushed != 1 {
			t.Fatalf("unexpected heal result: %+v flushed=%d", res, flushed)
		}
		if len(calls) != 2 || !slices.Equal(calls[0], []string{"1.1.1.1"}) || !slices.Equal(calls[1], []string{"8.8.4.4"}) {
			t.Fatalf("setDNS calls = %v, want [[1.1.1.1] [8.8.4.4]]", calls)
		}
		logBytes, err := os.ReadFile(cur.LogPath)
		if err != nil || !strings.Contains(string(logBytes), "dns_self_heal_ok method=networksetup_cycle") {
			t.Fatalf("expected dns_self_heal_ok in session log, err=%v log=%s", err, string(logBytes))
		}
	})

	t.Run("networksetup_cycle_restores_even_on_context_cancel", func(t *testing.T) {
		stubHealEnv(t)
		dnsHandoffCyclePauseSession = 5 * time.Millisecond
		networkDNSServersSession = func(service string) ([]byte, error) {
			return []byte("8.8.4.4\n"), nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		var calls [][]string
		setDNSServersPrivilegedSession = func(launchMode, logPath string, maxLines int, service string, servers []string) error {
			calls = append(calls, append([]string(nil), servers...))
			if len(calls) == 1 {
				cancel()
			}
			return nil
		}
		flushMacOSDNSCacheSession = func() {}

		cur, _ := dnsHandoffFixture(t, false)
		cur.DNSHandoffMode = dnsHandoffModeFallback
		cur.DNSHandoffService = "Wi-Fi"
		cur.DNSHandoffServers = []string{"8.8.4.4"}

		res, err := HealSystemDNSHandoff(ctx, cur, nil)
		if err != nil {
			t.Fatalf("HealSystemDNSHandoff() error = %v", err)
		}
		if !res.Applied || len(calls) != 2 || !slices.Equal(calls[1], []string{"8.8.4.4"}) {
			t.Fatalf("must unconditionally restore target servers after bounce; res=%+v calls=%v", res, calls)
		}
	})

	t.Run("scutil_cycle_bounces_and_restores", func(t *testing.T) {
		stubHealEnv(t)
		var scutilInputs []string
		runScutilPrivilegedSession = func(launchMode, logPath string, maxLines int, stdinData string) error {
			scutilInputs = append(scutilInputs, stdinData)
			return nil
		}
		flushed := 0
		flushMacOSDNSCacheSession = func() { flushed++ }

		cur, _ := dnsHandoffFixture(t, false)
		cur.DNSHandoffMode = dnsHandoffModeScutil
		cur.DNSHandoffServiceID = "TEST-SERVICE-ID"
		cur.DNSHandoffInterface = "utun233"
		cur.DNSHandoffServers = []string{"8.8.4.4"}

		res, err := HealSystemDNSHandoff(context.Background(), cur, nil)
		if err != nil {
			t.Fatalf("HealSystemDNSHandoff() scutil error = %v", err)
		}
		if !res.Applied || res.Method != "scutil_cycle" || res.Bounce != "8.8.8.8" || flushed != 1 {
			t.Fatalf("unexpected scutil heal result: %+v flushed=%d", res, flushed)
		}
		if len(scutilInputs) != 2 || !strings.Contains(scutilInputs[0], "ServerAddresses * 8.8.8.8") || !strings.Contains(scutilInputs[1], "ServerAddresses * 8.8.4.4") {
			t.Fatalf("unexpected scutil inputs: %#v", scutilInputs)
		}
	})
}
