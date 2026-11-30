package diag

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"unicode"
)

const sampleSysExtOutput = `6 extension(s)
--- com.apple.system_extension.driver_extension
enabled	active	teamID	bundleID (version)	name	[state]
*	*	AAAA111111	com.example.usb.driver (1.0/1)	Example Driver	[activated enabled]
--- com.apple.system_extension.network_extension (Go to System Settings)
enabled	active	teamID	bundleID (version)	name	[state]
		TC3Q7MAJXF	com.adguard.mac.adguard.network-extension (2.18.0/2089)	AdGuard Network Extension	[terminated waiting to uninstall on reboot]
*	*	DE8Y96K9QP	com.cisco.anyconnect.macos.acsockext (4.10.08029/4.10.08029)	Cisco AnyConnect Socket Filter Extension	[activated enabled]
*	*	W5364U7YZB	io.tailscale.ipn.macsys.network-extension (1.96.2/101.96.2)	Tailscale Network Extension	[activated enabled]
*	*	TC3Q7MAJXF	com.adguard.mac.adguard.network-extension (2.20.3/2633)	AdGuard Network Extension	[activated enabled]
*	*	BBBB222222	com.example.wireguard.PacketTunnel (1.2/12)	Example WireGuard	[activated enabled]
*	*	CCCC333333	com.example.netfilter.extension (0.2/2)	Example NetFilter	[activated enabled]
`

const sampleAdGuardPlistXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>FilteringEnabled</key>
	<true/>
	<key>NetworkServiceType</key>
	<integer>0</integer>
	<key>StealthEnabled</key>
	<true/>
	<key>StealthStripUrl</key>
	<true/>
	<key>DnsProxyCustomProviders</key>
	<data>AQIDBAUGBwgJCgsMDQ4PEA==</data>
	<key>NetworkExtensionInstallDate</key>
	<date>2026-04-02T09:03:32Z</date>
	<key>SecretLicenseKey</key>
	<string>SUPER-SECRET-LICENSE-DO-NOT-READ</string>
	<key>DnsProxyActiveProtocols</key>
	<dict>
		<key>10001</key>
		<integer>2</integer>
		<key>10005</key>
		<integer>2</integer>
	</dict>
	<key>FilteringProcessesV2Old</key>
	<array>
		<dict>
			<key>bundleId</key>
			<string>com.apple.Safari</string>
			<key>enabled</key>
			<true/>
			<key>filteringBundleIds</key>
			<array>
				<string>com.apple.Safari</string>
			</array>
			<key>filteringProcessNames</key>
			<array>
				<string>com.apple.WebKit.Networking</string>
			</array>
			<key>privateBlob</key>
			<data>Zm9v</data>
		</dict>
		<dict>
			<key>bundleId</key>
			<string>net.librewolf.librewolf</string>
			<key>enabled</key>
			<false/>
			<key>filteringProcessNames</key>
			<array>
				<string>sing-box</string>
			</array>
		</dict>
	</array>
</dict>
</plist>
`

func TestParseSystemExtensionsList(t *testing.T) {
	exts := ParseSystemExtensionsList(sampleSysExtOutput)
	if len(exts) != 6 {
		t.Fatalf("expected 6 network_extension entries (ignoring driver_extension), got %d: %+v", len(exts), exts)
	}
	activeCount := 0
	kinds := map[string]int{}
	for _, ext := range exts {
		if ext.Active && ext.Enabled {
			activeCount++
		}
		kinds[ext.Kind]++
		if ext.BundleID == "com.example.usb.driver" {
			t.Fatal("driver_extension leaked into network extensions")
		}
	}
	if activeCount != 5 {
		t.Fatalf("expected 5 active extensions, got %d", activeCount)
	}
	if kinds["adguard"] != 2 || kinds["cisco"] != 1 || kinds["tailscale"] != 1 || kinds["vpn"] != 1 || kinds["netfilter"] != 1 {
		t.Fatalf("unexpected extension kinds: %+v", kinds)
	}
	// Active entries must sort before inactive entries.
	if exts[len(exts)-1].Active {
		t.Fatalf("expected inactive terminated entry last, got %+v", exts[len(exts)-1])
	}
}

func TestParseScutilProxy(t *testing.T) {
	raw := `<dictionary> {
  HTTPEnable : 0
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://alice:secret@pac.corp.example.test/proxy.pac?token=abc#frag
}`
	enabled, u := ParseScutilProxy(raw)
	if !enabled {
		t.Fatal("expected PAC enabled")
	}
	if u != "http://pac.corp.example.test/proxy.pac" {
		t.Fatalf("expected sanitized PAC URL, got %q", u)
	}
	if strings.Contains(u, "secret") || strings.Contains(u, "token") || strings.Contains(u, "frag") {
		t.Fatalf("PAC URL leaked credentials/query/fragment: %q", u)
	}

	disabledRaw := `<dictionary> {
  ProxyAutoConfigEnable : 0
  ProxyAutoConfigURLString : http://pac.corp.example.test/proxy.pac
}`
	enabled, u = ParseScutilProxy(disabledRaw)
	if enabled || u != "" {
		t.Fatalf("expected disabled PAC with empty URL, got enabled=%t url=%q", enabled, u)
	}

	// Top-level PAC enabled must not be clobbered by nested __SCOPED__ ProxyAutoConfigEnable : 0.
	scopedRaw := `<dictionary> {
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : https://pac.corp.example.test/top.pac?tok=secret
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      ProxyAutoConfigEnable : 0
    }
  }
}`
	enabled, u = ParseScutilProxy(scopedRaw)
	if !enabled || u != "https://pac.corp.example.test/top.pac" {
		t.Fatalf("nested __SCOPED__ clobbered top-level PAC: enabled=%t url=%q", enabled, u)
	}

	// Non-HTTP(S) / malformed PAC URLs must be strictly redacted, never echoed raw.
	for _, bad := range []string{
		"file:///Users/private/proxy.pac?token=secret",
		"data:text/javascript,alert('secret')",
		"pac.example.test/proxy.pac?token=secret",
		"http://user:pass@bad host:99999/proxy.pac?token=secret",
	} {
		en, redacted := ParseScutilProxy("ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : " + bad + "\n")
		if !en || redacted != "(redacted)" || strings.Contains(redacted, "secret") || strings.Contains(redacted, "private") {
			t.Fatalf("bad PAC URL not redacted (%q): enabled=%t got=%q", bad, en, redacted)
		}
	}
}

func TestParseAdGuardPreferencesXML(t *testing.T) {
	snap, err := ParseAdGuardPreferencesXML([]byte(sampleAdGuardPlistXML))
	if err != nil {
		t.Fatalf("ParseAdGuardPreferencesXML failed: %v", err)
	}
	if !snap.Present || !snap.FilteringEnabled || snap.NetworkServiceType != 0 || !snap.StealthEnabled || !snap.StealthStripURL {
		t.Fatalf("unexpected prefs flags: %+v", snap)
	}
	if snap.DNSFilteringEnabled != nil {
		t.Fatalf("expected nil DnsFilteringEnabled when absent, got %v", *snap.DNSFilteringEnabled)
	}
	if len(snap.DNSProxyActiveProtocols) != 2 || snap.DNSProxyActiveProtocols["10001"] != 2 {
		t.Fatalf("unexpected DNSProxyActiveProtocols: %+v", snap.DNSProxyActiveProtocols)
	}
	if len(snap.FilteredApps) != 2 {
		t.Fatalf("expected 2 filtered apps, got %d: %+v", len(snap.FilteredApps), snap.FilteredApps)
	}
	if !snap.FilteredApps[0].Enabled || snap.FilteredApps[0].BundleIDs[0] != "com.apple.Safari" {
		t.Fatalf("unexpected first filtered app: %+v", snap.FilteredApps[0])
	}
	if snap.FilteredApps[1].Enabled {
		t.Fatalf("expected second filtered app disabled: %+v", snap.FilteredApps[1])
	}
	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "SUPER-SECRET-LICENSE") {
		t.Fatalf("non-allowlisted secret key leaked into snapshot: %s", encoded)
	}

	if _, err := ParseAdGuardPreferencesXML(nil); err == nil {
		t.Fatal("expected error for empty XML")
	}
	if _, err := ParseAdGuardPreferencesXML([]byte(`<plist><string>not-a-dict</string></plist>`)); err == nil {
		t.Fatal("expected error when root dict missing")
	}
	if _, err := ParseAdGuardPreferencesXML([]byte(`<plist><array><dict><key>FilteringEnabled</key><true/></dict></array></plist>`)); err == nil {
		t.Fatal("expected error when <dict> is nested inside <array> instead of root <plist>")
	}
	weirdXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>DnsProxyEnabled</key><string>not-a-bool</string>
  <key>DnsFilteringEnabled</key><data>Zm9v</data>
  <key>NetworkServiceType</key><integer>bad</integer>
  <key>DnsProxyActiveProtocols</key><dict><key>10001</key><integer>notanint</integer></dict>
</dict></plist>`
	weirdSnap, err := ParseAdGuardPreferencesXML([]byte(weirdXML))
	if err != nil {
		t.Fatalf("unexpected error on weird plist tags: %v", err)
	}
	if weirdSnap.DNSFilteringEnabled != nil {
		t.Fatalf("unexpected non-nil DnsFilteringEnabled on non-bool tag: %v", *weirdSnap.DNSFilteringEnabled)
	}
	if len(weirdSnap.DNSProxyActiveProtocols) != 0 {
		t.Fatalf("invalid int inserted into DNSProxyActiveProtocols: %+v", weirdSnap.DNSProxyActiveProtocols)
	}

	// Real AdGuard 2.20+ uses DnsProxyEnabled; ensure both false and true are parsed
	// and take precedence over legacy DnsFilteringEnabled.
	xmlWithProxyOff := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>FilteringEnabled</key><true/>
  <key>DnsProxyEnabled</key><false/>
  <key>DnsFilteringEnabled</key><true/>
</dict></plist>`
	offSnap, err := ParseAdGuardPreferencesXML([]byte(xmlWithProxyOff))
	if err != nil {
		t.Fatalf("ParseAdGuardPreferencesXML(DnsProxyEnabled=false) failed: %v", err)
	}
	if offSnap.DNSFilteringEnabled == nil || *offSnap.DNSFilteringEnabled {
		t.Fatalf("expected DnsProxyEnabled=false to win, got %+v", offSnap.DNSFilteringEnabled)
	}

	xmlWithProxyOn := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>FilteringEnabled</key><true/>
  <key>DnsProxyEnabled</key><true/>
</dict></plist>`
	onSnap, err := ParseAdGuardPreferencesXML([]byte(xmlWithProxyOn))
	if err != nil {
		t.Fatalf("ParseAdGuardPreferencesXML(DnsProxyEnabled=true) failed: %v", err)
	}
	if onSnap.DNSFilteringEnabled == nil || !*onSnap.DNSFilteringEnabled {
		t.Fatalf("expected DnsProxyEnabled=true parsed, got %+v", onSnap.DNSFilteringEnabled)
	}
}

func TestParseAdGuardPreferencesJSON(t *testing.T) {
	raw := []byte(`{
		"FilteringEnabled": true,
		"NetworkServiceType": 1,
		"DnsFilteringEnabled": false,
		"SecretToken": "NEVER-READ",
		"FilteringProcesses": [
			{"bundleId": "works.relux.vpn-core", "enabled": true, "filteringProcessNames": ["sing-box"]}
		]
	}`)
	snap, err := ParseAdGuardPreferencesJSON(raw)
	if err != nil {
		t.Fatalf("ParseAdGuardPreferencesJSON failed: %v", err)
	}
	if !snap.Present || snap.NetworkServiceType != 1 || snap.DNSFilteringEnabled == nil || *snap.DNSFilteringEnabled {
		t.Fatalf("unexpected JSON prefs: %+v", snap)
	}
	if len(snap.FilteredApps) != 1 || snap.FilteredApps[0].BundleIDs[0] != "works.relux.vpn-core" {
		t.Fatalf("expected bundleId captured: %+v", snap.FilteredApps)
	}
	if _, err := ParseAdGuardPreferencesJSON([]byte("{")); err == nil {
		t.Fatal("expected error on invalid JSON")
	}
}

func TestDetectFilteredProtectedApps(t *testing.T) {
	apps := []AdGuardFilteredApp{
		{Enabled: true, ProcessNames: []string{"/usr/local/bin/sing-box", "my-sing-box-viewer", "google"}},
		{Enabled: true, BundleIDs: []string{"works.relux.vpn-core"}},
		{Enabled: true, ProcessNames: []string{"claude", "custom-guard-app"}},
		{Enabled: false, ProcessNames: []string{"openconnect", "codex"}},
	}
	tunnelHits, agentHits := DetectFilteredProtectedApps(apps, []string{"custom-guard-app"})
	if len(tunnelHits) != 2 || tunnelHits[0] != "/usr/local/bin/sing-box" || tunnelHits[1] != "works.relux.vpn-core" {
		t.Fatalf("unexpected tunnelHits: %+v", tunnelHits)
	}
	if len(agentHits) != 2 || agentHits[0] != "claude" || agentHits[1] != "custom-guard-app" {
		t.Fatalf("unexpected agentHits: %+v", agentHits)
	}
}

func TestDetectSafariDoubleFiltering(t *testing.T) {
	ps := "/Applications/Safari.app/Contents/MacOS/Safari\n/Applications/AdGuard for Safari.app/Contents/MacOS/AdGuard for Safari\n"
	running, dbl := DetectSafariDoubleFiltering(true, true, ps)
	if !running || !dbl {
		t.Fatalf("expected running=true double=true, got %t/%t", running, dbl)
	}
	running, dbl = DetectSafariDoubleFiltering(true, false, ps)
	if !running || dbl {
		t.Fatalf("expected running=true double=false when filtering paused, got %t/%t", running, dbl)
	}
	running, dbl = DetectSafariDoubleFiltering(true, true, "/usr/bin/ssh\n")
	if running || dbl {
		t.Fatalf("expected false/false when safari ext absent, got %t/%t", running, dbl)
	}
}

func TestEvaluateCoexistenceScenarios(t *testing.T) {
	t.Run("clean-host-no-adguard", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: "0 extension(s)\n",
		})
		if !h.Available || h.AdGuard != nil || len(h.Findings) != 0 {
			t.Fatalf("expected clean coexistence: %+v", h)
		}
		d := healthyDeps()
		d.Coexistence = func(context.Context) CoexistenceHealth { return h }
		r := Doctor(context.Background(), d)
		if !r.Healthy || r.Coexistence == nil {
			t.Fatalf("expected healthy doctor with coexistence attached: %+v", r)
		}
		foundOK := false
		for _, chk := range r.Checks {
			if chk.Name == "coexistence" && chk.Status == "ok" {
				foundOK = true
			}
		}
		if !foundOK {
			t.Fatalf("expected coexistence ok check: %+v", r.Checks)
		}
	})

	t.Run("adguard-dns-safari-pac-warnings", func(t *testing.T) {
		prefs, err := ParseAdGuardPreferencesXML([]byte(sampleAdGuardPlistXML))
		if err != nil {
			t.Fatal(err)
		}
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			ScutilProxyRaw:      "ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : http://pac.corp.example.test/proxy.pac\n",
			ProcessCommandsRaw:  "/Applications/AdGuard for Safari.app/Contents/MacOS/AdGuard for Safari\n",
			AdGuardPrefs:        prefs,
			AdGuardDNSFilters:   []string{"AdGuard DNS filter"},
			DNSProbeResults: map[string][]netip.Addr{
				"analytics.corp.example.test": {netip.MustParseAddr("0.0.0.0")},
				"login.corp.example.test":     {netip.MustParseAddr("198.51.100.10")},
			},
			CanaryProbed:    true,
			CanarySinkholed: true,
		})
		if h.AdGuard == nil || !h.AdGuard.DNSProtectionActive || !h.AdGuard.SafariDoubleFiltering || !h.AdGuard.PACConflict {
			t.Fatalf("expected DNS+Safari+PAC conflicts: %+v", h.AdGuard)
		}
		if len(h.AdGuard.SinkholedDomains) != 1 || h.AdGuard.SinkholedDomains[0] != "analytics.corp.example.test" {
			t.Fatalf("unexpected sinkholed domains: %+v", h.AdGuard.SinkholedDomains)
		}
		codes := map[string]string{}
		for _, f := range h.Findings {
			codes[f.Code] = f.Severity
		}
		if codes[FindingAdGuardDNSProxyConflict] != "warn" ||
			codes[FindingAdGuardSafariDoubleFilter] != "warn" ||
			codes[FindingAdGuardPACConflict] != "warn" {
			t.Fatalf("unexpected findings: %+v", h.Findings)
		}
		// Warning-only coexistence findings must not flip Doctor.Healthy to false.
		d := healthyDeps()
		d.Coexistence = func(context.Context) CoexistenceHealth { return h }
		r := Doctor(context.Background(), d)
		if !r.Healthy || r.Verdict != "ok" {
			t.Fatalf("warnings should keep doctor healthy: %+v", r)
		}
	})

	t.Run("zero-false-positive-when-dns-protection-disabled", func(t *testing.T) {
		prefs, err := ParseAdGuardPreferencesXML([]byte(sampleAdGuardPlistXML))
		if err != nil {
			t.Fatal(err)
		}
		// Cached DB still has "AdGuard DNS filter", but live canary resolves to a real IP
		// and zero overlay domains are sinkholed -> DNSProtectionActive must be false!
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			AdGuardPrefs:        prefs,
			AdGuardDNSFilters:   []string{"AdGuard DNS filter"},
			DNSProbeResults: map[string][]netip.Addr{
				"login.corp.example.test": {netip.MustParseAddr("198.51.100.10")},
			},
			CanaryProbed:       true,
			CanaryResolvedLive: true,
		})
		if h.AdGuard == nil || h.AdGuard.DNSProtectionActive {
			t.Fatalf("expected zero false positive when live canary resolves normally: %+v", h.AdGuard)
		}
		for _, f := range h.Findings {
			if f.Code == FindingAdGuardDNSProxyConflict {
				t.Fatalf("unexpected DNS conflict finding: %+v", f)
			}
		}
	})

	t.Run("offline-fallback-dns-protection-detected", func(t *testing.T) {
		prefs, err := ParseAdGuardPreferencesXML([]byte(sampleAdGuardPlistXML))
		if err != nil {
			t.Fatal(err)
		}
		// Offline: canary probed but neither resolved nor sinkholed; cached DB filter + active protocols -> warn.
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			AdGuardPrefs:        prefs,
			AdGuardDNSFilters:   []string{"AdGuard DNS filter"},
			CanaryProbed:        true,
		})
		if h.AdGuard == nil || !h.AdGuard.DNSProtectionActive {
			t.Fatalf("expected offline fallback to detect active DNS protection: %+v", h.AdGuard)
		}
	})

	t.Run("explicit-dns-filtering-false-respected", func(t *testing.T) {
		off := false
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			AdGuardPrefs: AdGuardPrefsSnapshot{
				Present:                 true,
				FilteringEnabled:        true,
				DNSFilteringEnabled:     &off,
				DNSProxyActiveProtocols: map[string]int{"10001": 2},
			},
			AdGuardDNSFilters: []string{"AdGuard DNS filter"},
			CanaryProbed:      true,
			CanarySinkholed:   true, // External LAN Pi-hole sinkhole should not override explicit AdGuard DnsProxyEnabled=false when zero bypass/overlay domains are sinkholed.
		})
		if h.AdGuard == nil || h.AdGuard.DNSProtectionActive {
			t.Fatalf("expected explicit DnsProxyEnabled/DnsFilteringEnabled=false respected: %+v", h.AdGuard)
		}
	})

	t.Run("tunnel-binary-filtered-fails-doctor", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			AdGuardPrefs: AdGuardPrefsSnapshot{
				Present:          true,
				FilteringEnabled: true,
				FilteredApps: []AdGuardFilteredApp{
					{Enabled: true, ProcessNames: []string{"sing-box"}},
					{Enabled: true, ProcessNames: []string{"claude"}},
				},
			},
		})
		if h.AdGuard == nil || len(h.AdGuard.FilteredTunnelApps) != 1 || len(h.AdGuard.FilteredAgentApps) != 1 {
			t.Fatalf("expected tunnel and agent hits: %+v", h.AdGuard)
		}
		d := healthyDeps()
		d.Coexistence = func(context.Context) CoexistenceHealth { return h }
		r := Doctor(context.Background(), d)
		if r.Healthy || r.Verdict != "unhealthy" {
			t.Fatalf("filtered tunnel binary must fail doctor: %+v", r)
		}
	})

	t.Run("tunnel-binary-filtered-warns-when-adguard-paused-with-active-ne", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			AdGuardPrefs: AdGuardPrefsSnapshot{
				Present:            true,
				FilteringEnabled:   false,
				NetworkServiceType: 0,
				FilteredApps: []AdGuardFilteredApp{
					{Enabled: true, ProcessNames: []string{"openconnect"}},
				},
			},
		})
		if len(h.Findings) != 1 || h.Findings[0].Severity != "warn" {
			t.Fatalf("expected warn when AdGuard filtering is paused, got %+v", h.Findings)
		}
	})

	t.Run("adguard-vpn-not-misclassified-as-content-filter", func(t *testing.T) {
		vpnExt := "--- com.apple.system_extension.network_extension\n*\t*\tTC3Q7MAJXF\tcom.adguard.mac.vpn.network-extension (2.0/1)\tAdGuard VPN Network Extension\t[activated enabled]\n"
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: vpnExt,
			ScutilProxyRaw:      "ProxyAutoConfigEnable : 1\nProxyAutoConfigURLString : http://pac.example.test/proxy.pac\n",
		})
		if len(h.NetworkExtensions) != 1 || h.NetworkExtensions[0].Kind != "vpn" {
			t.Fatalf("expected AdGuard VPN classified as vpn, got %+v", h.NetworkExtensions)
		}
		if h.AdGuard != nil || len(h.Findings) != 0 {
			t.Fatalf("AdGuard VPN should not trigger AdGuard content-filter findings: %+v", h)
		}
	})

	t.Run("prefs-parse-error-reports-unknown-mode", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			AdGuardPrefs:        AdGuardPrefsSnapshot{Present: true},
			AdGuardPrefsError:   "adguard preferences plist could not be parsed",
		})
		if h.AdGuard == nil || h.AdGuard.NetworkServiceMode != "unknown" {
			t.Fatalf("expected mode=unknown on prefs error, got %+v", h.AdGuard)
		}
	})

	t.Run("safari-unchecked-in-adguard-suppresses-double-filtering", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			ProcessCommandsRaw:  "/Applications/AdGuard for Safari.app/Contents/MacOS/AdGuard for Safari\n",
			AdGuardPrefs: AdGuardPrefsSnapshot{
				Present:          true,
				FilteringEnabled: true,
				FilteredApps: []AdGuardFilteredApp{
					{Enabled: false, BundleIDs: []string{"com.apple.Safari"}},
				},
			},
		})
		if h.AdGuard == nil || !h.AdGuard.SafariExtensionRunning || h.AdGuard.SafariDoubleFiltering {
			t.Fatalf("expected SafariDoubleFiltering=false when Safari is unchecked, got %+v", h.AdGuard)
		}
	})

	t.Run("trace-does-not-invoke-coexistence", func(t *testing.T) {
		d := healthyDeps()
		coexCalls := 0
		d.Coexistence = func(context.Context) CoexistenceHealth {
			coexCalls++
			return CoexistenceHealth{
				Available: true,
				Findings: []CoexistenceFinding{
					{Code: FindingAdGuardTunnelBinaryFiltered, Severity: "fail", Detail: "filtered"},
				},
			}
		}
		d.ResolveIP = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
		}
		d.RouteGet = func(context.Context, string) (string, error) {
			return "destination: default\ngateway: 192.0.2.1\ninterface: en0\n", nil
		}
		d.ReadFile = func(string) ([]byte, error) {
			return []byte(`{"dns":{"final":"local"},"route":{"final":"proxy"}}`), nil
		}
		tr, err := Trace(context.Background(), d, TraceOptions{Host: "example.test", SkipHTTP: true})
		if err != nil {
			t.Fatalf("Trace failed: %v", err)
		}
		if coexCalls != 0 {
			t.Fatalf("Trace must not invoke Coexistence collector, called %d times", coexCalls)
		}
		if tr.Verdict != "ok" {
			t.Fatalf("Coexistence findings must not corrupt Trace verdict: %+v", tr)
		}
	})
}

func TestCoexistenceTextSanitizationAndJSONRoundTrip(t *testing.T) {
	d := healthyDeps()
	d.Coexistence = func(context.Context) CoexistenceHealth {
		return CoexistenceHealth{
			Available: true,
			NetworkExtensions: []NetworkExtensionInfo{
				{BundleID: "com.adguard.mac.adguard.network-extension\x1b[31m", Active: true, Enabled: true, Kind: "adguard"},
			},
			AdGuard: &AdGuardCoexistence{
				Installed:              true,
				NetworkExtensionActive: true,
				FilteringEnabled:       true,
				NetworkServiceMode:     "network_extension\nforged",
				DNSProtectionActive:    true,
				DNSEnabledFilters:      []string{"AdGuard DNS filter\x1b[2J"},
				SinkholedDomains:       []string{"tracker.example.test\r\n"},
				FilteredAgentApps:      []string{"claude\x00"},
			},
			Findings: []CoexistenceFinding{
				{
					Code:        FindingAdGuardDNSProxyConflict,
					Severity:    "warn",
					Detail:      "conflict\x1b\u202e\nline2",
					Remediation: "disable\x1b[0m dns",
				},
			},
		}
	}
	r := Doctor(context.Background(), d)
	text := FormatDoctorText(r)
	if !strings.Contains(text, "Network Extensions:") || !strings.Contains(text, "Coexistence AdGuard:") {
		t.Fatalf("missing coexistence section in doctor text:\n%s", text)
	}
	for _, ch := range text {
		if ch != '\n' && (unicode.IsControl(ch) || !unicode.IsPrint(ch)) {
			t.Fatalf("unsafe character in formatted doctor output: %q", text)
		}
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DoctorReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Coexistence == nil || decoded.Coexistence.AdGuard == nil || !decoded.Coexistence.AdGuard.DNSProtectionActive {
		t.Fatalf("coexistence lost in JSON round-trip: %+v", decoded.Coexistence)
	}
}

func TestEvaluateCoexistenceDNSHandoffDriftAndWedgedResolver(t *testing.T) {
	t.Run("dns-handoff-drift-marks-fail", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:            true,
			DNSHandoffActive:     true,
			DNSHandoffService:    "Wi-Fi",
			DNSHandoffExpected:   []string{"8.8.4.4"},
			DNSHandoffActualAuto: true,
		})
		if !h.DNSHandoffDrifted || h.DNSHandoffService != "Wi-Fi" {
			t.Fatalf("expected DNSHandoffDrifted=true, got %+v", h)
		}
		if len(h.Findings) != 1 || h.Findings[0].Code != FindingDNSHandoffDrift || h.Findings[0].Severity != "fail" {
			t.Fatalf("expected fail dns_handoff_drift finding, got %+v", h.Findings)
		}
		d := healthyDeps()
		d.Coexistence = func(context.Context) CoexistenceHealth { return h }
		r := Doctor(context.Background(), d)
		if r.Healthy || r.Verdict != "unhealthy" {
			t.Fatalf("expected unhealthy doctor verdict on DNS handoff drift, got %+v", r)
		}
	})

	t.Run("wedged-critical-host-partial-dns-failure", func(t *testing.T) {
		h := EvaluateCoexistence(CoexistenceSnapshot{
			Available:           true,
			SystemExtensionsRaw: sampleSysExtOutput,
			DNSHandoffActive:    true,
			DNSHandoffService:   "Wi-Fi",
			DNSHandoffExpected:  []string{"8.8.4.4"},
			DNSHandoffActual:    []string{"8.8.4.4"},
			CriticalHostProbes: map[string][]netip.Addr{
				"api.example.test":    nil,
				"other.example.test":  {netip.MustParseAddr("198.51.100.10")},
			},
		})
		if h.DNSHandoffDrifted {
			t.Fatalf("unexpected DNSHandoffDrifted=true when actual matches expected: %+v", h)
		}
		if len(h.UnresolvedCriticalHosts) != 1 || h.UnresolvedCriticalHosts[0] != "api.example.test" {
			t.Fatalf("UnresolvedCriticalHosts = %v, want [api.example.test]", h.UnresolvedCriticalHosts)
		}
		found := false
		for _, f := range h.Findings {
			if f.Code == FindingDNSResolverWedged && f.Severity == "fail" && strings.Contains(f.Detail, "EAGAIN") {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected fail dns_resolver_wedged finding mentioning EAGAIN, got %+v", h.Findings)
		}
		text := FormatCoexistenceText(&h)
		if !strings.Contains(text, "Coexistence DNS:") || !strings.Contains(text, "api.example.test") {
			t.Fatalf("expected Coexistence DNS summary line in text:\n%s", text)
		}
	})
}
