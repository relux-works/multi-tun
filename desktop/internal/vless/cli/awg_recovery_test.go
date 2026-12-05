package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/amnezia"
	"github.com/relux-works/wave-tun/desktop/internal/vless/awg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
	"github.com/relux-works/wave-tun/desktop/internal/vless/singbox"
	"github.com/relux-works/wave-tun/desktop/internal/vless/subscription"
)

func cliAWGExportForEndpoint(t *testing.T, private, serverCode, serverName, endpoint string) string {
	t.Helper()
	raw := fmt.Sprintf(`[Interface]
Address = 10.8.1.2/32
DNS = 1.1.1.1, 9.9.9.9
MTU = 1280
PrivateKey = %s
Jc = 4
Jmin = 40
Jmax = 70
S1 = 10
S2 = 20
S3 = 30
S4 = 40
H1 = 100-200
H2 = 300
H3 = 400
H4 = 500
I1 = <b 0x01>
I2 = <b 0x02>
I3 = <b 0x03>
I4 = <b 0x04>
I5 = <b 0x05>
HeaderProtectionKey = %s
ContentPaddingAddition = 10-20
RekeyAfterTime = 120-140
RekeyTimeout = 5-7
RejectAfterTime = 180-200
KeepaliveTimeout = 10-15
MaxHandshakeAttempts = 18-20
RandomTrailers = true
DisableCookies = false
[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s
PersistentKeepalive = 25
`, private, syntheticAWGKey(2), syntheticAWGKey(3), syntheticAWGKey(4), endpoint)
	return cliVPNJSON(t, map[string]any{
		"description": serverName, "country_code": "US",
		"dns1": "1.1.1.1", "dns2": "9.9.9.9",
		"api_config": map[string]any{"server_country_code": serverCode, "server_country_code_l10n": "us", "server_country_name": serverName},
		"containers": []any{map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": map[string]any{"config": raw}}}},
	})
}

func TestStartPreparedAWGRollsBackToLKGAndMarksDead(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "amnezia-cache")
	awgPath := filepath.Join(cacheDir, "runtime", "awg.json")
	singboxPath := filepath.Join(cacheDir, "runtime", "sing-box.json")

	_, cfg := stackCLIConfig(t)
	cfg.CacheDir = cacheDir
	cfg.Network.Mode = config.RenderModeTun
	cfg.Artifacts = config.ArtifactsConfig{SingboxConfigPath: singboxPath, AWGConfigPath: awgPath}
	cfg.Engine = &config.EngineConfig{Type: config.EngineAWG}

	now := time.Date(2026, 12, 5, 13, 30, 0, 0, time.UTC)
	prevNow := watchdogNowFunc
	prevStart := startSessionFunc
	prevStopped := sessionStoppedFunc
	t.Cleanup(func() {
		watchdogNowFunc = prevNow
		startSessionFunc = prevStart
		sessionStoppedFunc = prevStopped
	})
	watchdogNowFunc = func() time.Time { return now }
	sessionStoppedFunc = func(session.CurrentSession) (bool, error) { return true, nil }

	lkgRuntime := awg.RuntimeConfig{
		Listen:              "127.0.0.1:20809",
		Endpoint:            "198.51.100.10:51820",
		Addresses:           []string{"10.8.1.2/32"},
		DNS:                 []string{"1.1.1.1"},
		MTU:                 1280,
		PrivateKey:          syntheticAWGKey(10),
		PublicKey:           syntheticAWGKey(11),
		PresharedKey:        syntheticAWGKey(12),
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: "25",
	}
	if err := awg.SaveLastKnownGood(cacheDir, awg.LastKnownGoodRecord{
		Server:            "amnezia",
		Alias:             "us",
		ProfileID:         "amnezia-us-west",
		ProfileName:       "USA West",
		CountryCode:       "US",
		ServerCountryCode: "us-west",
		SavedAt:           now.Add(-5 * time.Minute),
		Runtime:           lkgRuntime,
	}); err != nil {
		t.Fatalf("SaveLastKnownGood() error = %v", err)
	}

	deadRuntime := lkgRuntime
	deadRuntime.Endpoint = "198.51.100.10:51821"
	deadRuntime.PrivateKey = syntheticAWGKey(20)
	if err := awg.WriteRuntimeConfig(awgPath, deadRuntime); err != nil {
		t.Fatal(err)
	}
	if err := singbox.Write(singboxPath, []byte(`{"initial":true}`)); err != nil {
		t.Fatal(err)
	}

	overlayFrag := &stack.RoutingFragment{RouteExcludes: []string{"203.0.113.55/32"}, DirectProcess: []string{"openconnect"}}
	prepared := preparedStart{
		profile: model.Profile{
			ID: "amnezia-us-east", Name: "USA East", CountryCode: "US",
			Protocol: "amnezia-awg", Network: "udp",
			Host: "198.51.100.10", Port: 51821,
			Query: map[string]string{"amnezia_gateway": "v2", "amnezia_server_country_code": "us-east", "amnezia_service_protocol": "awg"},
		},
		engine:           config.EngineAWG,
		target:           singboxPath,
		awgTarget:        awgPath,
		awgRuntime:       &deadRuntime,
		resolution:       subscription.ProfileResolution{Matched: true, Reason: "selector"},
		resolutionServer: "amnezia",
		resolutionAlias:  "us",
		routingFragment:  overlayFrag,
	}

	// 1. Positive: primary :51821 fails readiness; automatic LKG rollback to :51820 succeeds with updated metadata and notice.
	var startAttempts []string
	var lkgResolvedID string
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		ep := fmt.Sprintf("%s:%d", profile.Host, profile.Port)
		startAttempts = append(startAttempts, ep)
		if ep == "198.51.100.10:51821" {
			return session.CurrentSession{ID: "failed-51821", PID: 9001}, errors.New("startup readiness failed: proxy dataplane unreachable")
		}
		lkgResolvedID = options.ResolvedID
		return session.CurrentSession{ID: "lkg-51820", PID: 9002, Engine: config.EngineAWG, ConfigPath: configPath}, nil
	}

	var stderr bytes.Buffer
	app := New(io.Discard, &stderr)
	started, err := app.startPrepared(cfg, prepared)
	if err != nil {
		t.Fatalf("startPrepared() expected LKG rollback success, got err = %v", err)
	}
	if started.ID != "lkg-51820" {
		t.Fatalf("started.ID = %q, want lkg-51820", started.ID)
	}
	if lkgResolvedID != "amnezia-us-west" {
		t.Fatalf("LKG ResolvedID = %q, want amnezia-us-west (not failed primary)", lkgResolvedID)
	}
	if !strings.Contains(stderr.String(), "awg_lkg_rollback endpoint=198.51.100.10:51820") {
		t.Fatalf("expected rollback diagnostic notice, got %q", stderr.String())
	}
	if len(startAttempts) != 2 || startAttempts[0] != "198.51.100.10:51821" || startAttempts[1] != "198.51.100.10:51820" {
		t.Fatalf("unexpected start attempt sequence: %v", startAttempts)
	}
	if !awg.IsEndpointOnCooldown(cacheDir, "198.51.100.10:51821", now) {
		t.Fatal("failed primary endpoint :51821 must be marked on cooldown")
	}
	gotAWG, err := awg.ReadPrivateRuntimeConfig(awgPath)
	if err != nil || gotAWG.Endpoint != "198.51.100.10:51820" || gotAWG.PrivateKey != lkgRuntime.PrivateKey {
		t.Fatalf("LKG AWG config not restored on disk: ep=%s err=%v", gotAWG.Endpoint, err)
	}
	gotSB, err := os.ReadFile(singboxPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.51.100.10/32", "203.0.113.55/32"} {
		if !bytes.Contains(gotSB, []byte(want)) {
			t.Fatalf("LKG re-rendered sing-box config missing %q", want)
		}
	}

	// 2. Negative A: local launch failure (or ErrNothingStarted) MUST NOT poison endpoint cooldown.
	freshCache := filepath.Join(t.TempDir(), "local-err-cache")
	cfgLocal := cfg
	cfgLocal.CacheDir = freshCache
	cfgLocal.Artifacts = config.ArtifactsConfig{
		SingboxConfigPath: filepath.Join(freshCache, "runtime", "sing-box.json"),
		AWGConfigPath:     filepath.Join(freshCache, "runtime", "awg.json"),
	}
	prepLocal := prepared
	prepLocal.target = cfgLocal.Artifacts.SingboxConfigPath
	prepLocal.awgTarget = cfgLocal.Artifacts.AWGConfigPath
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		return session.CurrentSession{ID: "local-fail", PID: 9003}, errors.New("tun interface busy: synthetic-local-secret-xyz")
	}
	if _, err := app.startPrepared(cfgLocal, prepLocal); err == nil {
		t.Fatal("expected error on local launch failure")
	}
	if awg.IsEndpointOnCooldown(freshCache, "198.51.100.10:51821", now) {
		t.Fatal("local launch error must NOT mark remote AWG endpoint dead")
	}

	// 3. Negative B: country mismatch refuses cross-country LKG rollback (US LKG never serves DE).
	dePrepared := prepared
	dePrepared.profile.CountryCode = "DE"
	dePrepared.profile.ID = "amnezia-de"
	startAttempts = nil
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		startAttempts = append(startAttempts, fmt.Sprintf("%s:%d", profile.Host, profile.Port))
		return session.CurrentSession{ID: "failed-de", PID: 9004}, errors.New("startup readiness failed")
	}
	if _, err := app.startPrepared(cfg, dePrepared); err == nil {
		t.Fatal("expected error when LKG country mismatches")
	}
	if len(startAttempts) != 1 {
		t.Fatalf("cross-country LKG must NOT be attempted, attempts=%v", startAttempts)
	}

	// 4. Negative C: when LKG :51820 also fails, both endpoints enter cooldown and error is returned (no loop).
	startAttempts = nil
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		ep := fmt.Sprintf("%s:%d", profile.Host, profile.Port)
		startAttempts = append(startAttempts, ep)
		return session.CurrentSession{ID: "failed-" + ep, PID: 9010}, errors.New("proxy dataplane unreachable")
	}
	if _, err := app.startPrepared(cfg, prepared); err == nil {
		t.Fatal("expected error when both primary and LKG fail")
	}
	if len(startAttempts) != 2 {
		t.Fatalf("expected exactly 2 bounded attempts (primary + LKG), got %d: %v", len(startAttempts), startAttempts)
	}
	if !awg.IsEndpointOnCooldown(cacheDir, "198.51.100.10:51820", now) {
		t.Fatal("failed LKG endpoint :51820 must also be marked on cooldown")
	}

	// 5. Negative D: ambiguous empty session without ErrNothingStarted (lost helper reply) must NOT launch LKG.
	cacheDir2 := filepath.Join(t.TempDir(), "cache2")
	cfg.CacheDir = cacheDir2
	cfg.Artifacts = config.ArtifactsConfig{
		SingboxConfigPath: filepath.Join(cacheDir2, "runtime", "sing-box.json"),
		AWGConfigPath:     filepath.Join(cacheDir2, "runtime", "awg.json"),
	}
	prepared.target = cfg.Artifacts.SingboxConfigPath
	prepared.awgTarget = cfg.Artifacts.AWGConfigPath
	if err := awg.SaveLastKnownGood(cacheDir2, awg.LastKnownGoodRecord{
		Server: "amnezia", Alias: "us", ProfileID: "amnezia-us-west", CountryCode: "US", SavedAt: now, Runtime: lkgRuntime,
	}); err != nil {
		t.Fatal(err)
	}
	startAttempts = nil
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		startAttempts = append(startAttempts, fmt.Sprintf("%s:%d", profile.Host, profile.Port))
		return session.CurrentSession{}, errors.New("helper RPC EOF")
	}
	if _, err := app.startPrepared(cfg, prepared); err == nil {
		t.Fatal("expected error on ambiguous lost helper reply")
	}
	if len(startAttempts) != 1 {
		t.Fatalf("must NOT start LKG when primary start outcome is unknown, attempts=%v", startAttempts)
	}
}

func TestResolveAmneziaRuntimeCooldownRevokeAndSameCountryAlternate(t *testing.T) {
	f := installAmneziaFake(t)
	_, cfg := setupAmneziaConfig(t)
	token := cliGatewayToken(t, "awg")
	f.items["wave-tun/amnezia/key"] = token

	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	prevNow := watchdogNowFunc
	t.Cleanup(func() { watchdogNowFunc = prevNow })
	watchdogNowFunc = func() time.Time { return now }

	// Mark :51821 as dead on cooldown.
	if err := awg.MarkEndpointDead(cfg.CacheDir, "198.51.100.10:51821", "amnezia/us", "awg_handshake_timeout", awg.DefaultDeadEndpointCooldown, now); err != nil {
		t.Fatal(err)
	}

	deadExport := cliAWGExportForEndpoint(t, "$WIREGUARD_CLIENT_PRIVATE_KEY", "us-west", "USA West", "198.51.100.10:51821")
	healthyExport := cliAWGExportForEndpoint(t, "$WIREGUARD_CLIENT_PRIVATE_KEY", "us-east", "USA East", "198.51.100.20:51822")

	var mu sync.Mutex
	var negotiatedCodes []string
	var revokedCodes []string
	forceAllDead := false

	installCLIGateway(t, func(path string, request map[string]any) any {
		mu.Lock()
		defer mu.Unlock()
		code, _ := request["server_country_code"].(string)
		switch path {
		case "/v1/revoke_config":
			revokedCodes = append(revokedCodes, code)
			return map[string]any{"http_status": 200}
		case "/v1/config":
			negotiatedCodes = append(negotiatedCodes, code)
			if !forceAllDead && code == "us-east" {
				return map[string]any{"http_status": 201, "config": healthyExport}
			}
			return map[string]any{"http_status": 201, "config": deadExport}
		default:
			return map[string]any{"http_status": 404}
		}
	})

	info := amnezia.AccountInfo{
		AvailableCountries: []amnezia.AvailableCountry{
			{ServerCountryCode: "us-west", ServerCountryCodeL10n: "us", ServerCountryName: "USA West", AvailableProtocols: []string{"awg"}},
			{ServerCountryCode: "us-east", ServerCountryCodeL10n: "us", ServerCountryName: "USA East", AvailableProtocols: []string{"awg"}},
			{ServerCountryCode: "de", ServerCountryCodeL10n: "de", ServerCountryName: "Germany", AvailableProtocols: []string{"awg"}},
		},
	}
	catalog := info.CatalogProfiles("awg")
	var usWest model.Profile
	for _, p := range catalog {
		if amnezia.GatewayServerCountryCode(p) == "us-west" {
			usWest = p
		}
	}

	// 1. Positive: us-west returns cooled-down :51821 -> RevokeConfig(us-west) -> alternates to us-east (:51822).
	resolved, awgCfg, err := resolveAmneziaRuntimeWithCatalog(context.Background(), cfg, usWest, catalog, "amnezia", "us")
	if err != nil {
		t.Fatalf("resolveAmneziaRuntimeWithCatalog() error = %v", err)
	}
	if awgCfg == nil || resolved.Host != "198.51.100.20" || resolved.Port != 51822 || amnezia.GatewayServerCountryCode(resolved) != "us-east" {
		t.Fatalf("expected alternate us-east 198.51.100.20:51822, got profile=%+v", resolved)
	}
	mu.Lock()
	gotNeg := append([]string(nil), negotiatedCodes...)
	gotRev := append([]string(nil), revokedCodes...)
	mu.Unlock()
	if len(gotNeg) != 2 || gotNeg[0] != "us-west" || gotNeg[1] != "us-east" {
		t.Fatalf("unexpected negotiate sequence: %v (must never negotiate de)", gotNeg)
	}
	if len(gotRev) != 1 || gotRev[0] != "us-west" {
		t.Fatalf("expected RevokeConfig(us-west), got %v", gotRev)
	}

	// 2. Negative: when all bounded attempts return cooled-down endpoints, refuse cleanly after 3 attempts with zero key leaks.
	mu.Lock()
	negotiatedCodes = nil
	revokedCodes = nil
	forceAllDead = true
	mu.Unlock()

	_, _, err = resolveAmneziaRuntimeWithCatalog(context.Background(), cfg, usWest, catalog, "amnezia", "us")
	if !amnezia.IsRefusalCode(err, amnezia.CodeGatewayError) {
		t.Fatalf("expected CodeGatewayError refusal when all endpoints on cooldown, got %v", err)
	}
	if !strings.Contains(err.Error(), "dead-endpoint cooldown") {
		t.Fatalf("refusal should mention dead-endpoint cooldown, got %v", err)
	}
	for _, secret := range []string{token, cliGatewayAPIKey, syntheticAWGKey(2), syntheticAWGKey(3), syntheticAWGKey(4)} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("secret leaked in cooldown refusal error")
		}
	}
	mu.Lock()
	attempts := len(negotiatedCodes)
	mu.Unlock()
	if attempts != maxAWGNegotiateAttempts {
		t.Fatalf("negotiate attempts = %d, want bounded %d", attempts, maxAWGNegotiateAttempts)
	}

	// 3. Negative: native AWG export honors endpoint cooldown too.
	f.items["wave-tun/amnezia/key"] = cliAWGExportForEndpoint(t, syntheticAWGKey(1), "us-west", "USA West", "198.51.100.10:51821")
	nativeProf := model.Profile{ID: "native-1", Protocol: "amnezia-awg", Network: "udp", CountryCode: "US"}
	if _, _, err := resolveAmneziaRuntimeWithCatalog(context.Background(), cfg, nativeProf, nil, "amnezia", "us"); !amnezia.IsRefusalCode(err, amnezia.CodeGatewayError) {
		t.Fatalf("expected native AWG on cooldown to refuse with CodeGatewayError, got %v", err)
	}
}

func TestPrepareStartLKGGatingExclusionsAndTunnelIdent(t *testing.T) {
	f := installAmneziaFake(t)
	_, cfg := setupAmneziaConfig(t)
	token := cliGatewayToken(t, "awg")
	f.items["wave-tun/amnezia/key"] = token

	now := time.Date(2026, 12, 5, 14, 10, 0, 0, time.UTC)
	prevNow := watchdogNowFunc
	prevExe := awgSidecarExecutableFunc
	t.Cleanup(func() {
		watchdogNowFunc = prevNow
		awgSidecarExecutableFunc = prevExe
	})
	watchdogNowFunc = func() time.Time { return now }
	awgSidecarExecutableFunc = func() (string, error) { return "/fake/wave-tun", nil }

	info := amnezia.AccountInfo{
		AvailableCountries: []amnezia.AvailableCountry{
			{ServerCountryCode: "us-west", ServerCountryCodeL10n: "us", ServerCountryName: "USA West", AvailableProtocols: []string{"awg"}},
			{ServerCountryCode: "us-east", ServerCountryCodeL10n: "us", ServerCountryName: "USA East", AvailableProtocols: []string{"awg"}},
		},
	}
	catalog := info.CatalogProfiles("awg")
	if err := subscription.SaveCache(cfg.CacheDir, subscription.CacheSnapshot{
		SourceURL:     "keychain://wave-tun/amnezia/key",
		SourceMode:    config.SourceModeAmnezia,
		FetchedAt:     now,
		PayloadFormat: "amnezia-premium-v2",
		Profiles:      catalog,
	}); err != nil {
		t.Fatal(err)
	}

	// Save valid LKG for amnezia/us (us-west :51820).
	lkgRT := awg.RuntimeConfig{
		Listen: "127.0.0.1:20809", Endpoint: "198.51.100.10:51820",
		Addresses: []string{"10.8.1.2/32"}, DNS: []string{"1.1.1.1"}, MTU: 1280,
		PrivateKey: syntheticAWGKey(10), PublicKey: syntheticAWGKey(11), PresharedKey: syntheticAWGKey(12),
		AllowedIPs: []string{"0.0.0.0/0"}, PersistentKeepalive: "25",
	}
	if err := awg.SaveLastKnownGood(cfg.CacheDir, awg.LastKnownGoodRecord{
		Server: "amnezia", Alias: "us", ProfileID: "amnezia-us-west", ProfileName: "USA West",
		CountryCode: "US", ServerCountryCode: "us-west", SourceRef: amneziaSourceRef(cfg), SavedAt: now, Runtime: lkgRT,
	}); err != nil {
		t.Fatal(err)
	}

	// Mark :51821 dead; gateway returns :51821 for us-west and :51822 for us-east.
	if err := awg.MarkEndpointDead(cfg.CacheDir, "198.51.100.10:51821", "amnezia/us", "handshake_timeout", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	deadExport := cliAWGExportForEndpoint(t, "$WIREGUARD_CLIENT_PRIVATE_KEY", "us-west", "USA West", "198.51.100.10:51821")
	eastExport := cliAWGExportForEndpoint(t, "$WIREGUARD_CLIENT_PRIVATE_KEY", "us-east", "USA East", "198.51.100.20:51822")
	var negCodes []string
	installCLIGateway(t, func(path string, req map[string]any) any {
		if path == "/v1/revoke_config" {
			return map[string]any{"http_status": 200}
		}
		code, _ := req["server_country_code"].(string)
		negCodes = append(negCodes, code)
		if code == "us-east" {
			return map[string]any{"http_status": 201, "config": eastExport}
		}
		return map[string]any{"http_status": 201, "config": deadExport}
	})

	app := New(io.Discard, io.Discard)

	// 1. match.Exclude=["East"] MUST prevent negotiating us-east, falling back cleanly to valid LKG us-west (:51820).
	prep, err := app.prepareStart(cfg, startOptions{
		serverName:    "amnezia",
		configProfile: "us",
		match:         &config.ProfileMatch{Country: "US", Exclude: []string{"East"}},
		pick:          "first",
		refresh:       false,
		refreshSet:    true,
	})
	if err != nil {
		t.Fatalf("prepareStart() with excluded East expected LKG fallback, got err = %v", err)
	}
	if slices.Contains(negCodes, "us-east") {
		t.Fatalf("excluded us-east must NEVER be negotiated: %v", negCodes)
	}
	if prep.profile.Host != "198.51.100.10" || prep.profile.Port != 51820 || prep.profile.ID != "amnezia-us-west" {
		t.Fatalf("expected LKG us-west :51820, got %+v", prep.profile)
	}

	// 2. Without exclusion, us-west fails over to us-east and TunnelIdent MUST contain ONLY us-east (NOT us-west).
	negCodes = nil
	prepEast, err := app.prepareStart(cfg, startOptions{
		serverName:    "amnezia",
		configProfile: "us",
		match:         &config.ProfileMatch{Country: "US"},
		pick:          "first",
		refresh:       false,
		refreshSet:    true,
	})
	if err != nil {
		t.Fatalf("prepareStart() expected us-east alternate, got err = %v", err)
	}
	if prepEast.profile.ID != "amnezia-us-east" {
		t.Fatalf("expected amnezia-us-east, got %s", prepEast.profile.ID)
	}
	if slices.Contains(prepEast.renderOptions.TunnelIdent, "amnezia-us-west") || !slices.Contains(prepEast.renderOptions.TunnelIdent, "amnezia-us-east") {
		t.Fatalf("TunnelIdent must contain active amnezia-us-east only, got %v", prepEast.renderOptions.TunnelIdent)
	}

	// 3. Negative: Keychain access denial MUST NOT fall back to LKG!
	f.failure = &amnezia.CommandResult{ExitCode: 36, Stderr: []byte("denied")}
	if _, err := app.prepareStart(cfg, startOptions{
		serverName:    "amnezia",
		configProfile: "us",
		match:         &config.ProfileMatch{Country: "US"},
		pick:          "first",
		refresh:       false,
		refreshSet:    true,
	}); !amnezia.IsRefusalCode(err, amnezia.CodeKeychainAccessDenied) {
		t.Fatalf("Keychain denial must NEVER fall back to LKG, got %v", err)
	}
}

func TestMarkActiveAWGEndpointDeadPrefersSessionOverMutableFile(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	awgPath := filepath.Join(cacheDir, "runtime", "awg.json")

	_, cfg := stackCLIConfig(t)
	cfg.CacheDir = cacheDir
	cfg.Artifacts = config.ArtifactsConfig{AWGConfigPath: awgPath}

	now := time.Date(2026, 12, 5, 14, 15, 0, 0, time.UTC)
	prevNow := watchdogNowFunc
	t.Cleanup(func() { watchdogNowFunc = prevNow })
	watchdogNowFunc = func() time.Time { return now }

	if err := awg.WriteRuntimeConfig(awgPath, awg.RuntimeConfig{
		Listen:              "127.0.0.1:20809",
		Endpoint:            "198.51.100.30:51822",
		Addresses:           []string{"10.8.1.2/32"},
		DNS:                 []string{"1.1.1.1"},
		MTU:                 1280,
		PrivateKey:          syntheticAWGKey(1),
		PublicKey:           syntheticAWGKey(2),
		PresharedKey:        syntheticAWGKey(3),
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: "25",
	}); err != nil {
		t.Fatal(err)
	}

	// Session-bound ProfileEndpoint wins over mutable awg.json written by another render.
	markActiveAWGEndpointDead(cfg, session.CurrentSession{
		ResolvedServer:  "amnezia",
		ResolvedAlias:   "us",
		ProfileEndpoint: "198.51.100.99:51821",
	}, "proxy_dataplane_unreachable")
	if !awg.IsEndpointOnCooldown(cacheDir, "198.51.100.99:51821", now) {
		t.Fatal("expected session-bound ProfileEndpoint to be marked dead")
	}
	if awg.IsEndpointOnCooldown(cacheDir, "198.51.100.30:51822", now) {
		t.Fatal("unrelated endpoint in mutable awg.json must NOT be poisoned")
	}

	// Fallback to awg.json only when ProfileEndpoint is empty.
	markActiveAWGEndpointDead(cfg, session.CurrentSession{
		ResolvedServer: "amnezia",
		ResolvedAlias:  "us",
	}, "sidecar_log_handshake")
	if !awg.IsEndpointOnCooldown(cacheDir, "198.51.100.30:51822", now) {
		t.Fatal("expected fallback awg.json endpoint to be marked dead when ProfileEndpoint is empty")
	}
}
