package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/amnezia"
	"github.com/relux-works/wave-tun/desktop/internal/vless/awg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
	"github.com/relux-works/wave-tun/desktop/internal/vless/singbox"
	"github.com/relux-works/wave-tun/desktop/internal/vless/subscription"
)

type fakeStackCLI struct {
	calls     []string
	selectors []string
	replace   bool
	force     bool
	refresh   bool
	timeout   time.Duration
}

func (f *fakeStackCLI) StartStack(ctx context.Context, selectors []string, o stack.StartStackOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "start")
	f.selectors = append([]string(nil), selectors...)
	f.refresh = o.Refresh
	return stack.StackReport{Verdict: stack.VerdictAdmit, State: stack.StateActive}, nil
}
func (f *fakeStackCLI) Up(ctx context.Context, s string, o stack.UpOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "up")
	f.selectors = []string{s}
	f.replace, f.refresh, f.timeout = o.Replace, o.Refresh, o.Timeout
	return stack.StackReport{Verdict: stack.VerdictAdmit, State: stack.StateActive}, nil
}
func (f *fakeStackCLI) Down(ctx context.Context, s string, o stack.DownOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "down")
	f.selectors = []string{s}
	f.force, f.timeout = o.Force, o.Timeout
	return stack.StackReport{Verdict: stack.VerdictClose}, nil
}
func (f *fakeStackCLI) StopStack(ctx context.Context, o stack.DownOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "stop")
	f.force, f.timeout = o.Force, o.Timeout
	return stack.StackReport{Verdict: stack.VerdictClose}, nil
}
func (f *fakeStackCLI) Status(ctx context.Context) (stack.StackStatus, error) {
	f.calls = append(f.calls, "status")
	return stack.StackStatus{State: stack.StateActive}, nil
}
func stackCLIConfig(t *testing.T) (string, config.ProjectConfig) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Artifacts.SingboxConfigPath = filepath.Join(dir, "sing-box.json")
	cfg.Current = &config.CurrentConfig{Server: "amnezia", Profile: "us"}
	cfg.Servers = map[string]config.ServerConfig{
		"amnezia": {Engine: &config.EngineConfig{Type: config.EngineVLESS}, Source: config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI}, Profiles: map[string]config.ProfileConfig{"us": {Selector: "USA"}, "de": {Selector: "DE"}}},
		"corp-a":  {Engine: &config.EngineConfig{Type: config.EngineOpenConnect}, Source: config.SourceConfig{Mode: config.SourceModeOpenConnect}, OpenConnect: &config.OpenConnectServerConfig{ServerURL: "https://vpn.example"}, Profiles: map[string]config.ProfileConfig{"outside": {OpenConnect: &openconnectcfg.ProfileConfig{Name: "Native Outside"}}}},
	}
	path := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path, cfg
}
func TestStartStackDisambiguationPreservesLegacy(t *testing.T) {
	_, cfg := stackCLIConfig(t)
	for _, tc := range []struct {
		args  []string
		stack bool
	}{{nil, false}, {[]string{"amnezia", "us"}, false}, {[]string{"amnezia/us"}, false}, {[]string{"amnezia"}, false}, {[]string{"corp-a/outside"}, true}, {[]string{"corp-a"}, true}, {[]string{"corp-a/outside", "amnezia/us"}, true}, {[]string{"corp-a", "amnezia"}, true}, {[]string{"amnezia", "us", "extra"}, true}} {
		if got := shouldStartStack(cfg, tc.args); got != tc.stack {
			t.Fatalf("classification %v = %t", tc.args, got)
		}
	}
	cfg.Stack = []string{"amnezia/us"}
	if !shouldStartStack(cfg, nil) {
		t.Fatal("configured stack ignored")
	}
}
func TestUnifiedCLIStackLifecycleDispatch(t *testing.T) {
	path, cfg := stackCLIConfig(t)
	fake := &fakeStackCLI{}
	previous, previousStop := newStackCoordinatorCLI, stopCurrentSessionFunc
	newStackCoordinatorCLI = func(a *App, c config.ProjectConfig, p string, refresh bool) (stackController, error) {
		if p != path {
			t.Fatal("lost config path")
		}
		return fake, nil
	}
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		return nil, "none", nil
	}
	defer func() { newStackCoordinatorCLI, stopCurrentSessionFunc = previous, previousStop }()
	run := func(args ...string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := NewWithName(&out, &errOut, "wave-tun").Run(args); code != 0 {
			t.Fatalf("%v: exit=%d %s", args, code, errOut.String())
		}
	}
	run("start", "--config", path, "corp-a/outside", "amnezia/us")
	if !reflect.DeepEqual(fake.selectors, []string{"corp-a/outside", "amnezia/us"}) {
		t.Fatal("lost explicit stack selectors")
	}
	cfg.Stack = []string{"amnezia/us"}
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	run("start", "--config", path)
	if !reflect.DeepEqual(fake.selectors, cfg.Stack) {
		t.Fatal("configured stack ignored")
	}
	cfg.Current = &config.CurrentConfig{Server: "corp-a", Profile: "outside"}
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	run("start", "--config", path)
	if !reflect.DeepEqual(fake.selectors, cfg.Stack) {
		t.Fatal("current openconnect selection overrode configured stack")
	}
	cfg.Current = &config.CurrentConfig{Server: "amnezia", Profile: "us"}
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	run("start", "--config", path, "corp-a/outside")
	if !reflect.DeepEqual(fake.selectors, []string{"corp-a/outside"}) {
		t.Fatal("single OC selector not dispatched")
	}
	run("up", "--config", path, "--refresh", "--replace", "amnezia/us")
	if !fake.replace || !fake.refresh || fake.calls[len(fake.calls)-1] != "up" {
		t.Fatal("up flags lost")
	}
	run("down", "--config", path, "--force", "--timeout", "2s", "corp-a/outside")
	if !fake.force || fake.timeout != 2*time.Second || fake.calls[len(fake.calls)-1] != "down" {
		t.Fatal("down flags lost")
	}
	run("stop", "--config", path, "corp-a/outside")
	if fake.calls[len(fake.calls)-1] != "down" {
		t.Fatal("member stop did not use coordinator")
	}
	run("stop", "--config", path)
	if fake.calls[len(fake.calls)-1] != "stop" {
		t.Fatal("stop all did not use coordinator")
	}
	run("status", "--config", path)
	if fake.calls[len(fake.calls)-1] != "status" {
		t.Fatal("status did not inspect stack")
	}
	cfg.Stack = nil
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	app := New(io.Discard, io.Discard)
	for _, args := range [][]string{{"--config", path, "amnezia", "us"}, {"--config", path, "amnezia/us"}, {"--config", path, "--server", "amnezia", "--profile", "us"}, {"--config", path}} {
		if handled, _ := app.maybeStackStart(args); handled {
			t.Fatalf("legacy path captured by stack: %v", args)
		}
	}
}
func TestCoordinatedRouteOnlyExclusionDoesNotInventDNS(t *testing.T) {
	input := []byte(`{"inbounds":[{"type":"tun","interface_name":"utun233","address":["172.19.0.1/30"]}],"dns":{"rules":[]},"route":{"rules":[]}}`)
	result, addresses, err := applyCoordinatedRouting(input, stack.RoutingFragment{RouteExcludes: []string{"172.19.0.0/16", "203.0.113.1/32"}, DirectProcess: []string{"openconnect"}})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(result, &doc); err != nil {
		t.Fatal(err)
	}
	inbound := doc["inbounds"].([]any)[0].(map[string]any)
	if len(inbound["route_exclude_address"].([]any)) != 2 || len(addresses) != 1 || addresses[0] == "172.19.0.1/30" {
		t.Fatalf("gateway exclusion/subnet avoidance missing: %s", result)
	}
	if strings.Contains(string(result), "nameservers") || strings.Contains(string(result), "corp.example") {
		t.Fatal("route-only reconciliation invented DNS")
	}
	if _, _, err := applyCoordinatedRouting(input, stack.RoutingFragment{RouteExcludes: []string{"bad-route"}}); err == nil {
		t.Fatal("invalid overlay route accepted")
	}
}
func TestPACServeIsRegisteredInUnifiedCLI(t *testing.T) {
	var stderr bytes.Buffer
	if code := NewWithName(io.Discard, &stderr, "wave-tun").Run([]string{"__pac-serve", "--upstream-url"}); code != 2 || strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("PAC dispatch exit %d: %s", code, stderr.String())
	}
}
func TestStackStateUsesConfigCache(t *testing.T) {
	path, cfg := stackCLIConfig(t)
	coordinator, err := New(io.Discard, io.Discard).buildStackCoordinator(cfg, path, false)
	if err != nil || coordinator == nil {
		t.Fatal(err)
	}
	// Construction must be inert: no cache, process or credentials are touched.
	if _, err := os.Stat(cfg.CacheDir); !os.IsNotExist(err) {
		t.Fatal("coordinator construction touched runtime state")
	}
}

func TestStackPreparationPreservesPreviousRenderAndUsesExplicitFragments(t *testing.T) {
	path, cfg := stackCLIConfig(t)
	target := cfg.Artifacts.SingboxConfigPath
	previous := []byte("previous rendered bytes\n")
	if err := os.WriteFile(target, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	oldLookup, oldLaunch, oldRender, oldRefresh := lookPathFunc, resolveLaunchModeCLI, resolveRenderOptionsCLI, refreshSourceFunc
	lookPathFunc = func(string) (string, error) { return "/fake/sing-box", nil }
	resolveLaunchModeCLI = func(string, config.PrivilegedLaunchConfig) (string, error) { return config.LaunchModeDirect, nil }
	resolveRenderOptionsCLI = func(string) singbox.RenderOptions {
		t.Fatal("coordinated preparation scraped overlay state")
		return singbox.RenderOptions{}
	}
	profile, err := subscription.ParseVLESSURI(amneziaTestURI)
	if err != nil {
		t.Fatal(err)
	}
	refreshSourceFunc = func(config.ProjectConfig) (subscription.CacheSnapshot, error) {
		return subscription.CacheSnapshot{Profiles: []model.Profile{profile}}, nil
	}
	defer func() {
		lookPathFunc, resolveLaunchModeCLI, resolveRenderOptionsCLI, refreshSourceFunc = oldLookup, oldLaunch, oldRender, oldRefresh
	}()
	spec := stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderVLESS, Role: "egress"}
	prepared, err := New(io.Discard, io.Discard).prepareStackTUN(context.Background(), cfg, path, spec, stack.RoutingFragment{RouteExcludes: []string{"203.0.113.1/32"}}, stack.DNSFragment{Domains: []string{"corp.example"}, Nameservers: []string{"10.20.0.53"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(actual, previous) {
		t.Fatal("prevalidation replaced the running session's rendered file")
	}
	var candidate []byte
	for _, file := range prepared.rendered {
		if file.path == target {
			candidate = file.data
		}
	}
	for _, want := range []string{"corp.example", "10.20.0.53", "203.0.113.1/32"} {
		if !bytes.Contains(candidate, []byte(want)) {
			t.Fatalf("candidate lost explicit fragment %s", want)
		}
	}
}

type trapRoundTripper struct {
	calls atomic.Int64
}

func (tr *trapRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls.Add(1)
	return nil, io.ErrUnexpectedEOF
}

func TestReconcileStackTUNReusesActiveAWGConfigWithoutNegotiate(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	amneziaCache := filepath.Join(cacheDir, "amnezia")
	singboxPath := filepath.Join(dir, "sing-box_amnezia.json")
	awgPath := filepath.Join(dir, "awg_amnezia.json")
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.MkdirAll(amneziaCache, 0o700); err != nil {
		t.Fatal(err)
	}

	// Write a valid 0600 active AWG runtime config pinned on synthetic endpoint :51820.
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	activeAWG := awg.RuntimeConfig{
		Listen:              "127.0.0.1:20809",
		MTU:                 1280,
		Addresses:           []string{"10.8.1.2/32"},
		DNS:                 []string{"1.1.1.1", "8.8.4.4"},
		Endpoint:            "198.51.100.10:51820",
		PrivateKey:          key(1),
		PublicKey:           key(2),
		PresharedKey:        key(3),
		AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
		PersistentKeepalive: "25",
		Jc:                  4,
		Jmin:                40,
		Jmax:                70,
		S1:                  10,
		S2:                  20,
		S3:                  30,
		S4:                  40,
		H1:                  "100-200",
		H2:                  "300",
		H3:                  "400",
		H4:                  "500",
	}
	if err := awg.WriteRuntimeConfig(awgPath, activeAWG); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singboxPath, []byte(`{"previous":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed catalog cache with Amnezia Premium v2 gateway profile.
	catalogProfile := model.Profile{
		ID:          "amnezia-us-west",
		Name:        "USA West",
		CountryCode: "US",
		Protocol:    "amnezia-awg",
		Network:     "udp",
		Query: map[string]string{
			"amnezia_gateway":             "v2",
			"amnezia_server_country_code": "us-west",
			"amnezia_service_protocol":    "awg",
		},
	}
	if err := subscription.SaveCache(amneziaCache, subscription.CacheSnapshot{
		SourceURL:     "keychain://wave-tun/amnezia/key",
		SourceMode:    config.SourceModeAmnezia,
		FetchedAt:     time.Now().UTC(),
		PayloadFormat: "amnezia-premium-v2",
		Profiles:      []model.Profile{catalogProfile},
	}); err != nil {
		t.Fatal(err)
	}

	_, cfg := stackCLIConfig(t)
	cfg.CacheDir = cacheDir
	cfg.Network.Mode = config.RenderModeTun
	cfg.Servers = map[string]config.ServerConfig{
		"amnezia": {
			Source: config.SourceConfig{
				Mode: config.SourceModeAmnezia,
				Auth: &config.SourceAuthConfig{Mode: "keychain", Record: "amnezia/key"},
			},
			CacheDir: amneziaCache,
			Artifacts: &config.ArtifactsConfig{
				SingboxConfigPath: singboxPath,
				AWGConfigPath:     awgPath,
			},
			Engine: &config.EngineConfig{Type: config.EngineSingbox},
			Profiles: map[string]config.ProfileConfig{
				"us":      {Selector: "amnezia-us-west"},
				"us-east": {Selector: "amnezia-us-east"},
			},
		},
	}
	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgData, 0o600); err != nil {
		t.Fatal(err)
	}

	// Stub hooks: trap Amnezia gateway HTTP calls so any NegotiateConfig attempt fails.
	trap := &trapRoundTripper{}
	prevGW := amneziaGatewayClientFunc
	prevLookup := lookPathFunc
	prevLaunch := resolveLaunchModeCLI
	prevCur := currentSessionStateForSelection
	prevAWGExe := awgSidecarExecutableFunc
	prevStop := stopCurrentSessionFunc
	prevStart := startSessionFunc
	t.Cleanup(func() {
		amneziaGatewayClientFunc = prevGW
		lookPathFunc = prevLookup
		resolveLaunchModeCLI = prevLaunch
		currentSessionStateForSelection = prevCur
		awgSidecarExecutableFunc = prevAWGExe
		stopCurrentSessionFunc = prevStop
		startSessionFunc = prevStart
	})
	amneziaGatewayClientFunc = func() *amnezia.GatewayClient {
		return &amnezia.GatewayClient{
			Endpoint:            "https://gateway.example.invalid/",
			HTTPClient:          &http.Client{Transport: trap},
			S3PrimaryEndpoints:  []string{},
			S3FallbackEndpoints: []string{},
		}
	}
	lookPathFunc = func(string) (string, error) { return "/fake/sing-box", nil }
	resolveLaunchModeCLI = func(string, config.PrivilegedLaunchConfig) (string, error) { return config.LaunchModeDirect, nil }
	awgSidecarExecutableFunc = func() (string, error) { return "/fake/wave-tun", nil }

	activeSess := &session.CurrentSession{
		ID:              "20261201T122319Z",
		PID:             4242,
		Engine:          config.EngineAWG,
		InterfaceName:   "utun233",
		ConfigPath:      singboxPath,
		ProfileID:       "amnezia-us-west",
		ProfileName:     "USA West",
		ProfileEndpoint: "198.51.100.10:51820",
		ResolvedServer:  "amnezia",
		ResolvedAlias:   "us",
	}
	sessAlive := true
	currentSessionStateForSelection = func(string, config.PrivilegedLaunchConfig) (*session.CurrentSession, string, bool, error) {
		if !sessAlive {
			return nil, "inactive", false, nil
		}
		cp := *activeSess
		return &cp, "active", true, nil
	}
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		cp := *activeSess
		return &cp, "stopped", nil
	}
	var startedProfile model.Profile
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		startedProfile = profile
		return session.CurrentSession{
			ID:            "20261205T122734Z",
			PID:           4243,
			Engine:        options.Engine,
			InterfaceName: "utun233",
			ConfigPath:    configPath,
		}, nil
	}

	// 1. Positive: reconcileStackTUN with drifted overlay fragments reuses active :51820 AWG config
	// and NEVER invokes NegotiateConfig().
	spec := stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"}
	st, err := New(io.Discard, io.Discard).reconcileStackTUN(
		context.Background(), cfg, cfgPath, spec,
		stack.RoutingFragment{RouteExcludes: []string{"203.0.113.55/32"}, DirectProcess: []string{"openconnect"}},
		stack.DNSFragment{Domains: []string{"corp.example.invalid"}, Nameservers: []string{"10.20.0.99"}, Interface: "utun8"},
	)
	if err != nil {
		t.Fatalf("reconcileStackTUN() error = %v", err)
	}
	if !st.Active || st.Status != "active" {
		t.Fatalf("unexpected reconciled member state: %+v", st)
	}
	if trap.calls.Load() != 0 {
		t.Fatalf("NegotiateConfig gateway called %d times during fragment reconcile, want 0", trap.calls.Load())
	}
	if startedProfile.Host != "198.51.100.10" || startedProfile.Port != 51820 {
		t.Fatalf("reconciled profile endpoint = %s:%d, want preserved 198.51.100.10:51820", startedProfile.Host, startedProfile.Port)
	}
	gotAWG, err := awg.ReadRuntimeConfig(awgPath)
	if err != nil {
		t.Fatalf("ReadRuntimeConfig() error = %v", err)
	}
	if gotAWG.Endpoint != "198.51.100.10:51820" || gotAWG.PrivateKey != activeAWG.PrivateKey || gotAWG.PublicKey != activeAWG.PublicKey {
		t.Fatalf("AWG config mutated during reconcile: got endpoint=%s", gotAWG.Endpoint)
	}
	gotSingbox, err := os.ReadFile(singboxPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.51.100.10/32", "203.0.113.55/32", "corp.example.invalid", "10.20.0.99", "utun8"} {
		if !bytes.Contains(gotSingbox, []byte(want)) {
			t.Fatalf("reconciled sing-box config missing %q", want)
		}
	}

	// 2. Negative controls for tryReuseActiveAWGRuntime:
	eff, _, err := cfg.Effective(config.SelectionOptions{Server: "amnezia", Profile: "us"})
	if err != nil {
		t.Fatal(err)
	}
	// (a) Non-reconcile start/recovery (reuseActiveAWG=false) must NOT reuse.
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: false}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must return false when reuseActiveAWG=false")
	}
	// (b) Different profile alias must NOT reuse.
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us-east", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse alias mismatch")
	}
	// (c) Dead session must NOT reuse.
	sessAlive = false
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse inactive session")
	}
	sessAlive = true
	// (d) Endpoint mismatch between live session and overwritten awg.json must NOT reuse.
	activeSess.ProfileEndpoint = "198.51.100.99:51829"
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse mismatched session vs awg.json endpoint")
	}
	activeSess.ProfileEndpoint = "198.51.100.10:51820"
	// (e) Endpoint on dead-endpoint cooldown must NOT reuse.
	if err := awg.MarkEndpointDead(eff.CacheDir, "198.51.100.10:51820", "amnezia/us", "handshake_timeout", time.Hour, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse endpoint on cooldown")
	}
	_ = awg.ClearEndpointCooldown(eff.CacheDir, "198.51.100.10:51820", time.Now().UTC())
	// (f) Active sibling profile must carry its true ID/server code and respect eligibleCatalog exclusions.
	eastCatalog := model.Profile{
		ID: "amnezia-us-east", Name: "USA East", CountryCode: "US",
		Query: map[string]string{"amnezia_gateway": "v2", "amnezia_server_country_code": "us-east", "amnezia_service_protocol": "awg"},
	}
	activeSess.ProfileID = "amnezia-us-east"
	activeSess.ProfileName = "USA East"
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, []model.Profile{catalogProfile}); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse active sibling excluded from eligibleCatalog")
	}
	reusedEast, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, []model.Profile{catalogProfile, eastCatalog})
	if !ok {
		t.Fatal("tryReuseActiveAWGRuntime should reuse eligible active sibling")
	}
	if reusedEast.ID != "amnezia-us-east" || reusedEast.Query["amnezia_server_country_code"] != "us-east" {
		t.Fatalf("tryReuseActiveAWGRuntime ran East under wrong identity: id=%q code=%q", reusedEast.ID, reusedEast.Query["amnezia_server_country_code"])
	}
	activeSess.ProfileID = "amnezia-us-west"
	activeSess.ProfileName = "USA West"
	// (g) World-readable AWG config permissions must NOT be reused.
	if err := os.Chmod(awgPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse non-0600 AWG config file")
	}
}
