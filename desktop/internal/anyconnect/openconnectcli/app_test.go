package openconnectcli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/keychain"
	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnect"
	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
)

func TestResolveCredentials_UsesKeychainBackedUsernamePasswordAndTOTP(t *testing.T) {
	original := keychainGet
	t.Cleanup(func() {
		keychainGet = original
	})

	values := map[string]string{
		"corp-vpn/username":    "alice",
		"corp-vpn/password":    "secret-password",
		"corp-vpn/totp_secret": "totp-secret",
	}
	keychainGet = func(account string) (string, error) {
		value, ok := values[account]
		if !ok {
			return "", fmt.Errorf("missing %s", account)
		}
		return value, nil
	}

	username, password, totp, err := resolveCredentials("", "", "", openconnectcfg.AuthConfig{
		UsernameKeychainAccount: "corp-vpn/username",
		PasswordKeychainAccount: "corp-vpn/password",
		SecondFactor: &openconnectcfg.SecondFactorConfig{
			Mode:                openconnectcfg.SecondFactorModeTOTPAuto,
			TOTPKeychainAccount: "corp-vpn/totp_secret",
		},
	}, openconnectcfg.SecondFactorModeTOTPAuto, false)
	if err != nil {
		t.Fatalf("resolveCredentials returned error: %v", err)
	}
	if username != "alice" {
		t.Fatalf("username = %q, want %q", username, "alice")
	}
	if password != "secret-password" {
		t.Fatalf("password = %q, want %q", password, "secret-password")
	}
	if totp != "totp-secret" {
		t.Fatalf("totp = %q, want %q", totp, "totp-secret")
	}
}

func TestHelperStatusPrintsVPNCoreRequestSnapshot(t *testing.T) {
	previous := inspectPrivilegedHelperOpenConnectCLI
	inspectPrivilegedHelperOpenConnectCLI = func(openconnect.PrivilegedHelperConfig) (openconnect.PrivilegedHelperStatus, error) {
		return openconnect.PrivilegedHelperStatus{
			Label:      "works.relux.vpn-core",
			PlistPath:  "/Library/LaunchDaemons/works.relux.vpn-core.plist",
			SocketPath: "/var/run/works.relux.vpn-core.sock",
			Reachable:  true,
			DaemonPID:  42,
			HelperSnapshot: &openconnect.HelperSnapshot{
				ActiveRequests: []openconnect.RequestSnapshot{{Action: "resolver.cleanup", AgeMillis: 5100}},
				QueuedRequests: []openconnect.RequestSnapshot{},
				LastCompletedRequest: &openconnect.CompletedRequestSnapshot{
					Action:         "signal",
					Outcome:        "ok",
					DurationMillis: 1,
					AgeMillis:      9,
				},
			},
		}, nil
	}
	t.Cleanup(func() {
		inspectPrivilegedHelperOpenConnectCLI = previous
	})

	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run([]string{"helper", "status"})
	if exitCode != 0 {
		t.Fatalf("helper status exit code = %d, stderr = %q", exitCode, stderr.String())
	}
	for _, want := range []string{
		"active_requests: resolver.cleanup(age=5100ms)",
		"queued_requests: none",
		"last_completed_request: signal(outcome=ok,duration=1ms,age=9ms)",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("helper status output missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestRunSetupWritesConfigAndSeedsKeychainPlaceholders(t *testing.T) {
	originalSet := keychainSetWithOptions
	originalExists := keychainExists
	originalGet := keychainGet
	originalResolve := resolveSetupHostEntry
	originalHome := userHomeDirOpenConnect
	t.Cleanup(func() {
		keychainSetWithOptions = originalSet
		keychainExists = originalExists
		keychainGet = originalGet
		resolveSetupHostEntry = originalResolve
		userHomeDirOpenConnect = originalHome
	})

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	app := New(&stdout, &stderr)
	configPath := filepath.Join(t.TempDir(), "openconnect.json")

	type keychainWrite struct {
		Value   string
		Label   string
		Kind    string
		Comment string
	}
	writes := map[string]keychainWrite{}
	keychainSetWithOptions = func(account, value string, options keychain.SetOptions) error {
		writes[account] = keychainWrite{
			Value:   value,
			Label:   options.Label,
			Kind:    options.Kind,
			Comment: options.Comment,
		}
		return nil
	}
	keychainExists = func(account string) bool {
		return false
	}
	keychainGet = func(account string) (string, error) {
		return "", fmt.Errorf("unexpected get %s", account)
	}
	userHomeDirOpenConnect = func() (string, error) {
		return t.TempDir(), nil
	}
	resolveSetupHostEntry = func(paths []string, selector string) (openconnect.HostEntry, error) {
		if selector != "Corp VPN" {
			t.Fatalf("selector = %q, want %q", selector, "Corp VPN")
		}
		return openconnect.HostEntry{
			Name:    "Corp VPN",
			Address: "vpn.example.com/engineering",
		}, nil
	}

	exitCode := app.Run([]string{"setup", "--config", configPath, "--vpn-name", "Corp VPN"})
	if exitCode != 0 {
		t.Fatalf("Run(setup) exitCode = %d, want 0, stderr=%s", exitCode, stderr.String())
	}
	if got := writes["vpn-example-com-engineering/username"].Value; got != "REPLACE_ME_USERNAME" {
		t.Fatalf("username placeholder = %q", got)
	}
	if got := writes["vpn-example-com-engineering/password"].Value; got != "REPLACE_ME_PASSWORD" {
		t.Fatalf("password placeholder = %q", got)
	}
	if got := writes["vpn-example-com-engineering/totp_secret"].Value; got != "REPLACE_ME_TOTP_SECRET" {
		t.Fatalf("totp placeholder = %q", got)
	}
	if got := writes["vpn-example-com-engineering/password"].Label; got != "multi-tun password (vpn.example.com/engineering)" {
		t.Fatalf("password label = %q", got)
	}
	if got := writes["vpn-example-com-engineering/totp_secret"].Label; got != "multi-tun TOTP secret (vpn.example.com/engineering)" {
		t.Fatalf("totp label = %q", got)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("ReadFile(configPath) error = %v", err)
	}
	if !strings.Contains(string(raw), `"server_url": "vpn.example.com/engineering"`) {
		t.Fatalf("config missing server_url: %s", string(raw))
	}
	if !strings.Contains(string(raw), `"second_factor"`) || !strings.Contains(string(raw), `"mode": "totp_auto"`) {
		t.Fatalf("config missing second_factor totp_auto: %s", string(raw))
	}
	if !strings.Contains(stdout.String(), "config: "+configPath) {
		t.Fatalf("stdout = %q, want config path", stdout.String())
	}
	if !strings.Contains(stdout.String(), "second_factor_mode: totp_auto") {
		t.Fatalf("stdout = %q, want second_factor_mode", stdout.String())
	}
}

func TestRunSetupPreservesExistingSecretsWhileRefreshingMetadata(t *testing.T) {
	originalSet := keychainSetWithOptions
	originalExists := keychainExists
	originalGet := keychainGet
	t.Cleanup(func() {
		keychainSetWithOptions = originalSet
		keychainExists = originalExists
		keychainGet = originalGet
	})

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	app := New(&stdout, &stderr)
	configPath := filepath.Join(t.TempDir(), "openconnect.json")

	type keychainWrite struct {
		Value string
		Label string
	}
	writes := map[string]keychainWrite{}
	keychainExists = func(account string) bool {
		return true
	}
	keychainGet = func(account string) (string, error) {
		return "secret-for-" + account, nil
	}
	keychainSetWithOptions = func(account, value string, options keychain.SetOptions) error {
		writes[account] = keychainWrite{Value: value, Label: options.Label}
		return nil
	}

	exitCode := app.Run([]string{
		"setup",
		"--config", configPath,
		"--vpn-name", "Corp VPN",
		"--server-url", "vpn.example.com/engineering",
	})
	if exitCode != 0 {
		t.Fatalf("Run(setup) exitCode = %d, want 0, stderr=%s", exitCode, stderr.String())
	}
	if got := writes["vpn-example-com-engineering/password"].Value; got != "secret-for-vpn-example-com-engineering/password" {
		t.Fatalf("password value = %q", got)
	}
	if got := writes["vpn-example-com-engineering/password"].Label; got != "multi-tun password (vpn.example.com/engineering)" {
		t.Fatalf("password label = %q", got)
	}
}

func TestRunSetupRequiresVPNName(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	app := New(&stdout, &stderr)
	exitCode := app.Run([]string{"setup"})
	if exitCode != 1 {
		t.Fatalf("Run(setup) exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), "--vpn-name or --profile is required") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestResolveCredentials_PrefersExplicitValuesAndFallsBackToPlainUsername(t *testing.T) {
	original := keychainGet
	t.Cleanup(func() {
		keychainGet = original
	})

	keychainGet = func(account string) (string, error) {
		return "from-keychain-" + account, nil
	}

	username, password, totp, err := resolveCredentials("flag-user", "flag-pass", "flag-totp", openconnectcfg.AuthConfig{
		Username:                "config-user",
		UsernameKeychainAccount: "corp-vpn/username",
		PasswordKeychainAccount: "corp-vpn/password",
		TOTPKeychainAccount:     "corp-vpn/totp_secret",
	}, openconnectcfg.SecondFactorModeTOTPAuto, false)
	if err != nil {
		t.Fatalf("resolveCredentials returned error: %v", err)
	}
	if username != "flag-user" {
		t.Fatalf("username = %q, want %q", username, "flag-user")
	}
	if password != "flag-pass" {
		t.Fatalf("password = %q, want %q", password, "flag-pass")
	}
	if totp != "flag-totp" {
		t.Fatalf("totp = %q, want %q", totp, "flag-totp")
	}

	username, password, totp, err = resolveCredentials("", "", "", openconnectcfg.AuthConfig{
		Username: "config-user",
	}, "", false)
	if err != nil {
		t.Fatalf("resolveCredentials returned error: %v", err)
	}
	if username != "config-user" {
		t.Fatalf("plain username fallback = %q, want %q", username, "config-user")
	}
	if password != "" {
		t.Fatalf("password = %q, want empty", password)
	}
	if totp != "" {
		t.Fatalf("totp = %q, want empty", totp)
	}
}

func TestResolveCredentials_ManualOTPIgnoresConfiguredAndExplicitTOTP(t *testing.T) {
	original := keychainGet
	t.Cleanup(func() {
		keychainGet = original
	})

	keychainGet = func(account string) (string, error) {
		if account == "corp-vpn/totp_secret" {
			t.Fatal("keychainGet called for TOTP in manual_otp mode")
		}
		return "from-keychain-" + account, nil
	}

	username, password, totp, err := resolveCredentials("alice", "secret", "flag-totp", openconnectcfg.AuthConfig{
		SecondFactor: &openconnectcfg.SecondFactorConfig{
			Mode:                openconnectcfg.SecondFactorModeManualOTP,
			TOTPKeychainAccount: "corp-vpn/totp_secret",
		},
	}, openconnectcfg.SecondFactorModeManualOTP, false)
	if err != nil {
		t.Fatalf("resolveCredentials returned error: %v", err)
	}
	if username != "alice" || password != "secret" {
		t.Fatalf("credentials = %q/%q, want alice/secret", username, password)
	}
	if totp != "" {
		t.Fatalf("totp = %q, want empty in manual_otp mode", totp)
	}
}

func TestResolveSecondFactorModeUsesNestedConfigAndLegacyFallback(t *testing.T) {
	mode, err := resolveSecondFactorMode("", openconnectcfg.AuthConfig{
		SecondFactor: &openconnectcfg.SecondFactorConfig{
			Mode:                openconnectcfg.SecondFactorModeManualOTP,
			TOTPKeychainAccount: "corp-vpn/totp_secret",
		},
		TOTPKeychainAccount: "legacy/totp_secret",
	})
	if err != nil {
		t.Fatalf("resolveSecondFactorMode returned error: %v", err)
	}
	if mode != openconnectcfg.SecondFactorModeManualOTP {
		t.Fatalf("mode = %q, want manual_otp", mode)
	}

	mode, err = resolveSecondFactorMode("", openconnectcfg.AuthConfig{
		TOTPKeychainAccount: "legacy/totp_secret",
	})
	if err != nil {
		t.Fatalf("resolveSecondFactorMode returned error: %v", err)
	}
	if mode != openconnectcfg.SecondFactorModeTOTPAuto {
		t.Fatalf("legacy mode = %q, want totp_auto", mode)
	}

	_, err = resolveSecondFactorMode("bogus", openconnectcfg.AuthConfig{})
	if err == nil {
		t.Fatal("resolveSecondFactorMode error = nil, want unsupported mode")
	}
}

func TestStartAlias_UsesStartFailurePrefix(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	app := New(&stdout, &stderr)

	missingConfig := filepath.Join(t.TempDir(), "missing.json")
	exitCode := app.Run([]string{"start", "--config", missingConfig})
	if exitCode != 1 {
		t.Fatalf("Run(start) exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), "start failed:") {
		t.Fatalf("stderr = %q, want start failure prefix", stderr.String())
	}
}

func TestDeriveStatusViewPrefersOpenConnectRuntime(t *testing.T) {
	t.Parallel()

	view := deriveStatusView(
		"disconnected",
		nil,
		&openconnect.RuntimeStatus{
			PID:       30870,
			Interface: "utun8",
			Uptime:    "00:36",
		},
	)

	if view.State != openconnect.StateConnected {
		t.Fatalf("State = %q, want %q", view.State, openconnect.StateConnected)
	}
	if view.StateSource != "openconnect_runtime" {
		t.Fatalf("StateSource = %q, want %q", view.StateSource, "openconnect_runtime")
	}
	if view.Duration != "00:36" {
		t.Fatalf("Duration = %q, want %q", view.Duration, "00:36")
	}
	if view.CiscoState != openconnect.StateDisconnected {
		t.Fatalf("CiscoState = %q, want %q", view.CiscoState, openconnect.StateDisconnected)
	}
}

func TestDeriveStatusViewFallsBackToCiscoInfo(t *testing.T) {
	t.Parallel()

	view := deriveStatusView(
		openconnect.StateDisconnected,
		&openconnect.ConnectionInfo{
			State:    openconnect.StateConnected,
			Duration: "01:23:45",
		},
		nil,
	)

	if view.State != openconnect.StateConnected {
		t.Fatalf("State = %q, want %q", view.State, openconnect.StateConnected)
	}
	if view.StateSource != "cisco_cli" {
		t.Fatalf("StateSource = %q, want %q", view.StateSource, "cisco_cli")
	}
	if view.Duration != "01:23:45" {
		t.Fatalf("Duration = %q, want %q", view.Duration, "01:23:45")
	}
	if view.CiscoState != "" {
		t.Fatalf("CiscoState = %q, want empty", view.CiscoState)
	}
}

type statusTestDependencies struct {
	detectState    func() (openconnect.State, string, error)
	connectionInfo func() (*openconnect.ConnectionInfo, string, error)
	currentRuntime func() (*openconnect.RuntimeStatus, error)
	listProfiles   func() ([]openconnect.CLIProfile, string, error)
	currentSession func(string) (*openconnect.CurrentSession, string, bool, error)
}

func installStatusTestDependencies(t *testing.T, dependencies statusTestDependencies) {
	t.Helper()
	originalDetectState := detectStateOpenConnectCLI
	originalConnectionInfo := getConnectionInfoOpenConnectCLI
	originalCurrentRuntime := currentRuntimeOpenConnectCLI
	originalListProfiles := listProfilesOpenConnectCLI
	originalCurrentSession := currentSessionStateOpenConnectCLI
	t.Cleanup(func() {
		detectStateOpenConnectCLI = originalDetectState
		getConnectionInfoOpenConnectCLI = originalConnectionInfo
		currentRuntimeOpenConnectCLI = originalCurrentRuntime
		listProfilesOpenConnectCLI = originalListProfiles
		currentSessionStateOpenConnectCLI = originalCurrentSession
	})

	detectStateOpenConnectCLI = dependencies.detectState
	getConnectionInfoOpenConnectCLI = dependencies.connectionInfo
	currentRuntimeOpenConnectCLI = dependencies.currentRuntime
	listProfilesOpenConnectCLI = dependencies.listProfiles
	currentSessionStateOpenConnectCLI = dependencies.currentSession
}

func statusTestPaths(t *testing.T) (configPath, cacheDir string, args []string) {
	t.Helper()
	root := t.TempDir()
	configPath = filepath.Join(root, "openconnect.json")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}
	cacheDir = filepath.Join(root, "cache")
	return configPath, cacheDir, []string{"status", "--config", configPath, "--cache-dir", cacheDir}
}

func TestRunStatusContinuesAfterCiscoStateTimeout(t *testing.T) {
	// Proves a Cisco state timeout is non-fatal, shows the recorded live OpenConnect session and reason, and skips later Cisco probes.
	connectionInfoCalls := 0
	listProfilesCalls := 0
	installStatusTestDependencies(t, statusTestDependencies{
		detectState: func() (openconnect.State, string, error) {
			return openconnect.StateUnknown, "/opt/cisco/anyconnect/bin/vpn", fmt.Errorf("vpn state timed out after 25ms")
		},
		connectionInfo: func() (*openconnect.ConnectionInfo, string, error) {
			connectionInfoCalls++
			return nil, "", nil
		},
		currentRuntime: func() (*openconnect.RuntimeStatus, error) {
			return &openconnect.RuntimeStatus{PID: 4242, Interface: "utun8", Uptime: "00:36"}, nil
		},
		listProfiles: func() ([]openconnect.CLIProfile, string, error) {
			listProfilesCalls++
			return nil, "", nil
		},
		currentSession: func(string) (*openconnect.CurrentSession, string, bool, error) {
			return &openconnect.CurrentSession{
				ID:        "20261020T080000Z",
				Mode:      openconnect.ConnectModeSplitInclude,
				Server:    "vpn.example.com/outside",
				StartedAt: time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC),
				Interface: "utun8",
			}, "active", true, nil
		},
	})

	_, _, args := statusTestPaths(t)
	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run(args)

	if exitCode != 0 {
		t.Fatalf("Run(status) exitCode = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	if connectionInfoCalls != 0 {
		t.Fatalf("GetConnectionInfo calls = %d, want 0 after DetectState timeout", connectionInfoCalls)
	}
	if listProfilesCalls != 0 {
		t.Fatalf("ListProfiles calls = %d, want 0 after DetectState timeout", listProfilesCalls)
	}
	for _, want := range []string{
		"session: active\n",
		"session_id: 20261020T080000Z\n",
		"session_server: vpn.example.com/outside\n",
		"cisco agent unavailable: vpn state timed out after 25ms\n",
		"state: connected\n",
		"state_source: openconnect_runtime\n",
		"openconnect_pid: 4242\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("Run(status) stderr = %q, want empty", stderr.String())
	}
}

func TestRunStatusContinuesAfterCiscoConnectionInfoExecError(t *testing.T) {
	// Proves a Cisco vpn stats exec error is non-fatal, reports the reason, skips profiles, and does not hide a live OpenConnect runtime.
	installStatusTestDependencies(t, statusTestDependencies{
		detectState: func() (openconnect.State, string, error) {
			return openconnect.StateDisconnected, "/opt/cisco/anyconnect/bin/vpn", nil
		},
		connectionInfo: func() (*openconnect.ConnectionInfo, string, error) {
			return nil, "/opt/cisco/anyconnect/bin/vpn", fmt.Errorf("running vpn stats: executable failed")
		},
		currentRuntime: func() (*openconnect.RuntimeStatus, error) {
			return &openconnect.RuntimeStatus{PID: 4242, Interface: "utun8"}, nil
		},
		listProfiles: func() ([]openconnect.CLIProfile, string, error) {
			t.Fatal("ListProfiles called after GetConnectionInfo exec error")
			return nil, "", nil
		},
		currentSession: func(string) (*openconnect.CurrentSession, string, bool, error) {
			return &openconnect.CurrentSession{ID: "20261020T080000Z", Mode: openconnect.ConnectModeFull, Server: "vpn.example.com"}, "active", true, nil
		},
	})

	_, _, args := statusTestPaths(t)
	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run(args)

	if exitCode != 0 {
		t.Fatalf("Run(status) exitCode = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	for _, want := range []string{
		"session_id: 20261020T080000Z\n",
		"cisco agent unavailable: running vpn stats: executable failed\n",
		"state_source: openconnect_runtime\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestRunStatusContinuesAfterCiscoProfilesExecError(t *testing.T) {
	// Proves a Cisco vpn hosts exec error is non-fatal, reports the reason, and preserves the state already obtained from healthy Cisco probes.
	installStatusTestDependencies(t, statusTestDependencies{
		detectState: func() (openconnect.State, string, error) {
			return openconnect.StateConnected, "/opt/cisco/anyconnect/bin/vpn", nil
		},
		connectionInfo: func() (*openconnect.ConnectionInfo, string, error) {
			return &openconnect.ConnectionInfo{State: openconnect.StateConnected}, "/opt/cisco/anyconnect/bin/vpn", nil
		},
		currentRuntime: func() (*openconnect.RuntimeStatus, error) { return nil, nil },
		listProfiles: func() ([]openconnect.CLIProfile, string, error) {
			return nil, "/opt/cisco/anyconnect/bin/vpn", fmt.Errorf("running vpn hosts: executable failed")
		},
		currentSession: func(string) (*openconnect.CurrentSession, string, bool, error) {
			return nil, "none", false, nil
		},
	})

	_, _, args := statusTestPaths(t)
	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run(args)

	if exitCode != 0 {
		t.Fatalf("Run(status) exitCode = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	for _, want := range []string{
		"cisco agent unavailable: running vpn hosts: executable failed\n",
		"state: connected\n",
		"cli_profiles: 0\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestRunStatusCiscoNotInstalledOutputUnchanged(t *testing.T) {
	// Proves the Cisco-not-installed status path retains its exact pre-change output and exit code.
	installStatusTestDependencies(t, statusTestDependencies{
		detectState: func() (openconnect.State, string, error) {
			return openconnect.StateNotInstalled, "", nil
		},
		connectionInfo: func() (*openconnect.ConnectionInfo, string, error) { return nil, "", nil },
		currentRuntime: func() (*openconnect.RuntimeStatus, error) { return nil, nil },
		listProfiles:   func() ([]openconnect.CLIProfile, string, error) { return nil, "", nil },
		currentSession: func(string) (*openconnect.CurrentSession, string, bool, error) {
			return nil, "none", false, nil
		},
	})

	configPath, cacheDir, args := statusTestPaths(t)
	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run(args)
	want := fmt.Sprintf("config: %s\ncache_dir: %s\nsession: none\nvpn_binary: missing\nstate: not_installed\nstate_source: cisco_cli\ncli_profiles: 0\n", configPath, cacheDir)

	if exitCode != 0 {
		t.Fatalf("Run(status) exitCode = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	if stdout.String() != want {
		t.Fatalf("Run(status) output changed:\n--- got ---\n%s--- want ---\n%s", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("Run(status) stderr = %q, want empty", stderr.String())
	}
}

func TestRunStatusCiscoHealthyOutputUnchanged(t *testing.T) {
	// Proves the healthy Cisco status path retains its exact pre-change output and exit code.
	installStatusTestDependencies(t, statusTestDependencies{
		detectState: func() (openconnect.State, string, error) {
			return openconnect.StateConnected, "/opt/cisco/anyconnect/bin/vpn", nil
		},
		connectionInfo: func() (*openconnect.ConnectionInfo, string, error) {
			return &openconnect.ConnectionInfo{
				State:      openconnect.StateConnected,
				ServerAddr: "vpn.example.com",
				Duration:   "01:23:45",
				ClientAddr: "192.0.2.42",
				TunnelMode: "Split Tunnel",
			}, "/opt/cisco/anyconnect/bin/vpn", nil
		},
		currentRuntime: func() (*openconnect.RuntimeStatus, error) { return nil, nil },
		listProfiles: func() ([]openconnect.CLIProfile, string, error) {
			return []openconnect.CLIProfile{{Name: "Corp Primary"}, {Name: "Corp Backup"}}, "/opt/cisco/anyconnect/bin/vpn", nil
		},
		currentSession: func(string) (*openconnect.CurrentSession, string, bool, error) {
			return nil, "none", false, nil
		},
	})

	configPath, cacheDir, args := statusTestPaths(t)
	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run(args)
	want := fmt.Sprintf("config: %s\ncache_dir: %s\nsession: none\nvpn_binary: /opt/cisco/anyconnect/bin/vpn\nstate: connected\nstate_source: cisco_cli\nserver: vpn.example.com\nclient_addr: 192.0.2.42\ntunnel_mode: Split Tunnel\nduration: 01:23:45\ncli_profiles: 2\n- Corp Primary\n- Corp Backup\n", configPath, cacheDir)

	if exitCode != 0 {
		t.Fatalf("Run(status) exitCode = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	if stdout.String() != want {
		t.Fatalf("Run(status) output changed:\n--- got ---\n%s--- want ---\n%s", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("Run(status) stderr = %q, want empty", stderr.String())
	}
}

func TestRunStatusKeepsOpenConnectRuntimeErrorsFatal(t *testing.T) {
	// Proves a real OpenConnect runtime-state error still exits 1 even when every Cisco probe succeeds.
	installStatusTestDependencies(t, statusTestDependencies{
		detectState:    func() (openconnect.State, string, error) { return openconnect.StateDisconnected, "", nil },
		connectionInfo: func() (*openconnect.ConnectionInfo, string, error) { return nil, "", nil },
		currentRuntime: func() (*openconnect.RuntimeStatus, error) { return nil, fmt.Errorf("runtime state unreadable") },
		listProfiles:   func() ([]openconnect.CLIProfile, string, error) { return nil, "", nil },
		currentSession: func(string) (*openconnect.CurrentSession, string, bool, error) {
			t.Fatal("currentSession called after runtime error")
			return nil, "", false, nil
		},
	})

	_, _, args := statusTestPaths(t)
	var stdout, stderr bytes.Buffer
	exitCode := New(&stdout, &stderr).Run(args)

	if exitCode != 1 {
		t.Fatalf("Run(status) exitCode = %d, want 1", exitCode)
	}
	if stderr.String() != "status failed: runtime state unreadable\n" {
		t.Fatalf("Run(status) stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("Run(status) stdout = %q, want empty", stdout.String())
	}
}

func TestParseRunOptionsUsesSplitIncludeDefaultsFromConfig(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_profile": "Work Outside extended",
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8", "172.16.0.0/12"],
    "vpn_domains": ["corp.example", "branch.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.mode != openconnect.ConnectModeSplitInclude {
		t.Fatalf("mode = %q, want %q", options.mode, openconnect.ConnectModeSplitInclude)
	}
	if !reflect.DeepEqual(options.includeRoutes, []string{"10.0.0.0/8", "172.16.0.0/12"}) {
		t.Fatalf("includeRoutes = %#v", options.includeRoutes)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"corp.example", "branch.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.23.16.4", "10.23.0.23"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsMergesCLIWithSplitIncludeDefaults(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"--route", "172.16.0.0/12",
		"--route", "10.0.0.0/8",
		"--vpn-domains", "branch.example,corp.example,workspace.example",
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if !reflect.DeepEqual(options.includeRoutes, []string{"10.0.0.0/8", "172.16.0.0/12"}) {
		t.Fatalf("includeRoutes = %#v", options.includeRoutes)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"corp.example", "branch.example", "workspace.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.23.16.4", "10.23.0.23"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsUsesProfileSpecificSplitIncludeOverrides(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_profile": "Work Outside extended",
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  },
  "profiles": {
    "Work Outside extended": {
      "split_include": {
        "routes": ["172.16.0.0/12"],
        "vpn_domains": ["services.corp.example"],
        "nameservers": ["10.24.60.8"]
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.profile != "Work Outside extended" {
		t.Fatalf("profile = %q, want %q", options.profile, "Work Outside extended")
	}
	if !reflect.DeepEqual(options.includeRoutes, []string{"172.16.0.0/12"}) {
		t.Fatalf("includeRoutes = %#v", options.includeRoutes)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"services.corp.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.24.60.8"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsUsesServerSpecificSplitIncludeOverrides(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "split_include": {
        "routes": ["11.0.0.0/8"],
        "vpn_domains": ["outside.corp.example"],
        "nameservers": ["10.24.60.197"]
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"--server", "vpn-gw2.corp.example/outside",
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if !reflect.DeepEqual(options.includeRoutes, []string{"11.0.0.0/8"}) {
		t.Fatalf("includeRoutes = %#v", options.includeRoutes)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"outside.corp.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.24.60.197"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsUsesServerSpecificAuthOverrides(t *testing.T) {
	original := keychainGet
	t.Cleanup(func() {
		keychainGet = original
	})

	values := map[string]string{
		"server/username": "alice",
		"server/password": "secret-password",
		"global/totp":     "totp-secret",
	}
	keychainGet = func(account string) (string, error) {
		value, ok := values[account]
		if !ok {
			return "", fmt.Errorf("missing %s", account)
		}
		return value, nil
	}

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "auth": {
    "username_keychain_account": "global/username",
    "password_keychain_account": "global/password",
    "totp_secret_keychain_account": "global/totp"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "auth": {
        "username_keychain_account": "server/username",
        "password_keychain_account": "server/password"
      },
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include"
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.username != "alice" {
		t.Fatalf("username = %q, want %q", options.username, "alice")
	}
	if options.password != "secret-password" {
		t.Fatalf("password = %q, want %q", options.password, "secret-password")
	}
	if options.totpSecret != "totp-secret" {
		t.Fatalf("totpSecret = %q, want %q", options.totpSecret, "totp-secret")
	}
}

func TestParseRunOptionsManualSecondFactorDoesNotResolveTOTP(t *testing.T) {
	original := keychainGet
	t.Cleanup(func() {
		keychainGet = original
	})

	values := map[string]string{
		"server/username": "alice",
		"server/password": "secret-password",
	}
	keychainGet = func(account string) (string, error) {
		value, ok := values[account]
		if !ok {
			return "", fmt.Errorf("unexpected keychain read %s", account)
		}
		return value, nil
	}

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "auth": {
        "username_keychain_account": "server/username",
        "password_keychain_account": "server/password",
        "second_factor": {
          "mode": "manual_otp",
          "totp_secret_keychain_account": "server/totp"
        }
      },
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include"
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.secondFactorMode != openconnectcfg.SecondFactorModeManualOTP {
		t.Fatalf("secondFactorMode = %q, want manual_otp", options.secondFactorMode)
	}
	if options.totpSecret != "" {
		t.Fatalf("totpSecret = %q, want empty for manual_otp", options.totpSecret)
	}
}

func TestParseRunOptionsSecondFactorModeOverrideCanUseNestedTOTP(t *testing.T) {
	original := keychainGet
	t.Cleanup(func() {
		keychainGet = original
	})

	values := map[string]string{
		"server/username": "alice",
		"server/password": "secret-password",
		"server/totp":     "totp-secret",
	}
	keychainGet = func(account string) (string, error) {
		value, ok := values[account]
		if !ok {
			return "", fmt.Errorf("missing %s", account)
		}
		return value, nil
	}

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "auth": {
        "username_keychain_account": "server/username",
        "password_keychain_account": "server/password",
        "second_factor": {
          "mode": "manual_otp",
          "totp_secret_keychain_account": "server/totp"
        }
      },
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include"
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"--second-factor-mode", openconnectcfg.SecondFactorModeTOTPAuto,
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.secondFactorMode != openconnectcfg.SecondFactorModeTOTPAuto {
		t.Fatalf("secondFactorMode = %q, want totp_auto", options.secondFactorMode)
	}
	if options.totpSecret != "totp-secret" {
		t.Fatalf("totpSecret = %q, want nested keychain secret", options.totpSecret)
	}
}

func TestParseRunOptionsUsesServerSpecificClientMimicry(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "client_mimicry": {
        "user_agent": "AnyConnect",
        "version": "4.10.08029",
        "os": "mac-intel",
        "local_hostname": "Alexis-M1-Max",
        "auth_methods": ["single-sign-on-v2", "single-sign-on-external-browser"],
        "http_headers": {
          "X-Support-HTTP-Auth": "true"
        }
      },
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include"
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.clientMimicry.UserAgent != "AnyConnect" {
		t.Fatalf("UserAgent = %q, want AnyConnect", options.clientMimicry.UserAgent)
	}
	if options.clientMimicry.Version != "4.10.08029" {
		t.Fatalf("Version = %q, want 4.10.08029", options.clientMimicry.Version)
	}
	if options.clientMimicry.LocalHostname != "Alexis-M1-Max" {
		t.Fatalf("LocalHostname = %q, want Alexis-M1-Max", options.clientMimicry.LocalHostname)
	}
	if !reflect.DeepEqual(options.clientMimicry.AuthMethods, []string{"single-sign-on-v2", "single-sign-on-external-browser"}) {
		t.Fatalf("AuthMethods = %#v", options.clientMimicry.AuthMethods)
	}
	if options.clientMimicry.HTTPHeaders["X-Support-HTTP-Auth"] != "true" {
		t.Fatalf("HTTPHeaders = %#v, want configured header", options.clientMimicry.HTTPHeaders)
	}
}

func TestParseRunOptionsUsesServerAuthFallbackServers(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "auth": {
        "fallback_servers": [
          "vpn-gw3.corp.example/outside",
          "vpn-gw4.corp.example/outside"
        ]
      },
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include"
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	want := []string{"vpn-gw3.corp.example/outside", "vpn-gw4.corp.example/outside"}
	if !reflect.DeepEqual(options.authFallbackServers, want) {
		t.Fatalf("authFallbackServers = %#v, want %#v", options.authFallbackServers, want)
	}
}

func TestParseRunOptionsProfileOverridesBeatServerOverrides(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_server": "vpn-gw2.corp.example/outside",
  "default_profile": "Work Outside extended",
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "split_include": {
        "routes": ["11.0.0.0/8"],
        "vpn_domains": ["server.corp.example"],
        "nameservers": ["10.24.60.197"]
      }
    }
  },
  "profiles": {
    "Work Outside extended": {
      "split_include": {
        "routes": ["172.16.0.0/12"],
        "vpn_domains": ["profile.corp.example"],
        "nameservers": ["10.24.60.8"]
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if !reflect.DeepEqual(options.includeRoutes, []string{"172.16.0.0/12"}) {
		t.Fatalf("includeRoutes = %#v", options.includeRoutes)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"profile.corp.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.24.60.8"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsAllowsOverridesToClearGlobalSplitIncludeLists(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_profile": "Public Corp",
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  },
  "profiles": {
    "Public Corp": {
      "split_include": {
        "routes": [],
        "vpn_domains": [],
        "nameservers": []
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.includeRoutes != nil {
		t.Fatalf("includeRoutes = %#v, want nil", options.includeRoutes)
	}
	if options.vpnDomains != nil {
		t.Fatalf("vpnDomains = %#v, want nil", options.vpnDomains)
	}
	if options.vpnNameservers != nil {
		t.Fatalf("vpnNameservers = %#v, want nil", options.vpnNameservers)
	}
}

func TestParseRunOptionsAppliesBypassSuffixesOverVPNDomains(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example", "bypass.corp.example"],
    "bypass_suffixes": [".Bypass.Corp.Example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"corp.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.bypassSuffixes, []string{"bypass.corp.example"}) {
		t.Fatalf("bypassSuffixes = %#v", options.bypassSuffixes)
	}
}

func TestParseRunOptionsUsesServerOverridesResolvedFromDefaultProfile(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	profileDir := filepath.Join(homeDir, "Downloads", "cisco-anyconnect-profiles", "profiles")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(profileDir) error = %v", err)
	}
	profilePath := filepath.Join(profileDir, "corp.xml")
	if err := os.WriteFile(profilePath, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectProfile>
  <ServerList>
    <HostEntry>
      <HostName>Work Outside extended</HostName>
      <HostAddress>vpn-gw2.corp.example/outside</HostAddress>
    </HostEntry>
  </ServerList>
</AnyConnectProfile>
`), 0o644); err != nil {
		t.Fatalf("WriteFile(profilePath) error = %v", err)
	}

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default_profile": "Work Outside extended",
  "default_mode": "split-include",
  "split_include": {
    "routes": ["10.0.0.0/8"],
    "vpn_domains": ["corp.example"],
    "nameservers": ["10.23.16.4", "10.23.0.23"]
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "profiles": {
        "Work Outside extended": {}
      },
      "split_include": {
        "vpn_domains": ["server.corp.example"],
        "bypass_suffixes": ["bypass.corp.example"],
        "nameservers": ["10.24.60.197"]
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.profile != "Work Outside extended" {
		t.Fatalf("profile = %q, want %q", options.profile, "Work Outside extended")
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"server.corp.example"}) {
		t.Fatalf("vpnDomains = %#v", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.bypassSuffixes, []string{"bypass.corp.example"}) {
		t.Fatalf("bypassSuffixes = %#v", options.bypassSuffixes)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.24.60.197"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsUsesRemasteredDefaultSelectionAndNestedProfilePolicy(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include",
          "split_include": {
            "routes": ["10.0.0.0/8", "172.16.0.0/12"],
            "vpn_domains": ["corp.example", "inside.corp.example", "branch.example"],
            "bypass_suffixes": ["bypass.corp.example"],
            "nameservers": ["10.23.16.4", "10.23.0.23"]
          }
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.server != "vpn-gw2.corp.example/outside" {
		t.Fatalf("server = %q, want %q", options.server, "vpn-gw2.corp.example/outside")
	}
	if options.profile != "Work Outside extended" {
		t.Fatalf("profile = %q, want %q", options.profile, "Work Outside extended")
	}
	if options.mode != openconnect.ConnectModeSplitInclude {
		t.Fatalf("mode = %q, want %q", options.mode, openconnect.ConnectModeSplitInclude)
	}
	if !reflect.DeepEqual(options.includeRoutes, []string{"10.0.0.0/8", "172.16.0.0/12"}) {
		t.Fatalf("includeRoutes = %#v", options.includeRoutes)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"corp.example", "branch.example"}) {
		t.Fatalf("vpnDomains = %#v, want covered child domains collapsed", options.vpnDomains)
	}
	if !reflect.DeepEqual(options.bypassSuffixes, []string{"bypass.corp.example"}) {
		t.Fatalf("bypassSuffixes = %#v", options.bypassSuffixes)
	}
	if !reflect.DeepEqual(options.vpnNameservers, []string{"10.23.16.4", "10.23.0.23"}) {
		t.Fatalf("vpnNameservers = %#v", options.vpnNameservers)
	}
}

func TestParseRunOptionsResolvesServerFromNestedProfileWithoutXML(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include",
          "split_include": {
            "vpn_domains": ["corp.example"],
            "nameservers": ["10.23.16.4"]
          }
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}

	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{"--config", configPath, "--dry-run"})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.server != "vpn-gw2.corp.example/outside" {
		t.Fatalf("server = %q, want config-resolved server", options.server)
	}
	if options.mode != openconnect.ConnectModeSplitInclude {
		t.Fatalf("mode = %q, want split-include", options.mode)
	}
}

func TestParseRunOptionsUsesPositionalServerProfile(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectSelectionConfig(t)
	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"vpn-gw4.corp.example/outside",
		"Admin Corp",
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.server != "vpn-gw4.corp.example/outside" {
		t.Fatalf("server = %q, want positional server", options.server)
	}
	if options.profile != "Admin Corp" {
		t.Fatalf("profile = %q, want positional profile", options.profile)
	}
	if options.mode != openconnect.ConnectModeSplitInclude {
		t.Fatalf("mode = %q, want profile mode", options.mode)
	}
}

func TestParseRunOptionsUsesServerAndProfileAliases(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectAliasConfig(t)
	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"work",
		"work-outside",
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.server != "vpn-gw2.corp.example/outside" {
		t.Fatalf("server = %q, want actual URL", options.server)
	}
	if options.profile != "Work Outside extended" {
		t.Fatalf("profile = %q, want actual profile name", options.profile)
	}
	if options.mode != openconnect.ConnectModeSplitInclude {
		t.Fatalf("mode = %q, want alias profile mode", options.mode)
	}
	if !reflect.DeepEqual(options.vpnDomains, []string{"corp.example"}) {
		t.Fatalf("vpnDomains = %#v, want alias profile split include", options.vpnDomains)
	}
}

func TestParseRunOptionsAcceptsFlagsAfterPositionals(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectAliasConfig(t)
	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"work",
		"work-outside",
		"--config", configPath,
		"--dry-run",
		"--mode", openconnect.ConnectModeFull,
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.server != "vpn-gw2.corp.example/outside" {
		t.Fatalf("server = %q, want actual URL", options.server)
	}
	if options.profile != "Work Outside extended" {
		t.Fatalf("profile = %q, want actual profile", options.profile)
	}
	if options.mode != openconnect.ConnectModeFull {
		t.Fatalf("mode = %q, want CLI override", options.mode)
	}
	if !options.dryRun {
		t.Fatal("dryRun = false, want true")
	}
}

func TestParseRunOptionsUsesDefaultAliasSelection(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectAliasConfig(t)
	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.server != "vpn-gw1.corp.example/outside" {
		t.Fatalf("server = %q, want default alias URL", options.server)
	}
	if options.profile != "Region A Outside extended" {
		t.Fatalf("profile = %q, want default alias profile name", options.profile)
	}
}

func TestParseRunOptionsUsesOnlyProfileForPositionalServer(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectSelectionConfig(t)
	app := New(ioDiscard{}, ioDiscard{})
	options, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"vpn-gw3.corp.example/outside",
	})
	if err != nil {
		t.Fatalf("parseRunOptions() error = %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if options.profile != "Public Corp" {
		t.Fatalf("profile = %q, want only configured profile", options.profile)
	}
	if options.mode != openconnect.ConnectModeFull {
		t.Fatalf("mode = %q, want full", options.mode)
	}
}

func TestParseRunOptionsRequiresProfileForMultiProfilePositionalServerWithoutDefault(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectSelectionConfig(t)
	app := New(ioDiscard{}, ioDiscard{})
	_, exitCode, err := app.parseRunOptions("start", []string{
		"--config", configPath,
		"--dry-run",
		"vpn-gw4.corp.example/outside",
	})
	if err == nil {
		t.Fatal("parseRunOptions() error = nil, want missing profile error")
	}
	if exitCode != 1 {
		t.Fatalf("exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(err.Error(), "profile is required") {
		t.Fatalf("parseRunOptions() error = %v, want profile required", err)
	}
}

func TestSetCurrentUsesPositionalServerAndWritesConfig(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectSelectionConfig(t)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	app := New(&stdout, &stderr)
	exitCode := app.Run([]string{
		"set-current",
		"--config", configPath,
		"vpn-gw4.corp.example/outside",
		"Admin Corp",
	})
	if exitCode != 0 {
		t.Fatalf("Run(set-current) exitCode = %d, want 0, stderr=%s", exitCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), "current.server_url: vpn-gw4.corp.example/outside") {
		t.Fatalf("stdout = %q, want current server", stdout.String())
	}
	if !strings.Contains(stdout.String(), "current.profile: Admin Corp") {
		t.Fatalf("stdout = %q, want current profile", stdout.String())
	}

	cfg, _, err := openconnectcfg.LoadOptional(configPath)
	if err != nil {
		t.Fatalf("LoadOptional() error = %v", err)
	}
	current := cfg.DefaultSelection()
	if current.ServerURL != "vpn-gw4.corp.example/outside" || current.Profile != "Admin Corp" {
		t.Fatalf("DefaultSelection() = %#v, want set-current selection", current)
	}
}

func TestStartReportsMissingProfileForMultiProfilePositionalServer(t *testing.T) {
	t.Parallel()

	configPath := writeOpenConnectSelectionConfig(t)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	app := New(&stdout, &stderr)
	exitCode := app.Run([]string{
		"start",
		"--config", configPath,
		"--dry-run",
		"vpn-gw4.corp.example/outside",
	})
	if exitCode != 1 {
		t.Fatalf("Run(start) exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), "start failed: profile is required") {
		t.Fatalf("stderr = %q, want missing profile message", stderr.String())
	}
}

func TestNormalizeDomainSuffixListCollapsesCoveredSuffixes(t *testing.T) {
	t.Parallel()

	got := normalizeDomainSuffixList([]string{
		"inside.corp.example",
		"corp.example",
		"REGION.CORP.EXAMPLE",
		"branch.example",
		".inside.corp.example",
	})

	want := []string{"corp.example", "branch.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeDomainSuffixList() = %#v, want %#v", got, want)
	}
}

func TestResolveSplitIncludeTargetsIgnoresDefaultsOutsideSplitMode(t *testing.T) {
	t.Parallel()

	routes, domains := resolveSplitIncludeTargets(openconnect.ConnectModeFull, openconnectcfg.SplitIncludeConfig{
		Routes:     []string{"10.0.0.0/8"},
		VPNDomains: []string{"corp.example"},
	}, []string{"172.16.0.0/12"}, []string{"branch.example"}, nil)

	if routes != nil {
		t.Fatalf("routes = %#v, want nil", routes)
	}
	if domains != nil {
		t.Fatalf("domains = %#v, want nil", domains)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) {
	return len(p), nil
}

func writeOpenConnectSelectionConfig(t *testing.T) string {
	t.Helper()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw2.corp.example/outside",
    "profile": "Work Outside extended"
  },
  "servers": {
    "vpn-gw2.corp.example/outside": {
      "profiles": {
        "Work Outside extended": {
          "mode": "split-include"
        },
        "Public Corp": {
          "mode": "full"
        }
      }
    },
    "vpn-gw3.corp.example/outside": {
      "profiles": {
        "Public Corp": {
          "mode": "full"
        }
      }
    },
    "vpn-gw4.corp.example/outside": {
      "profiles": {
        "Admin Corp": {
          "mode": "split-include"
        },
        "Public Corp": {
          "mode": "full"
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}
	return configPath
}

func writeOpenConnectAliasConfig(t *testing.T) string {
	t.Helper()

	configPath := filepath.Join(t.TempDir(), "openconnect.json")
	if err := os.WriteFile(configPath, []byte(`{
  "default": {
    "server_url": "vpn-gw1.corp.example/outside",
    "profile": "region-a-outside"
  },
  "servers": {
    "region-a": {
      "server_url": "vpn-gw1.corp.example/outside",
      "profiles": {
        "region-a-outside": {
          "name": "Region A Outside extended",
          "mode": "full"
        }
      }
    },
    "work": {
      "server_url": "vpn-gw2.corp.example/outside",
      "profiles": {
        "work-outside": {
          "name": "Work Outside extended",
          "mode": "split-include",
          "split_include": {
            "vpn_domains": ["corp.example"],
            "nameservers": ["10.23.16.4"]
          }
        }
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatalf("WriteFile(configPath) error = %v", err)
	}
	return configPath
}
