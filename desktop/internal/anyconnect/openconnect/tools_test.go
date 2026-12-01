package openconnect

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeExec(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func isolateToolSeams(t *testing.T, exePath, homeDir, pathEnv string) {
	t.Helper()
	prevLook := execLookPathOpenConnect
	prevExe := toolExecutableOpenConnect
	prevHome := toolUserHomeDirOpenConnect
	prevEnv := toolEnvOpenConnect
	prevLstat := toolLstatOpenConnect
	prevStat := toolStatOpenConnect
	prevReadlink := toolReadlinkOpenConnect
	prevEval := toolEvalSymlinksOpenConnect

	execLookPathOpenConnect = func(file string) (string, error) {
		if strings.Contains(file, "/") {
			// Refuse real system dirs during isolated unit tests unless inside temp root.
			info, err := os.Stat(file)
			if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
				return "", exec.ErrNotFound
			}
			return file, nil
		}
		for _, dir := range filepath.SplitList(pathEnv) {
			if dir == "" {
				continue
			}
			cand := filepath.Join(dir, file)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
				return cand, nil
			}
		}
		return "", exec.ErrNotFound
	}
	toolExecutableOpenConnect = func() (string, error) { return exePath, nil }
	toolUserHomeDirOpenConnect = func() (string, error) { return homeDir, nil }
	toolEnvOpenConnect = func(key string) string {
		if key == "PATH" {
			return pathEnv
		}
		return os.Getenv(key)
	}
	toolLstatOpenConnect = os.Lstat
	toolStatOpenConnect = os.Stat
	toolReadlinkOpenConnect = os.Readlink
	toolEvalSymlinksOpenConnect = filepath.EvalSymlinks

	t.Cleanup(func() {
		execLookPathOpenConnect = prevLook
		toolExecutableOpenConnect = prevExe
		toolUserHomeDirOpenConnect = prevHome
		toolEnvOpenConnect = prevEnv
		toolLstatOpenConnect = prevLstat
		toolStatOpenConnect = prevStat
		toolReadlinkOpenConnect = prevReadlink
		toolEvalSymlinksOpenConnect = prevEval
	})
}

func TestResolveVPNAuthSiblingAndLocalBinFallbacks(t *testing.T) {
	t.Setenv("WAVE_TUN_VPN_AUTH_BIN", "")
	t.Setenv("OPENCONNECT_TUN_VPN_AUTH_BIN", "")

	// 1. Sibling of executable works even when PATH is empty.
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	exePath := writeFakeExec(t, binDir, "wave-tun")
	wantSibling := writeFakeExec(t, binDir, "vpn-auth")
	isolateToolSeams(t, exePath, filepath.Join(root, "empty-home"), "")

	got, err := ResolveVPNAuthBinary()
	if err != nil || got != wantSibling {
		t.Fatalf("ResolveVPNAuthBinary() sibling = %q, %v, want %q", got, err, wantSibling)
	}

	// 2. ~/.local/bin fallback works when PATH is empty and executable lives elsewhere.
	otherExe := writeFakeExec(t, filepath.Join(root, "elsewhere"), "wave-tun")
	homeDir := filepath.Join(root, "home")
	wantLocal := writeFakeExec(t, filepath.Join(homeDir, ".local", "bin"), "vpn-auth")
	isolateToolSeams(t, otherExe, homeDir, "")

	got, err = ResolveVPNAuthBinary()
	if err != nil || got != wantLocal {
		t.Fatalf("ResolveVPNAuthBinary() ~/.local/bin = %q, %v, want %q", got, err, wantLocal)
	}

	// 3. Explicit env override takes precedence and fails closed when broken.
	overridePath := writeFakeExec(t, filepath.Join(root, "override"), "vpn-auth")
	t.Setenv("WAVE_TUN_VPN_AUTH_BIN", overridePath)
	got, err = ResolveVPNAuthBinary()
	if err != nil || got != overridePath {
		t.Fatalf("ResolveVPNAuthBinary() override = %q, %v, want %q", got, err, overridePath)
	}

	danglingOverride := filepath.Join(root, "dangling-override")
	if err := os.Symlink(filepath.Join(root, "missing", "vpn-auth"), danglingOverride); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAVE_TUN_VPN_AUTH_BIN", danglingOverride)
	if _, err := ResolveVPNAuthBinary(); err == nil || !strings.Contains(err.Error(), "broken symlink") {
		t.Fatalf("broken override error = %v, want broken symlink diagnostic", err)
	}
}

func TestResolveVPNAuthDiagnosesBrokenSymlinkAndInspectsSelfContained(t *testing.T) {
	t.Setenv("WAVE_TUN_VPN_AUTH_BIN", "")
	t.Setenv("OPENCONNECT_TUN_VPN_AUTH_BIN", "")

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	localBin := filepath.Join(homeDir, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := writeFakeExec(t, localBin, "wave-tun")
	staleTarget := filepath.Join(root, "src", "multi-tun", "vpn-auth")
	linkPath := filepath.Join(localBin, "vpn-auth")
	if err := os.Symlink(staleTarget, linkPath); err != nil {
		t.Fatal(err)
	}
	isolateToolSeams(t, exePath, homeDir, localBin)

	// 1. Dangling symlink produces explicit broken symlink error + InspectTool reports BrokenSymlink.
	_, err := ResolveVPNAuthBinary()
	if err == nil || !strings.Contains(err.Error(), "broken symlink") || !strings.Contains(err.Error(), staleTarget) {
		t.Fatalf("ResolveVPNAuthBinary() dangling err = %v, want broken symlink naming %s", err, staleTarget)
	}
	insp := InspectTool("vpn-auth", true)
	if insp.Found || !insp.BrokenSymlink || insp.SelfContained {
		t.Fatalf("InspectTool(dangling) = %+v, want Found=false BrokenSymlink=true SelfContained=false", insp)
	}

	// 2. Live symlink pointing outside ~/.local/bin into repo checkout resolves,
	// but InspectTool flags SelfContained=false so doctor warns.
	repoBin := writeFakeExec(t, filepath.Join(root, "src", "wave-tun"), "vpn-auth")
	_ = os.Remove(linkPath)
	if err := os.Symlink(repoBin, linkPath); err != nil {
		t.Fatal(err)
	}
	insp = InspectTool("vpn-auth", true)
	if !insp.Found || insp.BrokenSymlink || insp.SelfContained || insp.SymlinkTarget != repoBin {
		t.Fatalf("InspectTool(repo symlink) = %+v, want Found=true SelfContained=false", insp)
	}

	// 3. Standalone binary copy in ~/.local/bin is SelfContained=true.
	_ = os.Remove(linkPath)
	writeFakeExec(t, localBin, "vpn-auth")
	insp = InspectTool("vpn-auth", true)
	if !insp.Found || insp.BrokenSymlink || !insp.SelfContained {
		t.Fatalf("InspectTool(standalone) = %+v, want Found=true SelfContained=true", insp)
	}
}

func TestPreflightToolsAndSAMLFailsFastBeforeHostScan(t *testing.T) {
	t.Setenv("WAVE_TUN_VPN_AUTH_BIN", "")
	t.Setenv("OPENCONNECT_TUN_VPN_AUTH_BIN", "")

	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	exePath := writeFakeExec(t, binDir, "wave-tun")
	writeFakeExec(t, binDir, "openconnect")
	writeFakeExec(t, binDir, "vpn-slice")

	// Missing vpn-auth: aggregate mode fails fast; openconnect auth mode passes.
	isolateToolSeams(t, exePath, filepath.Join(root, "home"), binDir)
	// Also ensure system /opt/homebrew/bin does not satisfy missing tools in this test.
	origLook := execLookPathOpenConnect
	execLookPathOpenConnect = func(file string) (string, error) {
		if strings.HasPrefix(file, "/opt/") || strings.HasPrefix(file, "/usr/") {
			return "", exec.ErrNotFound
		}
		return origLook(file)
	}

	if err := PreflightTools(ConnectOptions{Auth: AuthModeAggregate, Mode: ConnectModeSplitInclude}); err == nil || !strings.Contains(err.Error(), "vpn-auth") {
		t.Fatalf("PreflightTools(aggregate, missing vpn-auth) = %v, want vpn-auth error", err)
	}
	if err := PreflightTools(ConnectOptions{Auth: AuthModeOpenConnect, Mode: ConnectModeSplitInclude}); err != nil {
		t.Fatalf("PreflightTools(openconnect auth) = %v, want nil", err)
	}

	// authenticateWithSAML MUST fail immediately on preflight before any HTTP/hostscan work.
	var logBuf, progBuf bytes.Buffer
	_, err := authenticateWithSAML("https://127.0.0.1:1/outside", ConnectOptions{Auth: AuthModeAggregate}, "/offline/openconnect", &logBuf, &progBuf)
	if err == nil || !strings.Contains(err.Error(), "vpn-auth") {
		t.Fatalf("authenticateWithSAML() missing vpn-auth err = %v", err)
	}
	if strings.Contains(progBuf.String(), "fetching_saml_config") || strings.Contains(logBuf.String(), "aggregate_auth_init_url") {
		t.Fatalf("authenticateWithSAML() did not fail before network/hostscan: log=%q progress=%q", logBuf.String(), progBuf.String())
	}

	// Once vpn-auth exists, aggregate + split-include preflight succeeds.
	writeFakeExec(t, binDir, "vpn-auth")
	if err := PreflightTools(ConnectOptions{Auth: AuthModeAggregate, Mode: ConnectModeSplitInclude}); err != nil {
		t.Fatalf("PreflightTools(all present) = %v, want nil", err)
	}

	// Missing vpn-slice fails split-include preflight but passes full mode.
	_ = os.Remove(filepath.Join(binDir, "vpn-slice"))
	if err := PreflightTools(ConnectOptions{Auth: AuthModeAggregate, Mode: ConnectModeSplitInclude}); err == nil || !strings.Contains(err.Error(), "vpn-slice") {
		t.Fatalf("PreflightTools(missing vpn-slice) = %v, want vpn-slice error", err)
	}
	if err := PreflightTools(ConnectOptions{Auth: AuthModeAggregate, Mode: ConnectModeFull}); err != nil {
		t.Fatalf("PreflightTools(full mode without vpn-slice) = %v, want nil", err)
	}
}
