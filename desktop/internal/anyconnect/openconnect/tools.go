package openconnect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	AuthModeAggregate   = "aggregate"
	AuthModeOpenConnect = "openconnect"
)

var (
	toolExecutableOpenConnect   = os.Executable
	toolUserHomeDirOpenConnect  = os.UserHomeDir
	toolEnvOpenConnect          = os.Getenv
	toolLstatOpenConnect        = os.Lstat
	toolStatOpenConnect         = os.Stat
	toolReadlinkOpenConnect     = os.Readlink
	toolEvalSymlinksOpenConnect = filepath.EvalSymlinks
)

// ToolInspection captures read-only binary resolution and symlink hygiene metadata.
type ToolInspection struct {
	Name          string
	Found         bool
	Path          string
	ResolvedPath  string
	SymlinkTarget string
	BrokenSymlink bool
	SelfContained bool
	Error         string
}

// ResolveVPNAuthBinary resolves the vpn-auth helper binary using:
//  1. Explicit WAVE_TUN_VPN_AUTH_BIN / OPENCONNECT_TUN_VPN_AUTH_BIN override (fail-closed).
//  2. $PATH via execLookPathOpenConnect.
//  3. Sibling directory of the current executable (raw and symlink-resolved) and ~/.local/bin.
//
// When resolution fails, dangling symlinks are explicitly diagnosed.
func ResolveVPNAuthBinary() (string, error) {
	for _, envName := range []string{"WAVE_TUN_VPN_AUTH_BIN", "OPENCONNECT_TUN_VPN_AUTH_BIN"} {
		if override := strings.TrimSpace(toolEnvOpenConnect(envName)); override != "" {
			resolved, err := execLookPathOpenConnect(override)
			if err == nil {
				return resolved, nil
			}
			if broken := diagnoseBrokenSymlink(override); broken != "" {
				return "", fmt.Errorf("vpn-auth (%s): %s", envName, broken)
			}
			return "", fmt.Errorf("vpn-auth (%s=%q) not usable: %w", envName, override, err)
		}
	}
	return ResolveToolBinary("vpn-auth")
}

// ResolveToolBinary resolves a companion tool binary from $PATH first, then
// from the current executable's directory and ~/.local/bin so launchd/watchdog
// and minimal-PATH callers stay self-contained.
func ResolveToolBinary(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("empty tool name")
	}
	path, lookErr := execLookPathOpenConnect(name)
	if lookErr == nil {
		return path, nil
	}

	candidates := toolFallbackCandidates(name)
	for _, candidate := range candidates {
		if resolved, err := execLookPathOpenConnect(candidate); err == nil {
			return resolved, nil
		}
	}

	// Scan $PATH entries and fallback locations for dangling symlinks so operators
	// get an immediate root-cause message instead of a generic "not found".
	for _, dir := range filepath.SplitList(toolEnvOpenConnect("PATH")) {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		if broken := diagnoseBrokenSymlink(filepath.Join(dir, name)); broken != "" {
			return "", fmt.Errorf("%s not found: %s", name, broken)
		}
	}
	for _, candidate := range candidates {
		if broken := diagnoseBrokenSymlink(candidate); broken != "" {
			return "", fmt.Errorf("%s not found: %s", name, broken)
		}
	}
	return "", fmt.Errorf("%s not found: %w", name, lookErr)
}

func toolFallbackCandidates(name string) []string {
	var candidates []string
	seen := map[string]struct{}{}
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		p := filepath.Join(dir, name)
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		candidates = append(candidates, p)
	}
	if exe, err := toolExecutableOpenConnect(); err == nil && strings.TrimSpace(exe) != "" {
		add(filepath.Dir(exe))
		if realExe, rerr := toolEvalSymlinksOpenConnect(exe); rerr == nil && strings.TrimSpace(realExe) != "" {
			add(filepath.Dir(realExe))
		}
	}
	if home, err := toolUserHomeDirOpenConnect(); err == nil && strings.TrimSpace(home) != "" {
		add(filepath.Join(home, ".local", "bin"))
	}
	add("/opt/homebrew/bin")
	add("/usr/local/bin")
	return candidates
}

func diagnoseBrokenSymlink(path string) string {
	info, err := toolLstatOpenConnect(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return ""
	}
	if _, statErr := toolStatOpenConnect(path); statErr == nil {
		return ""
	}
	target, readErr := toolReadlinkOpenConnect(path)
	if readErr != nil || strings.TrimSpace(target) == "" {
		return fmt.Sprintf("broken symlink at %s (target missing); reinstall standalone binary via ./scripts/setup.sh", path)
	}
	return fmt.Sprintf("broken symlink at %s -> %s (target missing); reinstall standalone binary via ./scripts/setup.sh", path, target)
}

// PreflightTools verifies all required local executables for the requested
// OpenConnect connect mode before any network request, hostscan, or tunnel mutation.
func PreflightTools(options ConnectOptions) error {
	if _, err := ResolveToolBinary("openconnect"); err != nil {
		return err
	}
	authMode := strings.ToLower(strings.TrimSpace(options.Auth))
	if authMode == "" || authMode == AuthModeAggregate {
		if _, err := ResolveVPNAuthBinary(); err != nil {
			return err
		}
	}
	if strings.EqualFold(strings.TrimSpace(options.Mode), ConnectModeSplitInclude) {
		if _, err := ResolveToolBinary("vpn-slice"); err != nil {
			return err
		}
	}
	return nil
}

// InspectTool returns read-only resolution and symlink-hygiene diagnostics for
// wave-tun doctor. When requireLocalCopy is true (for WaveTun-managed binaries
// such as vpn-auth), symlinks pointing outside the binary's install directory
// are marked SelfContained=false.
func InspectTool(name string, requireLocalCopy bool) ToolInspection {
	insp := ToolInspection{Name: name, SelfContained: true}
	var resolved string
	var err error
	if name == "vpn-auth" {
		resolved, err = ResolveVPNAuthBinary()
	} else {
		resolved, err = ResolveToolBinary(name)
	}
	if err != nil {
		insp.Error = err.Error()
		insp.SelfContained = false
		if strings.Contains(err.Error(), "broken symlink") {
			insp.BrokenSymlink = true
		}
		return insp
	}
	insp.Found = true
	insp.Path = resolved
	insp.ResolvedPath = resolved
	if realPath, rerr := toolEvalSymlinksOpenConnect(resolved); rerr == nil && realPath != "" {
		insp.ResolvedPath = realPath
	}
	if info, lerr := toolLstatOpenConnect(resolved); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		if target, rerr := toolReadlinkOpenConnect(resolved); rerr == nil {
			insp.SymlinkTarget = target
		}
		if requireLocalCopy && filepath.Dir(insp.ResolvedPath) != filepath.Dir(resolved) {
			insp.SelfContained = false
		}
	}
	return insp
}
