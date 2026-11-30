package config

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

const (
	DefaultAutoReconnectCheckInterval    = 5 * time.Second
	DefaultAutoReconnectInitialBackoff   = 2 * time.Second
	DefaultAutoReconnectMaxBackoff       = 60 * time.Second
	DefaultAutoReconnectFailureThreshold = 2
	DefaultAutoReconnectStableResetAfter = 60 * time.Second

	minAutoReconnectCheckInterval  = 1 * time.Second
	maxAutoReconnectCheckInterval  = 5 * time.Minute
	minAutoReconnectInitialBackoff = 500 * time.Millisecond
	maxAutoReconnectInitialBackoff = 1 * time.Minute
	maxAutoReconnectMaxBackoff     = 10 * time.Minute
	minAutoReconnectStableReset    = 5 * time.Second
	maxAutoReconnectStableReset    = 30 * time.Minute
	maxAutoReconnectFailureThresh  = 20
)

// AutoReconnectPolicyConfig optionally tunes per-tunnel health check cadence
// and bounded exponential backoff parameters. Omitted fields use safe defaults.
type AutoReconnectPolicyConfig struct {
	CheckInterval    string `json:"check_interval,omitempty"`
	InitialBackoff   string `json:"initial_backoff,omitempty"`
	MaxBackoff       string `json:"max_backoff,omitempty"`
	FailureThreshold int    `json:"failure_threshold,omitempty"`
	StableResetAfter string `json:"stable_reset_after,omitempty"`
}

// AutoReconnectPolicy is the resolved runtime backoff and health policy.
type AutoReconnectPolicy struct {
	CheckInterval    time.Duration
	InitialBackoff   time.Duration
	MaxBackoff       time.Duration
	FailureThreshold int
	StableResetAfter time.Duration
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneAutoReconnectPolicyConfig(v *AutoReconnectPolicyConfig) *AutoReconnectPolicyConfig {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

// AutoReconnectEnabled reports the effective auto_reconnect toggle for the
// selected/current tunnel (profile -> server -> root -> false).
func (c ProjectConfig) AutoReconnectEnabled() bool {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.AutoReconnectEnabled()
	}
	return c.AutoReconnect != nil && *c.AutoReconnect
}

// AutoReconnectPolicy returns resolved health/backoff settings with defaults.
func (c ProjectConfig) AutoReconnectPolicy() AutoReconnectPolicy {
	out := AutoReconnectPolicy{
		CheckInterval:    DefaultAutoReconnectCheckInterval,
		InitialBackoff:   DefaultAutoReconnectInitialBackoff,
		MaxBackoff:       DefaultAutoReconnectMaxBackoff,
		FailureThreshold: DefaultAutoReconnectFailureThreshold,
		StableResetAfter: DefaultAutoReconnectStableResetAfter,
	}
	p := c.AutoReconnectPolicyConfig
	if p == nil {
		return out
	}
	if s := strings.TrimSpace(p.CheckInterval); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			out.CheckInterval = d
		}
	}
	if s := strings.TrimSpace(p.InitialBackoff); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			out.InitialBackoff = d
		}
	}
	if s := strings.TrimSpace(p.MaxBackoff); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			out.MaxBackoff = d
		}
	}
	if p.FailureThreshold > 0 {
		out.FailureThreshold = p.FailureThreshold
	}
	if s := strings.TrimSpace(p.StableResetAfter); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			out.StableResetAfter = d
		}
	}
	if out.MaxBackoff < out.InitialBackoff {
		out.MaxBackoff = out.InitialBackoff
	}
	return out
}

// AnyAutoReconnectEnabled reports whether at least one configured tunnel (or
// root in a flat config with no servers) has effective auto_reconnect=true.
func (c ProjectConfig) AnyAutoReconnectEnabled() bool {
	if len(c.Servers) == 0 {
		return c.AutoReconnect != nil && *c.AutoReconnect
	}
	for srvName, srv := range c.Servers {
		if len(srv.Profiles) == 0 {
			if enabled, _, _, err := c.AutoReconnectFor(srvName); err == nil && enabled {
				return true
			}
			continue
		}
		for profName := range srv.Profiles {
			if enabled, _, _, err := c.AutoReconnectFor(srvName + "/" + profName); err == nil && enabled {
				return true
			}
		}
	}
	return false
}

// ResolveTunnelSelector resolves a server or server/profile selector against
// configured servers, failing closed with refusal_unknown_tunnel on unknown or
// ambiguous targets.
func (c ProjectConfig) ResolveTunnelSelector(raw string) (string, string, error) {
	sel := strings.TrimSpace(raw)
	if sel == "" {
		return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, "tunnel selector is required (server or server/profile)"), "tunnel")
	}
	if len(c.Servers) == 0 {
		return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalUnknownTunnel, fmt.Sprintf("no servers configured; cannot resolve tunnel %q", sel)), "tunnel")
	}
	if strings.Contains(sel, "/") {
		parts := strings.Split(sel, "/")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid tunnel selector %q (expected server or server/profile)", sel)), "tunnel")
		}
		srvName := strings.TrimSpace(parts[0])
		profName := strings.TrimSpace(parts[1])
		srv, ok := c.Servers[srvName]
		if !ok {
			return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalUnknownTunnel, fmt.Sprintf("unknown tunnel server %q", srvName)), "tunnel")
		}
		if _, ok := srv.Profiles[profName]; !ok {
			return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalUnknownTunnel, fmt.Sprintf("unknown profile %q on tunnel server %q", profName, srvName)), "tunnel")
		}
		return srvName, profName, nil
	}

	// Exact server match
	if _, ok := c.Servers[sel]; ok {
		return sel, "", nil
	}

	// Support unambiguous "<server>-<profile>" shorthand (e.g. "egress-us-primary" -> "egress-us/primary")
	// or exact unique profile name (e.g. "corp-outside" -> "corp-overlay/corp-outside").
	type candidate struct {
		server  string
		profile string
	}
	var matches []candidate
	for srvName, srv := range c.Servers {
		for profName := range srv.Profiles {
			if sel == srvName+"-"+profName || sel == profName {
				matches = append(matches, candidate{server: srvName, profile: profName})
			}
		}
	}
	if len(matches) == 1 {
		return matches[0].server, matches[0].profile, nil
	}
	if len(matches) > 1 {
		sort.Slice(matches, func(i, j int) bool {
			return matches[i].server+"/"+matches[i].profile < matches[j].server+"/"+matches[j].profile
		})
		names := make([]string, 0, len(matches))
		for _, m := range matches {
			names = append(names, m.server+"/"+m.profile)
		}
		return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalUnknownTunnel, fmt.Sprintf("ambiguous tunnel selector %q; specify one of: %s", sel, strings.Join(names, ", "))), "tunnel")
	}

	return "", "", dsl.WithPath(dsl.NewRefusal(dsl.RefusalUnknownTunnel, fmt.Sprintf("unknown tunnel %q (use server or server/profile)", sel)), "tunnel")
}

// AutoReconnectFor evaluates the effective auto_reconnect toggle for a tunnel
// selector ("server" or "server/profile"), returning (enabled, source, canonical, err).
func (c ProjectConfig) AutoReconnectFor(selector string) (bool, string, string, error) {
	srvName, profName, err := c.ResolveTunnelSelector(selector)
	if err != nil {
		return false, "", "", err
	}
	srv := c.Servers[srvName]
	canonical := srvName
	if profName != "" {
		canonical = srvName + "/" + profName
		if prof, ok := srv.Profiles[profName]; ok && prof.AutoReconnect != nil {
			return *prof.AutoReconnect, "profile", canonical, nil
		}
	}
	if srv.AutoReconnect != nil {
		return *srv.AutoReconnect, "server", canonical, nil
	}
	if c.AutoReconnect != nil {
		return *c.AutoReconnect, "root", canonical, nil
	}
	return false, "default", canonical, nil
}

func (c ProjectConfig) validateAutoReconnectPolicy() error {
	p := c.AutoReconnectPolicyConfig
	if p == nil {
		return nil
	}
	parseBounded := func(raw, field string, minD, maxD time.Duration) (time.Duration, error) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return 0, nil
		}
		d, err := time.ParseDuration(trimmed)
		if err != nil {
			return 0, dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s %q is not a valid duration: %v", field, raw, err)), field)
		}
		if d < minD || d > maxD {
			return 0, dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("%s %s must be between %s and %s", field, d, minD, maxD)), field)
		}
		return d, nil
	}
	if _, err := parseBounded(p.CheckInterval, "auto_reconnect_policy.check_interval", minAutoReconnectCheckInterval, maxAutoReconnectCheckInterval); err != nil {
		return err
	}
	initB, err := parseBounded(p.InitialBackoff, "auto_reconnect_policy.initial_backoff", minAutoReconnectInitialBackoff, maxAutoReconnectInitialBackoff)
	if err != nil {
		return err
	}
	if initB == 0 {
		initB = DefaultAutoReconnectInitialBackoff
	}
	maxB, err := parseBounded(p.MaxBackoff, "auto_reconnect_policy.max_backoff", minAutoReconnectInitialBackoff, maxAutoReconnectMaxBackoff)
	if err != nil {
		return err
	}
	if maxB != 0 && maxB < initB {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("auto_reconnect_policy.max_backoff (%s) must be >= initial_backoff (%s)", maxB, initB)),
			"auto_reconnect_policy.max_backoff")
	}
	if p.FailureThreshold != 0 && (p.FailureThreshold < 1 || p.FailureThreshold > maxAutoReconnectFailureThresh) {
		return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
			fmt.Sprintf("auto_reconnect_policy.failure_threshold %d must be between 1 and %d", p.FailureThreshold, maxAutoReconnectFailureThresh)),
			"auto_reconnect_policy.failure_threshold")
	}
	if _, err := parseBounded(p.StableResetAfter, "auto_reconnect_policy.stable_reset_after", minAutoReconnectStableReset, maxAutoReconnectStableReset); err != nil {
		return err
	}
	return nil
}
