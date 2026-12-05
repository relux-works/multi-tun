package stack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// MonitorPolicy defines health check cadence and bounded exponential backoff.
type MonitorPolicy struct {
	CheckInterval    time.Duration
	InitialBackoff   time.Duration
	MaxBackoff       time.Duration
	FailureThreshold int
	StableResetAfter time.Duration
}

// HealthResult summarizes one health check pass for a single tunnel member.
type HealthResult struct {
	Healthy        bool
	Immediate      bool   // true for confirmed process death or fatal session termination
	SelfHealable   bool   // true when a non-disruptive recovery (e.g. macOS DNS handoff heal) should run before tunnel reconnect
	PartialFailure bool   // true when only a subset of DNS probes failed while other critical hosts resolved cleanly
	Reason         string // concise machine/human failure reason
}

// SelfHealResult summarizes one non-disruptive self-healing attempt.
type SelfHealResult struct {
	Applied bool
	Method  string
}

// MemberMonitorStatus captures observable per-tunnel monitor & backoff state.
type MemberMonitorStatus struct {
	Selector            string       `json:"selector"`
	Server              string       `json:"server"`
	Profile             string       `json:"profile,omitempty"`
	Role                string       `json:"role"`
	Kind                ProviderKind `json:"kind"`
	AutoReconnect       bool         `json:"auto_reconnect"`
	Healthy             bool         `json:"healthy"`
	ConsecutiveFailures int          `json:"consecutive_failures"`
	ReconnectAttempts   int          `json:"reconnect_attempts"`
	ReconnectSuccesses  int          `json:"reconnect_successes"`
	DNSHealAttempts     int          `json:"dns_heal_attempts,omitempty"`
	DNSHealSuccesses    int          `json:"dns_heal_successes,omitempty"`
	CurrentBackoff      string       `json:"current_backoff,omitempty"`
	NextRetryAt         time.Time    `json:"next_retry_at,omitempty"`
	HealthySince        time.Time    `json:"healthy_since,omitempty"`
	LastCheckAt         time.Time    `json:"last_check_at,omitempty"`
	LastReconnectAt     time.Time    `json:"last_reconnect_at,omitempty"`
	LastDNSHealAt       time.Time    `json:"last_dns_heal_at,omitempty"`
	LastDNSHealReason   string       `json:"last_dns_heal_reason,omitempty"`
	LastReason          string       `json:"last_reason,omitempty"`
	LastError           string       `json:"last_error,omitempty"`
	FailoverFrom        string       `json:"failover_from,omitempty"`
	FailoverReason      string       `json:"failover_reason,omitempty"`
	FailoverAt          time.Time    `json:"failover_at,omitempty"`

	currentBackoffDur            time.Duration
	consecutiveReconnectFailures int
	logSessionID                 string
	logOffset                    int64
	sidecarLogSession            string
	sidecarLogOffset             int64
	lastDNSProbeAt               time.Time
}

// WatchdogSnapshot is persisted atomically (mode 0600) so `wave-tun watchdog status`
// and `wave-tun status` can display live per-tunnel auto-reconnect health.
type WatchdogSnapshot struct {
	Version    int                   `json:"version"`
	PID        int                   `json:"pid"`
	ConfigPath string                `json:"config_path,omitempty"`
	StartedAt  time.Time             `json:"started_at"`
	UpdatedAt  time.Time             `json:"updated_at"`
	Members    []MemberMonitorStatus `json:"members"`
}

// MonitorCoordinator is the narrow stack coordinator surface required by Monitor.
type MonitorCoordinator interface {
	TrackedMembers(ctx context.Context) ([]MemberState, error)
	ReconnectMember(ctx context.Context, selector string, opts ReconnectOptions) (StackReport, error)
}

// FailoverCoordinator is optionally implemented by coordinators that support
// automatic egress failover to an alternate configured egress tunnel.
type FailoverCoordinator interface {
	FailoverEgress(ctx context.Context, failedSelector, replacementSelector string, opts ReconnectOptions) (StackReport, error)
}

// MonitorOptions configures a per-tunnel health and auto-reconnect supervisor.
type MonitorOptions struct {
	Coordinator            MonitorCoordinator
	ConfigPath             string
	StatePath              string
	Policy                 func() MonitorPolicy
	IsAutoReconnectEnabled func(selector string) bool
	FailoverCandidates     func(failedSelector string) []string
	FailoverThreshold      int
	FailoverTickBudget     time.Duration
	HealthCheck            func(ctx context.Context, member MemberState, cursor *LogCursor) HealthResult
	SelfHeal               func(ctx context.Context, member MemberState, reason string) (SelfHealResult, error)
	SelfHealCooldown       time.Duration
	OnOverlayReconnected   func(MemberState)
	OnReconnectStarting    func(member MemberState, reason string)
	OnMemberHealthy        func(member MemberState)
	Log                    io.Writer
	Now                    func() time.Time
	Jitter                 func(base, minD, maxD time.Duration) time.Duration
	StopWhenIdle           bool
}

// LogCursor tracks the byte offset of a session log (and optional sidecar log)
// for a single SessionID so log-based disconnect detection only examines newly
// appended bytes without re-scanning historical lines, along with DNS probe
// cadence timestamps.
type LogCursor struct {
	SessionID        string
	Offset           int64
	SidecarSessionID string
	SidecarOffset    int64
	LastDNSProbeAt   time.Time
	ForceDNSProbe    bool
}

// Monitor supervises tracked tunnels independently, reconnecting only failed
// tunnels whose per-tunnel auto_reconnect toggle is true.
type Monitor struct {
	opts      MonitorOptions
	startedAt time.Time

	checkMu sync.Mutex
	logMu   sync.Mutex
	mu      sync.Mutex
	members map[string]*MemberMonitorStatus
}

// NewMonitor creates a per-tunnel health & reconnect supervisor.
func NewMonitor(opts MonitorOptions) *Monitor {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Jitter == nil {
		opts.Jitter = boundedJitter
	}
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	if opts.Policy == nil {
		opts.Policy = func() MonitorPolicy {
			return MonitorPolicy{
				CheckInterval:    5 * time.Second,
				InitialBackoff:   2 * time.Second,
				MaxBackoff:       60 * time.Second,
				FailureThreshold: 2,
				StableResetAfter: 60 * time.Second,
			}
		}
	}
	if opts.HealthCheck == nil {
		opts.HealthCheck = DefaultMemberHealthCheck
	}
	return &Monitor{
		opts:      opts,
		startedAt: opts.Now(),
		members:   map[string]*MemberMonitorStatus{},
	}
}

// CanonicalMemberSelector returns "server/profile" whenever Profile is set so
// profile-level auto_reconnect toggles are always honored even if Spec.Selector
// was stored as server-only.
func CanonicalMemberSelector(spec MemberSpec) string {
	if spec.Server != "" && spec.Profile != "" {
		return spec.Server + "/" + spec.Profile
	}
	return spec.Selector
}

// Run executes the monitoring loop until ctx is canceled (or until no tracked
// tunnel has auto_reconnect enabled when StopWhenIdle is true).
func (m *Monitor) Run(ctx context.Context) error {
	m.logf("monitor_start pid=%d config=%s", os.Getpid(), m.opts.ConfigPath)
	defer m.logf("monitor_stop pid=%d", os.Getpid())

	for {
		idle, err := m.CheckOnce(ctx)
		if err != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if idle && m.opts.StopWhenIdle {
			m.logf("monitor_idle_exit reason=no_auto_reconnect_tunnels")
			return nil
		}
		interval := m.effectivePolicy().CheckInterval
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// CheckOnce performs one serialized, race-free health-check and bounded-backoff
// reconnect pass across all tracked tunnels. It returns idle=true when zero
// tracked tunnels have auto_reconnect enabled.
func (m *Monitor) CheckOnce(ctx context.Context) (bool, error) {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()

	if m.opts.Coordinator == nil {
		return true, fmt.Errorf("monitor coordinator is nil")
	}
	tracked, err := m.opts.Coordinator.TrackedMembers(ctx)
	if err != nil {
		m.logf("monitor_inspect_error err=%v", err)
		return false, err
	}

	policy := m.effectivePolicy()
	seen := make(map[string]bool, len(tracked))
	anyAutoReconnect := false

	for _, member := range tracked {
		key := member.Spec.Server
		seen[key] = true

		selector := CanonicalMemberSelector(member.Spec)
		member.Spec.Selector = selector

		autoEnabled := false
		if m.opts.IsAutoReconnectEnabled != nil {
			autoEnabled = m.opts.IsAutoReconnectEnabled(selector)
			// Preserve bidirectional failover supervision when the active egress
			// was started via failover from an auto_reconnect-enabled primary.
			if !autoEnabled && member.FailoverFrom != "" {
				autoEnabled = m.opts.IsAutoReconnectEnabled(member.FailoverFrom)
			}
		}
		if autoEnabled {
			anyAutoReconnect = true
		}

		// Snapshot cursor and update metadata under m.mu before running I/O.
		now := m.opts.Now()
		var cursor LogCursor
		m.mu.Lock()
		st := m.ensureMemberStateLocked(member)
		st.Selector = selector
		st.Profile = member.Spec.Profile
		st.Role = member.Spec.Role
		st.Kind = member.Spec.Kind
		st.AutoReconnect = autoEnabled
		st.LastCheckAt = now
		// Sync durable failover provenance from active-stack.json so it survives
		// watchdog restarts and clears automatically on manual replacement.
		if member.FailoverFrom != "" {
			st.FailoverFrom = member.FailoverFrom
			st.FailoverReason = member.FailoverReason
			st.FailoverAt = member.FailoverAt
		} else if st.FailoverFrom != "" && member.Active && member.SessionID != "" && st.logSessionID != "" && st.logSessionID != member.SessionID {
			st.FailoverFrom = ""
			st.FailoverReason = ""
			st.FailoverAt = time.Time{}
		}
		cursor = LogCursor{
			SessionID:        st.logSessionID,
			Offset:           st.logOffset,
			SidecarSessionID: st.sidecarLogSession,
			SidecarOffset:    st.sidecarLogOffset,
			LastDNSProbeAt:   st.lastDNSProbeAt,
		}
		m.mu.Unlock()

		health := m.opts.HealthCheck(ctx, member, &cursor)
		now = m.opts.Now()

		// Stage 1: attempt non-disruptive self-heal (e.g. macOS DNS handoff
		// re-apply or bounce-and-restore to clear wedged mDNSResponder UDP
		// sockets) before counting failures or dropping live connections.
		partialResolvedKeepTunnel := false
		if !health.Healthy && health.SelfHealable && autoEnabled && m.opts.SelfHeal != nil {
			cooldown := m.opts.SelfHealCooldown
			if cooldown <= 0 {
				cooldown = 45 * time.Second
			}
			var (
				canHeal     bool
				healAttempt int
			)
			m.mu.Lock()
			st = m.ensureMemberStateLocked(member)
			canHeal = st.LastDNSHealAt.IsZero() || now.Sub(st.LastDNSHealAt) >= cooldown
			if canHeal {
				st.DNSHealAttempts++
				healAttempt = st.DNSHealAttempts
				st.LastDNSHealAt = now
				st.LastDNSHealReason = health.Reason
			}
			m.mu.Unlock()

			if canHeal {
				m.logf("dns_self_heal_attempt tunnel=%s attempt=%d reason=%q", selector, healAttempt, health.Reason)
				healRes, healErr := m.opts.SelfHeal(ctx, member, health.Reason)
				if healErr != nil {
					m.logf("dns_self_heal_failed tunnel=%s attempt=%d reason=%q err=%v", selector, healAttempt, health.Reason, healErr)
				} else if healRes.Applied {
					cursor.ForceDNSProbe = true
					recheck := m.opts.HealthCheck(ctx, member, &cursor)
					cursor.ForceDNSProbe = false
					now = m.opts.Now()
					if recheck.Healthy {
						m.mu.Lock()
						st = m.ensureMemberStateLocked(member)
						st.DNSHealSuccesses++
						m.mu.Unlock()
						m.logf("dns_self_heal_ok tunnel=%s method=%s reason=%q", selector, healRes.Method, health.Reason)
						health = recheck
					} else if recheck.PartialFailure {
						// Other critical hosts resolve cleanly after a fresh DNS
						// handoff cycle; do not flap a healthy tunnel for a single
						// remote host outage.
						m.logf("dns_self_heal_partial_unresolved tunnel=%s method=%s reason=%q action=keep_tunnel", selector, healRes.Method, recheck.Reason)
						partialResolvedKeepTunnel = true
						health = HealthResult{Healthy: true}
					} else {
						m.logf("dns_self_heal_unhealed tunnel=%s method=%s reason=%q", selector, healRes.Method, recheck.Reason)
						health = recheck
					}
				}
			} else if health.PartialFailure {
				// Cooldown active and other critical hosts still resolve through
				// the tunnel; keep the tunnel up until the next cooldown window.
				partialResolvedKeepTunnel = true
				health = HealthResult{Healthy: true}
			}
		}

		// Update health state and decide whether to reconnect under m.mu.
		shouldReconnect := false
		attemptNum := 0
		var logEvents []string

		m.mu.Lock()
		st = m.ensureMemberStateLocked(member)
		st.logSessionID = cursor.SessionID
		st.logOffset = cursor.Offset
		st.sidecarLogSession = cursor.SidecarSessionID
		st.sidecarLogOffset = cursor.SidecarOffset
		st.lastDNSProbeAt = cursor.LastDNSProbeAt
		st.LastCheckAt = now

		if health.Healthy {
			st.Healthy = true
			st.ConsecutiveFailures = 0
			st.consecutiveReconnectFailures = 0
			if !partialResolvedKeepTunnel {
				st.LastReason = ""
				st.LastError = ""
			}
			st.NextRetryAt = time.Time{}
			if st.HealthySince.IsZero() {
				st.HealthySince = now
			}
			if st.currentBackoffDur > 0 && now.Sub(st.HealthySince) >= policy.StableResetAfter {
				logEvents = append(logEvents, fmt.Sprintf("backoff_reset tunnel=%s stable_for=%s", st.Selector, now.Sub(st.HealthySince).Round(time.Second)))
				st.currentBackoffDur = 0
				st.CurrentBackoff = ""
			}
		} else {
			// Detect flapping: tunnel just reconnected recently and dropped before
			// completing the stability window. Advance exponential backoff immediately
			// so a flapping link never reconnect-storms every check_interval.
			wasHealthy := st.Healthy
			priorHealthySince := st.HealthySince
			st.Healthy = false
			st.HealthySince = time.Time{}
			st.ConsecutiveFailures++
			st.LastReason = health.Reason

			if !autoEnabled {
				if st.ConsecutiveFailures == 1 {
					logEvents = append(logEvents, fmt.Sprintf("health_degraded tunnel=%s auto_reconnect=false reason=%q action=skip", st.Selector, health.Reason))
				}
				// Clear stale backoff display when toggled off.
				st.currentBackoffDur = 0
				st.CurrentBackoff = ""
				st.NextRetryAt = time.Time{}
			} else {
				if wasHealthy && !st.LastReconnectAt.IsZero() && !priorHealthySince.IsZero() && now.Sub(priorHealthySince) < policy.StableResetAfter && st.NextRetryAt.IsZero() {
					// Flapping drop shortly after a previous reconnect: escalate backoff before retrying.
					next := m.advanceBackoffLocked(st, policy)
					delay := m.opts.Jitter(next, policy.InitialBackoff, policy.MaxBackoff)
					st.NextRetryAt = now.Add(delay)
					logEvents = append(logEvents, fmt.Sprintf("flapping_backoff tunnel=%s stable_only=%s backoff=%s next_retry=%s",
						st.Selector, now.Sub(priorHealthySince).Round(time.Millisecond), delay.Round(time.Millisecond), st.NextRetryAt.Format(time.RFC3339)))
				}
				if !health.Immediate && st.ConsecutiveFailures < policy.FailureThreshold {
					logEvents = append(logEvents, fmt.Sprintf("health_degraded tunnel=%s failures=%d/%d reason=%q", st.Selector, st.ConsecutiveFailures, policy.FailureThreshold, health.Reason))
				} else if st.NextRetryAt.IsZero() || !now.Before(st.NextRetryAt) {
					st.ReconnectAttempts++
					attemptNum = st.ReconnectAttempts
					shouldReconnect = true
				}
			}
		}
		m.mu.Unlock()

		for _, msg := range logEvents {
			m.logf("%s", msg)
		}

		if !shouldReconnect {
			if health.Healthy && member.Active && m.opts.OnMemberHealthy != nil {
				m.opts.OnMemberHealthy(member)
			}
			continue
		}

		if m.opts.OnReconnectStarting != nil {
			m.opts.OnReconnectStarting(member, health.Reason)
		}
		m.logf("reconnect_attempt tunnel=%s role=%s attempt=%d reason=%q", selector, member.Spec.Role, attemptNum, health.Reason)
		m.persistSnapshot(now)

		report, recErr := m.opts.Coordinator.ReconnectMember(ctx, selector, ReconnectOptions{
			RequireTracked:       true,
			ForceStop:            true,
			Timeout:              15 * time.Second,
			OnOverlayReconnected: m.opts.OnOverlayReconnected,
		})
		after := m.opts.Now()

		if recErr == nil && report.Verdict == VerdictClose {
			// Member was explicitly stopped (`wave-tun down` / `stop`) before reconnect ran.
			m.mu.Lock()
			delete(m.members, key)
			m.mu.Unlock()
			delete(seen, key)
			m.logf("reconnect_skipped_untracked tunnel=%s", selector)
			continue
		}

		if recErr == nil {
			m.mu.Lock()
			st := m.ensureMemberStateLocked(member)
			st.Healthy = true
			st.ConsecutiveFailures = 0
			st.consecutiveReconnectFailures = 0
			st.ReconnectSuccesses++
			successes := st.ReconnectSuccesses
			st.LastReconnectAt = after
			st.HealthySince = after
			st.NextRetryAt = time.Time{}
			st.LastError = ""
			st.LastReason = ""
			// Reset log & DNS probe cursors so the newly started session starts clean.
			st.logSessionID = ""
			st.logOffset = 0
			st.sidecarLogSession = ""
			st.sidecarLogOffset = 0
			st.lastDNSProbeAt = time.Time{}
			m.mu.Unlock()
			m.logf("reconnect_ok tunnel=%s role=%s successes=%d", selector, member.Spec.Role, successes)
			continue
		}

		m.mu.Lock()
		st = m.ensureMemberStateLocked(member)
		st.consecutiveReconnectFailures++
		consecRecFails := st.consecutiveReconnectFailures
		m.mu.Unlock()

		failoverThreshold := m.opts.FailoverThreshold
		if failoverThreshold <= 0 {
			failoverThreshold = 2
		}
		if member.Spec.Role == "egress" && consecRecFails >= failoverThreshold && m.opts.FailoverCandidates != nil {
			if foCoord, ok := m.opts.Coordinator.(FailoverCoordinator); ok {
				candidates := m.opts.FailoverCandidates(selector)
				budget := m.opts.FailoverTickBudget
				if budget <= 0 {
					budget = 45 * time.Second
				}
				foCtx, foCancel := context.WithTimeout(ctx, budget)
				tried := 0
				switched := false
				stoppedExternally := false
				for _, cand := range candidates {
					cand = strings.TrimSpace(cand)
					if cand == "" || strings.EqualFold(cand, selector) {
						continue
					}
					if foCtx.Err() != nil {
						m.logf("egress_failover_budget_exceeded from=%s tried=%d", selector, tried)
						break
					}
					tried++
					m.logf("egress_failover_attempt from=%s to=%s failures=%d reason=%q", selector, cand, consecRecFails, health.Reason)
					foReport, foErr := foCoord.FailoverEgress(foCtx, selector, cand, ReconnectOptions{
						RequireTracked:          true,
						ForceStop:               true,
						Timeout:                 15 * time.Second,
						ExpectedFailedSessionID: member.SessionID,
						FailoverReason:          health.Reason,
					})
					foAfter := m.opts.Now()
					if foErr == nil && foReport.Verdict == VerdictClose {
						// Either explicitly stopped or concurrently recovered under a new session.
						m.mu.Lock()
						delete(m.members, key)
						m.mu.Unlock()
						delete(seen, key)
						m.logf("reconnect_skipped_untracked tunnel=%s", selector)
						stoppedExternally = true
						break
					}
					if foErr == nil {
						var activeRepl MemberState
						foundRepl := false
						for _, rm := range foReport.Members {
							if rm.Spec.Role == "egress" && rm.Active {
								activeRepl = rm
								foundRepl = true
								break
							}
						}
						if !foundRepl {
							parsed, _ := ParseSelector(cand)
							parsed.Role = "egress"
							activeRepl = MemberState{Spec: parsed, Active: true}
						}
						newSel := CanonicalMemberSelector(activeRepl.Spec)
						newKey := activeRepl.Spec.Server
						newAuto := autoEnabled
						if m.opts.IsAutoReconnectEnabled != nil {
							newAuto = m.opts.IsAutoReconnectEnabled(newSel) || autoEnabled
						}
						m.mu.Lock()
						if newKey != key {
							delete(m.members, key)
						}
						m.members[newKey] = &MemberMonitorStatus{
							Selector:        newSel,
							Server:          activeRepl.Spec.Server,
							Profile:         activeRepl.Spec.Profile,
							Role:            "egress",
							Kind:            activeRepl.Spec.Kind,
							AutoReconnect:   newAuto,
							Healthy:         true,
							HealthySince:    foAfter,
							LastCheckAt:     foAfter,
							LastReconnectAt: foAfter,
							FailoverFrom:    selector,
							FailoverReason:  health.Reason,
							FailoverAt:      foAfter,
							logSessionID:    activeRepl.SessionID,
						}
						m.mu.Unlock()
						if newKey != key {
							delete(seen, key)
						}
						seen[newKey] = true
						m.logf("egress_failover_ok from=%s to=%s reason=%q", selector, newSel, health.Reason)
						switched = true
						break
					}
					m.logf("egress_failover_candidate_failed from=%s to=%s err=%v", selector, cand, foErr)
					var se *StackError
					if errors.As(foErr, &se) && se.Code == RollbackFailed {
						m.logf("egress_failover_aborted from=%s to=%s code=ROLLBACK_FAILED", selector, cand)
						break
					}
				}
				foCancel()
				if switched || stoppedExternally {
					continue
				}
				if tried > 0 {
					m.logf("egress_failover_exhausted from=%s candidates=%d reason=%q", selector, tried, health.Reason)
				}
			}
		}

		// Re-sample clock after any failover attempts so candidate timeouts do not
		// consume the next backoff window.
		after = m.opts.Now()
		m.mu.Lock()
		st = m.ensureMemberStateLocked(member)
		next := m.advanceBackoffLocked(st, policy)
		isPermAuth := isPermanentCredentialError(recErr)
		if isPermAuth && next < permanentCredentialBackoff {
			next = permanentCredentialBackoff
			st.currentBackoffDur = next
			st.CurrentBackoff = next.String()
		}
		maxDelay := policy.MaxBackoff
		if next > maxDelay {
			maxDelay = next
		}
		delay := m.opts.Jitter(next, policy.InitialBackoff, maxDelay)
		st.NextRetryAt = after.Add(delay)
		st.LastError = recErr.Error()
		nextRetry := st.NextRetryAt
		m.mu.Unlock()
		if isPermAuth {
			m.logf("reconnect_failed tunnel=%s attempt=%d kind=credential_unavailable backoff=%s next_retry=%s err=%v",
				selector, attemptNum, delay.Round(time.Millisecond), nextRetry.Format(time.RFC3339), recErr)
		} else {
			m.logf("reconnect_failed tunnel=%s attempt=%d backoff=%s next_retry=%s err=%v",
				selector, attemptNum, delay.Round(time.Millisecond), nextRetry.Format(time.RFC3339), recErr)
		}
	}

	// Prune tunnels that were explicitly stopped via `wave-tun down` / `stop`
	// and compute idle state strictly from the final tracked member set.
	anyAutoReconnect = false
	m.mu.Lock()
	for key, st := range m.members {
		if !seen[key] {
			delete(m.members, key)
			continue
		}
		if st.AutoReconnect {
			anyAutoReconnect = true
		}
	}
	m.mu.Unlock()

	m.persistSnapshot(m.opts.Now())
	return !anyAutoReconnect, nil
}

func (m *Monitor) advanceBackoffLocked(st *MemberMonitorStatus, policy MonitorPolicy) time.Duration {
	if st.currentBackoffDur == 0 {
		st.currentBackoffDur = policy.InitialBackoff
	} else {
		next := st.currentBackoffDur * 2
		if next > policy.MaxBackoff || next < st.currentBackoffDur {
			next = policy.MaxBackoff
		}
		st.currentBackoffDur = next
	}
	st.CurrentBackoff = st.currentBackoffDur.String()
	return st.currentBackoffDur
}

// Snapshot returns an immutable copy of current monitor state.
func (m *Monitor) Snapshot() WatchdogSnapshot {
	return m.snapshotAt(m.opts.Now())
}

func (m *Monitor) snapshotAt(now time.Time) WatchdogSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	members := make([]MemberMonitorStatus, 0, len(m.members))
	for _, st := range m.members {
		members = append(members, *st)
	}
	sort.Slice(members, func(i, j int) bool {
		if members[i].Role != members[j].Role {
			return members[i].Role == "overlay"
		}
		return members[i].Selector < members[j].Selector
	})
	return WatchdogSnapshot{
		Version:    1,
		PID:        os.Getpid(),
		ConfigPath: m.opts.ConfigPath,
		StartedAt:  m.startedAt,
		UpdatedAt:  now,
		Members:    members,
	}
}

func (m *Monitor) ensureMemberStateLocked(member MemberState) *MemberMonitorStatus {
	if st, ok := m.members[member.Spec.Server]; ok {
		return st
	}
	st := &MemberMonitorStatus{
		Selector: CanonicalMemberSelector(member.Spec),
		Server:   member.Spec.Server,
		Profile:  member.Spec.Profile,
		Role:     member.Spec.Role,
		Kind:     member.Spec.Kind,
	}
	m.members[member.Spec.Server] = st
	return st
}

func (m *Monitor) effectivePolicy() MonitorPolicy {
	p := m.opts.Policy()
	if p.CheckInterval <= 0 {
		p.CheckInterval = 5 * time.Second
	}
	if p.InitialBackoff <= 0 {
		p.InitialBackoff = 2 * time.Second
	}
	if p.MaxBackoff < p.InitialBackoff {
		p.MaxBackoff = p.InitialBackoff
	}
	if p.FailureThreshold <= 0 {
		p.FailureThreshold = 2
	}
	if p.StableResetAfter <= 0 {
		p.StableResetAfter = 60 * time.Second
	}
	return p
}

func (m *Monitor) persistSnapshot(now time.Time) {
	if strings.TrimSpace(m.opts.StatePath) == "" {
		return
	}
	snap := m.snapshotAt(now)
	_ = WriteWatchdogSnapshot(m.opts.StatePath, snap)
}

func (m *Monitor) logf(format string, args ...any) {
	ts := m.opts.Now().Format(time.RFC3339)
	m.logMu.Lock()
	defer m.logMu.Unlock()
	_, _ = fmt.Fprintf(m.opts.Log, "%s [watchdog] %s\n", ts, fmt.Sprintf(format, args...))
}

// WriteWatchdogSnapshot atomically persists a WatchdogSnapshot with mode 0600.
func WriteWatchdogSnapshot(path string, snap WatchdogSnapshot) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".watchdog-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadWatchdogSnapshot reads a persisted WatchdogSnapshot from path.
func ReadWatchdogSnapshot(path string) (WatchdogSnapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return WatchdogSnapshot{}, err
	}
	var snap WatchdogSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return WatchdogSnapshot{}, err
	}
	return snap, nil
}

// boundedJitter applies ±15% jitter while staying strictly within [minD, maxD].
func boundedJitter(base, minD, maxD time.Duration) time.Duration {
	if base <= 0 {
		return minD
	}
	factor := 0.85 + rand.Float64()*0.30
	d := time.Duration(float64(base) * factor)
	if d < minD {
		d = minD
	}
	if maxD > 0 && d > maxD {
		d = maxD
	}
	return d
}

// DefaultMemberHealthCheck evaluates process/interface status and scans newly
// appended session log bytes for protocol-level disconnect/dead-peer errors.
func DefaultMemberHealthCheck(_ context.Context, member MemberState, cursor *LogCursor) HealthResult {
	if !member.Active {
		reason := "session process exited"
		if member.Error != "" {
			reason = member.Error
		} else if member.Status != "" && member.Status != "inactive" {
			reason = "status=" + member.Status
		}
		return HealthResult{Healthy: false, Immediate: true, Reason: reason}
	}
	if !healthy(member) {
		reason := "tunnel degraded"
		if member.Status != "" {
			reason = "status=" + member.Status
		}
		return HealthResult{Healthy: false, Immediate: false, Reason: reason}
	}
	if sig, immediate := detectSessionLogFailure(member.Spec.Kind, member.SessionID, member.LogPath, cursor); sig != "" {
		return HealthResult{Healthy: false, Immediate: immediate, Reason: sig}
	}
	return HealthResult{Healthy: true}
}

var openConnectFatalLogPatterns = []string{
	"session terminated by server",
	"server requested disconnect",
	"cookie was rejected",
	"failed to reconnect to host",
	"reconnect failed",
	"bye packet received",
	"exiting due to",
}

var openConnectDegradedLogPatterns = []string{
	"cstp dead peer detection detected dead peer",
	"error reading from ssl",
	"ssl connection failure",
	"send bye packet",
}

var egressDegradedLogPatterns = []string{
	"outbound/vless: connection reset",
}

const permanentCredentialBackoff = 15 * time.Minute

func isPermanentCredentialError(err error) bool {
	if err == nil {
		return false
	}
	var ref *StackError
	if errors.As(err, &ref) && ref.Code != ProviderPrepareFailed {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "credential unavailable") ||
		strings.Contains(lower, "interaction not allowed") ||
		(strings.Contains(lower, "keychain") && (strings.Contains(lower, "unavailable") || strings.Contains(lower, "missing")))
}

// SidecarDegradedLogPatterns matches errors written to sidecar logs (e.g. _awg-proxy).
var SidecarDegradedLogPatterns = []string{
	"awg-proxy device error",
	"awg-proxy handshake timeout",
	"awg-proxy handshake stale",
	"awg proxy failed",
}

// ScanAppendedLog reads only newly appended bytes of logPath for sessionID.
//   - On initial attach (storedSession == ""), seeks to EOF so historical lines
//     from an already-running session never cause false triggers.
//   - On truncation / logtail ring-buffer rotation (size < offset), resets to
//     EOF instead of rewinding and rescanning old lines.
//   - On a genuine new sessionID after reconnect, reads from offset 0 (bounded
//     to the last 64 KiB) so fresh failures are captured immediately.
func ScanAppendedLog(logPath, sessionID string, storedSession *string, storedOffset *int64) string {
	if strings.TrimSpace(logPath) == "" || storedSession == nil || storedOffset == nil {
		return ""
	}
	if strings.TrimSpace(sessionID) == "" {
		sessionID = logPath
	}
	info, err := os.Stat(logPath)
	if err != nil || info.IsDir() {
		return ""
	}
	size := info.Size()
	if *storedSession == "" {
		// Initial attach to an already-running session: start watching at EOF.
		*storedSession = sessionID
		*storedOffset = size
		return ""
	}
	if *storedSession != sessionID {
		// Transitioned to a new session after reconnect: read fresh session output.
		*storedSession = sessionID
		*storedOffset = 0
	} else if size < *storedOffset {
		// Log was truncated/rotated by logtail (e.g. max_lines=1000): do NOT rewind
		// and rescan historical lines, or a single old error loops forever.
		*storedOffset = size
		return ""
	}
	if size <= *storedOffset {
		return ""
	}
	toRead := size - *storedOffset
	if toRead > 64<<10 {
		*storedOffset = size - (64 << 10)
		toRead = 64 << 10
	}
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Seek(*storedOffset, io.SeekStart); err != nil {
		return ""
	}
	buf := make([]byte, toRead)
	n, _ := io.ReadFull(f, buf)
	*storedOffset += int64(n)
	if n <= 0 {
		return ""
	}
	return strings.ToLower(string(buf[:n]))
}

func detectSessionLogFailure(kind ProviderKind, sessionID, logPath string, cursor *LogCursor) (string, bool) {
	if cursor == nil {
		return "", false
	}
	lower := ScanAppendedLog(logPath, sessionID, &cursor.SessionID, &cursor.Offset)
	if lower == "" {
		return "", false
	}
	if kind == ProviderOpenConnect {
		for _, pat := range openConnectFatalLogPatterns {
			if strings.Contains(lower, pat) {
				return "openconnect_log:" + pat, true
			}
		}
		for _, pat := range openConnectDegradedLogPatterns {
			if strings.Contains(lower, pat) {
				return "openconnect_log:" + pat, false
			}
		}
		return "", false
	}
	for _, pat := range egressDegradedLogPatterns {
		if strings.Contains(lower, pat) {
			return "egress_log:" + pat, false
		}
	}
	return "", false
}
