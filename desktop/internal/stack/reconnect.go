package stack

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ReconnectOptions controls single-member recovery via Coordinator.ReconnectMember.
type ReconnectOptions struct {
	// RequireTracked refuses to resurrect a tunnel that is no longer present in
	// active-stack.json (for example after an explicit `wave-tun down` or `stop`).
	RequireTracked bool
	// ForceStop escalates to SIGKILL if stopping a wedged remnant times out.
	ForceStop bool
	// Timeout bounds stopping any degraded remnant of the target tunnel.
	Timeout time.Duration
	// OnOverlayReconnected runs after an overlay tunnel reconnects without
	// restarting the surviving egress tunnel (e.g. to trigger WebKit flush).
	OnOverlayReconnected func(MemberState)
	// ExpectedFailedSessionID pins egress failover to the specific failed
	// session observed by the caller so a concurrently recovered egress is never stopped.
	ExpectedFailedSessionID string
	// FailoverReason records the concise failure trigger persisted on a failover egress.
	FailoverReason string
}

// mergeActiveWithTrackedInactive preserves inactive/reconnecting sibling records
// from saved alongside current active members, excluding removedServer.
func mergeActiveWithTrackedInactive(active []MemberState, saved []MemberState, removedServer string) []MemberState {
	seen := make(map[string]bool, len(active)+1)
	if removedServer != "" {
		seen[removedServer] = true
	}
	out := make([]MemberState, 0, len(active)+len(saved))
	for _, m := range active {
		if m.Spec.Server == removedServer {
			continue
		}
		out = append(out, m)
		seen[m.Spec.Server] = true
	}
	for _, m := range saved {
		if seen[m.Spec.Server] {
			continue
		}
		// Retain tracked inactive/reconnecting siblings so `down` on sibling B
		// never cancels backoff recovery of sibling A.
		cp := m
		cp.Active = false
		if cp.Status == "" || cp.Status == "active" {
			cp.Status = "reconnecting"
		}
		out = append(out, cp)
		seen[cp.Spec.Server] = true
	}
	sortMembers(out)
	return out
}

// TrackedMembers returns the desired stack members persisted in active-stack.json
// (including members currently marked reconnecting) alongside live status from
// their providers.
func (c *Coordinator) TrackedMembers(ctx context.Context) ([]MemberState, error) {
	var out []MemberState
	_, err := c.transaction(ctx, func() (StackReport, error) {
		state, err := c.saved()
		if err != nil {
			return StackReport{}, err
		}
		if len(state.Members) == 0 {
			return StackReport{State: StateIdle}, nil
		}
		specs := make([]MemberSpec, 0, len(state.Members))
		for _, m := range state.Members {
			specs = append(specs, m.Spec)
		}
		orderSpecs(specs)
		for _, s := range specs {
			if s.Kind == ProviderOpenConnect {
				s.Role = "overlay"
			} else {
				s.Role = "egress"
			}
			p := c.providers[s.Kind]
			if p == nil {
				return StackReport{}, fmt.Errorf("provider %s unavailable for tracked member %s", s.Kind, s.Selector)
			}
			m, serr := p.Status(ctx, s)
			if serr != nil {
				m = MemberState{Spec: s, Active: false, Status: "error", Error: serr.Error()}
			}
			if m.Spec.Server != s.Server || m.Spec.Selector == "" {
				m.Spec = s
			}
			m = preserveAppliedFragments(m, state.Members)
			m.Tracked = true
			out = append(out, m)
		}
		return StackReport{State: stateFor(activeOnly(out)), Members: out}, nil
	})
	return out, err
}

// ReconnectMember recovers one failed or degraded tunnel without tearing down
// healthy sibling tunnels. Only the targeted tunnel is stopped (including stale
// session cleanup) and restarted; surviving overlay or egress siblings stay up.
func (c *Coordinator) ReconnectMember(ctx context.Context, selector string, opts ReconnectOptions) (StackReport, error) {
	return c.transaction(ctx, func() (StackReport, error) {
		spec, err := c.resolveSpec(ctx, selector)
		if err != nil {
			return failedReport(err)
		}
		saved, err := c.saved()
		if err != nil {
			return failedReport(refusal(ProviderUnavailable, StateIdle, selector, err))
		}
		tracked := false
		for _, m := range saved.Members {
			if m.Spec.Server == spec.Server && (spec.Profile == "" || m.Spec.Profile == "" || m.Spec.Profile == spec.Profile) {
				tracked = true
				break
			}
		}
		if opts.RequireTracked && !tracked {
			return StackReport{Verdict: VerdictClose, State: stateFor(activeOnly(saved.Members)), Members: saved.Members}, nil
		}

		all, err := c.inspectRequested(ctx, []MemberSpec{spec})
		if err != nil {
			return failedReport(refusal(ProviderUnavailable, StateIdle, selector, err))
		}

		var liveTarget *MemberState
		var activeSiblings []MemberState
		activeByServer := map[string]bool{}
		for i, m := range all {
			if m.Spec.Server == spec.Server {
				cp := all[i]
				liveTarget = &cp
				continue
			}
			if m.Active {
				activeSiblings = append(activeSiblings, m)
				activeByServer[m.Spec.Server] = true
			}
		}

		// Preserve any other tracked inactive/reconnecting sibling records so
		// recovering tunnel A never drops tunnel B from active-stack.json.
		var inactiveSiblings []MemberState
		for _, m := range saved.Members {
			if m.Spec.Server != spec.Server && !activeByServer[m.Spec.Server] {
				inactiveSiblings = append(inactiveSiblings, m)
			}
		}

		persistMembers := func(siblings []MemberState, target MemberState) []MemberState {
			combined := make([]MemberState, 0, len(siblings)+len(inactiveSiblings)+1)
			combined = append(combined, siblings...)
			combined = append(combined, inactiveSiblings...)
			combined = append(combined, target)
			sortMembers(combined)
			return combined
		}

		if spec.Role == "egress" {
			for _, m := range activeSiblings {
				if m.Spec.Role == "egress" {
					return failedReport(refusal(StackTunConflict, StateIdle, spec.Selector, fmt.Errorf("another egress %s is active", m.Spec.Selector)))
				}
			}
		}

		// Capture the overlay fragments currently applied to the surviving healthy
		// egress before stopping/cleaning the target overlay. Trust ONLY the egress
		// member's verified persisted AppliedRouting/AppliedDNS (which survives
		// failed overlay reconnect attempts that cleared the overlay's own session
		// file). If the egress has no verified baseline (e.g. externally restarted
		// or legacy state file), leave hasPrevOverlay=false so reconciliation runs
		// once to establish a verified baseline.
		var prevOverlayFragments []PreparedMember
		var hasPrevOverlay bool
		if spec.Role == "overlay" {
			egIdx := -1
			for i, m := range activeSiblings {
				if m.Spec.Role == "egress" && healthy(m) {
					egIdx = i
					break
				}
			}
			if egIdx >= 0 && activeSiblings[egIdx].AppliedRouting != nil && activeSiblings[egIdx].AppliedDNS != nil {
				prevOverlayFragments = []PreparedMember{{
					Routing: *cloneRoutingFragment(*activeSiblings[egIdx].AppliedRouting),
					DNS:     *cloneDNSFragment(*activeSiblings[egIdx].AppliedDNS),
				}}
				hasPrevOverlay = true
			}
		}

		// Step 1: Stop or clean up ONLY the target remnant (both live degraded
		// remnants AND crashed stale sessions so DNS handoff restore / orphaned
		// resolver cleanup runs before restart). Healthy siblings are untouched.
		p := c.providers[spec.Kind]
		if liveTarget != nil && (liveTarget.Active || liveTarget.Status == "stale" || liveTarget.SessionID != "" || liveTarget.PID > 0 || spec.Kind == ProviderOpenConnect) {
			stopped, stopErr := p.Stop(ctx, spec, opts.ForceStop, defaultTimeout(opts.Timeout))
			if stopErr != nil || stopped.Active {
				targetFailed := MemberState{Spec: spec, Active: stopped.Active, Status: "reconnecting", Error: fmt.Sprintf("stop degraded session: %v", stopErr)}
				_ = c.save(persistMembers(activeSiblings, targetFailed))
				return failedReport(refusal(ProviderStartFailed, StateStopping, spec.Selector, errors.Join(stopErr, errors.New("could not stop degraded tunnel before reconnect"))))
			}
		}

		report := StackReport{
			Verdict:     VerdictAdmit,
			State:       StatePreparingProviders,
			Transitions: []State{StatePreparingProviders},
		}

		var peers []PreparedMember
		if spec.Role == "egress" {
			var healthyOverlays []MemberState
			for _, m := range activeSiblings {
				if m.Spec.Role == "overlay" && healthy(m) {
					healthyOverlays = append(healthyOverlays, m)
				}
			}
			peers, err = c.fragments(ctx, healthyOverlays)
			if err != nil {
				targetFailed := MemberState{Spec: spec, Active: false, Status: "reconnecting", Error: err.Error()}
				_ = c.save(persistMembers(activeSiblings, targetFailed))
				return failedReport(refusal(ProviderPrepareFailed, StatePreparingProviders, spec.Selector, err))
			}
		}

		prepared, err := p.Prepare(ctx, spec, peers)
		if err != nil {
			targetFailed := MemberState{Spec: spec, Active: false, Status: "reconnecting", Error: err.Error()}
			_ = c.save(persistMembers(activeSiblings, targetFailed))
			return failedReport(refusal(ProviderPrepareFailed, StatePreparingProviders, spec.Selector, err))
		}
		prepared.Spec = spec

		// Order-B gateway pre-exclusion for overlay reconnect when a healthy egress
		// sibling is active: only pre-reconcile the egress if any newly resolved
		// gateway CIDR is missing from the prior overlay excludes (e.g. gateway IP
		// rotated or previous session record was cleared). Otherwise leave egress untouched!
		updatedSiblings := append([]MemberState(nil), activeSiblings...)
		egressIdx := -1
		if spec.Role == "overlay" {
			for i, m := range updatedSiblings {
				if m.Spec.Role == "egress" && healthy(m) {
					egressIdx = i
					break
				}
			}
			if egressIdx >= 0 && len(prepared.Routing.RouteExcludes) > 0 {
				alreadyExcluded := hasPrevOverlay && hasAllRouteExcludes(prevOverlayFragments, prepared.Routing.RouteExcludes)
				if !alreadyExcluded {
					var otherOverlays []MemberState
					for _, m := range updatedSiblings {
						if m.Spec.Role == "overlay" && healthy(m) {
							otherOverlays = append(otherOverlays, m)
						}
					}
					otherPeers, perr := c.fragments(ctx, otherOverlays)
					if perr == nil {
						gateway := PreparedMember{
							Spec:    spec,
							Routing: RoutingFragment{RouteExcludes: prepared.Routing.RouteExcludes, DirectProcess: prepared.Routing.DirectProcess},
						}
						preReconciled, recErr := c.reconcile(ctx, updatedSiblings[egressIdx], append(otherPeers, gateway))
						if recErr != nil || !healthy(preReconciled) {
							if !preReconciled.Active {
								preReconciled.Status = "reconnecting"
							}
							updatedSiblings[egressIdx] = preReconciled
							targetFailed := MemberState{Spec: spec, Active: false, Status: "reconnecting", Error: "pre-exclude gateway on egress failed"}
							_ = c.save(persistMembers(updatedSiblings, targetFailed))
							return failedReport(refusal(ProviderStartFailed, StateApplyingCorePrimitives, spec.Selector, errors.Join(recErr, errors.New("pre-exclude overlay gateway on surviving egress"))))
						}
						updatedSiblings[egressIdx] = preReconciled
					}
				}
			}
		}

		r, d := MergeFragments(peers)
		report.State = StateApplyingCorePrimitives
		report.Transitions = append(report.Transitions, report.State)
		started, startErr := p.Start(ctx, prepared, r, d)
		started.Spec = spec
		if startErr != nil {
			if started.Active || started.SessionID != "" || started.PID > 0 {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				_, _ = p.Stop(cleanupCtx, spec, true, 15*time.Second)
				cancel()
			}
			targetFailed := MemberState{Spec: spec, Active: false, Status: "reconnecting", Error: startErr.Error()}
			_ = c.save(persistMembers(updatedSiblings, targetFailed))
			return failedReport(refusal(ProviderStartFailed, StateApplyingCorePrimitives, spec.Selector, startErr))
		}

		report.State = StateVerifyingReadiness
		report.Transitions = append(report.Transitions, report.State)
		live, statusErr := p.Status(ctx, spec)
		if statusErr != nil || !healthy(live) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			_, _ = p.Stop(cleanupCtx, spec, true, 15*time.Second)
			cancel()
			cause := statusErr
			if cause == nil {
				cause = errors.New("reconnected tunnel failed readiness check")
			}
			targetFailed := MemberState{Spec: spec, Active: false, Status: "reconnecting", Error: cause.Error()}
			_ = c.save(persistMembers(updatedSiblings, targetFailed))
			return failedReport(refusal(ReadinessFailed, StateVerifyingReadiness, spec.Selector, cause))
		}
		live.Spec = spec
		if spec.Role == "egress" {
			setAppliedFragments(&live, r, d)
		}

		// For an overlay reconnect, avoid disturbing the healthy egress sibling
		// unless the overlay's live routing/DNS fragments actually changed
		// (for example, a new utun interface name or corporate DNS IP).
		if spec.Role == "overlay" {
			egressRestarted := false
			if egressIdx >= 0 {
				var activeOverlays []MemberState
				for _, m := range updatedSiblings {
					if m.Spec.Role == "overlay" && healthy(m) {
						activeOverlays = append(activeOverlays, m)
					}
				}
				activeOverlays = append(activeOverlays, live)
				newPeers, fragErr := c.fragments(ctx, activeOverlays)
				if fragErr != nil {
					_ = c.save(persistMembers(updatedSiblings, live))
					return failedReport(refusal(ReadinessFailed, StateVerifyingReadiness, spec.Selector, fmt.Errorf("read live overlay fragments after reconnect: %w", fragErr)))
				}
				needReconcile := !hasPrevOverlay || !fragmentsMatch(prevOverlayFragments, newPeers)
				if needReconcile {
					updatedEgress, recErr := c.reconcile(ctx, updatedSiblings[egressIdx], newPeers)
					if recErr != nil || !healthy(updatedEgress) {
						if !updatedEgress.Active {
							updatedEgress.Status = "reconnecting"
						}
						updatedSiblings[egressIdx] = updatedEgress
						_ = c.save(persistMembers(updatedSiblings, live))
						return failedReport(refusal(ReadinessFailed, StateVerifyingReadiness, updatedSiblings[egressIdx].Spec.Selector, errors.Join(recErr, errors.New("reconcile surviving egress after overlay fragment change"))))
					}
					updatedSiblings[egressIdx] = updatedEgress
					egressRestarted = true
				}
			}
			if !egressRestarted && opts.OnOverlayReconnected != nil {
				opts.OnOverlayReconnected(live)
			}
		}

		finalMembers := persistMembers(updatedSiblings, live)
		if err := c.save(finalMembers); err != nil {
			return failedReport(refusal(ProviderStartFailed, StateActive, spec.Selector, fmt.Errorf("persist stack: %w", err)))
		}
		report.State = StateActive
		report.Members = finalMembers
		report.Transitions = append(report.Transitions, StateActive)
		return report, nil
	})
}

func sortMembers(members []MemberState) {
	slices.SortStableFunc(members, func(a, b MemberState) int {
		if a.Spec.Role != b.Spec.Role {
			if a.Spec.Role == "overlay" {
				return -1
			}
			return 1
		}
		if a.Spec.Selector < b.Spec.Selector {
			return -1
		}
		if a.Spec.Selector > b.Spec.Selector {
			return 1
		}
		return 0
	})
}

func hasAllRouteExcludes(peers []PreparedMember, required []string) bool {
	r, _ := MergeFragments(peers)
	for _, want := range required {
		if !slices.Contains(r.RouteExcludes, want) {
			return false
		}
	}
	return true
}

func cloneRoutingFragment(r RoutingFragment) *RoutingFragment {
	return &RoutingFragment{
		RouteExcludes:  append([]string(nil), r.RouteExcludes...),
		IncludeRoutes:  append([]string(nil), r.IncludeRoutes...),
		BypassSuffixes: append([]string(nil), r.BypassSuffixes...),
		DirectProcess:  append([]string(nil), r.DirectProcess...),
	}
}

func cloneDNSFragment(d DNSFragment) *DNSFragment {
	return &DNSFragment{
		Domains:       append([]string(nil), d.Domains...),
		BypassDomains: append([]string(nil), d.BypassDomains...),
		Nameservers:   append([]string(nil), d.Nameservers...),
		SystemServers: append([]string(nil), d.SystemServers...),
		Interface:     d.Interface,
	}
}

func setAppliedFragments(m *MemberState, r RoutingFragment, d DNSFragment) {
	if m == nil {
		return
	}
	mr, md := MergeFragments([]PreparedMember{{Routing: r, DNS: d}})
	m.AppliedRouting = cloneRoutingFragment(mr)
	m.AppliedDNS = cloneDNSFragment(md)
}

func sameEgressInstance(live, prev MemberState) bool {
	if live.Spec.Server != prev.Spec.Server || !live.Active || !prev.Active {
		return false
	}
	hasIdentity := false
	if live.SessionID != "" || prev.SessionID != "" {
		if live.SessionID == "" || live.SessionID != prev.SessionID {
			return false
		}
		hasIdentity = true
	}
	if live.PID > 0 || prev.PID > 0 {
		if live.PID <= 0 || live.PID != prev.PID {
			return false
		}
		hasIdentity = true
	}
	return hasIdentity
}

func preserveAppliedFragments(live MemberState, saved []MemberState) MemberState {
	if live.Spec.Role != "egress" || !live.Active {
		return live
	}
	for _, prev := range saved {
		if !sameEgressInstance(live, prev) {
			continue
		}
		if prev.AppliedRouting != nil && prev.AppliedDNS != nil {
			setAppliedFragments(&live, *prev.AppliedRouting, *prev.AppliedDNS)
		}
		if prev.FailoverFrom != "" {
			live.FailoverFrom = prev.FailoverFrom
			live.FailoverReason = prev.FailoverReason
			live.FailoverAt = prev.FailoverAt
		}
		return live
	}
	return live
}

func fragmentsMatch(a, b []PreparedMember) bool {
	ar, ad := MergeFragments(a)
	br, bd := MergeFragments(b)
	return slices.Equal(ar.RouteExcludes, br.RouteExcludes) &&
		slices.Equal(ar.IncludeRoutes, br.IncludeRoutes) &&
		slices.Equal(ar.BypassSuffixes, br.BypassSuffixes) &&
		slices.Equal(ar.DirectProcess, br.DirectProcess) &&
		slices.Equal(ad.Domains, bd.Domains) &&
		slices.Equal(ad.BypassDomains, bd.BypassDomains) &&
		slices.Equal(ad.Nameservers, bd.Nameservers) &&
		slices.Equal(ad.SystemServers, bd.SystemServers) &&
		ad.Interface == bd.Interface
}
