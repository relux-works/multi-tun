package stack

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// FailoverEgress atomically replaces a failing tracked egress tunnel with an
// alternate configured egress selector while preserving healthy overlay tunnels,
// overlay route/DNS exclusions, and fail-closed enforcement. If preparing or
// starting the replacement fails cleanly, the original failed egress stays
// tracked as reconnecting. If replacement cleanup fails or launch outcome is
// unknown, the unresolved replacement is persisted and RollbackFailed is returned
// so no second egress can start alongside it.
func (c *Coordinator) FailoverEgress(ctx context.Context, failedSelector, replacementSelector string, opts ReconnectOptions) (StackReport, error) {
	return c.transaction(ctx, func() (StackReport, error) {
		failedSpec, err := c.resolveSpec(ctx, failedSelector)
		if err != nil {
			return failedReport(err)
		}
		replSpec, err := c.resolveSpec(ctx, replacementSelector)
		if err != nil {
			return failedReport(err)
		}
		if failedSpec.Role != "egress" || replSpec.Role != "egress" {
			return failedReport(refusal(StackInvalidSelector, StateIdle, replacementSelector, errors.New("egress failover requires egress selectors")))
		}
		if failedSpec.Server == replSpec.Server && failedSpec.Profile == replSpec.Profile {
			return failedReport(refusal(StackDuplicateServer, StateIdle, replacementSelector, errors.New("failover replacement must differ from failed egress")))
		}

		saved, err := c.saved()
		if err != nil {
			return failedReport(refusal(ProviderUnavailable, StateIdle, failedSelector, err))
		}
		tracked := false
		for _, m := range saved.Members {
			if m.Spec.Server == failedSpec.Server && (failedSpec.Profile == "" || m.Spec.Profile == "" || m.Spec.Profile == failedSpec.Profile) {
				tracked = true
				break
			}
		}
		if opts.RequireTracked && !tracked {
			return StackReport{Verdict: VerdictClose, State: stateFor(activeOnly(saved.Members)), Members: saved.Members}, nil
		}

		all, err := c.inspectRequested(ctx, []MemberSpec{failedSpec, replSpec})
		if err != nil {
			return failedReport(refusal(ProviderUnavailable, StateIdle, replacementSelector, err))
		}

		var (
			liveFailed     *MemberState
			liveRepl       *MemberState
			activeSiblings []MemberState
		)
		activeByServer := map[string]bool{}
		for i, m := range all {
			if m.Spec.Server == failedSpec.Server {
				cp := all[i]
				liveFailed = &cp
				continue
			}
			if m.Spec.Server == replSpec.Server {
				cp := all[i]
				liveRepl = &cp
				continue
			}
			if m.Active {
				if m.Spec.Role == "egress" {
					return failedReport(refusal(StackTunConflict, StateIdle, replacementSelector, fmt.Errorf("another egress %s is active", m.Spec.Selector)))
				}
				activeSiblings = append(activeSiblings, m)
				activeByServer[m.Spec.Server] = true
			}
		}

		// Guard against stale failure observations: if another caller recovered
		// the failed egress under a new healthy session while failover was queued,
		// do NOT tear down the newly recovered egress.
		if liveFailed != nil && healthy(*liveFailed) && opts.ExpectedFailedSessionID != "" && liveFailed.SessionID != "" && liveFailed.SessionID != opts.ExpectedFailedSessionID {
			return StackReport{Verdict: VerdictClose, State: StateActive, Members: saved.Members}, nil
		}

		var inactiveSiblings []MemberState
		for _, m := range saved.Members {
			if m.Spec.Server != failedSpec.Server && m.Spec.Server != replSpec.Server && !activeByServer[m.Spec.Server] {
				inactiveSiblings = append(inactiveSiblings, m)
			}
		}

		persistMembers := func(extra ...MemberState) []MemberState {
			combined := make([]MemberState, 0, len(activeSiblings)+len(inactiveSiblings)+len(extra))
			combined = append(combined, activeSiblings...)
			combined = append(combined, inactiveSiblings...)
			combined = append(combined, extra...)
			sortMembers(combined)
			return combined
		}

		var healthyOverlays []MemberState
		for _, m := range activeSiblings {
			if m.Spec.Role == "overlay" && healthy(m) {
				healthyOverlays = append(healthyOverlays, m)
			}
		}
		peers, err := c.fragments(ctx, healthyOverlays)
		if err != nil {
			return failedReport(refusal(ProviderPrepareFailed, StatePreparingProviders, replSpec.Selector, err))
		}

		report := StackReport{
			Verdict:     VerdictAdmit,
			State:       StatePreparingProviders,
			Transitions: []State{StatePreparingProviders},
		}

		replProvider := c.providers[replSpec.Kind]
		prepared, err := replProvider.Prepare(ctx, replSpec, peers)
		if err != nil {
			return failedReport(refusal(ProviderPrepareFailed, StatePreparingProviders, replSpec.Selector, err))
		}
		prepared.Spec = replSpec

		failedProvider := c.providers[failedSpec.Kind]
		if liveFailed != nil && (liveFailed.Active || liveFailed.Status == "stale" || liveFailed.SessionID != "" || liveFailed.PID > 0) {
			stopped, stopErr := failedProvider.Stop(ctx, failedSpec, opts.ForceStop, defaultTimeout(opts.Timeout))
			if stopErr != nil || stopped.Active {
				failedState := MemberState{Spec: failedSpec, Active: stopped.Active, Status: "reconnecting", Error: fmt.Sprintf("stop failed egress: %v", stopErr)}
				_ = c.save(persistMembers(failedState))
				return failedReport(refusal(ProviderStartFailed, StateStopping, failedSpec.Selector, errors.Join(stopErr, errors.New("could not stop failed egress before failover"))))
			}
		}
		if liveRepl != nil && (liveRepl.Active || liveRepl.Status == "stale" || liveRepl.SessionID != "" || liveRepl.PID > 0) {
			stopped, stopErr := replProvider.Stop(ctx, replSpec, opts.ForceStop, defaultTimeout(opts.Timeout))
			if stopErr != nil || stopped.Active {
				failedState := MemberState{Spec: failedSpec, Active: false, Status: "reconnecting", Error: fmt.Sprintf("stop stale failover target %s: %v", replSpec.Selector, stopErr)}
				unresolved := *liveRepl
				unresolved.Active = true
				unresolved.Status = "failed"
				_ = c.save(persistMembers(failedState, unresolved))
				return failedReport(refusal(RollbackFailed, StateStopping, replSpec.Selector, errors.Join(stopErr, errors.New("could not stop stale failover target before start"))))
			}
		}

		r, d := MergeFragments(peers)
		report.State = StateApplyingCorePrimitives
		report.Transitions = append(report.Transitions, report.State)
		started, startErr := replProvider.Start(ctx, prepared, r, d)
		started.Spec = replSpec
		if startErr != nil {
			if errors.Is(startErr, ErrStartOutcomeUnknown) {
				unresolved := started
				unresolved.Spec = replSpec
				unresolved.Active = true
				unresolved.Status = "unknown"
				unresolved.Error = startErr.Error()
				failedState := MemberState{Spec: failedSpec, Active: false, Status: "reconnecting", Error: fmt.Sprintf("failover to %s outcome unknown", replSpec.Selector)}
				_ = c.save(persistMembers(failedState, unresolved))
				return failedReport(refusal(RollbackFailed, StateApplyingCorePrimitives, replSpec.Selector, startErr))
			}
			if started.Active || started.SessionID != "" || started.PID > 0 {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				stoppedRepl, stopErr := replProvider.Stop(cleanupCtx, replSpec, true, 15*time.Second)
				cancel()
				if stopErr != nil || stoppedRepl.Active {
					unresolved := started
					unresolved.Active = true
					unresolved.Status = "failed"
					unresolved.Error = errors.Join(startErr, stopErr).Error()
					failedState := MemberState{Spec: failedSpec, Active: false, Status: "reconnecting", Error: fmt.Sprintf("failover cleanup %s incomplete", replSpec.Selector)}
					_ = c.save(persistMembers(failedState, unresolved))
					return failedReport(refusal(RollbackFailed, StateApplyingCorePrimitives, replSpec.Selector, errors.Join(startErr, stopErr, errors.New("failover replacement cleanup incomplete"))))
				}
			}
			failedState := MemberState{Spec: failedSpec, Active: false, Status: "reconnecting", Error: fmt.Sprintf("failover to %s failed: %v", replSpec.Selector, startErr)}
			_ = c.save(persistMembers(failedState))
			return failedReport(refusal(ProviderStartFailed, StateApplyingCorePrimitives, replSpec.Selector, startErr))
		}

		report.State = StateVerifyingReadiness
		report.Transitions = append(report.Transitions, report.State)
		live, statusErr := replProvider.Status(ctx, replSpec)
		if statusErr != nil || !healthy(live) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			stoppedRepl, stopErr := replProvider.Stop(cleanupCtx, replSpec, true, 15*time.Second)
			cancel()
			cause := statusErr
			if cause == nil {
				cause = errors.New("failover egress failed readiness check")
			}
			if stopErr != nil || stoppedRepl.Active {
				unresolved := live
				unresolved.Spec = replSpec
				unresolved.Active = true
				unresolved.Status = "failed"
				unresolved.Error = errors.Join(cause, stopErr).Error()
				failedState := MemberState{Spec: failedSpec, Active: false, Status: "reconnecting", Error: fmt.Sprintf("failover readiness cleanup %s incomplete", replSpec.Selector)}
				_ = c.save(persistMembers(failedState, unresolved))
				return failedReport(refusal(RollbackFailed, StateVerifyingReadiness, replSpec.Selector, errors.Join(cause, stopErr, errors.New("failover replacement cleanup incomplete"))))
			}
			failedState := MemberState{Spec: failedSpec, Active: false, Status: "reconnecting", Error: fmt.Sprintf("failover to %s readiness failed: %v", replSpec.Selector, cause)}
			_ = c.save(persistMembers(failedState))
			return failedReport(refusal(ReadinessFailed, StateVerifyingReadiness, replSpec.Selector, cause))
		}
		live.Spec = replSpec
		setAppliedFragments(&live, r, d)
		live.FailoverFrom = failedSpec.Selector
		live.FailoverReason = opts.FailoverReason
		live.FailoverAt = time.Now().UTC()

		finalMembers := persistMembers(live)
		if err := c.save(finalMembers); err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			stoppedRepl, stopErr := replProvider.Stop(cleanupCtx, replSpec, true, 15*time.Second)
			cancel()
			if stopErr != nil || stoppedRepl.Active {
				return failedReport(refusal(RollbackFailed, StateActive, replSpec.Selector, errors.Join(fmt.Errorf("persist failover stack: %w", err), stopErr, errors.New("rollback after persist failure incomplete"))))
			}
			return failedReport(refusal(ProviderStartFailed, StateActive, replSpec.Selector, fmt.Errorf("persist failover stack: %w", err)))
		}
		report.State = StateActive
		report.Members = finalMembers
		report.Transitions = append(report.Transitions, StateActive)
		return report, nil
	})
}
