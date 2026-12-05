package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type reconnectFakeProvider struct {
	mu             sync.Mutex
	kind           ProviderKind
	log            *eventLog
	active         map[string]bool
	statusText     map[string]string
	iface          map[string]string
	logPaths       map[string]string
	sessionSeq     int
	sessionIDs     map[string]string
	failStarts     map[string]int // countdown of start failures
	overlayRoute   []string
	overlayDNS     []string
	overlayIface   string
	prepareGateway []string
}

func newReconnectFakeProvider(kind ProviderKind, log *eventLog) *reconnectFakeProvider {
	return &reconnectFakeProvider{
		kind:           kind,
		log:            log,
		active:         map[string]bool{},
		statusText:     map[string]string{},
		iface:          map[string]string{},
		logPaths:       map[string]string{},
		sessionIDs:     map[string]string{},
		failStarts:     map[string]int{},
		overlayRoute:   []string{"10.100.0.0/16", "203.0.113.1/32"},
		overlayDNS:     []string{"10.100.0.53"},
		overlayIface:   "utun7",
		prepareGateway: []string{"203.0.113.1/32"},
	}
}

func (f *reconnectFakeProvider) Kind() ProviderKind { return f.kind }

func (f *reconnectFakeProvider) Prepare(ctx context.Context, s MemberSpec, _ []PreparedMember) (PreparedMember, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log.add("prepare:" + s.Selector)
	m := PreparedMember{Spec: s}
	if s.Role == "overlay" {
		m.Routing = RoutingFragment{RouteExcludes: append([]string(nil), f.prepareGateway...), DirectProcess: []string{"openconnect"}}
	}
	return m, ctx.Err()
}

func (f *reconnectFakeProvider) Start(ctx context.Context, m PreparedMember, _ RoutingFragment, _ DNSFragment) (MemberState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log.add("start:" + m.Spec.Selector)
	if n := f.failStarts[m.Spec.Server]; n > 0 {
		f.failStarts[m.Spec.Server] = n - 1
		return MemberState{Spec: m.Spec, Active: false, Status: "failed"}, errors.New("simulated upstream unreachable")
	}
	f.sessionSeq++
	sid := fmt.Sprintf("sess-%s-%d", m.Spec.Server, f.sessionSeq)
	f.active[m.Spec.Server] = true
	f.statusText[m.Spec.Server] = "active"
	f.sessionIDs[m.Spec.Server] = sid
	iface := f.iface[m.Spec.Server]
	if iface == "" {
		if m.Spec.Role == "overlay" {
			iface = f.overlayIface
		} else {
			iface = "utun233"
		}
	}
	f.iface[m.Spec.Server] = iface
	return MemberState{
		Spec:      m.Spec,
		Active:    true,
		Status:    "active",
		SessionID: sid,
		PID:       1000 + f.sessionSeq,
		Interface: iface,
		LogPath:   f.logPaths[m.Spec.Server],
	}, ctx.Err()
}

func (f *reconnectFakeProvider) Stop(ctx context.Context, s MemberSpec, _ bool, _ time.Duration) (MemberState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log.add("stop:" + s.Selector)
	f.active[s.Server] = false
	f.statusText[s.Server] = "inactive"
	return MemberState{Spec: s, Active: false, Status: "inactive"}, ctx.Err()
}

func (f *reconnectFakeProvider) Status(ctx context.Context, s MemberSpec) (MemberState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	active := f.active[s.Server]
	st := f.statusText[s.Server]
	if st == "" {
		if active {
			st = "active"
		} else {
			st = "inactive"
		}
	}
	return MemberState{
		Spec:      s,
		Active:    active,
		Status:    st,
		SessionID: f.sessionIDs[s.Server],
		PID:       1001,
		Interface: f.iface[s.Server],
		LogPath:   f.logPaths[s.Server],
	}, ctx.Err()
}

func (f *reconnectFakeProvider) Fragments(_ context.Context, s MemberSpec) (RoutingFragment, DNSFragment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return RoutingFragment{
			RouteExcludes: append([]string(nil), f.overlayRoute...),
			DirectProcess: []string{"openconnect"},
		}, DNSFragment{
			Domains:     []string{"corp.example"},
			Nameservers: append([]string(nil), f.overlayDNS...),
			Interface:   f.overlayIface,
		}, nil
}

func (f *reconnectFakeProvider) Reconcile(ctx context.Context, s MemberSpec, _ RoutingFragment, _ DNSFragment) (MemberState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log.add("reconcile:" + s.Selector)
	f.sessionSeq++
	f.sessionIDs[s.Server] = fmt.Sprintf("reconciled-%d", f.sessionSeq)
	return MemberState{
		Spec:      s,
		Active:    true,
		Status:    "active",
		SessionID: f.sessionIDs[s.Server],
		PID:       2000 + f.sessionSeq,
		Interface: "utun233",
	}, ctx.Err()
}

func setupDualTunnelCoordinator(t *testing.T) (*Coordinator, *reconnectFakeProvider, *reconnectFakeProvider, *eventLog) {
	t.Helper()
	log := &eventLog{}
	oc := newReconnectFakeProvider(ProviderOpenConnect, log)
	eg := newReconnectFakeProvider(ProviderAmneziaAWG, log)
	specs := map[string]MemberSpec{
		"corp-overlay/outside": {Selector: "corp-overlay/outside", Server: "corp-overlay", Profile: "outside", Kind: ProviderOpenConnect, Role: "overlay"},
		"egress-us/primary":    {Selector: "egress-us/primary", Server: "egress-us", Profile: "primary", Kind: ProviderAmneziaAWG, Role: "egress"},
	}
	coord := NewCoordinator(CoordinatorOptions{
		Providers: map[ProviderKind]TunnelProvider{
			ProviderOpenConnect: oc,
			ProviderAmneziaAWG:  eg,
		},
		Resolve: func(_ context.Context, sel string) (MemberSpec, error) {
			if s, ok := specs[sel]; ok {
				return s, nil
			}
			for _, s := range specs {
				if s.Server == sel {
					return s, nil
				}
			}
			return MemberSpec{}, fmt.Errorf("unknown selector %q", sel)
		},
		Configured: []MemberSpec{specs["corp-overlay/outside"], specs["egress-us/primary"]},
		StatePath:  filepath.Join(t.TempDir(), "active-stack.json"),
	})
	if _, err := coord.StartStack(context.Background(), []string{"corp-overlay/outside", "egress-us/primary"}, StartStackOptions{}); err != nil {
		t.Fatalf("StartStack() error: %v", err)
	}
	// Clear initial startup events so tests assert purely reconnect behavior.
	log.mu.Lock()
	log.events = nil
	log.mu.Unlock()
	return coord, oc, eg, log
}

func TestReconnectMemberPreservesHealthySiblingAndHandlesFragmentDrift(t *testing.T) {
	t.Parallel()

	t.Run("egress drop reconnects only egress leaving overlay untouched", func(t *testing.T) {
		coord, oc, eg, log := setupDualTunnelCoordinator(t)
		// Simulate egress crash
		eg.mu.Lock()
		eg.active["egress-us"] = false
		eg.statusText["egress-us"] = "inactive"
		eg.mu.Unlock()

		report, err := coord.ReconnectMember(context.Background(), "egress-us/primary", ReconnectOptions{RequireTracked: true})
		if err != nil {
			t.Fatalf("ReconnectMember(egress) error: %v", err)
		}
		if report.Verdict != VerdictAdmit || report.State != StateActive {
			t.Fatalf("unexpected report: %+v", report)
		}
		events := log.all()
		if slices.Contains(events, "stop:corp-overlay/outside") || slices.Contains(events, "start:corp-overlay/outside") {
			t.Fatalf("healthy overlay sibling was disturbed during egress reconnect: %v", events)
		}
		if !slices.Contains(events, "start:egress-us/primary") {
			t.Fatalf("expected egress start, got %v", events)
		}
		oc.mu.Lock()
		ocUp := oc.active["corp-overlay"]
		oc.mu.Unlock()
		if !ocUp {
			t.Fatal("overlay sibling should remain active")
		}
	})

	t.Run("overlay drop with unchanged fragments reconnects overlay without restarting egress and triggers WebKit callback", func(t *testing.T) {
		coord, oc, _, log := setupDualTunnelCoordinator(t)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		overlayCallbackCount := 0
		report, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{
			RequireTracked: true,
			OnOverlayReconnected: func(m MemberState) {
				overlayCallbackCount++
			},
		})
		if err != nil {
			t.Fatalf("ReconnectMember(overlay) error: %v", err)
		}
		if report.Verdict != VerdictAdmit || overlayCallbackCount != 1 {
			t.Fatalf("report=%+v callbackCount=%d", report, overlayCallbackCount)
		}
		events := log.all()
		if slices.Contains(events, "stop:egress-us/primary") || slices.Contains(events, "reconcile:egress-us/primary") {
			t.Fatalf("healthy egress sibling should NOT be restarted when overlay fragments are unchanged: %v", events)
		}
		if !slices.Contains(events, "start:corp-overlay/outside") {
			t.Fatalf("expected overlay start, got %v", events)
		}
	})

	t.Run("overlay drop with changed interface reconciles surviving egress", func(t *testing.T) {
		coord, oc, _, log := setupDualTunnelCoordinator(t)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		// Wrap Prepare/Start effect: change overlay interface right after start via a custom fragment change.
		// Simulate new utun assigned on reconnect by mutating overlayIface after capture:
		// To trigger fragment mismatch cleanly, change overlayDNS right before reconnect succeeds by wrapping provider.
		// Even simpler: simulate degraded overlay whose previous fragments had 10.100.0.53 and after start DNS changed.
		coord.providers[ProviderOpenConnect] = &overlayMutatingProvider{reconnectFakeProvider: oc, newDNS: []string{"10.100.0.99"}}

		_, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true})
		if err != nil {
			t.Fatalf("ReconnectMember(overlay fragment drift) error: %v", err)
		}
		events := log.all()
		if !slices.Contains(events, "reconcile:egress-us/primary") {
			t.Fatalf("expected surviving egress reconcile when overlay DNS changed, got %v", events)
		}
	})

	t.Run("explicit Down cancels tracking so ReconnectMember never resurrects stopped tunnel", func(t *testing.T) {
		coord, oc, _, log := setupDualTunnelCoordinator(t)
		// Drop overlay, then explicitly run Down while overlay is inactive/backing off
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		if _, err := coord.Down(context.Background(), "corp-overlay/outside", DownOptions{}); err != nil {
			t.Fatalf("Down() error: %v", err)
		}
		report, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true})
		if err != nil {
			t.Fatalf("ReconnectMember(untracked) error: %v", err)
		}
		if report.Verdict != VerdictClose {
			t.Fatalf("expected VerdictClose for intentionally stopped tunnel, got %+v", report)
		}
		if slices.Contains(log.all(), "start:corp-overlay/outside") {
			t.Fatalf("intentionally stopped tunnel was resurrected: %v", log.all())
		}
	})
}

type overlayMutatingProvider struct {
	*reconnectFakeProvider
	newDNS []string
}

func (p *overlayMutatingProvider) Start(ctx context.Context, m PreparedMember, r RoutingFragment, d DNSFragment) (MemberState, error) {
	st, err := p.reconnectFakeProvider.Start(ctx, m, r, d)
	if err == nil {
		p.mu.Lock()
		p.overlayDNS = append([]string(nil), p.newDNS...)
		p.mu.Unlock()
	}
	return st, err
}

func TestMonitorPerTunnelToggleBackoffStabilityAndLogDetection(t *testing.T) {
	t.Parallel()

	coord, oc, eg, log := setupDualTunnelCoordinator(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "watchdog-state.json")

	// Prepare log file for OpenConnect DTLS/session termination detection
	ocLogPath := filepath.Join(t.TempDir(), "oc.log")
	if err := os.WriteFile(ocLogPath, []byte("Connected as 10.100.0.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oc.mu.Lock()
	oc.logPaths["corp-overlay"] = ocLogPath
	oc.mu.Unlock()

	autoToggles := map[string]bool{
		"corp-overlay/outside": true,
		"egress-us/primary":    false, // disabled initially!
	}

	var logBuf bytes.Buffer
	mon := NewMonitor(MonitorOptions{
		Coordinator: coord,
		StatePath:   statePath,
		Log:         &logBuf,
		Now:         func() time.Time { return now },
		Jitter:      func(base, minD, maxD time.Duration) time.Duration { return base }, // deterministic backoff
		Policy: func() MonitorPolicy {
			return MonitorPolicy{
				CheckInterval:    5 * time.Second,
				InitialBackoff:   2 * time.Second,
				MaxBackoff:       10 * time.Second,
				FailureThreshold: 2,
				StableResetAfter: 60 * time.Second,
			}
		},
		IsAutoReconnectEnabled: func(sel string) bool { return autoToggles[sel] },
	})

	// 1. Initial healthy pass
	idle, err := mon.CheckOnce(context.Background())
	if err != nil || idle {
		t.Fatalf("CheckOnce(healthy) idle=%t err=%v", idle, err)
	}

	// 2. Drop BOTH tunnels; ONLY corp-overlay (auto_reconnect=true) should attempt reconnect!
	// Also simulate 2 consecutive failures before success to test bounded exponential backoff: 2s -> 4s -> success.
	oc.mu.Lock()
	oc.active["corp-overlay"] = false
	oc.statusText["corp-overlay"] = "inactive"
	oc.failStarts["corp-overlay"] = 2
	oc.mu.Unlock()
	eg.mu.Lock()
	eg.active["egress-us"] = false
	eg.statusText["egress-us"] = "inactive"
	eg.mu.Unlock()

	// Attempt 1 fails -> backoff 2s
	now = now.Add(5 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	snap := mon.Snapshot()
	var ocSnap, egSnap MemberMonitorStatus
	for _, m := range snap.Members {
		if m.Server == "corp-overlay" {
			ocSnap = m
		} else {
			egSnap = m
		}
	}
	if ocSnap.ReconnectAttempts != 1 || ocSnap.CurrentBackoff != "2s" {
		t.Fatalf("attempt 1 unexpected ocSnap: %+v", ocSnap)
	}
	if egSnap.ReconnectAttempts != 0 || egSnap.AutoReconnect {
		t.Fatalf("disabled tunnel egress-us must NOT attempt reconnect: %+v", egSnap)
	}

	// 1s later (< 2s backoff) -> must NOT retry yet
	now = now.Add(1 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"].ReconnectAttempts; got != 1 {
		t.Fatalf("retried before backoff elapsed: attempts=%d", got)
	}

	// +2s later (>= 2s backoff) -> attempt 2 fails -> backoff doubles to 4s
	now = now.Add(2 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"]; got.ReconnectAttempts != 2 || got.CurrentBackoff != "4s" {
		t.Fatalf("attempt 2 unexpected backoff: %+v", got)
	}

	// +4s later -> attempt 3 succeeds!
	now = now.Add(4 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"]; !got.Healthy || got.ReconnectAttempts != 3 || got.ReconnectSuccesses != 1 {
		t.Fatalf("attempt 3 should have succeeded: %+v", got)
	}

	// 3. Stability window resets backoff after 60s continuous health
	now = now.Add(65 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"]; got.CurrentBackoff != "" {
		t.Fatalf("expected backoff reset after stable window, got %q", got.CurrentBackoff)
	}

	// 4. Protocol log death detection: OpenConnect writes "Session terminated by server" while PID still alive!
	f, err := os.OpenFile(ocLogPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("Session terminated by server; exiting.\n")
	_ = f.Close()

	now = now.Add(5 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"]; got.ReconnectSuccesses != 2 {
		t.Fatalf("expected OpenConnect fatal log line to trigger immediate reconnect (successes=2), got %+v", got)
	}

	// 5. Dynamically enable auto_reconnect on egress-us -> egress-us recovers on next tick!
	autoToggles["egress-us/primary"] = true
	now = now.Add(5 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["egress-us"]; !got.Healthy || got.ReconnectSuccesses != 1 {
		t.Fatalf("expected dynamically enabled egress-us to reconnect, got %+v", got)
	}

	// Verify atomic 0600 snapshot file on disk
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat watchdog snapshot: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("watchdog snapshot mode = %o, want 0600", info.Mode().Perm())
	}
	diskSnap, err := ReadWatchdogSnapshot(statePath)
	if err != nil || len(diskSnap.Members) != 2 {
		t.Fatalf("ReadWatchdogSnapshot = %+v, err=%v", diskSnap, err)
	}
	_ = log
}

func TestMonitorRaceAndLogTruncationSafety(t *testing.T) {
	t.Parallel()

	// 1. ScanAppendedLog: initial attach at EOF ignores old fatal lines;
	//    truncation (logtail ring-buffer trim) resets to EOF without rewinding.
	logPath := filepath.Join(t.TempDir(), "session.log")
	initial := "old fatal: Session terminated by server\nhealthy line\n"
	if err := os.WriteFile(logPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	var sess string
	var off int64
	if got := ScanAppendedLog(logPath, "sess-1", &sess, &off); got != "" {
		t.Fatalf("initial attach must seek to EOF and ignore old lines, got %q", got)
	}
	if off != int64(len(initial)) {
		t.Fatalf("offset = %d, want %d", off, len(initial))
	}
	// Simulate logtail truncating/replacing the file with shorter historical content (including old error)
	if err := os.WriteFile(logPath, []byte("Session terminated by server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ScanAppendedLog(logPath, "sess-1", &sess, &off); got != "" {
		t.Fatalf("truncation must NOT rewind and rescan historical lines, got %q", got)
	}
	// Appending a genuinely new error line after truncation MUST be detected
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("BYE packet received\n")
	_ = f.Close()
	if got := ScanAppendedLog(logPath, "sess-1", &sess, &off); got == "" || !bytes.Contains([]byte(got), []byte("bye packet received")) {
		t.Fatalf("expected newly appended error after truncation, got %q", got)
	}

	// 2. Concurrent CheckOnce + Snapshot goroutines must be 100% race-free under -race.
	coord, _, _, _ := setupDualTunnelCoordinator(t)
	var logBuf bytes.Buffer
	mon := NewMonitor(MonitorOptions{
		Coordinator:            coord,
		StatePath:              filepath.Join(t.TempDir(), "watchdog-state.json"),
		Log:                    &logBuf,
		IsAutoReconnectEnabled: func(string) bool { return true },
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 15 {
				_, _ = mon.CheckOnce(context.Background())
			}
		}()
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 30 {
				_ = mon.Snapshot()
			}
		}()
	}
	wg.Wait()
}

func TestReconnectStaleCleanupDownSiblingPreservationAndGatewayRotation(t *testing.T) {
	t.Parallel()

	t.Run("stale crashed egress runs Stop cleanup before Start", func(t *testing.T) {
		coord, _, eg, log := setupDualTunnelCoordinator(t)
		eg.mu.Lock()
		eg.active["egress-us"] = false
		eg.statusText["egress-us"] = "stale"
		eg.mu.Unlock()

		if _, err := coord.ReconnectMember(context.Background(), "egress-us/primary", ReconnectOptions{RequireTracked: true}); err != nil {
			t.Fatalf("ReconnectMember(stale egress) error: %v", err)
		}
		events := log.all()
		stopIdx := slices.Index(events, "stop:egress-us/primary")
		startIdx := slices.Index(events, "start:egress-us/primary")
		if stopIdx < 0 || startIdx < 0 || stopIdx > startIdx {
			t.Fatalf("expected stop before start for stale egress cleanup, got %v", events)
		}
	})

	t.Run("Down on sibling B preserves backing-off inactive sibling A in active-stack.json", func(t *testing.T) {
		coord, oc, _, _ := setupDualTunnelCoordinator(t)
		// Drop overlay A (simulating outage while backing off)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		// Operator explicitly stops sibling B (egress)
		if _, err := coord.Down(context.Background(), "egress-us/primary", DownOptions{}); err != nil {
			t.Fatalf("Down(egress) error: %v", err)
		}
		tracked, err := coord.TrackedMembers(context.Background())
		if err != nil {
			t.Fatalf("TrackedMembers() error: %v", err)
		}
		if len(tracked) != 1 || tracked[0].Spec.Server != "corp-overlay" {
			t.Fatalf("expected inactive sibling corp-overlay to remain tracked after Down(egress), got %+v", tracked)
		}
	})

	t.Run("overlay gateway rotation pre-reconciles surviving egress before starting overlay", func(t *testing.T) {
		coord, oc, _, log := setupDualTunnelCoordinator(t)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		// New gateway IP rotated to 203.0.113.99/32 (not in prior excludes [10.100.0.0/16, 203.0.113.1/32])
		oc.prepareGateway = []string{"203.0.113.99/32"}
		oc.mu.Unlock()

		if _, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true}); err != nil {
			t.Fatalf("ReconnectMember(overlay gateway rotation) error: %v", err)
		}
		events := log.all()
		recIdx := slices.Index(events, "reconcile:egress-us/primary")
		startIdx := slices.Index(events, "start:corp-overlay/outside")
		if recIdx < 0 || startIdx < 0 || recIdx > startIdx {
			t.Fatalf("expected Order-B egress pre-reconcile BEFORE overlay start on gateway rotation, got %v", events)
		}
	})
}

func TestMonitorFlappingBackoffAndUntrackedVerdictClose(t *testing.T) {
	t.Parallel()

	coord, oc, _, _ := setupDualTunnelCoordinator(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	mon := NewMonitor(MonitorOptions{
		Coordinator: coord,
		Now:         func() time.Time { return now },
		Jitter:      func(base, minD, maxD time.Duration) time.Duration { return base },
		Policy: func() MonitorPolicy {
			return MonitorPolicy{
				CheckInterval:    5 * time.Second,
				InitialBackoff:   2 * time.Second,
				MaxBackoff:       16 * time.Second,
				FailureThreshold: 2,
				StableResetAfter: 60 * time.Second,
			}
		},
		IsAutoReconnectEnabled: func(sel string) bool { return sel == "corp-overlay/outside" },
	})

	// Initial healthy pass
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Drop overlay -> immediate reconnect succeeds
	oc.mu.Lock()
	oc.active["corp-overlay"] = false
	oc.statusText["corp-overlay"] = "inactive"
	oc.mu.Unlock()
	now = now.Add(5 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"]; got.ReconnectSuccesses != 1 {
		t.Fatalf("expected 1 reconnect success, got %+v", got)
	}

	// Flapping drop 5s later (< 60s StableResetAfter): MUST apply exponential backoff instead of immediate retry!
	oc.mu.Lock()
	oc.active["corp-overlay"] = false
	oc.statusText["corp-overlay"] = "inactive"
	oc.mu.Unlock()
	now = now.Add(5 * time.Second)
	if _, err := mon.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := mon.members["corp-overlay"]; got.ReconnectAttempts != 1 || got.CurrentBackoff != "2s" || got.NextRetryAt.IsZero() {
		t.Fatalf("expected flapping drop to defer with 2s backoff instead of storming, got %+v", got)
	}

	// Untracked VerdictClose during reconnect MUST NOT increment ReconnectSuccesses.
	var closedCoord untrackedStubCoordinator
	mon2 := NewMonitor(MonitorOptions{
		Coordinator:            &closedCoord,
		Now:                    func() time.Time { return now },
		IsAutoReconnectEnabled: func(string) bool { return true },
	})
	if _, err := mon2.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	snap := mon2.Snapshot()
	if len(snap.Members) != 0 {
		t.Fatalf("expected untracked VerdictClose member to be pruned, got %+v", snap.Members)
	}
}

type untrackedStubCoordinator struct{}

func (u *untrackedStubCoordinator) TrackedMembers(context.Context) ([]MemberState, error) {
	return []MemberState{
		{
			Spec:   MemberSpec{Selector: "corp-overlay/outside", Server: "corp-overlay", Profile: "outside", Kind: ProviderOpenConnect, Role: "overlay"},
			Active: false,
			Status: "inactive",
		},
	}, nil
}

func (u *untrackedStubCoordinator) ReconnectMember(context.Context, string, ReconnectOptions) (StackReport, error) {
	return StackReport{Verdict: VerdictClose, State: StateIdle}, nil
}

func TestMonitorDNSSelfHealAndEscalation(t *testing.T) {
	t.Parallel()

	t.Run("heals_wedged_per_qname_dns_without_tunnel_reconnect", func(t *testing.T) {
		coord, _, _, _ := setupDualTunnelCoordinator(t)
		now := time.Date(2026, 11, 30, 17, 10, 0, 0, time.UTC)
		var logBuf bytes.Buffer
		healed := false
		healCalls := 0

		mon := NewMonitor(MonitorOptions{
			Coordinator:            coord,
			Log:                    &logBuf,
			Now:                    func() time.Time { return now },
			SelfHealCooldown:       45 * time.Second,
			IsAutoReconnectEnabled: func(selector string) bool { return selector == "egress-us/primary" },
			HealthCheck: func(ctx context.Context, member MemberState, cursor *LogCursor) HealthResult {
				if member.Spec.Server != "egress-us" {
					return HealthResult{Healthy: true}
				}
				if !healed {
					return HealthResult{
						Healthy:        false,
						SelfHealable:   true,
						PartialFailure: true,
						Reason:         "system_dns_probe_failed:api.example.test",
					}
				}
				return HealthResult{Healthy: true}
			},
			SelfHeal: func(ctx context.Context, member MemberState, reason string) (SelfHealResult, error) {
				healCalls++
				healed = true
				return SelfHealResult{Applied: true, Method: "networksetup_cycle"}, nil
			},
		})

		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := mon.members["egress-us"]
		if !got.Healthy || got.DNSHealAttempts != 1 || got.DNSHealSuccesses != 1 || got.ReconnectAttempts != 0 {
			t.Fatalf("expected non-disruptive DNS self-heal with zero tunnel reconnects, got %+v", got)
		}
		if healCalls != 1 || !strings.Contains(logBuf.String(), "dns_self_heal_ok") {
			t.Fatalf("expected dns_self_heal_ok log; calls=%d log=%s", healCalls, logBuf.String())
		}
	})

	t.Run("partial_failure_after_heal_keeps_healthy_tunnel_up", func(t *testing.T) {
		coord, _, _, _ := setupDualTunnelCoordinator(t)
		now := time.Date(2026, 11, 30, 17, 10, 0, 0, time.UTC)
		var logBuf bytes.Buffer
		healCalls := 0

		mon := NewMonitor(MonitorOptions{
			Coordinator:            coord,
			Log:                    &logBuf,
			Now:                    func() time.Time { return now },
			SelfHealCooldown:       45 * time.Second,
			IsAutoReconnectEnabled: func(selector string) bool { return selector == "egress-us/primary" },
			HealthCheck: func(ctx context.Context, member MemberState, cursor *LogCursor) HealthResult {
				if member.Spec.Server != "egress-us" {
					return HealthResult{Healthy: true}
				}
				// One remote host stays unresolved even after DNS cycle while other hosts resolve.
				return HealthResult{
					Healthy:        false,
					SelfHealable:   true,
					PartialFailure: true,
					Reason:         "system_dns_probe_failed:flaky.example.test",
				}
			},
			SelfHeal: func(ctx context.Context, member MemberState, reason string) (SelfHealResult, error) {
				healCalls++
				return SelfHealResult{Applied: true, Method: "networksetup_cycle"}, nil
			},
		})

		// Tick 1: heals once, sees PartialFailure, keeps tunnel up.
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Tick 2 (+5s, inside 45s cooldown): does NOT re-heal and does NOT flap/kill tunnel.
		now = now.Add(5 * time.Second)
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := mon.members["egress-us"]
		if !got.Healthy || healCalls != 1 || got.DNSHealAttempts != 1 || got.ReconnectAttempts != 0 {
			t.Fatalf("expected single heal + zero tunnel reconnects for partial remote outage, got %+v calls=%d", got, healCalls)
		}
		if !strings.Contains(logBuf.String(), "dns_self_heal_partial_unresolved") {
			t.Fatalf("expected dns_self_heal_partial_unresolved in log:\n%s", logBuf.String())
		}
	})

	t.Run("total_dns_blackout_escalates_to_reconnect_after_threshold", func(t *testing.T) {
		coord, _, _, _ := setupDualTunnelCoordinator(t)
		now := time.Date(2026, 11, 30, 17, 10, 0, 0, time.UTC)
		var logBuf bytes.Buffer
		healCalls := 0
		reconnected := false

		mon := NewMonitor(MonitorOptions{
			Coordinator:            coord,
			Log:                    &logBuf,
			Now:                    func() time.Time { return now },
			SelfHealCooldown:       45 * time.Second,
			IsAutoReconnectEnabled: func(selector string) bool { return selector == "egress-us/primary" },
			HealthCheck: func(ctx context.Context, member MemberState, cursor *LogCursor) HealthResult {
				if member.Spec.Server != "egress-us" || reconnected {
					return HealthResult{Healthy: true}
				}
				return HealthResult{
					Healthy:        false,
					SelfHealable:   true,
					PartialFailure: false,
					Reason:         "system_dns_probe_failed:api.example.test",
				}
			},
			SelfHeal: func(ctx context.Context, member MemberState, reason string) (SelfHealResult, error) {
				healCalls++
				return SelfHealResult{Applied: true, Method: "networksetup_cycle"}, nil
			},
		})

		// Tick 1: Stage-1 DNS heal runs, re-probe still totally fails -> ConsecutiveFailures=1 (< threshold 2).
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := mon.members["egress-us"]; got.ConsecutiveFailures != 1 || got.ReconnectAttempts != 0 || healCalls != 1 {
			t.Fatalf("tick 1 unexpected state: %+v healCalls=%d", got, healCalls)
		}

		// Tick 2 (+5s, inside cooldown): ConsecutiveFailures=2 == threshold -> Stage-2 ReconnectMember!
		now = now.Add(5 * time.Second)
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		reconnected = true
		if got := mon.members["egress-us"]; !got.Healthy || got.ReconnectAttempts != 1 || got.ReconnectSuccesses != 1 || healCalls != 1 {
			t.Fatalf("tick 2 expected Stage-2 reconnect escalation, got %+v healCalls=%d", got, healCalls)
		}
	})

	t.Run("auto_reconnect_disabled_skips_self_heal", func(t *testing.T) {
		coord, _, _, _ := setupDualTunnelCoordinator(t)
		healCalls := 0
		mon := NewMonitor(MonitorOptions{
			Coordinator:            coord,
			IsAutoReconnectEnabled: func(string) bool { return false },
			HealthCheck: func(ctx context.Context, member MemberState, cursor *LogCursor) HealthResult {
				if member.Spec.Server == "egress-us" {
					return HealthResult{Healthy: false, SelfHealable: true, Reason: "dns_handoff_drift:Wi-Fi"}
				}
				return HealthResult{Healthy: true}
			},
			SelfHeal: func(ctx context.Context, member MemberState, reason string) (SelfHealResult, error) {
				healCalls++
				return SelfHealResult{Applied: true, Method: "networksetup_reapply"}, nil
			},
		})
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if healCalls != 0 {
			t.Fatalf("SelfHeal must not run when auto_reconnect=false, called %d times", healCalls)
		}
	})
}

func TestMonitorPermanentCredentialErrorUsesExtendedBackoff(t *testing.T) {
	t.Run("credential_unavailable_backs_off_15m", func(t *testing.T) {
		var logBuf bytes.Buffer
		now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
		stub := &fixedErrorReconnectCoordinator{
			members: []MemberState{{
				Spec:   MemberSpec{Selector: "corp-overlay/outside", Server: "corp-overlay", Profile: "outside", Role: "overlay", Kind: ProviderOpenConnect},
				Active: false,
				Status: "reconnecting",
			}},
			err: refusal(ProviderPrepareFailed, StatePreparingProviders, "corp-overlay/outside", errors.New("openconnect credential unavailable")),
		}
		pol := MonitorPolicy{CheckInterval: 5 * time.Second, FailureThreshold: 1, InitialBackoff: 2 * time.Second, MaxBackoff: 1 * time.Minute, StableResetAfter: 1 * time.Minute}
		mon := NewMonitor(MonitorOptions{
			Coordinator:            stub,
			Policy:                 func() MonitorPolicy { return pol },
			Log:                    &logBuf,
			Now:                    func() time.Time { return now },
			Jitter:                 func(d, _, _ time.Duration) time.Duration { return d },
			IsAutoReconnectEnabled: func(string) bool { return true },
			HealthCheck: func(context.Context, MemberState, *LogCursor) HealthResult {
				return HealthResult{Healthy: false, Immediate: true, Reason: "session process exited"}
			},
		})

		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		st := mon.members["corp-overlay"]
		if st == nil || st.currentBackoffDur < permanentCredentialBackoff {
			t.Fatalf("expected >= %s backoff on credential unavailable, got %+v", permanentCredentialBackoff, st)
		}
		if st.NextRetryAt.Sub(now) < permanentCredentialBackoff {
			t.Fatalf("expected NextRetryAt >= +%s, got +%s", permanentCredentialBackoff, st.NextRetryAt.Sub(now))
		}
		if !strings.Contains(logBuf.String(), "kind=credential_unavailable") {
			t.Fatalf("expected kind=credential_unavailable in log:\n%s", logBuf.String())
		}
	})

	t.Run("transient_start_error_uses_initial_backoff", func(t *testing.T) {
		now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
		stub := &fixedErrorReconnectCoordinator{
			members: []MemberState{{
				Spec:   MemberSpec{Selector: "egress-us/primary", Server: "egress-us", Profile: "primary", Role: "egress", Kind: ProviderAmneziaAWG},
				Active: false,
				Status: "reconnecting",
			}},
			err: refusal(ProviderStartFailed, StateApplyingCorePrimitives, "egress-us/primary", errors.New("timed out waiting for public DNS readiness")),
		}
		pol := MonitorPolicy{CheckInterval: 5 * time.Second, FailureThreshold: 1, InitialBackoff: 2 * time.Second, MaxBackoff: 1 * time.Minute, StableResetAfter: 1 * time.Minute}
		mon := NewMonitor(MonitorOptions{
			Coordinator:            stub,
			Policy:                 func() MonitorPolicy { return pol },
			Now:                    func() time.Time { return now },
			Jitter:                 func(d, _, _ time.Duration) time.Duration { return d },
			IsAutoReconnectEnabled: func(string) bool { return true },
			HealthCheck: func(context.Context, MemberState, *LogCursor) HealthResult {
				return HealthResult{Healthy: false, Immediate: true, Reason: "session process exited"}
			},
		})

		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		st := mon.members["egress-us"]
		if st == nil || st.currentBackoffDur != 2*time.Second {
			t.Fatalf("expected initial 2s backoff on transient start error, got %+v", st)
		}
	})

	t.Run("start_error_mentioning_keychain_does_not_trigger_prepare_backoff", func(t *testing.T) {
		now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
		stub := &fixedErrorReconnectCoordinator{
			members: []MemberState{{
				Spec:   MemberSpec{Selector: "corp-overlay/outside", Server: "corp-overlay", Profile: "outside", Role: "overlay", Kind: ProviderOpenConnect},
				Active: false,
				Status: "reconnecting",
			}},
			err: refusal(ProviderStartFailed, StateApplyingCorePrimitives, "corp-overlay/outside", errors.New("keychain missing transient error")),
		}
		pol := MonitorPolicy{CheckInterval: 5 * time.Second, FailureThreshold: 1, InitialBackoff: 2 * time.Second, MaxBackoff: 1 * time.Minute, StableResetAfter: 1 * time.Minute}
		mon := NewMonitor(MonitorOptions{
			Coordinator:            stub,
			Policy:                 func() MonitorPolicy { return pol },
			Now:                    func() time.Time { return now },
			Jitter:                 func(d, _, _ time.Duration) time.Duration { return d },
			IsAutoReconnectEnabled: func(string) bool { return true },
			HealthCheck: func(context.Context, MemberState, *LogCursor) HealthResult {
				return HealthResult{Healthy: false, Immediate: true, Reason: "session process exited"}
			},
		})

		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		st := mon.members["corp-overlay"]
		if st == nil || st.currentBackoffDur != 2*time.Second {
			t.Fatalf("ProviderStartFailed must not trigger 15m prepare backoff, got %+v", st)
		}
	})

	t.Run("sidecar_patterns_include_awg_handshake_failures", func(t *testing.T) {
		for _, want := range []string{"awg-proxy handshake timeout", "awg-proxy handshake stale"} {
			if !slices.Contains(SidecarDegradedLogPatterns, want) {
				t.Fatalf("SidecarDegradedLogPatterns missing %q: %v", want, SidecarDegradedLogPatterns)
			}
		}
	})
}

type fixedErrorReconnectCoordinator struct {
	members []MemberState
	err     error
}

func (f *fixedErrorReconnectCoordinator) TrackedMembers(context.Context) ([]MemberState, error) {
	return append([]MemberState(nil), f.members...), nil
}

func (f *fixedErrorReconnectCoordinator) ReconnectMember(context.Context, string, ReconnectOptions) (StackReport, error) {
	return StackReport{Verdict: VerdictRefuse}, f.err
}

// flakySessionClearingOverlay simulates OpenConnect clearing its current-session.json
// when a failed reconnect attempt runs Stop/cleanup, so subsequent Fragments() calls
// return os.ErrNotExist until a later attempt starts cleanly.
type flakySessionClearingOverlay struct {
	*reconnectFakeProvider
	mu            sync.Mutex
	failRemaining int
	cleared       bool
	newDNSOnOK    []string
}

func (f *flakySessionClearingOverlay) Stop(ctx context.Context, s MemberSpec, force bool, timeout time.Duration) (MemberState, error) {
	m, err := f.reconnectFakeProvider.Stop(ctx, s, force, timeout)
	f.mu.Lock()
	f.cleared = true
	f.mu.Unlock()
	return m, err
}

func (f *flakySessionClearingOverlay) Fragments(ctx context.Context, s MemberSpec) (RoutingFragment, DNSFragment, error) {
	f.mu.Lock()
	cleared := f.cleared
	f.mu.Unlock()
	if cleared {
		return RoutingFragment{}, DNSFragment{}, os.ErrNotExist
	}
	return f.reconnectFakeProvider.Fragments(ctx, s)
}

func (f *flakySessionClearingOverlay) Start(ctx context.Context, p PreparedMember, r RoutingFragment, d DNSFragment) (MemberState, error) {
	f.mu.Lock()
	if f.failRemaining > 0 {
		f.failRemaining--
		f.cleared = true
		f.mu.Unlock()
		return MemberState{Spec: p.Spec, Active: false, Status: "inactive"}, errors.New("timed out waiting for split-include routes and dns")
	}
	if len(f.newDNSOnOK) > 0 {
		f.reconnectFakeProvider.mu.Lock()
		f.reconnectFakeProvider.overlayDNS = append([]string(nil), f.newDNSOnOK...)
		f.reconnectFakeProvider.mu.Unlock()
	}
	f.cleared = false
	f.mu.Unlock()
	return f.reconnectFakeProvider.Start(ctx, p, r, d)
}

func TestReconnectOverlayFailedAttemptPreservesEgressFragments(t *testing.T) {
	t.Parallel()

	t.Run("attempt1_timeout_then_attempt2_unchanged_never_restarts_egress", func(t *testing.T) {
		coord, oc, _, log := setupDualTunnelCoordinator(t)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		flaky := &flakySessionClearingOverlay{reconnectFakeProvider: oc, failRemaining: 1}
		coord.providers[ProviderOpenConnect] = flaky

		// Attempt 1: overlay Stop clears overlay session file and Start times out.
		if _, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true}); err == nil {
			t.Fatal("attempt 1 expected timeout error, got nil")
		}
		if events := log.all(); slices.Contains(events, "reconcile:egress-us/primary") || slices.Contains(events, "stop:egress-us/primary") {
			t.Fatalf("attempt 1 timeout must not disturb healthy egress: %v", events)
		}

		// Attempt 2: overlay's own session file is gone (Fragments() returns ErrNotExist),
		// yet egress's persisted AppliedRouting/AppliedDNS proves unchanged fragments -> 0 egress restarts.
		callbacks := 0
		report, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{
			RequireTracked:       true,
			OnOverlayReconnected: func(MemberState) { callbacks++ },
		})
		if err != nil {
			t.Fatalf("attempt 2 ReconnectMember(overlay) error = %v", err)
		}
		if report.Verdict != VerdictAdmit || report.State != StateActive || callbacks != 1 {
			t.Fatalf("unexpected attempt 2 result: report=%+v callbacks=%d", report, callbacks)
		}
		if events := log.all(); slices.Contains(events, "reconcile:egress-us/primary") || slices.Contains(events, "stop:egress-us/primary") {
			t.Fatalf("healthy egress must NOT be restarted across failed-then-succeeded overlay reconnect: %v", events)
		}
	})

	t.Run("egress_restarted_while_overlay_down_still_reconciles_when_overlay_recovers", func(t *testing.T) {
		coord, oc, eg, log := setupDualTunnelCoordinator(t)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		flaky := &flakySessionClearingOverlay{reconnectFakeProvider: oc, failRemaining: 1}
		coord.providers[ProviderOpenConnect] = flaky

		if _, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true}); err == nil {
			t.Fatal("attempt 1 expected error")
		}

		// While overlay is down, egress crashes and reconnects with NO overlay fragments.
		eg.mu.Lock()
		eg.active["egress-us"] = false
		eg.statusText["egress-us"] = "inactive"
		eg.mu.Unlock()
		if _, err := coord.ReconnectMember(context.Background(), "egress-us/primary", ReconnectOptions{RequireTracked: true}); err != nil {
			t.Fatalf("ReconnectMember(egress) error = %v", err)
		}

		// Overlay recovers on attempt 2: egress now has empty AppliedRouting/AppliedDNS,
		// so coordinator MUST reconcile egress to restore overlay routes & DNS.
		if _, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true}); err != nil {
			t.Fatalf("attempt 2 ReconnectMember(overlay) error = %v", err)
		}
		if events := log.all(); !slices.Contains(events, "reconcile:egress-us/primary") {
			t.Fatalf("expected egress reconcile after egress restarted without overlay fragments, got %v", events)
		}
	})

	t.Run("attempt1_timeout_then_attempt2_dns_drift_still_reconciles_egress", func(t *testing.T) {
		coord, oc, _, log := setupDualTunnelCoordinator(t)
		oc.mu.Lock()
		oc.active["corp-overlay"] = false
		oc.statusText["corp-overlay"] = "inactive"
		oc.mu.Unlock()

		flaky := &flakySessionClearingOverlay{
			reconnectFakeProvider: oc,
			failRemaining:         1,
			newDNSOnOK:            []string{"10.100.0.99"},
		}
		coord.providers[ProviderOpenConnect] = flaky

		if _, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true}); err == nil {
			t.Fatal("attempt 1 expected error")
		}
		if _, err := coord.ReconnectMember(context.Background(), "corp-overlay/outside", ReconnectOptions{RequireTracked: true}); err != nil {
			t.Fatalf("attempt 2 ReconnectMember(overlay) error = %v", err)
		}
		if events := log.all(); !slices.Contains(events, "reconcile:egress-us/primary") {
			t.Fatalf("expected egress reconcile on genuine overlay DNS drift, got %v", events)
		}
	})
}

func TestCoordinatorFailoverEgressPreservesOverlaysAndHandlesFailure(t *testing.T) {
	t.Parallel()

	setupThreeMember := func(t *testing.T) (*Coordinator, *reconnectFakeProvider, *reconnectFakeProvider, *reconnectFakeProvider, *eventLog) {
		t.Helper()
		log := &eventLog{}
		oc := newReconnectFakeProvider(ProviderOpenConnect, log)
		awgProv := newReconnectFakeProvider(ProviderAmneziaAWG, log)
		vlessProv := newReconnectFakeProvider(ProviderVLESS, log)
		statePath := filepath.Join(t.TempDir(), "active-stack.json")

		specs := map[string]MemberSpec{
			"corp-overlay/outside": {Selector: "corp-overlay/outside", Server: "corp-overlay", Profile: "outside", Kind: ProviderOpenConnect, Role: "overlay"},
			"egress-a/us":          {Selector: "egress-a/us", Server: "egress-a", Profile: "us", Kind: ProviderAmneziaAWG, Role: "egress"},
			"egress-b/us":          {Selector: "egress-b/us", Server: "egress-b", Profile: "us", Kind: ProviderVLESS, Role: "egress"},
		}
		coord := NewCoordinator(CoordinatorOptions{
			Providers: map[ProviderKind]TunnelProvider{
				ProviderOpenConnect: oc,
				ProviderAmneziaAWG:  awgProv,
				ProviderVLESS:       vlessProv,
			},
			Resolve: func(_ context.Context, sel string) (MemberSpec, error) {
				if s, ok := specs[sel]; ok {
					return s, nil
				}
				return MemberSpec{}, fmt.Errorf("unknown selector %q", sel)
			},
			Configured: []MemberSpec{specs["corp-overlay/outside"], specs["egress-a/us"], specs["egress-b/us"]},
			StatePath:  statePath,
		})
		if _, err := coord.StartStack(context.Background(), []string{"corp-overlay/outside", "egress-a/us"}, StartStackOptions{}); err != nil {
			t.Fatalf("StartStack() error = %v", err)
		}
		log.mu.Lock()
		log.events = nil
		log.mu.Unlock()
		return coord, oc, awgProv, vlessProv, log
	}

	t.Run("failover_replaces_failed_egress_preserving_overlay_and_fragments", func(t *testing.T) {
		coord, _, awgProv, _, log := setupThreeMember(t)
		awgProv.mu.Lock()
		awgProv.active["egress-a"] = false
		awgProv.statusText["egress-a"] = "inactive"
		awgProv.mu.Unlock()

		var gotRouting RoutingFragment
		var gotDNS DNSFragment
		// Inspect prepared fragments via persisted AppliedRouting/AppliedDNS after failover.
		report, err := coord.FailoverEgress(context.Background(), "egress-a/us", "egress-b/us", ReconnectOptions{RequireTracked: true, ForceStop: true})
		if err != nil {
			t.Fatalf("FailoverEgress() error = %v", err)
		}
		if report.Verdict != VerdictAdmit || report.State != StateActive {
			t.Fatalf("unexpected failover report: %+v", report)
		}
		events := log.all()
		if slices.Contains(events, "stop:corp-overlay/outside") {
			t.Fatalf("failover must never stop healthy overlay: %v", events)
		}
		if !slices.Contains(events, "start:egress-b/us") {
			t.Fatalf("expected start:egress-b/us in %v", events)
		}
		var foundRepl *MemberState
		for i := range report.Members {
			if report.Members[i].Spec.Server == "egress-a" {
				t.Fatalf("failed egress-a must be replaced in active-stack.json: %+v", report.Members)
			}
			if report.Members[i].Spec.Server == "egress-b" {
				foundRepl = &report.Members[i]
			}
		}
		if foundRepl == nil || !foundRepl.Active || foundRepl.AppliedRouting == nil || foundRepl.AppliedDNS == nil {
			t.Fatalf("replacement egress missing active/applied fragments: %+v", foundRepl)
		}
		gotRouting = *foundRepl.AppliedRouting
		gotDNS = *foundRepl.AppliedDNS
		if !slices.Contains(gotRouting.RouteExcludes, "10.100.0.0/16") || !slices.Contains(gotDNS.Domains, "corp.example") {
			t.Fatalf("replacement egress lost overlay fragments: routing=%+v dns=%+v", gotRouting, gotDNS)
		}
	})

	t.Run("failed_failover_candidate_preserves_original_egress_tracking", func(t *testing.T) {
		coord, _, awgProv, vlessProv, _ := setupThreeMember(t)
		awgProv.mu.Lock()
		awgProv.active["egress-a"] = false
		awgProv.statusText["egress-a"] = "inactive"
		awgProv.mu.Unlock()
		vlessProv.mu.Lock()
		vlessProv.failStarts["egress-b"] = 1
		vlessProv.mu.Unlock()

		if _, err := coord.FailoverEgress(context.Background(), "egress-a/us", "egress-b/us", ReconnectOptions{RequireTracked: true, ForceStop: true}); err == nil {
			t.Fatal("expected FailoverEgress to return error when replacement fails to start")
		}
		tracked, err := coord.TrackedMembers(context.Background())
		if err != nil {
			t.Fatalf("TrackedMembers() error = %v", err)
		}
		hasOrig := false
		for _, m := range tracked {
			if m.Spec.Server == "egress-b" {
				t.Fatalf("failed replacement must not replace tracked egress: %+v", tracked)
			}
			if m.Spec.Server == "egress-a" {
				hasOrig = true
			}
		}
		if !hasOrig {
			t.Fatalf("original egress-a must remain tracked after failed failover: %+v", tracked)
		}
	})

	t.Run("stale_failover_observation_does_not_stop_recovered_egress", func(t *testing.T) {
		coord, _, awgProv, _, log := setupThreeMember(t)
		awgProv.mu.Lock()
		awgProv.sessionIDs["egress-a"] = "sess-egress-a-new"
		awgProv.mu.Unlock()

		report, err := coord.FailoverEgress(context.Background(), "egress-a/us", "egress-b/us", ReconnectOptions{
			RequireTracked:          true,
			ExpectedFailedSessionID: "sess-egress-a-old",
		})
		if err != nil {
			t.Fatalf("stale failover error = %v", err)
		}
		if report.Verdict != VerdictClose {
			t.Fatalf("expected VerdictClose on stale session observation, got %+v", report)
		}
		if events := log.all(); slices.Contains(events, "stop:egress-a/us") || slices.Contains(events, "start:egress-b/us") {
			t.Fatalf("stale failover must NOT stop recovered egress or start replacement: %v", events)
		}
	})

	t.Run("unknown_start_outcome_persists_unresolved_and_returns_rollback_failed", func(t *testing.T) {
		coord, _, awgProv, vlessProv, _ := setupThreeMember(t)
		awgProv.mu.Lock()
		awgProv.active["egress-a"] = false
		awgProv.statusText["egress-a"] = "inactive"
		awgProv.mu.Unlock()

		coord.providers[ProviderVLESS] = &unknownStartProvider{reconnectFakeProvider: vlessProv}
		_, err := coord.FailoverEgress(context.Background(), "egress-a/us", "egress-b/us", ReconnectOptions{RequireTracked: true, ForceStop: true})
		var se *StackError
		if !errors.As(err, &se) || se.Code != RollbackFailed {
			t.Fatalf("expected RollbackFailed on unknown start outcome, got %v", err)
		}
	})

	t.Run("same_session_id_with_changed_pid_triggers_reconcile", func(t *testing.T) {
		a := MemberState{Spec: MemberSpec{Server: "egress-a", Role: "egress"}, Active: true, SessionID: "same-sec", PID: 1001}
		b := MemberState{Spec: MemberSpec{Server: "egress-a", Role: "egress"}, Active: true, SessionID: "same-sec", PID: 1002}
		if sameEgressInstance(a, b) {
			t.Fatal("sameEgressInstance must reject different PIDs even with equal SessionID")
		}
		noID := MemberState{Spec: MemberSpec{Server: "egress-a", Role: "egress"}, Active: true}
		if sameEgressInstance(noID, noID) {
			t.Fatal("sameEgressInstance must reject empty identity (no SessionID and no PID)")
		}
	})
}

type unknownStartProvider struct {
	*reconnectFakeProvider
}

func (u *unknownStartProvider) Start(_ context.Context, m PreparedMember, _ RoutingFragment, _ DNSFragment) (MemberState, error) {
	return MemberState{Spec: m.Spec}, fmt.Errorf("helper RPC lost: %w", ErrStartOutcomeUnknown)
}

type failoverTestCoordinator struct {
	mu          sync.Mutex
	members     []MemberState
	recErr      error
	failoverErr map[string]error
	failovers   []string
}

func (f *failoverTestCoordinator) TrackedMembers(context.Context) ([]MemberState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]MemberState(nil), f.members...), nil
}

func (f *failoverTestCoordinator) ReconnectMember(context.Context, string, ReconnectOptions) (StackReport, error) {
	return StackReport{Verdict: VerdictRefuse}, f.recErr
}

func (f *failoverTestCoordinator) FailoverEgress(_ context.Context, failedSelector, replacementSelector string, _ ReconnectOptions) (StackReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failovers = append(f.failovers, failedSelector+"->"+replacementSelector)
	if err := f.failoverErr[replacementSelector]; err != nil {
		return StackReport{Verdict: VerdictRefuse}, err
	}
	parsed, _ := ParseSelector(replacementSelector)
	parsed.Role = "egress"
	parsed.Kind = ProviderVLESS
	repl := MemberState{Spec: parsed, Active: true, Status: "active", Interface: "utun233", PID: 8888}
	next := make([]MemberState, 0, len(f.members))
	for _, m := range f.members {
		if m.Spec.Role == "egress" {
			next = append(next, repl)
		} else {
			next = append(next, m)
		}
	}
	f.members = next
	return StackReport{Verdict: VerdictAdmit, State: StateActive, Members: append([]MemberState(nil), next...)}, nil
}

func TestMonitorAutomaticEgressFailoverAndExhaustion(t *testing.T) {
	t.Parallel()

	t.Run("automatic_failover_after_two_failed_egress_reconnects", func(t *testing.T) {
		now := time.Date(2026, 12, 5, 14, 30, 0, 0, time.UTC)
		coord := &failoverTestCoordinator{
			members: []MemberState{{
				Spec:   MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: ProviderAmneziaAWG, Role: "egress"},
				Active: true, Status: "active", PID: 1001,
			}},
			recErr: errors.New("all negotiated endpoints on cooldown"),
			failoverErr: map[string]error{
				"backup-a/us": errors.New("backup-a unreachable"),
			},
		}
		var logBuf bytes.Buffer
		mon := NewMonitor(MonitorOptions{
			Coordinator: coord,
			Log:         &logBuf,
			Now:         func() time.Time { return now },
			Jitter:      func(base, minD, maxD time.Duration) time.Duration { return base },
			Policy: func() MonitorPolicy {
				return MonitorPolicy{CheckInterval: 5 * time.Second, InitialBackoff: 2 * time.Second, MaxBackoff: 10 * time.Second, FailureThreshold: 1, StableResetAfter: time.Minute}
			},
			IsAutoReconnectEnabled: func(string) bool { return true },
			FailoverCandidates:     func(string) []string { return []string{"backup-a/us", "phantombot/us"} },
			FailoverThreshold:      2,
			HealthCheck: func(_ context.Context, m MemberState, _ *LogCursor) HealthResult {
				if m.Spec.Server == "phantombot" {
					return HealthResult{Healthy: true}
				}
				return HealthResult{Healthy: false, Immediate: true, Reason: "proxy_dataplane_unreachable"}
			},
		})

		// Reconnect attempt 1 fails -> below threshold (2), no failover yet.
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(coord.failovers) != 0 {
			t.Fatalf("failover triggered too early on attempt 1: %v", coord.failovers)
		}

		// Advance past backoff -> reconnect attempt 2 fails -> failover tries backup-a/us (fails) then phantombot/us (succeeds!).
		now = now.Add(5 * time.Second)
		if _, err := mon.CheckOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(coord.failovers) != 2 || coord.failovers[0] != "amnezia/us->backup-a/us" || coord.failovers[1] != "amnezia/us->phantombot/us" {
			t.Fatalf("unexpected failover attempts: %v", coord.failovers)
		}
		snap := mon.Snapshot()
		if len(snap.Members) != 1 || snap.Members[0].Selector != "phantombot/us" || !snap.Members[0].Healthy || snap.Members[0].FailoverFrom != "amnezia/us" {
			t.Fatalf("unexpected post-failover snapshot: %+v", snap.Members)
		}
		if !strings.Contains(logBuf.String(), "egress_failover_ok from=amnezia/us to=phantombot/us") {
			t.Fatalf("expected egress_failover_ok in log:\n%s", logBuf.String())
		}
	})

	t.Run("all_failover_candidates_exhausted_stays_degraded", func(t *testing.T) {
		now := time.Date(2026, 12, 5, 14, 40, 0, 0, time.UTC)
		coord := &failoverTestCoordinator{
			members: []MemberState{{
				Spec:   MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: ProviderAmneziaAWG, Role: "egress"},
				Active: false, Status: "reconnecting",
			}},
			recErr: errors.New("amnezia down"),
			failoverErr: map[string]error{
				"phantombot/us": errors.New("phantombot down"),
			},
		}
		var logBuf bytes.Buffer
		mon := NewMonitor(MonitorOptions{
			Coordinator: coord,
			Log:         &logBuf,
			Now:         func() time.Time { return now },
			Jitter:      func(base, minD, maxD time.Duration) time.Duration { return base },
			Policy: func() MonitorPolicy {
				return MonitorPolicy{CheckInterval: 5 * time.Second, InitialBackoff: 2 * time.Second, MaxBackoff: 10 * time.Second, FailureThreshold: 1, StableResetAfter: time.Minute}
			},
			IsAutoReconnectEnabled: func(string) bool { return true },
			FailoverCandidates:     func(string) []string { return []string{"phantombot/us"} },
			FailoverThreshold:      2,
		})

		_, _ = mon.CheckOnce(context.Background())
		now = now.Add(5 * time.Second)
		_, _ = mon.CheckOnce(context.Background())

		snap := mon.Snapshot()
		if len(snap.Members) != 1 || snap.Members[0].Selector != "amnezia/us" || snap.Members[0].Healthy {
			t.Fatalf("expected degraded primary member when all failover candidates fail, got %+v", snap.Members)
		}
		if !strings.Contains(logBuf.String(), "egress_failover_exhausted from=amnezia/us") {
			t.Fatalf("expected egress_failover_exhausted in log:\n%s", logBuf.String())
		}
	})

	t.Run("rollback_failed_aborts_remaining_failover_candidates", func(t *testing.T) {
		now := time.Date(2026, 12, 5, 14, 50, 0, 0, time.UTC)
		coord := &failoverTestCoordinator{
			members: []MemberState{{
				Spec:   MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: ProviderAmneziaAWG, Role: "egress"},
				Active: false, Status: "reconnecting",
			}},
			recErr: errors.New("amnezia down"),
			failoverErr: map[string]error{
				"backup-a/us": refusal(RollbackFailed, StateApplyingCorePrimitives, "backup-a/us", ErrStartOutcomeUnknown),
			},
		}
		mon := NewMonitor(MonitorOptions{
			Coordinator: coord,
			Now:         func() time.Time { return now },
			Jitter:      func(base, minD, maxD time.Duration) time.Duration { return base },
			Policy: func() MonitorPolicy {
				return MonitorPolicy{CheckInterval: 5 * time.Second, InitialBackoff: 2 * time.Second, MaxBackoff: 10 * time.Second, FailureThreshold: 1, StableResetAfter: time.Minute}
			},
			IsAutoReconnectEnabled: func(string) bool { return true },
			FailoverCandidates:     func(string) []string { return []string{"backup-a/us", "phantombot/us"} },
			FailoverThreshold:      1,
		})
		_, _ = mon.CheckOnce(context.Background())
		if len(coord.failovers) != 1 || coord.failovers[0] != "amnezia/us->backup-a/us" {
			t.Fatalf("RollbackFailed must abort subsequent candidates, got %v", coord.failovers)
		}
	})
}

// Claim: when an explicitly requested egress fails during StartStack, partial
// overlays are rolled back cleanly and StartStack NEVER silently substitutes
// another configured egress provider.
func TestStartStackFailureRollsBackPartialOverlayWithoutCrossProviderSubstitution(t *testing.T) {
	t.Parallel()

	log := &eventLog{}
	oc := newReconnectFakeProvider(ProviderOpenConnect, log)
	awgProv := newReconnectFakeProvider(ProviderAmneziaAWG, log)
	vlessProv := newReconnectFakeProvider(ProviderVLESS, log)
	specs := map[string]MemberSpec{
		"corp-overlay/outside": {Selector: "corp-overlay/outside", Server: "corp-overlay", Profile: "outside", Kind: ProviderOpenConnect, Role: "overlay"},
		"egress-a/us":          {Selector: "egress-a/us", Server: "egress-a", Profile: "us", Kind: ProviderAmneziaAWG, Role: "egress"},
		"egress-b/us":          {Selector: "egress-b/us", Server: "egress-b", Profile: "us", Kind: ProviderVLESS, Role: "egress"},
	}
	coord := NewCoordinator(CoordinatorOptions{
		Providers: map[ProviderKind]TunnelProvider{
			ProviderOpenConnect: oc,
			ProviderAmneziaAWG:  awgProv,
			ProviderVLESS:       vlessProv,
		},
		Resolve: func(_ context.Context, sel string) (MemberSpec, error) {
			if s, ok := specs[sel]; ok {
				return s, nil
			}
			return MemberSpec{}, fmt.Errorf("unknown selector %q", sel)
		},
		Configured: []MemberSpec{specs["corp-overlay/outside"], specs["egress-a/us"], specs["egress-b/us"]},
		StatePath:  filepath.Join(t.TempDir(), "active-stack.json"),
	})

	awgProv.failStarts["egress-a"] = 1
	report, err := coord.StartStack(context.Background(), []string{"corp-overlay/outside", "egress-a/us"}, StartStackOptions{})
	if err == nil {
		t.Fatal("expected StartStack failure when explicitly requested egress fails")
	}
	if report.Verdict != VerdictRefuse || !slices.Contains(report.RolledBack, "corp-overlay/outside") {
		t.Fatalf("expected clean overlay rollback, got report=%+v err=%v", report, err)
	}
	events := log.all()
	if !slices.Contains(events, "stop:corp-overlay/outside") {
		t.Fatalf("expected partial overlay to be stopped on failed start: %v", events)
	}
	if slices.Contains(events, "start:egress-b/us") || slices.Contains(events, "prepare:egress-b/us") {
		t.Fatalf("explicit start must NEVER silently substitute another provider: %v", events)
	}
	st, serr := coord.Status(context.Background())
	if serr != nil || st.State != StateIdle {
		t.Fatalf("expected idle stack after rollback, got st=%+v err=%v", st, serr)
	}
}

// Claim: when `Up --replace` receives ErrStartOutcomeUnknown from the new
// egress provider, activate returns RollbackFailed, preserves the unresolved
// replacement member in state, and NEVER reactivates the previous egress.
func TestUpReplaceUnknownOutcomeDoesNotReactivatePreviousEgress(t *testing.T) {
	t.Parallel()

	log := &eventLog{}
	prevProv := newReconnectFakeProvider(ProviderVLESS, log)
	unknownProv := &dir061UnknownStartProvider{kind: ProviderAmneziaAWG, log: log}
	specs := map[string]MemberSpec{
		"egress-old/us": {Selector: "egress-old/us", Server: "egress-old", Profile: "us", Kind: ProviderVLESS, Role: "egress"},
		"egress-new/us": {Selector: "egress-new/us", Server: "egress-new", Profile: "us", Kind: ProviderAmneziaAWG, Role: "egress"},
	}
	statePath := filepath.Join(t.TempDir(), "active-stack.json")
	coord := NewCoordinator(CoordinatorOptions{
		Providers: map[ProviderKind]TunnelProvider{
			ProviderVLESS:      prevProv,
			ProviderAmneziaAWG: unknownProv,
		},
		Resolve: func(_ context.Context, sel string) (MemberSpec, error) {
			if s, ok := specs[sel]; ok {
				return s, nil
			}
			return MemberSpec{}, fmt.Errorf("unknown selector %q", sel)
		},
		Configured: []MemberSpec{specs["egress-old/us"], specs["egress-new/us"]},
		StatePath:  statePath,
	})

	if _, err := coord.StartStack(context.Background(), []string{"egress-old/us"}, StartStackOptions{}); err != nil {
		t.Fatalf("initial StartStack() error = %v", err)
	}
	log.mu.Lock()
	log.events = nil
	log.mu.Unlock()

	_, err := coord.Up(context.Background(), "egress-new/us", UpOptions{Replace: true})
	var se *StackError
	if !errors.As(err, &se) || se.Code != RollbackFailed {
		t.Fatalf("expected RollbackFailed on ErrStartOutcomeUnknown, got err=%v", err)
	}
	events := log.all()
	if slices.Contains(events, "start:egress-old/us") {
		t.Fatalf("Up --replace must NEVER reactivate old egress on ErrStartOutcomeUnknown: %v", events)
	}
	saved, serr := readState(statePath)
	if serr != nil {
		t.Fatalf("readState() error = %v", serr)
	}
	foundUnknown := false
	for _, m := range saved.Members {
		if m.Spec.Server == "egress-new" && m.Status == "unknown" {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatalf("expected unresolved replacement persisted as unknown, got %+v", saved.Members)
	}
}

type dir061UnknownStartProvider struct {
	kind ProviderKind
	log  *eventLog
}

func (u *dir061UnknownStartProvider) Kind() ProviderKind { return u.kind }
func (u *dir061UnknownStartProvider) Prepare(_ context.Context, s MemberSpec, _ []PreparedMember) (PreparedMember, error) {
	u.log.add("prepare:" + s.Selector)
	return PreparedMember{Spec: s}, nil
}
func (u *dir061UnknownStartProvider) Start(_ context.Context, m PreparedMember, _ RoutingFragment, _ DNSFragment) (MemberState, error) {
	u.log.add("start:" + m.Spec.Selector)
	return MemberState{Spec: m.Spec}, errors.Join(errors.New("lost helper RPC reply"), ErrStartOutcomeUnknown)
}
func (u *dir061UnknownStartProvider) Stop(_ context.Context, s MemberSpec, _ bool, _ time.Duration) (MemberState, error) {
	u.log.add("stop:" + s.Selector)
	return MemberState{Spec: s}, nil
}
func (u *dir061UnknownStartProvider) Status(_ context.Context, s MemberSpec) (MemberState, error) {
	return MemberState{Spec: s, Active: false, Status: "inactive"}, nil
}

// Claim: after watchdog fails over from an auto_reconnect-enabled primary to a
// backup egress whose own auto_reconnect is false, Monitor.CheckOnce preserves
// effective AutoReconnect via persisted FailoverFrom (including across monitor
// restarts) so a subsequent backup failure triggers reverse failover cleanly.
func TestMonitorBidirectionalFailoverPreservesAutoReconnectViaFailoverFrom(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 22, 0, 0, 0, time.UTC)
	coord := &failoverTestCoordinator{
		members: []MemberState{{
			Spec:           MemberSpec{Selector: "phantombot/us", Server: "phantombot", Profile: "us", Kind: ProviderVLESS, Role: "egress"},
			Active:         true,
			Status:         "active",
			SessionID:      "sess-pb-1",
			FailoverFrom:   "amnezia/us",
			FailoverReason: "proxy_dataplane_unreachable",
			FailoverAt:     now.Add(-2 * time.Minute),
		}},
		recErr: errors.New("phantombot dead"),
	}
	healthy := true
	newMon := func() *Monitor {
		return NewMonitor(MonitorOptions{
			Coordinator: coord,
			Now:         func() time.Time { return now },
			Jitter:      func(base, minD, maxD time.Duration) time.Duration { return base },
			Policy: func() MonitorPolicy {
				return MonitorPolicy{CheckInterval: 5 * time.Second, InitialBackoff: 2 * time.Second, MaxBackoff: 10 * time.Second, FailureThreshold: 1, StableResetAfter: time.Minute}
			},
			// Only the original primary (amnezia/us) has auto_reconnect enabled.
			IsAutoReconnectEnabled: func(sel string) bool { return sel == "amnezia/us" },
			FailoverCandidates: func(sel string) []string {
				if sel == "phantombot/us" {
					return []string{"amnezia/us"}
				}
				return []string{"phantombot/us"}
			},
			FailoverThreshold: 1,
			HealthCheck: func(_ context.Context, m MemberState, _ *LogCursor) HealthResult {
				if healthy {
					return HealthResult{Healthy: true}
				}
				return HealthResult{Healthy: false, Reason: "proxy_dataplane_unreachable"}
			},
		})
	}

	// Simulate fresh watchdog start observing persisted FailoverFrom while healthy: must NOT exit idle.
	mon := newMon()
	idle, err := mon.CheckOnce(context.Background())
	if err != nil {
		t.Fatalf("CheckOnce(healthy) error = %v", err)
	}
	if idle {
		t.Fatal("Monitor must NOT treat failover-active egress as idle when FailoverFrom has auto_reconnect")
	}

	// Now backup fails -> reverse failover back to amnezia/us must trigger.
	healthy = false
	now = now.Add(10 * time.Second)
	monRestarted := newMon()
	idle, err = monRestarted.CheckOnce(context.Background())
	if err != nil {
		t.Fatalf("CheckOnce(failed backup) error = %v", err)
	}
	if idle {
		t.Fatal("restarted Monitor must remain non-idle after failover")
	}
	if !slices.Contains(coord.failovers, "phantombot/us->amnezia/us") {
		t.Fatalf("expected reverse failover phantombot/us->amnezia/us, got %v", coord.failovers)
	}
}
