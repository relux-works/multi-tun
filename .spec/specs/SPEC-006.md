<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=3 rev_id=rev_z4bmgrbumfdklmtzqtvwc5x3im -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_z4bmgrbumfdklmtzqtvwc5x3im`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-006](./CONF-006.md), [SPEC-007](./SPEC-007.md)

# SPEC-006: Unified WaveTun Stack Coordinator, Thin Primitive Helper, Provider Plugins, and Diagnostics (doctor/trace)

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's unified multi-tunnel stack coordinator (`desktop/internal/stack`), thin-primitive privileged daemon boundary (`vpn-core` Protocol v2), userland `TunnelProvider` plugin architecture, sibling-safe per-tunnel `auto_reconnect` health monitor, self-contained OpenConnect tool preflight, and read-only diagnostic engine (`wave-tun doctor` and `wave-tun trace`). An independent engineer can implement the full coordinator, provider interface, monitor, and diagnostic contracts without reading source code.

**Scope:**
- Declarative multi-tunnel `stack` (`[]string` of `server/profile` selectors), deterministic overlay-before-egress startup ordering, hot-toggling (`up`/`down`), and atomic rollback on partial start failure.
- Thin 4-primitive privileged daemon contract (`proc`, `net`, `pf`, `bin`) decouples userland protocol/routing changes from root daemon reinstalls.
- Unified `AuthStore` (`mode: "keychain" | "file"`, never plaintext in `config.json`) and fail-fast OpenConnect tool preflight (`vpn-auth`, `openconnect`, `vpn-slice`).
- Sibling-safe per-tunnel `auto_reconnect` (`profile -> server -> root -> false`) with bounded exponential backoff (`wave-tun watchdog`).
- Read-only `wave-tun doctor [--json]` (VPNCore, TUN interfaces, PF fail-closed guard, sessions, DNS, Auth, standalone Tools, and Content-Filter Coexistence health) and `wave-tun trace <host> [--json]`.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **External Firewall & Content Filter (`FirewallPort` / `ContentFilterPort`, out of scope):** Host PF engines, third-party `NEFlowDivert` desktop content filters (e.g., AdGuard), and external host bastion daemons are out of scope; `CoexistenceHealth` inspects them strictly read-only.
- **OS Secret Store / Keychain (`SecretStorePort`, out of scope):** External per-user secret vault accessed via `AuthStore` (`SPEC-005`).
- **Corporate Identity Provider & Browser Auth Engine (`IdentityProviderPort`, out of scope):** External SAML/OIDC IdP and WebKit engine behind `vpn-auth`.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-UNIF-001 (decided):** `vpn-core` Protocol v2 MUST advertise `protocol_version: 2` and `capabilities: ["proc", "net", "pf", "bin"]`, exposing only thin OS privilege primitives (`proc.ensure`, `proc.stop`, `proc.status`, `net.dns`, `net.route`, `pf.anchor`, `bin.pin`) plus compatibility aliases (`SPEC-002`) so userland protocol, DSL, and routing evolutions never require root daemon reinstalls.
- **TW-UNIF-002 (decided):** Protocol providers (`openconnect`, `vless`, `amnezia`) MUST run in unprivileged userland behind `TunnelProvider` (`Prepare`, `Start`, `Stop`, `Status`), with optional `FragmentProvider` (`Fragments`) and `Reconciler` (`Reconcile`) extensions. Overlay members (`role: "overlay"`) MUST prepare and start BEFORE egress members (`role: "egress"`) so overlay DNS/CIDR fragments are injected on first render; stopping MUST unwind in reverse order (`egress` before `overlay`).
- **TW-UNIF-003 (decided):** `OpenConnectProvider.Prepare()` and `authenticateWithSAML()` MUST execute `PreflightTools()` fail-fast BEFORE gateway DNS resolution, Order-B reconciliation, or CSD hostscan, verifying `openconnect`, `vpn-slice` (split-include), and `vpn-auth` (aggregate auth) exist and are not broken symlinks.
- **TW-UNIF-004 (decided):** All server credentials and subscription secrets MUST reside in `AuthStore` (`mode="keychain"` with `record` or `mode="file"` with `0600` path); `config.json` MUST NOT store plaintext subscription URLs, passwords, or activation keys.
- **TW-UNIF-005 (decided):** Each tunnel independently opts into health monitoring via `auto_reconnect: true` (hierarchical merge: `profile -> server -> root -> false`). `Coordinator.ReconnectMember()` MUST recover a failed member with bounded exponential backoff WITHOUT tearing down healthy sibling tunnels and WITHOUT resurrecting explicitly stopped (`down`/`stop`) members.
- **TW-UNIF-006 (decided):** `wave-tun doctor [--json]` and `wave-tun trace <host> [--json]` MUST be 100% read-only (zero process, route, DNS, or PF mutations) and dependency-injected (zero host I/O when collectors are absent). `doctor` MUST check `vpn_core`, `interfaces`, `guard` (`failclosed` anchor + table parity), `sessions`, `dns`, `auth`, `tools` (failing on missing/broken symlinks and warning on non-self-contained repo-tree symlinks for WaveTun-managed binaries such as `vpn-auth`), and `coexistence` (detecting `NEFlowDivert` / `mDNSResponder` UDP `EAGAIN` wedges).

## 3. State Machine, Verdicts & Data Model

### Stack Coordinator State Machine
- **States:** `idle -> preparing_providers -> applying_core_primitives -> verifying_readiness -> active -> stopping -> idle`.
- **Transitions & Ordering:** `StartStack(selectors)` sorts resolved members deterministically (`overlay` first, `egress` second), runs `Prepare` -> `Start` -> collect `Fragments` -> inject fragments into egress provider -> `Reconcile` on `up`/`down`. Partial start failure rolls back all newly started members in reverse order (`RolledBack []string`).

### Three-Valued Verdict Semantics
- **Admit:** All selectors parse (`server` or `server/profile`), no duplicate servers or conflicting TUN egress members, all providers prepare/start cleanly, overlay fragments converge, and readiness probes pass.
- **Refuse:** Deterministic `StackError{Code, Verdict:"Refuse", Phase, Member, Message, RolledBack}` emitted on validation/preflight/start/readiness failure, preserving healthy prior state or rolling back newly started members.
- **Close:** `Stop`/`Down` stops target member(s) in reverse role order (`egress` before `overlay`), reconciles surviving sibling members cleanly, and marks manually stopped members ineligible for auto-reconnect.

### Data Model
- **Provider Interfaces:**
  - `TunnelProvider`: `Prepare(ctx, spec, fragments) error`, `Start(ctx, spec, fragments) (MemberState, error)`, `Stop(ctx, spec, opts) error`, `Status(ctx, spec) (MemberState, error)`.
  - `FragmentProvider`: `Fragments(ctx, spec) (OverlayFragments, error)`.
  - `Reconciler`: `Reconcile(ctx, spec, fragments) error`.
- **StackReport:** `{verdict, state, members ([]MemberState), already_active, rolled_back, transitions}`.
- **DoctorReport:** `{timestamp, verdict, healthy, stack, vpn_core (VPNCoreHealth), interfaces ([]TUNInterfaceInfo), guard (GuardHealth), sessions ([]SessionHealth), dns (DNSSummary), auth ([]AuthHealth), tools ([]ToolHealth), coexistence (*CoexistenceHealth), checks ([]DoctorCheck)}`.
- **ToolHealth:** `{name, required, status ("ok"|"warn"|"fail"), path, resolved_path, symlink_target, self_contained, detail}`.
- **TraceReport:** `{host, url, scutil_match, route_match, singbox_match, dsl_match (DSLTraceMatch), dns_probe, http_probe, verdict}`.

## 4. Wire / CLI / Config / Registry Contract

- **Config Additions:** top-level `stack: ["corp-a/outside", "amnezia/us"]`, per-server `source.auth: {"mode": "keychain"|"file", "record": "...", "path": "..."}`, and `auto_reconnect: bool` (root, server, or profile scope).
- **CLI Surface:** `wave-tun start [selector...]`, `wave-tun up <selector> [--replace]`, `wave-tun down <selector> [--force]`, `wave-tun stop [selector...]`, `wave-tun status`, `wave-tun watchdog`, `wave-tun guard on|off|status`, `wave-tun auth <server|migrate>`, `wave-tun doctor [--json]`, `wave-tun trace <host> [--skip-http] [--json]`.
- **Closed Stack Refusal Code Registry (`desktop/internal/stack`):**
  1. `STACK_EMPTY` — empty selector set and no configured default stack.
  2. `STACK_INVALID_SELECTOR` — malformed selector (empty, spaces/controls, trailing slash, `>2` segments).
  3. `STACK_MEMBER_UNKNOWN` — server or profile absent in config.
  4. `STACK_DUPLICATE_SERVER` — same server referenced more than once in one stack.
  5. `STACK_TUN_CONFLICT` — two egress TUN members selected simultaneously without `--replace`.
  6. `PROVIDER_UNAVAILABLE` — provider implementation not registered for member kind.
  7. `PROVIDER_PREPARE_FAILED` — tool preflight, credential resolution, or render preparation failed.
  8. `PROVIDER_START_FAILED` — provider launch failed (triggers reverse rollback).
  9. `READINESS_FAILED` — post-start DNS/tunnel readiness check timed out.
  10. `ROLLBACK_FAILED` — one or more rollback stops failed after a partial start error.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Stale repo-pointing `vpn-auth` symlink breaking post-reboot overlay startup after CSD hostscan; dual-TUN ownership conflict tearing down an active sibling; secrets leaking through `DoctorReport` (`AuthHealth` or `CoexistenceHealth` PAC snippets); watchdog resurrecting an operator-stopped tunnel; `NEFlowDivert` content filter wedging `mDNSResponder` UDP queriers (`EAGAIN`).
- **Invariants:** `Configuration` passed to `diag.Doctor` MUST carry only redacted auth status metadata — zero raw secrets, passwords, cookies, or PAC URLs with credentials. `OpenConnectProvider.Prepare` fails fast on missing/dangling `vpn-auth` before any network/CSD step. `doctor` and `trace` MUST NEVER invoke mutating RPCs or OS commands.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-006` (`desktop/internal/stack/*_test.go`, `desktop/internal/diag/*_test.go`, `desktop/internal/vless/cli/stack_cmd_test.go`, `desktop/internal/vless/cli/doctor_trace_test.go`, `desktop/internal/vless/cli/reconcile_test.go`, `desktop/internal/vless/cli/config_tunnel_watchdog_test.go`, `desktop/internal/anyconnect/openconnect/tools_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`).
- **Positive Vectors:** Overlay-before-egress ordering, reverse stop unwinding, partial-start rollback, hot-toggle `up`/`down` with sibling reconciliation, sibling-safe exponential backoff reconnect, self-contained `doctor` `ToolHealth` under minimal `PATH="/usr/bin:/bin"`, `CoexistenceHealth` `NEFlowDivert` detection & PAC redaction, and `trace` multi-layer verdict synthesis.
- **Negative Vectors:** 100% coverage of all 10 `StackError` refusal codes, dangling `vpn-auth` symlink fail-fast before hostscan, repo-tree symlink flagged `self_contained=false`, manual-stop suppression of auto-reconnect, and zero-`Deps` `doctor` proving no accidental host I/O.
- **Gates:** `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, read-only `env PATH="/usr/bin:/bin" wave-tun doctor` across hosts, and `axiloom validate --strict` (`0/0`).
