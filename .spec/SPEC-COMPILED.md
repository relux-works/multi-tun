# WaveTun — Unified Compiled Specification

- **Project ID:** `proj_cekgqm644n6agzx4q63hyyd5tu`
- **Board Sequence (`board_seq`):** `486`
- **Published Nodes:** `15` (`14` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: WaveTun Safety, Ownership, and Empirical Evidence](./specs/AXIOM-001.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: TLS Stream Diagnosis and TUN Stack Contract](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-002` — SPEC-002: Privileged Helper Lifecycle, Process Ownership, and Runtime Adoption](./specs/SPEC-002.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: Composed Split-Horizon Routing, Loop-Free DNS, PAC, and SSH Transport Boundaries](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Workspace Custody, Clean-Room Recovery, and Knowledge Governance](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — SPEC-005: Amnezia Protocol Ingestion, Credential Store Custody, Country Aliasing, and WaveTun CLI Compatibility](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — SPEC-006: Unified WaveTun Stack Coordinator, Thin Primitive Helper, Provider Plugins, and Diagnostics (doctor/trace)](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — SPEC-007: Algebraic Composite Predicate DSL, Single-Source-of-Truth Config, and Agent-Facing Configurator Surface](./specs/SPEC-007.md) (`accepted`)
- **7. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: TUN Stack Enum, MTU Bounds, and Byte-Verified TLS Stream Pattern Conformance Suite](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: Privileged vpn-core RPC Auth, Digest Framing, Quarantine, Maintenance Lease, and Process Identity Conformance Suite](./specs/CONF-002.md) (`accepted`)
  - [`CONF-003` — CONF-003: Composed Split-Horizon DNS, Loop-Free Direct Resolver, PAC Rewrite, and SSH Transport Conformance Suite](./specs/CONF-003.md) (`accepted`)
  - [`CONF-004` — CONF-004: Standalone Atomic Setup Install, Linkage Recovery, and Skill Zero-Disclosure Conformance Suite](./specs/CONF-004.md) (`accepted`)
  - [`CONF-005` — CONF-005: Amnezia Protocol Decoder, Gateway API v2 Envelope, SecretStore Custody, and Userspace AWG Proxy Conformance Suite](./specs/CONF-005.md) (`accepted`)
  - [`CONF-006` — CONF-006: Unified Stack Coordinator, Sibling-Safe Auto-Reconnect, Tool Preflight, and Doctor/Trace Diagnostics Conformance Suite](./specs/CONF-006.md) (`accepted`)
  - [`CONF-007` — CONF-007: Algebraic Predicate DSL Parser, Sing-Box Logical Compiler, Acyclic Catalog, and Configurator Surface Conformance Suite](./specs/CONF-007.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: WaveTun Safety, Ownership, and Empirical Evidence

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r3` (`rev_oxgpxcmnh4agwpvjo3dqrqhadi`)
- **Supports:** `SPEC-001`, `SPEC-002`, `SPEC-003`, `SPEC-004`, `SPEC-005`, `SPEC-006`

# AXIOM-001: WaveTun Safety, Ownership, and Empirical Evidence

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document and all derived specifications are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

WaveTun (`wave-tun`) is a multi-protocol workstation VPN and tunnel orchestration stack composing VLESS (`sing-box` / Xray sidecar), AmneziaWG (`amneziawg-go/v3` userspace sidecar), OpenConnect split-include overlays, and managed SSH SOCKS transport behind explicit configuration, process-ownership, and privileged-helper boundaries. External host firewalls, network content filters, OS secret vaults, corporate identity providers, agent session supervisors, and knowledge ledgers are **out of scope** and referenced across derived specifications strictly through abstract interface contracts.

## Foundational Invariants

- **TW-SAFE-001 (decided):** Automated agents and test harnesses MUST NOT start, stop, restart, or live-test VPN/TUN interfaces, kernel routes, PF anchors, or privileged tunnel daemons on the primary operator workstation (`primary` host), including local VM-based TUN labs on that host. Live tunnel verification MUST execute exclusively on a designated secondary test host (`work-mac` over SSH) only after verifying zero conflicting active agent sessions on that host, while preserving operator SSH reachability and clean rollback.
- **TW-SAFE-002 (decided):** Repository source commits, accepted specifications, installed userland/privileged binaries, and observed live runtime behavior MUST be reported independently. Merging or accepting source code MUST NOT be claimed as live runtime adoption without verified artifact identity (SHA-256 readback) and bounded host observation.
- **TW-SAFE-003 (decided):** Engineering records MUST strictly separate observed facts, reproducible defects, untested hypotheses, and withdrawn conclusions. A quiet or idle observation window MUST NOT be presented as proof of a fix or exclusion of a network layer.
- **TW-SAFE-004 (decided):** TLS certificate and record verification MUST remain enabled on all HTTPS, DoT, and upstream API transports. Public specifications, commits, logs, diagnostics, and board items MUST NOT disclose credentials, subscription URLs, authorization headers, private keys, personal usernames, or external employer/client identifiers; raw packet captures and local configs MUST remain in private storage (`0600`) outside Git.
- **TW-SAFE-005 (decided):** Privileged and unprivileged session mutations MUST authenticate the helper endpoint (root peer UID verification) and prove full process identity (PID, executable identity, and process-start timestamp) bound to a session record. Process name, bare PID, or config path alone MUST NOT authorize signaling; unknown ownership MUST refuse mutation.
- **TW-SAFE-006 (decided):** Workspace audits and migrations MUST preserve dirty patches, unique branch heads, and diagnostic evidence outside Git before deleting obsolete checkouts or legacy state. Published specifications in the knowledge ledger are the durable authority; transient caches MUST NOT serve as the sole system of record.

## Acceptance Contract

Every derived `SPEC-*` MUST declare this accepted revision of `AXIOM-001` as direct or transitive epistemic support, retain numbered `(decided)`/`(open)` rules and all six deterministic RFC 2119 sections, fail closed on open constructs, and advance maturity (`prose -> vectors -> dual-impl -> live-verified`) only with executable conformance evidence (`CONF-*`) and strict graph validation (`0` errors, `0` warnings).

---

## 3. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-001: TLS Stream Diagnosis and TUN Stack Contract

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_fuegm2slqfmwijukkolrl7qlpu`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-001`

# SPEC-001: TLS Stream Diagnosis and TUN Stack Contract

## 1. Abstract, Scope & Non-Goals

This specification defines the normative TUN stack selection contract (`network.tun`), closed configuration schema, rendering invariants, and empirical byte-verified TLS/SSE stream diagnosis protocol for WaveTun (`wave-tun`). It enables an independent engineer to implement TUN stack admission, `sing-box` TUN inbound generation, and controlled long-stream fault isolation without reading WaveTun source code.

**Scope:**
- Closed `network.tun` schema (`stack`, `mtu`, `route_exclude_address`, `auto_route`, `strict_route`) and `sing-box` TUN inbound rendering.
- Client-to-helper validation parity (`ValidateSingBoxConfig`) for TUN stack selection.
- Deterministic byte-verified long-stream lab framing (`lab/singbox-tun/pattern`) and controlled fault-attribution rules distinguishing NAT/dial stalls from TLS record corruption (`bad record MAC`).

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **Host Firewall & Content-Filter Subsystem (`FirewallPort`, out of scope):** Host packet filters and desktop network extensions (e.g., macOS PF, `NEFlowDivert` content filters, or external host bastion services) are out of scope; WaveTun interacts only via read-only diagnostics or scoped anchor primitives (`SPEC-002`, `SPEC-006`).
- **TUN Packet Engine Internals (`DataPlaneEnginePort`, out of scope):** Upstream `sing-box` / `sing-tun` kernel or userspace TCP/IP stack implementations are external dependencies pinned by binary SHA-256 (`SPEC-002`); this SPEC governs WaveTun's configuration admission and empirical test contract, not upstream engine internals.
- **Live Mutation on Primary Host:** Strictly prohibited by `AXIOM-001` (`TW-SAFE-001`).

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-TLS-001 (decided):** Stream diagnostics MUST isolate client TLS, local TUN/NAT, upstream proxy outbound, and remote-origin hypotheses independently. TLS certificate validation and AEAD record verification MUST remain enabled on every diagnostic and production connection.
- **TW-TLS-002 (decided):** `network.tun.stack` MUST be a closed string enum admitting ONLY `""` (empty, delegating to the pinned TUN engine default), `"system"`, `"mixed"`, or `"gvisor"`. Unknown or uppercase-variant values (after `strings.TrimSpace` + lowercase normalization? No: exact lowercase enum after trim, rejecting arbitrary values) MUST fail closed before rendering or stopping any active tunnel. Client config validation, `sing-box` rendering, and privileged helper admission (`ValidateSingBoxConfig`) MUST enforce the identical allowed set.
- **TW-TLS-003 (decided):** `network.tun.mtu` MUST default to `1400` when omitted or zero, and MUST reject values outside `[576, 9000]`. Rendered `sing-box` TUN inbounds MUST set `auto_route: true`, `strict_route: true`, and include all mandatory `route_exclude_address` CIDRs (direct DNS IP, upstream proxy IPs, overlay CIDRs, and user-configured excludes).
- **TW-TLS-004 (decided):** NAT port-exhaustion or dial-stall mitigations MUST NOT be presented as root-cause fixes for TLS record corruption (`bad record MAC`). Attributing TLS record corruption to a specific layer MUST require byte-verified framing evidence collected during an active failure wave alongside contemporaneous no-TUN control runs.
- **TW-TLS-005 (open):** The root cause of intermittent upstream TLS `bad record MAC` on long SSE streams remains unisolated. Advancing `SPEC-001` maturity from `vectors` to `live-verified` MUST be refused until a reproducible lab or secondary-host capture isolates the corrupting layer and a candidate mitigation passes five consecutive controlled acceptance runs.

## 3. State Machine, Verdicts & Data Model

### Investigation & Admission State Machine
- **Diagnostic Lifecycle:** `open -> reproduced -> isolated -> candidate -> verified` (contrary empirical evidence MUST transition any state back to `open`).
- **TUN Render Admission:** `parse_config -> validate_tun_enum_and_mtu -> merge_route_excludes -> render_singbox_inbound -> helper_validate -> admit`.

### Three-Valued Verdict Semantics
- **Admit:** `network.tun.stack` is in `{"", "system", "mixed", "gvisor"}`, `mtu` is in `[576, 9000]`, all carrier/direct-DNS excludes are present, `ValidateSingBoxConfig` accepts the rendered JSON, and (for live lab runs) host safety preconditions (`TW-SAFE-001`) pass.
- **Refuse:** Unknown `stack`, out-of-range `mtu`, invalid CIDR exclude, primary-host execution attempt, active conflicting agent sessions on secondary host, or missing byte-verification controls; zero network mutation occurs.
- **Close:** Terminate a bounded experiment cleanly on verification failure, mismatch detection, or operator access degradation, restoring baseline routes and DNS.

### Data Model
```json
{
  "network": {
    "mode": "tun",
    "tun": {
      "stack": "mixed",
      "mtu": 1400,
      "route_exclude_address": ["77.88.8.8/32", "198.51.100.0/24"]
    }
  }
}
```
Byte-verified lab pattern records (`lab/singbox-tun/pattern`) MUST track: `seed` (`uint64`), `stream_id` (`string`), `chunk_size` (`int`), `bytes_sent` (`int64`), `bytes_received` (`int64`), `mismatch_count` (`int64`), `first_mismatch_offset` (`int64`), `duration_ms` (`int64`), `tun_stack` (`string`), and `control_mode` (`"tun" | "no_tun"`).

## 4. Wire / CLI / Config / Registry Contract

- **Closed `network.tun.stack` Registry:** `""` | `"system"` | `"mixed"` | `"gvisor"`. Unknown values MUST fail closed.
- **CLI Surface:** `wave-tun config tun get`, `wave-tun config tun set [--mtu <576..9000>] [--stack <""|system|mixed|gvisor>]`, `wave-tun config tun exclude add|remove <cidr...>`, `wave-tun render`.
- **Diagnostic Audit Refusal Vocabulary (non-wire audit taxonomy unless explicitly emitted by CLI/DSL):**
  1. `UNSAFE_HOST` — execution attempted on primary workstation (`TW-SAFE-001`).
  2. `AGENTS_ACTIVE` — conflicting agent processes detected on secondary test host.
  3. `STACK_INVALID` — `network.tun.stack` outside closed enum or `mtu` outside `[576, 9000]`.
  4. `EVIDENCE_MISSING` — missing contemporaneous no-TUN control or byte-mismatch accounting.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Silent TLS verification bypass during debugging; misattributing NAT port-exhaustion stalls to TLS corruption; leaking private traffic, session cookies, or keys in raw packet captures; claiming Linux VM lab behavior proves macOS Darwin `utun` packet batching; disrupting operator connectivity on primary workstation.
- **Invariants:** TLS certificate and AEAD checks MUST NEVER be disabled. Raw `.pcap` and copied configs MUST stay `0600` outside Git. Cross-OS lab claims MUST declare platform boundaries explicitly. Replacement TUN configs MUST pass helper validation BEFORE stopping a live tunnel (`SPEC-002`).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-001` (`lab/singbox-tun/pattern/pattern_test.go`, `desktop/internal/vless/singbox/render_dns_tun_test.go`, `desktop/internal/vless/config/dns_tun_config_test.go`, `desktop/internal/vless/cli/config_dns_tun_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`) and `TOOL-009` (`lab/singbox-tun/pattern`).
- **Positive Vectors:** Every allowed `network.tun.stack` (`""`, `"system"`, `"mixed"`, `"gvisor"`) renders cleanly and passes `vpncore.ValidateSingBoxConfig`; deterministic pattern stream verifies `mismatch_count == 0` across multi-chunk streams; valid MTU bounds (`576`, `1400`, `9000`) and CIDR excludes admit cleanly.
- **Negative Vectors:** Unknown stack strings (`"lwip"`, `"custom"`), out-of-range MTU (`575`, `9001`), malformed/overlapping excludes covering `dns.proxy_resolver.address`, injected single-byte stream corruption detected at exact `first_mismatch_offset`, and refusal of primary-host / active-agent live experiments.
- **Gates:** `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, `axiloom validate --strict` (`0/0`). Live gate (`TW-TLS-005`): 5 consecutive byte-verified reproductions plus `>120s` SSE stream on `work-mac` with contemporaneous no-TUN control and clean rollback.

---

### SPEC-002: Privileged Helper Lifecycle, Process Ownership, and Runtime Adoption

- **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_rqqwigzcaygswl7wlvr3e3ai5m`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-002`

# SPEC-002: Privileged Helper Lifecycle, Process Ownership, and Runtime Adoption

## 1. Abstract, Scope & Non-Goals

This specification defines the security architecture, authenticated UNIX domain socket RPC protocol, pinned-binary package integrity framing, maintenance drain leases, identity-bound process ownership, and runtime adoption verification for WaveTun's privileged helper daemon (`vpn-core`). An independent engineer can re-implement both the `vpn-core` root daemon and its unprivileged client without reading WaveTun source code.

**Scope:**
- `vpn-core` Protocol v2 UNIX socket RPC transport, peer authentication, and closed typed action set (`proc`, `net`, `pf`, `bin`, `maintenance`, `ping`).
- Root-owned package digest framing (`works.relux.vpn-core.pkg/v1`), binary/manifest/ACL/no-follow startup verification, atomic `<HelperDir>.run` socket publication, and identity-bound `<HelperDir>.uninstall-<rand>` quarantine removal.
- Maintenance drain ownership lease (`<RuntimeDir>/maintenance.lease`, 60-second TTL).
- Pre-validated reconnect ordering, complete process-identity verification (`PID` + `ProcessComm` + `ProcessStart`), and uncertain-replacement reconciliation.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **OS Service Supervisor (`ServiceManagerPort`, out of scope):** Platform daemon registration/bootstrapping (e.g., macOS `launchd` `/Library/LaunchDaemons`) is an abstract OS boundary invoked only during operator-attended `install`/`uninstall`.
- **Host Privilege Escalation Broker (`ElevationPort`, out of scope):** Obtaining root privileges for `install`/`uninstall` (e.g., interactive `sudo` or an external privileged-installer daemon verifying the identical `works.relux.vpn-core.pkg/v1` digest) is out of scope; source commits MUST NEVER trigger implicit root installation.
- **Host Packet Filter Kernel (`FirewallPort`, out of scope):** Kernel packet-filter evaluation (e.g., macOS PF `/sbin/pfctl`) is external; `vpn-core` owns only the scoped anchor `com.apple/works.relux.vpn-core.failclosed` and table `failclosed`.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-LIFE-001 (decided):** Reconnect MUST complete preparation, config rendering, launch-mode selection, and closed helper admission validation (`ValidateSingBoxConfig`) for the replacement session BEFORE stopping or signaling the currently active session.
- **TW-LIFE-002 (decided):** Stop, rollback, and stale-process cleanup MUST verify complete process identity (`PID`, executable identity / `ProcessComm`, and process-start timestamp / `ProcessStart`) recorded in session metadata before sending any signal. Discovery by process name, config path, or bare PID alone MUST NOT authorize signaling. Unreadable or unowned process states MUST remain `unknown` and refuse mutation.
- **TW-LIFE-003 (decided):** When a replacement launch times out or enters an uncertain state, the client MUST reconcile that exact attempt PID (`--pid-file` / handle) before restoring any prior session. Failure to prove the replacement exited MUST refuse rollback and retain the replacement record for explicit recovery.
- **TW-LIFE-004 (decided):** Every UNIX socket RPC connection MUST authenticate both sides: the daemon MUST verify client peer UID/GID via `LOCAL_PEERCRED` (`SO_PEERCRED`), and the client MUST verify server peer UID equals `0` BEFORE transmitting any request JSON or `SCM_RIGHTS` file descriptors. Non-cgo builds lacking peer-credential checks MUST fail closed.
- **TW-LIFE-005 (decided):** `vpn-core` startup MUST verify executable integrity, `manifest.json` SHA-256 parity for every pinned binary under `bin/`, root ownership (`uid=0`), non-world-writable modes (`0755`/`0644`/`0600`), zero symlinks along every ancestor path component (`O_NOFOLLOW`), and safe macOS ACLs before publishing the socket. Socket binding MUST occur inside private sibling `<HelperDir>.run` and publish atomically via `rename(2)`.
- **TW-LIFE-006 (decided):** `install-digest` MUST compute the domain-separated, length-framed SHA-256 package digest: `sha256("works.relux.vpn-core.pkg/v1" || 0x00 || u64be(len(vpn-core)) || vpn-core || u64be(len(manifest.json)) || manifest.json)`. `install --expect-sha256 <HEX>` MUST verify the exact digest before enabling the service.
- **TW-LIFE-007 (open):** Live runtime adoption of any updated `vpn-core` daemon binary (including PF `pfctl` stdout/stderr separation per `BUG-005`) remains unverified until operator-attended root installation, SHA-256 readback parity across installed helper + plist, and bounded `work-mac` observation complete per `AXIOM-001`.

## 3. State Machine, Verdicts & Data Model

### Helper Session & Maintenance State Machine
- **Session Reconnect FSM:** `prepared -> validated -> stopping_old -> starting_new -> active` (failure before `stopping_old` -> `refused` with old session intact; uncertain start timeout -> `reconciliation_required`).
- **Maintenance Drain FSM:** `normal -> draining_check_idle -> lease_active (60s monotonic + wall-clock persisted) -> undrained | expired`.
- **Uninstall Quarantine FSM:** `verify_launchd_absent -> stat_dev_ino -> mkdirat_quarantine (root:wheel 0711) -> renameat_into_quarantine -> verify_identity_and_rm -> verified_absent`.

### Three-Valued Verdict Semantics
- **Admit:** Peer UID authenticated (`client -> server uid==0`, `server -> client LOCAL_PEERCRED`), no conflicting active maintenance lease, closed action schema valid, and process ownership proven.
- **Refuse:** Untrusted peer UID, unknown action/field, active foreign maintenance drain, missing/mismatched `ProcessIdentity`, invalid `48`-hex handle or slot regex, or symlink/ACL/ownership violation; preserves existing running state.
- **Close:** Terminates ONLY an identity-verified managed handle/PID, flushes managed runtime config (`0600`), releases owned drain lease if held, and cleans owned `/etc/resolver/*` files.

### Data Model
- **RPC Envelope (`maxRequestBytes = 1 MiB`, `dialTimeout = 2s`, `responseTimeout = 5s`, timeout diagnostic ping `750ms`):**
  - `Request`: `{action, token, handle (^[0-9a-f]{48}$), signal, proc_ensure, proc_stop, proc_status, net_dns, net_route, pf_anchor, bin_pin, openconnect, fail_closed, config_json, stdin, log_max_lines (0..1000000), setpgid, service, servers, interface, filter, apple_pcapng, run_as_user}`.
  - `Response`: `{ok, error, protocol_version (2), capabilities (["proc","net","pf","bin"]), daemon_pid, pid, handle, slot, kind, running, stopped, path, token, processes ([]ManagedProcessInfo — never exposes handles), pinned_bins, helper_snapshot, maintenance_drain ({active, expires_at}), fail_closed}`.
- **ProcessIdentity:** `{PID int, ProcessComm string, ProcessStart string}` bound to session JSON (`0600`).
- **Maintenance Lease File:** `<RuntimeDir>/maintenance.lease` (root:wheel `0600` in root:wheel `0711` `<RuntimeDir>`), storing 256-bit random hex ownership token + UTC RFC3339 expiry (`60s` window).

## 4. Wire / CLI / Config / Registry Contract

- **Closed RPC Action Registry (Protocol v2):**
  - Read-only / probe: `ping`, `proc.status`, `bin.pin`, `failclosed.status`, `pf.anchor` (`op="status"`).
  - Maintenance lease: `maintenance.drain`, `maintenance.undrain`, `maintenance.renew`.
  - Thin OS primitives: `proc.ensure` (`kind: "sing-box" | "openconnect" | "tcpdump"`, `slot` matching `^[A-Za-z0-9._:/-]{1,64}$`), `proc.stop`, `net.dns` (`op: "scutil" | "networksetup" | "resolver_cleanup"`), `net.route`, `pf.anchor` (`op: "apply" | "clear" | "status"`).
  - Typed compatibility aliases: `singbox.start`, `openconnect.start`, `tcpdump.start`, `signal`, `dns.scutil`, `dns.networksetup`, `resolver.cleanup`, `failclosed.apply`, `failclosed.clear`.
  - Generic `run` / `spawn` actions MUST NOT exist; unknown actions or unknown JSON fields MUST fail closed.
- **CLI Surface:** `vpn-core install-digest`, `vpn-core install --expect-sha256 <HEX> [--allow-disruption]`, `vpn-core uninstall`, `vpn-core status` (read-only, reports `maintenance_drain`, `active_requests`, `queued_requests`, `last_completed_request`, and `drift: sing-box pinned=<short> path=<short>`).
- **Audit Refusal Categories:** `IDENTITY_UNKNOWN`, `HELPER_UNTRUSTED`, `CONFIG_REFUSED`, `MAINTENANCE_DRAIN_ACTIVE`, `REPLACEMENT_UNCERTAIN`, `QUARANTINE_IDENTITY_MISMATCH`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** PID reuse causing accidental kill of unrelated processes; symlink/TOCTOU race during root install or uninstall; rogue local process spoofing the helper socket; non-root modification of pinned `sing-box` binary; leaking handles, cookies, or secrets in `HelperSnapshot` or terminal output; control-character terminal injection in diagnostic strings.
- **Invariants:** Clients pass log files via `SCM_RIGHTS` only after verifying server peer UID `0`. `ManagedProcessInfo` and `HelperSnapshot` MUST NEVER include opaque handles, credentials, cookies, command arguments, or endpoints. Public CLI output MUST escape control characters (`vpncorecli` safe output). `vpn-core` runtime tree removal MUST use `openat`/`mkdirat`/`renameat` with verified `(dev, ino)` identity confinement. Residual honesty: a same-user process with write access to `/private/var/run` could rename `<RuntimeDir>` without escalating privileges; `pfctl` stderr ALTQ notices must be separated from stdout parsing (`BUG-005`).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-002` (`desktop/internal/core/vpncore/*_test.go`, `desktop/internal/core/vpncorecli/*_test.go`, `desktop/internal/processidentity/identity_test.go`, `desktop/internal/core/failclosed/failclosed_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`).
- **Positive Vectors:** Protocol v2 `ping` capability advertisement (`["proc","net","pf","bin"]`), `works.relux.vpn-core.pkg/v1` length-framed digest parity, `LOCAL_PEERCRED` auth, maintenance drain acquire/renew/undrain/persist across daemon restart, prevalidated reconnect, identity-bound stop, quarantine uninstall, and safe control-character escaping.
- **Negative Vectors:** Non-root peer rejection, unknown RPC actions/fields, malformed 48-hex handle or slot injection, symlinked helper path/ancestor, unsafe macOS ACLs, reused PID / missing `ProcessStart`, foreign maintenance token rejection, uncertain replacement refusing unsafe rollback, and cross-device/mismatched-inode uninstall refusal.
- **Gates:** `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, `axiloom validate --strict` (`0/0`). Live adoption (`TW-LIFE-007`) requires attended owner root install + SHA-256 parity readback + `work-mac` witness.

---

### SPEC-003: Composed Split-Horizon Routing, Loop-Free DNS, PAC, and SSH Transport Boundaries

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_yw5nmlcqnl5tth4wvxglo2p3yy`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-003`

# SPEC-003: Composed Split-Horizon Routing, Loop-Free DNS, PAC, and SSH Transport Boundaries

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's split-horizon networking architecture when composing an egress TUN (`sing-box` over VLESS, Xray sidecar, or AmneziaWG sidecar) with an optional corporate split-include overlay (`OpenConnect`), regional direct bypasses, loopback PAC proxy rewriting, and managed SSH SOCKS transport (`ssh-proxy`). It guarantees loop-free DNS resolution, geo-consistent egress, zero self-capture, and preserved operator management routes.

**Scope:**
- Three-plane split-horizon DNS (`dns-overlay`, `dns-direct`, `dns-proxy`) and the loop-free direct-DNS contract (`type: "local"` unconditionally refused).
- Kernel `tun.route_exclude_address` + userspace `process_name` / `upstream-direct` anti-loop invariants.
- Overlay `OpenConnect` scoped resolver handoff (`/etc/resolver/<domain>` marker `# Added by openconnect-tun DNS shim`), `scutil` handoff without search-domain contamination, and loopback PAC rewrite proxy (`127.0.0.1`).
- Managed `ssh-proxy` HTTP-to-SOCKS5 loopback bridge (`127.0.0.1:8080` default) and preflight requirements for any future OpenSSH `-w` layer-3 tunnel.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **Corporate Identity Provider & Browser Auth Host (`IdentityProviderPort`, out of scope):** External SAML/OIDC identity servers and OS WebView/browser engines used during overlay login (`vpn-auth`) are external contracts; IdP policy and credential issuance are out of scope.
- **Desktop Content Filter / Local Proxy (`ContentFilterPort`, out of scope):** Third-party local DNS/firewall/flow-divert extensions (e.g., `NEFlowDivert` content filters) are out of scope; WaveTun only inspects coexistence health read-only (`SPEC-006`) and applies non-disruptive local DNS self-heal when wedged.
- **Remote SSH Gateway Administration (`RemoteHostOpsPort`, out of scope):** Mutating remote `sshd_config`, remote NAT, or remote firewall rules requires separate out-of-band host authorization and is out of scope.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-NET-001 (decided):** Every carrier endpoint (VLESS/Xray server IP, AmneziaWG peer IP, OpenConnect gateway IP, SSH bastion IP) MUST remain routable outside the egress TUN. Literal IPv4/IPv6 upstream endpoints MUST be inserted into `tun.route_exclude_address` (`/32` or `/128`) and an `upstream-direct` rule set; startup MUST refuse if the upstream carrier route already traverses another VPN interface (`utun*`, `tun*`, `ppp*`, `ipsec*`) or is unknown.
- **TW-NET-002 (decided):** `dns.direct_resolver` MUST enforce the Loop-Free Direct-DNS Contract: `type` MUST be `"udp"` or `"tcp"` (`"local"` MUST fail closed in both config validation and `singbox.RenderWithOptions`), `address` MUST be a valid non-loopback, non-unspecified, non-multicast IP literal (default `77.88.8.8:53`), `detour` MUST be `"direct"`, `direct` outbound MUST set `domain_resolver: "dns-direct"`, and `route_exclude_cidr` (default `<address>/32` or `/128`, prefix length `> 0`) MUST contain `address` and be added to `tun.route_exclude_address`. Neither `dns.direct_resolver.route_exclude_cidr`, `network.tun.route_exclude_address`, nor `routing.routes` MAY contain `dns.proxy_resolver.address` (default `1.1.1.1`).
- **TW-NET-003 (decided):** DNS rule precedence in `sing-box` MUST evaluate in strict deterministic order: (1) `proxy-exceptions` -> `dns-proxy`; (2) `overlay.bypass_domains` (e.g., corporate gateway/IdP login portals) -> `dns-direct`; (3) `overlay.domains` -> `dns-overlay` (bound to overlay interface `utunM`); (4) DSL `action: direct` & regional `bypass_suffixes` -> `dns-direct`; (5) fallback -> `dns-proxy`. Corporate split domains MUST NOT be copied into global system search suffixes.
- **TW-NET-004 (decided):** Startup readiness MUST verify bounded DNS convergence and overlay probe-host route warmup (deriving default probe hosts generically from configured `vpn_domains`, never hardcoding external employer domains); a live engine PID alone MUST NOT be reported as ready. Every route lookup retry MUST obey a bounded operation deadline.
- **TW-NET-005 (decided):** Loopback PAC rewrite proxy MUST bind loopback only (`127.0.0.1`), wrap upstream WPAD/PAC scripts via `__wave_tun_upstream_FindProxyForURL`, apply exact-host rules before domain-suffix rules, and restore original macOS network service auto-proxy settings on disconnect.
- **TW-NET-006 (decided):** Managed SSH transport (`ssh-proxy`) MUST bind loopback HTTP only (`127.0.0.1:<port>`, default `8080`) over an owned `ssh -D` SOCKS5 channel with strict absolute-form HTTP/CONNECT parsing and no remote `sshd` mutation. Any future OpenSSH `-w` tunnel MUST preflight `PermitTunnel=point-to-point`, `AllowTcpForwarding`, tun device permissions, and NAT before claiming readiness.
- **TW-NET-007 (open):** Dedicated kernel/Mach network-policy drivers (beyond `scutil`/`networksetup` + scoped `/etc/resolver/*`) remain out of scope pending a separately accepted RFC and secondary-host verification.

## 3. State Machine, Verdicts & Data Model

### Composed Activation & Reconciliation FSM
- **Order-Independent Dual-Tunnel FSM:** `observe_baseline -> preflight_tools_and_routes -> render_fragments -> apply_owned_resolvers_and_routes -> verify_dns_and_probe_convergence -> active` (sibling start/stop triggers `reconcile_overlay_fragments -> atomic_hot_reload -> verify_convergence`; disconnect executes `restore_owned_pac_dns_routes -> closed`).

### Three-Valued Verdict Semantics
- **Admit:** Upstream carrier path exits physical NIC (not another VPN TUN), `dns.direct_resolver` satisfies the loop-free contract, required binaries (`openconnect`, `vpn-auth`, `vpn-slice`, `sing-box`) pass preflight, and post-start DNS/probe convergence succeeds within deadline.
- **Refuse:** Self-capture carrier route (`utun*`/`tun*`/`ppp*`/`ipsec*`), `dns.direct_resolver.type == "local"`, loopback/invalid resolver IP, `dns.proxy_resolver.address` covered by any exclude CIDR, broken/missing `vpn-auth` symlink, or stale baseline; zero network mutation occurs.
- **Close:** Restores ONLY session-owned `/etc/resolver/<domain>` files (verified by first-line `# Added by openconnect-tun DNS shim` marker), original per-service PAC URLs, and owned `scutil` / `networksetup` DNS settings without disrupting healthy sibling tunnels.

### Data Model
- **OverlayDNS Fragment:** `{Domains []string, BypassDomains []string, Nameservers []string, RouteExcludes []string, Interface string}`.
- **DNSConfig (closed schema):**
  - `direct_resolver`: `{type: "udp"|"tcp", address: "<IP>", port: 1..65535, route_exclude_cidr: "<CIDR>"}` (defaults: `udp`, `77.88.8.8`, `53`, `77.88.8.8/32`).
  - `proxy_resolver`: `{type: ""|"tls"|"tcp"|"udp", address: "<IP>", port: 1..65535, server_name: "<SNI>"}` (defaults: `tls`, `1.1.1.1`, `853`, `cloudflare-dns.com`; AmneziaWG auto-mode uses in-tunnel `tcp:53` remapping `1.1.1.1`/`8.8.8.8` -> `8.8.4.4`).
  - `strategy`: `"prefer_ipv4" | "ipv4_only" | "ipv6_only" | "prefer_ipv6"`; `flush_webkit_networking`: `bool` (default `false`).
- **PACRewriteRule:** `{host?: "<exact-host>", domain_suffix?: "<suffix>", return: "<DIRECT|PROXY host:port; ...>"}` (reject unknown fields; reject control chars / JS injection).

## 4. Wire / CLI / Config / Registry Contract

- **OpenConnect Self-Contained Tool Resolution Precedence:** `WAVE_TUN_VPN_AUTH_BIN` / `OPENCONNECT_TUN_VPN_AUTH_BIN` (fail closed if broken) -> `$PATH` -> sibling of `os.Executable()` & symlink-resolved executable -> `~/.local/bin` -> `/opt/homebrew/bin` -> `/usr/local/bin`. Dangling symlinks MUST emit an explicit diagnostic naming the broken target.
- **CLI Surface:** `wave-tun start [overlay] [egress]`, `wave-tun up|down <selector>`, `wave-tun bypass add|remove <suffix...>`, `wave-tun config dns get|direct set|proxy set|strategy set|webkit-flush set`, `ssh-proxy setup|start|status|stop`.
- **Refusal Codes & Categories:** `refusal_invalid_dsl` (on `dns.direct_resolver.type == "local"`, invalid IP/CIDR, or excluded `dns.proxy_resolver.address`), plus audit categories `UPSTREAM_ROUTE_UNKNOWN`, `SELF_CAPTURE`, `DNS_NOT_CONVERGED`, `BASELINE_CHANGED`, `TOOL_MISSING_OR_BROKEN`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Infinite TUN DNS recursion loop (`dns-direct` -> macOS system resolver -> `hijack-dns`); geo-mismatched DNS leaking regional queries through proxy or foreign queries through ISP; recursive self-capture when egress TUN starts atop another VPN; corporate split-DNS leaking into global search suffixes; PAC script injection via untrusted rule strings; orphaned `/etc/resolver/*` files breaking connectivity after crash; `NEFlowDivert` teardown wedging `mDNSResponder` UDP queriers (`EAGAIN`).
- **Invariants:** `ValidateDirectDNSContract()` runs both during config validation and defensively inside `singbox.RenderWithOptions()`. Resolver cleanup MUST verify the WaveTun shim marker line and MUST NEVER delete foreign resolvers (e.g., Tailscale). PAC proxy and `ssh-proxy` MUST bind loopback only (`127.0.0.1`). Optional `dns.flush_webkit_networking` is best-effort and non-disruptive.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-003` (`desktop/internal/anyconnect/openconnect/*_test.go`, `desktop/internal/vless/singbox/render_test.go`, `desktop/internal/vless/singbox/render_dns_tun_test.go`, `desktop/internal/vless/session/*_test.go`, `desktop/internal/sshproxy/*/*_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`).
- **Positive Vectors:** 4-way matrix (`overlay=true|false` × `bypass=true|false`) across `sing-box` + `xray` + `amnezia-awg` backends verifying loop-free `dns-direct`, exact 5-rule DNS precedence, overlay bypass ahead of overlay domain, PAC rewrite ordering (`exact host` before `dnsDomainIs`), generic `ProbeHosts` derivation, `vpn-auth` sibling/fallback resolution, and `ssh-proxy` HTTP CONNECT/GET over loopback SOCKS5.
- **Negative Vectors:** `dns.direct_resolver.type == "local"` refused, loopback/multicast resolver IP refused, `route_exclude_address` containing `dns.proxy_resolver.address` refused, self-capture `utun` carrier route refused, dangling `vpn-auth` symlink fail-fast refusal before hostscan, foreign `/etc/resolver/*` preserved during cleanup, and PAC injection refusal.
- **Gates:** `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, `axiloom validate --strict` (`0/0`), plus `work-mac` dual-order live probes (corporate intranet via overlay, regional direct bypass, egress country identity) per `AXIOM-001`.

---

### SPEC-004: Workspace Custody, Clean-Room Recovery, and Knowledge Governance

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_dldgnqnnx4gygptblvk5nt57qu`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-004`

# SPEC-004: Workspace Custody, Clean-Room Recovery, and Knowledge Governance

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's repository hygiene, worktree custody, clean-room binary installation, public-by-default contour isolation, and `.spec/` knowledge synchronization contract. It ensures an independent engineer or automated agent can audit workspaces, install standalone binaries, and synchronize published specifications without data loss, secret leakage, or dangling checkout symlinks.

**Scope:**
- Pre-cleanup worktree inventory, Git recovery bundles/refs, dirty-patch preservation outside Git, and safe removal of obsolete legacy directories.
- Self-contained standalone binary installation in `~/.local/bin` (zero repo-tree symlinks for executables; only intra-directory relative compatibility aliases) and relocated SwiftPM cache recovery in `scripts/setup.sh`.
- Public-by-default sanitization across code, tests, docs, commits, skills (`agents/skills/vpn-config`), and published knowledge specs.
- Uniform root `Makefile` facade (`make spec-sync` -> `axiloom spec sync --commit`) and generated `.spec/` read-only snapshot hygiene.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **Knowledge Ledger Server (`LedgerPort`, out of scope):** Remote/local graph storage, RBAC, and epistemic proposal APIs (e.g., Axiloom server) are external services accessed exclusively via documented CLI/HTTP contracts.
- **Version Control Hosting & Signature Verification (`VCSHostPort`, out of scope):** Upstream Git hosting and SSH signature verification (e.g., GitHub) are external services; WaveTun enforces local `git commit -S` + `git verify-commit HEAD` before push.
- **Agent Session Supervisor (`SupervisorPort`, out of scope):** Session lifecycle, worktree orchestration, and freeze/unfreeze supervision (e.g., Haligward Sanctuary) are out of scope.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-CUST-001 (decided):** Before detaching or removing any worktree or legacy checkout, auditors MUST inventory every registered worktree (`git worktree list`), its `HEAD` SHA, reachability from `main`, staged/unstaged diff, and untracked files.
- **TW-CUST-002 (decided):** Any unmerged `HEAD` or dirty patch MUST be archived in a verified private Git bundle (`chmod 0600`) outside the repository before removal. External symlink targets MUST NOT be traversed or deleted. Transient caches (`GOMODCACHE`, `GOCACHE`, audit dumps) MUST live under `/tmp`, never inside the repository (`.temp/`, `.ctx/`, `.task-board/`).
- **TW-CUST-003 (decided):** `scripts/setup.sh` MUST install standalone, atomically staged (`<dir>/.<name>.stage.<pid>` -> `chmod 0755` -> Darwin ad-hoc `codesign -f -s - -i <name>` -> `mv -f`) executable copies into `~/.local/bin` for `wave-tun`, `vpn-auth`, `vpn-core`, `ssh-proxy`, `dump`, and `android-release`. ONLY intra-`~/.local/bin` relative symlinks (`wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun` -> `wave-tun`; `cisco-dump` -> `dump`) MAY be symlinks; zero executables in `~/.local/bin` MAY symlink into a source checkout tree. SwiftPM builds MUST automatically clean `.build` and retry once when a relocated checkout module-cache error occurs.
- **TW-CUST-004 (decided):** Every repository file, skill asset (`agents/skills/vpn-config`), commit message, and published knowledge specification MUST obey public-by-default contour isolation: zero external employer/client names, zero personal usernames or absolute local home directory paths, zero secrets/tokens/keys, and zero obsolete legacy platform or pre-rename brand names. Synthetic examples MUST use RFC 2606 (`*.example`, `*.example.com`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) allocations.
- **TW-CUST-005 (decided):** The repository root MUST expose a `Makefile` facade containing `.PHONY: spec-sync` invoking `axiloom spec sync --commit` alongside `vet`, `test`, `test-shell`, and `build`. Any generated `.spec/` snapshot is strictly derived from published knowledge (`accepted`/`superseded`/`deprecated`/`retired`), committed strictly `--only -- .spec/`, and MUST NEVER be hand-edited or hand-merged.
- **TW-CUST-006 (decided):** Every Git commit MUST be SSH-signed (`git commit -S`, zero AI attribution) and verified (`git verify-commit HEAD`). Published knowledge nodes MUST satisfy `axiloom validate --strict` (`0` errors, `0` warnings) with zero `0 B` stubs, zero duplicate keys, and header-to-key alignment.

## 3. State Machine, Verdicts & Data Model

### Custody & Installation FSMs
- **Cleanup Custody FSM:** `inventory -> archive_private_bundle -> verify_bundle -> detach_worktrees -> scrub_legacy_paths -> validate_strict`.
- **Atomic Install FSM:** `build_binary -> stage_temp_file -> chmod_0755 -> codesign_adhoc_darwin -> atomic_rename -> verify_non_symlink`.

### Three-Valued Verdict Semantics
- **Admit:** Recovery archive verified (when dirty/unmerged), staged binaries are standalone regular files (`! -L && -f`) with valid codesign signatures, skill/spec leak checks pass (`0` hits), and `validate --strict` passes `0/0`.
- **Refuse:** Unpreserved dirty worktree state, broken/repo-pointing executable symlink, secret or non-example domain detected in skill/spec output, or unsigned commit; original bytes remain untouched.
- **Close:** Removes temporary staging files and `/tmp` scratch directories cleanly, recording final SHA-256 parity across installed binaries.

### Data Model
- **Install Artifact Manifest:** `{name, install_path, mode ("0755"), standalone (bool), codesign_id, sha256, relative_aliases ([]string)}`.
- **Workspace Recovery Record:** `{original_path, head_sha, branch, dirty_patch_sha256, bundle_path (0600, outside Git), disposition ("merged"|"archived"|"discarded")}`.

## 4. Wire / CLI / Config / Registry Contract

- **Setup CLI Contract:** `./scripts/setup.sh` (host-native full install into `${BIN_DIR:-$HOME/.local/bin}`) and cross-arch artifact build mode (`TARGET_ARCH != HOST_ARCH`, emitting `artifacts/releases/*` without mutating `~/.local/bin`).
- **Makefile Facade Contract:**
  - `make spec-sync` -> `axiloom spec sync --commit`
  - `make vet` -> `go vet ./...`
  - `make test` -> `go test -count=1 ./...`
  - `make test-race` -> `go test -race -count=1 ./...`
  - `make test-shell` -> `bash scripts/tests/setup-openconnect-linkage-test.sh && bash scripts/tests/vpn-config-skill-test.sh`
  - `make build` -> builds canonical `wave-tun` binary cleanly.
- **Refusal Categories:** `UNPRESERVED_DIRTY_STATE`, `NON_STANDALONE_BINARY_SYMLINK`, `SECRET_OR_CONTOUR_LEAK`, `UNSIGNED_COMMIT`, `SPEC_SYNC_DRIFT`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Relocating or renaming a source repo breaking `~/.local/bin/vpn-auth` or `wave-tun` symlinks mid-reboot; leaking TOTP secrets, QR payloads, or employer domains through skill scripts or exported `.spec/` files; losing detached worktree commits during cleanup; committing `.axiloom.json` or raw tokens into Git.
- **Invariants:** `.axiloom.json` MUST remain gitignored and token-free (Keychain/file auth only). `import-google-auth-qr-to-keychain.sh` MUST pass secrets solely via memory/stdin and MUST NEVER log decoded secrets or `otpauth-migration://` URIs. Cleanup MUST NEVER stop unrelated operator processes or mutate live VPN state (`TW-SAFE-001`).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-004` (`scripts/tests/setup-openconnect-linkage-test.sh`, `scripts/tests/vpn-config-skill-test.sh`), executed by `TOOL-008` (`bash scripts/tests/*.sh`).
- **Positive Vectors:** Host-native `setup.sh` installs standalone regular files (`! -L && -f`) for all 6 binaries plus relative aliases (`wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun` -> `wave-tun`; `cisco-dump` -> `dump`), recovers broken OpenConnect dylib linkage, supports cross-arch artifact builds without mutating `$HOME/.local/bin`, validates JSON skill templates, and decodes Google Authenticator migration URIs without secret disclosure.
- **Negative Vectors:** Detects any repo-pointing executable symlink in `$BIN_DIR`, detects any secret or `otpauth-migration://` leak in importer logs, detects forbidden non-example corporate domains in `agents/skills/vpn-config`, and fails closed on `axiloom validate --strict` drift.
- **Gates:** `make test-shell`, `git verify-commit HEAD`, `axiloom validate --strict` (`0/0`).

---

### SPEC-005: Amnezia Protocol Ingestion, Credential Store Custody, Country Aliasing, and WaveTun CLI Compatibility

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r5` (`rev_6k2v2jjf73ekag2cxqua5nn73u`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-005`

# SPEC-005: Amnezia Protocol Ingestion, Credential Store Custody, Country Aliasing, and WaveTun CLI Compatibility

## 1. Abstract, Scope & Non-Goals
This specification defines Amnezia VPN client/protocol ingestion, credential store custody, CLI-owned provisioning (`wave-tun auth amnezia`), Amnezia Premium Gateway API v2 negotiation (`config_version=2`, `service_type="amnezia-premium"`, `service_protocol="awg"`), default `"us"` stable country-alias resolution (`match.country="US"`, `pick="probe"`), userspace AmneziaWG (`amnezia-awg` v1-v3) data-plane integration with `sing-box`/`vpn-core`, and the canonical **`wave-tun`** CLI with zero-downtime compatibility aliases (`wave-tun`, `tun-wave`, `vless-tun`).

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **OS Secret Store / Keychain Provider (`SecretStorePort`, out of scope):** Abstract per-user credential storage (`Get(service, account)`, `Set(service, account, secret)`, `Delete(service, account)`) distinguishing item-not-found from access-denied/locked states (e.g., macOS Keychain via `/usr/bin/security`, or an external host vault). Bypassing OS ACL boundaries or unlocking user vaults unattended is out of scope.
- **Upstream Amnezia Gateway Cloud Infrastructure (`UpstreamGatewayPort`, out of scope):** Remote Amnezia Premium API v2 servers and encrypted S3 failover mirrors are external third-party services; WaveTun implements only the client wire envelope.
- **Primary-Host Mutation:** Mutating live tunnels on the primary workstation or loosening `vpn-core` closed schema admission is strictly prohibited (`AXIOM-001`).

Maturity: `vectors`.

## 2. Terminology & Numbered Rule Inventory
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-AMNZ-001 (decided):** Amnezia key lookup via `SecretStorePort` MUST query primary `service="wave-tun"`, `account="amnezia/key"`. Ordered compatibility fallback (`service="tun-wave"`, then legacy compatibility service `"multi-tun"`) MUST execute ONLY when the preceding lookup returns item-not-found (`errSecItemNotFound`), and MUST NOT run on ACL refusal, locked store, or decode errors. When headless OS secret-store access fails with `errSecInteractionNotAllowed` (exit 36), lookup MAY fall back to a strictly validated `0600` key file inside a `0700` directory (`FallbackKeyFile`). Optional `source.keychain` config fields (`service`, `fallback_service`, `account`) MAY override these defaults within a closed schema (passing `fallback_service="-"` disables fallback).
- **TW-AMNZ-002 (decided):** After `strings.TrimSpace`, the exact placeholder literal `"PLACEHOLDER_AMNEZIA_KEY_REPLACE_ME"` MUST fail closed before any decode, network request, render, or tunnel mutation with deterministic refusal code `AMNEZIA_KEY_PLACEHOLDER`. Missing items across primary+fallback MUST refuse with `AMNEZIA_KEY_MISSING`; empty/whitespace values MUST refuse with `AMNEZIA_KEY_EMPTY`; Keychain ACL denial or locked Keychain MUST refuse with `AMNEZIA_KEYCHAIN_ACCESS_DENIED`.
- **TW-AMNZ-003 (decided):** The CLI MUST provide `wave-tun auth amnezia` (also reachable via compatibility aliases `tun-wave` and `vless-tun`) supporting interactive masked TTY input (`term.ReadPassword`), `--stdin`, `--clipboard`, `--check` (redacted status/placeholder/ACL check), and `--delete`. Raw keys MUST NOT be accepted as positional arguments or CLI flags. Writes MUST create/replace the Keychain item via `/usr/bin/security` (passing secret data via `security -i` stdin, never `-w <secret>` in argv) with ACL ownership bound to `/usr/bin/security` rather than Keychain Access.app, so headless CLI reads succeed without macOS modal prompts across binary rebuilds. Writing the placeholder literal MUST be refused unless `--allow-placeholder` is explicitly requested.
- **TW-AMNZ-004 (decided):** The Amnezia key decoder MUST support: (a) `vpn://` Qt-compressed (`4-byte big-endian hint length + zlib`, honoring Qt `qUncompress` dynamic growth while enforcing a 4 MiB decompressed cap and zlib checksum verification) or raw base64url JSON containers (`containers[]` with `amnezia-xray`/`xray` VLESS/Reality JSON or `amnezia-awg`/`awg`/`amnezia-wireguard` WireGuard+obfuscation INI in `last_config`, accepting both `"config"` and `"Config"` keys) as well as Amnezia Premium API v2 credentials (`config_version=2`, `api_config`, `auth_data.api_key`); (b) direct `vless://` or HTTPS subscription URLs stored in Keychain; (c) raw AmneziaWG/WireGuard INI (`.conf`) with AWG v1-v3 obfuscation and timing fields (`Jc`, `Jmin`, `Jmax`, `S1`-`S4`, `H1`-`H4`, `I1`-`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`, `RandomTrailers`, `DisableCookies`, and integer or range `PersistentKeepalive`). Malformed, truncated, oversized, or unsupported payloads MUST fail closed with `AMNEZIA_KEY_INVALID` or `AMNEZIA_PROTOCOL_UNSUPPORTED` (zero silent repair).
- **TW-AMNZ-005 (decided):** The default Amnezia profile alias MUST be `"us"` configured with the exact same stable country-alias matcher as `phantombot/us`: `{"match": {"country": "US"}, "pick": "probe"}`. Country detection MUST reuse `subscription.ResolveProfileWithOptions` / `CountryCode` (flag emoji, then whole Russian/English country names) extended with explicit ISO-3166 alpha-2 `model.Profile.CountryCode` metadata when supplied by Amnezia container or Gateway API catalog metadata (`server_country_code_l10n`, falling back to the prefix before `"-"` of `server_country_code`, e.g. `"us-east"`/`"us-west"` -> `"US"`). Active-tunnel probe-skip and sticky-profile selection MUST be preserved. For Gateway API UDP/AWG catalog candidates without static TCP endpoints, `pick="probe"` MUST resolve deterministically among matching candidates (honoring sticky sessions, `name_pattern`, and `exclude`) without issuing invalid TCP probes on unnegotiated UDP endpoints. If no candidate matches `US`, resolution MUST fail closed with `AMNEZIA_REGION_UNMATCHED`.
- **TW-AMNZ-006 (decided):** Decoded `amnezia-xray` (VLESS/Reality) profiles MUST render through the existing `sing-box` or `xray` sidecar pipeline and pass closed `vpn-core` validation (`ValidateSingBoxConfig`), preserving literal IPv4/IPv6 upstream route exclusions (`TW-NET-001`), fail-closed PF policy, and `0600` file permissions on any cached or generated artifacts containing credentials.
- **TW-AMNZ-007 (decided):** Amnezia Premium Gateway API v2 (`config_version=2`, `api_config.service_type="amnezia-premium"`, `api_config.service_protocol="awg"` or `"vless"`, `auth_data.api_key`) and native AmneziaWG (`amnezia-awg` v1-v3) data-plane execution MUST operate end-to-end without loosening `vpn-core` root privileges:
  1. **Gateway API v2 Envelope & Failover:** Pure-Go `libagw`-compatible encrypted client POSTing RSA-4096 PKCS#1 v1.5 wrapped `(aes_key[32], aes_iv[32], aes_salt[8])` + AES-256-CBC (`iv[:16]`) ciphertext to `http://gw.amnezia.org:80/` (`v1/account_info`, `v1/config`, `v1/revoke_config`), with `X-Client-Request-ID` and encrypted S3 primary/fallback proxy-list failover (`sha512(publicKeyPEM)` derived key/IV, `<proxy>/lmbd-health` check). A persistent per-cache `installation_uuid` (`0600`) MUST be reused across connects so device slots are not leaked.
  2. **Catalog & Peer Negotiation:** `refresh`/`list` MUST query read-only `v1/account_info` to enumerate `available_countries` without consuming a device slot. `render`/`start`/`reconnect` MUST generate an ephemeral client X25519 WireGuard keypair, negotiate the resolved `server_country_code` (e.g. `us-east`/`us-west` for `amnezia/us`) via `v1/config`, substitute `$WIREGUARD_CLIENT_PRIVATE_KEY` in memory, and parse the full AWG v1-v3 peer configuration. Unknown/non-v2 gateway tokens MUST fail closed with `AMNEZIA_GATEWAY_UNIMPLEMENTED`; gateway transport/API/decryption errors MUST fail closed with `AMNEZIA_GATEWAY_ERROR`.
  3. **Userspace AmneziaWG v3 Sidecar + `sing-box` TUN Frontend:** Embeds official `github.com/amnezia-vpn/amneziawg-go/v3` (`device`, `conn`, `tun/netstack`) behind an unprivileged internal sidecar command (`wave-tun _awg-proxy -c <awg-runtime-config-path>`) binding loopback-only SOCKS5 (`127.0.0.1:<port>`, default `20809`, TCP `CONNECT` + `UDP ASSOCIATE`, refusing non-loopback bind addresses) and defaulting netstack MTU to `1280` when unspecified. The `sing-box` TUN frontend MUST render `outbound: {"type": "socks", "server": "127.0.0.1", "server_port": <port>, "version": "5"}` with BOTH `route_exclude_address` (`<awg-endpoint-ip>/32`) + `upstream-direct` inline rule set AND `process_name` direct rules (`wave-tun`, `tun-wave`, `vless-tun`), passing the existing closed `vpncore.ValidateSingBoxConfig` schema unchanged. Runtime AWG config files containing keys MUST be `0600`. Requesting an incompatible explicit engine (e.g. `xray` for `amnezia-awg`) MUST fail closed with `AMNEZIA_ENGINE_UNAVAILABLE`.
- **TW-AMNZ-008 (decided):** Per `AXIOM-001` (`TW-SAFE-001`) and Founder Decision `STORY-001` (`seq=56`), offline code, unit, and `-race` conformance implementation MAY proceed while `work-mac` is asleep; advancing maturity to `live-verified` and any live tunnel verification MUST run exclusively on `work-mac` over SSH after stopping all Claude/Codex sessions there. Mutating any tunnel on `m1max` is strictly FORBIDDEN.
- **TW-AMNZ-009 (decided):** The canonical multi-protocol CLI binary MUST be named **`wave-tun`** (`desktop/cmd/wave-tun`, standalone copy in `~/.local/bin/wave-tun`). `scripts/setup.sh` MUST create relative intra-directory compatibility symlinks `wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, and `vless-tun` -> `wave-tun` (`SPEC-004`). Config resolution MUST follow exact precedence: explicit `--config` -> `$WAVE_TUN_CONFIG` -> `$TUN_WAVE_CONFIG` -> `$VLESS_TUN_CONFIG` -> `~/.config/wave-tun/config.json` -> `~/.config/tun-wave/config.json` -> `~/.config/vless-tun/config.json` -> repo `configs/local.json`.

## 3. State Machine, Verdicts & Data Model
Provisioning FSM: `absent -> provisioned_cli_owned -> verified -> rotated | deleted`.
Session Resolution FSM: `load_config -> lookup_keychain_primary -> [lookup_keychain_fallback] -> validate_secret -> decode_amnezia -> [gateway_account_info_catalog] -> resolve_country_alias -> [gateway_negotiate_awg_v1_config] -> validate_engine_and_helper -> render_awg_and_singbox -> start_awg_sidecar -> start_singbox_tun -> ready`.
Three-valued verdict semantics:
- **Admit:** Keychain item read without ACL refusal, non-placeholder, valid schema, matched `"us"` candidate, negotiated AWG/VLESS peer config, closed `vpn-core` helper validation succeeded, and loopback AWG sidecar bound cleanly.
- **Refuse:** Any deterministic refusal code (`AMNEZIA_KEY_*`, `AMNEZIA_KEYCHAIN_ACCESS_DENIED`, `AMNEZIA_PROTOCOL_UNSUPPORTED`, `AMNEZIA_REGION_UNMATCHED`, `AMNEZIA_ENGINE_UNAVAILABLE`, `AMNEZIA_GATEWAY_UNIMPLEMENTED`, `AMNEZIA_GATEWAY_ERROR`) MUST abort cleanly before touching any running session, route, DNS, or PF state.
- **Close:** Clean shutdown or rollback stops only identity-verified owned processes (`sing-box` via `vpn-core` handle + `_awg-proxy` sidecar via `ProcessComm`+`ProcessStart`, `SPEC-002` `TW-LIFE-002`), restores DNS and default route to `en0`, and preserves no plaintext key material in logs, snapshots, or stdout.
Data model additions: `SourceConfig.Keychain` (`service`, `fallback_service`, `account`), `SourceModeAmnezia = "amnezia"`, `EngineAWG = "amnezia-awg"` with optional `EngineConfig.AWG` (`socks_listen`, `socks_port`, `process_names`, `mtu`), `ArtifactsConfig.AWGConfigPath`, `model.Profile.CountryCode`, `amnezia.GatewayCredentials` (`APIKey` `json:"-"`), extended `amnezia.AWGConfig` (AWG v1-v3 fields with `PrivateKey`, `PresharedKey`, `HeaderProtectionKey` tagged `json:"-"`), and redacted `AmneziaPayload` summary struct.

## 4. Wire / CLI / Config / Registry Contract
- **CLI surface:** `wave-tun auth amnezia [--stdin | --clipboard | --check | --delete] [--service wave-tun] [--account amnezia/key] [--allow-placeholder]` (plus compatibility aliases `tun-wave`, `vless-tun`); `wave-tun start|reconnect|render|status|diagnose|list|refresh amnezia [us|<alias>]`; internal sidecar entrypoint `wave-tun _awg-proxy -c <awg-runtime-config-path>`.
- **Config contract (closed schema):**
  - `servers.amnezia.source.mode`: `"amnezia"` (reject unknown source modes).
  - `servers.amnezia.source.keychain`: `{"service": "wave-tun", "fallback_service": "tun-wave", "account": "amnezia/key"}` (with automatic legacy fallback to `"multi-tun"` when using default primary+fallback) (all optional; defaults as specified; reject unknown fields via strict JSON decoding on `source.keychain`).
  - `servers.amnezia.profiles.us`: `{"match": {"country": "US"}, "pick": "probe"}`.
  - `servers.amnezia.engine`: `"sing-box"` (auto-engages `_awg-proxy` sidecar for `amnezia-awg` profiles) or `"amnezia-awg"` with optional `engine.awg` loopback SOCKS5 settings (non-loopback `socks_listen` MUST be refused).
- **Deterministic Refusal Code Registry:**
  1. `AMNEZIA_KEY_MISSING` — absent across primary (`wave-tun`), fallback (`tun-wave`), legacy (`multi-tun`), and `0600` fallback file.
  2. `AMNEZIA_KEY_EMPTY` — present but empty/whitespace after trim.
  3. `AMNEZIA_KEY_PLACEHOLDER` — equals `"PLACEHOLDER_AMNEZIA_KEY_REPLACE_ME"`.
  4. `AMNEZIA_KEYCHAIN_ACCESS_DENIED` — Keychain locked, ACL modal/refusal, or OS security command error other than not-found.
  5. `AMNEZIA_KEY_INVALID` — malformed base64url, zlib header/checksum mismatch, >4 MiB expansion, invalid JSON/INI, or missing required endpoint/auth fields.
  6. `AMNEZIA_PROTOCOL_UNSUPPORTED` — decoded container protocol not in supported set.
  7. `AMNEZIA_REGION_UNMATCHED` — zero candidates matched `match.country` (e.g. `US`).
  8. `AMNEZIA_ENGINE_UNAVAILABLE` — incompatible explicit engine requested for `amnezia-awg` or sidecar unavailable (`TW-AMNZ-007`).
  9. `AMNEZIA_GATEWAY_UNIMPLEMENTED` — unsupported/non-v2 Amnezia Gateway API token format (`TW-AMNZ-007`).
  10. `AMNEZIA_GATEWAY_ERROR` — Amnezia Premium API v2 transport, encryption/decryption, S3 failover exhaustion, or non-2xx API error (`TW-AMNZ-007`).

## 5. Threat Model, Security & Access Control Invariants
- **Threats:** Keychain Access.app ACL lockout causing headless modal prompts; secret leakage (`api_key`, WireGuard `PrivateKey`, `PresharedKey`, `HeaderProtectionKey`, UUIDs) via `ps` argv, stderr errors, logs, `snapshot.json`, or Axiloom comments (`TW-SAFE-004`); zip-bomb decompression attacks via crafted `vpn://` headers; silent misrouting to non-US nodes when metadata is absent; UDP routing loops via `utun233`; non-loopback SOCKS5 exposure; device-slot exhaustion from random `installation_uuid` per start; unauthenticated or schema-bypassing privileged execution (`TW-LIFE-004`).
- **Invariants:** Raw Amnezia keys, `api_key`, `PrivateKey`, `PresharedKey`, `HeaderProtectionKey`, and UUIDs MUST NEVER appear in CLI stdout/stderr, error strings, `diagnose` output, `snapshot.json`, or argv. Runtime AWG config files and `installation_uuid` files MUST be written `0600`. Keychain writes MUST flow through stdin into `/usr/bin/security -i`. `_awg-proxy` MUST bind loopback only (`127.0.0.1` / `::1`). TLS verification MUST remain enabled on all HTTPS/S3 endpoints (`TW-SAFE-004`). All live tests MUST obey `AXIOM-001` (`work-mac` only after verifying zero conflicting agent sessions).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- **Positive vectors:** Primary secret-store hit (`wave-tun`), ordered fallback hits (`tun-wave` -> legacy `multi-tun` only on primary not-found), `0600` exit-36 fallback file, `wave-tun auth amnezia` via `--stdin` / `--clipboard` / masked TTY mock / `--check` / `--delete`, `vpn://` qCompress (exact and `0x000000ff` hint header) + raw base64url `amnezia-xray` / `amnezia-awg` / `amnezia-premium` v2 decode, AWG v1-v3 INI parse (including `HeaderProtectionKey`, `S1`-`S4`, `I1`-`I5`, range timings, and `PersistentKeepalive` range), Gateway API v2 RSA+AES-256-CBC envelope round-trip + S3 encrypted proxy failover + `v1/account_info` catalog + `v1/config` X25519 negotiation with mock HTTP server, persistent `installation_uuid`, `amnezia/us` matching `us-east`/`us-west` and explicit `country="US"`, AWG UAPI builder & loopback SOCKS5 TCP+UDP proxy tests, `sing-box` AWG frontend rendering passing `vpncore.ValidateSingBoxConfig` with `route_exclude_address` + `process_name` direct rules, and `wave-tun` / `tun-wave` / `vless-tun` symlink & config fallback compatibility (executable suite `CONF-005`, runner `TOOL-007`).
- **Negative vectors (100% refusal-code coverage):** All 10 refusal codes (`AMNEZIA_KEY_MISSING`, `AMNEZIA_KEY_EMPTY`, `AMNEZIA_KEY_PLACEHOLDER`, `AMNEZIA_KEYCHAIN_ACCESS_DENIED` proving no fallback, `AMNEZIA_KEY_INVALID` including corrupt zlib & >4 MiB zip bomb, `AMNEZIA_PROTOCOL_UNSUPPORTED`, `AMNEZIA_REGION_UNMATCHED`, `AMNEZIA_ENGINE_UNAVAILABLE`, `AMNEZIA_GATEWAY_UNIMPLEMENTED`, `AMNEZIA_GATEWAY_ERROR`), non-loopback SOCKS bind refusal, plus redaction assertions proving secrets never appear in errors/output/snapshots/argv.
- **Gates:** `go test -race -count=1 ./...`, `go vet ./...`, signed commits (`git commit -S` + `git verify-commit HEAD`) pushed to `origin/main`, `axiloom validate --strict` (0 errors, 0 warnings), and `work-mac` live verification (`wave-tun start amnezia/us` -> `wave-tun status` -> `curl -fsS https://ipinfo.io/country` == `US` -> `wave-tun stop` clean rollback to `en0`, `TW-AMNZ-008`) required before advancing maturity to `live-verified`.

---

### SPEC-006: Unified WaveTun Stack Coordinator, Thin Primitive Helper, Provider Plugins, and Diagnostics (doctor/trace)

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_z4bmgrbumfdklmtzqtvwc5x3im`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-006`, `SPEC-007`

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

---

### SPEC-007: Algebraic Composite Predicate DSL, Single-Source-of-Truth Config, and Agent-Facing Configurator Surface

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_bprznqyl4upenhfn257sd7bifm`)
- **Grounded On:** `SPEC-006`
- **Supports:** `CONF-007`

# SPEC-007: Algebraic Composite Predicate DSL, Single-Source-of-Truth Config, and Agent-Facing Configurator Surface

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's algebraic composite predicate DSL (`desktop/internal/vless/dsl`), reference-free single-source-of-truth configuration schema (`config.json`), dual in-process + native `sing-box` logical rule compiler, and self-describing agent-facing Configurator surface (`wave-tun config` / `wave-tun-configurator`). An independent engineer can implement the lexer, parser, validator, evaluator, `sing-box` compiler, and atomic configurator CLI/JSON surface without reading source code.

**Scope:**
- Complete Predicate DSL grammar, 12 canonical operators (plus aliases), JSON AST representation, and bounded recursion (`MaxParseDepth = 16`).
- Acyclic catalog reference resolution (`catalog.<id>`), Kleene three-valued DNS projection, and lossless compilation to native `sing-box` logical route and DNS rules (`type: "logical"`, `mode: "and"|"or"`, `invert: true`).
- Unified SSOT `config.json` precedence shared by `wave-tun` and `wave-tun-configurator`, strict unknown-field rejection, atomic `0600` mutation pipeline, and automatic hot-reconcile.
- Self-describing agent Configurator commands (`guide`, `schema`, `query`, `mutate`, `validate --strict`, `eval`, `rule`, `catalog`, `dns`, `tun`, `tunnel`, `guard`).

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **External Secret Vault (`SecretStorePort`, out of scope):** Credentials and activation keys live outside `config.json` (`SPEC-005`, `SPEC-006`); the Configurator MUST NEVER inline raw secret bytes into `config.json` or JSON query responses.
- **External Agent Orchestrator / Supervisor (`SupervisorPort`, out of scope):** External agents invoking `wave-tun-configurator` are untrusted callers governed by closed schema validation and deterministic refusal codes.
- **Privileged Daemon Runtime (`SPEC-002`, cross-referenced):** Configurator writes only user-owned `config.json` (`0600`) and invokes hot-reconcile through the standard session/helper boundary; it never requires root privileges.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-DSL-001 (decided):** WaveTun MUST implement a closed 12-operator algebraic predicate DSL:
  - **Boolean combinators:** `satisfiesAll` (alias `all`, `min_args=1`), `satisfiesAny` (alias `any`, `min_args=1`), `not` (`min_args=1, max_args=1`).
  - **Host predicates** (accepting optional leading target `host` before string literals): `hasSuffix` (alias `suffix`), `hasPrefix` (alias `prefix`), `labelPrefix`, `contains` (alias `keyword`), `equals` (alias `domain`), `matches` (alias `regex`, Go RE2 syntax).
  - **Network & context predicates:** `inCIDR` (alias `cidr`, optional target `ip`), `inTunnel` (optional target `tunnel`, matches configured server/profile or normalized tunnel token).
  - **Catalog reference:** `ref("<catalog-id>")` (exactly 1 valid identifier argument).
  - Unknown function names, empty argument lists, control characters, unclosed quotes/parentheses, invalid CIDRs/regexes, `labelPrefix` arguments containing `.`, or nesting depth `> 16` (`MaxParseDepth`) MUST fail closed with `refusal_invalid_dsl`.
- **TW-DSL-002 (decided):** Every DSL rule MUST accept EITHER a canonical DSL string OR a strict JSON AST object (`{"op": "...", "args": [...], "values": [...], "id": "..."}`, rejecting unknown fields and trailing tokens) and serialize deterministically. Punycode normalization MUST map Unicode IDN suffixes (e.g., `.рф` -> `.xn--p1ai`) consistently across parsing, evaluation, and compilation.
- **TW-DSL-003 (decided):** Every validated DSL expression MUST compile deterministically BOTH to: (a) an in-process Go evaluator returning `(matched bool, trace ExplainTrace)` used by `wave-tun trace`, `wave-tun config eval`, and fail-closed guards; and (b) native `sing-box` logical/atomic route & DNS rules (`domain_suffix`, `domain_regex`, `domain_keyword`, `domain`, `ip_cidr`, `type:"logical"`, `mode:"and"|"or"`, `invert:true`) without lossy flattening. `labelPrefix(p1, p2)` MUST compile strictly to label-anchored RE2 `"(^|\\.)(<escaped_p1>|<escaped_p2>)[^.]*"`.
- **TW-CFG-001 (decided):** `wave-tun` and `wave-tun-configurator` MUST share a single source-of-truth config resolved in strict precedence: `--config` -> `$WAVE_TUN_CONFIG` -> `$TUN_WAVE_CONFIG` -> `$VLESS_TUN_CONFIG` -> `~/.config/wave-tun/config.json` -> `~/.config/tun-wave/config.json` -> `~/.config/vless-tun/config.json` -> `configs/local.json`. Duplicate definitions MUST be eliminated via shared `catalog.<id>` entries.
- **TW-CFG-002 (decided):** Every Configurator mutation MUST execute atomically: `parse_dsl -> resolve_refs_acyclic -> validate_strict -> compile_singbox_check -> preview_diff -> atomic_write_0600 -> [hot_reconcile unless --no-apply or --dry-run]`. Any validation failure MUST leave the existing `config.json` untouched (`0` bytes mutated).

## 3. State Machine, Verdicts & Data Model

### Configurator Mutation Pipeline FSM
- **States:** `load_ssot -> parse_dsl_or_ast -> resolve_catalog_refs_acyclic -> validate_strict_schema -> compile_singbox_and_dns_contract -> compute_preview_diff -> atomic_write_0600 -> [hot_reconcile] -> committed`.
- **Failure Path:** Any error prior to `atomic_write_0600` transitions directly to `refused` with zero bytes changed on disk; `--dry-run` terminates cleanly after `compute_preview_diff`.

### Three-Valued Verdict Semantics
- **Admit:** Valid DSL syntax and JSON AST (depth `<= 16`), all `ref("<id>")` targets exist and form a DAG (zero cycles), all `inTunnel(...)` targets match known configured tunnels (when validated strictly), compiled `sing-box` JSON passes `ValidateSingBoxConfig` and `ValidateDirectDNSContract`, and atomic `0600` write succeeds.
- **Refuse:** Emits deterministic refusal code (`refusal_invalid_dsl`, `refusal_unknown_ref`, `refusal_cycle_detected`, or `refusal_unknown_tunnel`) with exact error offset/identifier; zero config bytes mutated.
- **Close:** When `--no-apply` and `--dry-run` are false and a session is active, triggers live hot-reconcile and reports reconcile status without restarting unrelated sibling tunnels.

### Data Model
```json
{
  "catalog": {
    "fin-labels": { "when": "labelPrefix(\"fin-\", \"banka\", \"bankb\")", "description": "Financial labels" }
  },
  "routing": {
    "rules": [
      {
        "id": "fin-direct",
        "when": "satisfiesAll(hasSuffix(\".com\", \".st\"), satisfiesAny(ref(\"fin-labels\"), contains(\"fin-static\")))",
        "action": "direct",
        "description": "Direct regional financial portals",
        "enabled": true
      }
    ]
  },
  "fail_closed": {
    "enabled": true,
    "tunnel_interface": "utun233",
    "allowed_tunnels": ["amnezia/us"],
    "services": ["codex"]
  }
}
```
- **AST Node (`dsl.Expr`):** `{op: Op, args?: []*Expr, values?: []string, id?: string}` (strict JSON decoder with `DisallowUnknownFields()` and single-value EOF check).
- **ExplainTrace:** `{op, matched, ref_id?, detail?, children?: []ExplainTrace}` returned by `Eval(EvalContext{Host, IPs, ActiveTunnels})`.

## 4. Wire / CLI / Config / Registry Contract

- **Formal DSL EBNF:**
  - `expr := comb '(' expr (',' expr)* ')' | 'not' '(' expr ')' | 'ref' '(' string ')' | pred '(' [target ','] string (',' string)* ')'`
  - `comb := 'satisfiesAll' | 'all' | 'satisfiesAny' | 'any'`
  - `pred := 'hasSuffix' | 'suffix' | 'hasPrefix' | 'prefix' | 'labelPrefix' | 'contains' | 'keyword' | 'equals' | 'domain' | 'matches' | 'regex' | 'inCIDR' | 'cidr' | 'inTunnel'`
  - `target := 'host' | 'ip' | 'tunnel'` (matched to predicate category; strings support single or double quotes, reject unescaped control chars).
- **Configurator CLI & JSON Surface (`wave-tun config` / `wave-tun-configurator`):**
  - Discovery: `guide [--with-status] [--json]`, `schema [--json]`.
  - Queries: `query <config.get | rules.list | catalog.list | guards.list | tunnels.list | tunnel.get | dns.get | tun.get | rules.eval>`, `eval <host> [--tunnel <sel>] [--json]`, `validate --strict`.
  - Mutations: `mutate '<json-op>'` (supports `rules.upsert`, `rules.delete`, `catalog.upsert`, `catalog.delete`, `guards.upsert`, `guards.delete`, `dns.direct.set`, `dns.proxy.set`, `dns.strategy.set`, `dns.webkit_flush.set`, `tun.set`, `tun.exclude.add|remove`, `tunnel.auto_reconnect.set`, `tx.batch`), plus ergonomic subcommands `rule upsert|delete|list|eval`, `catalog ...`, `dns ...`, `tun ...`, `tunnel ...`.
- **Closed Refusal Code Registry (`desktop/internal/vless/dsl`):**
  1. `refusal_invalid_dsl` — syntax error, unknown operator, empty/control args, invalid CIDR/regex, `labelPrefix` containing `.`, depth `> 16`, unknown JSON AST field, or `dns.direct_resolver.type == "local"`.
  2. `refusal_unknown_ref` — `ref("<id>")` references an undefined `catalog` entry.
  3. `refusal_cycle_detected` — transitive `ref(...)` graph contains a cycle (`a -> b -> a`).
  4. `refusal_unknown_tunnel` — `inTunnel("<sel>")` references a tunnel not present in configured servers/profiles under strict validation.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Malformed agent-authored DSL rules crashing `sing-box` on reload; deeply nested or cyclic catalog references causing unbounded recursion/DoS; partial config writes corrupting `config.json` or loosening file permissions (`> 0600`); DNS/route split-brain where an `inCIDR` rule in DNS stage silently misclassifies a domain; secret leakage via `config.get` JSON responses.
- **Invariants:** Max parse/expansion depth `16` and cycle detection guarantee bounded O(N) expansion. DNS compilation uses Kleene 3-valued logic so IP-only predicates (`inCIDR`) never silently short-circuit unrelated DNS branches. Config writes use temp-file staging (`0600`) + atomic rename only after `sing-box` render & `ValidateSingBoxConfig` succeed. `config.get` MUST redact any sensitive fields and never resolve raw secrets from `SecretStorePort`.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-007` (`desktop/internal/vless/dsl/dsl_test.go`, `desktop/internal/vless/config/dsl_config_test.go`, `desktop/internal/vless/singbox/render_dsl_test.go`, `desktop/internal/vless/cli/config_cmd_test.go`, `desktop/internal/diag/trace_dsl_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`).
- **Positive Vectors:** All 12 operators + aliases, Unicode `.рф` -> `.xn--p1ai` normalization, JSON AST round-trip, composite `satisfiesAll`/`satisfiesAny`/`not` evaluation with `ExplainTrace`, exact `labelPrefix` boundary anchoring (`nonbanka.com` negative vs `secure.fin-static-online.com` positive), native `sing-box` `type:"logical"` route + Kleene DNS compilation, acyclic catalog ref expansion, `tx.batch` atomic mutation + `--dry-run` preview, and `wave-tun-configurator` symlink parity.
- **Negative Vectors (100% refusal-code coverage):** All 4 refusal codes (`refusal_invalid_dsl` including depth `> 16`, control chars, unknown op, unknown JSON field, `labelPrefix` with `.`, `dns.direct_resolver.type == "local"`; `refusal_unknown_ref`; `refusal_cycle_detected`; `refusal_unknown_tunnel`), verifying zero bytes changed in `config.json` on every refusal.
- **Gates:** `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, `wave-tun config validate --strict`, and `axiloom validate --strict` (`0/0`).

---

## 7. Executable Conformance Suites

### CONF-001: TUN Stack Enum, MTU Bounds, and Byte-Verified TLS Stream Pattern Conformance Suite

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_lng6gozyflbb32m3rhjyo2s4sm`)
- **Grounded On:** `SPEC-001`

# CONF-001: TUN Stack Enum, MTU Bounds, and Byte-Verified TLS Stream Pattern Conformance Suite

Governing Specification: `SPEC-001` (`TW-TLS-001`..`TW-TLS-005`).
Executing Harnesses: `TOOL-009` (`go test -race -count=1 ./lab/singbox-tun/pattern`) and `TOOL-007` (`go test -race -count=1 ./desktop/internal/vless/...`).

## Vector Inventory
- **Positive Vectors:** Closed `network.tun.stack` admission (`""`, `"system"`, `"mixed"`, `"gvisor"`), valid MTU bounds (`576..9000`, default `1400`), mandatory `route_exclude_address` rendering passing `vpncore.ValidateSingBoxConfig`, and zero-mismatch deterministic multi-chunk byte-pattern verification.
- **Negative Vectors:** Unknown `network.tun.stack` rejection, out-of-range MTU rejection (`575`, `9001`), proxy-resolver exclude overlap refusal, and exact `first_mismatch_offset` detection on injected byte corruption.
- **Execution Command:** `go test -race -count=1 ./lab/singbox-tun/pattern ./desktop/internal/vless/config ./desktop/internal/vless/singbox ./desktop/internal/vless/cli`

---

### CONF-002: Privileged vpn-core RPC Auth, Digest Framing, Quarantine, Maintenance Lease, and Process Identity Conformance Suite

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_rdeagciu62teyvetxww6xn3y4e`)
- **Grounded On:** `SPEC-002`

# CONF-002: Privileged vpn-core RPC Auth, Digest Framing, Quarantine, Maintenance Lease, and Process Identity Conformance Suite

Governing Specification: `SPEC-002` (`TW-LIFE-001`..`TW-LIFE-007`).
Executing Harness: `TOOL-007` (`go test -race -count=1 ./desktop/internal/core/... ./desktop/internal/processidentity`).

## Vector Inventory
- **Positive Vectors:** Protocol v2 `ping` capability handshake (`["proc","net","pf","bin"]`), `works.relux.vpn-core.pkg/v1` length-framed SHA-256 package digest parity, `LOCAL_PEERCRED` root-UID peer authentication, `maintenance.drain`/`renew`/`undrain` 60s persisted lease lifecycle, atomic `<HelperDir>.run` socket publish, identity-confined `<HelperDir>.uninstall-*` quarantine cleanup, pre-validated reconnect, and terminal control-char escaping.
- **Negative Vectors:** Non-root peer rejection, unknown RPC action/field refusal, invalid 48-hex handle or slot regex rejection, symlink/ACL/mode violations on helper tree or ancestors, foreign maintenance token refusal, reused PID / missing `ProcessStart` refusal, and cross-device/mismatched-inode uninstall refusal.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/core/vpncore ./desktop/internal/core/vpncorecli ./desktop/internal/core/failclosed ./desktop/internal/processidentity`

---

### CONF-003: Composed Split-Horizon DNS, Loop-Free Direct Resolver, PAC Rewrite, and SSH Transport Conformance Suite

- **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_mm324o743hsbustudgtbtiyv2i`)
- **Grounded On:** `SPEC-003`

# CONF-003: Composed Split-Horizon DNS, Loop-Free Direct Resolver, PAC Rewrite, and SSH Transport Conformance Suite

Governing Specification: `SPEC-003` (`TW-NET-001`..`TW-NET-007`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** 4-way `overlay x bypass` matrix across `sing-box`, `xray`, and `amnezia-awg` backends verifying loop-free IP-literal `dns-direct` + 5-rule DNS precedence, `overlay.bypass_domains` pinned ahead of overlay zones, generic `ProbeHosts` derivation, loopback PAC rewrite ordering (exact host before `dnsDomainIs`), marker-verified `/etc/resolver/*` cleanup preserving foreign resolvers, and `ssh-proxy` HTTP CONNECT/GET over loopback SOCKS5.
- **Negative Vectors:** Unconditional refusal of `dns.direct_resolver.type == "local"`, loopback/multicast resolver IP refusal, `route_exclude_address` covering `dns.proxy_resolver.address` refusal, recursive `utun` self-capture carrier refusal, dangling `vpn-auth` symlink fail-fast refusal, and PAC directive injection rejection.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/anyconnect/... ./desktop/internal/vless/singbox ./desktop/internal/vless/session ./desktop/internal/sshproxy/...`

---

### CONF-004: Standalone Atomic Setup Install, Linkage Recovery, and Skill Zero-Disclosure Conformance Suite

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_hsnrxl7kmh3qubbf4yeilmq7va`)
- **Grounded On:** `SPEC-004`

# CONF-004: Standalone Atomic Setup Install, Linkage Recovery, and Skill Zero-Disclosure Conformance Suite

Governing Specification: `SPEC-004` (`TW-CUST-001`..`TW-CUST-006`).
Executing Harness: `TOOL-008` (`make test-shell`).

## Vector Inventory
- **Positive Vectors:** Host-native `scripts/setup.sh` installs standalone non-symlink regular files (`! -L && -f`) in `$BIN_DIR` for all 6 executables (`wave-tun`, `vpn-auth`, `vpn-core`, `ssh-proxy`, `dump`, `android-release`) plus intra-directory relative compatibility symlinks (`wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun`, `cisco-dump`), recovers broken OpenConnect dylib linkage, supports cross-arch artifact builds without mutating `$HOME/.local/bin`, validates JSON skill templates, and imports Google Authenticator QR secrets via memory/stdin only.
- **Negative Vectors:** Fails if any installed executable in `$BIN_DIR` is a repo-pointing symlink, fails if importer logs disclose the decoded secret or `otpauth-migration://` URI, and fails if `agents/skills/vpn-config` contains forbidden provider or non-example corporate domains.
- **Execution Command:** `bash scripts/tests/setup-openconnect-linkage-test.sh && bash scripts/tests/vpn-config-skill-test.sh`

---

### CONF-005: Amnezia Protocol Decoder, Gateway API v2 Envelope, SecretStore Custody, and Userspace AWG Proxy Conformance Suite

- **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_v2h63ltmik3xtyjxpdtkjq5eie`)
- **Grounded On:** `SPEC-005`

# CONF-005: Amnezia Protocol Decoder, Gateway API v2 Envelope, SecretStore Custody, and Userspace AWG Proxy Conformance Suite

Governing Specification: `SPEC-005` (`TW-AMNZ-001`..`TW-AMNZ-009`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** Ordered secret-store lookup (`wave-tun` -> `tun-wave` -> legacy `multi-tun` on not-found only), `0600` exit-36 fallback file, `wave-tun auth amnezia` (`--stdin`, `--clipboard`, `--check`, `--delete`), `vpn://` Qt `qCompress` (exact + `0x000000ff` hint) & raw base64url decode, AWG v1-v3 INI parsing (`Jc..I5`, `HeaderProtectionKey`, range keepalive), Gateway API v2 RSA+AES-256-CBC round-trip & encrypted S3 failover, persistent `installation_uuid`, `amnezia/us` ISO country resolution, loopback SOCKS5 TCP+UDP `_awg-proxy`, and `wave-tun`/`tun-wave`/`vless-tun` CLI/config fallback parity.
- **Negative Vectors (100% refusal coverage):** All 10 deterministic refusal codes (`AMNEZIA_KEY_MISSING`, `AMNEZIA_KEY_EMPTY`, `AMNEZIA_KEY_PLACEHOLDER`, `AMNEZIA_KEYCHAIN_ACCESS_DENIED` proving no fallback, `AMNEZIA_KEY_INVALID` including >4 MiB zip bomb, `AMNEZIA_PROTOCOL_UNSUPPORTED`, `AMNEZIA_REGION_UNMATCHED`, `AMNEZIA_ENGINE_UNAVAILABLE`, `AMNEZIA_GATEWAY_UNIMPLEMENTED`, `AMNEZIA_GATEWAY_ERROR`), non-loopback SOCKS bind refusal, and secret-redaction checks.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/vless/amnezia ./desktop/internal/vless/awg ./desktop/internal/vless/cli`

---

### CONF-006: Unified Stack Coordinator, Sibling-Safe Auto-Reconnect, Tool Preflight, and Doctor/Trace Diagnostics Conformance Suite

- **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_somsmivu5zk7qcw3cttysxs7tm`)
- **Grounded On:** `SPEC-006`

# CONF-006: Unified Stack Coordinator, Sibling-Safe Auto-Reconnect, Tool Preflight, and Doctor/Trace Diagnostics Conformance Suite

Governing Specification: `SPEC-006` (`TW-UNIF-001`..`TW-UNIF-006`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** Overlay-before-egress startup ordering, reverse stop unwinding, partial-start rollback, `up`/`down` hot-toggle with sibling reconciliation, sibling-safe exponential-backoff auto-reconnect, `OpenConnectProvider.Prepare` tool preflight, read-only `doctor` `ToolHealth` & `CoexistenceHealth` (`NEFlowDivert` detection + PAC redaction), and multi-layer `trace` synthesis.
- **Negative Vectors (100% refusal coverage):** All 10 `StackError` codes (`STACK_EMPTY`, `STACK_INVALID_SELECTOR`, `STACK_MEMBER_UNKNOWN`, `STACK_DUPLICATE_SERVER`, `STACK_TUN_CONFLICT`, `PROVIDER_UNAVAILABLE`, `PROVIDER_PREPARE_FAILED`, `PROVIDER_START_FAILED`, `READINESS_FAILED`, `ROLLBACK_FAILED`), broken `vpn-auth` symlink fail-fast before hostscan, repo-tree symlink flagged `self_contained=false`, manual-stop auto-reconnect suppression, and zero-`Deps` `doctor` zero-I/O check.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/stack ./desktop/internal/diag ./desktop/internal/anyconnect/openconnect ./desktop/internal/vless/cli`

---

### CONF-007: Algebraic Predicate DSL Parser, Sing-Box Logical Compiler, Acyclic Catalog, and Configurator Surface Conformance Suite

- **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r1` (`rev_7svpklijh5ehvz3jna3kmvgc7y`)
- **Grounded On:** `SPEC-007`

# CONF-007: Algebraic Predicate DSL Parser, Sing-Box Logical Compiler, Acyclic Catalog, and Configurator Surface Conformance Suite

Governing Specification: `SPEC-007` (`TW-DSL-001`..`TW-DSL-003`, `TW-CFG-001`..`TW-CFG-002`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** All 12 canonical operators + aliases, Unicode `.рф` -> `.xn--p1ai` normalization, JSON AST decode/serialize round-trip, composite `satisfiesAll`/`satisfiesAny`/`not` evaluation with `ExplainTrace`, strict `labelPrefix` boundary anchoring, lossless native `sing-box` `type:"logical"` route & Kleene 3-valued DNS compilation, acyclic `catalog` ref expansion, atomic `0600` `tx.batch` & `--dry-run` preview, and `wave-tun-configurator` parity.
- **Negative Vectors (100% refusal coverage):** All 4 deterministic refusal codes (`refusal_invalid_dsl` including depth > 16, unknown op/field, control chars, `labelPrefix` containing `.`, `dns.direct_resolver.type == "local"`; `refusal_unknown_ref`; `refusal_cycle_detected`; `refusal_unknown_tunnel`) proving 0 bytes mutated on refusal.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/vless/dsl ./desktop/internal/vless/config ./desktop/internal/vless/singbox ./desktop/internal/vless/cli ./desktop/internal/diag`

---

