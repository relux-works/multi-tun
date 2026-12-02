<!-- axiloom-spec-sync: key=SPEC-002 type=spec state=accepted rev_no=2 rev_id=rev_rqqwigzcaygswl7wlvr3e3ai5m -->

> **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_rqqwigzcaygswl7wlvr3e3ai5m`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-002](./CONF-002.md)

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
