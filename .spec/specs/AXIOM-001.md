<!-- axiloom-spec-sync: key=AXIOM-001 type=axiom state=accepted rev_no=3 rev_id=rev_oxgpxcmnh4agwpvjo3dqrqhadi -->

> **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_oxgpxcmnh4agwpvjo3dqrqhadi`)
> **Supports:** [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md), [SPEC-005](./SPEC-005.md), [SPEC-006](./SPEC-006.md)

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
