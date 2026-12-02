<!-- axiloom-spec-sync: key=SPEC-001 type=spec state=accepted rev_no=2 rev_id=rev_fuegm2slqfmwijukkolrl7qlpu -->

> **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_fuegm2slqfmwijukkolrl7qlpu`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-001](./CONF-001.md)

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
