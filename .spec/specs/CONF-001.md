<!-- axiloom-spec-sync: key=CONF-001 type=conformance state=accepted rev_no=1 rev_id=rev_lng6gozyflbb32m3rhjyo2s4sm -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_lng6gozyflbb32m3rhjyo2s4sm`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)

# CONF-001: TUN Stack Enum, MTU Bounds, and Byte-Verified TLS Stream Pattern Conformance Suite

Governing Specification: `SPEC-001` (`TW-TLS-001`..`TW-TLS-005`).
Executing Harnesses: `TOOL-009` (`go test -race -count=1 ./lab/singbox-tun/pattern`) and `TOOL-007` (`go test -race -count=1 ./desktop/internal/vless/...`).

## Vector Inventory
- **Positive Vectors:** Closed `network.tun.stack` admission (`""`, `"system"`, `"mixed"`, `"gvisor"`), valid MTU bounds (`576..9000`, default `1400`), mandatory `route_exclude_address` rendering passing `vpncore.ValidateSingBoxConfig`, and zero-mismatch deterministic multi-chunk byte-pattern verification.
- **Negative Vectors:** Unknown `network.tun.stack` rejection, out-of-range MTU rejection (`575`, `9001`), proxy-resolver exclude overlap refusal, and exact `first_mismatch_offset` detection on injected byte corruption.
- **Execution Command:** `go test -race -count=1 ./lab/singbox-tun/pattern ./desktop/internal/vless/config ./desktop/internal/vless/singbox ./desktop/internal/vless/cli`
