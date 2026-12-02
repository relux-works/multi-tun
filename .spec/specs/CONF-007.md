<!-- axiloom-spec-sync: key=CONF-007 type=conformance state=accepted rev_no=1 rev_id=rev_7svpklijh5ehvz3jna3kmvgc7y -->

> **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_7svpklijh5ehvz3jna3kmvgc7y`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)

# CONF-007: Algebraic Predicate DSL Parser, Sing-Box Logical Compiler, Acyclic Catalog, and Configurator Surface Conformance Suite

Governing Specification: `SPEC-007` (`TW-DSL-001`..`TW-DSL-003`, `TW-CFG-001`..`TW-CFG-002`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** All 12 canonical operators + aliases, Unicode `.рф` -> `.xn--p1ai` normalization, JSON AST decode/serialize round-trip, composite `satisfiesAll`/`satisfiesAny`/`not` evaluation with `ExplainTrace`, strict `labelPrefix` boundary anchoring, lossless native `sing-box` `type:"logical"` route & Kleene 3-valued DNS compilation, acyclic `catalog` ref expansion, atomic `0600` `tx.batch` & `--dry-run` preview, and `wave-tun-configurator` parity.
- **Negative Vectors (100% refusal coverage):** All 4 deterministic refusal codes (`refusal_invalid_dsl` including depth > 16, unknown op/field, control chars, `labelPrefix` containing `.`, `dns.direct_resolver.type == "local"`; `refusal_unknown_ref`; `refusal_cycle_detected`; `refusal_unknown_tunnel`) proving 0 bytes mutated on refusal.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/vless/dsl ./desktop/internal/vless/config ./desktop/internal/vless/singbox ./desktop/internal/vless/cli ./desktop/internal/diag`
