<!-- axiloom-spec-sync: key=SPEC-007 type=spec state=accepted rev_no=3 rev_id=rev_bprznqyl4upenhfn257sd7bifm -->

> **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_bprznqyl4upenhfn257sd7bifm`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)
> **Supports:** [CONF-007](./CONF-007.md)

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
