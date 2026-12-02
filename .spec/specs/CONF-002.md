<!-- axiloom-spec-sync: key=CONF-002 type=conformance state=accepted rev_no=1 rev_id=rev_rdeagciu62teyvetxww6xn3y4e -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_rdeagciu62teyvetxww6xn3y4e`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

# CONF-002: Privileged vpn-core RPC Auth, Digest Framing, Quarantine, Maintenance Lease, and Process Identity Conformance Suite

Governing Specification: `SPEC-002` (`TW-LIFE-001`..`TW-LIFE-007`).
Executing Harness: `TOOL-007` (`go test -race -count=1 ./desktop/internal/core/... ./desktop/internal/processidentity`).

## Vector Inventory
- **Positive Vectors:** Protocol v2 `ping` capability handshake (`["proc","net","pf","bin"]`), `works.relux.vpn-core.pkg/v1` length-framed SHA-256 package digest parity, `LOCAL_PEERCRED` root-UID peer authentication, `maintenance.drain`/`renew`/`undrain` 60s persisted lease lifecycle, atomic `<HelperDir>.run` socket publish, identity-confined `<HelperDir>.uninstall-*` quarantine cleanup, pre-validated reconnect, and terminal control-char escaping.
- **Negative Vectors:** Non-root peer rejection, unknown RPC action/field refusal, invalid 48-hex handle or slot regex rejection, symlink/ACL/mode violations on helper tree or ancestors, foreign maintenance token refusal, reused PID / missing `ProcessStart` refusal, and cross-device/mismatched-inode uninstall refusal.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/core/vpncore ./desktop/internal/core/vpncorecli ./desktop/internal/core/failclosed ./desktop/internal/processidentity`
