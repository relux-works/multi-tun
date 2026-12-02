<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=1 rev_id=rev_hsnrxl7kmh3qubbf4yeilmq7va -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_hsnrxl7kmh3qubbf4yeilmq7va`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

# CONF-004: Standalone Atomic Setup Install, Linkage Recovery, and Skill Zero-Disclosure Conformance Suite

Governing Specification: `SPEC-004` (`TW-CUST-001`..`TW-CUST-006`).
Executing Harness: `TOOL-008` (`make test-shell`).

## Vector Inventory
- **Positive Vectors:** Host-native `scripts/setup.sh` installs standalone non-symlink regular files (`! -L && -f`) in `$BIN_DIR` for all 6 executables (`wave-tun`, `vpn-auth`, `vpn-core`, `ssh-proxy`, `dump`, `android-release`) plus intra-directory relative compatibility symlinks (`wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun`, `cisco-dump`), recovers broken OpenConnect dylib linkage, supports cross-arch artifact builds without mutating `$HOME/.local/bin`, validates JSON skill templates, and imports Google Authenticator QR secrets via memory/stdin only.
- **Negative Vectors:** Fails if any installed executable in `$BIN_DIR` is a repo-pointing symlink, fails if importer logs disclose the decoded secret or `otpauth-migration://` URI, and fails if `agents/skills/vpn-config` contains forbidden provider or non-example corporate domains.
- **Execution Command:** `bash scripts/tests/setup-openconnect-linkage-test.sh && bash scripts/tests/vpn-config-skill-test.sh`
