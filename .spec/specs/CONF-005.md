<!-- axiloom-spec-sync: key=CONF-005 type=conformance state=accepted rev_no=1 rev_id=rev_v2h63ltmik3xtyjxpdtkjq5eie -->

> **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_v2h63ltmik3xtyjxpdtkjq5eie`)
> **Grounded On:** [SPEC-005](./SPEC-005.md)

# CONF-005: Amnezia Protocol Decoder, Gateway API v2 Envelope, SecretStore Custody, and Userspace AWG Proxy Conformance Suite

Governing Specification: `SPEC-005` (`TW-AMNZ-001`..`TW-AMNZ-009`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** Ordered secret-store lookup (`wave-tun` -> `tun-wave` -> legacy `multi-tun` on not-found only), `0600` exit-36 fallback file, `wave-tun auth amnezia` (`--stdin`, `--clipboard`, `--check`, `--delete`), `vpn://` Qt `qCompress` (exact + `0x000000ff` hint) & raw base64url decode, AWG v1-v3 INI parsing (`Jc..I5`, `HeaderProtectionKey`, range keepalive), Gateway API v2 RSA+AES-256-CBC round-trip & encrypted S3 failover, persistent `installation_uuid`, `amnezia/us` ISO country resolution, loopback SOCKS5 TCP+UDP `_awg-proxy`, and `wave-tun`/`tun-wave`/`vless-tun` CLI/config fallback parity.
- **Negative Vectors (100% refusal coverage):** All 10 deterministic refusal codes (`AMNEZIA_KEY_MISSING`, `AMNEZIA_KEY_EMPTY`, `AMNEZIA_KEY_PLACEHOLDER`, `AMNEZIA_KEYCHAIN_ACCESS_DENIED` proving no fallback, `AMNEZIA_KEY_INVALID` including >4 MiB zip bomb, `AMNEZIA_PROTOCOL_UNSUPPORTED`, `AMNEZIA_REGION_UNMATCHED`, `AMNEZIA_ENGINE_UNAVAILABLE`, `AMNEZIA_GATEWAY_UNIMPLEMENTED`, `AMNEZIA_GATEWAY_ERROR`), non-loopback SOCKS bind refusal, and secret-redaction checks.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/vless/amnezia ./desktop/internal/vless/awg ./desktop/internal/vless/cli`
