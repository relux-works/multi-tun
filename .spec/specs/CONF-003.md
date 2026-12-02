<!-- axiloom-spec-sync: key=CONF-003 type=conformance state=accepted rev_no=1 rev_id=rev_mm324o743hsbustudgtbtiyv2i -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_mm324o743hsbustudgtbtiyv2i`)
> **Grounded On:** [SPEC-003](./SPEC-003.md)

# CONF-003: Composed Split-Horizon DNS, Loop-Free Direct Resolver, PAC Rewrite, and SSH Transport Conformance Suite

Governing Specification: `SPEC-003` (`TW-NET-001`..`TW-NET-007`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** 4-way `overlay x bypass` matrix across `sing-box`, `xray`, and `amnezia-awg` backends verifying loop-free IP-literal `dns-direct` + 5-rule DNS precedence, `overlay.bypass_domains` pinned ahead of overlay zones, generic `ProbeHosts` derivation, loopback PAC rewrite ordering (exact host before `dnsDomainIs`), marker-verified `/etc/resolver/*` cleanup preserving foreign resolvers, and `ssh-proxy` HTTP CONNECT/GET over loopback SOCKS5.
- **Negative Vectors:** Unconditional refusal of `dns.direct_resolver.type == "local"`, loopback/multicast resolver IP refusal, `route_exclude_address` covering `dns.proxy_resolver.address` refusal, recursive `utun` self-capture carrier refusal, dangling `vpn-auth` symlink fail-fast refusal, and PAC directive injection rejection.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/anyconnect/... ./desktop/internal/vless/singbox ./desktop/internal/vless/session ./desktop/internal/sshproxy/...`
