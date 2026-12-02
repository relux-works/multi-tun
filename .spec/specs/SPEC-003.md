<!-- axiloom-spec-sync: key=SPEC-003 type=spec state=accepted rev_no=2 rev_id=rev_yw5nmlcqnl5tth4wvxglo2p3yy -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_yw5nmlcqnl5tth4wvxglo2p3yy`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-003](./CONF-003.md)

# SPEC-003: Composed Split-Horizon Routing, Loop-Free DNS, PAC, and SSH Transport Boundaries

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's split-horizon networking architecture when composing an egress TUN (`sing-box` over VLESS, Xray sidecar, or AmneziaWG sidecar) with an optional corporate split-include overlay (`OpenConnect`), regional direct bypasses, loopback PAC proxy rewriting, and managed SSH SOCKS transport (`ssh-proxy`). It guarantees loop-free DNS resolution, geo-consistent egress, zero self-capture, and preserved operator management routes.

**Scope:**
- Three-plane split-horizon DNS (`dns-overlay`, `dns-direct`, `dns-proxy`) and the loop-free direct-DNS contract (`type: "local"` unconditionally refused).
- Kernel `tun.route_exclude_address` + userspace `process_name` / `upstream-direct` anti-loop invariants.
- Overlay `OpenConnect` scoped resolver handoff (`/etc/resolver/<domain>` marker `# Added by openconnect-tun DNS shim`), `scutil` handoff without search-domain contamination, and loopback PAC rewrite proxy (`127.0.0.1`).
- Managed `ssh-proxy` HTTP-to-SOCKS5 loopback bridge (`127.0.0.1:8080` default) and preflight requirements for any future OpenSSH `-w` layer-3 tunnel.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **Corporate Identity Provider & Browser Auth Host (`IdentityProviderPort`, out of scope):** External SAML/OIDC identity servers and OS WebView/browser engines used during overlay login (`vpn-auth`) are external contracts; IdP policy and credential issuance are out of scope.
- **Desktop Content Filter / Local Proxy (`ContentFilterPort`, out of scope):** Third-party local DNS/firewall/flow-divert extensions (e.g., `NEFlowDivert` content filters) are out of scope; WaveTun only inspects coexistence health read-only (`SPEC-006`) and applies non-disruptive local DNS self-heal when wedged.
- **Remote SSH Gateway Administration (`RemoteHostOpsPort`, out of scope):** Mutating remote `sshd_config`, remote NAT, or remote firewall rules requires separate out-of-band host authorization and is out of scope.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-NET-001 (decided):** Every carrier endpoint (VLESS/Xray server IP, AmneziaWG peer IP, OpenConnect gateway IP, SSH bastion IP) MUST remain routable outside the egress TUN. Literal IPv4/IPv6 upstream endpoints MUST be inserted into `tun.route_exclude_address` (`/32` or `/128`) and an `upstream-direct` rule set; startup MUST refuse if the upstream carrier route already traverses another VPN interface (`utun*`, `tun*`, `ppp*`, `ipsec*`) or is unknown.
- **TW-NET-002 (decided):** `dns.direct_resolver` MUST enforce the Loop-Free Direct-DNS Contract: `type` MUST be `"udp"` or `"tcp"` (`"local"` MUST fail closed in both config validation and `singbox.RenderWithOptions`), `address` MUST be a valid non-loopback, non-unspecified, non-multicast IP literal (default `77.88.8.8:53`), `detour` MUST be `"direct"`, `direct` outbound MUST set `domain_resolver: "dns-direct"`, and `route_exclude_cidr` (default `<address>/32` or `/128`, prefix length `> 0`) MUST contain `address` and be added to `tun.route_exclude_address`. Neither `dns.direct_resolver.route_exclude_cidr`, `network.tun.route_exclude_address`, nor `routing.routes` MAY contain `dns.proxy_resolver.address` (default `1.1.1.1`).
- **TW-NET-003 (decided):** DNS rule precedence in `sing-box` MUST evaluate in strict deterministic order: (1) `proxy-exceptions` -> `dns-proxy`; (2) `overlay.bypass_domains` (e.g., corporate gateway/IdP login portals) -> `dns-direct`; (3) `overlay.domains` -> `dns-overlay` (bound to overlay interface `utunM`); (4) DSL `action: direct` & regional `bypass_suffixes` -> `dns-direct`; (5) fallback -> `dns-proxy`. Corporate split domains MUST NOT be copied into global system search suffixes.
- **TW-NET-004 (decided):** Startup readiness MUST verify bounded DNS convergence and overlay probe-host route warmup (deriving default probe hosts generically from configured `vpn_domains`, never hardcoding external employer domains); a live engine PID alone MUST NOT be reported as ready. Every route lookup retry MUST obey a bounded operation deadline.
- **TW-NET-005 (decided):** Loopback PAC rewrite proxy MUST bind loopback only (`127.0.0.1`), wrap upstream WPAD/PAC scripts via `__wave_tun_upstream_FindProxyForURL`, apply exact-host rules before domain-suffix rules, and restore original macOS network service auto-proxy settings on disconnect.
- **TW-NET-006 (decided):** Managed SSH transport (`ssh-proxy`) MUST bind loopback HTTP only (`127.0.0.1:<port>`, default `8080`) over an owned `ssh -D` SOCKS5 channel with strict absolute-form HTTP/CONNECT parsing and no remote `sshd` mutation. Any future OpenSSH `-w` tunnel MUST preflight `PermitTunnel=point-to-point`, `AllowTcpForwarding`, tun device permissions, and NAT before claiming readiness.
- **TW-NET-007 (open):** Dedicated kernel/Mach network-policy drivers (beyond `scutil`/`networksetup` + scoped `/etc/resolver/*`) remain out of scope pending a separately accepted RFC and secondary-host verification.

## 3. State Machine, Verdicts & Data Model

### Composed Activation & Reconciliation FSM
- **Order-Independent Dual-Tunnel FSM:** `observe_baseline -> preflight_tools_and_routes -> render_fragments -> apply_owned_resolvers_and_routes -> verify_dns_and_probe_convergence -> active` (sibling start/stop triggers `reconcile_overlay_fragments -> atomic_hot_reload -> verify_convergence`; disconnect executes `restore_owned_pac_dns_routes -> closed`).

### Three-Valued Verdict Semantics
- **Admit:** Upstream carrier path exits physical NIC (not another VPN TUN), `dns.direct_resolver` satisfies the loop-free contract, required binaries (`openconnect`, `vpn-auth`, `vpn-slice`, `sing-box`) pass preflight, and post-start DNS/probe convergence succeeds within deadline.
- **Refuse:** Self-capture carrier route (`utun*`/`tun*`/`ppp*`/`ipsec*`), `dns.direct_resolver.type == "local"`, loopback/invalid resolver IP, `dns.proxy_resolver.address` covered by any exclude CIDR, broken/missing `vpn-auth` symlink, or stale baseline; zero network mutation occurs.
- **Close:** Restores ONLY session-owned `/etc/resolver/<domain>` files (verified by first-line `# Added by openconnect-tun DNS shim` marker), original per-service PAC URLs, and owned `scutil` / `networksetup` DNS settings without disrupting healthy sibling tunnels.

### Data Model
- **OverlayDNS Fragment:** `{Domains []string, BypassDomains []string, Nameservers []string, RouteExcludes []string, Interface string}`.
- **DNSConfig (closed schema):**
  - `direct_resolver`: `{type: "udp"|"tcp", address: "<IP>", port: 1..65535, route_exclude_cidr: "<CIDR>"}` (defaults: `udp`, `77.88.8.8`, `53`, `77.88.8.8/32`).
  - `proxy_resolver`: `{type: ""|"tls"|"tcp"|"udp", address: "<IP>", port: 1..65535, server_name: "<SNI>"}` (defaults: `tls`, `1.1.1.1`, `853`, `cloudflare-dns.com`; AmneziaWG auto-mode uses in-tunnel `tcp:53` remapping `1.1.1.1`/`8.8.8.8` -> `8.8.4.4`).
  - `strategy`: `"prefer_ipv4" | "ipv4_only" | "ipv6_only" | "prefer_ipv6"`; `flush_webkit_networking`: `bool` (default `false`).
- **PACRewriteRule:** `{host?: "<exact-host>", domain_suffix?: "<suffix>", return: "<DIRECT|PROXY host:port; ...>"}` (reject unknown fields; reject control chars / JS injection).

## 4. Wire / CLI / Config / Registry Contract

- **OpenConnect Self-Contained Tool Resolution Precedence:** `WAVE_TUN_VPN_AUTH_BIN` / `OPENCONNECT_TUN_VPN_AUTH_BIN` (fail closed if broken) -> `$PATH` -> sibling of `os.Executable()` & symlink-resolved executable -> `~/.local/bin` -> `/opt/homebrew/bin` -> `/usr/local/bin`. Dangling symlinks MUST emit an explicit diagnostic naming the broken target.
- **CLI Surface:** `wave-tun start [overlay] [egress]`, `wave-tun up|down <selector>`, `wave-tun bypass add|remove <suffix...>`, `wave-tun config dns get|direct set|proxy set|strategy set|webkit-flush set`, `ssh-proxy setup|start|status|stop`.
- **Refusal Codes & Categories:** `refusal_invalid_dsl` (on `dns.direct_resolver.type == "local"`, invalid IP/CIDR, or excluded `dns.proxy_resolver.address`), plus audit categories `UPSTREAM_ROUTE_UNKNOWN`, `SELF_CAPTURE`, `DNS_NOT_CONVERGED`, `BASELINE_CHANGED`, `TOOL_MISSING_OR_BROKEN`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Infinite TUN DNS recursion loop (`dns-direct` -> macOS system resolver -> `hijack-dns`); geo-mismatched DNS leaking regional queries through proxy or foreign queries through ISP; recursive self-capture when egress TUN starts atop another VPN; corporate split-DNS leaking into global search suffixes; PAC script injection via untrusted rule strings; orphaned `/etc/resolver/*` files breaking connectivity after crash; `NEFlowDivert` teardown wedging `mDNSResponder` UDP queriers (`EAGAIN`).
- **Invariants:** `ValidateDirectDNSContract()` runs both during config validation and defensively inside `singbox.RenderWithOptions()`. Resolver cleanup MUST verify the WaveTun shim marker line and MUST NEVER delete foreign resolvers (e.g., Tailscale). PAC proxy and `ssh-proxy` MUST bind loopback only (`127.0.0.1`). Optional `dns.flush_webkit_networking` is best-effort and non-disruptive.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-003` (`desktop/internal/anyconnect/openconnect/*_test.go`, `desktop/internal/vless/singbox/render_test.go`, `desktop/internal/vless/singbox/render_dns_tun_test.go`, `desktop/internal/vless/session/*_test.go`, `desktop/internal/sshproxy/*/*_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`).
- **Positive Vectors:** 4-way matrix (`overlay=true|false` × `bypass=true|false`) across `sing-box` + `xray` + `amnezia-awg` backends verifying loop-free `dns-direct`, exact 5-rule DNS precedence, overlay bypass ahead of overlay domain, PAC rewrite ordering (`exact host` before `dnsDomainIs`), generic `ProbeHosts` derivation, `vpn-auth` sibling/fallback resolution, and `ssh-proxy` HTTP CONNECT/GET over loopback SOCKS5.
- **Negative Vectors:** `dns.direct_resolver.type == "local"` refused, loopback/multicast resolver IP refused, `route_exclude_address` containing `dns.proxy_resolver.address` refused, self-capture `utun` carrier route refused, dangling `vpn-auth` symlink fail-fast refusal before hostscan, foreign `/etc/resolver/*` preserved during cleanup, and PAC injection refusal.
- **Gates:** `go vet ./...`, `go test -race -count=1 ./...` on `work-mac`, `axiloom validate --strict` (`0/0`), plus `work-mac` dual-order live probes (corporate intranet via overlay, regional direct bypass, egress country identity) per `AXIOM-001`.
