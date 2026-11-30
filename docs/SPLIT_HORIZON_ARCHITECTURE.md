# Split-Horizon Dual-Tunnel & Loop-Free DNS Architecture

This document specifies the routing, split-horizon DNS, anti-bot geo-consistency, fail-closed enforcement, and declarative configuration architecture used by WaveTun (`wave-tun` / `wave-tun-configurator`, formerly `tun-wave`).

All examples use synthetic RFC 2606 domains (`*.example`), RFC 5737 TEST-NET prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 1918 / RFC 2544 local prefixes, and public DNS resolvers.

---

## 1. Problem Statement & System Invariants

Modern workstation networking frequently requires two VPN planes to coexist simultaneously on macOS without leaking traffic, breaking local/regional services, or triggering anti-bot defenses:

1. **Primary Egress Tunnel (`sing-box` TUN):** Captures general internet traffic over an encrypted proxy or WireGuard-family transport (`vless`, `xray` sidecar, or `amnezia-awg` sidecar) so global services see a consistent egress geography.
2. **Corporate Overlay Tunnel (split-include, e.g. OpenConnect):** Provides reachability to internal enterprise networks (`corp.example`, private RFC 1918 ranges) via a separate `utun` interface and internal DNS resolver.
3. **Regional Direct Bypass:** Routes regional latency-sensitive or geo-restricted destinations (such as local banking portals or domestic CDNs) directly over the physical interface (`en0`) so they see the host's native IP and matching regional DNS answers.

WaveTun enforces six non-negotiable architectural invariants:

| Invariant | Guarantee | Enforcement Point |
| --- | --- | --- |
| **Loop-Free Direct DNS** | `dns-direct` never queries the macOS system resolver (`type: "local"` is strictly refused). It always uses an explicit IP-literal UDP or TCP resolver routed via `direct` whose IP is covered by `tun.route_exclude_address` and never covers `dns.proxy_resolver.address`. | `config.validateDirectDNSAndTUN()`, `config.ValidateDirectResolver()`, `singbox.RenderWithOptions()`, `singbox.ValidateDirectDNSContract()` |
| **Geo-Consistent DNS & Egress** | Every domain routed `direct` resolves via `dns-direct`; every domain routed `proxy` resolves via `dns-proxy`; every overlay domain resolves via `dns-overlay`. No split DNS/data-plane mismatch. | Dual compiler (`dsl` -> `dns.rules` + `route.rules`), Kleene 3-valued DNS projection |
| **Fail-Closed Service Guards** | Guarded services (via `fail_closed.services` / `fail_closed.rules`) are blocked at both the macOS PF layer (when the tunnel drops) and inside `sing-box` (when an active tunnel is outside `allowed_tunnels` or a `when` guard rejects it). | `vpn-core` PF anchor watchdog + `singbox` `guard-block` reject rules |
| **Zero Kernel/TUN Feedback Loops** | Upstream proxy server IPs, direct DNS server IP, overlay DNS/CIDRs, explicit `routing.routes`, and sidecar processes (`openconnect`, `xray`, `wave-tun`/`tun-wave`/`vless-tun` AWG proxy, `routing.direct_process_names`) never re-enter the egress TUN. | Kernel `tun.route_exclude_address` + userspace `process_name` / `upstream-direct` rules |
| **Reference-Free Single Source of Truth (SSOT)** | Both `wave-tun` and `wave-tun-configurator` read and atomically mutate the same `config.json` with strict schema/DSL validation and `sing-box` render conformance before touching disk. | `config.ResolveLoadPath()`, `executeConfigMutation()` atomic pipeline |
| **Per-Tunnel Sibling-Safe Auto-Reconnect** | Each tunnel independently opts into health monitoring via `auto_reconnect: true` (profile -> server -> root -> `false`). Failed tunnels recover with bounded exponential backoff without tearing down healthy sibling tunnels and without resurrecting explicitly stopped tunnels. | `stack.Coordinator.ReconnectMember()`, `stack.Monitor`, `wave-tun watchdog` |

---

## 2. Layered Multi-Tunnel Topology

On macOS, `wave-tun` separates unprivileged configuration/rendering from privileged kernel operations (`vpn-core` daemon).

```mermaid
flowchart TB
    App["Host Applications & CLI Tools"]

    subgraph Kernel["macOS Kernel Network Stack"]
        RT["BSD Routing Table<br/>(TUN default + route_exclude_address)"]
        PF["PF Anchor Watchdog<br/>(fail-closed kill-switch table)"]
        NIC["Physical NIC (en0)<br/>ISP Gateway"]
        OvTUN["Overlay TUN (utunM)<br/>OpenConnect Split-Include"]
        EgTUN["Egress TUN (utunN)<br/>sing-box TUN Inbound"]
    end

    subgraph Userspace["WaveTun Runtime Plane"]
        SB["sing-box TUN Frontend<br/>sniff + hijack-dns + DNS/Route Rules"]
        Sidecar["Optional Loopback Sidecar<br/>127.0.0.1 SOCKS5 (xray / amnezia-awg)"]
        Helper["vpn-core Privileged Helper<br/>PF Anchor + DNS Handoff + Session Guard"]
    end

    subgraph Planes["Upstream Destinations"]
        DirectNet["Regional / Direct Internet<br/>& dns-direct (UDP/TCP IP literal)"]
        CorpNet["Corporate Intranet<br/>& dns-overlay (bind_interface utunM)"]
        ProxyNet["Remote Egress Node<br/>& dns-proxy (DoT / TCP:53)"]
    end

    App --> RT
    RT -->|"Excluded CIDRs:<br/>direct DNS IP, upstream IP,<br/>routing.routes, tun excludes"| PF
    RT -->|"Overlay CIDRs"| OvTUN
    RT -->|"Default traffic"| EgTUN

    EgTUN --> SB
    SB -->|"outbound: direct<br/>(dns-direct)"| PF
    SB -->|"outbound: direct<br/>(dns-overlay)"| OvTUN
    SB -->|"outbound: proxy<br/>(dns-proxy)"| Sidecar
    SB -->|"direct VLESS outbound"| PF
    Sidecar -->|"process_name: direct"| PF

    PF -->|"Allowed"| NIC
    PF -.->|"Blocked when tunnel down<br/>(fail-closed table)" .-> Drop["RST / No Route"]

    NIC --> DirectNet
    NIC -->|"Encrypted Tunnel Transport"| ProxyNet
    OvTUN --> CorpNet
    Helper -.->|"Manages"| PF
    Helper -.->|"Manages DNS Handoff"| EgTUN
```

### Packet & Control Plane Summary

```text
+-----------------------------------------------------------------------------+
|  Single Source of Truth: ~/.config/wave-tun/config.json (mode 0600)         |
|  Edited via `wave-tun config ...` / `wave-tun-configurator ...`             |
+------------------------------------+----------------------------------------+
                                     | compile & render
                                     v
+-----------------------------------------------------------------------------+
|  sing-box TUN Frontend (utunN, default MTU 1400)                            |
|  - Inbound: tun (auto_route=true, strict_route=true, route_exclude_address) |
|  - Protocol sniff -> hijack-dns (port 53)                                   |
|  - DNS Planes: dns-overlay | dns-direct (UDP/TCP IP) | dns-proxy (TLS/TCP)  |
|  - Route Outbounds: direct (domain_resolver: dns-direct) | proxy | reject   |
+---------------------+-----------------------------+-------------------------+
                      |                             |
        direct egress |                             | proxy detour (VLESS or
        (en0 / utunM) |                             | loopback SOCKS5 sidecar)
                      v                             v
         Direct / Overlay Networks            Remote Egress Node
```

### 2.1 PAC Coordination & Overlay SSO/IdP Bypass

When a corporate overlay VPN (such as OpenConnect in split-include mode) runs alongside WaveTun's primary egress TUN:

- **Corporate intranet subnets and DNS zones** (e.g. `10.100.0.0/16`, `corp.example.com`) are discovered from the active overlay session (`OverlayDNS.Domains`, `OverlayDNS.RouteExcludes`, `OverlayDNS.Nameservers`, `OverlayDNS.Interface`). Intranet CIDRs are excluded from `utunN` (`route_exclude_address`) so the kernel sends them straight into `utunM`, while intranet domains resolve via `dns-overlay` (bound to `utunM`).
- **PAC coordination & `overlay.bypass_domains`:** Corporate VPN gateways and external SSO/IdP login portals (e.g. `sso.corp.example.com`, `vpn-gw.corp.example.com`) often live inside the corporate parent domain (`corp.example.com`) yet must be reached over the physical ISP (`en0`) rather than inside `utunM` (otherwise authentication or PAC fetches deadlock before/during overlay renewal). Listing those endpoints in `overlay.bypass_domains` pins them ahead of `overlay.Domains` in `dns.rules` (`server: dns-direct`) and routes them via `outbound: direct`, keeping PAC/SSO authentication loop-free while intranet hosts remain on `dns-overlay`.

---

## 3. Split-Horizon DNS & The Loop-Free Direct-DNS Invariant

### 3.1 Why `type: "local"` Breaks macOS TUN Setups

When `wave-tun` starts a TUN session on macOS, `vpn-core` performs a DNS handoff via `networksetup` (with `scutil` fallback) pointing the active macOS network service's DNS server at `dns.proxy_resolver.address` (default `1.1.1.1`)—a non-excluded IP routed through the TUN so `sing-box` intercepts port 53 via `hijack-dns`.

If `sing-box`'s `dns-direct` server is configured as `"type": "local"`, it delegates resolution back to the macOS system resolver, creating an infinite recursion loop:

```text
App DNS query -> macOS system resolver (1.1.1.1) -> TUN (hijack-dns) -> sing-box dns-direct
                                                                               |
                   <--- LOOP: re-enters TUN hijack-dns <--- macOS resolver ----+
```

Additionally, when a corporate overlay tunnel (`OpenConnect`) is active, macOS's system resolver may forward queries to an internal resolver that either drops or split-horizon rewrites public regional domains, breaking `direct` outbound bootstrapping.

### 3.2 The Loop-Free & Anti-Leak Contract

WaveTun eliminates both DNS recursion loops and silent DNS handoff leaks by enforcing a strict contract on `dns.direct_resolver` and `dns.proxy_resolver` (configurable in `config.json` and via `wave-tun config dns direct|proxy set`):

1. **Explicit Transport (`udp` or `tcp`):** `dns.direct_resolver.type` defaults to `"udp"` and only permits `"udp"` or `"tcp"`. Setting `"local"` is unconditionally rejected with `refusal_invalid_dsl` (both in config validation and defensively inside `singbox.RenderWithOptions()`).
2. **IP Literal Address:** `dns.direct_resolver.address` defaults to `"77.88.8.8"` (port `53`) and MUST be a valid IPv4 or IPv6 literal—never a hostname, loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), or multicast address—so `dns-direct` requires zero bootstrap DNS. `dns.proxy_resolver.address` must likewise be a valid non-loopback/non-unspecified/non-multicast IP literal.
3. **Direct Outbound Detour:** `dns-direct` always dials through `"detour": "direct"`, and the `"direct"` outbound sets `"domain_resolver": "dns-direct"`.
4. **Mandatory Kernel TUN Exclusion:** `dns.direct_resolver.route_exclude_cidr` automatically derives `<address>/32` (for IPv4, default `77.88.8.8/32`) or `<address>/128` (for IPv6) unless an explicit broader CIDR is configured. Validation guarantees:
   - `route_exclude_cidr` is a valid CIDR with prefix length `> 0` (never `/0`), and
   - `route_exclude_cidr` contains `dns.direct_resolver.address`.
   - The renderer always inserts `directResolver.RouteExcludeCIDR` into `inbounds[tun].route_exclude_address`.
5. **Non-Excluded Proxy DNS Handoff IP:** Neither `dns.direct_resolver.route_exclude_cidr`, `network.tun.route_exclude_address`, nor `routing.routes` may contain `dns.proxy_resolver.address`. Excluding the DNS handoff IP from the TUN would let macOS system DNS queries leave directly over `en0`, silently disabling `hijack-dns` and split-horizon DNS.

Because the resolver's IP is excluded in the macOS kernel routing table, packets from `sing-box`'s `direct` outbound to `dns-direct` exit directly through `en0` and can never re-enter `utunN`.

### 3.3 Three-Plane Split-Horizon DNS

| DNS Server Tag | Purpose | Transport & Detour | Activated When |
| --- | --- | --- | --- |
| `dns-overlay` | Corporate internal zones (`corp.example`, private reverse zones) | `udp:53`, `bind_interface: <utunM>` (or `detour: direct`) | Active overlay tunnel detected (`RenderOptions.OverlayDNS`) |
| `dns-direct` | Regional bypasses, DSL `action: "direct"` rules, overlay bypass domains, and `direct` outbound hostname bootstrapping | `dns.direct_resolver.type` (`udp`/`tcp`) to IP literal `address:port`, `detour: direct` | Always rendered |
| `dns-proxy` | Default resolver for all proxied traffic, `bypass_excludes`, and guarded services | `dns.proxy_resolver`: defaults to DoT (`tls`, `1.1.1.1:853`, SNI `cloudflare-dns.com`) for VLESS/Xray; defaults to in-tunnel `tcp:53` (remapping `1.1.1.1`/`8.8.8.8` -> `8.8.4.4`) for AmneziaWG unless `dns.proxy_resolver.type` is explicitly set | Always rendered |

### 3.4 In-Tunnel Proxy DNS & Strategy Controls

- **AmneziaWG / UDP-Restricted Egress:** Some WireGuard-family egress hops intercept or blackhole external DoT (`853`) or `1.1.1.1`/`8.8.8.8` traffic inside the tunnel. When `dns.proxy_resolver.type` is left unset (`auto`), the AWG renderer automatically uses plain `tcp:53` over the encrypted SOCKS5 tunnel (`detour: "proxy"`) and defaults `dns.strategy` to `"ipv4_only"`. Operators can override both explicitly via `dns.proxy_resolver.type` (`tls` | `tcp` | `udp`), `dns.proxy_resolver.port`, and `dns.strategy` (`prefer_ipv4` | `ipv4_only` | `ipv6_only` | `prefer_ipv6`).
- **Scoped Overrides:** `dns` settings can be set globally at root `dns` and overridden per `servers.<name>.dns` or `servers.<name>.profiles.<profile>.dns`, merged hierarchically in `ProjectConfig.Effective()`.

### 3.5 Browser Networking & DNS Cache Flush on Tunnel Transitions (`dns.flush_webkit_networking`)

When a tunnel starts, switches profiles, or reconnects on macOS while Safari or WebKit apps are open, macOS's stateless XPC networking daemon (`com.apple.WebKit.Networking`) can retain wedged in-flight socket pools or stalled `CachedCSSStyleSheet` / HTTP/3 connections opened before DNS handoff completed, causing browser tabs to spin indefinitely even though `curl` and CLI tools work cleanly.

Setting `dns.flush_webkit_networking: true` (default `false`; configurable via `wave-tun config dns webkit-flush set true` or `dns.webkit_flush.set`) triggers a best-effort macOS flush immediately after `dns_handoff_apply_ok` on every tunnel start and reconnect (as well as after sibling-preserving overlay reconnects):

1. Flushes the macOS DNS cache (`dscacheutil -flushcache` and `killall -HUP mDNSResponder`, best-effort).
2. Restarts the stateless WebKit networking XPC service (`killall -9 com.apple.WebKit.Networking`), which Safari respawns transparently in `<50ms` with a clean socket pool without closing or losing any open tabs.
3. Emits `[info] webkit_networking_flush_ok` to the session log. Non-zero exit codes (for example when Safari is not running) never abort tunnel startup.

### 3.6 Per-Tunnel Auto-Reconnect & Sibling-Safe Health Supervision

Long-running dual-tunnel workstations regularly experience sleep/wake transitions, corporate gateway idle timeouts, DTLS/CSTP dead-peer disconnects, or upstream WireGuard/VLESS handshake drops. WaveTun provides opt-in, **per-tunnel** auto-reconnect controlled declaratively via `auto_reconnect: true|false` on each server (`servers.<name>.auto_reconnect`) or profile (`servers.<name>.profiles.<profile>.auto_reconnect`), with optional global tuning in `auto_reconnect_policy`.

1. **Per-Tunnel Health Signals (`stack.Monitor` + `wave-tun watchdog`):**
   - **Process & Sidecar Liveness:** Verifies the main tunnel PID (`openconnect` or `sing-box`) and every recorded sidecar PID (`xray` / `_awg-proxy`) match recorded process identity (`processidentity.Matches`); confirmed process death or PID reuse triggers immediate recovery.
   - **Interface & Loopback Reachability:** Confirms the assigned `utun` interface is present, has `FlagUp` set, and holds a non-link-local IPv4 address; for sidecar engines (`amnezia-awg`, `xray`, inspected via runtime session engine or config), verifies the loopback SOCKS5 listener responds to a short context-bounded TCP dial.
   - **Cursor-Tracked Session & Sidecar Log Inspection:** Attaches at EOF on initial startup and tracks offsets without rewinding across `logtail` ring-buffer truncations, scanning only newly appended bytes for fatal disconnect or sustained degraded signatures (OpenConnect `Session terminated by server`, `Cookie was rejected`, `CSTP Dead Peer Detection detected dead peer`, `error reading from ssl`; egress `outbound/vless: connection reset`; sidecar `awg-proxy device error`, `awg proxy failed`).
2. **Sibling Tunnel Isolation & Stale Cleanup (`stack.Coordinator.ReconnectMember`):**
   - **Stale Session Cleanup:** Before restarting a crashed or degraded target, cleans up only that target's stale session (running `restoreSystemDNSHandoff` for crashed `sing-box` so DHCP DNS restore metadata is never clobbered, and cleaning orphaned OpenConnect resolver state).
   - **Egress drop (overlay healthy):** Stops/cleans only the failed egress tunnel, reads live fragments from the healthy overlay sibling, and restarts only the egress tunnel (`dns_handoff` + optional `dns.flush_webkit_networking`). The corporate overlay tunnel stays up uninterrupted.
   - **Overlay drop (egress healthy):** Stops/cleans only the failed overlay tunnel and checks whether all resolved gateway IPs are already excluded on the surviving egress (pre-reconciling via Order B only if gateway IPs rotated or prior fragments were absent). Once the overlay reconnects, if its live fragments (`utun` interface, corporate routes, and DNS nameservers) are unchanged, the egress tunnel is **never restarted** and `dns.flush_webkit_networking` runs directly (appending with `maxLines=0` so OpenConnect's live log inode is never unlinked); only if live overlay fragments changed does the coordinator reconcile the surviving egress tunnel.
3. **Bounded Exponential Backoff, Flapping Throttle & Stability Reset:**
   - Each tunnel maintains an independent failure counter and backoff timer (`initial_backoff` default `2s`, doubling up to `max_backoff` default `60s`, with bounded ±15% jitter to prevent simultaneous thundering-herd retries after wake).
   - If a freshly reconnected tunnel drops again before completing `stable_reset_after` (default `60s`), backoff escalates immediately to throttle flapping links; backoff resets to `0` only after continuous health across `stable_reset_after`.
4. **Intentional Stop Invariant & Live Config Reload:**
   - Explicit `wave-tun down <selector>` removes only the requested tunnel from `active-stack.json` (preserving any other active or currently backing-off sibling) and stops the singleton watchdog only when zero remaining tracked tunnels have `auto_reconnect: true`. Full `wave-tun stop` stops the watchdog before stopping sessions so intentionally stopped tunnels are never resurrected.
   - Toggling `auto_reconnect` via `wave-tun config tunnel auto-reconnect set <selector> <true|false>` updates `config.json` atomically without forcing a data-plane restart (starting the watchdog if tracked tunnels now want it unless `--no-apply` is passed). The watchdog reloads `config.json` on every check tick and before every reconnect so live config edits are always honored.

---

## 4. Kernel Routing vs Userspace `sing-box` Precedence Matrix

Packet steering happens across two distinct tiers: the **OS kernel routing table** (coarse L3 prefix bypass before packets reach `sing-box`) and the **userspace `sing-box` rule engine** (fine-grained DNS, SNI/sniffed domain, process, and CIDR evaluation).

### 4.1 Tier 1: Kernel TUN Exclusion (`inbounds[tun].route_exclude_address`)

`sing-box`'s TUN inbound installs OS routes excluding the deduplicated union of five sources:

1. **Upstream Proxy Endpoints:** IP-literal host addresses of the active proxy/AWG server (`/32` or `/128`) so tunnel ciphertext never loops back into the TUN.
2. **Direct Static Routes (`routing.routes`):** Explicitly configured direct CIDR ranges.
3. **Explicit TUN Excludes (`network.tun.route_exclude_address`):** Operator-configured kernel-level exclusions (e.g. `192.0.2.0/24`, `198.51.100.0/24`; `/0` is refused).
4. **Overlay Route Excludes (`OverlayDNS.RouteExcludes`):** Corporate VPN subnets and overlay nameservers owned by the split-include overlay `utunM`.
5. **Direct DNS Exclude (`dns.direct_resolver.route_exclude_cidr`):** Always included so `dns-direct` exits directly via `en0`.

**TUN Address Collision Avoidance:** If any excluded prefix (for instance a corporate `172.16.0.0/12` route) overlaps the configured TUN IPv4 address (default `172.19.0.1/30`), `avoidExcludedTunAddresses()` automatically relocates the TUN IPv4 address to `network.tun.fallback_address` (default RFC 2544 `198.18.0.1/30`) so the TUN interface never collides with an excluded subnet.

### 4.2 Tier 2: Userspace `sing-box` Precedence Matrix

For all packets that enter the TUN (and DNS queries captured by `hijack-dns`), rules are evaluated strictly top-to-bottom—first match wins:

| Priority | Category | `dns.rules` Behavior | `route.rules` Behavior | Notes |
| --- | --- | --- | --- | --- |
| **1** | **Process Bypass** | N/A | `process_name` -> `direct` | Sidecar processes (`xray`, `wave-tun`/`tun-wave`/`vless-tun` for AWG), `openconnect` (in TUN mode), and `routing.direct_process_names` |
| **2** | **Protocol Sniff & DNS Hijack** | N/A | `action: sniff` (if enabled), `protocol: dns` -> `hijack-dns` | Extracts TLS SNI / HTTP Host before domain matching |
| **3** | **Private IP Direct** | N/A | `ip_is_private: true` -> `direct` | Keeps RFC 1918 / link-local / LAN destinations off the remote egress proxy |
| **4** | **Upstream Endpoint Direct** | N/A | `rule_set: upstream-direct` -> `direct` | Defense-in-depth userspace mirror of upstream IP `/32` |
| **5** | **Fail-Closed Guard Blocks** | `rule_set: guard-block` + DSL guard blocks -> `reject` | `rule_set: guard-block` + DSL guard blocks -> `reject` | Active when a guarded service's `allowed_tunnels` excludes the active tunnel |
| **6** | **Proxy Exceptions & Allowed Guards** | `rule_set: proxy-exceptions` + DSL guard proxy -> `dns-proxy` | `rule_set: proxy-exceptions` + DSL guard proxy -> `proxy` | Ensures `routing.bypass_exclude_suffixes` and allowed guarded services are never hijacked by broad direct suffixes |
| **7** | **Overlay Bypass & Overlay Zones** | `overlay.BypassDomains` -> `dns-direct`; `overlay.Domains` -> `dns-overlay` | `rule_set: overlay-direct` -> `direct` | Preserves corporate split-horizon resolution & direct handoff to `utunM` |
| **8** | **Composite DSL Routing Rules (`routing.rules`)** | Kleene-projected DNS rules -> `dns-direct` / `dns-proxy` / `reject` | Native `sing-box` logical/leaf rules -> `direct` / `proxy` / `reject` | Ordered list; supports `satisfiesAll`, `satisfiesAny`, `not`, `labelPrefix`, `inTunnel`, `ref`, etc. |
| **9** | **Legacy Suffix Bypasses (`routing.bypass_suffixes`)** | `rule_set: ru-direct` -> `dns-direct` | `rule_set: ru-direct` -> `direct` | 100% backward compatible with suffix lists |
| **10** | **Direct Static Routes (`routing.routes`)** | N/A | `rule_set: direct-routes` -> `direct` | Userspace mirror of CIDR direct routes |
| **11** | **Default Fallback** | `server: dns-proxy` | `route.final: proxy` | All remaining traffic exits through the encrypted egress tunnel |

---

## 5. Anti-Bot, TLS Fingerprint & Geo-Consistency Controls

### 5.1 Preventing Geo/DNS Asymmetry, 3-D Secure & Multi-TLD Banking Split-Horizon

Anti-bot WAFs, payment processors, and fraud engines correlate three signals per session:

1. **Client Egress IP ASN & Country** (observed on the TCP/QUIC connection).
2. **DNS Resolver Geo / EDNS Client Subnet** (observed when selecting CDN edge POPs).
3. **TLS Handshake & L3/L4 Transport Fingerprint** (ClientHello JA3/JA4, ALPN, TCP MSS / MTU, fragmentation).

A classic failure mode occurs during **3-D Secure (ACS / MIR) authentication and multi-TLD banking flows**: regional banks serve primary portals on domestic ccTLDs while hosting Access Control Servers (ACS), mobile-app APIs, and static asset CDNs on `.com` or `.st` domains (for example `acs.regional-bank.example` or `static.bank-cdn.com`). Naive ccTLD-only suffix lists break these flows: either DNS resolves through `dns-proxy` while TCP connects `direct` (causing cross-region CDN/cookie mismatches), or the `.com`/`.st` ACS callback exits from a foreign proxy IP and is immediately rejected by anti-fraud scoring—while bypassing all `.com` traffic globally would defeat the egress VPN.

### 5.2 Algebraic Composite Predicate DSL & Zero-Duplication Catalog

WaveTun's predicate DSL (`desktop/internal/vless/dsl`) solves this declaratively with exact parity between the Go evaluator and native `sing-box` logical rule compilation:

- **Combinators:** `satisfiesAll(...)` / `all(...)`, `satisfiesAny(...)` / `any(...)`, `not(...)`.
- **Domain/Host Predicates:** `hasSuffix` / `suffix`, `hasPrefix` / `prefix`, `labelPrefix` (matches any dot-separated hostname label starting with a prefix, compiled to `domain_regex: ["(^|\\.)(prefix1|prefix2)[^.]*"]`), `contains` / `keyword`, `equals` / `domain`, `matches` / `regex`.
- **Network/Context Predicates:** `inCIDR` / `cidr`, `inTunnel("egress-us", "egress-eu")`.
- **Shared Catalog References:** `ref("<id>")` expands reusable predicates defined in top-level `catalog` with strict acyclic DAG checking (`refusal_cycle_detected`) and missing-reference rejection (`refusal_unknown_ref`).

Example composite rule targeting multi-label regional service domains without duplicating patterns across DNS and route sections:

```json
{
  "catalog": {
    "regional_finance_brands": {
      "when": "satisfiesAny(labelPrefix(\"fin-\", \"bank-\", \"pay-\"), contains(\"regional-bank\", \"fin-static\"))",
      "description": "Reusable label and keyword matcher for regional banking assets"
    }
  },
  "routing": {
    "rules": [
      {
        "id": "regional-finance-com",
        "when": "satisfiesAll(hasSuffix(\".com\", \".example\"), ref(\"regional_finance_brands\"))",
        "action": "direct",
        "description": "Keep regional finance portals and static assets geo-consistent on direct egress + dns-direct"
      }
    ]
  }
}
```

### 5.3 Kleene 3-Valued DNS Projection

Because DNS queries only know the requested hostname (not the resolved IP address), route predicates containing `inCIDR(...)` cannot evaluate their IP branch at DNS time. WaveTun compiles `route.rules` and `dns.rules` through a **Kleene 3-valued logic** projection:

- `inTunnel(...)` is resolved statically for the active tunnel identity (`True` or `False`).
- `inCIDR(...)` evaluates to `Unknown` in the DNS projection:
  - `satisfiesAll(hasSuffix(".example"), inCIDR("203.0.113.0/24"))` projects to `Unknown` (not emitted as an overly broad DNS rule).
  - `satisfiesAny(hasSuffix(".example"), inCIDR("203.0.113.0/24"))` projects to `hasSuffix(".example")` (domain branch still holds unconditionally in DNS).
  - `not(inCIDR(...))` remains `Unknown` and is safely omitted from `dns.rules` (leaving DNS resolution to downstream rules / `dns-proxy` while `route.rules` evaluates the full IP predicate).

### 5.4 Dual-Layer Fail-Closed Kill-Switches for AI & Geo-Sensitive Services

For AI/agent and geo-restricted services (built-in catalog: `codex`, `claude`, `antigravity`, plus custom services such as `ai-service.example` restricted to `egress-us` or `egress-eu`), WaveTun combines two complementary layers:

1. **Kernel PF Anchor Layer (`vpn-core`):** Maintains a persistent PF table of resolved service IPs and configured CIDRs per non-tunnel interface (`en0`, USB Ethernet, etc.), audited every 5 seconds by a watchdog. If the egress tunnel crashes or is stopped, connections fail immediately with `connection refused` / `no route` instead of falling back to the ISP interface.
2. **Userspace `sing-box` Guard Layer:** Evaluates `fail_closed.rules` (`allowed_tunnels` and optional `when` DSL predicate) at render time:
   - If the active tunnel is **not** permitted, both `dns.rules` and `route.rules` emit high-priority `reject` rules (Priority 5).
   - If the active tunnel **is** permitted, matching domains are elevated into `proxy-exceptions` / `guard-proxy` (Priority 6) so no downstream direct rule can accidentally bypass them.

### 5.5 Domestic L3/L4 Anti-Bot (TCP MSS / MTU 1400 vs 1500) vs Foreign-CDN CAPTCHA Split

Even when a domestic origin is routed `direct` inside `sing-box`, packets that enter the userspace TUN (`utunN`, default MTU `1400`) negotiate a reduced TCP MSS (`1360` bytes) and undergo userspace TCP stack termination—whereas native macOS sockets on `en0` negotiate standard Ethernet/Wi-Fi MTU `1500` (TCP MSS `1460` bytes) and native BSD TCP window options. Strict domestic L3/L4 anti-bot proxies correlate TCP SYN/MSS options against TLS JA3/JA4 fingerprints and challenge or block clients whose TCP MSS betrays a TUN hop.

WaveTun solves the asymmetric domestic-origin + foreign-CAPTCHA split cleanly across Tier 1 and Tier 2:

1. **Native-Kernel MTU 1500 Bypass for Domestic Anti-Bot Origins:** Adding the origin's CIDR prefix to `routing.routes` (or `network.tun.route_exclude_address`) automatically injects it into `inbounds[0].route_exclude_address`. Packets bypass `utunN` completely in the macOS kernel routing table and leave `en0` with native kernel TCP MSS (`MTU 1500`), eliminating TUN-stack fingerprint mismatch.
2. **Egress-Proxy Path for Foreign-CDN CAPTCHA APIs:** Many domestic sites embed third-party CAPTCHA widgets hosted on foreign CDNs that are throttled or blocked by regional ISP DPI. Because those third-party CAPTCHA domains are not matched by domestic direct rules or `route_exclude_address`, they naturally fall through to `dns-proxy` + `outbound: proxy`, allowing the native-MTU origin page and the proxied CAPTCHA challenge to succeed together.
3. **Transport & TLS Controls:**
   - **Configurable TUN MTU (`network.tun.mtu`, default `1400`):** Prevents outer-tunnel fragmentation over WireGuard/VLESS encapsulations; validated within `576..65535`.
   - **Route Sniffing (`singbox.sniff`):** Enabled by default (`action: "sniff"`) so domain predicates match SNI/HTTP Host even when applications connect to cached IP literals.
   - **Outbound TLS Controls (`singbox.tls` & Profile uTLS):** Supports optional TLS ClientHello fragmentation, TLS record fragmentation, fallback delay, and TLS curve preferences via `singbox.tls`, combined with uTLS fingerprint selection from the subscription profile (`profile.Fingerprint`).

---

## 6. Declarative Single-Source-of-Truth Config & Agent Configurator Contract

### 6.1 Canonical Path Resolution

Both `wave-tun` and `wave-tun-configurator` (plus legacy compatibility symlinks `tun-wave`, `tun-wave-configurator`, and `vless-tun`, which dispatch into the same binary) resolve the active configuration through one deterministic chain (`config.ResolveLoadPath`):

1. Explicit `--config <path>` flag
2. `WAVE_TUN_CONFIG` environment variable (legacy fallbacks: `TUN_WAVE_CONFIG`, `VLESS_TUN_CONFIG`)
3. Default `~/.config/wave-tun/config.json` (with zero-downtime fallback to `~/.config/tun-wave/config.json`, legacy `~/.config/vless-tun/config.json`, or repo-local `configs/local.json` when present)

### 6.2 Declarative Config Schema (DNS, TUN, Routing, Catalog & Guards)

```json
{
  "dns": {
    "strategy": "prefer_ipv4",
    "flush_webkit_networking": true,
    "direct_resolver": {
      "type": "udp",
      "address": "77.88.8.8",
      "port": 53,
      "route_exclude_cidr": "77.88.8.8/32"
    },
    "proxy_resolver": {
      "type": "tls",
      "address": "1.1.1.1",
      "port": 853,
      "tls_server_name": "cloudflare-dns.com"
    }
  },
  "network": {
    "mode": "tun",
    "tun": {
      "interface_name": "utun233",
      "addresses": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      "mtu": 1400,
      "stack": "mixed",
      "fallback_address": "198.18.0.1/30",
      "route_exclude_address": ["192.0.2.0/24", "198.51.100.0/24"]
    }
  },
  "catalog": {
    "trusted_egress": {
      "tunnels": ["egress-us", "egress-eu"],
      "description": "Approved egress tunnels for geo-sensitive services"
    },
    "regional_finance": {
      "when": "satisfiesAll(hasSuffix(\".com\", \".example\"), labelPrefix(\"bank-\", \"fin-\"))"
    }
  },
  "routing": {
    "bypass_suffixes": [".example"],
    "bypass_exclude_suffixes": ["api.ai-service.example"],
    "routes": ["203.0.113.0/24"],
    "direct_process_names": ["corp-sync-agent"],
    "rules": [
      {
        "id": "regional-finance-direct",
        "when": "ref(\"regional_finance\")",
        "action": "direct",
        "description": "Route regional banking portals direct"
      }
    ]
  },
  "auto_reconnect_policy": {
    "check_interval": "5s",
    "initial_backoff": "2s",
    "max_backoff": "60s",
    "failure_threshold": 2,
    "stable_reset_after": "60s"
  },
  "servers": {
    "corp-overlay": {
      "source": { "mode": "openconnect" },
      "engine": { "type": "openconnect" },
      "openconnect": { "server_url": "https://vpn.corp.example" },
      "profiles": {
        "outside": { "auto_reconnect": true }
      }
    },
    "egress-us": {
      "source": { "mode": "amnezia" },
      "engine": { "type": "sing-box" },
      "profiles": {
        "primary": { "auto_reconnect": true }
      }
    }
  },
  "fail_closed": {
    "enabled": true,
    "rules": [
      {
        "name": "ai-service",
        "domains": ["ai-service.example"],
        "allowed_tunnels": ["egress-us", "egress-eu"]
      }
    ]
  }
}
```

### 6.3 `wave-tun config` / `wave-tun-configurator` Command Surface

| Category | CLI Commands | JSON Query / Mutate Ops |
| --- | --- | --- |
| **Discovery & Validation** | `guide [--with-status]`, `schema`, `validate [--strict]`, `preview [--json]` | `config.get`, `tunnels.list` |
| **DNS Controls** | `dns get [--json]`, `dns direct set [--address ip] [--port n] [--type udp\|tcp] [--route-exclude-cidr cidr] [--clear-route-exclude]`, `dns proxy set [--address ip] [--port n] [--type tls\|tcp\|udp\|auto] [--tls-server-name name]`, `dns strategy set <prefer_ipv4\|ipv4_only\|ipv6_only\|prefer_ipv6\|auto>`, `dns webkit-flush set <true\|false>` | Query: `dns.get`<br/>Mutate: `dns.direct.set`, `dns.proxy.set`, `dns.strategy.set`, `dns.webkit_flush.set` |
| **TUN & Process Controls** | `tun get [--json]`, `tun set [--mtu n] [--stack system\|gvisor\|mixed\|auto] [--fallback-address cidr]`, `tun exclude list\|add\|remove <cidr...>` | Query: `tun.get`<br/>Mutate: `tun.set`, `tun.exclude.add`, `tun.exclude.remove`, `routing.processes.set` |
| **Per-Tunnel Auto-Reconnect & Watchdog** | `tunnel list`, `tunnel get [selector]`, `tunnel auto-reconnect set <selector> <true\|false>`, `tunnel set <selector> --auto-reconnect <true\|false>`; runtime: `wave-tun watchdog status\|start\|stop\|run` | Query: `tunnels.list`, `tunnel.get`<br/>Mutate: `tunnels.auto_reconnect.set` |
| **DSL Rules, Catalog & Guards** | `rule list\|upsert\|delete\|eval`, `eval <host> [--ip ip] [--tunnel id]`, `catalog list\|upsert\|delete`, `guard list\|upsert\|delete` | Query: `rules.list`, `rules.eval`, `catalog.list`, `guards.list`<br/>Mutate: `rules.upsert`, `rules.delete`, `catalog.upsert`, `catalog.delete`, `guards.upsert`, `guards.delete` |
| **Atomic Batches** | `mutate '<json>'`, `batch '<json>'` (supports `--dry-run`, `--no-apply`, `--json`, `-` stdin) | `tx.batch` (arbitrary ordered array of ops applied transactionally) |

### 6.4 Six-Stage Atomic Mutation Pipeline & Refusal Codes

Every mutation through `wave-tun config` executes six ordered stages; any refusal aborts with zero bytes modified on disk:

```text
1. Acquire advisory flock (<config>.lock) unless --dry-run
2. Load raw JSON + unmarshal into isolated clone
3. Apply mutation op(s) & surgically patch ONLY dirty JSON keys
   (preserves untouched keys, explicit [] slices, and unknown extension fields)
4. Validate exact patched bytes:
   - Parse DSL + JSON AST
   - Resolve catalog refs & reject cycles
   - Enforce direct-DNS loop-free invariants, proxy-DNS non-exclusion, TUN MTU/CIDR/fallback bounds, known tunnels
   - Render synthetic sing-box configs across every server/profile/backend & verify both
     vpncore.ValidateSingBoxConfig (OS confinement) and singbox.ValidateDirectDNSContract (loop-free oracle)
5. Stop here if --dry-run; otherwise write atomically (temp file + chmod 0600 + fsync + rename)
6. Hot-apply via `wave-tun reconcile` unless `--no-apply` or control-plane-only mutation (`tunnels.auto_reconnect.set` skips data-plane restart and ensures the watchdog is running when tracked tunnels opt in)
```

Deterministic machine-readable refusal codes returned on error:

- `refusal_invalid_dsl` — Syntax error, unknown predicate/operator, forbidden `dns.direct_resolver.type: "local"`, invalid IP/CIDR/port/MTU/stack/fallback, `/0` exclude, `route_exclude_cidr` not covering `dns.direct_resolver.address`, or any exclude covering `dns.proxy_resolver.address`.
- `refusal_unknown_ref` — `ref("<id>")` references an undefined catalog entry.
- `refusal_cycle_detected` — Cyclic `catalog` references (`a -> b -> a`).
- `refusal_unknown_tunnel` — `inTunnel(...)`, `allowed_tunnels`, `tunnel.get`, or `tunnels.auto_reconnect.set` names a tunnel not configured in `servers` (or an ambiguous shorthand).

---

## 7. Third-Party Network Extension & Content-Filter Coexistence

Workstations running WaveTun frequently also run macOS Network Extension content filters (such as **AdGuard for Mac** in `Network Extension` mode) alongside Safari extensions and corporate Proxy Auto-Config (PAC) profiles. Safe coexistence requires keeping packet interception, DNS authority, and TLS termination strictly partitioned.

### 7.1 Packet Layering (`NETransparentProxyProvider` vs `utun` & PF)

On macOS, a content filter's `NETransparentProxyProvider` (`flow divert`) intercepts application sockets **above** the BSD routing table and `utun` interfaces, whereas WaveTun's `sing-box` TUN (`utunN`), corporate overlay (`utunM`), and `vpn-core` PF fail-closed anchor operate **below** socket creation:

```text
Browser / App Socket
   |
   v
NETransparentProxyProvider (e.g. AdGuard flow divert — L4/L7 socket filter)
   |  (bypassed for excluded binaries; HTTPS-filtered only for listed browser apps)
   v
macOS BSD Routing Table (utunN egress TUN | utunM corporate overlay | en0 direct)
   |
   v
sing-box TUN Frontend (sniff + hijack-dns + split-horizon DNS/route rules)
   |
   v
vpn-core PF Fail-Closed Anchor (en0 physical egress guard)
```

Because `NETransparentProxyProvider` operates on sockets and does not modify PF anchors, it can coexist cleanly with WaveTun **provided** three boundaries are respected: DNS authority, process exclusions, and proxy/filter deduplication.

### 7.2 Single DNS Authority (Why Third-Party Port-53 DNS Proxies Conflict)

When a third-party Network Extension enables system-wide DNS Protection / port-53 proxying, it intercepts DNS queries **ahead** of `sing-box` `hijack-dns` and macOS `/etc/resolver/*` supplemental resolvers:

- Blocklists can sinkhole internal corporate overlay or regional telemetry domains to `0.0.0.0` / `::` before `dns-overlay` or `dns-direct` ever sees the query.
- Split-horizon DNS consistency breaks if the third-party DNS proxy forwards queries over its own upstream resolver instead of `dns-direct` / `dns-proxy` / `dns-overlay`.

**Coexistence Rule:** Disable third-party system DNS Protection (for example AdGuard DNS Protection) so WaveTun's `sing-box` `hijack-dns` and `/etc/resolver/*` remain the sole DNS authority. Browser-level HTTPS cosmetic and scriptlet ad-blocking remains fully functional without DNS Protection.

### 7.3 Mandatory Process Exclusions

1. **Tunnel & Sidecar Binaries (Hard Requirement — Never Filter):**
   `sing-box`, `wave-tun`, `wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun`, `openconnect`, `awg-proxy`, `amnezia-awg`, `vpn-core`, `works.relux.vpn-core`, `vpn-auth`, and `xray` MUST remain excluded from third-party `FilteringProcesses`. Intercepting or MITM-terminating tunnel binaries breaks encrypted transport handshakes, triggers certificate-pinning failures, or creates feedback loops.
2. **Long-Lived AI & CLI Agent Streams (Recommended Exclusion):**
   CLI and IDE agent binaries (`claude`, `claude-code`, `codex`, `agy`, `antigravity`, `language_server`, `language_server_macos_arm`, plus any service registered in `fail_closed.services`) maintain long-lived HTTP/2 and SSE TLS streams. Keeping them outside `FilteringProcesses` guarantees zero flow-divert TLS re-encryption overhead or mid-stream resets.

### 7.4 Double-Filtering, Overlay PAC, and Client-Side Mutation Triage

- **Safari Double-Filtering:** Running `AdGuard for Mac` network HTTPS filtering simultaneously with `AdGuard for Safari` applies overlapping content-blocking rules to the same browser responses, increasing page latency and breakage risk. Disable redundant Safari content blockers when system-level HTTPS filtering is active.
- **Corporate Overlay PAC:** When macOS sets `ProxyAutoConfigEnable=1` for an overlay-scoped PAC URL, a Network Extension configured to follow system proxy settings may repeatedly fail to fetch the PAC file outside the corporate network. Configure the filter's upstream proxy to **No proxy** and let WaveTun handle routing.
- **Client-Side Mutations vs Routing Faults:** If a web application returns `HTTP 200` and traces cleanly through `wave-tun trace <host>` (matching `dns-direct` + `direct` egress) yet specific interactive widgets fail to load in Safari while succeeding in native mobile apps or when filtering is paused, check for HTML/JS `$replace` rules, `remove-cookie` scriptlets, or Stealth Mode header/cookie/URL-parameter stripping before modifying VPN routes. Also ensure any companion regional asset/CDN domains used by direct-routed portals are included in `routing.bypass_suffixes` or DSL rules so subresources remain geo-consistent.

### 7.5 Post-Toggle `mDNSResponder` / `NEFlowDivert` Socket Wedge & Non-Disruptive DNS Self-Heal

Toggling DNS Protection or full protection inside a macOS `NETransparentProxyProvider` (`NEAppProxyProvider` / `NEFlowDivert`) restarts the Network Extension asynchronously (often logging `NEAgentErrorDomain Code=1` while clearing system filtering settings). Even when WaveTun's `sing-box` process, `utunN`, sidecar transport, and `State:/Network/Global/DNS` handoff remain completely intact, an `mDNSResponder` unicast UDP querier whose query was in-flight across that extension stop can become permanently wedged in the kernel flow-divert state:

- Retries on that specific querier fill the stranded UDP socket and fail inside `mDNSResponder` with `EAGAIN` (`[35: Resource temporarily unavailable]`) before packets ever reach `utunN`.
- Because `mDNSResponder` coalesces concurrent lookups for the same `(qname, qtype)` via `DupQ`, any continuously-retried high-frequency endpoint (for example an AI/API control host `api.example.com`) attaches every new client lookup to the already-wedged querier, never reaches refcount 0, and returns `no such host` indefinitely — even while brand-new queries for other domains succeed normally over the same resolver.

WaveTun addresses both `State:/Network/Global/DNS` drift and wedged `mDNSResponder` queriers through a **two-stage watchdog self-healing pipeline** (requiring no `vpn-core` reinstall and causing zero tunnel downtime on DNS recovery):

1. **Detection (`checkEgressSystemDNSHealth`):** For active macOS TUN egress sessions with DNS handoff enabled, the watchdog periodically verifies (a) that `networksetup -getdnsservers <service>` still matches the session's `DNSHandoffServers` and (b) that one concrete primary hostname per configured `fail_closed` service resolves through system DNS within a bounded timeout.
2. **Stage 1 — Non-Disruptive DNS Self-Heal (`session.HealSystemDNSHandoff`):** When `auto_reconnect=true` and cooldown permits (default 45s):
   - **On DNS handoff drift:** Re-applies the configured `DNSHandoffServers` directly through `vpn-core`'s existing `net.dns` primitive and flushes DNS cache.
   - **On wedged `mDNSResponder` socket (no drift):** Briefly cycles the network service (or `scutil` state key) through a safe, non-excluded public IPv4 bounce resolver (skipping `DNSHandoffServers`, `network.tun.route_exclude_address`, and `dns.direct_resolver.route_exclude_cidr` so traffic still enters `utunN` and hits `sing-box` `protocol=dns -> hijack-dns` with zero LAN DHCP DNS leak), pauses briefly (~200ms), unconditionally restores `DNSHandoffServers`, and flushes macOS DNS cache. The `SCDynamicStore` change forces `configd -> mDNSResponder` to tear down the stale DNS service and conclude every wedged querier socket without restarting `sing-box`, bouncing `utunN`, or dropping TCP/SSH/overlay sessions.
3. **Stage 2 — Re-Probe, Anti-Flap Guard & Escalation:** Immediately re-probes after self-heal:
   - If resolution recovers, the tunnel stays up with zero drops (`dns_self_heal_ok`, tracked in `watchdog-state.json`).
   - If only one remote host still fails while other critical hosts resolve cleanly after a fresh DNS cycle, the watchdog logs `dns_self_heal_partial_unresolved` and keeps the healthy tunnel up rather than flapping working sessions for an external host outage.
   - If **all** probed critical hosts still fail (or DNS drift remains unhealed), the failure counts toward `failure_threshold` and escalates to sibling-safe `ReconnectMember` with bounded exponential backoff.

When the watchdog is not running, an operator can clear a wedged `mDNSResponder` querier manually via `dscacheutil -flushcache && sudo killall -HUP mDNSResponder` (or re-apply egress DNS handoff via `wave-tun up <egress>`).

### 7.6 Automated Read-Only Checks (`wave-tun doctor`)

`wave-tun doctor` (both human-readable text and `--json` under `"coexistence"`) performs a strictly read-only macOS coexistence audit inspecting `systemextensionsctl list`, `scutil --proxy`, process command names, strictly allowlisted non-secret preference keys (`FilteringEnabled`, `NetworkServiceType`, `StealthEnabled`, `StealthStripUrl`, `DnsProxyEnabled`, `DnsFilteringEnabled`, `DnsProxyActiveProtocols`, `FilteringProcessesV2` / `FilteringProcesses` / `FilteringProcessesV2Old` — never license keys, auth tokens, certificates, or browsing history), enabled DNS filter names (`sqlite3 -readonly`), active TUN DNS handoff drift (`networksetup -getdnsservers`), and bounded live DNS probes (`/etc/resolver/*` overlay domains, configured multi-label `routing.bypass_suffixes` domains, generic canary `ad.doubleclick.net`, and configured `fail_closed` critical hostnames):

| Finding Code | Severity | Condition Detected |
| --- | --- | --- |
| `adguard_tunnel_binary_filtered` | `fail` (`warn` if inactive) | An enabled AdGuard `FilteringProcesses` entry matches a WaveTun tunnel/sidecar binary (marks `doctor` unhealthy when protection is active). |
| `adguard_agent_binary_filtered` | `warn` | An enabled AdGuard `FilteringProcesses` entry matches a protected AI/CLI agent or configured `fail_closed` service binary. |
| `adguard_dns_proxy_conflict` | `warn` | AdGuard DNS Protection is actively intercepting/sinkholing port-53 queries ahead of WaveTun split-horizon DNS. |
| `adguard_safari_double_filtering` | `warn` | Both AdGuard for Mac network filtering and AdGuard for Safari extension are active simultaneously. |
| `adguard_pac_conflict` | `warn` | macOS `ProxyAutoConfigEnable=1` is active alongside the AdGuard Network Extension (PAC URL credentials/query/fragment redacted). |
| `dns_handoff_drift` | `fail` | Active TUN DNS handoff on the primary macOS network service drifted away from the session's configured `DNSHandoffServers` (marks `doctor` unhealthy). |
| `dns_resolver_wedged` | `fail` | System DNS failed for one or more critical `fail_closed` hosts while an active TUN session is up (marks `doctor` unhealthy; partial failure alongside resolving hosts signals a wedged `mDNSResponder` UDP querier). |

---

## 8. Verification Oracles & Operational Safety Boundaries

### 8.1 Automated Offline Oracles

Every change to routing, DNS, or TUN configuration is verified by four complementary offline oracles before any live tunnel is touched:

1. **Direct-DNS Loop-Free Contract Oracle (`singbox.ValidateDirectDNSContract` & `directDNSContractViolation`):** Parses rendered `sing-box` JSON and asserts that no DNS server uses `"type": "local"`, `dns-direct` appears once with exact `type`, IP-literal `server`, `server_port`, and `"detour": "direct"` matching `cfg.DirectResolver()`, `outbounds[direct].domain_resolver` targets `"dns-direct"`, all DNS server references resolve to rendered tags, and `RouteExcludeCIDR` appears exactly once in `inbounds[tun].route_exclude_address`.
2. **Differential Evaluator Parity Oracle (`dsl.Eval` vs `diag.EvaluateSingBoxConfig`):** Evaluates test hostnames/IPs through both the in-process Go DSL evaluator and the compiled `sing-box` JSON rule simulator to guarantee identical DNS server and outbound verdicts across all combinators, edge cases, and precedence tiers.
3. **OS-Confinement & Native Runtime Schema Check:** Runs `vpncore.ValidateSingBoxConfig` (OS confinement boundary checks) in-process and `sing-box check -c <rendered.json>` (full `sing-box` protocol/schema validation) against the real `sing-box` binary in integration tests.
4. **Live Dry-Run Inspection Commands:**
   - `wave-tun config validate --strict`
   - `wave-tun config preview --json`
   - `wave-tun config dns get` / `wave-tun config tun get`
   - `wave-tun config eval <host> --tunnel <id>`
   - `wave-tun trace <host>` / `wave-tun doctor`

### 8.2 Test-Host Safety Boundaries

Modifying `utun*` interfaces, kernel routes, PF anchors, or `networksetup` DNS settings on an operator's primary workstation risks severing active SSH/agent control sessions or breaking live fail-closed guarantees. Therefore:

- **Primary workstation:** Strictly read-only inspection (`config get/validate/preview/eval`, binary builds, `--no-apply` config edits only). Never start, stop, restart, or run `sing-box` TUN tests locally.
- **Isolated dedicated test host:** All `go test -race -count=1 ./...` runs (which invoke `sing-box check`) and any live TUN/PF/DNS verification run exclusively on an isolated macOS test host over SSH with no active coding-agent sessions running on that host.
