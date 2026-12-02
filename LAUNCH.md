# `WaveTun` (`wave-tun`) — Haligward & Sanctuary Launch Runbook

- **Repository:** `https://github.com/relux-works/wave-tun` (`git@github.com:relux-works/wave-tun.git`)
- **Axiloom Project:** `WaveTun` (`wave-tun`, `proj_cekgqm644n6agzx4q63hyyd5tu`)
- **Required Haligward Profile:** `tech-lead` (`ap-role-tech-lead`)
- **Supervisor:** `haligward-sanctuary` (`~/.local/bin/haligward-sanctuary`)
- **Environment Manager:** `haligward` (`~/.local/bin/haligward`)

## CRITICAL Tunnel Testing Safety (`work-mac` ONLY)
- **NEVER start, stop, or test VPN/TUN tunnels on the primary Mac (`m1max`)!**
- All live tunnel tests MUST run over SSH on **`work-mac` (`ssh work-mac`)**.
- **BEFORE touching any tunnel on `work-mac`**, verify zero conflicting active agent sessions on `work-mac`.

## 1. Launch a Supervised Lead or Worker Session

Query locally enabled harnesses and current-generation models via `haligward runtime guide`, then launch under `haligward-sanctuary` (`--detach`, inheriting `HALIGWARD_SESSION_EXECUTION` for repeatable supervisor `WakeHooks`):

```bash
# 1. Sync managed profile environment
haligward profile sync tech-lead

# 2. Check active session contract & GoalChain
haligward-sanctuary guide
haligward-sanctuary goal status

# 3. Validate board & sync published specs
make validate
make spec-sync
```

## 2. Profile Governance Rule
- **Do NOT create ad-hoc or duplicate profiles.** Request capability or profile updates through `cto` so reusable profiles stay centralized and portable.
