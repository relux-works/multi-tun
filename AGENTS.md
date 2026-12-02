# WaveTun (`wave-tun`) — Workspace Instructions

- **Repository:** `git@github.com:relux-works/wave-tun.git` (`https://github.com/relux-works/wave-tun`), local checkout `/Users/alexis/src/wave-tun`.
- **Axiloom Board:** `WaveTun` (`wave-tun`, `proj_cekgqm644n6agzx4q63hyyd5tu`), bound via local `.axiloom.json` (gitignored).
- **Lead Role Profile:** `tech-lead (ap-role-tech-lead)` supervised under `haligward-sanctuary` as `wave-tun-lead` (see `LAUNCH.md` for launch runbook).
- **Orientation:** Run `axiloom guide --with-status`, `axiloom validate --strict`, and `haligward-sanctuary guide` at session start.
- **Makefile Facade:** Use `make spec-sync` (`axiloom spec sync --commit`) to compile published knowledge into `.spec/`, plus `make vet`, `make test-race`, `make test-shell`, `make build`, and `make validate`.
- **Compatibility:** Canonical binary is `wave-tun` (plus `wave-tun-configurator` symlink) and canonical config is `~/.config/wave-tun/config.json` (`$WAVE_TUN_CONFIG`), with zero-downtime fallback to `~/.config/tun-wave/config.json` (`$TUN_WAVE_CONFIG`), `~/.config/vless-tun/config.json` (`$VLESS_TUN_CONFIG`), and compatibility symlinks `~/.local/bin/{tun-wave,tun-wave-configurator,vless-tun} -> wave-tun`.
- **CRITICAL SAFETY RULE:** NEVER test, restart, or mutate VPN/TUN tunnels (`utun*`, `sing-box`, `wave-tun`, `tun-wave`, `multi-tun`, `vless-tun`) on this primary Mac (`m1max`). All live tunnel tests MUST run on `work-mac` over SSH after stopping all Claude/Codex sessions on `work-mac`.
