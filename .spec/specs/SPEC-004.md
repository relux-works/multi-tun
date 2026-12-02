<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=2 rev_id=rev_dldgnqnnx4gygptblvk5nt57qu -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_dldgnqnnx4gygptblvk5nt57qu`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-004](./CONF-004.md)

# SPEC-004: Workspace Custody, Clean-Room Recovery, and Knowledge Governance

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's repository hygiene, worktree custody, clean-room binary installation, public-by-default contour isolation, and `.spec/` knowledge synchronization contract. It ensures an independent engineer or automated agent can audit workspaces, install standalone binaries, and synchronize published specifications without data loss, secret leakage, or dangling checkout symlinks.

**Scope:**
- Pre-cleanup worktree inventory, Git recovery bundles/refs, dirty-patch preservation outside Git, and safe removal of obsolete legacy directories.
- Self-contained standalone binary installation in `~/.local/bin` (zero repo-tree symlinks for executables; only intra-directory relative compatibility aliases) and relocated SwiftPM cache recovery in `scripts/setup.sh`.
- Public-by-default sanitization across code, tests, docs, commits, skills (`agents/skills/vpn-config`), and published knowledge specs.
- Uniform root `Makefile` facade (`make spec-sync` -> `axiloom spec sync --commit`) and generated `.spec/` read-only snapshot hygiene.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **Knowledge Ledger Server (`LedgerPort`, out of scope):** Remote/local graph storage, RBAC, and epistemic proposal APIs (e.g., Axiloom server) are external services accessed exclusively via documented CLI/HTTP contracts.
- **Version Control Hosting & Signature Verification (`VCSHostPort`, out of scope):** Upstream Git hosting and SSH signature verification (e.g., GitHub) are external services; WaveTun enforces local `git commit -S` + `git verify-commit HEAD` before push.
- **Agent Session Supervisor (`SupervisorPort`, out of scope):** Session lifecycle, worktree orchestration, and freeze/unfreeze supervision (e.g., Haligward Sanctuary) are out of scope.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-CUST-001 (decided):** Before detaching or removing any worktree or legacy checkout, auditors MUST inventory every registered worktree (`git worktree list`), its `HEAD` SHA, reachability from `main`, staged/unstaged diff, and untracked files.
- **TW-CUST-002 (decided):** Any unmerged `HEAD` or dirty patch MUST be archived in a verified private Git bundle (`chmod 0600`) outside the repository before removal. External symlink targets MUST NOT be traversed or deleted. Transient caches (`GOMODCACHE`, `GOCACHE`, audit dumps) MUST live under `/tmp`, never inside the repository (`.temp/`, `.ctx/`, `.task-board/`).
- **TW-CUST-003 (decided):** `scripts/setup.sh` MUST install standalone, atomically staged (`<dir>/.<name>.stage.<pid>` -> `chmod 0755` -> Darwin ad-hoc `codesign -f -s - -i <name>` -> `mv -f`) executable copies into `~/.local/bin` for `wave-tun`, `vpn-auth`, `vpn-core`, `ssh-proxy`, `dump`, and `android-release`. ONLY intra-`~/.local/bin` relative symlinks (`wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun` -> `wave-tun`; `cisco-dump` -> `dump`) MAY be symlinks; zero executables in `~/.local/bin` MAY symlink into a source checkout tree. SwiftPM builds MUST automatically clean `.build` and retry once when a relocated checkout module-cache error occurs.
- **TW-CUST-004 (decided):** Every repository file, skill asset (`agents/skills/vpn-config`), commit message, and published knowledge specification MUST obey public-by-default contour isolation: zero external employer/client names, zero personal usernames or absolute local home directory paths, zero secrets/tokens/keys, and zero obsolete legacy platform or pre-rename brand names. Synthetic examples MUST use RFC 2606 (`*.example`, `*.example.com`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) allocations.
- **TW-CUST-005 (decided):** The repository root MUST expose a `Makefile` facade containing `.PHONY: spec-sync` invoking `axiloom spec sync --commit` alongside `vet`, `test`, `test-shell`, and `build`. Any generated `.spec/` snapshot is strictly derived from published knowledge (`accepted`/`superseded`/`deprecated`/`retired`), committed strictly `--only -- .spec/`, and MUST NEVER be hand-edited or hand-merged.
- **TW-CUST-006 (decided):** Every Git commit MUST be SSH-signed (`git commit -S`, zero AI attribution) and verified (`git verify-commit HEAD`). Published knowledge nodes MUST satisfy `axiloom validate --strict` (`0` errors, `0` warnings) with zero `0 B` stubs, zero duplicate keys, and header-to-key alignment.

## 3. State Machine, Verdicts & Data Model

### Custody & Installation FSMs
- **Cleanup Custody FSM:** `inventory -> archive_private_bundle -> verify_bundle -> detach_worktrees -> scrub_legacy_paths -> validate_strict`.
- **Atomic Install FSM:** `build_binary -> stage_temp_file -> chmod_0755 -> codesign_adhoc_darwin -> atomic_rename -> verify_non_symlink`.

### Three-Valued Verdict Semantics
- **Admit:** Recovery archive verified (when dirty/unmerged), staged binaries are standalone regular files (`! -L && -f`) with valid codesign signatures, skill/spec leak checks pass (`0` hits), and `validate --strict` passes `0/0`.
- **Refuse:** Unpreserved dirty worktree state, broken/repo-pointing executable symlink, secret or non-example domain detected in skill/spec output, or unsigned commit; original bytes remain untouched.
- **Close:** Removes temporary staging files and `/tmp` scratch directories cleanly, recording final SHA-256 parity across installed binaries.

### Data Model
- **Install Artifact Manifest:** `{name, install_path, mode ("0755"), standalone (bool), codesign_id, sha256, relative_aliases ([]string)}`.
- **Workspace Recovery Record:** `{original_path, head_sha, branch, dirty_patch_sha256, bundle_path (0600, outside Git), disposition ("merged"|"archived"|"discarded")}`.

## 4. Wire / CLI / Config / Registry Contract

- **Setup CLI Contract:** `./scripts/setup.sh` (host-native full install into `${BIN_DIR:-$HOME/.local/bin}`) and cross-arch artifact build mode (`TARGET_ARCH != HOST_ARCH`, emitting `artifacts/releases/*` without mutating `~/.local/bin`).
- **Makefile Facade Contract:**
  - `make spec-sync` -> `axiloom spec sync --commit`
  - `make vet` -> `go vet ./...`
  - `make test` -> `go test -count=1 ./...`
  - `make test-race` -> `go test -race -count=1 ./...`
  - `make test-shell` -> `bash scripts/tests/setup-openconnect-linkage-test.sh && bash scripts/tests/vpn-config-skill-test.sh`
  - `make build` -> builds canonical `wave-tun` binary cleanly.
- **Refusal Categories:** `UNPRESERVED_DIRTY_STATE`, `NON_STANDALONE_BINARY_SYMLINK`, `SECRET_OR_CONTOUR_LEAK`, `UNSIGNED_COMMIT`, `SPEC_SYNC_DRIFT`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Relocating or renaming a source repo breaking `~/.local/bin/vpn-auth` or `wave-tun` symlinks mid-reboot; leaking TOTP secrets, QR payloads, or employer domains through skill scripts or exported `.spec/` files; losing detached worktree commits during cleanup; committing `.axiloom.json` or raw tokens into Git.
- **Invariants:** `.axiloom.json` MUST remain gitignored and token-free (Keychain/file auth only). `import-google-auth-qr-to-keychain.sh` MUST pass secrets solely via memory/stdin and MUST NEVER log decoded secrets or `otpauth-migration://` URIs. Cleanup MUST NEVER stop unrelated operator processes or mutate live VPN state (`TW-SAFE-001`).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-004` (`scripts/tests/setup-openconnect-linkage-test.sh`, `scripts/tests/vpn-config-skill-test.sh`), executed by `TOOL-008` (`bash scripts/tests/*.sh`).
- **Positive Vectors:** Host-native `setup.sh` installs standalone regular files (`! -L && -f`) for all 6 binaries plus relative aliases (`wave-tun-configurator`, `tun-wave`, `tun-wave-configurator`, `vless-tun` -> `wave-tun`; `cisco-dump` -> `dump`), recovers broken OpenConnect dylib linkage, supports cross-arch artifact builds without mutating `$HOME/.local/bin`, validates JSON skill templates, and decodes Google Authenticator migration URIs without secret disclosure.
- **Negative Vectors:** Detects any repo-pointing executable symlink in `$BIN_DIR`, detects any secret or `otpauth-migration://` leak in importer logs, detects forbidden non-example corporate domains in `agents/skills/vpn-config`, and fails closed on `axiloom validate --strict` drift.
- **Gates:** `make test-shell`, `git verify-commit HEAD`, `axiloom validate --strict` (`0/0`).
