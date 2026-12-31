# Current Status — `v_1.0_007` (Release `v1.0.7`)

TifaLAB Desktop Container Engine `v_1.0_007` operates as a standalone desktop application on Windows systems (including 8 GB laptops with no Docker VM), providing hash-ID namespaces, peer networks, the Container Mesh Map, Ed25519 signature verification, on-the-fly image building, OS-backed Secrets Vault, in-process Peer Proxy, declarative `stack.json` orchestration, cross-OS static binary scanning (`PE`/`ELF`/`Mach-O`), fail-closed `Tier2VMSupervisor`, and 60 automated tests.

---

## Container Mesh Map (`v_1.0_007`)

The captures below show the engine running in `Windows Native 8 GB Mode (No Hypervisor / No Docker VM)`, tracking 13 containers across 2 isolated namespaces with 11 planned peer links and 1 cross-namespace barrier.

### Trusted Ecosystem Namespace (11 containers)
- **Hub services (`HUB`):** `TifaLAB MCP Mesh Router` (`:5090`, cap `256 MB`) and `TifaLAB Orchestrator` (`:5930`, cap `768 MB`).
- **Shared services (`MCP` / `AI`):** Headless `.common` MCP host (`:5095`, cap `384 MB`), shared LLM service (`:11435`, cap `2048 MB`), and shared NN/NLP model service (`:11450`, cap `1536 MB`).
- **Client GUIs (`GUI`):** Thin GUI application containers connected to shared services without duplicating MCP server code.

![Container Mesh Map — Trusted Ecosystem Namespace](images/mesh_map_ecosystem.png)

### Default Desktop Apps Namespace (2 containers)
- Hosts **Claude Code CLI 2.1.358** (cap `1024 MB`, `controlled-http`) and **Notepad++ 8.9.9.1** (cap `512 MB`, `deny-all` profile).
- Separated from the ecosystem lane by an enforced cross-namespace barrier (`1 Cross-NS Barriers`).

![Container Mesh Map — Default Desktop Apps Namespace](images/mesh_map_default_apps.png)

> *Note: Local paths, the Windows taskbar, and sample GUI labels have been anonymized for public distribution. Interface layout, counters, trust badges, and RAM metrics reflect live `v_1.0_007` output.*

---

## Interface Reference

| Element | Purpose |
| --- | --- |
| **Navigation sidebar** | Switches across `Containers`, `Mesh Map`, `Images & .common`, `Universal Apps`, `Networks & Peers`, `Namespaces`, `Volumes & S3`, `MCP Mesh & Audit`, `Performance & Logs`, and `License & Settings`. |
| **`SSD` badge** | Reflects detected storage class and active buffer profile (switches automatically to sequential I/O tuning on HDDs). |
| **`Ed25519` badge** | Confirms the active public signing key used to verify image integrity prior to launch. |
| **`Host RAM` meter** | Displays live host memory consumption (`83%`–`93%` on an 8 GB host without additional VM reservation). |
| **`Live` / `Reconcile` / `Refresh`** | Toggles auto-polling, runs policy and signature drift checks, or refreshes current state. |
| **Status pills** | Counts `Online`, `Offline`, active `Flowing` links, and blocked `Cross-NS Barriers`. |
| **Namespace filter and search** | Focuses a single namespace lane or filters stations by name, role, or `:port`. |
| **Link colors** | Green: both endpoints online; Amber: one endpoint offline; Blue: both endpoints offline (planned link); Red: cross-namespace barrier. |
| **Status bar** | Reports engine health, active theme (`Dark`, `Light`, `Indigo`, `Sepia`, `Emerald`), and runtime mode. |

---

## Implementation Status

### Supported
- **Desktop manager and API:** Loopback-only (`127.0.0.1`), authenticated with a per-session 256-bit token and strict Content Security Policy (CSP), with five built-in themes.
- **Container Mesh Map and Studio:** Interactive SVG topology (`engine_desktop_meshmap.js`), container creation workflows (`engine_desktop_studio.js`), station inspection, zoom, search, and filters.
- **Namespaces with hash IDs:** Dedicated directories, independent Vault and SQLite database, RAM quotas, mutable display labels, JSONL audit logs, and a confirmation-gated one-way SHA-256 bridge (`quarantine_imports/` for returning files).
- **Networks and peer links:** Named intra-namespace networks, explicit `source -> target` port links, default cross-namespace denial, and generated Firewall commands.
- **Cryptographic trust:** Deterministic SHA-256 SBOM generation, Ed25519 signing/verification, and `policy_hash` drift checks.
- **On-the-fly image builder:** Builds signed images from local folders, executables, or HTTPS archives with pre-connect redirect validation (`_SafeRedirectHandler`), URL query stripping, archive bomb/symlink defenses, static PE inspection, and quarantine removal (`shutil.rmtree`).
- **Cross-platform sandbox adapters (`sandbox_adapters.py`):** Unified `SandboxAdapter` contract with `WindowsSandboxAdapter`, `LinuxSandboxAdapter` (`crun`/`runc` rootless OCI + Python 3 seccomp allowlist, `bubblewrap` Wayland-only, POSIX `rlimit` fallback, `nftables`, QEMU-KVM), and `MacOSSandboxAdapter` (Seatbelt `sandbox-exec` SBPL profiles with injection escaping, POSIX `rlimit` fallback, `pf` anchors, `IOPlatformUUID` binding, QEMU-HVF), plus `sandbox-plan` CLI and 3-OS GitHub CI matrix (`windows-latest`, `ubuntu-latest`, `macos-latest`).
- **Live native enforcement & canary verification (`canary-check`):** `spawn_native_isolated()` and `engine.py` `start_app()` now enforce opt-in Windows `Low-IL` (`S-1-16-4096`) via `set_dir_low_il()` + `CreateRestrictedToken` + `_WinJobObject`. Live `canary-check` verifies stripped env secrets, scratch write access, and OS write denial to host `Medium-IL` folders on Windows (and `RLIMIT_CORE=0` + stripped env on Linux/macOS CI).
- **Hardware Broker IPC client & status (`hw_broker.py`):** Added token-authenticated `GET /ipc/hw-profile`, zero-dependency `HardwareBrokerClient`, per-container `enable_hw_broker` auto-wiring in `engine.py` `start_app()`, and `hw-hook-status` reporting cooperative IPC vs. uncompiled native API-hook DLL status honestly.
- **OS-backed Secrets Vault (`secrets_vault.py`):** Per-namespace encrypted secret storage using Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`), Linux `secret-tool`, macOS `security` Keychain, or `0o600` AES-256-GCM local fallback, with scoped container leases, TTL expiry, revocation, `redact_secrets()`, and `secrets-put`/`secrets-list`/`secrets-revoke` CLI subcommands (`--value-stdin` / `--value-env` to avoid argv leaks).
- **In-process Peer Proxy (`peer_proxy.py`):** Loopback-only (`127.0.0.1:0`) HTTP proxy denying cross-namespace routes and non-loopback SSRF targets, verifying and stripping per-route 256-bit `X-TifaLAB-Peer-Token` headers upstream, enforcing sliding-window rate limits (`429`), invoking `wake_callback` for Sleep-to-Zero, and recording JSONL audit logs.
- **Declarative Sleep-to-Zero stacks (`stack_manager.py`):** Validates `stack.json`, rejects cross-namespace links, computes desired-vs-actual diffs, supports `eager`, `on-demand`, and `wake-on-peer` start policies with idle reaping, and exposes `stack-validate` and `stack-diff` CLI subcommands.
- **Cross-OS static binary scanner (`preflight_probe.py`):** Pure-Python static inspection of Linux `ELF` (`.ko`/`.ko.xz`/`.ko.zst` kernel modules, risky markers) and macOS `Mach-O` / `FAT` universal (`.kext` bundles, `LC_CODE_SIGNATURE`, Java `.class` disambiguation, risky markers) alongside Windows `PE`/`.sys`, escalating kernel modules and privileged daemons to `tier2-microvm-gui`.
- **Storage, backup, and licensing:** `cas-vault-v1` content-addressed store (SQLite WAL, deduplication, prefix ACLs), NTFS hardlink deduplication, encrypted `.tflbak` backups (Scrypt + AES-256-GCM), and offline Ed25519 licensing with clock-rollback detection.
- **MCP Mesh router:** Closed tool allowlist, namespace-scoped tokens (`cross_namespace_denied`), SSRF/redirect defense, confirmation gates, and audit logging.
- **Standalone packaging:** `build_portable.bat`, `in_container_build.bat`, `build.sh`, `build_portable_linux.sh`, and `build_portable_mac.sh` without private or shared base-project libraries or hardcoded paths.
- **Public-boundary enforcement:** `scripts/check_public_boundary.py`, `.githooks/pre-commit`, and CI workflow.

### Partial
- **NTFS read denial and Firewall enforcement:** `Low-IL` blocks unauthorized writes; strict NTFS `/deny` read ACLs and outbound/loopback Firewall rules require running the generated PowerShell plan once as Administrator.
- **First-party `start_app()` launch path:** `win_sandbox_launch.py` provides `Low-IL` and `AppContainer` primitives, while `engine.py` `start_app()` currently launches signed first-party apps in standard user mode.
- **Transparent Win32 API hooking (Tier 1B):** Cooperative `HardwareBrokerClient` + `BrokerIPCServer` (`GET /ipc/hw-profile`, `POST /ipc/hw-request`) and synthetic hardware profiles are live today. Transparent interception for unmodified closed-source binaries requires compiling a native Win32 hook DLL (MinHook/Detours), Linux `LD_PRELOAD`/eBPF shim, or macOS Endpoint Security extension (tracked explicitly by `hw-hook-status`).
- **Tier 2 VM lifecycle:** `tier2_vm.py` produces hardened `.wsb`, QEMU-WHPX, QEMU-KVM, and QEMU-HVF plans and adds fail-closed `Tier2VMSupervisor` (`launch`, `status`, `stop`, `list_vms`, JSONL audit, `tier2-status` CLI), refusing to fall back to Tier 1 when `can_launch_now` is `False`. Supervisor lifecycle is verified with a mock runner when no nested hypervisor is active on the host.
- **Cross-platform runtime validation:** Unified Python core, UI (`~85%–90%`), and native adapters for Windows, Linux, and macOS are implemented and wired into CI (`windows-latest`, `ubuntu-latest`, `macos-latest`). Live interactive GUI/Wayland/`bwrap`, macOS `sandbox-exec`, Linux `secret-tool`, and macOS Keychain desktop testing depends on host OS tooling.

### Planned
1. Wire `AppContainer` (`S-1-15-2-*`) and per-app stub launchers directly into `start_app()` and `remote_image_builder.py`.
2. Introduce an optional non-admin micro-agent (`tfl-agent`) wiring `PeerProxyBroker`, `SecretsVault`, and `StackManager` into live Desktop UI workflows, and consolidate `tifalab-ctl` and `tifacn` with `--connect`.
3. Add a native x86/x64 API-hook DLL for transparent Tier 1B interception (keeping `Sandboxie-Plus` external).
4. Validate live Linux (`crun`/`bubblewrap`), macOS (Seatbelt), and nested-hypervisor Tier 2 VM execution on dedicated target hardware.
5. Add standard OCI layer export, integrated CVE scanning (`trivy` / `pip-audit`), and OV/EV Authenticode signing.

---

## Release Verification (`v1.0.7`)

| Check | Result |
| --- | --- |
| Unit tests (`python -m unittest discover -s tests -v`) | Passed (60 total: 58 passed, 2 POSIX-only skipped on Windows; 3-OS CI matrix + live `canary-check` enabled) |
| Public-boundary guard (`scripts/check_public_boundary.py --tracked`) | Passed (0 violations) |
| Windows build checks (`build_portable.bat --check-only`, `in_container_build.bat --check-only`) | Passed (exit `0`) |
| POSIX build syntax (`bash -n build.sh build_portable_linux.sh build_portable_mac.sh`) | Passed (exit `0`) |
| Markdown link verification | Passed (0 broken links) |

See also: [README](../README.md) · [Documentation Index](README.md) · [Docker vs. TifaLAB Comparison](DOCKER_VS_TIFALAB_COMPARISON.md).
