# Docker vs. TifaLAB Universal Container Engine

> **Summary:** Docker is designed for Linux server workloads, databases, and cloud CI/CD. TifaLAB is designed for desktop applications, portable executables, and AI agents running on 8 GB workstations—including Windows hosts where WSL 2 and Hyper-V are disabled. For untrusted executables or `.sys` kernel drivers, both platforms require a hypervisor VM boundary (Docker VM or TifaLAB Tier 2). Current status and screenshots: [LATEST_STATUS.md](LATEST_STATUS.md).

Every claim and score in this report reflects the current public source tree (`tifalab_container_engine/`, `contracts/`, `tests/`, and `examples/`). Partial or planned mechanisms are explicitly distinguished from enforced runtime controls.

![Docker Desktop on Windows vs. TifaLAB Universal Container Engine](../diagrams/tifalab_vs_docker_backends.drawio.svg)

---

## 1. Executive Summary & Headline Expected Scores

**Short answer:** **Docker** is the mature, universal, kernel-enforced platform for **Linux cloud/server workloads and CI/CD**. **TifaLAB Desktop Container Engine** is an ultra-lightweight, permission-first **desktop app, portable EXE, and AI-agent** container engine designed to run smoothly on **8 GB laptops — even when WSL 2 and Hyper-V are turned OFF** — while escalating untrusted or `.sys`-driver binaries to an optional **Tier 2 disposable VM** (`.wsb` / QEMU-WHPX). For historical context alongside prior desktop GUI sandboxing and container tools, see [Section 8](#8-historical-context-and-market-contribution).

### Headline Weighted Expected Scores (Scale: `0.0 – 10.0`)

| Scenario / Evaluation Profile | Docker Desktop / Engine | TifaLAB `v1.0` *(Current Code)* | TifaLAB Hardened *(Roadmap Target)* | Winner & Honest Reason |
| --- | :---: | :---: | :---: | --- |
| **Profile A — Everyday Desktop Apps & AI Agents (8 GB Windows Laptop)** | **5.3 / 10** | **7.8 / 10** | **9.0 / 10** | **TifaLAB** — `~15–60 MB` RAM vs `~1.5–2.6 GB` VM, instant boot, native NTFS I/O, GUI safety, coalesced HW popup, Vaults & MCP gating |
| **Profile B — Untrusted Binaries, Malware Triage & `.sys` Kernel Drivers** | **8.4 / 10** *(9.5 VM kernel wall)* | **6.1 / 10** *(Tier 1 & Tier 2 config-only)* | **8.9 / 10** *(Managed Tier 2 VM)* | **Docker VM Today** (mature VM lifecycle). TifaLAB Tier 1 shares the host kernel and **must** escalate `.sys` drivers & malware to Tier 2 |
| **Profile C — Linux Server Stacks, OCI Ecosystem & Cloud/CI** | **9.4 / 10** | **5.2 / 10** | **7.9 / 10** *(with OCI export + `crun`)* | **Docker** decisively — universal OCI layers, BuildKit, Compose, Kubernetes CRI, multi-arch registries, 13+ yrs maturity |
| **All-26-Aspects Unweighted Mean** *(see Table 4)* | **6.7 / 10** | **7.1 / 10** | **8.8 / 10** | Exact mean of rows 1–26 below. Excluding Row #21 (Offline Licensing, 25 shared aspects): **Docker `6.9` vs. TifaLAB `v1.0` `7.0` vs. Target `8.7`** |

> **How to read "Expected Score":**
> - **`Docker Desktop / Engine`** reflects Docker Engine (`dockerd` / `containerd` / `runc`), BuildKit, Compose, Docker Desktop (WSL 2 / Hyper-V / VZ), and Docker Sandboxes (`sbx`).
> - **`TifaLAB v1.0 (Current Code)`** scores only capabilities implemented and verifiable in this repository today.
> - **`TifaLAB Hardened (Roadmap Target)`** scores the realistic target after completing: wired `AppContainer` spawning, in-process Peer Proxy, DPAPI Secrets Vault, optional native x86/x64 API-hook DLL, live Linux `crun` + macOS Seatbelt adapters, managed Tier 2 VM lifecycle, standard OCI layer export, and EV/Trusted Authenticode signing.

---

## 2. Concept Map (Docker vs. TifaLAB Equivalents)

| Concept | TifaLAB Implementation | Docker Equivalent | Key Difference |
| --- | --- | --- | --- |
| **Image** | Two formats: (1) Signed **`.tflc` bundle** (`tifalab.json` + `rootfs/` + OCI `config.json` + `sbom.spdx.json` + Ed25519 signature + shared `.common` ABI cache); (2) Signed **Universal Desktop Image** (`manifest.json` + `sbom.json` + `signature.json` + `rootfs/`) | **OCI Image** (multi-layer `tar+gzip`/`zstd` + config JSON + multi-arch index) | TifaLAB mandates Ed25519 signing and embeds desktop/GUI/HW/MCP policies by default; **not** yet directly runnable by `docker pull` |
| **Container** | **Tier 1A (`win-box`)**: Job Object + `Low-IL`/AppContainer + stub EXE + Firewall plan; **Tier 1B (`install-bubble`)**: + Fake-Admin CoW overlay + delta Registry hives (or optional external GPLv3 `Sandboxie-Plus`); **Tier 2 (`microvm-gui`)**: `.wsb` / QEMU-WHPX | Linux container (`runc`/`crun`), Windows Server container (HCS), or Docker Sandbox (`sbx`) microVM | TifaLAB is desktop-GUI & permission-first with zero VM on Tier 1; Docker isolates headless server workloads via mature kernel namespaces or VM |
| **Engine** | Daemonless CLI (`tifalab-ctl` + `tifacn`) + on-demand user-space loopback Flask/PyWebView Desktop UI (`desktop/server.py`) | Always-on privileged daemon (`dockerd` / `containerd`) + `docker` CLI + Docker Desktop UI | Zero ambient root socket and `0 MB` idle CLI RAM; trade-off is no 24/7 background supervisor without an optional micro-agent |
| **Network** | Intra-namespace named networks + explicit Peer Links (`container_studio.py`) + Defender Firewall plans + MCP Mesh token checks | Virtual bridge / overlay / `veth` + `iptables`/`nftables` + embedded DNS | TifaLAB denies cross-namespace links by default and blocks AI loopback via Firewall plans (needs Admin `.ps1` or Peer Proxy for OS-level enforcement) |
| **Volume / Storage** | Dedicated Work/Output Vaults + isolated `overlay/` + **`cas-vault-v1`** (content-addressed dedup + single-writer SQLite WAL + prefix ACLs) + encrypted `.tflbak` | Named volumes & bind mounts (`-v host:container`) | TifaLAB protects against cross-app file leaks and SQLite corruption; Docker volumes excel at raw POSIX/database speed |
| **Trust Zone** | **Namespaces** (`tifalab-eco`, `external-tools`, `ai-agents`, `untrusted-vm`) with physical folders, separate Vault/DB, hash IDs, quotas, and 1-way SHA-256 bridge | Logical prefixes (full multi-tenant isolation usually requires Kubernetes) | Stronger physical separation on a single desktop PC with `0 MB` extra VM RAM |

---

## 3. Honest Implementation Status Matrix (Verified Against Current Source)

| Capability | Status Today | Code Evidence / Remaining Gap |
| --- | :---: | --- |
| **Ed25519 manifest signing, SBOM & tamper verify** | **WORKING** | `crypto_trust.py` — deterministic SHA-256 tree hash, Ed25519 sign/verify, `policy_hash` drift check in `reconcile()` |
| **Windows Job Object (RAM, PIDs, CPU affinity/rate, kill-on-close)** | **WORKING** | `adapter.py` — `JOB_OBJECT_LIMIT_JOB_MEMORY`, `PROCESS_MEMORY`, `ACTIVE_PROCESS`, `KILL_ON_JOB_CLOSE` |
| **Local-S3 Vault (`cas-vault-v1`), SQLite WAL, ACL, Import/Export** | **WORKING** | `io_broker.py` — path validation, same-volume staging + `fsync` + atomic `os.replace()`, dedup, Tier 1/2/3 gates |
| **Encrypted Backups (`.tflbak`) & Offline Licensing** | **WORKING** | `crypto_trust.py` (Scrypt + AES-256-GCM), `backup.py` (zip-bomb/symlink guards), `licensing.py` (MachineGuid + rollback watermark) |
| **Namespaces, Peer Networks, Hardlink Dedup & Containment Probes** | **WORKING** | `namespaces.py`, `container_studio.py` (`NetworkManager`, `hardlink_dedup_container`, `run_containment_probes`), Mesh Map & Studio UI |
| **MCP Mesh Router + SSRF & Cross-NS Defense** | **WORKING** | `mcp_mesh.py` — closed tool allowlist, `cross_namespace_denied`, human confirmation gate, SSRF block, no-redirect handler, JSONL audit |
| **On-the-Fly Remote Image Builder** | **WORKING** | `remote_image_builder.py` — HTTPS + `_SafeRedirectHandler` (validates every 30x redirect *before* connecting), `_strip_url_query()` strips query tokens from *both* `source_url` and `source_final_url`, anti-zip-bomb/zip-slip/symlink, static PE scan, Ed25519 sign, and OS deletion of quarantine (`shutil.rmtree`) |
| **Static Cross-OS Binary Scanner (`PE`/`ELF`/`Mach-O`) & Dual Hypervisor Probe** | **WORKING** | `preflight_probe.py` — `pefile` Windows `PE`/`.msi`/`.sys` plus pure-Python Linux `ELF`/`.ko` and macOS `Mach-O`/FAT/`.kext` parsing (with `LC_CODE_SIGNATURE` and Java `.class` disambiguation) + dual `HypervisorPresent` & `VT-x` check |
| **Per-App Stub EXE, `AppContainer` API, `CreateDesktopW`, `Low-IL` Spawn** | **PARTIAL (Wiring)** | `win_sandbox_launch.py` primitives work live (proven with portable Notepad++ at `S-1-16-4096`). **Gaps:** `engine.py`'s `start_app()` still calls `spawn_native_isolated()` (Medium-IL same-user); `remote_image_builder.py` spawns `Low-IL` rather than `AppContainer` SID and defaults `isolated_desktop`/`block_screen_capture` to `False` |
| **Virtual `Program Files` + Registry Overlay + HW Broker Spoofing** | **PARTIAL (Cooperative)** | `vendor_bubble.py` & `hw_broker.py` work for cooperative apps (local conf, env vars, IPC broker calls). Arbitrary closed-source Win32 `CreateFileW`/`RegSetValueExW`/`GetSystemFirmwareTable`/`CreateProcessW` calls need an **x86/x64 native API-hook DLL** (or external `Sandboxie-Plus` / Tier 2 VM) |
| **Defender Firewall & NTFS `/deny` ACL Enforcement** | **PARTIAL (Plan + `.ps1`)** | `win_hardening.py` generates exact per-app & per-namespace rules (`dry_run=True` default). Applying requires one-time **Admin elevation** |
| **Local OCI Registry POC (`tifacn push`/`pull`)** | **PROTOTYPE** | `registry_poc.py` — Ed25519 publisher auth, entitlement `GET` gating (`403`), SHA-256 blob dedup. Custom flat manifest (not `tar+gzip` OCI layers), HTTP default, no chunked uploads |
| **Linux Rootless `crun` / `bubblewrap` Backend** | **IMPLEMENTED** | `sandbox_adapters.py` (`LinuxSandboxAdapter`) + `adapter.py` — rootless OCI runner (`crun`/`runc`) with expanded Python 3 seccomp allowlist, `bwrap` runner (Wayland-only, zero X11), POSIX `rlimit` + `killpg` fallback, `nftables` plan, QEMU-KVM plan, tested in CI on `ubuntu-latest` |
| **macOS Seatbelt Backend** | **IMPLEMENTED** | `sandbox_adapters.py` (`MacOSSandboxAdapter`) — SBPL `(deny default)` profile generator with injection escaping, `sandbox-exec` runner, POSIX `rlimit` + `killpg` fallback, `pf` anchor plan, `IOPlatformUUID` binding, QEMU-HVF plan, tested in CI on `macos-latest` |
| **Tier 2 MicroVM (`.wsb` / QEMU-WHPX/KVM/HVF)** | **PARTIAL (Supervisor)** | `tier2_vm.py` emits hardened plans and adds fail-closed `Tier2VMSupervisor` (state JSON, JSONL audit, `tier2-status` CLI; mock-tested without nested hypervisor) |
| **OS-Backed Secrets Vault, Peer Proxy & `stack.json`** | **WORKING** | `secrets_vault.py` (live Windows DPAPI, Linux `secret-tool`, macOS Keychain, AES-256-GCM fallback, scoped leases/TTL/revocation, `redact_secrets()`), `peer_proxy.py` (loopback-only proxy, token strip, rate limit, `wake_callback`, SSRF/cross-NS denial), `stack_manager.py` (declarative `stack.json` with Sleep-to-Zero) |

---

## 4. Complete 26-Dimension Comparison & Expected Scores (`/10`)

| # | Aspect | Docker Desktop / Engine | Score | TifaLAB `v1.0` *(Current Code)* | Score | TifaLAB Target |
| --- | --- | --- | :---: | --- | :---: | :---: |
| **1** | **Primary Design Target (Desktop Apps)** | Built for cloud/server microservices & Linux dev; desktop apps & GUIs are secondary | **4.0** | Purpose-built for desktop apps, portable EXEs, installers & AI agents | **9.0** | **9.5** |
| **2** | **Idle RAM Overhead (Windows/Mac)** | `~1.5–2.6 GB` for Linux VM + `dockerd` before app #1 *(native Linux `dockerd`: `~40–100 MB`)* | **4.0** | `0 MB` idle CLI; `~15–60 MB` Engine Desktop GUI (no VM) | **9.5** | **9.5** |
| **3** | **Cold Startup Latency** | `~10–30 s` cold VM boot *(warm Linux container: `< 1 s`)* | **5.0** | `~168 ms` measured native launch (`Low-IL` CLI); `~32 ms` cached sig check (`4.8 s` cold on 313 MB binary) | **9.0** | **9.5** |
| **4** | **Disk Footprint & Dedup** | `4–15+ GB` Desktop + VHDX + base images | **5.0** | Shared `.common` ABI cache + small `.tflc` deltas + NTFS hardlink dedup (`-313 MB` per AI container) | **8.5** | **9.0** |
| **5** | **Windows Local File I/O** | `/mnt/c` (9P bridge) is `5×–20×` slower on Git / `node_modules` / `.venv` *(fast inside `ext4` VHDX)* | **4.0** | Native NTFS directly + adaptive SSD (`1 MB`) / HDD (`8 MB` seq) buffering | **9.5** | **9.5** |
| **6** | **Battery & Background Wakeups** | Always-on VM timer interrupts & daemon polling | **4.5** | `0` background daemon when closed; configurable UI poll (`1–60 s`) | **9.0** | **9.5** |
| **7** | **Kernel Isolation (Non-VM / Tier 1)** | Battle-tested Linux namespaces, cgroups v2, `seccomp`, AppArmor/SELinux, OverlayFS | **9.5** | Job Objects + `Low-IL` (`S-1-16-4096`) write block; cross-NS read & loopback gaps until Admin `.ps1` / `AppContainer` wired; `start_app()` still Medium-IL | **5.5** | **8.0** |
| **8** | **Kernel Isolation (VM / Tier 2)** | Production Hyper-V / WSL 2 / VZ + Docker Sandboxes (`sbx`) microVMs | **9.5** | Hardened `.wsb` / QEMU-WHPX configs (net, mic, cam, clipboard, printers OFF), **no supervisor lifecycle yet** | **5.5** | **9.0** |
| **9** | **Filesystem Isolation & CoW** | Transparent kernel OverlayFS (zero app cooperation) | **9.5** | Read-only `.tflc` + scratch; Tier 1B `overlay/fs/` cooperative unless external `Sandboxie-Plus` used | **6.0** | **8.5** |
| **10** | **Windows Registry Isolation** | Windows Server Containers virtualize registry at silo/kernel level; Linux has no Registry | **8.0** | JSON delta hives (`HKLM_delta.json` / `HKCU_delta.json`); native `Reg*` hook DLL pending | **4.5** | **8.5** |
| **11** | **Desktop GUI Safety** | Headless-first; raw X11 (`/tmp/.X11-unix`) risks keylogging/screen capture; WSLg only inside WSL 2 VM | **3.0** | Web-brokered strict CSP (`allow_x11=false`), UIPI `Low-IL`, `CreateDesktopW` helper, native Win32/PyWebView UX | **8.5** | **9.5** |
| **12** | **Hardware / Mic / Cam / HWID Mediation** | Binary flags (`--device` / `--privileged`); no end-user popup or fake HWID spoofing | **2.5** | 7-category `hw_broker.py` (`250 ms` coalesced popup, deterministic fake HWIDs, `15 s` safe timeout, revoke, audit; hook DLL pending) | **7.0** | **9.0** |
| **13** | **Clipboard & Keylogger Protection** | Not modeled at runtime (X11/VNC expose clipboard broadly unless manually toggled) | **3.0** | `ClipboardBrokerGate` (isolated buffer + `10 s` expiring one-shot sanitized paste) + `IsolatedWinDesktop` API | **7.5** | **9.0** |
| **14** | **Network Egress, Loopback & SSRF** | Kernel `iptables`/`nftables`/`veth`, `--network=none`, internal bridges, embedded DNS (automatic) | **9.0** | Per-app stub + Defender Firewall `.ps1` plans (Admin required), intra-NS Peer Links, app-layer SSRF + redirect block | **6.5** | **8.5** |
| **15** | **Shared Vault & Data Safety** | Flexible bind mounts (`-v`) with zero built-in dedup, prefix ACLs, or SQLite lock guard | **6.5** | Built-in `cas-vault-v1` CAS dedup, single-writer SQLite WAL, prefix ACLs, Dedicated Work/Output Vaults, 1-way SHA-256 bridge | **9.0** | **9.5** |
| **16** | **Image Build System** | Dockerfile + BuildKit multi-stage DAG, layer cache, Buildx, secret/cache mounts, provenance | **9.8** | Local folder/EXE/URL quarantine ingester + static PE scan; no multi-stage DAG cache | **5.5** | **7.5** |
| **17** | **Image Format & Interoperability** | Universal **OCI v1.0/1.1** — runs on Docker, Podman, `containerd`, K8s, ECS, Cloud Run | **10.0** | Custom `.tflc` & flat `manifest.json` (not directly runnable by Docker/containerd) | **3.0** | **7.5** |
| **18** | **Signing, SBOM & Supply Chain** | Optional Cosign / DCT + Docker Scout CVE scanning | **8.0** | **Mandatory-by-default** Ed25519 + SHA-256 + SPDX/SBOM + static PE scan; CVE scanner (`trivy`/`pip-audit`) not yet integrated in UI | **8.0** | **9.2** |
| **19** | **Registry & Paid Entitlements** | Docker Hub / GHCR / ECR / Zot / Harbor (global CDN, chunked push, RBAC, multi-arch) | **9.5** | Local HTTP POC (`registry_poc.py`) with unique Ed25519 auth & paid license gating (`403`); lacks TLS/chunked/multi-arch | **4.0** | **7.5** |
| **20** | **Backup & Recovery** | External tools needed (`docker save`, `tar`, Velero) | **5.0** | Built-in encrypted **`.tflbak`** (Scrypt + AES-256-GCM), zip-bomb/symlink guards, N-1 rollback | **9.0** | **9.2** |
| **21** | **Offline Licensing & Anti-Tamper** | None (infrastructure only) | **0.0** *(N/A)* | Built-in Ed25519 offline license + OS `MachineGuid` + atomic clock-rollback watermark | **8.5** | **9.0** |
| **22** | **AI Agent / MCP Tool Safety** | Docker Sandboxes (`sbx`) VM isolation + MCP Toolkit/Catalog | **8.0** | Scoped Ed25519 MCP tokens, `cross_namespace_denied`, closed allowlist, SSRF/redirect block, human confirmation gate, audit | **8.5** | **9.2** |
| **23** | **Daemon Model & Scriptability** | Always-on `dockerd`: 24/7 restart, warm `~30 ms` CLI, single owner, DNS *(root socket exposure)* | **8.0** | Daemonless-direct (0 root socket, 0 idle RAM) + token-locked loopback API; split CLIs (`tifalab-ctl`/`tifacn`) & no `--connect` yet | **6.5** | **9.0** |
| **24** | **Cross-Platform Runtime** | Linux (native gold standard), Windows (WSL 2 + HCS), macOS (VZ / Rosetta 2) | **9.8** | Unified `SandboxAdapter` implemented for Windows, Linux (`crun`/`runc`/`bwrap`/`nftables`/KVM), and macOS (`sandbox-exec`/`pf`/HVF) with 3-OS CI; live GUI testing across all 3 OSes ongoing | **6.5** | **8.5** |
| **25** | **Multi-Container & Orchestration** | Docker Compose, Swarm, built-in K8s, universal K8s CRI (`containerd`) | **9.8** | Single-host `desired-state.json`, namespaces & peer links; declarative `stack.json` + Sleep-to-Zero planned | **4.0** | **7.0** |
| **26** | **Maturity & Commercial Licensing** | 13+ yrs battle-tested (Go/C/Rust), massive ecosystem; *Docker Desktop paid for orgs >250 staff or >\$10M revenue* | **8.5** | Early `v1.0` Python prototype (clean unit tests, pure-`std` Rust reference); **PolyForm Noncommercial 1.0.0** for private/noncommercial use, **written contract required for commercial/enterprise use** (GPLv3 `Sandboxie-Plus` external) | **6.0** | **8.0** |
| | **Unweighted Mean (all 26 aspects)** | | **6.7 / 10** | | **7.1 / 10** | **8.8 / 10** |

> **Why Row 21 counts cleanly:** Row 21 ("Offline Licensing & Anti-Tamper") is a desktop-vendor capability Docker deliberately leaves out of scope (`0.0`). Excluding Row 21 (25 shared infrastructure/desktop aspects), the exact unweighted mean is **Docker `6.9 / 10`** vs **TifaLAB `v1.0` `7.0 / 10`** vs **TifaLAB Target `8.7 / 10`**.

---

## 5. Scenario Breakdown (Formula-Derived From Table 4)

### Profile A — Everyday Desktop Apps, Portable EXEs & AI Agents (8 GB Windows Laptop)
Weights: Rows `#1–#6` (`30%`), `#11–#13` (`25%`), `#7,#9,#10,#14,#15,#22` (`25%`), `#18,#20,#21` (`15%`), `#16,#17,#19,#24,#25,#26` (`5%`).
- **Docker Desktop:** **`5.3 / 10`** — heavy `~1.5–2.6 GB` VM, slow `/mnt/c`, headless/X11 UX, commercial seat fee.
- **TifaLAB `v1.0`:** **`7.8 / 10`** — instant launch, `0 MB` idle CLI / `~15–60 MB` GUI, native NTFS I/O, Vault/MCP/Ed25519/HW broker, and runs when WSL 2 and Hyper-V are disabled.
- **TifaLAB Hardened Target:** **`9.0 / 10`** — once `AppContainer`, Peer Proxy, DPAPI Secrets Vault, and Hook DLL close the remaining Tier 1 gaps.

### Profile B — Untrusted Downloads, Unknown Installers & `.sys` Drivers
Weights: Kernel/VM Boundary (`#8` for Tier 2 or `#7` for Tier 1: `55%`), Network/FS Isolation (`#9,#14`: `30%`), GUI/HW/Clipboard safety (`#11–#13`: `15%`).
- **Docker VM / `sbx`:** **`8.4 / 10`** (`9.5 / 10` on the VM kernel boundary itself — production hypervisor isolation).
- **TifaLAB `v1.0` Tier 1 & Tier 2 (config-only):** **`6.1 / 10`** weighted *(Tier 1 shares the host kernel and is not sufficient for `.sys` drivers or live malware; use Tier 2 `.wsb` / QEMU-WHPX).*
- **TifaLAB Managed Tier 2 Target:** **`8.9 / 10`** once managed VM lifecycle supervision ships.

### Profile C — Linux Cloud Services, Databases, CI/CD & Kubernetes
Weights: OCI/BuildKit/Registry (`#16,#17,#19`: `40%`), Linux Kernel Isolation & Cross-Platform (`#7,#9,#14,#24`: `35%`), Daemon/Orchestration/Maturity (`#23,#25,#26`: `25%`).
- **Docker Engine:** **`9.4 / 10`** — undisputed industry standard.
- **TifaLAB `v1.0`:** **`5.2 / 10`** — not intended for cloud or Linux server workloads.
- **TifaLAB Target (with OCI export + `crun`):** **`7.9 / 10`** (still not meant to replace Kubernetes/Docker for server fleets).

---

## 6. Key Architectural Trade-Offs (Visual Guides)

- **4-Case Windows Backends (WSL 2 vs. Hyper-V vs. HCS vs. Both OFF):** [TIFALAB_VS_DOCKER_BACKENDS.md](TIFALAB_VS_DOCKER_BACKENDS.md)
- **Daemon (`dockerd`) vs. Daemonless vs. Optional Non-Admin Micro-Agent:** [Steps_Guide.md — Step 3](Steps_Guide.md#step-3--advantages-dockerd-gives-docker-over-tifalab-and-the-hybrid-sweet-spot) · [Diagram](../diagrams/steps_guide_step3_daemon_tradeoffs.drawio.svg)
- **Cross-Platform (1 Engine Core + 3 Thin OS Adapters):** [Steps_Guide.md — Step 4](Steps_Guide.md#step-4--cross-platform-reality-one-engine-app-or-three-what-about-containers) · [Diagram](../diagrams/steps_guide_step4_cross_platform.drawio.svg)
- **GUI vs. Security vs. Performance Triangle:** [Step_5_GUI_Security_Performance.md](Step_5_GUI_Security_Performance.md)
- **Desktop Orchestration vs. Server Kubernetes:** [DESKTOP_ORCHESTRATION_PLAN.md](DESKTOP_ORCHESTRATION_PLAN.md) · [Diagram](../diagrams/desktop_orchestrator_vs_k8s.drawio.svg)

---

## 7. Prioritized Public Roadmap (Closing the Real Gaps)

### Must Build Next (Highest Security & Usability ROI)
1. **Wire `AppContainer` (`S-1-15-2-*`) & `stub_exe` directly** into `TifaLabEngine.start_app()` and `remote_image_builder.py` (defaulting `isolated_desktop` / `block_screen_capture` on for untrusted profiles).
2. **Add DPAPI / OS Keyring Secrets Vault** (`secrets_vault.py`) with per-container scoped leases, TTL, log redaction, and 1-click revoke.
3. **Add optional non-admin `tfl-agent` Micro-Agent + in-process Peer Proxy** (`~10–25 MB`, auto-exits at `0 MB` idle) and unify `tifalab-ctl` + `tifacn` with `--connect`.
4. **Native x86/x64 API-hook DLL** (or clean delegation to external `Sandboxie-Plus`) so unmodified closed-source installers get transparent Tier 1B FS/Registry/HWID interception.
5. **Cross-platform OS adapters & Tier 2 VM supervisor:** live Linux `crun`/`bubblewrap` + tested `seccomp` + `wayland-relay`; macOS Seatbelt; managed `.wsb` / QEMU-WHPX lifecycle.
6. **Standard OCI layer exporter + CVE scanning** (`trivy` / `pip-audit` / `cargo audit`) + production registry integration (e.g., Zot / S3-compatible).
7. **Enterprise Authenticode signing** (OV/EV or Microsoft Trusted Signing) for launcher stubs & portable binaries to prevent heuristic AV false positives.

### Deliberately **NOT** Copying From Docker
- No mandatory `1.5–2.6 GB` Linux VM on 8 GB laptops for native desktop apps.
- No ambient root/SYSTEM control socket (`docker.sock`), no raw X11 (`/tmp/.X11-unix`), no broad default `$HOME` bind mounts.
- No optional-by-default signing — keep Ed25519 verification mandatory.
- No forced seat-fee barrier for private, personal, or noncommercial use (commercial/enterprise deployment requires a written contract under `LICENSE-COMMERCIAL.md`).

---

## 8. Historical Context and Market Contribution

### Prior Desktop GUI Isolation and Sandboxing Milestones

Desktop GUI isolation and sandboxing predate TifaLAB by more than two decades. The primary public milestones are:

| Year | Tool / Technology | Platform | Notes |
| --- | --- | --- | --- |
| **2004** | **Sandboxie** (later Sandboxie-Plus) | Windows | Released June 26, 2004; filesystem and Registry isolation for native Win32 GUI applications |
| **2011** | **macOS App Sandbox** | macOS | Introduced with Mac OS X 10.7 Lion; mandatory for Mac App Store submissions starting March 2012 |
| **2012** | **Qubes OS 1.0** | Linux / Xen | Released September 3, 2012; isolates desktop GUI applications inside separate virtual machines |
| **2014** | **Firejail** | Linux | Released April 12, 2014; namespace and seccomp sandboxing for desktop applications |
| **2015** | **Flatpak** (originally `xdg-app`) | Linux | First released September 2015; sandboxed desktop GUI container format with portal mediation |
| **2016** | **Snap** | Linux | Released January 2016; Canonical's confined packaging format for desktop and server workloads |
| **2019** | **Windows Sandbox** | Windows | Introduced early 2019; lightweight disposable Hyper-V VM for untrusted Windows GUI applications |
| **2021** | **WSLg** | Windows / WSL 2 | Previewed April 2021; X11 and Wayland GUI forwarding for Linux applications and containers |

*Server-oriented OS-level virtualization milestones followed a parallel track: FreeBSD Jails (March 2000), Solaris Zones (Solaris 10, 2004), LXC (2008), and Docker (2013).*

### What TifaLAB Adds to the Market

TifaLAB does not claim to be the first desktop GUI container or sandbox. Existing tools already solve individual parts of the problem—for example, Sandboxie-Plus focuses on Win32 filesystem/Registry sandboxing, Flatpak and Snap target Linux desktop packaging, Windows Sandbox provides disposable Windows VMs, and Docker standardizes Linux/server OCI containers.

TifaLAB's contribution is combining the following capabilities inside a single lightweight, source-available runtime aimed at everyday workstations and commercial desktop software:

| Area | Market Gap Addressed | What TifaLAB Combines |
| --- | --- | --- |
| **Zero-VM Windows desktop execution** | Docker Desktop requires WSL 2 or Hyper-V (`~1.5–2.6 GB` VM RAM) and fails when both are disabled; native Windows Containers target Server workloads. | Runs desktop GUIs, portable EXEs, and CLI tools directly on Windows (`0 MB` idle CLI / `~15–60 MB` GUI) with optional Tier 2 `.wsb` / QEMU-WHPX configs for untrusted binaries and `.sys` drivers. |
| **Multi-namespace trust zones and visual mesh** | Single-sandbox tools generally isolate individual apps without modeling grouped trust zones, shared internal storage, or explicit peer links. | Physical hash-ID namespaces (`ns-...`) with independent Vaults, SQLite databases, RAM quotas, intra-namespace peer networks, one-way SHA-256 cross-namespace bridging, and the live Container Mesh Map. |
| **Mandatory offline supply-chain trust and static triage** | Many local desktop sandboxes launch arbitrary executables without mandatory manifest signing, SBOMs, or automated remote-archive triage. | Enforces Ed25519 signature and SHA-256 SBOM verification, static PE/installer inspection prior to execution, and redirect-validated quarantine builds from HTTPS archives or local folders. |
| **Permission-first host and AI-agent mediation** | Server runtimes expose broad bind mounts, raw X11 sockets, or coarse `--device` flags without end-user approval workflows for desktop sensors or AI tool calls. | Provides a `250 ms` coalesced hardware approval broker with deterministic synthetic profiles, one-shot sanitized clipboard transfer, isolated Win32 desktop helpers, and a namespace-scoped MCP Mesh router with SSRF defenses and confirmation gates. |
| **Built-in commercial application primitives** | Infrastructure engines leave licensing, content-addressed local storage, encrypted backups, and paid-artifact gating to external tooling. | Includes `cas-vault-v1` deduplicated storage with prefix ACLs, NTFS hardlink deduplication, encrypted `.tflbak` backups (Scrypt + AES-256-GCM), offline Ed25519 licensing with clock-rollback detection, and entitlement-gated OCI registry prototyping. |
| **Clean licensing and standalone packaging** | Docker Desktop carries commercial seat licensing for larger organizations, and embedding GPLv3 sandboxing drivers restricts proprietary redistribution. | `PolyForm-Noncommercial-1.0.0` (free for private/noncommercial use) with written contracts for commercial/enterprise use, external GPLv3 `Sandboxie-Plus` decoupled via config/CLI, and standalone build scripts free of private shared libraries or hardcoded paths. |

---

*Authored by **TifaLAB / Dr. Mostafa Eltayeb** — Free for noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE); commercial/enterprise use requires a written contract ([../LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)).*
