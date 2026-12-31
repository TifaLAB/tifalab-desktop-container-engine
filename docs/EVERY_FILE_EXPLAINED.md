# Repository File Reference

> **Word document:** [TifaLAB_Every_File_Explained.docx](TifaLAB_Every_File_Explained.docx) · **Overview:** [NON_TECHNICAL_GUIDE.md](NON_TECHNICAL_GUIDE.md)

Reference listing the responsibility of each public file in the repository.

---

## 1. Root Folder (Main Entry & Project Rules)

| File | Description |
| --- | --- |
| `README.md` | The front welcome page people see on GitHub (overview, diagrams, quick start, links to all guides). |
| `LICENSE` | Official **PolyForm Noncommercial License 1.0.0** text permitting private, personal, and noncommercial use (commercial/enterprise use requires a written contract). |
| `LICENSE-COMMERCIAL.md` | Dual-licensing terms and contact path for commercial or enterprise contracts. |
| `NOTICE` | Required attribution notice naming **TifaLAB / Dr. Mostafa Eltayeb** and the `Required Notice:` line. |
| `LICENSE-NOTICE.md` | Summary of `LICENSE` and separation rules for optional GPLv3 `Sandboxie-Plus`. |
| `CONTRIBUTING.md` | Contribution workflow, test commands, public-boundary expectations, and PR standards. |
| `CODE_OF_CONDUCT.md` | Community standards and enforcement policy (adapted from Contributor Covenant v2.1). |
| `CHANGELOG.md` | Notable public release history (`v1.0.7` and prior milestones). |
| `SECURITY.md` | Threat boundaries (Tier 1 vs. Tier 2 VM) and private vulnerability reporting process. |
| `requirements.txt` | Short shopping list of the Python helper libraries the engine needs to run (`cryptography`, `psutil`, `flask`, `pefile`, `pywebview`, `pywin32`). |
| `.gitignore` | Tells Git which temporary/private files must **never** be uploaded (private keys, logs, local state, build folders). |
| `portable_entry.py` | The main starter file used when the engine is packaged into a Windows `.exe` program (handles double-click launch, icons, and CLI commands). |
| `portable_stub.cs` | Tiny native Windows launcher source (`C#`) compiled into the outer `TifaLAB_Container_Engine.exe` so it opens cleanly with no flashing black terminal. |
| `build_portable.bat` | Standalone one-click Windows builder (zero shared/private base-project library, zero hardcoded paths) producing a portable `.exe` folder + `.zip` archive. |
| `build.sh` | Standalone Linux & macOS builder (`--platform linux|macos`, `--portable`, `--venv`, `--test`, `--check-only`) producing a portable `.tar.gz` bundle. |
| `build_portable_linux.sh` | Thin POSIX wrapper delegating to `build.sh --platform linux --portable`. |
| `build_portable_mac.sh` | Thin POSIX wrapper delegating to `build.sh --platform macos --portable`. |
| `in_container_build.bat` | Standalone isolated clean-venv or Docker Windows builder preventing global Python package leakage. |
| `app-contract.json` | Declarative app identity, server modes, window defaults, icon declarations, and portable packaging metadata. |
| `version.txt` | Single source of truth for the engine build version (read dynamically by `tifalab_container_engine/__init__.py`). |
| `.githooks/pre-commit` | Optional Git hook running `scripts/check_public_boundary.py --staged` before every commit. |
| `.github/workflows/public-boundary-guard.yml` | GitHub Actions CI check blocking commits containing internal paths, private docs, lock files, or secrets. |
| `.github/workflows/tests.yml` | GitHub Actions CI running the Windows unit test suite, Windows `--check-only` builds, and POSIX syntax checks. |
| `.github/ISSUE_TEMPLATE/` | Structured YAML forms for bug reports and feature requests plus security advisory routing (`config.yml`). |
| `.github/PULL_REQUEST_TEMPLATE.md` | Pull request verification checklist covering tests, boundary guard, paths, and documentation. |
| `scripts/check_public_boundary.py` | Publish-boundary scanner guarding against accidental leaks of internal paths, shared private libraries, lock files, or credentials. |

---

## 2. `tifalab_container_engine/` (The Engine's Brain — Core Modules)

| File | Description |
| --- | --- |
| `__init__.py` | Marks this folder as an official Python package and exposes its basic metadata. |
| `__main__.py` | Lets you start the engine by typing `python -m tifalab_container_engine`. |
| `engine.py` | The **conductor** — verifies signatures, starts/stops apps, runs health checks, keeps telemetry logs, and checks if apps drifted from expected state. |
| `cli.py` | The **command-line remote control** (`init`, `preflight`, `scan-installer`, `vendor-init`, `ns-init`, `ns-list`, `ns-acl`, `ns-migrate`, `desktop`, etc.). |
| `tifacn_cli.py` | Extra CLI helper for pushing/pulling signed container packages and generating Windows hardening plans. |
| `schemas.py` | The **rule checker** that validates `tifalab.json` and `desired-state.json` before anything runs (blocks unsafe settings like X11 or `unsafe-eval`). |
| `crypto_trust.py` | The **wax seal & stamp machine** — creates Ed25519 keys, computes `SHA-256` file fingerprints, signs images, detects tampering, and encrypts backups (`AES-256-GCM`). |
| `store.py` | Manages the engine's bookshelf: installed `.tflc` bundles, shared `.common` read-only libraries, and the `desired-state.json` list. |
| `disk_profile.py` | Checks whether your computer uses a fast **SSD** or a slower spinning **HDD** and automatically adjusts buffer sizes and speed limits. |
| `scheduler.py` | The **traffic cop for RAM & CPU** — prevents heavy apps from starving an `8 GB` laptop by limiting how many run together. |
| `adapter.py` | OS launch entrypoint, Windows **Job Objects** (RAM/process cage), POSIX process-group cleanup, upgraded rootless **Linux OCI** spec builder, and `get_sandbox_adapter()` factory. |
| `sandbox_adapters.py` | Unified `SandboxAdapter` contract with **`WindowsSandboxAdapter`**, **`LinuxSandboxAdapter`** (`crun`/`runc`, `bubblewrap`, POSIX `rlimit`, `nftables`, QEMU-KVM), and **`MacOSSandboxAdapter`** (`sandbox-exec` Seatbelt, POSIX `rlimit`, `pf`, `IOPlatformUUID`, QEMU-HVF). |
| `io_broker.py` | The **warehouse keeper** — owns `cas-vault-v1` (stores each unique file once to save disk space), single-writer SQLite database, and safe single-file Import/Export gates. |
| `backup.py` | Creates encrypted **`.tflbak`** backups (including live SQLite snapshots) and guards against zip bombs and symlinks on restore. |
| `licensing.py` | Checks offline Ed25519 software license tokens and detects if someone tries turning the laptop clock backwards to cheat expiration dates. |
| `mcp_mesh.py` | The **security guard for AI tool calls** — only allows approved tools, blocks sneaky URL/internal-network attacks (`SSRF`), enforces **namespace boundaries**, and requires human confirmation for risky actions. |
| `host_shell.py` | Opens a thin native window (`PyWebView`) for apps safely, passing secret session tokens through a hidden pipe instead of visible command lines. |
| `registry_poc.py` | A mini local **app store server** (OCI-compatible) demonstrating free vs paid encrypted app downloads and delta caching. |
| `preflight_probe.py` | Static host readiness probe and cross-OS binary risk scanner inspecting Windows `PE`/`.msi`/`.sys`, Linux `ELF`/`.ko`, and macOS `Mach-O`/`FAT`/`.kext` binaries **without executing them** to detect elevation, kernel modules, signatures, and recommended isolation tiers. |
| `win_hardening.py` | Generates Windows **Firewall** and **AppContainer / NTFS `DENY`** plans for containers and namespaces (including loopback blocks for AI agents). |
| `win_sandbox_launch.py` | Contains real Windows safety tools: compiles tiny per-app **stub `.exe`** launchers (`csc.exe`), creates/deletes **AppContainer** profiles, creates isolated **Win32 Desktops**, launches apps at **`Low-IL`**, and checks running token safety levels. |
| `vendor_bubble.py` | Creates a **fake private `Program Files` + fake Registry** overlay bubble for third-party installers, makes `Sandboxie-Plus` profiles, takes snapshots, and deletes everything cleanly in 1 click. |
| `remote_image_builder.py` | Downloads apps from HTTPS links into temporary quarantine (with pre-connect redirect validation and query stripping), inspects statically, signs immutable images, deletes the temporary download, converts local `.exe` files to images, and launches GUI or CLI apps at `Low-IL`. |
| `gui_guard.py` | Protects your screen and clipboard: keeps each container's clipboard separate with a **one-shot sanitized Paste Once ticket** and builds the host-drawn colored safety badge info. |
| `hw_broker.py` | Generates **consistent fake hardware profiles**, merges bursty hardware queries into **one approval popup** (`250 ms` coalescer), logs decisions, lets you revoke permissions, and draws the real **Host Approval Popup** window. |
| `tier2_vm.py` | Writes locked-down **Windows Sandbox (`.wsb`)** and **QEMU-WHPX/KVM/HVF** virtual machine plans (network, mic, camera, clipboard, printers OFF by default) and provides fail-closed `Tier2VMSupervisor` with state tracking and JSONL audit logging. |
| `secrets_vault.py` | Per-namespace encrypted Secrets Vault using Windows DPAPI, Linux `secret-tool`, macOS Keychain, or `0o600` AES-256-GCM fallback, with scoped container leases, TTL expiry, revocation, and `redact_secrets()`. |
| `peer_proxy.py` | In-process loopback (`127.0.0.1:0`) HTTP proxy enforcing intra-namespace peer links, SSRF blocking, per-route 256-bit token authentication (stripped upstream), sliding-window rate limits, `wake_callback`, and JSONL audit logging. |
| `stack_manager.py` | Declarative `stack.json` validator, diff engine, and Sleep-to-Zero orchestrator supporting `eager`, `on-demand`, and `wake-on-peer` start policies plus idle reaping. |
| `namespaces.py` | Manages **Namespaces (Groups)**: creates `tifalab-eco`, `external-tools`, `ai-agents`, and `untrusted-vm`, gives each its own Vault/DB/audit log, enforces RAM budgets, migrates legacy folders safely, and runs the **1-way SHA-256 Cross-Namespace Bridge**. |
| `container_studio.py` | Manages **Engine Settings**, **Intra-Namespace Peer Networks** (`NetworkManager` + Firewall command builder), **NTFS Hardlink Dedup**, safe workspace push/diff, and live **`INV-01`–`INV-10` Containment Probes**. |

---

## 3. `tifalab_container_engine/desktop/` (The Visual Desktop Manager App)

| File | Description |
| --- | --- |
| `desktop/__init__.py` | Marks the desktop dashboard folder as a Python sub-package. |
| `desktop/server.py` | Token-authenticated, loopback-only (`127.0.0.1`) Flask backend serving containers, images, vaults, MCP, logs, universal apps, and namespaces. |
| `desktop/templates/index.html` | The layout skeleton of the Engine Desktop window (sidebar tabs, KPI cards, tables, modals, and theme selector). |
| `desktop/static/css/engine_desktop.css` | The colors, spacing, scrollable modals, and **5 built-in themes** (`Dark`, `Light`, `Indigo`, `Sepia`, `Emerald`). |
| `desktop/static/js/engine_desktop.js` | Makes every button, table, live refresh, toast alert, modal dialog, and theme switcher work interactively. |
| `desktop/static/js/engine_desktop_meshmap.js` | Interactive SVG Mesh Map visualizing namespaces, containers, `:port` tags, peer links, and cross-namespace barriers. |
| `desktop/static/js/engine_desktop_studio.js` | Universal App creation wizards, Network/Peer management, hardlink dedup, and live containment probe views. |
| `desktop/static/assets/icons/icons.svg` | One clean shared library of crisp vector icons used across the entire Engine Desktop UI. |

---

## 4. `contracts/` (The Rulebooks / JSON Schemas)

| File | Description |
| --- | --- |
| `tifalab.schema.json` | Official rulebook for signed first-party `.tflc` TifaLAB app manifests. |
| `tifalab.vendor-app.schema.json` | Official rulebook for third-party desktop apps (overlay, GUI shield, fake-admin, hardware policy). |
| `desired-state.schema.json` | Rulebook listing which app versions *should* be installed and running on a device. |
| `namespace.schema.json` | Rulebook defining a Namespace group (`tifalab-eco`, `external-tools`, `ai-agents`, `untrusted-vm`). |
| `virtual-hw-profile.schema.json` | Rulebook defining the consistent fake hardware identity given to apps. |
| `broker-ipc.schema.json` | Rulebook for secure permission messages sent from a container to the Host Approval Popup. |

---

## 5. `diagrams/` (Editable Visual Maps)

Each diagram ships as both `.drawio` (editable XML) and `.drawio.svg` (rendered preview).

| File Pair | What It Shows |
| --- | --- |
| `universal_desktop_isolation_architecture.drawio(.svg)` | The 5 layers protecting your laptop from any vendor desktop app or installer. |
| `hw_broker_coalescer_flow.drawio(.svg)` | How 20+ rapid hardware queries merge into **one** friendly approval popup card. |
| `namespace_isolation_architecture.drawio(.svg)` | How `tifalab-eco` apps share folders while staying walled off from Notepad++, Claude Code, and untrusted VMs. |
| `tifalab_vs_docker_backends.drawio(.svg)` | Visual 4-case comparison of Docker Desktop backends (WSL 2, Hyper-V, HCS, Both OFF) vs. TifaLAB Tier 1 & Tier 2. |
| `steps_guide_docker_vs_tifalab_specs.drawio(.svg)` | Step 1 diagram mapping official Docker Engine spec clauses to TifaLAB Engine components. |
| `steps_guide_step2_safety_performance.drawio(.svg)` | Step 2 diagram comparing safety and performance impacts of Step 1's differences. |
| `steps_guide_step3_daemon_tradeoffs.drawio(.svg)` | Step 3 diagram comparing `dockerd` vs. daemonless vs. optional non-admin Micro-Agent. |
| `steps_guide_step4_cross_platform.drawio(.svg)` | Step 4 diagram showing 1 shared Engine core + 3 thin OS Sandbox Adapters. |
| `desktop_orchestrator_vs_k8s.drawio(.svg)` | Side-by-side map contrasting server Kubernetes with the lightweight desktop orchestrator design. |

---

## 6. `docs/` (Human-Readable Guides)

| File | Description |
| --- | --- |
| `README.md` | Documentation index linking guides, screenshots, `.docx` companions, and diagrams. |
| `LATEST_STATUS.md` | `v_1.0_007` status report with Container Mesh Map captures, implementation checklist, and release verification results. |
| `images/mesh_map_ecosystem.png` | Sanitized live `v_1.0_007` Mesh Map screenshot showing the trusted Ecosystem lane (Hub → MCP/AI → GUI apps). |
| `images/mesh_map_default_apps.png` | Sanitized live `v_1.0_007` Mesh Map screenshot showing the isolated third-party apps lane (`Claude Code CLI` + `Notepad++`). |
| `DOCKER_VS_TIFALAB_COMPARISON.md` | Full 26-aspect public comparison between Docker and TifaLAB with verified status matrix and expected scores. |
| `TIFALAB_VS_DOCKER_BACKENDS.md` & `TifaLAB_vs_Docker_Backends.docx` | Explains TifaLAB's position across WSL 2, Hyper-V, HCS Windows Containers, and Case 4 (both OFF). |
| `Steps_Guide.md` | Step-by-step comparison of Docker Engine specs, safety/performance, daemon trade-offs, and cross-platform design. |
| `Step_5_GUI_Security_Performance.md` | Concise GUI vs. Security vs. Performance triangle scorecard. |
| `DESKTOP_ORCHESTRATION_PLAN.md` & `TifaLAB_Desktop_Orchestration_Plan.docx` | Lightweight Kubernetes-inspired desktop orchestration plan without server cluster bloat. |
| `NON_TECHNICAL_GUIDE.md` & `TifaLAB_Non_Technical_Guide.docx` | High-level overview of runtime isolation, quarantine zones, and security boundaries. |
| `EVERY_FILE_EXPLAINED.md` & `TifaLAB_Every_File_Explained.docx` | Per-file directory reference for the repository. |
| `NAMESPACES_GUIDE.md` & `TifaLAB_Namespaces_Guide.docx` | Complete guide to grouping apps safely inside namespaces (with CLI, UI, and Python examples + diagram). |
| `SPEC_AND_BLUEPRINT.md` | Deeper technical specification for architects and security teams (`L0`–`L3` gates & `U01`–`U10` tests). |
| `ON_THE_FLY_IMAGES.md` | Step-by-step instructions to convert local `.exe` files or download remote `.zip` apps into signed images. |
| `SAFE_HOST_CONTAINER_BRIDGE.md` | Rules for safely passing files, clipboard text, MCP calls, and hardware info across the container wall. |
| `TECH_QA_AND_LESSONS.md` | Real questions asked during development and the honest answers (including live Notepad++ & Claude Code lessons). |
| `GLOSSARY.md` | Definitions of technical terms used across specifications and guides. |

---

## 7. `examples/` (Sample Apps & Annotated Teaching Code)

| File | Description |
| --- | --- |
| `examples/hello-gui-app/tifalab.json` | Sample app manifest showing a clean signed `web-brokered` TifaLAB app. |
| `examples/hello-gui-app/config.json` | Sample Linux OCI configuration matching the manifest. |
| `examples/hello-gui-app/Dockerfile` | Shows how the same app can also build inside standard Docker/OCI tools. |
| `examples/hello-gui-app/sbom.spdx.json` | Sample software ingredient list (`SBOM`) for security tracking. |
| `examples/hello-gui-app/rootfs/app.py` | Tiny safe web app running inside the sample container. |
| `examples/python/tifalab_universal_reference.py` | Standalone, line-by-line commented Python reference implementation (standard library only). |
| `examples/rust/Cargo.toml` | Zero-dependency Rust project manifest (builds offline). |
| `examples/rust/src/main.rs` | Standalone, line-by-line commented Rust reference implementation (`std` only). |

---

## 8. `icons/` (Brand Icons for Windows, Taskbar & Web)

| File | Description |
| --- | --- |
| `icon.png` | High-resolution (`512×512`) **`TF BOX`** master logo image used on the GitHub page and Word covers. |
| `app.ico` / `icon.ico` | Multi-size Windows application icon (`16`–`256` px) embedded into the `.exe`. |
| `taskbar.ico` / `tray.ico` / `favicon.ico` | Matching icon copies for the Windows taskbar, system tray, and browser tab. |

---

## 9. `tests/` (Automated Safety & Quality Checks)

| File | Description |
| --- | --- |
| `test_engine_prototype.py` | Tests signatures, tamper detection, `.common` locks, Vault, backups, HDD mode, and reconciliation. |
| `test_engine_desktop.py` | Tests Desktop UI login protection (`401`), CSP safety headers, all tabs, and safe URL filtering. |
| `test_hardening_and_registry.py` | Tests Windows Firewall/AppContainer plans and local free/paid app store pulls. |
| `test_security_hardening.py` | Regression tests proving past security bugs (`F-03`–`F-12`) stay closed forever (RAM caps, hidden token pipes, SSRF blocks, zip-bomb blocks, clock rollback check). |
| `test_universal_desktop_container.py` | Tests real Windows isolation primitives (`csc.exe` stub, AppContainer SID, `CreateDesktopW`, `Low-IL` launch), overlay wiping, Clipboard Gate, coalesced HW popup, and `.wsb` configs. |
| `test_namespaces.py` | Tests all 8 Namespace rules (`NS01`–`NS08`): shared volumes, physical Vault split, NTFS `DENY` plans, MCP `cross_namespace_denied`, loopback Firewall block, 1-way bridge quarantine, RAM quotas, and safe migration. |
| `test_container_studio.py` | Tests Engine settings, intra-namespace Peer Networks, cross-namespace link blocking, hardlink dedup, workspace push/diff, and containment probes. |
| `test_public_boundary_guard.py` | Tests `scripts/check_public_boundary.py` to ensure internal paths, shared private libraries, lock files, and secrets are always blocked. |
| `test_cross_platform_adapters.py` | Tests Windows, Linux (`crun`/OCI seccomp, `bwrap`, `nftables`, QEMU-KVM), and macOS (Seatbelt SBPL escaping, `pf`, QEMU-HVF) adapters, `sandbox-plan` CLI, and live POSIX secret stripping. |
| `test_flagship_isolation_and_broker.py` | Tests `security.isolation_mode` schema validation, `HardwareBrokerClient` ↔ `BrokerIPCServer` (`401` auth, virtual profile, coalesced popup, revoke), `hw-hook-status`, and live `canary-check`. |
| `test_orchestration_and_scanners.py` | Tests `SecretsVault` (AES-256-GCM + live Windows DPAPI), `PeerProxyBroker` (forward/strip, `401`/`403`/`429`, SSRF/cross-NS denial, `wake_callback`, audit), `StackManager` (validation, diff, Sleep-to-Zero, `wake-on-peer`), ELF/`.ko` and Mach-O/FAT/`.kext` scanners, `Tier2VMSupervisor`, and CLI subcommands. |

---

*Original Author & Concept: **TifaLAB / Dr. Mostafa Eltayeb** — Noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE); commercial/enterprise use requires a written contract ([../LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)).*
