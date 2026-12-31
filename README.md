<div align="center">
  <img src="icons/icon.png" alt="TifaLAB Desktop Container Engine" width="104" />
  <h1>TifaLAB Desktop Container Engine</h1>
  <p><strong>1st globally to unify native zero-VM desktop isolation on Windows, Linux, and macOS under one signed policy — with virtual hardware IDs and permission-first mediation by default.</strong></p>
  <p><em>Coalesced hardware, clipboard, and AI/MCP approval broker · OS-backed Secrets Vault · Sleep-to-Zero stacks · PE/ELF/Mach-O triage with fail-closed Tier 2 VM escalation.</em></p>
  <p>
    <img src="https://img.shields.io/badge/Release-v1.0.7-0284C7" alt="Release v1.0.7" />
    <img src="https://img.shields.io/badge/Tests-60%20Unit%20%2B%20Live%20Canary-15803d" alt="60 Tests and Live Canary" />
    <img src="https://img.shields.io/badge/Python-3.10%2B-262262" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/Themes-5%20Built--In-78C20A" alt="5 Themes" />
    <img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-orange" alt="PolyForm Noncommercial 1.0.0 License" />
  </p>
</div>

---

## Overview

Desktop applications installed directly on a workstation inherit broad access to user files, the Windows Registry, the clipboard, hardware identifiers, and outbound networking. Server-oriented runtimes such as Docker Desktop address isolation through a persistent Linux virtual machine that typically reserves **1.5–2.6 GB of RAM** before the first application launches and stops functioning on Windows when both WSL 2 and Hyper-V are disabled.

**TifaLAB Desktop Container Engine** takes a desktop-native approach:

- **Low memory overhead:** Runs natively on Windows with **0 MB** idle daemon memory when closed and **~15–60 MB** while the desktop manager is open, supporting 8 GB laptops without a Linux VM.
- **Cross-platform adapter architecture:** Unified `SandboxAdapter` contract (`sandbox_adapters.py`) across **Windows** (Job Objects, `Low-IL` / `AppContainer` helpers, Defender Firewall, `.wsb` / QEMU-WHPX), **Linux** (`crun`/`runc` rootless OCI with Python 3 seccomp allowlist, `bubblewrap` with Wayland-only and no X11, POSIX `rlimit` fallback, `nftables`, QEMU-KVM), and **macOS** (Seatbelt `sandbox-exec` SBPL profiles, POSIX `rlimit` fallback, `pf` anchors, `IOPlatformUUID` binding, QEMU-HVF).
- **Namespace trust zones:** Groups applications into separate directory roots with independent Vaults, SQLite databases, RAM quotas, network zones, and permanent hash IDs (`ns-...`).
- **Container Mesh Map:** Provides a live visual view of namespaces, peer links, ports, RAM caps, and cross-namespace barriers.
- **Supply-chain and bridge controls:** Performs static PE inspection before execution, requires Ed25519 signature verification on images, and gates host interactions (file import/export, one-shot clipboard paste, hardware requests, and MCP tool calls) behind explicit approval.

Created by **TifaLAB / Dr. Mostafa Eltayeb**. Free for private and noncommercial use under [PolyForm Noncommercial 1.0.0](LICENSE). **Commercial or enterprise use requires a separate written contract** (see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) and [NOTICE](NOTICE)).

---

## Container Mesh Map (`v_1.0_007`)

The screenshots below show the engine running on an 8 GB Windows workstation in native mode (no hypervisor or Docker VM):

### Trusted Ecosystem Namespace
Hub services (**MCP Mesh Router** and **Orchestrator**) route to shared headless `.common`, LLM, and NN/NLP services, which back thin GUI application containers inside a single namespace.

![TifaLAB Container Engine Mesh Map — Trusted Ecosystem Namespace](docs/images/mesh_map_ecosystem.png)

### Isolated Third-Party Namespace
**Claude Code CLI 2.1.358** and **Notepad++ 8.9.9.1** reside in a separate `Default Desktop Apps` namespace (`controlled-http`, capped at `1024 MB` and `512 MB`), isolated from the trusted ecosystem lane by a cross-namespace barrier.

![TifaLAB Container Engine Mesh Map — Default Desktop Apps Namespace](docs/images/mesh_map_default_apps.png)

> *Note: Local paths, the Windows taskbar, and sample GUI labels have been anonymized for public release.*

---

## Core Concepts

| Term | Description |
| --- | --- |
| **Image** | Immutable, Ed25519-signed application package containing the payload, manifest, and SHA-256 inventory (`SBOM`). |
| **Container** | Isolated runtime instance created from an image with its own overlay directories, settings, and resource limits. |
| **Namespace** | Physical trust boundary grouping related containers under a shared policy, Vault, database, RAM quota, and immutable hash ID (`ns-...`). |
| **Network and Peer Link** | Explicit, port-scoped link between two containers in the same namespace. Cross-namespace links are denied by default. |
| **Mesh Map** | Live graph in the desktop manager displaying namespaces, container states, ports, RAM caps, peer links, and barriers. |

---

## Current Status (`v_1.0_007` / Release `v1.0.7`)

See [docs/LATEST_STATUS.md](docs/LATEST_STATUS.md) for full details and verification output.

| Status | Summary |
| --- | --- |
| **Supported** | Desktop manager (5 themes), Container Mesh Map, hash-ID namespaces, intra-namespace networks and peer links, Ed25519 signing and verification, on-the-fly image builder (folder, `.exe`, HTTPS `.zip` with pre-connect redirect validation and query stripping), unified Windows/Linux/macOS `SandboxAdapter` (`sandbox_adapters.py`: live `Low-IL` `S-1-16-4096` + Job Objects wired into `start_app()` and `spawn_native_isolated()` on Windows; `crun`/`runc`, `bubblewrap`, `nftables`, QEMU-KVM on Linux; Seatbelt `sandbox-exec`, `pf`, `IOPlatformUUID`, QEMU-HVF on macOS; POSIX `rlimit` fallback), live `canary-check` CLI verifying enforcement per OS, cooperative `HardwareBrokerClient` + `BrokerIPCServer` (`GET /ipc/hw-profile`, `POST /ipc/hw-request`, `250 ms` coalesced popup, deterministic virtual HWIDs, `hw-hook-status`), OS-backed `SecretsVault` (`secrets_vault.py`: Windows DPAPI, Linux `secret-tool`, macOS Keychain, AES-256-GCM fallback, scoped leases/TTL/revocation, `redact_secrets()`), in-process `PeerProxyBroker` (`peer_proxy.py`: loopback-only, cross-NS denial, 256-bit token auth stripped upstream, rate limiting, `wake_callback`, audit), declarative Sleep-to-Zero `stack.json` orchestrator (`stack_manager.py`: `eager`/`on-demand`/`wake-on-peer`, idle reaping), cross-OS static binary scanner (`preflight_probe.py`: Windows `PE`/`.sys`, Linux `ELF`/`.ko`, macOS `Mach-O`/FAT/`.kext`), `cas-vault-v1` storage with 1-way SHA-256 bridge, encrypted `.tflbak` backups, offline licensing, MCP Mesh router, NTFS hardlink deduplication, containment probes, standalone build scripts, 3-OS CI matrix (`windows-latest`, `ubuntu-latest`, `macos-latest`), and 60 automated tests (including live Windows DPAPI and `Low-IL` canary). |
| **Partial** | Explicit NTFS `/deny` ACLs, Windows Defender Firewall, Linux `nftables`, and macOS `pf` rules are emitted as scripts requiring elevated application. Cooperative apps query `HardwareBrokerClient` today; transparent interception for unmodified closed-source binaries still requires compiling a native Win32 hook DLL (MinHook/Detours), Linux `LD_PRELOAD`/eBPF shim, or macOS Endpoint Security extension (reported transparently by `hw-hook-status`). `Tier2VMSupervisor` (`tier2_vm.py`) enforces fail-closed lifecycle tracking and JSONL audit for `.wsb`, QEMU-WHPX/KVM/HVF plans, verified with a mock runner when no nested hypervisor is available. Live Wayland GUI, macOS Seatbelt GUI, `secret-tool`, and Keychain execution depend on host OS tooling. |
| **Planned** | Compiled native API-hook DLL (keeping `Sandboxie-Plus` external), optional non-admin micro-agent (`tfl-agent`) wiring `PeerProxyBroker` and `StackManager` into live Desktop UI workflows, unified `tifacn` CLI with `--connect`, live nested-hypervisor Tier 2 validation, OCI layer export, CVE scanning integration, and OV/EV Authenticode signing. |

---

## Docker Comparison Summary

Full 26-dimension comparison and scoring methodology: [docs/DOCKER_VS_TIFALAB_COMPARISON.md](docs/DOCKER_VS_TIFALAB_COMPARISON.md).

| Profile | Docker Desktop / Engine | TifaLAB `v1.0.7` | TifaLAB Target |
| --- | :---: | :---: | :---: |
| **Desktop Apps and AI Agents (8 GB Windows)** | `5.3 / 10` | **`7.8 / 10`** | **`9.0 / 10`** |
| **Untrusted Binaries and `.sys` Drivers** | **`8.4 / 10`** (`9.5` VM boundary) | `6.1 / 10` (config-only Tier 2) | **`8.9 / 10`** (managed Tier 2) |
| **Linux Server Stacks, OCI, and CI/CD** | **`9.4 / 10`** | `5.2 / 10` | `7.9 / 10` |
| **Unweighted Mean (26 Aspects)** *(excl. licensing: `6.9` vs `7.0`)* | `6.7 / 10` | **`7.1 / 10`** | **`8.8 / 10`** |

Use Docker for Linux server workloads, databases, and cloud CI/CD. Use TifaLAB Tier 1 for local desktop applications, portable tools, and AI agents on constrained laptops or systems without WSL 2 / Hyper-V. Always use a Tier 2 VM (`.wsb` or hypervisor VM) for untrusted binaries and `.sys` kernel drivers.

---

## Historical Context and Market Position

Desktop GUI isolation predates TifaLAB. Key public milestones include **Sandboxie** (Windows, 2004), **macOS App Sandbox** (2011), **Qubes OS 1.0** (Linux/Xen, 2012), **Firejail** (Linux, 2014), **Flatpak** (Linux, 2015), **Snap** (Linux, 2016), **Windows Sandbox** (2019), and **WSLg** (Windows/WSL 2, 2021)—alongside server-oriented milestones such as FreeBSD Jails (2000), Solaris Zones (2004), LXC (2008), and Docker (2013).

TifaLAB does not claim to be the first desktop GUI container. Its contribution is combining capabilities that are otherwise split across separate tools inside a single lightweight, source-available runtime:
- **Zero-VM Windows desktop execution** (including hosts with WSL 2 and Hyper-V disabled) with optional Tier 2 `.wsb` / QEMU-WHPX escalation.
- **Physical hash-ID namespaces** (`ns-...`) with independent Vaults, SQLite databases, RAM quotas, peer links, and a live Container Mesh Map.
- **Mandatory Ed25519 signing and SBOM verification**, static PE inspection, and redirect-validated quarantine image builds.
- **Permission-first host and AI-agent mediation** (coalesced hardware broker, synthetic hardware profiles, one-shot clipboard transfer, scoped MCP Mesh router).
- **Commercial desktop primitives** (`cas-vault-v1`, NTFS hardlink deduplication, encrypted `.tflbak` backups, offline licensing) with GPLv3 `Sandboxie-Plus` strictly decoupled as an optional external tool.

Full timeline and differentiation table: [docs/DOCKER_VS_TIFALAB_COMPARISON.md — Section 8](docs/DOCKER_VS_TIFALAB_COMPARISON.md#8-historical-context-and-market-contribution).

---

## Documentation

Complete index: [docs/README.md](docs/README.md).

### Getting Started
- [Current Status and Screenshots (`v_1.0_007`)](docs/LATEST_STATUS.md)
- [System Overview](docs/NON_TECHNICAL_GUIDE.md) ([Word `.docx`](docs/TifaLAB_Non_Technical_Guide.docx))
- [Glossary](docs/GLOSSARY.md)
- [Repository File Reference](docs/EVERY_FILE_EXPLAINED.md) ([Word `.docx`](docs/TifaLAB_Every_File_Explained.docx))

### Docker Comparisons
- [Docker vs. TifaLAB Comparison and Scorecard](docs/DOCKER_VS_TIFALAB_COMPARISON.md)
- [Windows Backend Architecture (WSL 2, Hyper-V, HCS, Native)](docs/TIFALAB_VS_DOCKER_BACKENDS.md) ([Word `.docx`](docs/TifaLAB_vs_Docker_Backends.docx))
- [Engineering Comparison Guide (Steps 1–4)](docs/Steps_Guide.md)
- [GUI, Security, and Performance Trade-offs (Step 5)](docs/Step_5_GUI_Security_Performance.md)

### Architecture and Security
- [Namespace Isolation Guide](docs/NAMESPACES_GUIDE.md) ([Word `.docx`](docs/TifaLAB_Namespaces_Guide.docx))
- [Building and Downloading Images](docs/ON_THE_FLY_IMAGES.md)
- [Host–Container Bridges](docs/SAFE_HOST_CONTAINER_BRIDGE.md)
- [Specification and Blueprint](docs/SPEC_AND_BLUEPRINT.md)
- [Desktop Orchestration Plan](docs/DESKTOP_ORCHESTRATION_PLAN.md) ([Word `.docx`](docs/TifaLAB_Desktop_Orchestration_Plan.docx))
- [Technical Q&A and Implementation Notes](docs/TECH_QA_AND_LESSONS.md)
- [Security Policy](SECURITY.md) · [License Notice](LICENSE-NOTICE.md) · [Commercial / Enterprise License](LICENSE-COMMERCIAL.md)

---

## Quick Start

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 2. Run Tests and Boundary Checks
```powershell
python -m unittest discover -s tests -v
python scripts/check_public_boundary.py --tracked
```
Enable the local pre-commit guard with `git config core.hooksPath .githooks`.

### 3. Inspect Host Readiness and Installers (Static Analysis Only)
```powershell
python -m tifalab_container_engine preflight
python -m tifalab_container_engine canary-check
python -m tifalab_container_engine hw-hook-status
python -m tifalab_container_engine scan-installer path\to\Setup.exe   # PE (.exe/.msi/.sys), ELF (.ko), or Mach-O/FAT (.kext)
python -m tifalab_container_engine sandbox-plan examples/hello-gui-app/tifalab.json --platform linux   # or macos / windows
python -m tifalab_container_engine secrets-list --ns ns-demo
python -m tifalab_container_engine stack-validate path\to\stack.json
python -m tifalab_container_engine tier2-status
```

### 4. Launch the Desktop Manager
```powershell
python -m tifalab_container_engine --root .\engine_state desktop
```
To scan additional container roots, add them under **License & Settings**, set `TIFALAB_UNIVERSAL_ROOTS`, or create `<engine_root>\universal_roots.json`.

### 5. Build Standalone Portable Packages
All build scripts are self-contained, use relative or environment-supplied paths, and do not depend on private or shared base-project libraries.

**Windows:**
```powershell
.\build_portable.bat                 # Portable directory and ZIP archive
.\build_portable.bat --container     # Clean isolated virtual environment build
.\build_portable.bat --check-only    # Validate prerequisites without building
```

**Linux / macOS:**
```bash
./build.sh --platform linux --portable   # Equivalent: ./build_portable_linux.sh
./build.sh --platform macos --portable   # Equivalent: ./build_portable_mac.sh
./build.sh --venv --portable             # Clean isolated virtual environment build
./build.sh --test                        # Execute unit tests
```

Optional environment variables: `PYTHON`, `TIFALAB_OUT_BASE`, `CSC`, `TIFALAB_SIGN_SCRIPT`, `TIFALAB_BUILD_VENV`, `TIFALAB_NO_PAUSE`.

### Reference Implementations
- **Python (standard library only, line-by-line annotated):** `python examples/python/tifalab_universal_reference.py`
- **Rust (standard library only, zero external crates):** `cd examples/rust && cargo run`

---

## Repository Layout

```text
├── .githooks/                   # Optional pre-commit boundary guard hook
├── .github/
│   ├── ISSUE_TEMPLATE/          # Bug report and feature request forms
│   ├── PULL_REQUEST_TEMPLATE.md # PR verification checklist
│   └── workflows/               # CI: public-boundary guard and unit/build checks
├── contracts/                   # JSON Schemas (app, vendor app, namespace, HW profile, IPC, desired state)
├── diagrams/                    # 9 editable .drawio diagrams with SVG previews
├── docs/                        # Documentation, status report, screenshots, and .docx companions
├── examples/                    # Sample .tflc app and annotated Python/Rust references
├── icons/                       # Multi-resolution application icons (512 px PNG + 7-frame ICOs)
├── scripts/                     # Public-boundary scanner (check_public_boundary.py)
├── tests/                       # 60 unit, cross-platform, DPAPI, proxy, stack, scanner, live canary, studio & guard tests
├── tifalab_container_engine/    # Core engine package, Mesh Map, and desktop UI (5 themes)
├── app-contract.json            # Application identity and portable packaging metadata
├── version.txt                  # Build version source of truth (v_1.0_007)
├── portable_entry.py            # Frozen-safe portable entrypoint
├── portable_stub.cs             # Native Windows launcher stub source
├── build_portable.bat           # Standalone Windows portable build script
├── in_container_build.bat       # Isolated venv / Docker Windows build script
├── build.sh                     # Standalone Linux / macOS build script
├── build_portable_linux.sh      # Wrapper invoking build.sh --platform linux
├── build_portable_mac.sh        # Wrapper invoking build.sh --platform macos
├── requirements.txt             # Minimal runtime dependencies
├── CONTRIBUTING.md / CODE_OF_CONDUCT.md / CHANGELOG.md
└── LICENSE / LICENSE-COMMERCIAL.md / NOTICE / SECURITY.md / LICENSE-NOTICE.md
```

---

## Community and Contributing
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) (setup, test commands, boundary checks, PR checklist)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Issues:** Use the structured [Bug Report](.github/ISSUE_TEMPLATE/bug_report.yml) or [Feature Request](.github/ISSUE_TEMPLATE/feature_request.yml) forms
- **Security:** Review [SECURITY.md](SECURITY.md) and report vulnerabilities privately via GitHub Security Advisories; always test with synthetic canary files rather than personal data or live malware outside a VM.
