# System Overview

> **Word document:** [TifaLAB_Non_Technical_Guide.docx](TifaLAB_Non_Technical_Guide.docx) · **File reference:** [EVERY_FILE_EXPLAINED.md](EVERY_FILE_EXPLAINED.md)

This guide outlines how TifaLAB Desktop Container Engine isolates desktop applications, controls host interactions, and manages quarantine zones without requiring deep familiarity with container internals.

---

## 1. Overview

By default, an application installed directly on Windows runs with access to the user's documents, saved credentials, clipboard, `C:\Program Files`, Windows Registry, display, audio devices, and outbound network.

**TifaLAB Desktop Container Engine** isolates each application inside a controlled runtime environment with its own directories, settings, resource limits, and explicit permission rules. Standard desktop applications run natively without a virtual machine—supporting 8 GB laptops—while untrusted downloads and kernel drivers are directed to a disposable VM.

---

## 2. Core Concepts

| Concept | Role |
| --- | --- |
| **Image** | Immutable, Ed25519-signed baseline copy of an application containing its manifest and file hashes (`SBOM`). |
| **Container** | Isolated runtime instance created from an image with its own directories, configuration, and memory cap. Removing the container leaves host paths clean. |
| **Namespace** | Separate trust zone (such as trusted first-party apps, third-party tools, AI agents, or untrusted binaries) with independent storage, Vault, database, and hash ID (`ns-...`). |
| **Network and Peer Link** | Approved, port-scoped link between two containers in the same namespace. Cross-namespace links are blocked by default. |
| **Mesh Map** | Live view in the desktop manager showing all namespaces, containers, ports, RAM limits, statuses, and cross-namespace barriers ([LATEST_STATUS.md](LATEST_STATUS.md)). |
| **Engine** | Host-side control plane that validates, signs, isolates, monitors, audits, and removes containers. |

---

## 3. Lifecycle

1. **Host preflight (`preflight`):** Inspects OS version, RAM, free disk space, and virtualization support to determine available tiers.
2. **Quarantine download:** Downloads remote archives into a temporary `.quarantine` directory rather than `Downloads` or `Program Files`.
3. **Static inspection (`scan-installer`):** Analyzes executable metadata, signing tables, elevation manifests, and bundled `.sys` drivers without executing the binary.
4. **Image signing (`Ed25519`):** Packages the application into an immutable image with a SHA-256 inventory (`sbom.json`) and Ed25519 signature (`signature.json`). Modified images fail verification before launch.
5. **Quarantine cleanup:** Removes the temporary archive immediately after image creation.
6. **Tier selection:** Runs standard desktop applications under Tier 1 (native, no VM overhead) and escalates untrusted executables or `.sys` drivers to Tier 2 (disposable VM).
7. **Supervised execution:** Enforces memory and process limits, restricts unauthorized writes, and records permission decisions in JSONL audit logs.
8. **Clean removal:** Deleting a container directory removes its overlay, settings, and runtime state without affecting host system paths.

---

## 4. Protections

| Risk | Engine Mitigation |
| --- | --- |
| Modifying user files or host applications | Runs processes at `Low-IL` inside container-local directories, preventing writes to `Desktop`, `Documents`, `Program Files`, or `AppData`. |
| Unnecessary UAC elevation prompts | Uses `RunAsInvoker` and a container-local overlay for `Program Files` and Registry deltas (Tier 1B). |
| Unwanted internet or LAN access | Compiles a per-app stub launcher so Windows Defender Firewall rules isolate only that container (`deny-all` or port `443` only without LAN/loopback). |
| Clipboard harvesting | Separates container clipboard state and permits host text entry only via an expiring one-shot transfer. |
| Screen capture and global keylogging | Provides isolated Win32 desktop (`CreateDesktopW`) and UIPI protection against cross-window messages and capture. |
| Hardware fingerprinting | Batches bursts of hardware queries into a single approval dialog and supports consistent synthetic profiles (`Allow Virtual`). |
| Unauthorized webcam or microphone access | Denies capture devices by default; unanswered prompts time out to `deny` after 15 seconds. |
| Memory or process exhaustion | Applies Windows Job Objects with aggregate RAM caps, child-process caps, and `KILL_ON_JOB_CLOSE`. |
| Cross-group data access | Separates namespaces with independent Vaults, databases, scoped tokens, and explicit NTFS `/deny` plans. |

---

## 5. Quarantine Zones

### Download Quarantine (`.quarantine\`)
Holds remote downloads during static analysis. Files in this directory are never executed, archives are checked against zip bombs, symlinks, and path traversal, and the folder is deleted in a `finally:` block after processing.

### Import Quarantine (`eco-input\quarantine_imports\`)
Receives files copied back into the trusted ecosystem namespace from external namespaces. Cross-namespace transfers never use live shared mounts; each copy requires explicit approval, SHA-256 verification, and audit entries in both namespaces.

### Disposable VM Sandbox (`untrusted-vm` / Tier 2 `.wsb`)
Isolates untrusted downloads, unknown executables, and `.sys` kernel drivers inside a disposable Windows Sandbox, Hyper-V, or QEMU guest with networking, audio, camera, clipboard, and printer redirection disabled. Closing the VM discards all guest state.

---

## 6. Security Boundaries

- **Tier 1 (native, no VM):** Protects against host clutter, accidental modifications, secret leakage via environment variables, excessive memory/process growth, and unauthorized network or device requests. Full NTFS `/deny` read blocking and Defender Firewall enforcement require applying the generated PowerShell plan once as Administrator.
- **Tier 2 (disposable VM):** Required for live malware, untrusted downloads, and `.sys` kernel drivers, as Tier 1 shares the host OS kernel. Windows Sandbox requires the feature to be enabled and approximately 3 GB of available RAM.

---

## 7. Current Status (`v_1.0_007`)

See [LATEST_STATUS.md](LATEST_STATUS.md) for current screenshots, feature status, and verification results. Build scripts (`build_portable.bat` and `build.sh`) are standalone and free of hardcoded paths or private shared libraries.

*Copyright 2026 TifaLAB / Dr. Mostafa Eltayeb. Private and noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE); commercial or enterprise use requires a written contract ([../LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)).*
