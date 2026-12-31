# TifaLAB Container Engine vs. Docker Desktop Windows Backends

Docker Desktop cannot run local Linux containers on Windows when both WSL 2 and Hyper-V are disabled (Case 4). TifaLAB Tier 1 continues running directly on the Windows kernel with no VM and no daily Administrator requirement, escalating to Tier 2 (`.wsb` / QEMU-WHPX) only for untrusted executables or `.sys` kernel drivers. Current status: [LATEST_STATUS.md](LATEST_STATUS.md).

![Docker Desktop on Windows vs. TifaLAB Universal Container Engine](../diagrams/tifalab_vs_docker_backends.drawio.svg)

*Editable diagram:* [tifalab_vs_docker_backends.drawio](../diagrams/tifalab_vs_docker_backends.drawio)

---

## 1. Where Exactly Is TifaLAB Located on That 4-Case Chart?

Docker Desktop on Windows is organized around **whether a hypervisor VM is available** to host a Linux kernel (or Windows Server's HCS daemon):

| Column in the Image | Virtualization State | What Actually Runs | Where TifaLAB Sits |
| --- | --- | --- | --- |
| **Case 1: Docker + WSL 2** | `WSL 2: ON` · `Hyper-V: ON/OFF` | **Linux containers** inside a **WSL 2 Utility VM** (Linux kernel 5.x/6.x), ~1.5–2.2 GB VM RAM overhead | **Different layer.** TifaLAB does **not** use WSL 2 or a Linux VM on Windows. |
| **Case 2: Docker + Hyper-V** | `WSL 2: OFF` · `Hyper-V: ON` | **Linux containers** inside a **dedicated Hyper-V VM** (`DockerDesktopVM`), static RAM, slower startup | **Optional Tier 2 only.** TifaLAB only reaches for a VM (`.wsb` / QEMU-WHPX) for untrusted or `.sys`-driver binaries. |
| **Case 3: Windows Containers (HCS)** | `WSL 2: OFF` · `Win Containers: ON` | **Windows Server / .NET / IIS containers** directly on the **native Windows kernel** (no Linux VM), requires Admin and GB-scale Server images | **Closest architectural parallel.** Both use the native Windows kernel without a Linux VM; TifaLAB avoids Server features, persistent Admin daemons, and GB base images, and supports desktop GUIs and CLIs. |
| **Case 4: Both WSL 2 & Hyper-V OFF** | `WSL 2: OFF` · `Hyper-V: OFF` | **Docker cannot start** (*"No virtualization backend found"*) | **Supported by TifaLAB Tier 1.** Tier 1A / Tier 1B runs locally using native Windows primitives (`Low-IL`, `AppContainer`, Job Object, CoW overlay, per-app stub EXE) with no VM, no daily Admin rights, and ~15–60 MB RAM overhead. |

---

## 2. Side-by-Side Stack Comparison (Layer by Layer)

```text
  CASE 1 (WSL 2)          CASE 2 (Hyper-V)        CASE 3 (HCS)            CASE 4 (BOTH OFF)      TIFALAB ENGINE (WINDOWS)
  +------------------+    +------------------+    +------------------+    +------------------+   +---------------------------+
  | Linux Containers |    | Linux Containers |    | Win Server / IIS |    |   CANNOT RUN     |   | Desktop Apps, CLIs & .tflc|
  | Ubuntu/Redis/Py  |    | Ubuntu/Redis/Py  |    | (No Desktop GUI) |    |   (BLOCKED!)     |   | Claude Code, Notepad++, UI|
  +------------------+    +------------------+    +------------------+    +------------------+   +---------------------------+
  | Docker Daemon    |    | Docker Daemon    |    | Docker Daemon    |    | Docker Desktop:  |   | TifaLAB Engine Desktop    |
  | (inside WSL 2)   |    | (inside VM)      |    | (Windows Mode)   |    | No Backend Error |   | NS, Vaults, Nets, Ed25519 |
  +------------------+    +------------------+    +------------------+    +------------------+   +---------------------------+
  | WSL 2 Utility VM |    | Hyper-V Linux VM |    | Native Windows   |    |   X No Linux VM  |   | Tier 1: Low-IL/AppCont.   |
  | (Linux Kernel)   |    | (Linux Kernel)   |    | Kernel (HCS)     |    |   X No Hyper-V   |   | + Job Object + CoW Overlay|
  +------------------+    +------------------+    +------------------+    +------------------+   +---------------------------+
  | VM Platform      |    | Hyper-V          |    | No Linux VM      |    | Need to enable   |   | Native Windows Kernel     |
  | (WSL 2 Layer)    |    | Hypervisor       |    | (Admin + Server) |    | WSL 2 / Hyper-V  |   | (+ Opt. Tier 2 .wsb/QEMU) |
  +------------------+    +------------------+    +------------------+    +------------------+   +---------------------------+
  | Windows 10/11    |    | Windows Pro/Ent  |    | Windows 10/11    |    | Windows 10/11    |   | Windows 10/11 (8 GB OK!)  |
  +------------------+    +------------------+    +------------------+    +------------------+   +---------------------------+
  RESULT: OK (~2 GB)      RESULT: OK (Static)     RESULT: Server Only     RESULT: FAIL           RESULT: OK (~15-60 MB!)
```

### What About TifaLAB's Optional Tier 2 (`untrusted-vm`)?
When you run an **unknown executable** or an installer containing **`.sys` kernel drivers**, Tier 1 OS primitives are **honestly not enough** (shared host kernel). In that case, TifaLAB generates a hardened **Tier 2** disposable VM config (`tier2_vm.py`):
- **Windows Sandbox (`.wsb`)** — uses Microsoft's lightweight Hyper-V-backed disposable VM (with networking, clipboard, mic, camera, and printers **OFF** by default, and only the staging folder mapped Read-Only).
- **QEMU-WHPX** — snapshot-disposable VM blueprint for cross-platform or non-Pro setups.

That means **Tier 2 sits right next to Case 2** (hypervisor-backed disposable VM), while **Tier 1 sits below/alongside Case 3 and completely bypasses Case 4's crisis**.

### What About Linux?
On Linux, TifaLAB doesn't need a VM either: `generate_linux_oci_config()` in [adapter.py](../tifalab_container_engine/adapter.py) emits a hardened rootless **OCI `config.json`** (`uid 10001`, read-only rootfs, `CAP_DROP=ALL`, `no_new_privileges`, seccomp allowlist, cgroups v2, zero X11) for **`crun` / `runc`**.

---

## 3. Why TifaLAB Survives "Case 4" (Technical Reality)

Docker fails in Case 4 because **Linux containers need a Linux kernel**, and Windows does not ship a Linux kernel natively — so Docker Desktop *must* spin up a VM (WSL 2 or Hyper-V).

TifaLAB does **not** run a Linux kernel on Windows. It isolates **native Windows executables, CLIs, and cross-platform `.tflc` Python/WebView apps** directly using built-in Windows kernel security mechanisms that work **with zero hypervisor and zero Administrator rights**:

| Isolation Need | Docker (Linux VM) | TifaLAB Tier 1 (Windows Native) |
| --- | --- | --- |
| **Process & orphan kill** | PID namespace + cgroups | Windows **Job Object** (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit`) |
| **RAM cap** | cgroup v2 `memory.max` | Job Object **`JobMemoryLimit`** + `ProcessMemoryLimit` |
| **CPU core cap** | cgroup v2 `cpu.max` | Job Object **`Affinity` mask** + `CpuRateControlInformation` |
| **Write isolation** | OverlayFS + read-only rootfs | **`Low-IL` Restricted Token (`S-1-16-4096`)** / **AppContainer (`S-1-15-2-*`)** + CoW overlay + redirected `USERPROFILE`/`APPDATA`/`TEMP` |
| **Cross-namespace read block** | Separate mount namespaces | Explicit **NTFS `/deny` ACLs** (Admin `.ps1` script) or **AppContainer** explicit-allow model |
| **Network isolation** | Virtual bridge + `iptables` | Per-app stub EXE + **Windows Defender Firewall** outbound/loopback rules + app-layer 256-bit token auth |
| **Env secret protection** | Container env allowlist | Stripped minimal env allowlist (zero host AWS/SSH/API keys leaked) |
| **Tamper verification** | Image digest / Cosign | **Ed25519 signature** + full `rootfs/` SHA-256 verification before launch |
| **RAM overhead before app starts** | **~1.5 – 2.2 GB** | **~15 – 60 MB** (no VM) |
| **Admin rights needed daily?** | Often for install / HCS | **No** (one-time optional Admin `.ps1` only for strict NTFS `/deny` + Defender Firewall) |
| **Desktop GUI / CLI apps** | Headless-first (needs X11/WSLg) | **First-class** (native Win32, PyWebView, CLI consoles, Smart HW approval popup) |

---

## 4. Example Constrained-Laptop Profile (`8 GB RAM` Windows Host)

Running `preflight_probe.probe_host_capabilities()` on a typical memory-constrained dual-core Windows laptop shows why this architecture matters in practice:

- **RAM headroom:** `8 GB` total (often `< 1 GB` free under normal desktop load)
- **Free disk:** Limited SSD headroom
- **CPU:** Dual-core (`4` logical threads)
- **Tier 2 tools detected:** `windows_sandbox: null`, `sandboxie_plus: null`, `qemu_whpx: null`
- **Engine verdict:**
  - **`tier1_available: true`** → `claude-code` (`ai-agents`) and `notepad-plus-plus` (`external-tools`) run immediately with **no VM RAM overhead**
  - **`tier2_available: false`** → blocked by low free RAM headroom (`< 3.0 GB` free) and no enabled Sandbox/QEMU runtime

A standard Docker Desktop + WSL 2 VM (`~1.5–2.2 GB`) can trigger heavy paging on an 8 GB workstation under load, whereas TifaLAB Tier 1 starts `claude.exe` in roughly **~170 ms** (`~10–15 MB` peak RSS in containment probes).

---

## 5. Honest Trade-Offs: When to Choose Docker vs. TifaLAB

| Use Case | Best Choice | Why |
| --- | --- | --- |
| Running **Linux server images** (`ubuntu`, `redis`, `postgres`, `nginx`, Kubernetes) | **Docker (Case 1 / Case 2)** | Those binaries require a real Linux kernel (`WSL 2` or `Hyper-V` or a remote Linux host). |
| Running **Windows Server / IIS / .NET Framework** cloud images | **Docker Windows Containers (Case 3)** | Designed for server-grade HCS process/Hyper-V isolation with Server base images. |
| Isolating **desktop apps, portable EXEs, CLIs, and AI coding agents** (`claude.exe`, `notepad++.exe`, Python GUIs) on **8 GB laptops** or with **WSL 2/Hyper-V OFF** | **TifaLAB Tier 1** | Zero VM, zero Admin daily, dedicated Work/Output Vaults, intra-namespace networks, smart hardware approval, and ~15–60 MB overhead. |
| Opening **untrusted installers or `.sys` kernel-driver software** | **TifaLAB Tier 2 (`.wsb` / QEMU-WHPX)** or a dedicated VM | Shared host kernel (Tier 1) cannot contain a malicious kernel driver — a real hypervisor boundary is mandatory. |

---

## 6. Related Docs in This Repo
- [System Overview](NON_TECHNICAL_GUIDE.md) — high-level runtime and safety overview
- [Engine Spec & Blueprint](SPEC_AND_BLUEPRINT.md) — full Tier 1A / 1B / 2 design
- [Namespace Isolation Guide](NAMESPACES_GUIDE.md) — `tifalab-eco`, `external-tools`, `ai-agents`, `untrusted-vm`
- [Security Policy](../SECURITY.md) — exact threat model & honest Tier 1 vs Tier 2 boundaries
