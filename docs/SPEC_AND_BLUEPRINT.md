# Specification and Architecture Blueprint

This document defines the `tifalab-container` package formats, the `tifalab-container-engine` control/execution/mediation planes, security tiers (`Tier 1A`, `Tier 1B`, `Tier 2`), and directory layout. For current `v_1.0_007` status and Container Mesh Map captures, see [LATEST_STATUS.md](LATEST_STATUS.md).

---

## 1. What Is `tifalab-container`?
A `tifalab-container` is a **declarative, signed, desktop-safe container package** extending standard OCI concepts with rules that desktop apps actually need:

1. **First-Party Cooperative Package (`.tflc` bundle — `contracts/tifalab.schema.json`):**
   - `tifalab.json` — manifest declaring identity, GUI mode (`web-brokered`, `wayland-relay`, `microvm-gui`), CSP policy (`unsafe-eval` forbidden, `allow_x11` permanently `false`), resource caps (`ram_mb`, `cpu_cap_pct`, `pids_limit`, `scratch_quota_mb`), `egress_mode` (`deny-all`, `controlled-http`, `allowlist`), `.common` ABI layers, `storage.vault_prefix`, `mcp.tools`, and `devices` (all privacy capture defaults to `false`).
   - `rootfs/` — read-only application payload.
   - `config.json` — generated rootless Linux OCI spec (`uid 10001`, `CAP_DROP=ALL`, `noNewPrivileges`, `seccomp`, `maskedPaths`, `readonlyPaths`).
   - `sbom.spdx.json` — software bill of materials.
   - `signature` — **Ed25519 signature** verified before install and before every launch.

2. **Universal Third-Party Desktop Package (`contracts/tifalab.vendor-app.schema.json`):**
   - Wraps **any vendor desktop app** (`.exe`, `.msi`, Inno Setup, NSIS, Electron, Qt, Java, `.NET`).
   - Adds `tier` (`tier1a-win-box` | `tier1b-install-bubble` | `tier2-microvm-gui`), `backend`, `overlay` (virtual `Program Files` + delta Registry hives), `gui_isolation`, `hardware_policy` (7 categories, coalesced popup), and `network` rules.

---

## 2. What Is `tifalab-container-engine`?
The engine is the **trusted host manager** split into three clean planes:

| Plane | Modules | Responsibility |
| --- | --- | --- |
| **Control & Trust Plane** | `engine.py`, `crypto_trust.py`, `store.py`, `licensing.py`, `scheduler.py`, `preflight_probe.py`, `desktop/server.py` | Verifies Ed25519 signatures, reconciles `desired-state.json`, runs static PE risk scans, enforces 1-slot RAM budgeting, adapts I/O for SSD vs HDD, and renders all trusted UI/popups. |
| **Execution Plane** | `adapter.py`, `win_hardening.py`, `win_sandbox_launch.py`, `vendor_bubble.py`, `tier2_vm.py` | Creates Windows Job Objects (`JobMemoryLimit` + `KILL_ON_JOB_CLOSE`), `AppContainer` profiles (`S-1-15-2-*`), `Low-IL` Restricted Tokens (`S-1-16-4096`), isolated Win32 Desktops (`CreateDesktopW`), per-app stub EXEs, Defender Firewall plans, `Sandboxie-Plus` `.ini` configs, and hardened Tier 2 `.wsb` / QEMU-WHPX configs. |
| **Mediation & Bridge Plane** | `io_broker.py`, `gui_guard.py`, `hw_broker.py`, `mcp_mesh.py`, `host_shell.py`, `backup.py` | Exclusively owns `cas-vault-v1` storage, single-writer SQLite WAL DB, encrypted `.tflbak` backups, 1-way Import/Export gates, clipboard one-shot gate, coalesced hardware approval popup, and scoped MCP tool calls. |

---

## 3. Risk-Graded Tier Architecture

| Tier | Best For | Key Mechanisms | Overhead | Kernel Exploit Safety |
| --- | --- | --- | --- | --- |
| **Tier 1A (`win-box`)** | Portable & signed utilities | `AppContainer` / `Low-IL` + Job Object + Per-App Stub EXE + Firewall | `~15–40 MB` (0 VM) | Shared host kernel (`L1`) |
| **Tier 1B (`install-bubble`)** | Installers needing Admin / `Program Files` / `HKLM` | Tier 1A + Fake-Admin env (`RunAsInvoker`) + CoW `overlay\fs` & delta Registry hives *(or optional external `Sandboxie-Plus`)* | `~25–60 MB` (0 VM) | Shared host kernel (`L1+`) |
| **Tier 2 (`microvm-gui`)** | Untrusted downloads, `.sys` kernel drivers, Windows services | Windows Sandbox (`.wsb`) / Hyper-V / QEMU-WHPX disposable OS | `~1.5–2.5 GB` | **Full VM boundary (`L3`)** |

---

## 4. Per-Container Directory Layout

```text
<engine_root>/
  keys/                          # Ed25519 engine public/private keys (keep *.priv.pem offline in prod!)
  images/<app_id>/<version>/
    rootfs/                      # Immutable unpacked master copy
    manifest.json                # Source URL (stripped of query secrets), SHA-256, static PE scan summary
    sbom.json                    # File-by-file SHA-256 digest list
    signature.json               # Ed25519 signature over canonical manifest
  containers/<app_id>/
    meta.json                    # Tier, backend, entry EXE, stub EXE, resource caps
    policy.json                  # Host-approved revocable permissions
    virtual_hw_profile.json      # Deterministic seeded synthetic HWID
    firewall_plan.json           # Per-app Defender Firewall rules (targets stub EXE, never shared python.exe!)
    <app_id>.wsb                 # Hardened Tier 2 Windows Sandbox config
    stub/tfl-stub-<app_id>.exe   # Per-app native launcher stub EXE
    overlay/
      fs/{ProgramFiles,ProgramFilesX86,ProgramData,AppData_Local,AppData_Roaming,UserProfile,SystemTemp}/
      reg/{HKLM_delta.json,HKCU_delta.json}
      services_mock/
    snapshots/                   # Instant rollback copies
    logs/broker_audit.jsonl      # Append-only audit log of every HW/device decision
```

---

## 5. Security Certification Gates (`L0`–`L3`) & Red-Team Suite (`U01`–`U10`)

- **`L0` (Prototype):** Signed manifests, schema checks, MCP allowlists, Vault ACLs, encrypted `.tflbak`.
- **`L1` (Hardened Native Windows):** `Low-IL` / `AppContainer`, per-app stub + applied Firewall, Admin-owned RO install root (`F-10`), `JobMemoryLimit` (`F-03`), stdin token pipe (`F-04`).
- **`L2` (Linux Rootless OCI):** `crun` user namespaces, `seccomp`, cgroups v2, headless `wayland-relay` (zero X11).
- **`L3` (MicroVM Untrusted-Grade):** Dedicated Windows Sandbox / Hyper-V / QEMU-WHPX / Firecracker / Kata kernel.

Every build should be tested with harmless canary probes verifying:
`U01` virtual `Program Files`/`HKLM` isolation · `U02` zero host UAC · `U03` 4→1 coalesced popup + stable fake HWID · `U04` `15 s` safe timeout · `U05` anti-screen-grab · `U06` isolated clipboard/hooks · `U07` UIPI `SendMessage` block · `U08` mic/cam/USB deny · `U09` `.sys` driver escalation to Tier 2 · `U10` 1-click wipe leaving zero residue.
