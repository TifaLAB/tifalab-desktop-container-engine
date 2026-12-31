# Important Technical Q&A (Lessons From Real Development)

These are the exact real-world questions asked while designing, hardening, building, and live-testing **TifaLAB Desktop Container Engine** (including our live **Notepad++ v8.9.9.1** `Low-IL` test).

---

### Q1. Can `tifalab-container` isolate *any* Windows desktop app today?
**Honest answer: Almost all standard portable & web-brokered apps are ready now; closed-source installers needing live API hooking are the next milestone.**
- Works today: pre-flight static PE scanning, virtual `Program Files` + `HKLM`/`HKCU` overlay structure, Fake-Admin env (`RunAsInvoker`), per-app native stub EXE (`csc.exe`), real Windows `AppContainer` profiles, real `Low-IL` Restricted Tokens (`S-1-16-4096`), `CreateDesktopW`, Job Objects (`JobMemoryLimit` + `KILL_ON_JOB_CLOSE`), deterministic fake hardware profiles, coalesced approval popup, hardened `.wsb` VM configs, and on-the-fly HTTPS image building.
- **Still needs** a compiled **x86/x64 native C++/Rust hook DLL** (MinHook/Detours) **or** optional external **`Sandboxie-Plus` (`SbieDrv`)** to intercept arbitrary closed-source Win32 file/registry/hardware calls live inside Tier 1, and wiring `AppContainer`/`Low-IL` directly into `TifaLabEngine.start_app()` (which currently calls `spawn_native_isolated()`).
- Kernel drivers (`.sys`), boot-time services, and VPN/TAP adapters **always** require **Tier 2 VM**. Anti-cheat (EAC/Vanguard) and physical USB dongles resist virtualization by design.

---

### Q2. How do we create a normal app inside an image and container?
Two workflows:
1. **First-party / cooperative app (`.tflc`):** Put files in `rootfs/`, define `tifalab.json`, sign with `Ed25519` (`sign`), optionally run `gen-oci`, install (`install`), verify (`reconcile`), and start via `TifaLabEngine.start_app()`.
2. **Third-party desktop app (`.exe` / `.msi` / portable `.zip`):** Either run `scan-installer` → `vendor-init` on a local installer, **or** use `build_image_from_remote_zip()` to download directly into ephemeral quarantine (validating every redirect before connecting via `_SafeRedirectHandler` and stripping URL query secrets), inspect statically with zero execution, sign, provision overlay + `.wsb`, and delete the temporary download. (See [ON_THE_FLY_IMAGES.md](ON_THE_FLY_IMAGES.md).)

---

### Q3. If an app contains a weird `cmd` or virus, is the host protected?
**Depends strictly on which tier is running:**
- **Raw `adapter.py` prototype (`spawn_native_isolated`):** **No for real malware** — runs as the normal user account (best only for signed first-party apps until `AppContainer`/`Low-IL` + Firewall are wired into `start_app()`).
- **Hardened Tier 1 (`Low-IL` / `AppContainer` + per-app stub Firewall + `CreateDesktopW` or `SbieDrv`):** **Mostly yes** against ordinary malware trying to write host folders, alter `HKLM`/Startup, phone home, snoop clipboard, or capture screen — **but NOT zero-day kernel exploits or `.sys` drivers**.
- **Tier 2 (Windows Sandbox `.wsb` / Hyper-V / QEMU-WHPX):** **Yes (strongest).** Runs inside a disposable separate OS kernel with networking, mic, camera, clipboard, and printers OFF. **Always run suspected malware inside Tier 2 only.**

---

### Q4. Can an app inside a container harm `tifalab-container-engine` itself?
- **Unisolated same-user prototype:** Potentially yes (it could try killing same-user PIDs or altering user-writable files), though Engine Desktop already enforces 256-bit token auth (`401`), `F-04` removed tokens from CLI argv (`--stdin-url`), `F-03` added `JobMemoryLimit` against RAM fork-bombs, Vault enforces prefix ACLs, and MCP Mesh blocks SSRF/redirects.
- **Hardened Tier 1 (`Low-IL` / `AppContainer` + Admin-owned RO install root `F-10`):** **No** for normal tampering — lower integrity cannot kill higher-integrity Engine processes, read `keys/`, or overwrite bundles.
- **Tier 2 VM:** **No** — the Engine runs completely outside the VM.

---

### Q5. If an app wants to run `cmd` on the device, can we ask permission first?
- **Brokered paths (Yes today):** `MCP Mesh` enforces closed tool allowlists + `requires_confirmation` click gates; `hw_broker.py` pauses, coalesces, and displays a trusted host popup for all 7 hardware/device categories.
- **Raw Win32 `CreateProcessW("cmd.exe")` inside a closed-source `.exe`:** Python alone cannot intercept that before execution. Enforce it via: (1) a native C++/Rust hook DLL pausing `CreateProcessW` until the Host Popup approves, (2) OS block rules (`AppContainer` + `WDAC`/`AppLocker` or `Sandboxie-Plus`), or (3) a Tier 2 disposable VM where `cmd.exe` cannot touch the host anyway.

---

### Q6. Real Debug Lesson: Why did Notepad++ v8.9.9.1 show `"Load stylers.xml failed"` on its very first `Low-IL` launch?
Because Windows `Low-IL` (`S-1-16-4096`) enforced the write block. On first boot, portable Notepad++ tried to copy `stylers.model.xml` → `stylers.xml` inside `overlay\fs\ProgramFiles\notepad-plus-plus\`, and Windows denied the write because the folder remained `Medium-IL`.
- **Fix:** Pre-seed `langs.xml` and `stylers.xml` from their `*.model.xml` templates inside the signed immutable image `rootfs/` (and re-sign `sbom.json` and `signature.json`).
- **Result:** Notepad++ `8.9.9.1` launched cleanly (`new 1 - Notepad++`, `48 MB` RAM) while remaining kernel-enforced at `Low-IL` (`S-1-16-4096`), verified when a `Low-IL` probe failed to write into host `%APPDATA%\Notepad++`.

---

### Q7. Why did Windows report `VirtualizationFirmwareEnabled: False` even though virtualization was on?
On Windows 10/11, once **Hyper-V, WSL2, or Virtualization-Based Security (Core Isolation)** is active, Windows masks `Win32_Processor.VirtualizationFirmwareEnabled` to `False` while reporting **`Win32_ComputerSystem.HypervisorPresent = True`**.
- **Lesson:** `preflight_probe.py` checks both flags to avoid false BIOS prompts.

---

### Q8. Why not attach Windows Defender Firewall rules to `python.exe`?
Blocking outbound network access on shared `C:\Python\...\python.exe` would block every Python script and engine service on the host.
- **Fix (`F-02`):** Compile a tiny `~4.6 KB` **per-app launcher stub EXE** (`tfl-stub-<app_id>.exe`) using Windows' built-in `.NET` `csc.exe`, and target Defender Firewall rules strictly at that stub (plus the app's own EXEs like `notepad++.exe` / `GUP.exe`).

---

### Q9. Why can't user-mode hooks mask `CPUID`?
On x86 CPUs, `CPUID` is an **unprivileged hardware instruction** that executes straight on the silicon without calling any Windows API. Only a **Tier 2 VM hypervisor** can intercept and spoof raw `CPUID`.

---

### Q10. Why keep `Sandboxie-Plus` external instead of embedding it?
`Sandboxie-Plus` (`SbieDrv` kernel minifilter) is **GPLv3** — very powerful (`~95%+` MSI/`Program Files` compatibility), but statically embedding GPLv3 code would contaminate the core license boundary (`PolyForm-Noncommercial-1.0.0` / commercial dual-licensing). Driving it strictly as an **optional, separately installed external companion** via generated `Sandboxie.ini` keeps the license boundary clean.
