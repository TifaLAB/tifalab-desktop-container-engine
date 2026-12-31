# Creating & Downloading Container Images on the Fly

This guide explains **both** ways to turn desktop software into verified, reusable container images **without polluting your host OS**:
1. From a **local desktop app or installer** (`.exe`, `.msi`, folder)
2. By **downloading directly from an HTTPS release URL** into an ephemeral quarantine and deleting the temporary download automatically

---

## Method A — Create an Image From Any Local Desktop App or Installer

### Step 1: Static Inspection (No Execution)
```powershell
python -m tifalab_container_engine scan-installer path\to\AcmeSetup.exe
```
`preflight_probe.py` inspects:
- Architecture (`x86`, `x64`, `arm64`)
- Authenticode signature table presence
- Embedded `RT_MANIFEST` elevation (`asInvoker`, `highestAvailable`, `requireAdministrator`)
- Installer framework (`Inno Setup`, `NSIS`, `MSI`, `WiX`, `Squirrel/Electron`)
- Win32 imports (services, drivers, hooks, screen capture, hardware fingerprinting, camera/mic)
- Bundled `.sys` kernel driver files (triggers escalation to `tier2-microvm-gui`)

### Step 2: Provision the Isolated Container Bubble
```powershell
python -m tifalab_container_engine --root .\engine_state vendor-init acme-app path\to\AcmeSetup.exe --name "Acme App" --egress deny-all
```
What this automatically creates inside `.\engine_state\containers\acme-app\`:
- Full virtual `overlay\fs\` tree (`ProgramFiles`, `ProgramFilesX86`, `ProgramData`, `AppData_Local`, `AppData_Roaming`, `UserProfile`, `SystemTemp`)
- Empty virtual `HKLM_delta.json` and `HKCU_delta.json`
- Deterministic `virtual_hw_profile.json` + revocable `policy.json`
- Per-app native stub launcher (`stub\tfl-stub-acme-app.exe`) for isolated Defender Firewall rules
- Hardened `Sandboxie-Plus` profile (run `vendor-sbie acme-app` to print it)

### Step 3: Snapshot, Rollback, or 1-Click Clean Wipe
- Snapshot a clean state after setup so you can roll back instantly (`VendorContainerBubble.create_snapshot()` / `rollback_snapshot()`).
- Delete everything cleanly with **zero leftover host files or registry keys**:
```powershell
python -m tifalab_container_engine --root .\engine_state vendor-wipe acme-app --delete-appcontainer
```

---

## Method B — Download and Build an Image on the Fly

Use `tifalab_container_engine.remote_image_builder.build_image_from_remote_zip()` to pull an official portable archive **straight into a disposable quarantine**, verify it, build an **Ed25519-signed immutable image**, and **delete the raw download immediately**:

```python
from pathlib import Path
from tifalab_container_engine.remote_image_builder import build_image_from_remote_zip

result = build_image_from_remote_zip(
    url="https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.portable.x64.zip",
    app_id="notepad-plus-plus",
    version="8.9.9.1",
    engine_root=Path(r".\engine_state"),
    entry_exe_name="notepad++.exe",
    display_name="Notepad++ 8.9.9.1",
    expected_sha256="cbcefa34677e10fe6dd19802f7d6b3b9860cd6de62afeaae7680e09c51b47779",
    portable_local_conf=True,
    egress_mode="deny-all",
)
print(result["image_dir"], "quarantine shredded:", result["quarantine_shredded"])
```

### Safety Pipeline Running Automatically Behind the Scenes
1. **Strict HTTPS and SSRF checks:** Blocks `http://`, `file://`, private LAN IPs (`10.x`, `192.168.x`), loopback (`127.0.0.1`), and link-local addresses (`169.254.x.x`), validating every HTTP 30x redirect target before connecting via `_SafeRedirectHandler`. Query strings and fragments are stripped from both `source_url` and `source_final_url` in `manifest.json` so short-lived CDN tokens are not persisted.
2. **Hard Size Cap & SHA-256 Verification:** Streams up to `256 MiB` max while computing SHA-256; rejects immediately on mismatch if `expected_sha256` is provided.
3. **Anti-Zip-Bomb / Zip-Slip / Symlink Extraction:** Rejects `..`, leading `/`, Windows `:` streams, Unix symlinks, `> 5,000` files, or `> 512 MiB` uncompressed output.
4. **Static PE scan (no execution):** Runs `scan_installer_risk()` across every `.exe` inside the unpacked archive and flags any `.sys` drivers.
5. **Immutable Signed Image Creation:** Saves `rootfs/`, `sbom.json` (every file's SHA-256), `manifest.json`, and `signature.json` (**Ed25519**) under `images/<app_id>/<version>/`.
6. **Ready-to-Launch Container + Tier 2 `.wsb`:** Populates `containers/<app_id>/overlay/`, compiles `tfl-stub-<app_id>.exe`, generates `firewall_plan.json`, and writes `<app_id>.wsb` for Windows Sandbox.
7. **Quarantine cleanup (`finally:`):** Deletes `.quarantine/<nonce>/` via `shutil.rmtree` even when scanning or extraction fails, preventing stale archives from remaining on disk. *(The JSON field `quarantine_shredded` is retained as a legacy alias.)*

> **Extra Tip for Untrusted Downloads:** If a real malware scanner or Docker Linux daemon is active, run the unpack + static scan step inside an ephemeral `--network=none` Linux container too so even an archive-parser bug cannot reach Windows.

---

## Registering Your Image Root in Engine Desktop UI
Engine Desktop reads `<engine_root>` automatically. To display containers stored in another directory (like a dedicated `D:\MyContainers` folder), create `<engine_root>\universal_roots.json`:
```json
{
  "roots": ["D:\\MyContainers"]
}
```
*(Or set the environment variable `TIFALAB_UNIVERSAL_ROOTS` using `;` on Windows or `:` on Linux/macOS.)*
