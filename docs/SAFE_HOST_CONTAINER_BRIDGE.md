# Host–Container Bridges

**Golden rule:** An isolated container gets **zero automatic access** to the host. Every single crossing between the **Host OS** and the **Container Image** — whether **one-way** or **two-way** — must pass through a **typed, auditable, permission-gated bridge**.

---

## 1. What Is NEVER Bridged by Default
- Host `%USERPROFILE%`, Desktop, Documents, Downloads, `.ssh`, `.aws`, or browser profiles
- Real `C:\Program Files`, `C:\ProgramData`, `HKLM\SOFTWARE`, `Start Menu`, or `Startup`
- Raw X11 display sockets (`/tmp/.X11-unix`) or `docker.sock`
- Silent continuous clipboard polling
- Silent microphone, webcam, system audio loopback, USB dongles, or screen capture
- Unfiltered outbound internet or LAN/localhost (`127.0.0.1`, `192.168.x.x`, `169.254.169.254`)

---

## 2. One-Way Bridges (Host → Container)

| Bridge | How It Works | Security Rule |
| --- | --- | --- |
| **Tier 1 File Import (`<= 200 MB`)** | User picks ONE file → `io_broker.import_host_file()` copies it into `cas-vault-v1/.staging/` → SHA-256 verify → atomic rename | Container **never** sees the host path or parent folder |
| **Tier 2 Large File Lease (`> 200 MB`)** | User approves ONE large file → single-file **read-only (`:ro`) capability lease** recorded in `broker.sqlite` | Zero-copy & instant; revoked immediately when job exits (`revoke_import_cap()`) |
| **Clipboard Paste-Once (`ClipboardBrokerGate`)** | Host user clicks **Paste Once** (`Ctrl+Shift+V`) → arms an expiring (`10 s`) **single-use sanitized ticket** (strips control bytes, caps at `256 KiB`) | Container reads it **exactly once**; subsequent `GetClipboardData()` polls see only the container's private buffer |

---

## 3. One-Way Bridge (Container → Host)

| Bridge | How It Works | Security Rule |
| --- | --- | --- |
| **Tier 3 Streaming Export (`export_to_host`)** | User picks destination via native Save dialog → engine streams blob from `cas-vault-v1` → writes `file.part` → verifies SHA-256 → atomic `os.replace()` | Container **cannot** choose host destination path or silently overwrite host files; prefix ACL blocks cross-app reads |

---

## 4. Two-Way Controlled Bridges

### A. Hardware & Capability Approval Broker (`hw_broker.py` + `contracts/broker-ipc.schema.json`)
- **Transport:** Token-authenticated loopback HTTP (`X-TifaLAB-Broker-Token`, 256-bit random, constant-time `hmac.compare_digest`) or DACL-restricted Windows named pipe (`\\.\pipe\tfl-broker-<id>`).
- **Anti-Spam Coalescing (`250 ms`):** Bursts of 20+ installer queries merge into **one grouped popup card**.
- **5 Explicit Host Decisions:**
  1. `allow_virtual` *(recommended for IDs)* — returns deterministic HMAC-SHA256 fake identity (`MachineGuid`, BIOS UUID, disk serial, locally-administered MAC `x2:..`)
  2. `allow_real_once` — grants real value for this single call only
  3. `allow_real_remember` — persists revocable grant in `policy.json`
  4. `deny` — returns `ERROR_ACCESS_DENIED` or empty device list
  5. `kill_quarantine` — immediately terminates Job Object / VM and records audit event
- **Safe Timeout (`15 s`):** Unattended prompts fall back to `allow_virtual` (Low/Medium IDs) or `deny` (USB / Camera / Mic / Screen).
- **Full Auditability:** Every request and decision appends to `logs/broker_audit.jsonl`.

### B. Scoped AI / Agent Bridge (`mcp_mesh.py`)
- Closed JSON tool allowlist declared in `tifalab.json` (`mcp.tools[]`).
- Per-session Ed25519 scoped token, rate limits, DNS/IP SSRF blocking (rejects loopback/RFC1918/link-local), no HTTP redirects.
- Any `write` or `privileged` tool requires an explicit `requires_confirmation` human approval gate.

### C. GUI Window & Recovery Bridge (`host_shell.py`)
- Web-brokered UIs bind strictly to `127.0.0.1:<ephemeral>` with per-session 256-bit token passed over **`stdin` pipe** (zero argv token leak — `F-04`).
- Strict `Content-Security-Policy` blocking `unsafe-eval`.
- On crash or contract mismatch, displays an embedded local recovery page (Restart / Repair / Rollback N-1 / Export Logs).

### D. Command Execution Approval Bridge (Recommended Pattern)
For raw `cmd.exe` / `powershell.exe` execution inside third-party binaries, add an 8th category (`process_exec`) to the exact same `hw_broker.py` popup showing the **full command line**, enforced via either:
1. A compiled **x86/x64 native hook DLL** (`CreateProcessW` / `ShellExecuteExW` detour) pausing the thread until approved, **or**
2. OS block policy (`AppContainer` + `WDAC`/`AppLocker` or `Sandboxie-Plus`), **or**
3. **Tier 2 VM** (commands execute inside the disposable guest OS).

---

## 5. Declaring Bridge Rules in `tifalab.vendor-app.schema.json` (Example)
```json
{
  "gui_isolation": {
    "isolated_desktop": true,
    "uipi_low_integrity": true,
    "clipboard_mode": "paste-once-broker",
    "block_screen_capture": true,
    "block_global_hooks": true
  },
  "hardware_policy": {
    "mode": "prompt-coalesced",
    "timeout_sec": 15,
    "coalesce_ms": 250,
    "categories": {
      "system_identity": "allow_virtual",
      "network_location": "prompt",
      "peripherals_usb": "deny",
      "privacy_capture": "deny"
    }
  },
  "network": {
    "egress_mode": "deny-all",
    "block_rfc1918": true
  }
}
```
