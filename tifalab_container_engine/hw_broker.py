# -*- coding: utf-8 -*-
"""
Phase 4 Smart Hardware & Capability Approval Broker + Trusted Host Popup (closes F-06).

Features:
  1. Deterministic HMAC-SHA256 seeded `virtual_hw_profile.json` per container
     (consistent across restarts so vendor licensing stays happy without leaking real HWIDs!).
  2. 7 Hardware/Device Categories with plain-English risk metadata & safe timeout defaults:
       system_identity, cpu_memory, storage_volumes, network_location,
       gpu_display, peripherals_usb, privacy_capture
  3. Anti-spam Request Coalescer (`coalesce_ms = 250 ms` merges burst queries into ONE popup!).
  4. 5 Host Decisions:
       allow_virtual | allow_real_once | allow_real_remember | deny | kill_quarantine
  5. Real Host-Drawn Trusted Approval Popup (Tkinter, TopMost, accent seal, live countdown).
  6. Token-authenticated loopback BrokerIPCServer + full JSONL audit log & 1-click revocation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


HARDWARE_CATEGORIES: Dict[str, Dict[str, str]] = {
    "system_identity": {
        "label": "System Identity / HWID",
        "risk": "medium",
        "safe_default": "allow_virtual",
        "why": "MachineGuid, BIOS UUID, motherboard serial (often used for licensing or fingerprinting).",
    },
    "cpu_memory": {
        "label": "CPU & Memory Specs",
        "risk": "low",
        "safe_default": "allow_virtual",
        "why": "Processor name, core count, and RAM size (note: raw x86 CPUID needs Tier 2 VM).",
    },
    "storage_volumes": {
        "label": "Storage & Disk Serials",
        "risk": "medium",
        "safe_default": "allow_virtual",
        "why": "Disk serial number, volume GUID, and drive metadata.",
    },
    "network_location": {
        "label": "Network & Location",
        "risk": "medium",
        "safe_default": "allow_virtual",
        "why": "Adapter MAC address, Wi-Fi SSID, and geolocation APIs.",
    },
    "gpu_display": {
        "label": "GPU & Display Info",
        "risk": "low",
        "safe_default": "allow_virtual",
        "why": "Graphics adapter name, VRAM, resolution, and monitor EDID serial.",
    },
    "peripherals_usb": {
        "label": "USB / COM / Bluetooth / Printers",
        "risk": "high",
        "safe_default": "deny",
        "why": "External USB devices, dongles, serial ports, Bluetooth, or host printers.",
    },
    "privacy_capture": {
        "label": "Camera / Mic / Screen Capture",
        "risk": "critical",
        "safe_default": "deny",
        "why": "Webcam video, microphone audio, system loopback, or host screen pixels.",
    },
}

VALID_DECISIONS = ("allow_virtual", "allow_real_once", "allow_real_remember", "deny", "kill_quarantine")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hmac_hex(seed: bytes, tag: str) -> str:
    return hmac.new(seed, tag.encode("utf-8"), hashlib.sha256).hexdigest()


def _fmt_uuid(hex32: str) -> str:
    return f"{hex32[0:8]}-{hex32[8:12]}-4{hex32[13:16]}-a{hex32[17:20]}-{hex32[20:32]}"


def generate_virtual_hw_profile(app_id: str, seed_secret: str) -> Dict[str, Any]:
    """
    Generate a deterministic, validly-formatted fake hardware profile per container.
    Re-running with the same `(app_id, seed_secret)` produces byte-identical serials!
    """
    seed = hashlib.sha256(f"tifalab-hw-v1:{app_id}:{seed_secret}".encode("utf-8")).digest()
    mac_raw = _hmac_hex(seed, "mac")
    # Force locally-administered unicast MAC (bit 1 = 1, bit 0 = 0 -> second hex digit '2')
    mac_bytes = [f"{mac_raw[0]}2", mac_raw[2:4], mac_raw[4:6], mac_raw[6:8], mac_raw[8:10], mac_raw[10:12]]
    disk_hex = _hmac_hex(seed, "disk")[:12].upper()
    mb_hex = _hmac_hex(seed, "baseboard")[:10].upper()
    prod_hex = _hmac_hex(seed, "product")
    comp_hex = _hmac_hex(seed, "computer")[:6].upper()
    vol_hex = _hmac_hex(seed, "vol")[:8].upper()

    return {
        "schema_version": "1.0",
        "app_id": app_id,
        "profile_seed_id": _hmac_hex(seed, "seed_id")[:16],
        "generated_at": _utc_now(),
        "system_identity": {
            "machine_guid": _fmt_uuid(_hmac_hex(seed, "machine_guid")),
            "bios_uuid": _fmt_uuid(_hmac_hex(seed, "bios_uuid")),
            "baseboard_serial": f"TFL-MB-{mb_hex}",
            "computer_name": f"TFLBOX-{comp_hex}",
            "product_id": f"{int(prod_hex[0:5], 16) % 90000 + 10000}-{int(prod_hex[5:10], 16) % 90000 + 10000}-{int(prod_hex[10:15], 16) % 90000 + 10000}-AAOEM",
            "os_install_date_unix": 1704067200 + (int(_hmac_hex(seed, "install")[:6], 16) % 15000000),
        },
        "cpu_memory": {
            "brand_string": "Virtual Generic x64 Processor @ 2.40GHz",
            "logical_cores": 4,
            "total_ram_mb": 8192,
            "cpuid_masking_note": "Raw unprivileged x86 CPUID requires Tier 2 MicroVM to mask fully.",
        },
        "storage_volumes": {
            "system_disk_serial": f"TFLDISK-{disk_hex}",
            "system_volume_guid": f"\\\\?\\Volume{{{_fmt_uuid(_hmac_hex(seed, 'vol_guid'))}}}\\",
            "volume_serial_hex": f"{vol_hex[:4]}-{vol_hex[4:]}",
        },
        "network_location": {
            "mac_address": ":".join(mac_bytes).upper(),
            "adapter_description": "TifaLAB Virtual Ethernet Adapter",
            "wifi_ssid": "",
            "gps_enabled": False,
        },
        "gpu_display": {
            "adapter_name": "TifaLAB Virtual Display Adapter",
            "vram_mb": 2048,
            "monitor_edid_serial": f"TFLMON-{_hmac_hex(seed, 'edid')[:8].upper()}",
            "resolution": "1920x1080",
        },
        "peripherals_usb": {
            "usb_devices": [],
            "com_ports": [],
            "bluetooth_adapters": [],
            "printers": [],
        },
        "privacy_capture": {
            "cameras": [],
            "microphones": [],
            "allow_system_audio": False,
            "allow_screen_capture": False,
        },
    }


@dataclass
class HardwareQuery:
    category: str
    api_name: str
    detail: str = ""
    pid: int = 0
    process_name: str = ""
    nonce: str = field(default_factory=lambda: secrets.token_hex(12))


@dataclass
class _PendingEntry:
    query: HardwareQuery
    event: threading.Event = field(default_factory=threading.Event)
    result: Dict[str, Any] = field(default_factory=dict)


PromptCallback = Callable[[List[Dict[str, Any]], str, int], Dict[str, str]]


class HardwareBrokerEngine:
    """
    Policy engine + 250ms request coalescer + JSONL audit logger for one container.
    Thread-safe: multiple concurrent API queries inside a 250ms window are batched
    into ONE popup callback!
    """

    def __init__(
        self,
        app_id: str,
        policy_path: Path,
        hw_profile_path: Path,
        audit_log_path: Path,
        prompt_callback: Optional[PromptCallback] = None,
        kill_callback: Optional[Callable[[str], None]] = None,
        coalesce_ms: int = 250,
        timeout_sec: int = 15,
    ) -> None:
        self.app_id = app_id
        self.policy_path = Path(policy_path).resolve()
        self.hw_profile_path = Path(hw_profile_path).resolve()
        self.audit_log_path = Path(audit_log_path).resolve()
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.prompt_callback = prompt_callback
        self.kill_callback = kill_callback
        self.coalesce_ms = max(50, int(coalesce_ms))
        self.timeout_sec = max(3, int(timeout_sec))

        self._lock = threading.Lock()
        self._session_grants: Dict[str, str] = {}
        self._pending: List[_PendingEntry] = []
        self._flush_timer: Optional[threading.Timer] = None
        self.popup_count = 0

    def _load_policy(self) -> Dict[str, Any]:
        if self.policy_path.is_file():
            return json.loads(self.policy_path.read_text(encoding="utf-8"))
        return {"schema_version": "1.0", "app_id": self.app_id, "remembered_grants": {}}

    def _save_policy(self, policy: Dict[str, Any]) -> None:
        policy["updated_at"] = _utc_now()
        self.policy_path.parent.mkdir(parents=True, exist_ok=True)
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

    def load_virtual_profile(self) -> Dict[str, Any]:
        return json.loads(self.hw_profile_path.read_text(encoding="utf-8"))

    def _log_audit(self, q: HardwareQuery, decision: str, source: str) -> None:
        rec = {
            "ts": _utc_now(),
            "app_id": self.app_id,
            "nonce": q.nonce,
            "pid": q.pid,
            "process": q.process_name,
            "category": q.category,
            "api_name": q.api_name,
            "detail": q.detail,
            "risk": HARDWARE_CATEGORIES.get(q.category, {}).get("risk", "high"),
            "decision": decision,
            "source": source,
        }
        with self.audit_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    def _materialize_response(self, category: str, decision: str, real_value: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if decision == "kill_quarantine":
            if self.kill_callback:
                self.kill_callback(f"User chose Kill & Quarantine on {category}")
            return {"allowed": False, "decision": decision, "terminated": True, "data": {}}
        if decision == "deny":
            return {"allowed": False, "decision": decision, "error": "ERROR_ACCESS_DENIED", "data": {}}
        if decision == "allow_virtual":
            prof = self.load_virtual_profile()
            return {"allowed": True, "decision": decision, "spoofed": True, "data": prof.get(category, {})}
        # allow_real_once / allow_real_remember
        return {"allowed": True, "decision": decision, "spoofed": False, "data": real_value or {}}

    def request_access(self, query: HardwareQuery, real_value: Optional[Dict[str, Any]] = None, wait_timeout_sec: Optional[float] = None) -> Dict[str, Any]:
        """
        Check remembered/session grants first; otherwise coalesce for `coalesce_ms` and
        prompt the trusted Host UI (auto-resolving safely if unattended!).
        """
        if query.category not in HARDWARE_CATEGORIES:
            self._log_audit(query, "deny", "unknown_category")
            return self._materialize_response(query.category, "deny")

        with self._lock:
            pol = self._load_policy()
            remembered = pol.get("remembered_grants", {}).get(query.category)
            if remembered in VALID_DECISIONS:
                self._log_audit(query, remembered, "remembered_policy")
                return self._materialize_response(query.category, remembered, real_value)
            sess = self._session_grants.get(query.category)
            if sess in VALID_DECISIONS:
                self._log_audit(query, sess, "session_grant")
                return self._materialize_response(query.category, sess, real_value)

            entry = _PendingEntry(query=query)
            self._pending.append(entry)
            if self._flush_timer is None:
                self._flush_timer = threading.Timer(self.coalesce_ms / 1000.0, self._flush_batch)
                self._flush_timer.daemon = True
                self._flush_timer.start()

        timeout = float(wait_timeout_sec if wait_timeout_sec is not None else self.timeout_sec + 2)
        if not entry.event.wait(timeout=timeout):
            safe_dec = HARDWARE_CATEGORIES[query.category]["safe_default"]
            self._log_audit(query, safe_dec, "timeout_safe_default")
            return self._materialize_response(query.category, safe_dec, real_value)

        dec = entry.result.get("decision", HARDWARE_CATEGORIES[query.category]["safe_default"])
        return self._materialize_response(query.category, dec, real_value)

    def _flush_batch(self) -> None:
        with self._lock:
            batch = self._pending[:]
            self._pending.clear()
            self._flush_timer = None
        if not batch:
            return

        # Group queries by category so the popup stays compact & readable
        grouped_map: Dict[str, Dict[str, Any]] = {}
        for item in batch:
            cat = item.query.category
            meta = HARDWARE_CATEGORIES[cat]
            grp = grouped_map.setdefault(cat, {
                "category": cat,
                "label": meta["label"],
                "risk": meta["risk"],
                "why": meta["why"],
                "safe_default": meta["safe_default"],
                "count": 0,
                "apis": [],
                "process_name": item.query.process_name or "container-process",
                "pid": item.query.pid,
            })
            grp["count"] += 1
            if item.query.api_name not in grp["apis"]:
                grp["apis"].append(item.query.api_name)

        grouped_list = list(grouped_map.values())
        decisions: Dict[str, str] = {}
        source = "auto_safe_no_ui"
        if self.prompt_callback is not None:
            self.popup_count += 1
            try:
                decisions = self.prompt_callback(grouped_list, self.app_id, self.timeout_sec) or {}
                source = "host_popup"
            except Exception:
                decisions = {}
                source = "popup_error_safe_default"

        with self._lock:
            pol = self._load_policy()
            pol_changed = False
            for item in batch:
                cat = item.query.category
                chosen = decisions.get(cat) or HARDWARE_CATEGORIES[cat]["safe_default"]
                if chosen not in VALID_DECISIONS:
                    chosen = HARDWARE_CATEGORIES[cat]["safe_default"]
                if chosen == "allow_real_remember":
                    pol.setdefault("remembered_grants", {})[cat] = "allow_real_remember"
                    pol_changed = True
                elif chosen == "allow_virtual":
                    # Remember virtual default for this session so installers don't re-prompt endlessly
                    self._session_grants[cat] = "allow_virtual"
                elif chosen == "deny":
                    self._session_grants[cat] = "deny"
                self._log_audit(item.query, chosen, source)
                item.result["decision"] = chosen
                item.event.set()
            if pol_changed:
                self._save_policy(pol)

    def revoke_grant(self, category: str) -> Dict[str, Any]:
        """Revoke any remembered or session grant for `category`."""
        with self._lock:
            self._session_grants.pop(category, None)
            pol = self._load_policy()
            removed = pol.get("remembered_grants", {}).pop(category, None)
            self._save_policy(pol)
        return {"app_id": self.app_id, "category": category, "revoked": removed is not None}

    def get_audit_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not self.audit_log_path.is_file():
            return []
        lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
        out = []
        for ln in lines[-max(1, limit) :]:
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return out


class BrokerIPCServer:
    """Loopback token-authenticated IPC server bridging container stub/shims to the Host Broker."""

    def __init__(self, broker: HardwareBrokerEngine, host: str = "127.0.0.1", port: int = 0) -> None:
        self.broker = broker
        self.token = secrets.token_hex(32)
        self.host = host
        self._server = self._build_server(host, port)
        self.port = int(self._server.server_address[1])
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def _build_server(self, host: str, port: int) -> ThreadingHTTPServer:
        broker = self.broker
        expected_tok = self.token

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, data: Dict[str, Any]) -> None:
                raw = json.dumps(data).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/ipc/hw-profile":
                    self._send(404, {"error": "not_found"})
                    return
                got = self.headers.get("X-TifaLAB-Broker-Token", "")
                if not hmac.compare_digest(got, expected_tok):
                    self._send(401, {"error": "unauthorized"})
                    return
                prof = broker.load_virtual_profile()
                self._send(200, {"app_id": broker.app_id, "spoofed": True, "profile": prof})

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/ipc/hw-request":
                    self._send(404, {"error": "not_found"})
                    return
                got = self.headers.get("X-TifaLAB-Broker-Token", "")
                if not hmac.compare_digest(got, expected_tok):
                    self._send(401, {"error": "unauthorized"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 65536:
                        raise ValueError("Invalid body size")
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    q = HardwareQuery(
                        category=str(body.get("category", "")),
                        api_name=str(body.get("api_name", "")),
                        detail=str(body.get("detail", "")),
                        pid=int(body.get("pid", 0) or 0),
                        process_name=str(body.get("process_name", "")),
                    )
                    res = broker.request_access(q, real_value=body.get("real_value"))
                    self._send(200, res)
                except Exception as exc:
                    self._send(400, {"error": str(exc)})

        return ThreadingHTTPServer((host, port), Handler)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class HardwareBrokerClient:
    """Zero-dependency client helper used by cooperative containers to query the Host Broker."""

    def __init__(self, base_url: str, token: str, timeout_sec: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_sec = float(timeout_sec)

    @classmethod
    def from_env(cls) -> Optional["HardwareBrokerClient"]:
        import os

        url = os.environ.get("TIFALAB_BROKER_URL", "").strip()
        tok = os.environ.get("TIFALAB_BROKER_TOKEN", "").strip()
        if not url or not tok:
            return None
        return cls(url, tok)

    def get_virtual_profile(self) -> Dict[str, Any]:
        import urllib.request

        req = urllib.request.Request(
            f"{self.base_url}/ipc/hw-profile",
            headers={"X-TifaLAB-Broker-Token": self.token},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def request_access(self, category: str, api_name: str, detail: str = "", process_name: str = "") -> Dict[str, Any]:
        import os
        import urllib.request

        payload = json.dumps({
            "category": category,
            "api_name": api_name,
            "detail": detail,
            "pid": os.getpid(),
            "process_name": process_name,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/ipc/hw-request",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-TifaLAB-Broker-Token": self.token,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))


def get_native_hook_coverage() -> Dict[str, Any]:
    """Report transparent native API-hooking status honestly per OS."""
    return {
        "cooperative_broker_ipc": True,
        "windows": {
            "native_dll_compiled": False,
            "planned_mechanism": "MinHook/Detours x86/x64 DLL (or external Sandboxie-Plus SbieDrv)",
            "target_apis": [
                "RegQueryValueExW(MachineGuid)",
                "GetSystemFirmwareTable",
                "GetAdaptersAddresses",
                "GetVolumeInformationW",
                "waveInOpen",
                "capCreateCaptureWindowW",
                "GetClipboardData",
                "CreateProcessW",
            ],
        },
        "linux": {
            "native_hook_compiled": False,
            "planned_mechanism": "LD_PRELOAD shim + Flatpak/XDG portal + eBPF/seccomp",
        },
        "macos": {
            "native_hook_compiled": False,
            "planned_mechanism": "Endpoint Security / TCC + Seatbelt profile",
        },
    }


def show_host_approval_popup(
    grouped_requests: List[Dict[str, Any]],
    app_id: str,
    timeout_sec: int = 15,
    accent_color: str = "#0284C7",
) -> Dict[str, str]:
    """
    Trusted Host-Drawn Interactive Approval Popup (Tkinter TopMost).
    Runs STRICTLY in the Host Control Plane process — never inside the container desktop!
    """
    import tkinter as tk

    result: Dict[str, str] = {g["category"]: g["safe_default"] for g in grouped_requests}
    remaining = [int(timeout_sec)]
    vars_map: Dict[str, tk.StringVar] = {}

    root = tk.Tk()
    root.title(f"TifaLAB Permission Request — {app_id}")
    root.attributes("-topmost", True)
    root.resizable(False, False)
    root.configure(bg="#F8FAFC")

    # Accent security seal header
    hdr = tk.Frame(root, bg=accent_color, padx=16, pady=10)
    hdr.pack(fill="x")
    tk.Label(
        hdr,
        text=f"Hardware & Capability Request  ·  Container: {app_id}",
        bg=accent_color,
        fg="#FFFFFF",
        font=("Segoe UI", 11, "bold"),
    ).pack(anchor="w")
    tk.Label(
        hdr,
        text="Host-drawn trusted prompt (isolated apps cannot spoof or click this window).",
        bg=accent_color,
        fg="#E0F2FE",
        font=("Segoe UI", 8),
    ).pack(anchor="w")

    body = tk.Frame(root, bg="#F8FAFC", padx=16, pady=12)
    body.pack(fill="both", expand=True)

    risk_colors = {"low": "#047857", "medium": "#B45309", "high": "#C2410C", "critical": "#B91C1C"}
    for g in grouped_requests:
        card = tk.Frame(body, bg="#FFFFFF", bd=1, relief="solid", padx=12, pady=8)
        card.pack(fill="x", pady=4)
        top = tk.Frame(card, bg="#FFFFFF")
        top.pack(fill="x")
        tk.Label(top, text=f"{g['label']}  ({g['count']} query)", bg="#FFFFFF", fg="#0F172A", font=("Segoe UI", 9, "bold")).pack(side="left")
        rcol = risk_colors.get(g["risk"], "#334155")
        tk.Label(top, text=g["risk"].upper(), bg=rcol, fg="#FFFFFF", font=("Segoe UI", 7, "bold"), padx=6, pady=1).pack(side="right")
        tk.Label(card, text=f"{g['why']}  APIs: {', '.join(g['apis'][:4])}", bg="#FFFFFF", fg="#475569", font=("Segoe UI", 8), wraplength=520, justify="left").pack(anchor="w", pady=(3, 5))

        var = tk.StringVar(value=g["safe_default"])
        vars_map[g["category"]] = var
        opts = tk.Frame(card, bg="#FFFFFF")
        opts.pack(anchor="w")
        for text, val in (
            ("Virtual / Spoofed (Safe)", "allow_virtual"),
            ("Allow Real (Once)", "allow_real_once"),
            ("Allow Real (Remember)", "allow_real_remember"),
            ("Deny", "deny"),
        ):
            tk.Radiobutton(opts, text=text, variable=var, value=val, bg="#FFFFFF", fg="#1E293B", font=("Segoe UI", 8)).pack(side="left", padx=(0, 8))

    footer = tk.Frame(root, bg="#F1F5F9", padx=16, pady=10)
    footer.pack(fill="x")
    timer_lbl = tk.Label(footer, text=f"Auto-safe default in {remaining[0]}s", bg="#F1F5F9", fg="#475569", font=("Segoe UI", 8))
    timer_lbl.pack(side="left")

    def _apply_and_close() -> None:
        for cat, v in vars_map.items():
            result[cat] = v.get()
        root.destroy()

    def _safe_defaults() -> None:
        for g in grouped_requests:
            result[g["category"]] = g["safe_default"]
        root.destroy()

    def _kill() -> None:
        for g in grouped_requests:
            result[g["category"]] = "kill_quarantine"
        root.destroy()

    tk.Button(footer, text="Apply Selected", command=_apply_and_close, bg="#0284C7", fg="#FFFFFF", font=("Segoe UI", 9, "bold"), padx=12, relief="flat").pack(side="right", padx=(6, 0))
    tk.Button(footer, text="Safe Defaults", command=_safe_defaults, bg="#E2E8F0", fg="#0F172A", font=("Segoe UI", 9), padx=10, relief="flat").pack(side="right", padx=(6, 0))
    tk.Button(footer, text="Kill & Quarantine", command=_kill, bg="#DC2626", fg="#FFFFFF", font=("Segoe UI", 9, "bold"), padx=10, relief="flat").pack(side="right")

    def _tick() -> None:
        remaining[0] -= 1
        if remaining[0] <= 0:
            _safe_defaults()
            return
        timer_lbl.configure(text=f"Auto-safe default in {remaining[0]}s")
        root.after(1000, _tick)

    root.after(1000, _tick)
    root.mainloop()
    return result
