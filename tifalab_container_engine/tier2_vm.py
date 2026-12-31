# -*- coding: utf-8 -*-
"""
Phase 5 Tier 2 Disposable MicroVM / Windows Sandbox Backend.

Generates hardened zero-trust Windows Sandbox (`.wsb`) and QEMU-WHPX launch plans
for untrusted executables, `.sys` kernel driver installers, and high-risk GUI apps.
Automatically checks BIOS VT-x, RAM, and free disk via `preflight_probe.probe_host_capabilities()`.
"""
from __future__ import annotations

import html
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import psutil

from .preflight_probe import probe_host_capabilities


def generate_windows_sandbox_wsb(
    app_id: str,
    staging_dir: Path,
    out_wsb_path: Path,
    memory_mb: int = 2048,
    allow_networking: bool = False,
    allow_audio_input: bool = False,
    allow_video_input: bool = False,
    allow_clipboard: bool = False,
    allow_printers: bool = False,
    auto_command: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Create a hardened Windows Sandbox `.wsb` config where:
      - Only a dedicated single-app staging folder is mapped (Read-Only!).
      - Clipboard, Audio Input (Mic), Video Input (Camera), Printers, and Networking
        are ALL DISABLED by default.
      - Host `%USERPROFILE%`, real `Program Files`, and Registry are 100% invisible.
    """
    caps = probe_host_capabilities(out_wsb_path.anchor or None)
    staging = Path(staging_dir).resolve()
    staging.mkdir(parents=True, exist_ok=True)
    out_wsb = Path(out_wsb_path).resolve()
    out_wsb.parent.mkdir(parents=True, exist_ok=True)

    mem_clamped = max(1024, min(int(memory_mb), 8192))
    esc_host = html.escape(str(staging))
    esc_guest = r"C:\Users\WDAGUtilityAccount\Desktop\TifaLAB_In"

    lines = [
        "<Configuration>",
        "  <VGpu>Enable</VGpu>",
        f"  <Networking>{'Default' if allow_networking else 'Disable'}</Networking>",
        "  <MappedFolders>",
        "    <MappedFolder>",
        f"      <HostFolder>{esc_host}</HostFolder>",
        f"      <SandboxFolder>{esc_guest}</SandboxFolder>",
        "      <ReadOnly>true</ReadOnly>",
        "    </MappedFolder>",
        "  </MappedFolders>",
        f"  <AudioInput>{'Enable' if allow_audio_input else 'Disable'}</AudioInput>",
        f"  <VideoInput>{'Enable' if allow_video_input else 'Disable'}</VideoInput>",
        "  <ProtectedClient>Enable</ProtectedClient>",
        f"  <PrinterRedirection>{'Enable' if allow_printers else 'Disable'}</PrinterRedirection>",
        f"  <ClipboardRedirection>{'Default' if allow_clipboard else 'Disable'}</ClipboardRedirection>",
        f"  <MemoryInMB>{mem_clamped}</MemoryInMB>",
    ]
    if auto_command:
        lines.extend([
            "  <LogonCommand>",
            f"    <Command>{html.escape(auto_command)}</Command>",
            "  </LogonCommand>",
        ])
    lines.append("</Configuration>")
    out_wsb.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "app_id": app_id,
        "wsb_path": str(out_wsb),
        "staging_dir_ro": str(staging),
        "memory_mb": mem_clamped,
        "networking": allow_networking,
        "clipboard": allow_clipboard,
        "mic": allow_audio_input,
        "camera": allow_video_input,
        "printers": allow_printers,
        "protected_client": True,
        "can_launch_now": bool(caps.get("tier2_available", False)),
        "blockers": caps.get("tier2_blockers", []),
        "vtx_help_note": caps.get("vtx_help_note", ""),
    }


def generate_qemu_whpx_plan(
    app_id: str,
    disk_image_path: Path,
    memory_mb: int = 2048,
    cpus: int = 2,
    allow_networking: bool = False,
) -> Dict[str, Any]:
    """Build a hardened QEMU-WHPX / KVM command blueprint for cross-platform Tier 2 isolation."""
    caps = probe_host_capabilities()
    net_args = ["-net", "nic,model=virtio", "-net", "user,restrict=on"] if not allow_networking else ["-net", "nic,model=virtio", "-net", "user"]
    cmd = [
        "qemu-system-x86_64",
        "-accel", "whpx",
        "-m", str(max(1024, int(memory_mb))),
        "-smp", str(max(1, int(cpus))),
        "-drive", f"file={Path(disk_image_path).resolve()},if=virtio,snapshot=on",
        "-vga", "virtio",
        "-display", "gtk",
        *net_args,
    ]
    return {
        "app_id": app_id,
        "command": cmd,
        "snapshot_disposable": True,
        "can_launch_now": bool(caps.get("tools", {}).get("qemu_whpx")) and bool(caps.get("tier2_available")),
        "blockers": caps.get("tier2_blockers", []),
    }


def generate_qemu_kvm_plan(
    app_id: str,
    disk_image_path: Path,
    out_path: Path,
    memory_mb: int = 2048,
    cpus: int = 2,
    allow_networking: bool = False,
) -> Dict[str, Any]:
    """Build a hardened Linux QEMU-KVM command blueprint."""
    from .sandbox_adapters import LinuxSandboxAdapter

    return LinuxSandboxAdapter().build_tier2_vm_plan(app_id, disk_image_path, out_path, memory_mb=memory_mb, cpus=cpus, allow_networking=allow_networking)


def generate_qemu_hvf_plan(
    app_id: str,
    disk_image_path: Path,
    out_path: Path,
    memory_mb: int = 2048,
    cpus: int = 2,
    allow_networking: bool = False,
) -> Dict[str, Any]:
    """Build a hardened macOS QEMU-HVF command blueprint."""
    from .sandbox_adapters import MacOSSandboxAdapter

    return MacOSSandboxAdapter().build_tier2_vm_plan(app_id, disk_image_path, out_path, memory_mb=memory_mb, cpus=cpus, allow_networking=allow_networking)


def generate_tier2_plan(
    app_id: str,
    payload_path: Path,
    out_path: Path,
    memory_mb: int = 2048,
    cpus: int = 2,
    allow_networking: bool = False,
    platform_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Dispatch Tier 2 disposable VM blueprint generation for Windows, Linux, or macOS."""
    from .sandbox_adapters import get_sandbox_adapter

    return get_sandbox_adapter(platform_override).build_tier2_vm_plan(
        app_id, payload_path, out_path, memory_mb=memory_mb, cpus=cpus, allow_networking=allow_networking
    )


def save_tier2_recipe(out_path: Path, data: Dict[str, Any]) -> Path:
    p = Path(out_path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return p


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Tier2VMSupervisor:
    """
    Fail-closed lifecycle supervisor for Tier 2 disposable VMs
    (Windows Sandbox, QEMU-WHPX, QEMU-KVM, QEMU-HVF).

    Refuses to fall back to Tier 1 when `plan["can_launch_now"]` is False
    unless `dry_run=True`. Tracks state in `vms.json` and logs every
    lifecycle action to `tier2_audit.jsonl`.
    """

    def __init__(
        self,
        state_dir: Path,
        runner: Optional[Callable[[List[str], Dict[str, Any]], Dict[str, Any]]] = None,
        stopper: Optional[Callable[[Dict[str, Any]], bool]] = None,
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "vms.json"
        self.audit_log = self.state_dir / "tier2_audit.jsonl"
        self._runner = runner
        self._stopper = stopper

    def _load_state(self) -> Dict[str, Dict[str, Any]]:
        if not self.state_file.is_file():
            return {}
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def _save_state(self, state: Dict[str, Dict[str, Any]]) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_file)

    def _audit(self, event: Dict[str, Any]) -> None:
        event.setdefault("ts", _utc_now())
        with self.audit_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

    @staticmethod
    def _extract_command(plan: Dict[str, Any]) -> List[str]:
        if isinstance(plan.get("command"), list) and plan["command"]:
            return [str(arg) for arg in plan["command"]]
        if plan.get("wsb_path"):
            return ["WindowsSandbox.exe", str(plan["wsb_path"])]
        raise ValueError("Tier 2 plan must contain 'command' or 'wsb_path'")

    def _refresh_entry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        if entry.get("state") == "running" and not entry.get("managed_by_runner"):
            pid = entry.get("pid")
            if isinstance(pid, int) and pid > 0 and not psutil.pid_exists(pid):
                entry["state"] = "stopped"
                entry["updated_at"] = _utc_now()
        return entry

    def launch(self, plan: Dict[str, Any], dry_run: bool = True) -> Dict[str, Any]:
        app_id = str(plan.get("app_id", "")).strip()
        if not app_id:
            raise ValueError("Tier 2 plan missing non-empty 'app_id'")
        cmd = self._extract_command(plan)
        blockers = list(plan.get("blockers") or [])
        can_launch = bool(plan.get("can_launch_now", False))

        if not dry_run and not can_launch:
            self._audit({
                "action": "launch_denied",
                "app_id": app_id,
                "reason": "tier2_unavailable_fail_closed",
                "blockers": blockers,
            })
            raise PermissionError(
                f"Tier 2 MicroVM unavailable for '{app_id}'; refusing to fall back to Tier 1. "
                + "; ".join(blockers)
            )

        state = self._load_state()
        now = _utc_now()
        if dry_run:
            record: Dict[str, Any] = {
                "app_id": app_id,
                "state": "dry-run",
                "command": cmd,
                "can_launch_now": can_launch,
                "blockers": blockers,
                "pid": None,
                "managed_by_runner": self._runner is not None,
                "updated_at": now,
            }
            state[app_id] = record
            self._save_state(state)
            self._audit({"action": "launch_dry_run", "app_id": app_id, "command": cmd, "can_launch_now": can_launch})
            return dict(record)

        if self._runner is not None:
            res = self._runner(cmd, plan) or {}
            record = {
                "app_id": app_id,
                "state": "running",
                "command": cmd,
                "can_launch_now": True,
                "blockers": [],
                "pid": res.get("pid"),
                "handle_id": res.get("handle_id"),
                "managed_by_runner": True,
                "updated_at": now,
            }
        else:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            record = {
                "app_id": app_id,
                "state": "running",
                "command": cmd,
                "can_launch_now": True,
                "blockers": [],
                "pid": proc.pid,
                "managed_by_runner": False,
                "updated_at": now,
            }

        state[app_id] = record
        self._save_state(state)
        self._audit({"action": "launched", "app_id": app_id, "pid": record.get("pid"), "command": cmd})
        return dict(record)

    def status(self, app_id: str) -> Dict[str, Any]:
        state = self._load_state()
        entry = state.get(app_id)
        if not entry:
            return {"app_id": app_id, "state": "not_found"}
        prev_state = entry.get("state")
        updated = self._refresh_entry(dict(entry))
        if updated.get("state") != prev_state:
            state[app_id] = updated
            self._save_state(state)
        return updated

    def stop(self, app_id: str) -> Dict[str, Any]:
        state = self._load_state()
        entry = state.get(app_id)
        if not entry:
            return {"app_id": app_id, "state": "not_found", "stopped": False}

        stopped_ok = True
        if entry.get("state") == "running":
            if entry.get("managed_by_runner"):
                if self._stopper is not None:
                    stopped_ok = bool(self._stopper(dict(entry)))
            else:
                pid = entry.get("pid")
                if isinstance(pid, int) and pid > 0 and psutil.pid_exists(pid):
                    try:
                        proc = psutil.Process(pid)
                        proc.terminate()
                        proc.wait(timeout=5)
                    except Exception:
                        stopped_ok = False

        entry["state"] = "stopped" if stopped_ok else entry.get("state", "unknown")
        entry["updated_at"] = _utc_now()
        state[app_id] = entry
        self._save_state(state)
        self._audit({"action": "stopped", "app_id": app_id, "stopped": stopped_ok, "pid": entry.get("pid")})
        return {**entry, "stopped": stopped_ok}

    def list_vms(self) -> List[Dict[str, Any]]:
        state = self._load_state()
        changed = False
        out: List[Dict[str, Any]] = []
        for app_id in sorted(state.keys()):
            prev = state[app_id].get("state")
            refreshed = self._refresh_entry(dict(state[app_id]))
            if refreshed.get("state") != prev:
                state[app_id] = refreshed
                changed = True
            out.append(refreshed)
        if changed:
            self._save_state(state)
        return out

    def read_audit(self) -> List[Dict[str, Any]]:
        if not self.audit_log.is_file():
            return []
        entries: List[Dict[str, Any]] = []
        for line in self.audit_log.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                entries.append(json.loads(line))
        return entries
