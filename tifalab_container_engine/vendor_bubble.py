# -*- coding: utf-8 -*-
"""
Phase 2 Tier 1B Universal Vendor App Wrapper & Fake-Admin Install Bubble.

Isolates third-party Windows installers & desktop apps inside `<engine_root>/containers/<app_id>/`:
  - Virtual Copy-on-Write filesystem overlay (Program Files, Program Files (x86),
    ProgramData, AppData Local/Roaming, UserProfile, SystemTemp)
  - Virtual Registry delta stores (HKLM_delta.json & HKCU_delta.json) — zero host HKLM pollution!
  - Fake-Admin environment builder (`__COMPAT_LAYER=RunAsInvoker` + redirected known folders)
  - Optional Sandboxie-Plus (`Sandboxie.ini`) profile generator (`backend="sbie"`)
  - Start Menu / Desktop `.lnk` harvester -> TifaLAB Launcher Tiles
  - Snapshot, Rollback, and 1-Click Clean Wipe (0 residual host files or registry keys)
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .hw_broker import generate_virtual_hw_profile
from .preflight_probe import probe_host_capabilities, scan_installer_risk
from .win_hardening import build_firewall_plan
from .win_sandbox_launch import compile_per_app_stub_exe, delete_appcontainer_profile


_APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")

_FS_MAPPINGS: List[tuple[str, str]] = [
    ("c:\\program files (x86)", "ProgramFilesX86"),
    ("c:\\program files", "ProgramFiles"),
    ("c:\\programdata", "ProgramData"),
    ("c:\\windows\\temp", "SystemTemp"),
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_app_id(app_id: str) -> str:
    clean = str(app_id or "").strip().lower()
    if not _APP_ID_RE.match(clean):
        raise ValueError(f"Invalid container app_id '{app_id}' (must match ^[a-z0-9][a-z0-9-]{{2,62}}$)")
    return clean


class VendorContainerBubble:
    """Manages one isolated third-party vendor application container on disk."""

    def __init__(self, engine_root: Path, app_id: str) -> None:
        self.engine_root = Path(engine_root).resolve()
        self.app_id = _validate_app_id(app_id)
        self.root = (self.engine_root / "containers" / self.app_id).resolve()
        self.meta_path = self.root / "meta.json"
        self.policy_path = self.root / "policy.json"
        self.hw_profile_path = self.root / "virtual_hw_profile.json"
        self.overlay_dir = self.root / "overlay"
        self.fs_dir = self.overlay_dir / "fs"
        self.reg_dir = self.overlay_dir / "reg"
        self.services_mock_dir = self.overlay_dir / "services_mock"
        self.stub_dir = self.root / "stub"
        self.snapshots_dir = self.root / "snapshots"
        self.logs_dir = self.root / "logs"
        self.audit_log_path = self.logs_dir / "broker_audit.jsonl"
        self.hklm_path = self.reg_dir / "HKLM_delta.json"
        self.hkcu_path = self.reg_dir / "HKCU_delta.json"

    def init_bubble(
        self,
        installer_path: str | Path,
        display_name: Optional[str] = None,
        backend: str = "native-shim",
        egress_mode: str = "deny-all",
        build_stub: bool = True,
    ) -> Dict[str, Any]:
        """Scan installer statically, create full overlay tree, policy, and fake HW profile."""
        caps = probe_host_capabilities(self.engine_root.anchor or None)
        scan = scan_installer_risk(installer_path, host_caps=caps)

        for sub in (
            self.fs_dir / "ProgramFiles",
            self.fs_dir / "ProgramFilesX86",
            self.fs_dir / "ProgramData",
            self.fs_dir / "AppData_Local",
            self.fs_dir / "AppData_Roaming",
            self.fs_dir / "UserProfile" / "Desktop",
            self.fs_dir / "UserProfile" / "Documents",
            self.fs_dir / "UserProfile" / "Downloads",
            self.fs_dir / "UserProfile" / "StartMenu",
            self.fs_dir / "SystemTemp",
            self.reg_dir,
            self.services_mock_dir,
            self.stub_dir,
            self.snapshots_dir,
            self.logs_dir,
        ):
            sub.mkdir(parents=True, exist_ok=True)

        if not self.hklm_path.is_file():
            self.hklm_path.write_text("{}", encoding="utf-8")
        if not self.hkcu_path.is_file():
            self.hkcu_path.write_text("{}", encoding="utf-8")

        secret_seed = secrets.token_hex(32)
        hw_profile = generate_virtual_hw_profile(self.app_id, secret_seed)
        self.hw_profile_path.write_text(json.dumps(hw_profile, indent=2), encoding="utf-8")

        effective_tier = scan["recommended_tier"]
        stub_info: Dict[str, Any] = {}
        if build_stub:
            stub_info = compile_per_app_stub_exe(self.app_id, self.stub_dir)

        meta: Dict[str, Any] = {
            "schema_version": "1.0",
            "id": self.app_id,
            "name": display_name or Path(scan["file"]).stem,
            "vendor": "third-party",
            "tier": effective_tier,
            "backend": backend if backend in ("appcontainer-native", "native-shim", "sbie", "windows-sandbox", "hyperv", "qemu-whpx") else "native-shim",
            "installer": {
                "source_path": scan["file"],
                "sha256": scan["sha256"],
                "kind": scan["installer_kind"],
                "requested_elevation": scan["requested_elevation"],
                "arch": scan["arch"],
                "fake_admin_enabled": effective_tier == "tier1b-install-bubble",
            },
            "overlay": {
                "virtual_program_files": True,
                "virtual_registry": True,
                "block_real_scm_services": True,
                "block_host_startup": True,
            },
            "gui_isolation": {
                "isolated_desktop": True,
                "uipi_low_integrity": True,
                "clipboard_mode": "isolated",
                "block_screen_capture": True,
                "block_global_hooks": True,
                "badge_color": "#0284C7",
                "badge_label": f"BOX: {display_name or self.app_id}",
            },
            "hardware_policy": {
                "mode": "prompt-coalesced",
                "timeout_sec": 15,
                "coalesce_ms": 250,
                "categories": {
                    "system_identity": "prompt",
                    "cpu_memory": "allow_virtual",
                    "storage_volumes": "prompt",
                    "network_location": "prompt",
                    "gpu_display": "allow_virtual",
                    "peripherals_usb": "prompt",
                    "privacy_capture": "deny",
                },
            },
            "network": {
                "egress_mode": egress_mode,
                "allowlist": [],
                "block_rfc1918": True,
            },
            "resources": {"ram_mb": 1024, "pids_limit": 32, "scratch_quota_mb": 2048},
            "stub_exe": stub_info.get("stub_exe", ""),
            "created_at": _utc_now(),
            "scan_summary": {
                "risk_score": scan["risk_score"],
                "risk_level": scan["risk_level"],
                "recommended_reason": scan["recommended_reason"],
                "vm_blocked_warning": scan["vm_blocked_warning"],
                "hw_categories_spotted": scan["hw_categories_spotted"],
            },
        }
        self.meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        policy = {
            "schema_version": "1.0",
            "app_id": self.app_id,
            "seed_ref": hw_profile["profile_seed_id"],
            "remembered_grants": {},
            "clipboard_mode": "isolated",
            "updated_at": _utc_now(),
        }
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
        return meta

    def load_meta(self) -> Dict[str, Any]:
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def resolve_virtual_path(self, target_host_path: str) -> Path:
        """
        Map host privileged paths (`C:\\Program Files\\...`, `C:\\ProgramData\\...`, `%TEMP%`)
        strictly into `<container>/overlay/fs/...`. Blocks traversal outside `overlay/fs`.
        """
        raw = str(target_host_path).replace("/", "\\").strip()
        low = raw.lower()
        rel = ""
        bucket = "UserProfile"
        for prefix, bname in _FS_MAPPINGS:
            if low == prefix or low.startswith(prefix + "\\"):
                bucket = bname
                rel = raw[len(prefix) :].lstrip("\\")
                break
        else:
            if "\\appdata\\local\\" in low:
                idx = low.index("\\appdata\\local\\") + len("\\appdata\\local\\")
                bucket, rel = "AppData_Local", raw[idx:]
            elif "\\appdata\\roaming\\" in low:
                idx = low.index("\\appdata\\roaming\\") + len("\\appdata\\roaming\\")
                bucket, rel = "AppData_Roaming", raw[idx:]
            else:
                rel = re.sub(r"^[a-zA-Z]:\\", "", raw).lstrip("\\")

        parts = [p for p in rel.split("\\") if p and p != "."]
        if any(p == ".." or ":" in p for p in parts):
            raise PermissionError(f"Blocked unsafe traversal in virtual path: '{target_host_path}'")
        base = (self.fs_dir / bucket).resolve()
        dest = (base / Path(*parts)).resolve() if parts else base
        dest.relative_to(base)
        return dest

    def write_virtual_file(self, host_target_path: str, content: bytes) -> Path:
        """Write into the container's virtual filesystem overlay without touching the host path."""
        dest = self.resolve_virtual_path(host_target_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        return dest

    def write_virtual_registry(self, hive: str, key_path: str, value_name: str, value: Any) -> Dict[str, Any]:
        """Persist HKLM / HKCU writes into isolated JSON delta hives (0 host registry writes!)."""
        hive_u = hive.strip().upper()
        if hive_u in ("HKLM", "HKEY_LOCAL_MACHINE"):
            store_path = self.hklm_path
        elif hive_u in ("HKCU", "HKEY_CURRENT_USER"):
            store_path = self.hkcu_path
        else:
            raise ValueError(f"Unsupported registry hive '{hive}'")
        data = json.loads(store_path.read_text(encoding="utf-8")) if store_path.is_file() else {}
        norm_key = key_path.strip("\\").replace("/", "\\")
        if ".." in norm_key:
            raise PermissionError("Unsafe registry key path")
        bucket = data.setdefault(norm_key, {})
        bucket[value_name] = value
        store_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return {"hive": hive_u, "key": norm_key, "name": value_name, "value": value}

    def read_virtual_registry(self, hive: str, key_path: str, value_name: str, default: Any = None) -> Any:
        hive_u = hive.strip().upper()
        store_path = self.hklm_path if hive_u in ("HKLM", "HKEY_LOCAL_MACHINE") else self.hkcu_path
        if not store_path.is_file():
            return default
        data = json.loads(store_path.read_text(encoding="utf-8"))
        return data.get(key_path.strip("\\").replace("/", "\\"), {}).get(value_name, default)

    def build_fake_admin_env(self) -> Dict[str, str]:
        """
        Build isolated environment variables that redirect known folders & suppress host UAC
        (`__COMPAT_LAYER=RunAsInvoker`) so installers stay trapped in Tier 1B overlay.
        """
        sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        return {
            "SYSTEMROOT": sys_root,
            "WINDIR": os.environ.get("WINDIR", sys_root),
            "PATH": os.path.join(sys_root, "System32") + os.pathsep + sys_root,
            "__COMPAT_LAYER": "RunAsInvoker",
            "PROGRAMFILES": str(self.fs_dir / "ProgramFiles"),
            "PROGRAMFILES(X86)": str(self.fs_dir / "ProgramFilesX86"),
            "PROGRAMW6432": str(self.fs_dir / "ProgramFiles"),
            "PROGRAMDATA": str(self.fs_dir / "ProgramData"),
            "LOCALAPPDATA": str(self.fs_dir / "AppData_Local"),
            "APPDATA": str(self.fs_dir / "AppData_Roaming"),
            "USERPROFILE": str(self.fs_dir / "UserProfile"),
            "TEMP": str(self.fs_dir / "SystemTemp"),
            "TMP": str(self.fs_dir / "SystemTemp"),
            "TIFALAB_CONTAINER_ID": self.app_id,
            "TIFALAB_FAKE_ADMIN": "1",
            "TIFALAB_HW_PROFILE": str(self.hw_profile_path),
            "TIFALAB_OVERLAY_ROOT": str(self.overlay_dir),
        }

    def generate_sandboxie_profile(self) -> str:
        """
        Generate a hardened Sandboxie-Plus (`Sandboxie.ini`) section for optional Tier 1B
        kernel-minifilter isolation (external GPLv3 companion install).
        """
        safe_box = re.sub(r"[^A-Za-z0-9_]", "_", f"TFL_{self.app_id}")[:32]
        meta = self.load_meta()
        net_line = "BlockNetworkFiles=y\nNetworkEnableWFP=y"
        if meta["network"]["egress_mode"] == "deny-all":
            net_line += "\nNetworkAccess=*,Block"
        return "\n".join([
            f"[{safe_box}]",
            "Enabled=y",
            "ConfigLevel=10",
            "AutoRecover=n",
            "DropAdminRights=y",
            "FakeAdminRights=y",
            "BlockPassword=y",
            "NoScreenCapture=y",
            "BlockWinHooks=y",
            "AllowRawDiskRead=n",
            "ClosedFilePath=%USERPROFILE%\\.ssh\\",
            "ClosedFilePath=%USERPROFILE%\\.aws\\",
            "ClosedFilePath=%LOCALAPPDATA%\\Google\\Chrome\\User Data\\",
            "ClosedFilePath=%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\",
            f"OpenPipePath=\\\\.\\pipe\\tfl-broker-{self.app_id}",
            f"BorderColor={meta['gui_isolation']['badge_color']},ttl,2",
            net_line,
            "",
        ])

    def build_firewall_plan_for_stub(self) -> Dict[str, Any]:
        """Generate per-app Defender Firewall rules targeting ONLY this app's stub EXE (fixes F-02)."""
        meta = self.load_meta()
        stub = meta.get("stub_exe") or str(self.stub_dir / f"tfl-stub-{self.app_id}.exe")
        fake_manifest = {
            "id": self.app_id,
            "security": {
                "egress_mode": meta["network"]["egress_mode"],
                "block_rfc1918": meta["network"].get("block_rfc1918", True),
                "egress_allowlist": meta["network"].get("allowlist", []),
            },
        }
        return build_firewall_plan(fake_manifest, stub)

    def harvest_shortcuts_as_tiles(self) -> List[Dict[str, Any]]:
        """Convert virtual Start Menu / Desktop `.lnk` files into safe Engine Desktop launcher tiles."""
        tiles: List[Dict[str, Any]] = []
        for folder in (self.fs_dir / "UserProfile" / "StartMenu", self.fs_dir / "UserProfile" / "Desktop"):
            if not folder.is_dir():
                continue
            for lnk in sorted(folder.rglob("*.lnk")):
                tiles.append({
                    "app_id": self.app_id,
                    "title": lnk.stem,
                    "virtual_shortcut": str(lnk.relative_to(self.fs_dir)),
                    "launch_command": f"tifalab-ctl vendor-launch {self.app_id} --shortcut \"{lnk.name}\"",
                })
        return tiles

    def create_snapshot(self, label: str = "manual") -> Dict[str, Any]:
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "-", label).strip("-") or "snap"
        snap_id = f"{time.strftime('%Y%m%d_%H%M%S')}_{safe_label}"
        dest = self.snapshots_dir / snap_id
        shutil.copytree(self.overlay_dir, dest / "overlay")
        return {"snapshot_id": snap_id, "path": str(dest), "created_at": _utc_now()}

    def rollback_snapshot(self, snapshot_id: str) -> Dict[str, Any]:
        src = (self.snapshots_dir / snapshot_id / "overlay").resolve()
        src.relative_to(self.snapshots_dir.resolve())
        if not src.is_dir():
            raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")
        if self.overlay_dir.exists():
            shutil.rmtree(self.overlay_dir)
        shutil.copytree(src, self.overlay_dir)
        return {"rolled_back_to": snapshot_id, "overlay": str(self.overlay_dir)}

    def wipe_container(self, remove_appcontainer_profile: bool = False) -> Dict[str, Any]:
        """1-Click Clean Uninstall: removes entire overlay, delta hives, stub, and logs cleanly."""
        ac_res: Dict[str, Any] = {}
        if remove_appcontainer_profile:
            ac_res = delete_appcontainer_profile(self.app_id)
        if self.root.exists():
            shutil.rmtree(self.root)
        return {"app_id": self.app_id, "wiped": not self.root.exists(), "appcontainer": ac_res}
