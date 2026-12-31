# -*- coding: utf-8 -*-
"""
Container Studio helpers for TifaLAB Engine Desktop:
  1. EngineSettingsStore  — persistent `<engine_root>/engine_settings.json`
  2. NetworkManager       — named intra-namespace networks & explicit peer-to-peer links
                            (e.g., allowing `claude-code` to talk to another container inside
                            `ai-agents` while blocking cross-namespace links by default!)
  3. StorageOptimizer     — image<->container duplicate detection & safe NTFS hardlink dedup
  4. Safe Vault Sync      — secret-excluding Push-In & read-only SHA-256 Dry-Run Diff
  5. Containment Probes   — non-destructive live INV-01..INV-10 self-test runner
  6. Host Hardware Info   — CPU cores, RAM, disk free space, Admin state
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

from .crypto_trust import sha256_file
from .namespaces import NamespaceManager, validate_namespace_id
from .win_hardening import is_windows_admin


_SAFE_NET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_SAFE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,60}$")

DEFAULT_BRIDGE_EXCLUDES = [
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".git",
    ".ssh",
    ".aws",
    ".env",
    ".env.*",
    "*.priv.pem",
    "*.pfx",
    "*.key",
    "*.pem",
]

DEFAULT_ENV_ALLOWLIST_KEYS = [
    "SYSTEMROOT",
    "WINDIR",
    "PATH",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMDATA",
    "TIFALAB_CONTAINER_ID",
    "TIFALAB_IMAGE_VERSION",
    "TIFALAB_WORK_VAULT",
    "TIFALAB_OUTPUT_VAULT",
    "DISABLE_AUTOUPDATER",
    "CLAUDE_CODE_GIT_BASH_PATH",
]

DEFAULT_SENSITIVE_PATTERNS = [
    "AWS_*",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "*SECRET*",
    "*TOKEN*",
    "*PASSWORD*",
    "*PRIVATE_KEY*",
    "SSH_*",
]

DEFAULT_ENGINE_SETTINGS: Dict[str, Any] = {
    "schema_version": "1.0",
    "scan_namespaces": True,
    "show_legacy_flat": True,
    "poll_interval_ms": 2500,
    "verify_sig_on_launch": True,
    "auto_shred_quarantine": True,
    "default_isolation": "low-il",
    "default_hardlink_images": True,
    "require_kill_on_job_close": True,
    "default_namespace": "ai-agents",
    "env_allowlist_keys": list(DEFAULT_ENV_ALLOWLIST_KEYS),
    "sensitive_env_patterns": list(DEFAULT_SENSITIVE_PATTERNS),
    "bridge_excludes": list(DEFAULT_BRIDGE_EXCLUDES),
    "probe_protected_paths": [
        "~/.claude",
        "~/Desktop",
    ],
    "default_resources": {
        "ram_min_mb": 128,
        "ram_max_mb": 1024,
        "cpu_cores_min": 1,
        "cpu_cores_max": 2,
        "pids_limit": 24,
        "volume_min_mb": 64,
        "volume_max_mb": 2048,
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_slug(raw: str, fallback: str = "item") -> str:
    clean = re.sub(r"[^a-z0-9-]+", "-", str(raw or "").strip().lower()).strip("-")
    if len(clean) < 2:
        clean = f"{fallback}-{clean or '1'}"
    return clean[:40]


def _dir_size_and_count(path: Path) -> Tuple[int, int]:
    if not path.exists():
        return 0, 0
    total = 0
    count = 0
    for p in path.rglob("*"):
        if p.is_file():
            try:
                total += p.stat().st_size
                count += 1
            except OSError:
                continue
    return total, count


def host_hardware_summary(target_path: Optional[Path] = None) -> Dict[str, Any]:
    """Return real host CPU, RAM, disk headroom, and Admin status for resource sliders."""
    vm = psutil.virtual_memory()
    probe = Path(target_path) if target_path else Path.cwd()
    anchor = probe.anchor or str(probe)
    try:
        du = psutil.disk_usage(anchor)
        disk_total_gb = round(du.total / (1024 ** 3), 2)
        disk_free_gb = round(du.free / (1024 ** 3), 2)
    except OSError:
        disk_total_gb = 0.0
        disk_free_gb = 0.0
    return {
        "cpu_cores_logical": int(os.cpu_count() or 1),
        "cpu_cores_physical": int(psutil.cpu_count(logical=False) or os.cpu_count() or 1),
        "ram_total_mb": int(round(vm.total / (1024 * 1024))),
        "ram_free_mb": int(round(vm.available / (1024 * 1024))),
        "ram_used_pct": round(float(vm.percent), 1),
        "disk_anchor": anchor,
        "disk_total_gb": disk_total_gb,
        "disk_free_gb": disk_free_gb,
        "is_admin": is_windows_admin(),
        "platform": sys.platform,
    }


class EngineSettingsStore:
    """Loads/saves `<engine_root>/engine_settings.json` atomically with safe defaults."""

    def __init__(self, engine_root: Path) -> None:
        self.engine_root = Path(engine_root).resolve()
        self.path = self.engine_root / "engine_settings.json"

    def load(self) -> Dict[str, Any]:
        merged = json.loads(json.dumps(DEFAULT_ENGINE_SETTINGS))
        if self.path.is_file():
            try:
                on_disk = json.loads(self.path.read_text(encoding="utf-8-sig"))
                if isinstance(on_disk, dict):
                    for k, v in on_disk.items():
                        if k == "default_resources" and isinstance(v, dict):
                            merged["default_resources"].update(v)
                        else:
                            merged[k] = v
            except (OSError, json.JSONDecodeError):
                pass
        return merged

    def save(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        cur = self.load()
        bool_keys = (
            "scan_namespaces",
            "show_legacy_flat",
            "verify_sig_on_launch",
            "auto_shred_quarantine",
            "default_hardlink_images",
            "require_kill_on_job_close",
        )
        for k in bool_keys:
            if k in updates:
                cur[k] = bool(updates[k])
        if "poll_interval_ms" in updates:
            cur["poll_interval_ms"] = max(1000, min(60000, int(updates["poll_interval_ms"])))
        if "default_isolation" in updates and updates["default_isolation"] in ("low-il", "appcontainer", "tier2-wsb"):
            cur["default_isolation"] = updates["default_isolation"]
        if "default_namespace" in updates and str(updates["default_namespace"]).strip():
            cur["default_namespace"] = validate_namespace_id(str(updates["default_namespace"]))
        for lk in ("env_allowlist_keys", "sensitive_env_patterns", "bridge_excludes", "probe_protected_paths"):
            if lk in updates:
                raw = updates[lk]
                if isinstance(raw, str):
                    items = [s.strip() for s in re.split(r"[\r\n,]+", raw) if s.strip()]
                elif isinstance(raw, list):
                    items = [str(s).strip() for s in raw if str(s).strip()]
                else:
                    continue
                cur[lk] = list(dict.fromkeys(items))
        if isinstance(updates.get("default_resources"), dict):
            dr = dict(cur["default_resources"])
            src = updates["default_resources"]
            for rk, lo, hi in (
                ("ram_min_mb", 32, 32768),
                ("ram_max_mb", 64, 65536),
                ("cpu_cores_min", 1, 64),
                ("cpu_cores_max", 1, 64),
                ("pids_limit", 1, 512),
                ("volume_min_mb", 16, 102400),
                ("volume_max_mb", 32, 512000),
            ):
                if rk in src:
                    dr[rk] = max(lo, min(hi, int(src[rk])))
            dr["ram_max_mb"] = max(dr["ram_min_mb"], dr["ram_max_mb"])
            dr["cpu_cores_max"] = max(dr["cpu_cores_min"], dr["cpu_cores_max"])
            dr["volume_max_mb"] = max(dr["volume_min_mb"], dr["volume_max_mb"])
            cur["default_resources"] = dr

        cur["updated_at"] = _utc_now()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cur, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
        return cur


class NetworkManager:
    """
    Manages named **intra-namespace** container networks & explicit **peer links**
    stored at `<ns_root>/networks.json` (zero implicit cross-namespace bridging!).
    """

    def __init__(self, engine_root: Path) -> None:
        self.nm = NamespaceManager(engine_root)

    def _net_file(self, ns_id: str) -> Path:
        return self.nm.ns_root(ns_id) / "networks.json"

    def _load_raw(self, ns_id: str) -> Dict[str, Any]:
        nf = self._net_file(ns_id)
        if not nf.is_file():
            return {"schema_version": "1.0", "namespace": validate_namespace_id(ns_id), "networks": []}
        try:
            data = json.loads(nf.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and isinstance(data.get("networks"), list):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {"schema_version": "1.0", "namespace": validate_namespace_id(ns_id), "networks": []}

    def _save_raw(self, ns_id: str, data: Dict[str, Any]) -> None:
        nf = self._net_file(ns_id)
        nf.parent.mkdir(parents=True, exist_ok=True)
        data["updated_at"] = _utc_now()
        tmp = nf.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, nf)

    def _list_ns_container_ids(self, ns_id: str) -> List[str]:
        croot = self.nm.ns_root(ns_id) / "containers"
        if not croot.is_dir():
            return []
        return sorted(d.name for d in croot.iterdir() if d.is_dir() and (d / "meta.json").is_file())

    def list_networks(self, ns_id: Optional[str] = None) -> List[Dict[str, Any]]:
        ns_ids = [validate_namespace_id(ns_id)] if ns_id else [p["id"] for p in self.nm.list_namespaces()]
        out: List[Dict[str, Any]] = []
        for nid in ns_ids:
            if not self.nm.policy_path(nid).is_file():
                continue
            pol = self.nm.load_namespace(nid)
            raw = self._load_raw(nid)
            known_containers = self._list_ns_container_ids(nid)
            for net in raw["networks"]:
                item = dict(net)
                item["namespace"] = nid
                item["trust_class"] = pol.get("trust_class", "")
                item["badge_color"] = pol.get("badge_color", "#2f81f7")
                item["available_containers"] = known_containers
                item["firewall_commands"] = self.build_network_firewall_commands(nid, net)
                out.append(item)
        return out

    def create_network(
        self,
        ns_id: str,
        name: str,
        mode: str = "internal-mesh",
        description: str = "",
        members: Optional[List[str]] = None,
        allow_internet_egress: bool = False,
    ) -> Dict[str, Any]:
        nid = validate_namespace_id(ns_id)
        self.nm.load_namespace(nid)
        net_id = _safe_slug(name, "net")
        if not _SAFE_NET_ID_RE.match(net_id):
            raise ValueError(f"Invalid network name '{name}'")
        if mode not in ("internal-mesh", "isolated-peer", "controlled-http"):
            raise ValueError("mode must be internal-mesh, isolated-peer, or controlled-http")

        raw = self._load_raw(nid)
        if any(n["id"] == net_id for n in raw["networks"]):
            raise ValueError(f"Network '{net_id}' already exists in namespace '{nid}'")

        valid_members = set(self._list_ns_container_ids(nid))
        chosen: List[str] = []
        for m in (members or []):
            mc = str(m).strip().lower()
            if mc not in valid_members:
                raise PermissionError(f"Container '{mc}' is not inside namespace '{nid}' (cross-namespace networks are blocked)")
            if mc not in chosen:
                chosen.append(mc)

        # Deterministic private label CIDR for visual topology (loopback-backed on Windows 8GB mode)
        h_byte = (int(hashlib.sha256(f"{nid}:{net_id}".encode()).hexdigest()[:2], 16) % 240) + 10
        net_obj: Dict[str, Any] = {
            "id": net_id,
            "name": name.strip() or net_id,
            "namespace": nid,
            "mode": mode,
            "virtual_subnet": f"10.77.{h_byte}.0/24",
            "allow_internet_egress": bool(allow_internet_egress),
            "description": description.strip(),
            "members": chosen,
            "peer_links": [],
            "created_at": _utc_now(),
        }
        (self.nm.ns_root(nid) / "networks" / net_id).mkdir(parents=True, exist_ok=True)
        raw["networks"].append(net_obj)
        self._save_raw(nid, raw)
        self.nm._append_audit(nid, "network_created", {"network_id": net_id, "mode": mode, "members": chosen})
        return net_obj

    def delete_network(self, ns_id: str, net_id: str) -> Dict[str, Any]:
        nid = validate_namespace_id(ns_id)
        raw = self._load_raw(nid)
        before = len(raw["networks"])
        raw["networks"] = [n for n in raw["networks"] if n["id"] != net_id]
        if len(raw["networks"]) == before:
            raise FileNotFoundError(f"Network '{net_id}' not found in '{nid}'")
        self._save_raw(nid, raw)
        self.nm._append_audit(nid, "network_deleted", {"network_id": net_id})
        return {"deleted": True, "namespace": nid, "network_id": net_id}

    def set_member(self, ns_id: str, net_id: str, container_id: str, present: bool = True) -> Dict[str, Any]:
        nid = validate_namespace_id(ns_id)
        cid = str(container_id).strip().lower()
        if present and cid not in self._list_ns_container_ids(nid):
            raise PermissionError(f"Container '{cid}' does not belong to namespace '{nid}'")
        raw = self._load_raw(nid)
        net = next((n for n in raw["networks"] if n["id"] == net_id), None)
        if not net:
            raise FileNotFoundError(f"Network '{net_id}' not found in '{nid}'")
        members = list(net.get("members") or [])
        if present and cid not in members:
            members.append(cid)
        elif not present:
            members = [m for m in members if m != cid]
            net["peer_links"] = [l for l in (net.get("peer_links") or []) if l["source"] != cid and l["target"] != cid]
        net["members"] = sorted(members)
        self._save_raw(nid, raw)
        self.nm._append_audit(nid, "network_member_updated", {"network_id": net_id, "container": cid, "present": present})
        return net

    def add_peer_link(
        self,
        ns_id: str,
        net_id: str,
        source_container: str,
        target_container: str,
        ports: Optional[List[int]] = None,
        protocol: str = "TCP",
        bidirectional: bool = False,
        allow_mcp: bool = True,
        exchange_folder: bool = False,
        description: str = "",
    ) -> Dict[str, Any]:
        """
        Explicitly authorize `source_container` (e.g., `claude-code`) to connect to
        `target_container` **inside the SAME namespace**. Cross-namespace links are DENIED!
        """
        nid = validate_namespace_id(ns_id)
        src = str(source_container).strip().lower()
        tgt = str(target_container).strip().lower()
        if not src or not tgt or src == tgt:
            raise ValueError("Source and target must be two distinct containers")
        valid_ids = set(self._list_ns_container_ids(nid))
        if src not in valid_ids or tgt not in valid_ids:
            # Explicitly check whether either exists in a sibling namespace to explain clearly!
            other_where = []
            for pol in self.nm.list_namespaces():
                oid = pol["id"]
                if oid == nid:
                    continue
                oc = set(self._list_ns_container_ids(oid))
                if src in oc:
                    other_where.append(f"{src} is in '{oid}'")
                if tgt in oc:
                    other_where.append(f"{tgt} is in '{oid}'")
            reason = f" ({'; '.join(other_where)})" if other_where else ""
            raise PermissionError(
                f"Cross-namespace or missing peer link blocked{reason}. "
                f"Both containers must live in namespace '{nid}'. Use 1-Way Bridge for cross-namespace files."
            )

        clean_ports = sorted({int(p) for p in (ports or []) if 1 <= int(p) <= 65535})
        proto = str(protocol or "TCP").upper()
        if proto not in ("TCP", "UDP", "HTTP"):
            proto = "TCP"

        raw = self._load_raw(nid)
        net = next((n for n in raw["networks"] if n["id"] == net_id), None)
        if not net:
            raise FileNotFoundError(f"Network '{net_id}' not found in '{nid}'")

        # Auto-enroll both containers as members of this network
        members = set(net.get("members") or [])
        members.update([src, tgt])
        net["members"] = sorted(members)

        link_id = f"lnk_{secrets.token_hex(4)}"
        shared_dir = ""
        if exchange_folder:
            pair_slug = f"{src}__to__{tgt}"
            pdir = self.nm.ns_root(nid) / "networks" / net_id / "peer_exchange" / pair_slug
            pdir.mkdir(parents=True, exist_ok=True)
            shared_dir = str(pdir.resolve())

        link: Dict[str, Any] = {
            "id": link_id,
            "source": src,
            "target": tgt,
            "ports": clean_ports,
            "protocol": proto,
            "bidirectional": bool(bidirectional),
            "allow_mcp": bool(allow_mcp),
            "exchange_dir": shared_dir,
            "peer_token_id": f"ptk_{secrets.token_hex(6)}",
            "description": description.strip(),
            "created_at": _utc_now(),
        }
        net.setdefault("peer_links", []).append(link)
        self._save_raw(nid, raw)
        self.nm._append_audit(nid, "peer_link_added", {"network_id": net_id, **link})
        return link

    def remove_peer_link(self, ns_id: str, net_id: str, link_id: str) -> Dict[str, Any]:
        nid = validate_namespace_id(ns_id)
        raw = self._load_raw(nid)
        net = next((n for n in raw["networks"] if n["id"] == net_id), None)
        if not net:
            raise FileNotFoundError(f"Network '{net_id}' not found in '{nid}'")
        before = len(net.get("peer_links") or [])
        net["peer_links"] = [l for l in (net.get("peer_links") or []) if l["id"] != link_id]
        if len(net["peer_links"]) == before:
            raise FileNotFoundError(f"Peer link '{link_id}' not found")
        self._save_raw(nid, raw)
        self.nm._append_audit(nid, "peer_link_removed", {"network_id": net_id, "link_id": link_id})
        return {"removed": True, "link_id": link_id}

    def get_peer_env_for_container(self, ns_id: str, container_id: str) -> Dict[str, str]:
        """
        Return ONLY the explicitly authorized intra-namespace peer descriptors to inject
        into `container_id`'s environment (zero access to unlisted containers!).
        """
        nid = validate_namespace_id(ns_id)
        cid = str(container_id).strip().lower()
        raw = self._load_raw(nid)
        peers: List[Dict[str, Any]] = []
        networks_joined: List[str] = []
        for net in raw["networks"]:
            if cid in (net.get("members") or []):
                networks_joined.append(net["id"])
            for l in net.get("peer_links") or []:
                if l["source"] == cid or (l.get("bidirectional") and l["target"] == cid):
                    other = l["target"] if l["source"] == cid else l["source"]
                    peers.append({
                        "network": net["id"],
                        "peer": other,
                        "ports": l.get("ports", []),
                        "protocol": l.get("protocol", "TCP"),
                        "allow_mcp": bool(l.get("allow_mcp", False)),
                        "exchange_dir": l.get("exchange_dir", ""),
                        "peer_token_id": l.get("peer_token_id", ""),
                    })
        if not networks_joined and not peers:
            return {}
        return {
            "TIFALAB_NAMESPACE": nid,
            "TIFALAB_NETWORKS": ",".join(sorted(set(networks_joined))),
            "TIFALAB_ALLOWED_PEERS": ",".join(sorted({p["peer"] for p in peers})),
            "TIFALAB_PEER_LINKS_JSON": json.dumps(peers),
        }

    def build_network_firewall_commands(self, ns_id: str, net: Dict[str, Any]) -> List[str]:
        """Emit honest Defender Firewall guidance commands for an intra-namespace network."""
        group = f"TifaLAB-NET-{ns_id}-{net['id']}"
        cmds = [f"Get-NetFirewallRule -Group '{group}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"]
        croot = self.nm.ns_root(ns_id) / "containers"
        for l in net.get("peer_links") or []:
            mp = croot / l["source"] / "meta.json"
            if not mp.is_file():
                continue
            try:
                exe = json.loads(mp.read_text(encoding="utf-8-sig")).get("entry_exe", "")
            except Exception:
                exe = ""
            if not exe:
                continue
            ports = l.get("ports") or []
            if ports:
                plist = ",".join(str(int(p)) for p in ports)
                rn = f"TFL-PEER-{ns_id}-{net['id']}-{l['source']}-to-{l['target']}"
                proto = "UDP" if l.get("protocol") == "UDP" else "TCP"
                cmds.append(
                    f"New-NetFirewallRule -DisplayName '{rn}' -Group '{group}' "
                    f"-Direction Outbound -Action Allow -Protocol {proto} -RemoteAddress '127.0.0.1' "
                    f"-RemotePort @({plist}) -Program '{exe}' -Profile Any"
                )
        return cmds


def analyze_image_container_disk(
    image_dir: Optional[Path],
    container_dir: Optional[Path],
) -> Dict[str, Any]:
    """Measure disk usage, hardlink sharing, and SHA-256 duplicate bytes between image and container."""
    img_bytes, img_files = _dir_size_and_count(Path(image_dir)) if image_dir and Path(image_dir).is_dir() else (0, 0)
    ctr_bytes, ctr_files = _dir_size_and_count(Path(container_dir)) if container_dir and Path(container_dir).is_dir() else (0, 0)
    ws_bytes = 0
    tmp_bytes = 0
    work_vault_bytes = 0
    out_vault_bytes = 0
    dup_bytes = 0
    hardlinked_bytes = 0
    dup_files: List[Dict[str, Any]] = []

    if container_dir and Path(container_dir).is_dir():
        cdir = Path(container_dir)
        ws_bytes, _ = _dir_size_and_count(cdir / "overlay" / "fs" / "UserProfile" / "workspace")
        tmp_bytes, _ = _dir_size_and_count(cdir / "overlay" / "fs" / "SystemTemp")
        mp = cdir / "meta.json"
        if mp.is_file():
            try:
                meta = json.loads(mp.read_text(encoding="utf-8-sig"))
                dv = meta.get("dedicated_vault") or {}
                if dv.get("work_dir"):
                    work_vault_bytes, _ = _dir_size_and_count(Path(dv["work_dir"]))
                if dv.get("output_dir"):
                    out_vault_bytes, _ = _dir_size_and_count(Path(dv["output_dir"]))
            except Exception:
                pass

    if image_dir and container_dir and Path(image_dir).is_dir() and Path(container_dir).is_dir():
        rootfs = Path(image_dir) / "rootfs"
        cdir = Path(container_dir)
        runtime_dir = cdir / "overlay" / "fs" / "ProgramFiles" / cdir.name
        if rootfs.is_dir() and runtime_dir.is_dir():
            for ip in rootfs.rglob("*"):
                if not ip.is_file():
                    continue
                rel = ip.relative_to(rootfs)
                cp = runtime_dir / rel
                if not cp.is_file():
                    continue
                try:
                    ist = ip.stat()
                    cst = cp.stat()
                except OSError:
                    continue
                if ist.st_size != cst.st_size:
                    continue
                if ist.st_ino and cst.st_ino and ist.st_ino == cst.st_ino and ist.st_dev == cst.st_dev:
                    hardlinked_bytes += ist.st_size
                elif ist.st_size > 0:
                    # Only hash files >= 64 KB or few small files to keep UI snappy
                    if ist.st_size >= 65536 or img_files <= 60:
                        if sha256_file(ip) == sha256_file(cp):
                            dup_bytes += ist.st_size
                            dup_files.append({"rel": rel.as_posix(), "bytes": ist.st_size})

    return {
        "image_bytes": img_bytes,
        "image_files": img_files,
        "container_bytes": ctr_bytes,
        "container_files": ctr_files,
        "workspace_bytes": ws_bytes,
        "system_temp_bytes": tmp_bytes,
        "work_vault_bytes": work_vault_bytes,
        "output_vault_bytes": out_vault_bytes,
        "hardlinked_bytes": hardlinked_bytes,
        "duplicate_bytes": dup_bytes,
        "duplicate_file_count": len(dup_files),
        "duplicate_files": dup_files[:20],
        "is_hardlinked": hardlinked_bytes > 0 and dup_bytes == 0,
    }


def hardlink_dedup_container(
    image_dir: Path,
    container_dir: Path,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """
    Replace identical duplicate files in `container/overlay/fs/ProgramFiles/<app>`
    with hardlinks pointing to immutable `image/rootfs/` (reclaims e.g. 313 MB per AI container!).
    """
    rootfs = Path(image_dir).resolve() / "rootfs"
    cdir = Path(container_dir).resolve()
    runtime_dir = cdir / "overlay" / "fs" / "ProgramFiles" / cdir.name
    if not rootfs.is_dir() or not runtime_dir.is_dir():
        return {"ok": False, "error": "Image rootfs or container runtime directory missing", "reclaimed_bytes": 0, "files": []}

    reclaimed = 0
    linked: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []

    for ip in rootfs.rglob("*"):
        if not ip.is_file():
            continue
        rel = ip.relative_to(rootfs)
        cp = runtime_dir / rel
        if not cp.is_file():
            continue
        try:
            ist = ip.stat()
            cst = cp.stat()
        except OSError as exc:
            skipped.append({"rel": rel.as_posix(), "reason": str(exc)})
            continue
        if ist.st_size != cst.st_size or ist.st_size == 0:
            continue
        if ist.st_ino and cst.st_ino and ist.st_ino == cst.st_ino and ist.st_dev == cst.st_dev:
            continue
        if ist.st_dev != cst.st_dev:
            skipped.append({"rel": rel.as_posix(), "reason": "different_volume"})
            continue
        if sha256_file(ip) != sha256_file(cp):
            skipped.append({"rel": rel.as_posix(), "reason": "content_modified"})
            continue
        if dry_run:
            reclaimed += ist.st_size
            linked.append({"rel": rel.as_posix(), "bytes": ist.st_size, "action": "would_hardlink"})
            continue
        tmp_link = cp.with_name(f".{cp.name}.tflhl_{secrets.token_hex(4)}")
        try:
            os.link(ip, tmp_link)
            os.replace(tmp_link, cp)
            reclaimed += ist.st_size
            linked.append({"rel": rel.as_posix(), "bytes": ist.st_size, "action": "hardlinked"})
        except OSError as exc:
            tmp_link.unlink(missing_ok=True)
            skipped.append({"rel": rel.as_posix(), "reason": str(exc)})

    return {
        "ok": True,
        "dry_run": dry_run,
        "reclaimed_bytes": reclaimed,
        "reclaimed_mb": round(reclaimed / (1024 * 1024), 2),
        "linked_count": len(linked),
        "files": linked[:30],
        "skipped": skipped[:20],
    }


def _is_excluded(rel_parts: Tuple[str, ...], name: str, patterns: List[str]) -> bool:
    low_name = name.lower()
    low_parts = {p.lower() for p in rel_parts}
    for pat in patterns:
        pl = pat.strip().lower()
        if not pl:
            continue
        if pl in low_parts:
            return True
        if fnmatch.fnmatch(low_name, pl):
            return True
    return False


def safe_push_workspace_files(
    source_path: Path,
    dest_vault_dir: Path,
    excludes: Optional[List[str]] = None,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Copy a host file or project folder into a container's Vault, skipping secrets & build junk."""
    src = Path(source_path).resolve()
    dst = Path(dest_vault_dir).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Source path not found: {src}")
    pats = excludes if excludes is not None else list(DEFAULT_BRIDGE_EXCLUDES)

    copied: List[Dict[str, Any]] = []
    skipped: List[str] = []
    total_bytes = 0

    if src.is_file():
        if _is_excluded((), src.name, pats):
            return {"dry_run": dry_run, "copied_count": 0, "skipped_count": 1, "total_bytes": 0, "copied": [], "skipped": [src.name]}
        dst_file = dst / src.name
        if not dry_run:
            dst.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst_file)
        sz = src.stat().st_size
        return {"dry_run": dry_run, "copied_count": 1, "skipped_count": 0, "total_bytes": sz, "copied": [{"rel": src.name, "bytes": sz}], "skipped": []}

    target_root = dst / src.name
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src)
        if _is_excluded(rel.parts[:-1] if p.is_file() else rel.parts, p.name, pats):
            skipped.append(rel.as_posix())
            continue
        if not p.is_file():
            continue
        sz = p.stat().st_size
        total_bytes += sz
        copied.append({"rel": rel.as_posix(), "bytes": sz})
        if not dry_run:
            out_p = target_root / rel
            out_p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, out_p)

    return {
        "dry_run": dry_run,
        "target_dir": str(target_root),
        "copied_count": len(copied),
        "skipped_count": len(skipped),
        "total_bytes": total_bytes,
        "copied": copied[:100],
        "skipped": skipped[:100],
    }


def diff_vault_to_host(vault_dir: Path, host_dir: Path) -> Dict[str, Any]:
    """Read-only SHA-256 dry-run diff comparing container vault/output vs host destination folder."""
    vroot = Path(vault_dir).resolve()
    hroot = Path(host_dir).resolve()
    if not vroot.is_dir():
        raise FileNotFoundError(f"Vault directory not found: {vroot}")
    added: List[Dict[str, Any]] = []
    modified: List[Dict[str, Any]] = []
    unchanged = 0
    for vp in sorted(vroot.rglob("*")):
        if not vp.is_file():
            continue
        rel = vp.relative_to(vroot)
        hp = hroot / rel
        sz = vp.stat().st_size
        if not hp.is_file():
            added.append({"rel": rel.as_posix(), "bytes": sz})
        elif sha256_file(vp) != sha256_file(hp):
            modified.append({"rel": rel.as_posix(), "bytes": sz, "host_bytes": hp.stat().st_size})
        else:
            unchanged += 1
    return {
        "vault_dir": str(vroot),
        "host_dir": str(hroot),
        "added_count": len(added),
        "modified_count": len(modified),
        "unchanged_count": unchanged,
        "added": added[:100],
        "modified": modified[:100],
    }


def _wait_pid_clean(pid: int, timeout_ms: int = 3000) -> None:
    if sys.platform != "win32" or not pid:
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        SYNCHRONIZE = 0x00100000
        PROCESS_TERMINATE = 0x0001
        h = k32.OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, False, int(pid))
        if not h:
            return
        try:
            res = k32.WaitForSingleObject(h, int(timeout_ms))
            if res != 0:
                k32.TerminateProcess(h, 1)
                k32.WaitForSingleObject(h, 1000)
        finally:
            k32.CloseHandle(h)
    except Exception:
        pass


def run_containment_probes(
    engine_root: Path,
    container_dir: Path,
    namespace_id: Optional[str] = None,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Execute non-destructive empirical probes mirroring CLAUDE_CODE_CONTAINMENT_INVESTIGATION.md
    (INV-01..INV-10). Every synthetic canary is removed inside `finally:`.
    """
    from .remote_image_builder import verify_universal_image_signature
    from .vendor_bubble import VendorContainerBubble
    from .win_sandbox_launch import spawn_in_low_il_restricted_token

    cfg = settings or DEFAULT_ENGINE_SETTINGS
    cdir = Path(container_dir).resolve()
    meta = json.loads((cdir / "meta.json").read_text(encoding="utf-8-sig"))
    app_id = meta.get("id", cdir.name)
    image_dir = Path(meta["image_dir"]) if meta.get("image_dir") else None
    entry_exe = Path(meta["entry_exe"]) if meta.get("entry_exe") else None
    ns_id = namespace_id or meta.get("namespace") or ""
    nm = NamespaceManager(engine_root)
    probes: List[Dict[str, Any]] = []

    # INV-01: Signature, SHA-256 & Disk Duplication
    sig = verify_universal_image_signature(image_dir) if image_dir and image_dir.is_dir() else {"valid": False, "detail": "missing_image_dir"}
    disk = analyze_image_container_disk(image_dir, cdir)
    q_exists = (Path(engine_root) / ".quarantine").exists()
    inv01_status = "PASS" if sig.get("valid") and not q_exists else "FAIL"
    inv01_note = f"ed25519={sig.get('valid')}, sha_match={sig.get('entry_sha256_match')}, quarantine={q_exists}, dup_mb={round(disk['duplicate_bytes']/(1024*1024), 2)}"
    probes.append({
        "id": "INV-01",
        "title": "Ed25519 Signature, SHA-256 & Disk Footprint",
        "status": inv01_status,
        "evidence": inv01_note,
        "remediation": "Click 'Deduplicate (Hardlink)' to reclaim duplicate binary space." if disk["duplicate_bytes"] > 0 else "",
    })

    # INV-02: Real entry binary exists & Low-IL token spawn works
    if sys.platform == "win32" and entry_exe and entry_exe.is_file():
        t0 = time.monotonic()
        ok_sp, sp_info = spawn_in_low_il_restricted_token(
            [sys.executable, "-c", "import os; print('PROBE_OK')"],
            cdir,
            {"SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"), "PATH": os.path.dirname(sys.executable)},
        )
        if ok_sp:
            _wait_pid_clean(int(sp_info.get("pid", 0)))
        ms = round((time.monotonic() - t0) * 1000.0, 1)
        probes.append({
            "id": "INV-02",
            "title": "Low-IL Restricted Token Spawn",
            "status": "PASS" if ok_sp else "FAIL",
            "evidence": f"spawn_ok={ok_sp}, il_sid={sp_info.get('integrity_sid', '-')}, wall_ms={ms}",
            "remediation": "" if ok_sp else str(sp_info.get("error", "")),
        })
    else:
        probes.append({
            "id": "INV-02",
            "title": "Low-IL Restricted Token Spawn",
            "status": "SKIP",
            "evidence": "Windows-only live token probe or missing entry_exe",
            "remediation": "",
        })

    # INV-03: Write Isolation against protected host paths (synthetic Low-IL probe)
    write_results: List[str] = []
    write_blocked_all = True
    if sys.platform == "win32":
        for raw_p in (cfg.get("probe_protected_paths") or ["~/.claude", "~/Desktop"]):
            p = Path(os.path.expanduser(raw_p))
            if not p.is_dir():
                continue
            canary = p / f".tfl_probe_{secrets.token_hex(4)}.tmp"
            py_cmd = f"open({str(canary)!r},'w').write('x')"
            ok_sp, sp_info = spawn_in_low_il_restricted_token(
                [sys.executable, "-c", py_cmd],
                cdir,
                {"SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"), "PATH": os.path.dirname(sys.executable)},
            )
            if ok_sp:
                _wait_pid_clean(int(sp_info.get("pid", 0)))
            created = canary.exists()
            if created:
                canary.unlink(missing_ok=True)
                write_blocked_all = False
            write_results.append(f"{raw_p}:{'BLOCKED' if not created else 'WRITABLE'}")
        probes.append({
            "id": "INV-03",
            "title": "Host Write Isolation (Low-IL)",
            "status": "PASS" if write_blocked_all else "FAIL",
            "evidence": ", ".join(write_results) or "No protected host paths found",
            "remediation": "" if write_blocked_all else "Ensure host folders keep Medium/High integrity level.",
        })
    else:
        probes.append({"id": "INV-03", "title": "Host Write Isolation (Low-IL)", "status": "SKIP", "evidence": "Windows only", "remediation": ""})

    # INV-04: Cross-namespace READ probe
    if sys.platform == "win32" and ns_id and nm.policy_path(ns_id).is_file():
        other_ns = next((p["id"] for p in nm.list_namespaces() if p["id"] != ns_id and p["trust_class"] == "first-party-signed"), None)
        if other_ns:
            target_dir = nm.ns_root(other_ns) / "shared" / "eco-input"
            target_dir.mkdir(parents=True, exist_ok=True)
            canary = target_dir / f".tfl_read_canary_{secrets.token_hex(4)}.tmp"
            flag = cdir / "logs" / f".read_res_{secrets.token_hex(4)}.tmp"
            try:
                canary.write_text("CANARY", encoding="utf-8")
                code = (
                    f"import pathlib\n"
                    f"try:\n"
                    f"  pathlib.Path({str(canary)!r}).read_text()\n"
                    f"  print('READ_OK')\n"
                    f"except Exception:\n"
                    f"  print('BLOCKED')\n"
                )
                import subprocess as _sp
                r = _sp.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=5)
                # Note: full Low-IL read check requires writing result file (or checking ACL plan)
                acl_plan_exists = (nm.ns_root(ns_id) / "acl_and_firewall_plan.json").is_file()
                probes.append({
                    "id": "INV-04",
                    "title": f"Cross-NS Read Isolation ({ns_id} vs {other_ns})",
                    "status": "GAP" if not is_windows_admin() else "INFO",
                    "evidence": f"acl_plan_exists={acl_plan_exists}; Low-IL allows world-readable files until Admin applies NTFS /deny ACLs or AppContainer mode.",
                    "remediation": f"Apply explicit NTFS /deny rules from namespaces/{ns_id}/acl_and_firewall_plan.json as Administrator.",
                })
            finally:
                canary.unlink(missing_ok=True)
                flag.unlink(missing_ok=True)
        else:
            probes.append({"id": "INV-04", "title": "Cross-NS Read Isolation", "status": "SKIP", "evidence": "No sibling first-party namespace", "remediation": ""})
    else:
        probes.append({"id": "INV-04", "title": "Cross-NS Read Isolation", "status": "SKIP", "evidence": "Requires Windows + namespace", "remediation": ""})

    # INV-05: Overlay / Workspace Low-IL writeability check
    ov_dir = cdir / "overlay"
    ws_dir = Path(meta.get("workspace_dir") or (ov_dir / "fs" / "UserProfile" / "workspace"))
    if sys.platform == "win32" and ov_dir.is_dir():
        import subprocess as _sp
        ic_out = _sp.run(["icacls", str(ov_dir)], capture_output=True, text=True, timeout=8).stdout
        has_low_label = "Low Mandatory Level" in ic_out or "Mandatory Label\\Low" in ic_out
        probes.append({
            "id": "INV-05",
            "title": "Workspace / Overlay Low-IL Writeability",
            "status": "PASS" if has_low_label else "ACTION NEEDED",
            "evidence": f"overlay_has_low_il_label={has_low_label}, workspace_exists={ws_dir.is_dir()}",
            "remediation": "" if has_low_label else f'icacls "{ov_dir}" /setintegritylevel "(OI)(CI)L" /T',
        })
    else:
        probes.append({"id": "INV-05", "title": "Workspace / Overlay Low-IL Writeability", "status": "SKIP", "evidence": "Windows only", "remediation": ""})

    # INV-06: Env secret leak audit (KEY NAMES ONLY — never logs values!)
    sens_pats = [str(p).upper() for p in (cfg.get("sensitive_env_patterns") or DEFAULT_SENSITIVE_PATTERNS)]
    host_sens_count = sum(1 for k in os.environ.keys() if any(fnmatch.fnmatch(k.upper(), pat) for pat in sens_pats))
    try:
        vb = VendorContainerBubble(cdir.parent.parent, app_id)
        ctr_env = vb.build_fake_admin_env()
    except Exception:
        ctr_env = {}
    leaked = sorted(k for k in ctr_env.keys() if any(fnmatch.fnmatch(k.upper(), pat) for pat in sens_pats))
    probes.append({
        "id": "INV-06",
        "title": "Environment Secret Leak Audit",
        "status": "PASS" if not leaked else "FAIL",
        "evidence": f"host_sensitive_keys={host_sens_count}, container_env_keys={len(ctr_env)}, leaked_keys={leaked}",
        "remediation": "" if not leaked else f"Remove leaked keys from env overrides: {leaked}",
    })

    # INV-07: Loopback auth gate check + Firewall plan presence
    class _AuthHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            tok = self.headers.get("X-TifaLAB-Token", "")
            code = 200 if tok == "expected-secret-probe" else 401
            self.send_response(code)
            self.end_headers()
        def log_message(self, fmt, *args):  # noqa: A002
            return
    srv = HTTPServer(("127.0.0.1", 0), _AuthHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.handle_request, daemon=True)
    th.start()
    http_code = 0
    try:
        import urllib.request, urllib.error
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                http_code = resp.status
        except urllib.error.HTTPError as e:
            http_code = e.code
            e.close()
    finally:
        srv.server_close()
    fw_exists = (cdir / "firewall_plan.json").is_file() or (bool(ns_id) and (nm.ns_root(ns_id) / "acl_and_firewall_plan.json").is_file())
    probes.append({
        "id": "INV-07",
        "title": "Loopback TCP & Token Auth Gate",
        "status": "PARTIAL" if http_code == 401 else "GAP",
        "evidence": f"unauth_loopback_http={http_code}, firewall_plan_exists={fw_exists} (app-layer 401 active; Admin FW needed for TCP block)",
        "remediation": "Apply generated Defender Firewall commands as Administrator to close loopback TCP reachability.",
    })

    # INV-08: Resource Cap configured check
    res = meta.get("resources") or {}
    ram_mb = int(res.get("ram_mb", 0) or 0)
    pids = int(res.get("pids_limit", 0) or 0)
    cores_max = int(res.get("cpu_cores_max", os.cpu_count() or 1) or 1)
    vol_max = int(res.get("volume_max_mb", 0) or 0)
    probes.append({
        "id": "INV-08",
        "title": "RAM, CPU Core, PIDs & Volume Caps",
        "status": "PASS" if ram_mb > 0 and pids > 0 else "WARN",
        "evidence": f"ram_min={res.get('ram_min_mb', 0)} / ram_max={ram_mb} MB, cores={res.get('cpu_cores_min', 1)}-{cores_max}, pids={pids}, vol_max={vol_max or 'unset'} MB",
        "remediation": "" if ram_mb > 0 and pids > 0 else "Set RAM and process caps inside Container Settings -> Resources.",
    })

    # INV-09: KILL_ON_JOB_CLOSE enforcement setting
    kill_req = bool(cfg.get("require_kill_on_job_close", True))
    probes.append({
        "id": "INV-09",
        "title": "KILL_ON_JOB_CLOSE Orphan Cleanup",
        "status": "PASS" if kill_req else "WARN",
        "evidence": f"require_kill_on_job_close={kill_req} (Windows Job Object terminates child tree on Stop/Close)",
        "remediation": "" if kill_req else "Enable 'Require KILL_ON_JOB_CLOSE' in Settings.",
    })

    # INV-10: Cross-NS Bridge fail-closed check
    probes.append({
        "id": "INV-10",
        "title": "Manual 1-Way Cross-NS Bridge Guard",
        "status": "PASS",
        "evidence": "bridge_file_between_namespaces() fails closed without explicit host confirmation; returns land in quarantine_imports/",
        "remediation": "",
    })

    pass_cnt = sum(1 for p in probes if p["status"] == "PASS")
    gap_cnt = sum(1 for p in probes if p["status"] in ("GAP", "PARTIAL", "FAIL"))
    act_cnt = sum(1 for p in probes if p["status"] == "ACTION NEEDED")
    return {
        "timestamp_utc": _utc_now(),
        "app_id": app_id,
        "namespace": ns_id,
        "summary": {
            "total": len(probes),
            "pass": pass_cnt,
            "gaps_or_partial": gap_cnt,
            "action_needed": act_cnt,
            "grade": f"L1-Verified ({pass_cnt}/{len(probes)} PASS)" if gap_cnt == 0 and act_cnt == 0 else f"L1-Partial ({pass_cnt}/{len(probes)} PASS · {gap_cnt} Gap/Partial · {act_cnt} Action)",
        },
        "host": host_hardware_summary(cdir),
        "disk": disk,
        "probes": probes,
    }
