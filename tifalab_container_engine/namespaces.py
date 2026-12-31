# -*- coding: utf-8 -*-
"""
First-Class Namespace (Group) Isolation Manager for tifalab-container-engine.

Separates first-party multi-container TifaLAB apps (`tifalab-eco` sharing `.common`,
`eco-input`, `eco-output`, dedicated Vault + SQLite WAL, and intra-NS MCP Mesh)
from third-party apps (`external-tools`, e.g. Notepad++), AI coding agents
(`ai-agents`, e.g. Claude Code), and disposable Tier 2 VMs (`untrusted-vm`).

Security invariants:
  - Cross-namespace access is DENIED by default at disk, Vault, DB, MCP, and Firewall layers.
  - Each namespace owns its own `IOBroker` (`vault/` + `db/broker.sqlite`) and audit log.
  - Crossing files between namespaces requires `bridge_file_between_namespaces()`:
    single-file, explicit host-confirmed, SHA-256-verified ONE-WAY copy (never a live mount!).
  - Untrusted/external returns into `tifalab-eco` always land in `quarantine_imports/`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .crypto_trust import canonical_json_bytes, sha256_bytes, sha256_file
from .io_broker import IOBroker


_NS_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,40}$")
_HASH_NS_ID_RE = re.compile(r"^ns-[0-9a-f]{16}$")
_VOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_VALID_TRUST = {"first-party-signed", "third-party-verified", "ai-agent", "untrusted"}
_VALID_NET_MODES = {"internal-mesh", "deny-all", "controlled-http", "vm-disabled"}
_VALID_IL = {"Low", "AppContainer", "VM"}
_MAX_BRIDGE_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB cap per bridged file


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_namespace_id(display_name: str = "") -> str:
    """Generate an immutable SHA-256 hash-based namespace ID matching namespace.schema.json."""
    seed = f"{_utc_now()}:{display_name}:{secrets.token_hex(16)}".encode("utf-8")
    return f"ns-{sha256_bytes(seed)[:16]}"


def is_hash_namespace_id(ns_id: str) -> bool:
    """Return True if ns_id matches the generated immutable hash format (ns-<16 hex chars>)."""
    return bool(_HASH_NS_ID_RE.match(str(ns_id or "").strip().lower()))


def validate_namespace_id(ns_id: str) -> str:
    clean = str(ns_id or "").strip().lower()
    if not _NS_ID_RE.match(clean):
        raise ValueError(f"Invalid namespace id '{ns_id}' (must match ^[a-z0-9][a-z0-9-]{{2,40}}$)")
    return clean


def validate_namespace_policy(policy: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    if not isinstance(policy, dict):
        return ["namespace policy must be a JSON object"]
    if policy.get("schema_version") != "1.0":
        errs.append("schema_version must be '1.0'")
    try:
        validate_namespace_id(policy.get("id", ""))
    except ValueError as exc:
        errs.append(str(exc))
    if policy.get("trust_class") not in _VALID_TRUST:
        errs.append(f"trust_class must be one of {sorted(_VALID_TRUST)}")
    osp = policy.get("os_principal") or {}
    if osp.get("integrity_level") not in _VALID_IL:
        errs.append(f"os_principal.integrity_level must be one of {sorted(_VALID_IL)}")
    if not isinstance(osp.get("deny_other_namespaces"), bool):
        errs.append("os_principal.deny_other_namespaces must be boolean")
    nz = policy.get("network_zone") or {}
    if nz.get("mode") not in _VALID_NET_MODES:
        errs.append(f"network_zone.mode must be one of {sorted(_VALID_NET_MODES)}")
    vols = policy.get("shared_volumes")
    if not isinstance(vols, list):
        errs.append("shared_volumes must be a list")
    else:
        for i, v in enumerate(vols):
            if not isinstance(v, dict) or not _VOL_NAME_RE.match(str(v.get("name", ""))):
                errs.append(f"shared_volumes[{i}].name invalid")
                continue
            if v.get("mode") not in ("ro", "rw"):
                errs.append(f"shared_volumes[{i}].mode must be 'ro' or 'rw'")
            rel = str(v.get("host_rel", ""))
            if not rel or ".." in rel or ":" in rel or rel.startswith(("/", "\\")):
                errs.append(f"shared_volumes[{i}].host_rel unsafe: '{rel}'")
    rq = policy.get("resource_quota") or {}
    for k in ("max_total_ram_mb", "max_active_procs", "max_disk_mb"):
        val = rq.get(k)
        if not isinstance(val, int) or isinstance(val, bool) or val < 1:
            errs.append(f"resource_quota.{k} must be positive integer")
    mp = policy.get("mcp_policy") or {}
    if not isinstance(mp.get("allow_cross_ns_inbound"), bool) or not isinstance(mp.get("allow_cross_ns_outbound"), bool):
        errs.append("mcp_policy cross-ns flags must be boolean")
    # Fail closed on untrusted / ai-agent namespaces trying to share volumes implicitly
    if policy.get("trust_class") in ("untrusted", "ai-agent") and vols:
        errs.append("trust_class 'untrusted'/'ai-agent' must not declare shared_volumes")
    return errs


def default_namespace_presets() -> List[Dict[str, Any]]:
    """Return the canonical 4-namespace isolation topology."""
    return [
        {
            "schema_version": "1.0",
            "id": "tifalab-eco",
            "display_name": "TifaLAB Ecosystem Apps",
            "badge_color": "#15803d",
            "trust_class": "first-party-signed",
            "require_ed25519_signature": True,
            "os_principal": {
                "windows_appcontainer_prefix": "TifaLAB.NS.tifalab-eco",
                "integrity_level": "Low",
                "deny_other_namespaces": True,
            },
            "shared_volumes": [
                {"name": "common-ro", "mode": "ro", "host_rel": "shared/common-ro"},
                {"name": "eco-input", "mode": "rw", "host_rel": "shared/eco-input"},
                {"name": "eco-output", "mode": "rw", "host_rel": "shared/eco-output"},
                {"name": "eco-scratch", "mode": "rw", "host_rel": "shared/eco-scratch"},
            ],
            "network_zone": {
                "mode": "internal-mesh",
                "block_rfc1918": True,
                "allow_loopback_intra_ns_only": True,
                "egress_allowlist": [],
            },
            "mcp_policy": {
                "allow_intra_ns": True,
                "allow_cross_ns_inbound": False,
                "allow_cross_ns_outbound": False,
                "allowed_intra_ns_mcp": ["*"],
            },
            "resource_quota": {
                "max_total_ram_mb": 3500,
                "max_concurrent_heavy_slots": 1,
                "max_active_procs": 64,
                "max_disk_mb": 8192,
            },
            "cross_ns_bridges": [],
        },
        {
            "schema_version": "1.0",
            "id": "external-tools",
            "display_name": "External Desktop Tools",
            "badge_color": "#b45309",
            "trust_class": "third-party-verified",
            "require_ed25519_signature": True,
            "os_principal": {
                "windows_appcontainer_prefix": "TifaLAB.NS.external-tools",
                "integrity_level": "Low",
                "deny_other_namespaces": True,
            },
            "shared_volumes": [],
            "network_zone": {
                "mode": "deny-all",
                "block_rfc1918": True,
                "allow_loopback_intra_ns_only": False,
                "egress_allowlist": [],
            },
            "mcp_policy": {
                "allow_intra_ns": False,
                "allow_cross_ns_inbound": False,
                "allow_cross_ns_outbound": False,
                "allowed_intra_ns_mcp": [],
            },
            "resource_quota": {
                "max_total_ram_mb": 600,
                "max_concurrent_heavy_slots": 0,
                "max_active_procs": 16,
                "max_disk_mb": 2048,
            },
            "cross_ns_bridges": [],
        },
        {
            "schema_version": "1.0",
            "id": "ai-agents",
            "display_name": "AI Coding Agents",
            "badge_color": "#4f46e5",
            "trust_class": "ai-agent",
            "require_ed25519_signature": True,
            "os_principal": {
                "windows_appcontainer_prefix": "TifaLAB.NS.ai-agents",
                "integrity_level": "Low",
                "deny_other_namespaces": True,
            },
            "shared_volumes": [],
            "network_zone": {
                "mode": "controlled-http",
                "block_rfc1918": True,
                "allow_loopback_intra_ns_only": False,
                "egress_allowlist": ["api.anthropic.com"],
            },
            "mcp_policy": {
                "allow_intra_ns": False,
                "allow_cross_ns_inbound": False,
                "allow_cross_ns_outbound": False,
                "allowed_intra_ns_mcp": [],
            },
            "resource_quota": {
                "max_total_ram_mb": 1200,
                "max_concurrent_heavy_slots": 1,
                "max_active_procs": 24,
                "max_disk_mb": 4096,
            },
            "cross_ns_bridges": [],
        },
        {
            "schema_version": "1.0",
            "id": "untrusted-vm",
            "display_name": "Untrusted VM Quarantine",
            "badge_color": "#b91c1c",
            "trust_class": "untrusted",
            "require_ed25519_signature": False,
            "os_principal": {
                "windows_appcontainer_prefix": "TifaLAB.NS.untrusted-vm",
                "integrity_level": "VM",
                "deny_other_namespaces": True,
            },
            "shared_volumes": [],
            "network_zone": {
                "mode": "vm-disabled",
                "block_rfc1918": True,
                "allow_loopback_intra_ns_only": False,
                "egress_allowlist": [],
            },
            "mcp_policy": {
                "allow_intra_ns": False,
                "allow_cross_ns_inbound": False,
                "allow_cross_ns_outbound": False,
                "allowed_intra_ns_mcp": [],
            },
            "resource_quota": {
                "max_total_ram_mb": 2048,
                "max_concurrent_heavy_slots": 1,
                "max_active_procs": 64,
                "max_disk_mb": 4096,
            },
            "cross_ns_bridges": [],
        },
    ]


class NamespaceManager:
    """Owns `<engine_root>/namespaces/<ns_id>/`, per-NS Vaults, quotas, and Cross-NS Copy Bridge."""

    def __init__(self, engine_root: Path) -> None:
        self.engine_root = Path(engine_root).resolve()
        self.namespaces_dir = self.engine_root / "namespaces"
        self.namespaces_dir.mkdir(parents=True, exist_ok=True)
        self._brokers: Dict[str, IOBroker] = {}

    def ns_root(self, ns_id: str) -> Path:
        clean = validate_namespace_id(ns_id)
        return (self.namespaces_dir / clean).resolve()

    def policy_path(self, ns_id: str) -> Path:
        return self.ns_root(ns_id) / "namespace.json"

    def audit_log_path(self, ns_id: str) -> Path:
        return self.ns_root(ns_id) / "logs" / "namespace_audit.jsonl"

    def _append_audit(self, ns_id: str, event: str, detail: Dict[str, Any]) -> None:
        log_p = self.audit_log_path(ns_id)
        log_p.parent.mkdir(parents=True, exist_ok=True)
        rec = {"ts": _utc_now(), "ns": validate_namespace_id(ns_id), "event": event, **detail}
        with log_p.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def create_namespace(self, policy: Dict[str, Any], overwrite: bool = False) -> Dict[str, Any]:
        errs = validate_namespace_policy(policy)
        if errs:
            raise ValueError("Invalid namespace.json:\n  - " + "\n  - ".join(errs))
        ns_id = validate_namespace_id(policy["id"])
        nroot = self.ns_root(ns_id)
        pp = self.policy_path(ns_id)
        if pp.is_file() and not overwrite:
            return json.loads(pp.read_text(encoding="utf-8-sig"))

        for sub in ("logs", "images", "containers", "inbox", "vault/objects", "vault/.staging", "db", "store/bundles"):
            (nroot / sub).mkdir(parents=True, exist_ok=True)
        if ns_id == "tifalab-eco" or policy.get("trust_class") == "first-party-signed":
            (nroot / "shared" / "eco-input" / "quarantine_imports").mkdir(parents=True, exist_ok=True)
        for vol in policy.get("shared_volumes") or []:
            (nroot / vol["host_rel"]).mkdir(parents=True, exist_ok=True)
        if policy.get("trust_class") == "untrusted":
            (nroot / "staging_ro").mkdir(parents=True, exist_ok=True)

        stored = dict(policy)
        stored["policy_hash"] = sha256_bytes(canonical_json_bytes(policy))
        stored["created_at"] = _utc_now()
        pp.write_text(json.dumps(stored, indent=2), encoding="utf-8")
        self._append_audit(ns_id, "namespace_created", {"trust_class": stored["trust_class"], "policy_hash": stored["policy_hash"]})
        return stored

    def init_default_namespaces(self) -> List[Dict[str, Any]]:
        """Idempotently provision the canonical 4-namespace layout."""
        return [self.create_namespace(preset, overwrite=False) for preset in default_namespace_presets()]

    def load_namespace(self, ns_id: str) -> Dict[str, Any]:
        pp = self.policy_path(ns_id)
        if not pp.is_file():
            raise FileNotFoundError(f"Namespace '{ns_id}' not initialized at {pp}")
        return json.loads(pp.read_text(encoding="utf-8-sig"))

    def list_namespaces(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.namespaces_dir.is_dir():
            return out
        for d in sorted(self.namespaces_dir.iterdir()):
            pp = d / "namespace.json"
            if d.is_dir() and pp.is_file():
                try:
                    out.append(json.loads(pp.read_text(encoding="utf-8-sig")))
                except Exception:
                    continue
        return out

    def get_broker(self, ns_id: str) -> IOBroker:
        """Return a dedicated per-namespace `IOBroker` (physically separate Vault + SQLite WAL!)."""
        clean = validate_namespace_id(ns_id)
        if clean not in self._brokers:
            nroot = self.ns_root(clean)
            if not self.policy_path(clean).is_file():
                raise FileNotFoundError(f"Namespace '{clean}' does not exist")
            self._brokers[clean] = IOBroker(nroot / "vault", nroot / "db")
        return self._brokers[clean]

    def resolve_shared_volume(self, ns_id: str, volume_name: str, require_write: bool = False) -> Path:
        """Resolve an intra-namespace shared volume path safely (cross-NS callers must NOT use this)."""
        pol = self.load_namespace(ns_id)
        for v in pol.get("shared_volumes") or []:
            if v["name"] == volume_name:
                if require_write and v["mode"] != "rw":
                    raise PermissionError(f"Volume '{volume_name}' in namespace '{ns_id}' is read-only")
                base = self.ns_root(ns_id)
                dest = (base / v["host_rel"]).resolve()
                dest.relative_to(base)
                dest.mkdir(parents=True, exist_ok=True)
                return dest
        raise PermissionError(f"Volume '{volume_name}' is not declared in namespace '{ns_id}'")

    def check_ram_quota(self, ns_id: str, currently_used_mb: float, requested_mb: float) -> Tuple[bool, str]:
        """Enforce namespace-level combined RAM ceiling (protects `tifalab-eco` on 8 GB laptops!)."""
        pol = self.load_namespace(ns_id)
        cap = int(pol["resource_quota"]["max_total_ram_mb"])
        if float(currently_used_mb) + float(requested_mb) > cap:
            return False, f"Namespace '{ns_id}' RAM quota exceeded ({currently_used_mb:.0f} + {requested_mb:.0f} > {cap} MB)"
        return True, "ok"

    def bridge_file_between_namespaces(
        self,
        source_ns: str,
        source_file: Path,
        target_ns: str,
        confirm_cb: Optional[Callable[[Dict[str, Any]], bool]] = None,
        job_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Explicit, host-approved, SHA-256-verified ONE-WAY file copy between two namespaces.
          - NEVER creates a symlink or live cross-namespace mount.
          - Source file MUST reside inside `source_ns` root.
          - Returns into `first-party-signed` (`tifalab-eco`) ALWAYS land inside `eco-input/quarantine_imports/`.
          - Sends into external namespaces land in `<target_ns>/inbox/<job_id>/`.
          - Requires explicit `confirm_cb(...) == True` (fail-closed if omitted!).
        """
        s_ns = validate_namespace_id(source_ns)
        t_ns = validate_namespace_id(target_ns)
        if s_ns == t_ns:
            raise ValueError("Source and target namespaces are identical; use intra-NS shared volumes instead.")
        src_root = self.ns_root(s_ns)
        tgt_root = self.ns_root(t_ns)
        tgt_pol = self.load_namespace(t_ns)
        self.load_namespace(s_ns)

        src = Path(source_file).resolve()
        try:
            src.relative_to(src_root)
        except ValueError as exc:
            raise PermissionError(f"Source file '{src}' is outside namespace '{s_ns}'") from exc
        if not src.is_file():
            raise FileNotFoundError(src)
        size = src.stat().st_size
        if size > _MAX_BRIDGE_FILE_BYTES:
            raise ValueError(f"Bridged file exceeds max size ({_MAX_BRIDGE_FILE_BYTES} bytes)")

        src_sha = sha256_file(src)
        req_info = {
            "source_ns": s_ns,
            "target_ns": t_ns,
            "file_name": src.name,
            "size_bytes": size,
            "sha256": src_sha,
            "direction": "one-way-copy",
        }
        approved = bool(confirm_cb(req_info)) if confirm_cb is not None else False
        if not approved:
            self._append_audit(s_ns, "bridge_denied", req_info)
            self._append_audit(t_ns, "bridge_denied", req_info)
            raise PermissionError(f"Cross-namespace bridge denied by host policy ({s_ns} -> {t_ns}: {src.name})")

        jid = re.sub(r"[^a-zA-Z0-9_-]", "-", job_id or f"br_{secrets.token_hex(6)}")
        if tgt_pol["trust_class"] == "first-party-signed":
            dest_dir = tgt_root / "shared" / "eco-input" / "quarantine_imports" / jid
        else:
            dest_dir = tgt_root / "inbox" / jid
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = (dest_dir / src.name).resolve()
        dest.relative_to(tgt_root)

        # Atomic copy + SHA-256 verification
        part = dest.with_name(dest.name + ".part")
        h = hashlib.sha256()
        with src.open("rb") as fin, part.open("wb") as fout:
            for chunk in iter(lambda: fin.read(1024 * 1024), b""):
                h.update(chunk)
                fout.write(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        if h.hexdigest() != src_sha:
            part.unlink(missing_ok=True)
            raise RuntimeError("Cross-namespace bridge SHA-256 verification failed")
        os.replace(part, dest)

        receipt = {**req_info, "job_id": jid, "dest_path": str(dest), "quarantined": tgt_pol["trust_class"] == "first-party-signed", "verified": True}
        self._append_audit(s_ns, "bridge_sent", receipt)
        self._append_audit(t_ns, "bridge_received", receipt)
        return receipt

    def migrate_flat_root_non_destructive(
        self,
        flat_root: Path,
        app_namespace_map: Optional[Dict[str, str]] = None,
        copy_instead_of_move: bool = True,
    ) -> Dict[str, Any]:
        """
        Safely place existing flat `containers/<app>` & `images/<app>` into their assigned
        namespaces (default: `notepad-plus-plus` -> `external-tools`, `claude-code` -> `ai-agents`).
        Uses COPY by default so the original flat layout stays intact as a rollback backup!
        """
        self.init_default_namespaces()
        mapping = app_namespace_map or {
            "notepad-plus-plus": "external-tools",
            "claude-code": "ai-agents",
        }
        flat = Path(flat_root).resolve()
        migrated: List[Dict[str, Any]] = []
        for app_id, target_ns in mapping.items():
            ns_dir = self.ns_root(target_ns)
            src_c = flat / "containers" / app_id
            src_i = flat / "images" / app_id
            dst_c = ns_dir / "containers" / app_id
            dst_i = ns_dir / "images" / app_id
            if src_i.is_dir() and not dst_i.exists():
                if copy_instead_of_move:
                    shutil.copytree(src_i, dst_i)
                else:
                    shutil.move(str(src_i), str(dst_i))
            if src_c.is_dir() and not dst_c.exists():
                if copy_instead_of_move:
                    shutil.copytree(src_c, dst_c)
                else:
                    shutil.move(str(src_c), str(dst_c))
            # Rewrite meta.json paths cleanly inside migrated copy so Desktop launches from new namespace!
            meta_p = dst_c / "meta.json"
            if meta_p.is_file():
                meta = json.loads(meta_p.read_text(encoding="utf-8-sig"))
                meta["namespace"] = target_ns
                meta["image_dir"] = str((dst_i / meta.get("version", "")).resolve()) if meta.get("version") else str(dst_i)
                runtime_rel = Path("overlay") / "fs" / "ProgramFiles" / app_id
                meta["runtime_dir"] = str((dst_c / runtime_rel).resolve())
                entry_name = Path(meta.get("entry_exe", "")).name
                if entry_name:
                    meta["entry_exe"] = str((dst_c / runtime_rel / entry_name).resolve())
                meta["workspace_dir"] = str((dst_c / "overlay" / "fs" / "UserProfile" / "workspace").resolve())
                stub_name = Path(meta.get("stub_exe", "")).name
                if stub_name:
                    meta["stub_exe"] = str((dst_c / "stub" / stub_name).resolve())
                meta_p.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            if dst_c.is_dir() or dst_i.is_dir():
                self._append_audit(target_ns, "migrated_from_flat", {"app_id": app_id, "copied": copy_instead_of_move})
                migrated.append({"app_id": app_id, "namespace": target_ns, "container_dir": str(dst_c), "image_dir": str(dst_i), "copied": copy_instead_of_move})
        return {"flat_root": str(flat), "namespaces_root": str(self.namespaces_dir), "migrated": migrated}

    def list_containers_grouped(self) -> Dict[str, List[Dict[str, Any]]]:
        """Return every container grouped cleanly by namespace id."""
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for pol in self.list_namespaces():
            ns_id = pol["id"]
            items: List[Dict[str, Any]] = []
            croot = self.ns_root(ns_id) / "containers"
            if croot.is_dir():
                for d in sorted(croot.iterdir()):
                    mp = d / "meta.json"
                    if d.is_dir() and mp.is_file():
                        try:
                            meta = json.loads(mp.read_text(encoding="utf-8-sig"))
                            meta["namespace"] = ns_id
                            items.append({"meta": meta, "container_dir": str(d), "namespace": ns_id})
                        except Exception:
                            continue
            grouped[ns_id] = items
        return grouped
