# -*- coding: utf-8 -*-
"""
Docker Desktop-style management backend for tifalab-container-engine.
Enforces:
  - Loopback-only bind (127.0.0.1:<ephemeral>)
  - Per-run 256-bit bearer token (X-TifaLAB-Token header OR HttpOnly SameSite=Strict cookie)
  - Strict CSP (zero unsafe-inline / zero external CDNs)
"""
from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import Flask, Response, jsonify, make_response, redirect, render_template, request

from .. import get_engine_version
from ..backup import create_encrypted_backup
from ..crypto_trust import canonical_json_bytes, compute_policy_hash, sha256_bytes, sha256_file, verify_bundle_signature
from ..disk_profile import detect_disk_profile
from ..engine import TifaLabEngine
from ..host_shell import spawn_host_shell
from ..licensing import issue_license_token, verify_license_for_app
from ..schemas import load_json_file
from ..store import current_host_abi


_DESKTOP_DIR = Path(__file__).resolve().parent
_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'"


def _dir_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(
        p.stat().st_size
        for p in path.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc")
    )


def _safe_bundle_dir(bundles_dir: Path, app_id: str, version: str) -> Optional[Path]:
    if not app_id or not version or "/" in app_id or "\\" in app_id or ".." in app_id or "/" in version or "\\" in version or ".." in version:
        return None
    root = bundles_dir.resolve()
    cand = (root / app_id / version).resolve()
    try:
        cand.relative_to(root)
    except ValueError:
        return None
    return cand if cand.is_dir() else None


def _hash_file_list_digest(items: List[tuple[str, str]]) -> str:
    joined = "\n".join(f"{rel}:{dig}" for rel, dig in sorted(items))
    return sha256_bytes(joined.encode("utf-8"))


def _load_common_lock(common_dir: Path) -> Dict[str, Any]:
    lock_path = common_dir / "manifest.lock.json"
    if not lock_path.is_file():
        return {}
    try:
        return json.loads(lock_path.read_text(encoding="utf-8")).get("libs", {})
    except (OSError, json.JSONDecodeError):
        return {}


def _common_dep_stats(manifest: Dict[str, Any], common_dir: Path, lock_libs: Dict[str, Any]) -> tuple[List[Dict[str, Any]], int]:
    deps_info: List[Dict[str, Any]] = []
    total_common = 0
    for dep in manifest.get("common_deps") or []:
        abi = dep.get("abi", "")
        lib = dep.get("lib", "")
        ver = dep.get("version", "")
        key = f"{abi}/{lib}=={ver}"
        meta = lock_libs.get(key)
        if meta:
            fpath = common_dir / meta.get("file", "")
            exists = fpath.is_file()
            bsize = int(meta.get("bytes", 0))
            if exists:
                total_common += bsize
            deps_info.append({
                "key": key,
                "lib": lib,
                "version": ver,
                "abi": abi,
                "file": meta.get("file", ""),
                "bytes": bsize,
                "sha256": meta.get("sha256", ""),
                "status": "linked" if exists else "missing",
            })
        else:
            deps_info.append({
                "key": key,
                "lib": lib,
                "version": ver,
                "abi": abi,
                "file": "",
                "bytes": 0,
                "sha256": "",
                "status": "missing",
            })
    return deps_info, total_common


def _build_image_layers(
    ver_dir: Path,
    manifest: Dict[str, Any],
    sig_ok: bool,
    sig_detail: str,
    common_deps_info: List[Dict[str, Any]],
) -> tuple[List[Dict[str, Any]], int, int]:
    """Assemble Docker Desktop-style ordered layer list from REAL bundle contents on disk."""
    layers: List[Dict[str, Any]] = []
    delta_bytes = 0
    idx = 0

    # Layer 0: Host ABI / Base Runtime (0 B inside delta bundle)
    gui_mode = (manifest.get("gui") or {}).get("mode", "headless")
    arches = ", ".join(manifest.get("arch") or [current_host_abi()])
    layers.append({
        "index": idx,
        "instruction": "BASE",
        "title": f"Host Runtime ABI ({current_host_abi()})",
        "command": f"FROM host-abi:{current_host_abi()}  # supported: {arches}",
        "bytes": 0,
        "file_count": 0,
        "source_kind": "base",
        "shared": True,
        "digest": "",
        "description": "Reuses the host OS + Python runtime directly (no VM image or OS rootfs shipped inside the .tflc bundle).",
        "files": [],
    })
    idx += 1

    # Layer 1: tifalab.json contract manifest
    mpath = ver_dir / "tifalab.json"
    if mpath.is_file():
        raw_m = dict(manifest)
        raw_m.pop("signature", None)
        msize = mpath.stat().st_size
        mdig = sha256_bytes(canonical_json_bytes(raw_m))
        delta_bytes += msize
        layers.append({
            "index": idx,
            "instruction": "COPY",
            "title": "tifalab.json (Contract & Policy Manifest)",
            "command": "COPY tifalab.json /bundle/tifalab.json",
            "bytes": msize,
            "file_count": 1,
            "source_kind": "manifest",
            "shared": False,
            "digest": mdig,
            "description": "Validated against contracts/tifalab.schema.json. Declares GUI mode, security caps, resource quotas, storage prefix, and MCP tool allowlist.",
            "files": [{"path": "tifalab.json", "bytes": msize, "sha256": mdig}],
        })
        idx += 1

    # Layer 2: config.json (OCI spec) if present
    cpath = ver_dir / "config.json"
    if cpath.is_file():
        csize = cpath.stat().st_size
        cdig = sha256_file(cpath)
        delta_bytes += csize
        layers.append({
            "index": idx,
            "instruction": "COPY",
            "title": "config.json (Rootless OCI Spec)",
            "command": "COPY config.json /bundle/config.json",
            "bytes": csize,
            "file_count": 1,
            "source_kind": "oci",
            "shared": False,
            "digest": cdig,
            "description": "Generated by generate_linux_oci_config() for rootless crun/runc parity (uid 10001, RO rootfs, CAP_DROP=ALL, seccomp).",
            "files": [{"path": "config.json", "bytes": csize, "sha256": cdig}],
        })
        idx += 1

    # Layer 3: sbom.spdx.json if present
    spath = ver_dir / "sbom.spdx.json"
    pkg_count = 0
    if spath.is_file():
        ssize = spath.stat().st_size
        sdig = sha256_file(spath)
        try:
            sbom_obj = json.loads(spath.read_text(encoding="utf-8"))
            pkg_count = len(sbom_obj.get("packages") or [])
        except (OSError, json.JSONDecodeError):
            pkg_count = 0
        delta_bytes += ssize
        layers.append({
            "index": idx,
            "instruction": "COPY",
            "title": f"sbom.spdx.json ({pkg_count} packages)",
            "command": "COPY sbom.spdx.json /bundle/sbom.spdx.json",
            "bytes": ssize,
            "file_count": 1,
            "source_kind": "sbom",
            "shared": False,
            "digest": sdig,
            "description": "SPDX-2.3 Software Bill of Materials listing Python and shared runtime packages required by this app.",
            "files": [{"path": "sbom.spdx.json", "bytes": ssize, "sha256": sdig}],
        })
        idx += 1

    # Layers 4..K: rootfs/ grouped cleanly by top-level directory (real files & sizes!)
    rootfs_dir = ver_dir / "rootfs"
    rootfs_file_count = 0
    if rootfs_dir.is_dir():
        groups: Dict[str, List[tuple[str, int, str]]] = {}
        for p in sorted(rootfs_dir.rglob("*")):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(rootfs_dir).parts
            if "__pycache__" in rel_parts or p.name.endswith(".pyc"):
                continue
            rel = p.relative_to(rootfs_dir).as_posix()
            grp = rel_parts[0] if len(rel_parts) > 1 else "(entrypoint)"
            sz = p.stat().st_size
            dig = sha256_file(p)
            groups.setdefault(grp, []).append((rel, sz, dig))
            rootfs_file_count += 1

        ordered_groups = sorted(groups.keys(), key=lambda g: (0 if g == "(entrypoint)" else 1, g))
        for grp in ordered_groups:
            entries = groups[grp]
            gbytes = sum(sz for _, sz, _ in entries)
            delta_bytes += gbytes
            gdig = _hash_file_list_digest([(rel, dig) for rel, _, dig in entries])
            top_files = [
                {"path": f"rootfs/{rel}", "bytes": sz, "sha256": dig}
                for rel, sz, dig in sorted(entries, key=lambda x: x[1], reverse=True)[:60]
            ]
            if grp == "(entrypoint)":
                title = f"rootfs/ entrypoint files ({len(entries)} file{'s' if len(entries) != 1 else ''})"
                cmd = f"COPY rootfs/*.py /app/"
                desc = "Container adapter & entrypoint files copied into read-only rootfs/ (env stripping, cookie auth bridge, SSRF/subprocess guards)."
            elif grp == "icons":
                title = f"rootfs/icons/ static icons ({len(entries)} files)"
                cmd = "COPY rootfs/icons/ /app/icons/"
                desc = "Bundled desktop/app icons and images stored inside read-only rootfs/ (common optimization target when large)."
            else:
                title = f"rootfs/{grp}/ ({len(entries)} file{'s' if len(entries) != 1 else ''})"
                cmd = f"COPY rootfs/{grp}/ /app/{grp}/"
                desc = f"Application payload files under rootfs/{grp}/ mounted read-only at runtime."
            layers.append({
                "index": idx,
                "instruction": "COPY",
                "title": title,
                "command": cmd,
                "bytes": gbytes,
                "file_count": len(entries),
                "source_kind": "rootfs",
                "shared": False,
                "digest": gdig,
                "description": desc,
                "files": top_files,
            })
            idx += 1

    # Shared .common ABI dependencies (shipped ONCE on disk!)
    for dep in common_deps_info:
        layers.append({
            "index": idx,
            "instruction": "LINK",
            "title": f".common {dep['lib']}=={dep['version']} ({dep['status']})",
            "command": f"MOUNT --ro .common/{dep['file'] or dep['key']} -> TIFALAB_FFMPEG_PATH",
            "bytes": dep["bytes"],
            "file_count": 1 if dep["status"] == "linked" else 0,
            "source_kind": "common",
            "shared": True,
            "digest": dep["sha256"],
            "description": "Immutable ABI-versioned binary stored once in .common/ and shared read-only across every app that declares it.",
            "files": [{"path": f".common/{dep['file']}", "bytes": dep["bytes"], "sha256": dep["sha256"]}] if dep["file"] else [],
        })
        idx += 1

    # ENV & ENTRYPOINT layer (0 B)
    sec = manifest.get("security") or {}
    ep = " ".join(manifest.get("entrypoint") or [])
    env_preview = (
        f"ENTRYPOINT [{ep}] | GUI={gui_mode} | EGRESS={sec.get('egress_mode', 'deny-all')} "
        f"| BLOCK_RFC1918={sec.get('block_rfc1918', True)}"
    )
    layers.append({
        "index": idx,
        "instruction": "ENV / CMD",
        "title": f"Runtime Env & Entrypoint ({gui_mode})",
        "command": env_preview,
        "bytes": 0,
        "file_count": 0,
        "source_kind": "runtime",
        "shared": False,
        "digest": compute_policy_hash(manifest),
        "description": "Engine injects allowlisted env vars (no host AWS/SSH secrets), loopback ephemeral port, 256-bit session token, scratch dir, and CSP header at launch.",
        "files": [],
    })
    idx += 1

    # Ed25519 Signature seal layer (0 B extra file)
    sig_block = manifest.get("signature") or {}
    layers.append({
        "index": idx,
        "instruction": "SIGN",
        "title": f"Ed25519 Integrity Seal ({'Verified' if sig_ok else 'FAILED'})",
        "command": f"SIGN ed25519 key={sig_block.get('key_id', 'none')} digest={str(sig_detail)[:16]}",
        "bytes": 0,
        "file_count": 0,
        "source_kind": "sign",
        "shared": False,
        "digest": sig_block.get("bundle_digest_sha256", ""),
        "description": "hash_bundle_dir() sorts every file (excl. signature & __pycache__), hashes each with SHA-256, and signs the manifest digest with Ed25519.",
        "files": [],
    })
    return layers, delta_bytes, rootfs_file_count


def _build_security_audit(manifest: Dict[str, Any], sig_ok: bool, sig_detail: str) -> List[Dict[str, str]]:
    sec = manifest.get("security") or {}
    gui = manifest.get("gui") or {}
    csp = str(gui.get("csp", ""))
    egress = sec.get("egress_mode", "deny-all")
    checks: List[Dict[str, str]] = [
        {
            "check": "Ed25519 Bundle Signature",
            "status": "pass" if sig_ok else "fail",
            "value": "verified" if sig_ok else sig_detail,
            "detail": "Prevents silent tampering of rootfs/ or policy fields.",
        },
        {
            "check": "Read-Only Rootfs",
            "status": "pass" if sec.get("read_only_rootfs") else "warn",
            "value": str(bool(sec.get("read_only_rootfs"))),
            "detail": "Container writes go only to isolated scratch or Local-S3 vault.",
        },
        {
            "check": "Drop All Capabilities",
            "status": "pass" if sec.get("drop_all_caps") else "warn",
            "value": str(bool(sec.get("drop_all_caps"))),
            "detail": "Linux OCI runtime drops all kernel capabilities (CAP_DROP=ALL).",
        },
        {
            "check": "No New Privileges",
            "status": "pass" if sec.get("no_new_privileges") else "warn",
            "value": str(bool(sec.get("no_new_privileges"))),
            "detail": "Blocks privilege escalation via setuid/setgid binaries.",
        },
        {
            "check": "X11 Forwarding Disabled",
            "status": "pass" if not sec.get("allow_x11", False) else "fail",
            "value": f"allow_x11={bool(sec.get('allow_x11', False))}",
            "detail": "Prevents X11 keylogging / screen-scraping across host apps.",
        },
        {
            "check": "Network Egress Policy",
            "status": "pass" if egress == "deny-all" else "info",
            "value": egress,
            "detail": "Offline apps run deny-all; online apps use controlled-http.",
        },
        {
            "check": "RFC1918 / Localhost SSRF Block",
            "status": "pass" if sec.get("block_rfc1918", True) else "warn",
            "value": str(bool(sec.get("block_rfc1918", True))),
            "detail": "Blocks outbound probes to LAN / loopback services when enabled.",
        },
        {
            "check": "Content-Security-Policy (CSP)",
            "status": "fail" if "unsafe-eval" in csp else ("warn" if "unsafe-inline" in csp else "pass"),
            "value": "contains unsafe-eval" if "unsafe-eval" in csp else ("contains unsafe-inline" if "unsafe-inline" in csp else "strict"),
            "detail": csp or "No CSP declared.",
        },
        {
            "check": "Binary Allowlist",
            "status": "pass",
            "value": ", ".join(sec.get("binary_allowlist") or []) or "(none)",
            "detail": "Only listed external binaries may be injected/invoked.",
        },
    ]
    return checks


def _tail_jsonl(path: Path, limit: int = 120) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    out: List[Dict[str, Any]] = []
    for raw in lines[-limit:]:
        raw = raw.strip()
        if not raw:
            continue
        try:
            out.append(json.loads(raw))
        except json.JSONDecodeError:
            continue
    return list(reversed(out))


def _auto_find_keys(keys_dir: Path) -> tuple[Optional[Path], Optional[Path]]:
    if not keys_dir.is_dir():
        return None, None
    pubs = sorted(keys_dir.glob("*.pub.pem"))
    privs = sorted(keys_dir.glob("*.priv.pem"))
    return (privs[0] if privs else None), (pubs[0] if pubs else None)


def create_desktop_app(
    engine_root: Path,
    pub_key: Optional[Path] = None,
    priv_key: Optional[Path] = None,
    session_token: Optional[str] = None,
    disk_mode: str = "auto",
) -> tuple[Flask, str, TifaLabEngine]:
    engine = TifaLabEngine(engine_root, force_disk_mode=disk_mode)
    found_priv, found_pub = _auto_find_keys(engine.store.keys_dir)
    active_pub = Path(pub_key).resolve() if pub_key else found_pub
    active_priv = Path(priv_key).resolve() if priv_key else found_priv
    if active_pub and active_pub.is_file():
        engine.attach_trust_key(active_pub)
    engine.private_key_path = active_priv

    token = session_token or secrets.token_hex(32)
    cookie_name = "tfl_eng_session"
    reconcile_cache: Dict[str, Any] = {"ts": 0.0, "map": {}}
    reconcile_ttl_sec = 30.0
    dir_bytes_cache: Dict[str, tuple[float, int]] = {}

    def _cached_dir_bytes(path: Path, ttl_sec: float = 15.0) -> int:
        key = str(path)
        now = time.monotonic()
        hit = dir_bytes_cache.get(key)
        if hit is not None and (now - hit[0]) < ttl_sec:
            return hit[1]
        val = _dir_bytes(path)
        dir_bytes_cache[key] = (now, val)
        return val

    def _get_reconcile_map(force: bool = False) -> Dict[str, Dict[str, Any]]:
        if not (engine.public_key_path and engine.public_key_path.is_file()):
            return {}
        now = time.monotonic()
        if force or not reconcile_cache["map"] or (now - reconcile_cache["ts"]) >= reconcile_ttl_sec:
            results = engine.reconcile(engine.public_key_path)
            reconcile_cache["map"] = {r["app_id"]: r for r in results}
            reconcile_cache["ts"] = now
        return reconcile_cache["map"]

    def _invalidate_caches() -> None:
        reconcile_cache["ts"] = 0.0
        reconcile_cache["map"] = {}
        dir_bytes_cache.clear()

    app = Flask(
        __name__,
        template_folder=str(_DESKTOP_DIR / "templates"),
        static_folder=str(_DESKTOP_DIR / "static"),
    )

    def _authorized() -> bool:
        hdr = request.headers.get("X-TifaLAB-Token", "")
        ck = request.cookies.get(cookie_name, "")
        return hmac.compare_digest(hdr, token) or hmac.compare_digest(ck, token)

    @app.after_request
    def _headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = _CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    @app.before_request
    def _guard() -> Optional[Response]:
        if request.path.startswith("/api/") and request.path != "/api/health":
            if not _authorized():
                return jsonify({"success": False, "error": "unauthorized"}), 401
        return None

    @app.route("/")
    def index() -> Response:
        qtok = request.args.get("t", "")
        if qtok and hmac.compare_digest(qtok, token):
            resp = make_response(redirect("/"))
            resp.set_cookie(cookie_name, token, httponly=True, samesite="Strict", path="/")
            return resp
        return make_response(render_template("index.html"))

    @app.route("/api/health")
    def api_health() -> Response:
        return jsonify({
            "ok": True,
            "product": "TifaLAB Engine Desktop",
            "version": get_engine_version(),
            "abi": current_host_abi(),
        })

    def _build_containers_list(force_reconcile: bool = False) -> List[Dict[str, Any]]:
        state = engine.store.load_desired_state()
        reconcile_map = _get_reconcile_map(force=force_reconcile)

        rows: List[Dict[str, Any]] = []
        for desired in state.get("apps", []):
            app_id = desired["id"]
            ver = desired["version"]
            bpath = engine.store.get_bundle_path(app_id, ver)
            manifest: Dict[str, Any] = {}
            if (bpath / "tifalab.json").is_file():
                manifest = load_json_file(bpath / "tifalab.json")
            rp = engine.running.get(app_id)
            alive = bool(rp and rp.is_alive())
            proc_stats = engine.sample_process_tree(rp.pid) if alive and rp else {"proc_count": 0, "names": [], "uss_mb": 0.0, "rss_mb": 0.0, "cpu_pct": 0.0, "threads": 0, "inet_sockets": 0}
            rec = reconcile_map.get(app_id, {"status": "unverified", "action": "missing_pub_key"})
            rec_status = rec["status"]
            if rec_status == "healthy":
                integrity_status = "verified"
                health_status = "healthy" if alive else "stopped"
            elif rec_status == "unverified":
                integrity_status = "unverified"
                health_status = "unverified"
            else:
                integrity_status = rec_status
                health_status = rec_status
            ui_shells_open = engine.count_open_ui_shells(app_id)
            rows.append({
                "id": app_id,
                "name": manifest.get("name", app_id),
                "version": ver,
                "rollback_version": desired.get("rollback_version"),
                "digest_sha256": desired["digest_sha256"],
                "bundle_bytes": _cached_dir_bytes(bpath),
                "integrity_status": integrity_status,
                "health_status": health_status,
                "health_action": rec.get("action", "none"),
                "running": alive,
                "ui_open": ui_shells_open > 0,
                "ui_shells_open": ui_shells_open,
                "pid": rp.pid if alive and rp else None,
                "url": rp.url if alive and rp else None,
                "gui_mode": (manifest.get("gui") or {}).get("mode", "headless"),
                "egress_mode": (manifest.get("security") or {}).get("egress_mode", "deny-all"),
                "ram_cap_mb": (manifest.get("resources") or {}).get("ram_mb", 0),
                "cpu_cap_pct": (manifest.get("resources") or {}).get("cpu_cap_pct", 100),
                "slot_weight": (manifest.get("resources") or {}).get("slot_weight", 0.5),
                "vault_prefix": (manifest.get("storage") or {}).get("vault_prefix", ""),
                "license_required": bool((manifest.get("license") or {}).get("required", False)),
                "mcp_namespace": (manifest.get("mcp") or {}).get("namespace", ""),
                "mcp_tool_count": len((manifest.get("mcp") or {}).get("tools") or []),
                "stats": proc_stats,
            })
        return rows

    @app.route("/api/overview")
    def api_overview() -> Response:
        containers = _build_containers_list()
        vstats = engine.broker.stats()
        include_containers = request.args.get("include_containers") == "1"
        uni_total = 0
        uni_running = 0
        uni_ram_mb = 0.0
        uni_seen: set[str] = set()
        for r, _ns_id, _is_leg in _scan_universal_targets():
            croot = r / "containers"
            if not croot.is_dir():
                continue
            for d in croot.iterdir():
                if not (d.is_dir() and (d / "meta.json").is_file()) or d.name in uni_seen:
                    continue
                uni_seen.add(d.name)
                uni_total += 1
                tr = universal_running.get(d.name)
                if tr:
                    try:
                        import psutil as _ps
                        if _ps.pid_exists(int(tr["pid"])):
                            uni_running += 1
                            uni_ram_mb += float(_ps.Process(int(tr["pid"])).memory_info().rss) / (1024 * 1024)
                    except Exception:
                        pass
        ns_base = _find_ns_root()
        ns_cnt = 0
        net_cnt = 0
        if (ns_base / "namespaces").is_dir():
            from ..namespaces import NamespaceManager as _NM
            _nm = _NM(ns_base)
            ns_cnt = len(_nm.list_namespaces())
            net_cnt = len(NetworkManager(ns_base).list_networks())
        payload: Dict[str, Any] = {
            "success": True,
            "engine": {
                "root": str(engine.store.root),
                "abi": current_host_abi(),
                "has_pub_key": bool(engine.public_key_path and engine.public_key_path.is_file()),
                "pub_key_name": engine.public_key_path.name if engine.public_key_path else None,
                "version": get_engine_version(),
                "has_priv_key": bool(engine.private_key_path and engine.private_key_path.is_file()),
                "self": engine.engine_self_stats(),
            },
            "disk_profile": engine.disk_profile.to_dict(),
            "governor": engine.governor.status(),
            "host_hw": host_hardware_summary(ns_base),
            "settings": {
                "poll_interval_ms": _get_settings().get("poll_interval_ms", 2500),
                "scan_namespaces": _get_settings().get("scan_namespaces", True),
                "verify_sig_on_launch": _get_settings().get("verify_sig_on_launch", True),
            },
            "counts": {
                "apps_total": len(containers),
                "apps_running": sum(1 for c in containers if c["running"]),
                "apps_verified": sum(1 for c in containers if c["integrity_status"] == "verified"),
                "apps_healthy": sum(1 for c in containers if c["health_status"] == "healthy"),
                "apps_alert": sum(1 for c in containers if c["integrity_status"] != "verified"),
                "images_total": len(containers),
                "universal_total": uni_total,
                "universal_running": uni_running,
                "universal_ram_mb": round(uni_ram_mb, 1),
                "namespaces_total": ns_cnt,
                "networks_total": net_cnt,
                "vault_objects": vstats["object_count"],
                "backups": len(list(engine.store.backups_dir.glob("*.tflbak"))),
            },
            "disk_bytes": {
                "common": _cached_dir_bytes(engine.store.common_dir),
                "bundles": _cached_dir_bytes(engine.store.bundles_dir),
                "vault": _cached_dir_bytes(engine.store.vault_dir / "objects"),
                "staging": _cached_dir_bytes(engine.store.vault_dir / ".staging"),
                "db": _cached_dir_bytes(engine.store.db_dir),
                "scratch": _cached_dir_bytes(engine.store.scratch_dir, ttl_sec=4.0),
                "backups": _cached_dir_bytes(engine.store.backups_dir),
                "logs": _cached_dir_bytes(engine.store.logs_dir, ttl_sec=4.0),
            },
            "vault": vstats,
        }
        if include_containers:
            payload["containers"] = containers
        return jsonify(payload)

    @app.route("/api/containers")
    def api_containers() -> Response:
        return jsonify({"success": True, "containers": _build_containers_list()})

    @app.route("/api/containers/<app_id>/start", methods=["POST"])
    def api_start_container(app_id: str) -> Response:
        if not engine.public_key_path or not engine.public_key_path.is_file():
            return jsonify({"success": False, "error": "No public signing key loaded"}), 400
        body = request.get_json(silent=True) or {}
        lic_tok = body.get("license_token")
        # If prototype has dev priv key and app requires license & caller didn't pass one, refuse unless explicit
        try:
            res = engine.start_app(app_id, engine.public_key_path, license_token=lic_tok)
            _invalidate_caches()
            return jsonify({"success": True, "container": res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/containers/<app_id>/stop", methods=["POST"])
    def api_stop_container(app_id: str) -> Response:
        try:
            res = engine.stop_app(app_id)
            _invalidate_caches()
            return jsonify({"success": True, **res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/containers/<app_id>/restart", methods=["POST"])
    def api_restart_container(app_id: str) -> Response:
        if not engine.public_key_path or not engine.public_key_path.is_file():
            return jsonify({"success": False, "error": "No public signing key loaded"}), 400
        try:
            engine.stop_app(app_id)
            res = engine.start_app(app_id, engine.public_key_path)
            _invalidate_caches()
            return jsonify({"success": True, "container": res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/containers/<app_id>/open", methods=["POST"])
    def api_open_container_ui(app_id: str) -> Response:
        rp = engine.running.get(app_id)
        if not rp or not rp.is_alive():
            return jsonify({"success": False, "error": "Container is not running"}), 400
        open_url = f"{rp.url}/?t={rp.token}"
        title = app_id
        width, height = 960, 640
        gui_mode = "web-brokered"
        state = engine.store.load_desired_state()
        desired = next((a for a in state.get("apps", []) if a["id"] == app_id), None)
        if desired:
            mpath = engine.store.get_bundle_path(app_id, desired["version"]) / "tifalab.json"
            if mpath.is_file():
                m = load_json_file(mpath)
                gui_mode = (m.get("gui") or {}).get("mode", "web-brokered")
                win = (m.get("gui") or {}).get("window") or {}
                title = win.get("title") or m.get("name") or app_id
                width = int(win.get("width", width))
                height = int(win.get("height", height))
        if gui_mode == "tkinter-native":
            return jsonify({"success": True, "url": rp.url, "mode": "tkinter-native", "message": f"{title} renders natively via Tkinter on your desktop."})
        # Spawn a thin native PyWebView desktop window (NO Chrome/browser, token passed via stdin pipe!)
        shell_proc = spawn_host_shell(
            title=title,
            url=open_url,
            width=width,
            height=height,
            cwd=Path(__file__).resolve().parent.parent.parent,
        )
        engine.register_ui_shell(app_id, shell_proc)
        return jsonify({"success": True, "url": rp.url, "mode": "native-pywebview"})

    @app.route("/api/images")
    def api_images() -> Response:
        images: List[Dict[str, Any]] = []
        lock_libs = _load_common_lock(engine.store.common_dir)
        if engine.store.bundles_dir.is_dir():
            for app_dir in sorted(engine.store.bundles_dir.iterdir()):
                if not app_dir.is_dir():
                    continue
                for ver_dir in sorted(app_dir.iterdir()):
                    if not ver_dir.is_dir():
                        continue
                    sig_ok = False
                    sig_detail = "unverified"
                    rec_entry = _get_reconcile_map().get(app_dir.name)
                    if rec_entry and rec_entry.get("version") == ver_dir.name:
                        sig_ok = rec_entry.get("status") == "healthy"
                        if sig_ok:
                            d_state = engine.store.load_desired_state()
                            d_app = next((a for a in d_state.get("apps", []) if a["id"] == app_dir.name), None)
                            sig_detail = (d_app or {}).get("digest_sha256", "verified")
                        else:
                            sig_detail = rec_entry.get("detail") or rec_entry.get("status", "failed")
                    elif engine.public_key_path and engine.public_key_path.is_file():
                        sig_ok, sig_detail = verify_bundle_signature(ver_dir, engine.public_key_path)
                    mpath = ver_dir / "tifalab.json"
                    manifest = load_json_file(mpath) if mpath.is_file() else {}
                    common_deps_info, common_bytes = _common_dep_stats(manifest, engine.store.common_dir, lock_libs)
                    rootfs_dir = ver_dir / "rootfs"
                    rootfs_groups = 0
                    if rootfs_dir.is_dir():
                        seen = set()
                        for p in rootfs_dir.rglob("*"):
                            if not p.is_file():
                                continue
                            rp_parts = p.relative_to(rootfs_dir).parts
                            if "__pycache__" in rp_parts or p.name.endswith(".pyc"):
                                continue
                            seen.add(rp_parts[0] if len(rp_parts) > 1 else "(entrypoint)")
                        rootfs_groups = len(seen)
                    layer_count = (
                        1  # BASE
                        + (1 if mpath.is_file() else 0)
                        + (1 if (ver_dir / "config.json").is_file() else 0)
                        + (1 if (ver_dir / "sbom.spdx.json").is_file() else 0)
                        + rootfs_groups
                        + len(common_deps_info)
                        + 2  # ENV/CMD + SIGN
                    )
                    rp = engine.running.get(app_dir.name)
                    in_use = bool(rp and rp.is_alive())
                    created_ts = datetime.fromtimestamp(mpath.stat().st_mtime, tz=timezone.utc).isoformat() if mpath.is_file() else ""
                    images.append({
                        "id": app_dir.name,
                        "name": manifest.get("name", app_dir.name),
                        "version": ver_dir.name,
                        "bytes": _cached_dir_bytes(ver_dir),
                        "common_bytes": common_bytes,
                        "layer_count": layer_count,
                        "in_use": in_use,
                        "created_iso": created_ts,
                        "verified": sig_ok,
                        "sig_detail": sig_detail,
                        "gui_mode": (manifest.get("gui") or {}).get("mode", "headless"),
                        "common_deps": manifest.get("common_deps") or [],
                        "arch": manifest.get("arch") or [],
                    })

        common_libs: List[Dict[str, Any]] = []
        for key, meta in sorted(lock_libs.items()):
            common_libs.append({"key": key, **meta})
        return jsonify({"success": True, "images": images, "common_libs": common_libs})

    @app.route("/api/images/<app_id>/<version>/details")
    def api_image_details(app_id: str, version: str) -> Response:
        ver_dir = _safe_bundle_dir(engine.store.bundles_dir, app_id, version)
        if ver_dir is None:
            return jsonify({"success": False, "error": f"Image {app_id}:{version} not found"}), 404
        mpath = ver_dir / "tifalab.json"
        if not mpath.is_file():
            return jsonify({"success": False, "error": "Missing tifalab.json"}), 404

        manifest = load_json_file(mpath)
        sig_ok = False
        sig_detail = "unverified"
        if engine.public_key_path and engine.public_key_path.is_file():
            sig_ok, sig_detail = verify_bundle_signature(ver_dir, engine.public_key_path)

        lock_libs = _load_common_lock(engine.store.common_dir)
        common_deps_info, common_bytes = _common_dep_stats(manifest, engine.store.common_dir, lock_libs)
        layers, delta_bytes, rootfs_file_count = _build_image_layers(ver_dir, manifest, sig_ok, sig_detail, common_deps_info)

        # Parse SPDX SBOM packages if present
        packages: List[Dict[str, Any]] = []
        sbom_path = ver_dir / "sbom.spdx.json"
        sbom_version = ""
        if sbom_path.is_file():
            try:
                sbom_obj = json.loads(sbom_path.read_text(encoding="utf-8"))
                sbom_version = str(sbom_obj.get("spdxVersion", ""))
                for pkg in sbom_obj.get("packages") or []:
                    packages.append({
                        "name": pkg.get("name", ""),
                        "version": pkg.get("versionInfo", ""),
                        "source": pkg.get("downloadLocation", "NOASSERTION"),
                        "shared": "(.common)" in str(pkg.get("versionInfo", "")),
                    })
            except (OSError, json.JSONDecodeError):
                pass

        # Locate optional Dockerfile (inside bundle first, else examples/<app_id>/Dockerfile reference)
        repo_root = Path(__file__).resolve().parent.parent.parent
        dockerfile_info: Optional[Dict[str, str]] = None
        for src_label, cand in (
            ("bundle", ver_dir / "Dockerfile"),
            ("examples-reference", repo_root / "examples" / app_id / "Dockerfile"),
        ):
            if cand.is_file():
                dockerfile_info = {
                    "source": src_label,
                    "path": str(cand),
                    "content": cand.read_text(encoding="utf-8", errors="replace"),
                }
                break

        rp = engine.running.get(app_id)
        in_use = bool(rp and rp.is_alive())
        state = engine.store.load_desired_state()
        desired = next((a for a in state.get("apps", []) if a["id"] == app_id), None)
        sig_block = manifest.get("signature") or {}
        created_ts = datetime.fromtimestamp(mpath.stat().st_mtime, tz=timezone.utc).isoformat()
        pipeline = [
            {"step": "1", "title": "Stage rootfs/", "detail": f"Collected {rootfs_file_count} app/icon/entry files into read-only rootfs/ (excl. __pycache__)."},
            {"step": "2", "title": "Manifest & OCI", "detail": "Validated tifalab.json schema, generated OCI config.json & SPDX-2.3 sbom.spdx.json."},
            {"step": "3", "title": "Link .common", "detail": f"Declared {len(common_deps_info)} shared ABI dep(s) ({common_bytes} B) — shipped once, mounted read-only."},
            {"step": "4", "title": "Ed25519 Sign", "detail": f"Computed deterministic SHA-256 tree digest & signed with key '{sig_block.get('key_id', 'none')}'."},
            {"step": "5", "title": "Install Store", "detail": f"Verified & committed immutably to store/bundles/{app_id}/{version} + desired-state.json."},
        ]

        return jsonify({
            "success": True,
            "image": {
                "id": app_id,
                "name": manifest.get("name", app_id),
                "version": version,
                "rollback_version": (desired or {}).get("rollback_version"),
                "in_use": in_use,
                "pid": rp.pid if in_use and rp else None,
                "url": rp.url if in_use and rp else None,
                "created_iso": created_ts,
                "delta_bytes": delta_bytes,
                "common_bytes": common_bytes,
                "total_effective_bytes": delta_bytes + common_bytes,
                "rootfs_file_count": rootfs_file_count,
                "gui_mode": (manifest.get("gui") or {}).get("mode", "headless"),
                "min_engine": manifest.get("min_engine", ""),
                "arch": manifest.get("arch") or [],
                "entrypoint": manifest.get("entrypoint") or [],
                "verified": sig_ok,
                "sig_detail": sig_detail,
                "key_id": sig_block.get("key_id", "none"),
                "algorithm": sig_block.get("algorithm", "none"),
                "digest_sha256": sig_block.get("bundle_digest_sha256") or (desired or {}).get("digest_sha256", ""),
                "policy_hash": compute_policy_hash(manifest),
                "bundle_path": str(ver_dir),
            },
            "layers": layers,
            "pipeline": pipeline,
            "common_deps": common_deps_info,
            "sbom_version": sbom_version,
            "packages": packages,
            "security_audit": _build_security_audit(manifest, sig_ok, sig_detail),
            "dockerfile": dockerfile_info,
            "manifest": manifest,
        })

    @app.route("/api/images/install", methods=["POST"])
    def api_install_image() -> Response:
        if not engine.public_key_path or not engine.public_key_path.is_file():
            return jsonify({"success": False, "error": "No public signing key loaded"}), 400
        body = request.get_json(silent=True) or {}
        bpath = Path(str(body.get("bundle_path", "")).strip())
        if not bpath.is_dir():
            return jsonify({"success": False, "error": f"Bundle directory not found: {bpath}"}), 400
        try:
            rec = engine.store.install_bundle(bpath, engine.public_key_path)
            _invalidate_caches()
            return jsonify({"success": True, "installed": rec})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/reconcile", methods=["POST"])
    def api_reconcile() -> Response:
        if not engine.public_key_path or not engine.public_key_path.is_file():
            return jsonify({"success": False, "error": "No public signing key loaded"}), 400
        results = engine.reconcile(engine.public_key_path)
        reconcile_cache["map"] = {r["app_id"]: r for r in results}
        reconcile_cache["ts"] = time.monotonic()
        return jsonify({"success": True, "results": results})

    @app.route("/api/vault")
    def api_vault() -> Response:
        backups = [
            {"name": p.name, "bytes": p.stat().st_size, "path": str(p)}
            for p in sorted(engine.store.backups_dir.glob("*.tflbak"), key=lambda x: x.stat().st_mtime, reverse=True)
        ]
        return jsonify({
            "success": True,
            "stats": engine.broker.stats(),
            "objects": engine.broker.list_objects(),
            "backups": backups,
            "scratch_bytes": _dir_bytes(engine.store.scratch_dir),
            "vault_dir": str(engine.store.vault_dir),
        })

    @app.route("/api/vault/import", methods=["POST"])
    def api_vault_import() -> Response:
        body = request.get_json(silent=True) or {}
        fpath = Path(str(body.get("host_path", "")).strip())
        app_id = str(body.get("app_id", "desktop")).strip() or "desktop"
        prefix = str(body.get("prefix", f"apps/{app_id}")).strip()
        try:
            res = engine.broker.import_host_file(fpath, app_id, prefix)
            return jsonify({"success": True, "result": res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/vault/export", methods=["POST"])
    def api_vault_export() -> Response:
        body = request.get_json(silent=True) or {}
        prefix = str(body.get("prefix", "")).strip()
        name = str(body.get("logical_name", "")).strip()
        dest = Path(str(body.get("dest_path", "")).strip())
        owner = str(body.get("owner_app", "")).strip()
        allowed = prefix.split("/")[0] + "/" + prefix.split("/")[1] if "/" in prefix else prefix
        try:
            res = engine.broker.export_to_host(prefix, name, dest, owner or "desktop", allowed)
            return jsonify({"success": True, "result": res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/vault/checkpoint", methods=["POST"])
    def api_vault_checkpoint() -> Response:
        log_f, ckpt_f, ms = engine.broker.checkpoint_wal()
        return jsonify({"success": True, "log_frames": log_f, "checkpointed_frames": ckpt_f, "wall_ms": ms})

    @app.route("/api/vault/clean-scratch", methods=["POST"])
    def api_clean_scratch() -> Response:
        active_dirs = {str(rp.scratch_dir.resolve()) for rp in engine.running.values() if rp.is_alive()}
        removed = 0
        if engine.store.scratch_dir.is_dir():
            for child in engine.store.scratch_dir.iterdir():
                if str(child.resolve()) in active_dirs:
                    continue
                if child.is_dir():
                    removed += _dir_bytes(child)
                    shutil.rmtree(child, ignore_errors=True)
                elif child.is_file():
                    removed += child.stat().st_size
                    child.unlink(missing_ok=True)
        return jsonify({"success": True, "reclaimed_bytes": removed, "residual_bytes": _dir_bytes(engine.store.scratch_dir)})

    @app.route("/api/vault/backup", methods=["POST"])
    def api_vault_backup() -> Response:
        body = request.get_json(silent=True) or {}
        pw = str(body.get("passphrase", "")).strip()
        if len(pw) < 6:
            return jsonify({"success": False, "error": "Passphrase must be at least 6 characters"}), 400
        name = str(body.get("name", "")).strip() or f"engine_{time.strftime('%Y%m%d_%H%M%S')}.tflbak"
        if not name.endswith(".tflbak"):
            name += ".tflbak"
        out_path = engine.store.backups_dir / Path(name).name
        try:
            res = create_encrypted_backup(engine.broker, out_path, pw)
            return jsonify({"success": True, "backup": res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/mcp")
    def api_mcp() -> Response:
        tools: List[Dict[str, Any]] = []
        state = engine.store.load_desired_state()
        for desired in state.get("apps", []):
            bpath = engine.store.get_bundle_path(desired["id"], desired["version"])
            if not (bpath / "tifalab.json").is_file():
                continue
            m = load_json_file(bpath / "tifalab.json")
            ns = m["mcp"]["namespace"]
            live = desired["id"] in engine.running and engine.running[desired["id"]].is_alive()
            for t in m["mcp"]["tools"]:
                tools.append({
                    "fq_name": f"{ns}.{t['name']}",
                    "app_id": desired["id"],
                    "live": live,
                    "risk_level": t["risk_level"],
                    "requires_confirmation": t["requires_confirmation"],
                    "description": t.get("description", ""),
                })
        return jsonify({
            "success": True,
            "tools": tools,
            "audit": _tail_jsonl(engine.store.logs_dir / "mcp_audit.jsonl", 80),
        })

    @app.route("/api/telemetry")
    def api_telemetry() -> Response:
        return jsonify({
            "success": True,
            "disk_profile": engine.disk_profile.to_dict(),
            "governor": engine.governor.status(),
            "engine_self": engine.engine_self_stats(),
            "steps": _tail_jsonl(engine.telemetry_path, 80),
        })

    @app.route("/api/settings/disk-mode", methods=["POST"])
    def api_disk_mode() -> Response:
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode", "auto"))
        if mode not in ("auto", "ssd", "hdd"):
            return jsonify({"success": False, "error": "mode must be auto, ssd, or hdd"}), 400
        prof = detect_disk_profile(engine.store.vault_dir, force_mode=mode)
        engine.disk_profile = prof
        engine.broker.disk_profile = prof
        engine.governor.disk_profile = prof
        return jsonify({"success": True, "disk_profile": prof.to_dict()})

    @app.route("/api/license/verify", methods=["POST"])
    def api_verify_license() -> Response:
        if not engine.public_key_path or not engine.public_key_path.is_file():
            return jsonify({"success": False, "error": "No public key loaded"}), 400
        body = request.get_json(silent=True) or {}
        ok, msg, payload = verify_license_for_app(
            str(body.get("token", "")),
            engine.public_key_path,
            str(body.get("app_id", "")),
            watermark_path=engine.store.keys_dir / "license.watermark.json",
        )
        return jsonify({"success": True, "valid": ok, "message": msg, "payload": payload})

    @app.route("/api/license/issue-dev", methods=["POST"])
    def api_issue_dev_license() -> Response:
        if not engine.private_key_path or not engine.private_key_path.is_file():
            return jsonify({"success": False, "error": "No private key available (dev-only action)"}), 400
        body = request.get_json(silent=True) or {}
        apps = [a.strip() for a in str(body.get("apps", "*")).split(",") if a.strip()]
        tok = issue_license_token(engine.private_key_path, str(body.get("account", "dev-local")), str(body.get("plan", "pro")), apps)
        return jsonify({"success": True, "token": tok})

    universal_running: Dict[str, Dict[str, Any]] = {}
    sig_verify_cache: Dict[str, tuple[float, float, Dict[str, Any]]] = {}
    disk_stat_cache: Dict[str, tuple[float, Dict[str, Any]]] = {}

    from ..container_studio import (
        EngineSettingsStore,
        NetworkManager,
        analyze_image_container_disk,
        diff_vault_to_host,
        hardlink_dedup_container,
        host_hardware_summary,
        run_containment_probes,
        safe_push_workspace_files,
    )
    settings_store = EngineSettingsStore(engine.store.root)

    def _get_settings() -> Dict[str, Any]:
        return settings_store.load()

    def _read_universal_roots_file() -> List[str]:
        cfg_file = engine.store.root / "universal_roots.json"
        if not cfg_file.is_file():
            return []
        try:
            # utf-8-sig handles files saved with or without UTF-8 BOM (e.g. PowerShell 5.1 Set-Content!)
            cfg_data = json.loads(cfg_file.read_text(encoding="utf-8-sig"))
            if isinstance(cfg_data, dict) and isinstance(cfg_data.get("roots"), list):
                return [str(x).strip() for x in cfg_data["roots"] if str(x).strip()]
        except Exception:
            pass
        return []

    def _save_universal_roots_file(roots_list: List[str]) -> None:
        cfg_file = engine.store.root / "universal_roots.json"
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        unique: List[str] = []
        for r in roots_list:
            norm = str(Path(r).resolve())
            if norm not in unique:
                unique.append(norm)
        cfg_file.write_text(json.dumps({"roots": unique}, indent=2), encoding="utf-8")

    def _universal_roots() -> List[Path]:
        import os as _os
        roots: List[Path] = [engine.store.root.resolve()]
        candidates: List[str] = _read_universal_roots_file()
        env_raw = _os.environ.get("TIFALAB_UNIVERSAL_ROOTS", "")
        if env_raw:
            candidates.extend(seg.strip() for seg in env_raw.split(_os.pathsep) if seg.strip())
        for raw in candidates:
            cand = Path(raw)
            if cand.is_dir():
                resolved = cand.resolve()
                if resolved not in roots:
                    roots.append(resolved)
        return roots

    def _pick_native_folder(title: str) -> str:
        try:
            import webview as _wv
            if getattr(_wv, "windows", None):
                res = _wv.windows[0].create_file_dialog(_wv.FOLDER_DIALOG)
                if res:
                    return str(res[0])
                return ""
        except Exception:
            pass
        try:
            import tkinter as _tk
            from tkinter import filedialog as _fd
            tk_r = _tk.Tk()
            tk_r.withdraw()
            tk_r.attributes("-topmost", True)
            picked = _fd.askdirectory(title=title, parent=tk_r)
            tk_r.destroy()
            return str(picked or "")
        except Exception:
            return ""

    def _pick_native_file(title: str, file_types: tuple = (("Executables", "*.exe *.msi"), ("All files", "*.*"))) -> str:
        try:
            import webview as _wv
            if getattr(_wv, "windows", None):
                ft = ("Executables (*.exe;*.msi)", "All files (*.*)")
                res = _wv.windows[0].create_file_dialog(_wv.OPEN_DIALOG, allow_multiple=False, file_types=ft)
                if res:
                    return str(res[0])
                return ""
        except Exception:
            pass
        try:
            import tkinter as _tk
            from tkinter import filedialog as _fd
            tk_r = _tk.Tk()
            tk_r.withdraw()
            tk_r.attributes("-topmost", True)
            picked = _fd.askopenfilename(title=title, filetypes=list(file_types), parent=tk_r)
            tk_r.destroy()
            return str(picked or "")
        except Exception:
            return ""

    def _target_build_root(requested: str = "") -> Path:
        req = requested.strip()
        if req:
            p = Path(req).resolve()
            p.mkdir(parents=True, exist_ok=True)
            saved = _read_universal_roots_file()
            saved.append(str(p))
            _save_universal_roots_file(saved)
            return p
        saved = _read_universal_roots_file()
        for s in saved:
            if Path(s).is_dir():
                return Path(s).resolve()
        return engine.store.root.resolve()

    @app.route("/api/universal/roots/browse", methods=["POST"])
    def api_universal_roots_browse() -> Response:
        body = request.get_json(silent=True) or {}
        path_str = str(body.get("path", "")).strip()
        if not path_str and not bool(body.get("manual_only", False)):
            path_str = _pick_native_folder("Select Containers Root Folder")
            if not path_str:
                return jsonify({"success": True, "cancelled": True, "roots": [str(r) for r in _universal_roots()]})
        p = Path(path_str)
        if not p.is_dir():
            return jsonify({"success": False, "error": f"Folder not found: {path_str}"}), 400
        saved = _read_universal_roots_file()
        saved.append(str(p.resolve()))
        _save_universal_roots_file(saved)
        return jsonify({"success": True, "cancelled": False, "added": str(p.resolve()), "roots": [str(r) for r in _universal_roots()]})

    @app.route("/api/universal/pick-exe", methods=["POST"])
    def api_universal_pick_exe() -> Response:
        picked = _pick_native_file("Select Desktop Executable (.exe or .msi)")
        if not picked:
            return jsonify({"success": True, "cancelled": True, "path": ""})
        return jsonify({"success": True, "cancelled": False, "path": picked})

    @app.route("/api/universal/convert-exe", methods=["POST"])
    def api_universal_convert_exe() -> Response:
        import re as _re
        from ..remote_image_builder import build_image_from_local_exe, launch_container_low_il_gui
        from ..win_sandbox_launch import inspect_process_integrity_sid
        body = request.get_json(silent=True) or {}
        exe_path = str(body.get("exe_path", "")).strip()
        if not exe_path:
            return jsonify({"success": False, "error": "exe_path is required"}), 400
        raw_id = str(body.get("app_id", "")).strip().lower() or _re.sub(r"[^a-z0-9-]+", "-", Path(exe_path).stem.lower()).strip("-")
        app_id = _re.sub(r"[^a-z0-9-]+", "-", raw_id).strip("-")[:60]
        if len(app_id) < 3:
            app_id = f"app-{app_id}"
        version = str(body.get("version", "")).strip() or "1.0.0"
        display_name = str(body.get("name", "")).strip() or Path(exe_path).stem
        app_kind = "cli" if str(body.get("app_kind", "gui")).strip().lower() == "cli" else "gui"
        egress = str(body.get("egress", "deny-all")).strip()
        if egress not in ("deny-all", "controlled-http", "allowlist"):
            egress = "deny-all"
        include_parent = bool(body.get("include_parent", False))
        create_ctr = bool(body.get("create_container", True))
        use_hardlink = bool(body.get("use_hardlink", _get_settings().get("default_hardlink_images", True)))
        auto_launch = bool(body.get("auto_launch", False)) and create_ctr
        ns_id = str(body.get("namespace_id", "")).strip() or None
        try:
            target_root = _target_root_for_namespace(ns_id, str(body.get("target_root", "")))
            built = build_image_from_local_exe(
                exe_path=exe_path,
                app_id=app_id,
                version=version,
                engine_root=target_root,
                display_name=display_name,
                app_kind=app_kind,
                egress_mode=egress,
                include_parent_folder=include_parent,
                create_container=create_ctr,
                use_hardlink=use_hardlink,
                namespace_id=ns_id,
            )
            _invalidate_universal_caches()
            launch_info = None
            if auto_launch:
                li = launch_container_low_il_gui(target_root, app_id, verify_signature=bool(_get_settings().get("verify_sig_on_launch", True)))
                universal_running[app_id] = li
                launch_info = {"pid": li["pid"], "live_il_sid": inspect_process_integrity_sid(li["pid"])}
            return jsonify({"success": True, "built": built, "launched": launch_info, "target_root": str(target_root), "namespace_id": ns_id or ""})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/download-image", methods=["POST"])
    def api_universal_download_image() -> Response:
        import re as _re
        from ..remote_image_builder import build_image_from_remote_zip, launch_container_low_il_gui
        from ..win_sandbox_launch import inspect_process_integrity_sid
        body = request.get_json(silent=True) or {}
        url = str(body.get("url", "")).strip()
        entry_exe = str(body.get("entry_exe", "")).strip()
        if not url or not entry_exe:
            return jsonify({"success": False, "error": "url and entry_exe are required"}), 400
        raw_id = str(body.get("app_id", "")).strip().lower() or _re.sub(r"[^a-z0-9-]+", "-", Path(entry_exe).stem.lower()).strip("-")
        app_id = _re.sub(r"[^a-z0-9-]+", "-", raw_id).strip("-")[:60]
        if len(app_id) < 3:
            app_id = f"app-{app_id}"
        version = str(body.get("version", "")).strip() or "1.0.0"
        display_name = str(body.get("name", "")).strip() or app_id
        expected_sha = str(body.get("sha256", "")).strip() or None
        egress = str(body.get("egress", "deny-all")).strip()
        if egress not in ("deny-all", "controlled-http", "allowlist"):
            egress = "deny-all"
        local_conf = bool(body.get("local_conf", True))
        create_ctr = bool(body.get("create_container", True))
        use_hardlink = bool(body.get("use_hardlink", _get_settings().get("default_hardlink_images", True)))
        auto_launch = bool(body.get("auto_launch", False)) and create_ctr
        ns_id = str(body.get("namespace_id", "")).strip() or None
        try:
            target_root = _target_root_for_namespace(ns_id, str(body.get("target_root", "")))
            built = build_image_from_remote_zip(
                url=url,
                app_id=app_id,
                version=version,
                engine_root=target_root,
                entry_exe_name=entry_exe,
                display_name=display_name,
                expected_sha256=expected_sha,
                portable_local_conf=local_conf,
                egress_mode=egress,
                create_container=create_ctr,
                use_hardlink=use_hardlink,
                namespace_id=ns_id,
            )
            _invalidate_universal_caches()
            launch_info = None
            if auto_launch:
                extra = ["-multiInst", "-nosession", "-noPlugin"] if "notepad" in app_id else None
                li = launch_container_low_il_gui(target_root, app_id, extra_args=extra, verify_signature=bool(_get_settings().get("verify_sig_on_launch", True)))
                universal_running[app_id] = li
                launch_info = {"pid": li["pid"], "live_il_sid": inspect_process_integrity_sid(li["pid"])}
            return jsonify({"success": True, "built": built, "launched": launch_info, "target_root": str(target_root), "namespace_id": ns_id or ""})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    def _find_universal_root(app_id: str) -> Optional[Path]:
        hit = _find_universal_container(app_id)
        return hit[0] if hit else None

    def _scan_universal_targets() -> List[tuple[Path, str, bool]]:
        """
        Return ordered `(root_path, namespace_id, is_legacy_flat)` scan targets.
        Namespaced roots (`<root>/namespaces/<ns_id>`) are returned FIRST so they always
        take precedence over legacy flat copies when deduplicating by app_id!
        """
        cfg = _get_settings()
        base_roots = _universal_roots()
        targets: List[tuple[Path, str, bool]] = []
        seen_paths: set[str] = set()
        if cfg.get("scan_namespaces", True):
            for r in base_roots:
                ns_parent = r / "namespaces"
                if ns_parent.is_dir():
                    for d in sorted(ns_parent.iterdir()):
                        if d.is_dir() and (d / "namespace.json").is_file():
                            rp = d.resolve()
                            key = str(rp)
                            if key not in seen_paths:
                                seen_paths.add(key)
                                targets.append((rp, d.name, False))
        for r in base_roots:
            rp = r.resolve()
            key = str(rp)
            if key not in seen_paths:
                seen_paths.add(key)
                has_ns = (rp / "namespaces").is_dir() and any((rp / "namespaces").iterdir())
                targets.append((rp, "", has_ns))
        return targets

    def _find_universal_container(app_id: str) -> Optional[tuple[Path, Path, str]]:
        for r, ns_id, _is_legacy in _scan_universal_targets():
            cdir = r / "containers" / app_id
            if (cdir / "meta.json").is_file():
                return r, cdir, ns_id
        return None

    def _verify_uni_sig_cached(image_dir: Optional[Path], ttl_sec: float = 120.0) -> Dict[str, Any]:
        if not image_dir or not Path(image_dir).is_dir():
            return {"valid": False, "detail": "missing_image_dir", "key_id": "", "entry_sha256_match": False}
        from ..remote_image_builder import verify_universal_image_signature
        idir = Path(image_dir).resolve()
        mp = idir / "manifest.json"
        mtime = mp.stat().st_mtime if mp.is_file() else 0.0
        now = time.monotonic()
        hit = sig_verify_cache.get(str(idir))
        if hit and hit[1] == mtime and (now - hit[0]) < ttl_sec:
            return hit[2]
        res = verify_universal_image_signature(idir, verify_rootfs_hash=True)
        sig_verify_cache[str(idir)] = (now, mtime, res)
        return res

    def _analyze_disk_cached(image_dir: Optional[Path], container_dir: Path, ttl_sec: float = 45.0) -> Dict[str, Any]:
        key = f"{image_dir or ''}|{container_dir}"
        now = time.monotonic()
        hit = disk_stat_cache.get(key)
        if hit and (now - hit[0]) < ttl_sec:
            return hit[1]
        res = analyze_image_container_disk(image_dir, container_dir)
        disk_stat_cache[key] = (now, res)
        return res

    def _ns_root_for_id(ns_id: str) -> Path:
        base = _find_ns_root()
        return base / "namespaces" / ns_id

    def _target_root_for_namespace(ns_id: Optional[str], fallback_root: str = "") -> Path:
        if ns_id and str(ns_id).strip():
            from ..namespaces import NamespaceManager
            ns_base = _find_ns_root()
            nm = NamespaceManager(ns_base)
            nid = str(ns_id).strip().lower()
            if not nm.policy_path(nid).is_file():
                nm.init_default_namespaces()
            if not nm.policy_path(nid).is_file():
                raise FileNotFoundError(f"Namespace '{nid}' not found at {ns_base}")
            return nm.ns_root(nid)
        return _target_build_root(fallback_root)

    def _invalidate_universal_caches() -> None:
        sig_verify_cache.clear()
        disk_stat_cache.clear()

    @app.route("/api/universal/preflight")
    def api_universal_preflight() -> Response:
        from ..preflight_probe import probe_host_capabilities
        return jsonify({"success": True, "preflight": probe_host_capabilities(engine.store.root.anchor or None)})

    @app.route("/api/universal/scan", methods=["POST"])
    def api_universal_scan() -> Response:
        from ..preflight_probe import scan_installer_risk
        body = request.get_json(silent=True) or {}
        target = str(body.get("target", "")).strip()
        if not target:
            return jsonify({"success": False, "error": "target path is required"}), 400
        try:
            return jsonify({"success": True, "scan": scan_installer_risk(target)})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/containers")
    def api_universal_containers() -> Response:
        import psutil as _psutil
        from ..namespaces import NamespaceManager
        from ..win_sandbox_launch import inspect_process_integrity_sid

        cfg = _get_settings()
        show_legacy = bool(cfg.get("show_legacy_flat", True))
        ns_base = _find_ns_root()
        net_mgr = NetworkManager(ns_base) if (ns_base / "namespaces").is_dir() else None
        all_nets = net_mgr.list_networks() if net_mgr else []
        nets_by_ns_member: Dict[str, List[str]] = {}
        peers_by_ns_container: Dict[str, List[Dict[str, Any]]] = {}
        for net in all_nets:
            nid = net["namespace"]
            for m in net.get("members") or []:
                nets_by_ns_member.setdefault(f"{nid}:{m}", []).append(net["id"])
            for l in net.get("peer_links") or []:
                peers_by_ns_container.setdefault(f"{nid}:{l['source']}", []).append({
                    "peer": l["target"], "network": net["id"], "ports": l.get("ports", []), "allow_mcp": bool(l.get("allow_mcp", False)),
                })
                if l.get("bidirectional"):
                    peers_by_ns_container.setdefault(f"{nid}:{l['target']}", []).append({
                        "peer": l["source"], "network": net["id"], "ports": l.get("ports", []), "allow_mcp": bool(l.get("allow_mcp", False)),
                    })

        containers: List[Dict[str, Any]] = []
        images: List[Dict[str, Any]] = []
        used_by_image: Dict[str, List[Dict[str, Any]]] = {}
        seen_c: set[str] = set()
        seen_i: set[str] = set()
        legacy_backups_found: List[str] = []

        for r, ns_id, is_legacy in _scan_universal_targets():
            croot = r / "containers"
            if croot.is_dir():
                for d in sorted(croot.iterdir()):
                    mp = d / "meta.json"
                    if not (d.is_dir() and mp.is_file()):
                        continue
                    try:
                        meta = json.loads(mp.read_text(encoding="utf-8-sig"))
                    except Exception:
                        continue
                    aid = str(meta.get("id", d.name))
                    if is_legacy and aid in seen_c:
                        legacy_backups_found.append(str(d))
                        continue
                    if is_legacy and not show_legacy and ns_id == "":
                        continue
                    if aid in seen_c:
                        continue
                    seen_c.add(aid)
                    eff_ns = ns_id or str(meta.get("namespace", ""))
                    meta["namespace"] = eff_ns

                    pp = d / "policy.json"
                    pol = json.loads(pp.read_text(encoding="utf-8-sig")) if pp.is_file() else {}
                    live = False
                    pid = 0
                    ram_mb = 0.0
                    cpu_pct = 0.0
                    proc_cnt = 0
                    il_sid = ""
                    applied_limits: Dict[str, Any] = {}
                    tracked = universal_running.get(aid)
                    if tracked and _psutil.pid_exists(int(tracked["pid"])):
                        pid = int(tracked["pid"])
                        live = True
                        applied_limits = dict(tracked.get("applied_limits") or {})
                    elif (d / "live_status.json").is_file():
                        try:
                            ls = json.loads((d / "live_status.json").read_text(encoding="utf-8-sig"))
                            cand_pid = int(ls.get("pid", 0) or 0)
                            if cand_pid and _psutil.pid_exists(cand_pid):
                                p_chk = _psutil.Process(cand_pid)
                                if Path(meta.get("entry_exe", "")).name.lower() in p_chk.name().lower():
                                    pid = cand_pid
                                    live = True
                        except Exception:
                            pass
                    if live and pid:
                        try:
                            proc = _psutil.Process(pid)
                            kids = proc.children(recursive=True)
                            proc_cnt = 1 + len(kids)
                            rss_sum = proc.memory_info().rss
                            cpu_sum = proc.cpu_percent(interval=None)
                            for k in kids:
                                try:
                                    rss_sum += k.memory_info().rss
                                except _psutil.Error:
                                    pass
                            ram_mb = round(rss_sum / (1024 * 1024), 1)
                            cpu_pct = round(cpu_sum, 1)
                            il_sid = inspect_process_integrity_sid(pid)
                        except Exception:
                            pass

                    img_dir_raw = meta.get("image_dir")
                    img_dir_p = Path(img_dir_raw) if img_dir_raw else None
                    sig_info = _verify_uni_sig_cached(img_dir_p)
                    disk_info = _analyze_disk_cached(img_dir_p, d)

                    img_key = f"{meta.get('image_id') or aid}:{meta.get('version', '')}"
                    used_by_image.setdefault(img_key, []).append({"id": aid, "namespace": eff_ns, "running": live, "pid": pid})

                    res_cfg = meta.get("resources") or {}
                    vol_max_mb = int(res_cfg.get("volume_max_mb", 2048) or 2048)
                    vol_used_mb = round((disk_info["container_bytes"] + disk_info["work_vault_bytes"] + disk_info["output_vault_bytes"]) / (1024 * 1024), 1)
                    dv = meta.get("dedicated_vault") or {
                        "enabled": True,
                        "work_dir": str(meta.get("workspace_dir") or (d / "overlay" / "fs" / "UserProfile" / "workspace")),
                        "work_mode": "rw",
                        "output_dir": str(d / "overlay" / "fs" / "UserProfile" / "outputs"),
                    }

                    containers.append({
                        "meta": meta,
                        "id": aid,
                        "namespace": eff_ns,
                        "is_legacy_flat": is_legacy and not eff_ns,
                        "source_root": str(r),
                        "container_dir": str(d),
                        "signed": bool(sig_info.get("valid")),
                        "sig_detail": sig_info.get("detail", "unverified"),
                        "sig_key_id": sig_info.get("key_id", ""),
                        "running": live,
                        "pid": pid,
                        "proc_count": proc_cnt,
                        "ram_mb": ram_mb,
                        "cpu_pct": cpu_pct,
                        "live_il_sid": il_sid,
                        "applied_limits": applied_limits,
                        "disk": disk_info,
                        "volume_used_mb": vol_used_mb,
                        "volume_over_quota": vol_used_mb > vol_max_mb if vol_max_mb > 0 else False,
                        "dedicated_vault": dv,
                        "joined_networks": nets_by_ns_member.get(f"{eff_ns}:{aid}", []),
                        "peer_links": peers_by_ns_container.get(f"{eff_ns}:{aid}", []),
                        "wsb_exists": (d / f"{aid}.wsb").is_file(),
                        "firewall_plan_exists": (d / "firewall_plan.json").is_file() or (bool(eff_ns) and (r / "acl_and_firewall_plan.json").is_file()),
                        "remembered_grants": pol.get("remembered_grants", {}),
                    })

            iroot = r / "images"
            if iroot.is_dir():
                for mf_path in sorted(iroot.rglob("manifest.json")):
                    try:
                        mf = json.loads(mf_path.read_text(encoding="utf-8-sig"))
                    except Exception:
                        continue
                    key = f"{mf.get('id')}:{mf.get('version')}"
                    if is_legacy and key in seen_i:
                        continue
                    if is_legacy and not show_legacy and ns_id == "":
                        continue
                    if key in seen_i:
                        continue
                    seen_i.add(key)
                    idir = mf_path.parent
                    sbom = {}
                    if (idir / "sbom.json").is_file():
                        try:
                            sbom = json.loads((idir / "sbom.json").read_text(encoding="utf-8-sig"))
                        except Exception:
                            sbom = {}
                    sig_info = _verify_uni_sig_cached(idir)
                    images.append({
                        "id": mf.get("id"),
                        "name": manifest_name if (manifest_name := mf.get("name")) else mf.get("id"),
                        "version": mf.get("version"),
                        "namespace": ns_id,
                        "is_legacy_flat": is_legacy and not ns_id,
                        "app_kind": mf.get("app_kind", "cli" if "claude" in str(mf.get("id", "")).lower() else "gui"),
                        "source_type": mf.get("source_type", "remote-zip" if mf.get("source_url") else "local-exe"),
                        "entry_relative_path": mf.get("entry_relative_path", ""),
                        "tier": mf.get("recommended_tier"),
                        "risk_score": mf.get("max_static_risk_score", 0),
                        "sys_drivers": mf.get("sys_drivers_found", []),
                        "digest": mf.get("rootfs_digest_sha256", ""),
                        "file_count": sbom.get("file_count", 0),
                        "total_bytes": sbom.get("total_bytes", 0),
                        "signed": bool(sig_info.get("valid")),
                        "sig_detail": sig_info.get("detail", "unverified"),
                        "sig_key_id": sig_info.get("key_id", ""),
                        "source_root": str(r),
                        "image_dir": str(idir),
                    })

        for im in images:
            im["used_by"] = used_by_image.get(f"{im['id']}:{im['version']}", [])

        ns_list = NamespaceManager(ns_base).list_namespaces() if (ns_base / "namespaces").is_dir() else []
        return jsonify({
            "success": True,
            "roots": [str(r) for r in _universal_roots()],
            "namespaces": [{"id": p["id"], "display_name": p.get("display_name", p["id"]), "trust_class": p.get("trust_class", ""), "badge_color": p.get("badge_color", "#2f81f7")} for p in ns_list],
            "networks": all_nets,
            "legacy_backups_found": legacy_backups_found,
            "host_hw": host_hardware_summary(ns_base),
            "settings": cfg,
            "containers": containers,
            "images": images,
        })

    @app.route("/api/universal/containers/<app_id>/launch", methods=["POST"])
    def api_universal_container_launch(app_id: str) -> Response:
        from ..remote_image_builder import launch_container_low_il_gui
        from ..win_sandbox_launch import inspect_process_integrity_sid
        hit = _find_universal_container(app_id)
        if hit is None:
            return jsonify({"success": False, "error": f"Universal container '{app_id}' not found"}), 404
        root, cdir, ns_id = hit
        meta = json.loads((cdir / "meta.json").read_text(encoding="utf-8-sig"))
        body = request.get_json(silent=True) or {}
        extra_args = body.get("args")
        if extra_args is not None and not isinstance(extra_args, list):
            extra_args = None
        if extra_args is None and not meta.get("extra_args") and "notepad" in app_id:
            extra_args = ["-multiInst", "-nosession", "-noPlugin"]
        peer_env: Dict[str, str] = {}
        if ns_id:
            ns_base = _find_ns_root()
            try:
                peer_env = NetworkManager(ns_base).get_peer_env_for_container(ns_id, app_id)
            except Exception:
                peer_env = {}
        cfg = _get_settings()
        try:
            info = launch_container_low_il_gui(
                root,
                app_id,
                extra_args=[str(a) for a in extra_args] if extra_args is not None else None,
                peer_env=peer_env,
                verify_signature=bool(cfg.get("verify_sig_on_launch", True)),
            )
            universal_running[app_id] = info
            il = inspect_process_integrity_sid(info["pid"])
            return jsonify({
                "success": True,
                "pid": info["pid"],
                "live_il_sid": il,
                "job_assigned": info["job_assigned"],
                "applied_limits": info.get("applied_limits", {}),
                "work_vault": info.get("work_vault", ""),
                "output_vault": info.get("output_vault", ""),
                "peer_env_keys": sorted(peer_env.keys()),
                "entry_exe": info["entry_exe"],
            })
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/containers/<app_id>/stop", methods=["POST"])
    def api_universal_container_stop(app_id: str) -> Response:
        import psutil as _psutil
        info = universal_running.pop(app_id, None)
        if info is not None:
            job = info.get("job_object")
            if job is not None:
                job.terminate_and_close()
            try:
                if _psutil.pid_exists(int(info["pid"])):
                    _psutil.Process(int(info["pid"])).terminate()
            except Exception:
                pass
            return jsonify({"success": True, "stopped": True})
        root = _find_universal_root(app_id)
        if root and (root / "containers" / app_id / "live_status.json").is_file():
            try:
                ls = json.loads((root / "containers" / app_id / "live_status.json").read_text(encoding="utf-8"))
                pid = int(ls.get("pid", 0) or 0)
                if pid and _psutil.pid_exists(pid):
                    _psutil.Process(pid).terminate()
                    return jsonify({"success": True, "stopped": True, "pid": pid})
            except Exception:
                pass
        return jsonify({"success": True, "stopped": False})

    @app.route("/api/universal/containers/<app_id>/reveal", methods=["POST"])
    def api_universal_container_reveal(app_id: str) -> Response:
        import os as _os
        root = _find_universal_root(app_id)
        if root is None:
            return jsonify({"success": False, "error": "Container not found"}), 404
        folder = root / "containers" / app_id
        if sys.platform == "win32":
            _os.startfile(str(folder))  # noqa: S606
        return jsonify({"success": True, "path": str(folder)})

    @app.route("/api/universal/containers/<app_id>/audit")
    def api_universal_container_audit(app_id: str) -> Response:
        from ..vendor_bubble import VendorContainerBubble
        root = _find_universal_root(app_id) or engine.store.root
        try:
            vb = VendorContainerBubble(root, app_id)
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        return jsonify({"success": True, "audit": _tail_jsonl(vb.audit_log_path, 120)})

    @app.route("/api/universal/containers/<app_id>/revoke", methods=["POST"])
    def api_universal_container_revoke(app_id: str) -> Response:
        from ..hw_broker import HardwareBrokerEngine
        from ..vendor_bubble import VendorContainerBubble
        body = request.get_json(silent=True) or {}
        cat = str(body.get("category", "")).strip()
        if not cat:
            return jsonify({"success": False, "error": "category is required"}), 400
        root = _find_universal_root(app_id) or engine.store.root
        try:
            vb = VendorContainerBubble(root, app_id)
            hb = HardwareBrokerEngine(app_id, vb.policy_path, vb.hw_profile_path, vb.audit_log_path)
            return jsonify({"success": True, "result": hb.revoke_grant(cat)})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    def _find_ns_root() -> Path:
        for r in _universal_roots():
            if (r / "namespaces").is_dir() and any((r / "namespaces").iterdir()):
                return r
        return _target_build_root("")

    @app.route("/api/namespaces")
    def api_namespaces_list() -> Response:
        from ..namespaces import NamespaceManager
        ns_root = _find_ns_root()
        nm = NamespaceManager(ns_root)
        net_mgr = NetworkManager(ns_root)
        pols = nm.list_namespaces()
        grouped = nm.list_containers_grouped()
        items = []
        for pol in pols:
            nid = pol["id"]
            ns_nets = net_mgr.list_networks(nid)
            q_dir = nm.ns_root(nid) / "shared" / "eco-input" / "quarantine_imports"
            q_count = sum(1 for p in q_dir.rglob("*") if p.is_file()) if q_dir.is_dir() else 0
            items.append({
                "policy": pol,
                "containers": grouped.get(nid, []),
                "ns_path": str(nm.ns_root(nid)),
                "plan_exists": (nm.ns_root(nid) / "acl_and_firewall_plan.json").is_file(),
                "networks_count": len(ns_nets),
                "peer_links_count": sum(len(n.get("peer_links") or []) for n in ns_nets),
                "quarantine_file_count": q_count,
            })
        return jsonify({"success": True, "root": str(ns_root), "namespaces": items})

    @app.route("/api/namespaces/init", methods=["POST"])
    def api_namespaces_init() -> Response:
        from ..namespaces import NamespaceManager
        from ..win_hardening import build_namespace_acl_plan, build_namespace_firewall_plan
        ns_root = _find_ns_root()
        nm = NamespaceManager(ns_root)
        created = nm.init_default_namespaces()
        all_ids = [p["id"] for p in nm.list_namespaces()]
        grouped = nm.list_containers_grouped()
        for pol in nm.list_namespaces():
            nid = pol["id"]
            ctrs = grouped.get(nid, [])
            progs = [str(Path(c["meta"]["entry_exe"])) for c in ctrs if c["meta"].get("entry_exe")]
            cdirs = [Path(c["container_dir"]) for c in ctrs if c.get("container_dir")]
            (nm.ns_root(nid) / "acl_and_firewall_plan.json").write_text(
                json.dumps({
                    "acl": build_namespace_acl_plan(pol, nm.namespaces_dir, all_ids, container_dirs=cdirs, resolve_real_sid=True),
                    "firewall": build_namespace_firewall_plan(pol, progs),
                }, indent=2),
                encoding="utf-8",
            )
        return jsonify({"success": True, "root": str(ns_root), "count": len(created)})

    @app.route("/api/namespaces/<ns_id>/acl-plan")
    def api_namespace_acl_plan(ns_id: str) -> Response:
        from ..namespaces import NamespaceManager
        from ..win_hardening import build_namespace_acl_plan, build_namespace_firewall_plan
        ns_root = _find_ns_root()
        nm = NamespaceManager(ns_root)
        try:
            pol = nm.load_namespace(ns_id)
            all_ids = [p["id"] for p in nm.list_namespaces()]
            ctrs = nm.list_containers_grouped().get(ns_id, [])
            progs = [str(Path(c["meta"]["entry_exe"])) for c in ctrs if c["meta"].get("entry_exe")]
            cdirs = [Path(c["container_dir"]) for c in ctrs if c.get("container_dir")]
            acl = build_namespace_acl_plan(pol, nm.namespaces_dir, all_ids, container_dirs=cdirs, resolve_real_sid=True)
            fw = build_namespace_firewall_plan(pol, progs)
            net_fw_cmds: List[str] = []
            for net in NetworkManager(ns_root).list_networks(ns_id):
                net_fw_cmds.extend(net.get("firewall_commands") or [])
            ps1_lines = [
                f"# TifaLAB Hardening Script — Namespace: {ns_id}",
                "# Run ONCE inside an elevated Administrator PowerShell window after review!",
                "",
                "# 1. Enable Low-IL writes inside container overlay/ folders (fixes INV-05)",
                *(acl.get("overlay_low_il_commands") or ["# (no containers in this namespace yet)"]),
                "",
                "# 2. Explicit NTFS grants & cross-namespace /deny ACLs (closes INV-04)",
                *acl.get("icacls_commands", []),
                "",
                "# 3. Windows Defender Firewall rules (closes INV-07)",
                *fw.get("powershell_commands", []),
                *(["", "# 4. Intra-namespace peer allow rules"] + net_fw_cmds if net_fw_cmds else []),
            ]
            return jsonify({
                "success": True,
                "acl": acl,
                "firewall": fw,
                "network_firewall_commands": net_fw_cmds,
                "combined_ps1_script": "\n".join(ps1_lines),
            })
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    # --- Studio / Settings / Folder / Ready-Made Image / Instance / Dedup / Vault Sync / Probes / Networks ---

    @app.route("/api/settings/engine", methods=["GET", "POST"])
    def api_settings_engine() -> Response:
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            try:
                saved = settings_store.save(body)
                _invalidate_universal_caches()
                return jsonify({
                    "success": True,
                    "settings": saved,
                    "roots": [str(r) for r in _universal_roots()],
                    "host_hw": host_hardware_summary(_find_ns_root()),
                })
            except Exception as exc:
                return jsonify({"success": False, "error": str(exc)}), 400
        return jsonify({
            "success": True,
            "settings": _get_settings(),
            "roots": [str(r) for r in _universal_roots()],
            "disk_profile": engine.disk_profile.to_dict(),
            "host_hw": host_hardware_summary(_find_ns_root()),
        })

    @app.route("/api/universal/roots/remove", methods=["POST"])
    def api_universal_roots_remove() -> Response:
        body = request.get_json(silent=True) or {}
        target = str(body.get("path", "")).strip()
        if not target:
            return jsonify({"success": False, "error": "path is required"}), 400
        norm = str(Path(target).resolve())
        saved = [r for r in _read_universal_roots_file() if str(Path(r).resolve()) != norm]
        _save_universal_roots_file(saved)
        _invalidate_universal_caches()
        return jsonify({"success": True, "roots": [str(r) for r in _universal_roots()]})

    @app.route("/api/universal/pick-folder", methods=["POST"])
    def api_universal_pick_folder() -> Response:
        body = request.get_json(silent=True) or {}
        picked = _pick_native_folder(str(body.get("title", "Select Folder")))
        return jsonify({"success": True, "cancelled": not bool(picked), "path": picked})

    @app.route("/api/universal/pick-file-any", methods=["POST"])
    def api_universal_pick_file_any() -> Response:
        picked = _pick_native_file("Select File", file_types=(("All files", "*.*"),))
        return jsonify({"success": True, "cancelled": not bool(picked), "path": picked})

    @app.route("/api/universal/list-folder-exes", methods=["POST"])
    def api_universal_list_folder_exes() -> Response:
        body = request.get_json(silent=True) or {}
        folder = str(body.get("folder", "")).strip()
        p = Path(folder)
        if not p.is_dir():
            return jsonify({"success": False, "error": f"Folder not found: {folder}"}), 400
        exes = sorted(x.relative_to(p).as_posix() for x in p.rglob("*.exe") if x.is_file())[:120]
        return jsonify({"success": True, "folder": str(p.resolve()), "exes": exes})

    @app.route("/api/universal/build-folder", methods=["POST"])
    def api_universal_build_folder() -> Response:
        import re as _re
        from ..remote_image_builder import build_image_from_local_folder
        body = request.get_json(silent=True) or {}
        folder_path = str(body.get("folder_path", "")).strip()
        if not folder_path:
            return jsonify({"success": False, "error": "folder_path is required"}), 400
        raw_id = str(body.get("app_id", "")).strip().lower() or _re.sub(r"[^a-z0-9-]+", "-", Path(folder_path).name.lower()).strip("-")
        app_id = _re.sub(r"[^a-z0-9-]+", "-", raw_id).strip("-")[:60]
        if len(app_id) < 3:
            app_id = f"app-{app_id}"
        version = str(body.get("version", "")).strip() or "1.0.0"
        display_name = str(body.get("name", "")).strip() or Path(folder_path).name
        entry_rel = str(body.get("entry_exe_rel", "")).strip()
        app_kind = "cli" if str(body.get("app_kind", "gui")).strip().lower() == "cli" else "gui"
        egress = str(body.get("egress", "deny-all")).strip()
        if egress not in ("deny-all", "controlled-http", "allowlist"):
            egress = "deny-all"
        create_ctr = bool(body.get("create_container", False))
        use_hardlink = bool(body.get("use_hardlink", _get_settings().get("default_hardlink_images", True)))
        ns_id = str(body.get("namespace_id", "")).strip() or None
        try:
            target_root = _target_root_for_namespace(ns_id, str(body.get("target_root", "")))
            built = build_image_from_local_folder(
                folder_path=folder_path,
                app_id=app_id,
                version=version,
                engine_root=target_root,
                entry_exe_rel=entry_rel,
                display_name=display_name,
                app_kind=app_kind,
                egress_mode=egress,
                create_container=create_ctr,
                use_hardlink=use_hardlink,
                namespace_id=ns_id,
            )
            _invalidate_universal_caches()
            return jsonify({"success": True, "built": built, "target_root": str(target_root), "namespace_id": ns_id or ""})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/import-image", methods=["POST"])
    def api_universal_import_image() -> Response:
        from ..remote_image_builder import verify_universal_image_signature
        body = request.get_json(silent=True) or {}
        src_raw = str(body.get("image_path", "")).strip()
        ns_id = str(body.get("namespace_id", "")).strip() or None
        if not src_raw:
            return jsonify({"success": False, "error": "image_path is required"}), 400
        src = Path(src_raw).resolve()
        if not src.is_dir():
            return jsonify({"success": False, "error": f"Image folder not found: {src}"}), 400
        try:
            # Case A: Signed .tflc app bundle (`tifalab.json`)
            if (src / "tifalab.json").is_file():
                if not engine.public_key_path or not engine.public_key_path.is_file():
                    return jsonify({"success": False, "error": "No public signing key loaded for .tflc bundle"}), 400
                rec = engine.store.install_bundle(src, engine.public_key_path)
                _invalidate_caches()
                return jsonify({"success": True, "kind": "tflc", "installed": rec})

            # Case B: Ready-made Universal Image (`manifest.json` + `rootfs/`)
            if (src / "manifest.json").is_file() and (src / "rootfs").is_dir():
                mf = json.loads((src / "manifest.json").read_text(encoding="utf-8-sig"))
                aid = str(mf["id"])
                ver = str(mf["version"])
                target_root = _target_root_for_namespace(ns_id, str(body.get("target_root", "")))
                dest = (target_root / "images" / aid / ver).resolve()
                if dest != src:
                    if dest.exists():
                        shutil.rmtree(dest)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(src, dest)
                sig = verify_universal_image_signature(dest)
                _invalidate_universal_caches()
                return jsonify({
                    "success": True,
                    "kind": "universal",
                    "image": {"id": aid, "version": ver, "image_dir": str(dest), "namespace": ns_id or "", "signed": sig.get("valid"), "sig_detail": sig.get("detail")},
                })
            return jsonify({"success": False, "error": "Folder must contain either tifalab.json (.tflc) or manifest.json + rootfs/ (Universal Image)."}), 400
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/images/inspect", methods=["POST"])
    def api_universal_image_inspect() -> Response:
        body = request.get_json(silent=True) or {}
        idir = Path(str(body.get("image_dir", "")).strip()).resolve()
        if not idir.is_dir() or not (idir / "manifest.json").is_file():
            return jsonify({"success": False, "error": "Universal image manifest.json not found"}), 404
        mf = json.loads((idir / "manifest.json").read_text(encoding="utf-8-sig"))
        sbom = json.loads((idir / "sbom.json").read_text(encoding="utf-8-sig")) if (idir / "sbom.json").is_file() else {}
        sig = _verify_uni_sig_cached(idir, ttl_sec=0.0)
        return jsonify({"success": True, "image_dir": str(idir), "manifest": mf, "sbom": sbom, "signature": sig})

    @app.route("/api/universal/containers/create", methods=["POST"])
    def api_universal_container_create() -> Response:
        from ..remote_image_builder import create_container_instance
        body = request.get_json(silent=True) or {}
        image_dir_raw = str(body.get("image_dir", "")).strip()
        if not image_dir_raw:
            return jsonify({"success": False, "error": "image_dir is required"}), 400
        ns_id = str(body.get("namespace_id", "")).strip() or None
        raw_allow = body.get("allowlist", [])
        if isinstance(raw_allow, str):
            allowlist = [h.strip() for h in raw_allow.replace(";", ",").split(",") if h.strip()]
        else:
            allowlist = [str(h).strip() for h in (raw_allow or []) if str(h).strip()]
        raw_args = body.get("extra_args", [])
        if isinstance(raw_args, str):
            extra_args = [a.strip() for a in raw_args.split() if a.strip()]
        else:
            extra_args = [str(a) for a in (raw_args or []) if str(a).strip()]
        try:
            target_root = _target_root_for_namespace(ns_id, str(body.get("target_root", "")))
            use_hl = bool(body.get("use_hardlink", _get_settings().get("default_hardlink_images", True)))
            created = create_container_instance(
                image_dir=Path(image_dir_raw),
                target_root=target_root,
                instance_id=str(body.get("instance_id", "")).strip() or None,
                display_name=str(body.get("name", "")).strip() or None,
                namespace_id=ns_id,
                app_kind=str(body.get("app_kind", "")).strip() or None,
                egress_mode=str(body.get("egress_mode", "")).strip() or None,
                allowlist=allowlist,
                ram_min_mb=int(body.get("ram_min_mb", 128) or 128),
                ram_max_mb=int(body.get("ram_max_mb", 1024) or 1024),
                cpu_cores_min=int(body.get("cpu_cores_min", 1) or 1),
                cpu_cores_max=int(body.get("cpu_cores_max", 2) or 2),
                cpu_rate_pct=int(body["cpu_rate_pct"]) if body.get("cpu_rate_pct") else None,
                pids_limit=int(body.get("pids_limit", 24) or 24),
                volume_min_mb=int(body.get("volume_min_mb", 64) or 64),
                volume_max_mb=int(body.get("volume_max_mb", 2048) or 2048),
                work_vault_dir=str(body.get("work_vault_dir", "")).strip() or None,
                work_vault_mode=str(body.get("work_vault_mode", "rw")).strip(),
                output_vault_dir=str(body.get("output_vault_dir", "")).strip() or None,
                network_name=str(body.get("network_name", "")).strip() or None,
                use_hardlink=use_hl,
                extra_args=extra_args,
                overwrite=bool(body.get("overwrite", False)),
            )
            # Optionally join chosen network & add explicit peer links right away!
            net_name = str(body.get("network_name", "")).strip()
            peer_targets = body.get("peer_targets") or []
            if ns_id and net_name:
                nm_net = NetworkManager(_find_ns_root())
                existing_ids = {n["id"] for n in nm_net.list_networks(ns_id)}
                if net_name not in existing_ids:
                    nm_net.create_network(ns_id, net_name, mode="internal-mesh", members=[created["app_id"]])
                else:
                    nm_net.set_member(ns_id, net_name, created["app_id"], present=True)
                for pt in peer_targets:
                    pt_id = str(pt).strip()
                    if pt_id and pt_id != created["app_id"]:
                        try:
                            nm_net.add_peer_link(ns_id, net_name, created["app_id"], pt_id, allow_mcp=True)
                        except Exception:
                            pass
            _invalidate_universal_caches()
            return jsonify({"success": True, "container": created})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/containers/<app_id>/config", methods=["GET", "POST"])
    def api_universal_container_config(app_id: str) -> Response:
        hit = _find_universal_container(app_id)
        if hit is None:
            return jsonify({"success": False, "error": f"Container '{app_id}' not found"}), 404
        _root, cdir, ns_id = hit
        mp = cdir / "meta.json"
        meta = json.loads(mp.read_text(encoding="utf-8-sig"))
        if request.method == "GET":
            return jsonify({"success": True, "id": app_id, "namespace": ns_id, "container_dir": str(cdir), "meta": meta})
        body = request.get_json(silent=True) or {}
        if isinstance(body.get("resources"), dict):
            res = dict(meta.get("resources") or {})
            src = body["resources"]
            max_cpus = host_hardware_summary(cdir)["cpu_cores_logical"]
            for rk, lo, hi in (
                ("ram_min_mb", 32, 65536),
                ("ram_mb", 64, 65536),
                ("cpu_cores_min", 1, max_cpus),
                ("cpu_cores_max", 1, max_cpus),
                ("pids_limit", 1, 512),
                ("volume_min_mb", 16, 262144),
                ("volume_max_mb", 32, 524288),
            ):
                if rk in src and src[rk] not in (None, ""):
                    res[rk] = max(lo, min(hi, int(src[rk])))
            if "cpu_rate_pct" in src:
                res["cpu_rate_pct"] = max(5, min(100, int(src["cpu_rate_pct"]))) if src["cpu_rate_pct"] else None
            res["ram_mb"] = max(int(res.get("ram_min_mb", 32)), int(res.get("ram_mb", 512)))
            res["cpu_cores_max"] = max(int(res.get("cpu_cores_min", 1)), int(res.get("cpu_cores_max", max_cpus)))
            res["volume_max_mb"] = max(int(res.get("volume_min_mb", 16)), int(res.get("volume_max_mb", 2048)))
            meta["resources"] = res
        if isinstance(body.get("dedicated_vault"), dict):
            dv = dict(meta.get("dedicated_vault") or {})
            src_dv = body["dedicated_vault"]
            if "work_dir" in src_dv and str(src_dv["work_dir"]).strip():
                wd = Path(str(src_dv["work_dir"]).strip()).resolve()
                wd.mkdir(parents=True, exist_ok=True)
                dv["work_dir"] = str(wd)
                meta["workspace_dir"] = str(wd)
            if "output_dir" in src_dv and str(src_dv["output_dir"]).strip():
                od = Path(str(src_dv["output_dir"]).strip()).resolve()
                od.mkdir(parents=True, exist_ok=True)
                dv["output_dir"] = str(od)
            if "work_mode" in src_dv:
                dv["work_mode"] = "ro" if src_dv["work_mode"] == "ro" else "rw"
            dv["enabled"] = bool(src_dv.get("enabled", True))
            meta["dedicated_vault"] = dv
        if isinstance(body.get("network"), dict):
            net = dict(meta.get("network") or {})
            src_n = body["network"]
            if src_n.get("egress_mode") in ("deny-all", "controlled-http", "allowlist"):
                net["egress_mode"] = src_n["egress_mode"]
            if "block_rfc1918" in src_n:
                net["block_rfc1918"] = bool(src_n["block_rfc1918"])
            if "allowlist" in src_n:
                raw_al = src_n["allowlist"]
                net["allowlist"] = [h.strip() for h in raw_al.replace(";", ",").split(",") if h.strip()] if isinstance(raw_al, str) else [str(h).strip() for h in raw_al if str(h).strip()]
            if "network_name" in src_n:
                net["network_name"] = str(src_n["network_name"]).strip()
            meta["network"] = net
        if "extra_args" in body:
            ea = body["extra_args"]
            meta["extra_args"] = [a.strip() for a in ea.split() if a.strip()] if isinstance(ea, str) else [str(a) for a in ea if str(a).strip()]
        if "name" in body and str(body["name"]).strip():
            meta["name"] = str(body["name"]).strip()
        if "app_kind" in body and body["app_kind"] in ("gui", "cli"):
            meta["app_kind"] = body["app_kind"]
        mp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        _invalidate_universal_caches()
        return jsonify({"success": True, "meta": meta})

    @app.route("/api/universal/containers/<app_id>/dedup", methods=["POST"])
    def api_universal_container_dedup(app_id: str) -> Response:
        hit = _find_universal_container(app_id)
        if hit is None:
            return jsonify({"success": False, "error": "Container not found"}), 404
        _root, cdir, _ns_id = hit
        meta = json.loads((cdir / "meta.json").read_text(encoding="utf-8-sig"))
        idir_raw = meta.get("image_dir")
        if not idir_raw:
            return jsonify({"success": False, "error": "Container has no image_dir"}), 400
        body = request.get_json(silent=True) or {}
        dry_run = bool(body.get("dry_run", True))
        res = hardlink_dedup_container(Path(idir_raw), cdir, dry_run=dry_run)
        if not dry_run:
            _invalidate_universal_caches()
        return jsonify({"success": bool(res.get("ok")), **res})

    @app.route("/api/universal/containers/<app_id>/vault/push", methods=["POST"])
    def api_universal_vault_push(app_id: str) -> Response:
        hit = _find_universal_container(app_id)
        if hit is None:
            return jsonify({"success": False, "error": "Container not found"}), 404
        _root, cdir, _ns_id = hit
        meta = json.loads((cdir / "meta.json").read_text(encoding="utf-8-sig"))
        dv = meta.get("dedicated_vault") or {}
        dest_dir = Path(dv.get("work_dir") or meta.get("workspace_dir") or (cdir / "overlay" / "fs" / "UserProfile" / "workspace"))
        body = request.get_json(silent=True) or {}
        src_path = str(body.get("source_path", "")).strip()
        if not src_path:
            return jsonify({"success": False, "error": "source_path is required"}), 400
        try:
            res = safe_push_workspace_files(
                Path(src_path),
                dest_dir,
                excludes=_get_settings().get("bridge_excludes"),
                dry_run=bool(body.get("dry_run", True)),
            )
            _invalidate_universal_caches()
            return jsonify({"success": True, **res})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/containers/<app_id>/vault/diff", methods=["POST"])
    def api_universal_vault_diff(app_id: str) -> Response:
        hit = _find_universal_container(app_id)
        if hit is None:
            return jsonify({"success": False, "error": "Container not found"}), 404
        _root, cdir, _ns_id = hit
        meta = json.loads((cdir / "meta.json").read_text(encoding="utf-8-sig"))
        dv = meta.get("dedicated_vault") or {}
        body = request.get_json(silent=True) or {}
        which = str(body.get("which", "output")).lower()
        vault_dir = Path(dv.get("work_dir") if which == "work" else (dv.get("output_dir") or dv.get("work_dir") or meta.get("workspace_dir") or (cdir / "overlay" / "fs" / "UserProfile" / "workspace")))
        host_dir = str(body.get("host_dir", "")).strip()
        if not host_dir:
            return jsonify({"success": False, "error": "host_dir is required"}), 400
        try:
            return jsonify({"success": True, **diff_vault_to_host(vault_dir, Path(host_dir))})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/universal/containers/<app_id>/probes", methods=["POST"])
    def api_universal_container_probes(app_id: str) -> Response:
        hit = _find_universal_container(app_id)
        if hit is None:
            return jsonify({"success": False, "error": "Container not found"}), 404
        _root, cdir, ns_id = hit
        ns_base = _find_ns_root()
        try:
            report = run_containment_probes(ns_base, cdir, namespace_id=ns_id or None, settings=_get_settings())
            return jsonify({"success": True, "report": report})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/mesh-map")
    def api_mesh_map() -> Response:
        import socket
        from ..namespaces import NamespaceManager

        ns_base = _find_ns_root()
        nm = NamespaceManager(ns_base)
        nm_net = NetworkManager(ns_base)
        ns_policies = nm.list_namespaces()
        grouped = nm.list_containers_grouped()

        # Merge live process/PID/RAM telemetry from universal target scanner
        live_by_key: Dict[tuple[str, str], Dict[str, Any]] = {}
        try:
            uni_targets = _scan_universal_targets()
            for ct in uni_targets.get("containers") or []:
                live_by_key[(str(ct.get("namespace", "")), str(ct.get("id", "")))] = ct
        except Exception:
            pass

        port_cache: Dict[int, bool] = {}

        def _is_port_open(port_val: Any) -> bool:
            try:
                pnum = int(port_val)
            except (TypeError, ValueError):
                return False
            if pnum <= 0 or pnum > 65535:
                return False
            if pnum not in port_cache:
                try:
                    with socket.create_connection(("127.0.0.1", pnum), timeout=0.03):
                        port_cache[pnum] = True
                except OSError:
                    port_cache[pnum] = False
            return port_cache[pnum]

        ns_out: List[Dict[str, Any]] = []
        nodes_out: List[Dict[str, Any]] = []
        node_status: Dict[tuple[str, str], bool] = {}

        for pol in ns_policies:
            nid = str(pol.get("id", ""))
            raw_ctrs = grouped.get(nid) or []
            online_cnt = 0
            for item in raw_ctrs:
                meta = item.get("meta") or {}
                cid = str(meta.get("id", ""))
                live = live_by_key.get((nid, cid)) or {}
                port_val = meta.get("port")
                port_open = _is_port_open(port_val) if port_val else False
                proc_running = bool(live.get("running")) or str(meta.get("status", "")).lower() == "running"
                is_online = bool(proc_running or port_open)
                if is_online:
                    online_cnt += 1
                node_status[(nid, cid)] = is_online
                res_cfg = meta.get("resources") or {}
                net_cfg = meta.get("network") or {}
                nodes_out.append({
                    "id": cid,
                    "name": str(meta.get("name") or cid),
                    "version": str(meta.get("version") or ""),
                    "ns_id": nid,
                    "tier_role": str(meta.get("tier_role") or meta.get("app_kind") or "app"),
                    "status": "online" if is_online else "offline",
                    "proc_running": proc_running,
                    "port": port_val,
                    "port_open": port_open,
                    "pid": live.get("pid"),
                    "rss_mb": float(live.get("rss_mb") or 0.0),
                    "ram_cap_mb": int(res_cfg.get("ram_mb") or 512),
                    "pids_limit": int(res_cfg.get("pids_limit") or 16),
                    "egress_mode": str(net_cfg.get("egress_mode") or (pol.get("network_zone") or {}).get("mode") or "deny-all"),
                    "mcp_provider": str(meta.get("mcp_provider") or ""),
                    "vault_dir": str(meta.get("vault_dir") or ""),
                    "work_dir": str(meta.get("work_dir") or ""),
                    "output_dir": str(meta.get("output_dir") or ""),
                    "entry_exe": str(meta.get("entry_exe") or ""),
                    "entry_exists": bool(meta.get("entry_exists", Path(str(meta.get("entry_exe") or "")).is_file() if meta.get("entry_exe") else False)),
                    "sig_status": str(live.get("sig_status") or ""),
                })

            ns_out.append({
                "id": nid,
                "display_name": str(pol.get("display_name") or nid),
                "badge_color": str(pol.get("badge_color") or "#388bfd"),
                "trust_class": str(pol.get("trust_class") or "third-party-verified"),
                "network_mode": str((pol.get("network_zone") or {}).get("mode") or "deny-all"),
                "deny_other_namespaces": bool((pol.get("os_principal") or {}).get("deny_other_namespaces", True)),
                "quota_ram_mb": int((pol.get("resource_quota") or {}).get("max_total_ram_mb") or 1024),
                "online_count": online_cnt,
                "total_count": len(raw_ctrs),
            })

        edges_out: List[Dict[str, Any]] = []
        for net in nm_net.list_networks():
            nid = str(net.get("namespace") or net.get("namespace_id") or "")
            net_id = str(net.get("id") or "")
            net_name = str(net.get("name") or net_id)
            for lk in (net.get("peer_links") or []):
                src = str(lk.get("source") or lk.get("source_container") or lk.get("from_container") or "")
                dst = str(lk.get("target") or lk.get("target_container") or lk.get("to_container") or "")
                if not src or not dst:
                    continue
                s_on = node_status.get((nid, src), False)
                t_on = node_status.get((nid, dst), False)
                edge_state = "flowing" if (s_on and t_on) else ("degraded" if (s_on or t_on) else "offline")
                edges_out.append({
                    "id": str(lk.get("id") or f"{net_id}:{src}:{dst}"),
                    "ns_id": nid,
                    "net_id": net_id,
                    "net_name": net_name,
                    "source": src,
                    "target": dst,
                    "ports": list(lk.get("ports") or []),
                    "protocol": str(lk.get("protocol") or "TCP"),
                    "allow_mcp": bool(lk.get("allow_mcp", False)),
                    "bidirectional": bool(lk.get("bidirectional", False)),
                    "state": edge_state,
                    "description": str(lk.get("description") or ""),
                })

        barriers: List[Dict[str, Any]] = []
        for i in range(len(ns_out)):
            for j in range(i + 1, len(ns_out)):
                if ns_out[i]["deny_other_namespaces"] or ns_out[j]["deny_other_namespaces"]:
                    barriers.append({
                        "from_ns": ns_out[i]["id"],
                        "to_ns": ns_out[j]["id"],
                        "label": "CROSS-NS DENIED (ACL + FW + Token)",
                    })

        total_online = sum(1 for n in nodes_out if n["status"] == "online")
        total_ram = round(sum(n["rss_mb"] for n in nodes_out if n["status"] == "online"), 1)
        return jsonify({
            "success": True,
            "root": str(ns_base),
            "summary": {
                "namespaces": len(ns_out),
                "containers": len(nodes_out),
                "online": total_online,
                "offline": len(nodes_out) - total_online,
                "links": len(edges_out),
                "flowing_links": sum(1 for e in edges_out if e["state"] == "flowing"),
                "barriers": len(barriers),
                "online_ram_mb": total_ram,
            },
            "namespaces": ns_out,
            "nodes": nodes_out,
            "edges": edges_out,
            "cross_ns_barriers": barriers,
        })

    @app.route("/api/networks", methods=["GET", "POST"])
    def api_networks() -> Response:
        ns_base = _find_ns_root()
        nm_net = NetworkManager(ns_base)
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            try:
                created = nm_net.create_network(
                    ns_id=str(body.get("namespace_id", "")).strip(),
                    name=str(body.get("name", "")).strip(),
                    mode=str(body.get("mode", "internal-mesh")).strip(),
                    description=str(body.get("description", "")).strip(),
                    members=body.get("members") if isinstance(body.get("members"), list) else [],
                    allow_internet_egress=bool(body.get("allow_internet_egress", False)),
                )
                return jsonify({"success": True, "network": created})
            except PermissionError as exc:
                return jsonify({"success": False, "error": str(exc)}), 403
            except Exception as exc:
                return jsonify({"success": False, "error": str(exc)}), 400
        ns_filter = request.args.get("namespace_id") or None
        from ..namespaces import NamespaceManager
        nm = NamespaceManager(ns_base)
        grouped = nm.list_containers_grouped()
        return jsonify({
            "success": True,
            "root": str(ns_base),
            "namespaces": nm.list_namespaces(),
            "containers_by_ns": {nid: [c["meta"]["id"] for c in lst] for nid, lst in grouped.items()},
            "networks": nm_net.list_networks(ns_filter),
        })

    @app.route("/api/networks/<ns_id>/<net_id>", methods=["DELETE"])
    def api_network_delete(ns_id: str, net_id: str) -> Response:
        try:
            return jsonify({"success": True, **NetworkManager(_find_ns_root()).delete_network(ns_id, net_id)})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/networks/<ns_id>/<net_id>/members", methods=["POST"])
    def api_network_members(ns_id: str, net_id: str) -> Response:
        body = request.get_json(silent=True) or {}
        try:
            net = NetworkManager(_find_ns_root()).set_member(
                ns_id, net_id, str(body.get("container_id", "")), present=bool(body.get("present", True))
            )
            return jsonify({"success": True, "network": net})
        except PermissionError as exc:
            return jsonify({"success": False, "error": str(exc)}), 403
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/networks/<ns_id>/<net_id>/peers", methods=["POST"])
    def api_network_add_peer(ns_id: str, net_id: str) -> Response:
        body = request.get_json(silent=True) or {}
        raw_ports = body.get("ports", "")
        if isinstance(raw_ports, str):
            ports = [int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit()]
        else:
            ports = [int(p) for p in (raw_ports or []) if str(p).isdigit()]
        try:
            link = NetworkManager(_find_ns_root()).add_peer_link(
                ns_id=ns_id,
                net_id=net_id,
                source_container=str(body.get("source", "")),
                target_container=str(body.get("target", "")),
                ports=ports,
                protocol=str(body.get("protocol", "TCP")),
                bidirectional=bool(body.get("bidirectional", False)),
                allow_mcp=bool(body.get("allow_mcp", True)),
                exchange_folder=bool(body.get("exchange_folder", False)),
                description=str(body.get("description", "")),
            )
            return jsonify({"success": True, "link": link})
        except PermissionError as exc:
            return jsonify({"success": False, "error": str(exc)}), 403
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/networks/<ns_id>/<net_id>/peers/<link_id>", methods=["DELETE"])
    def api_network_remove_peer(ns_id: str, net_id: str, link_id: str) -> Response:
        try:
            return jsonify({"success": True, **NetworkManager(_find_ns_root()).remove_peer_link(ns_id, net_id, link_id)})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/namespaces/new-id")
    def api_namespaces_new_id() -> Response:
        from ..namespaces import generate_namespace_id
        return jsonify({"success": True, "id": generate_namespace_id()})

    @app.route("/api/namespaces/create", methods=["POST"])
    def api_namespaces_create() -> Response:
        from ..namespaces import NamespaceManager, generate_namespace_id, is_hash_namespace_id
        body = request.get_json(silent=True) or {}
        display_name = str(body.get("display_name", "")).strip()
        raw_id = str(body.get("id", "")).strip().lower()
        if raw_id:
            if not is_hash_namespace_id(raw_id):
                return jsonify({
                    "success": False,
                    "error": "Namespace ID must be a generated hash (ns-<16 hex chars>) and cannot be edited manually.",
                }), 400
            nid = raw_id
        else:
            nid = generate_namespace_id(display_name)
        tclass = str(body.get("trust_class", "ai-agent")).strip()
        net_mode = str(body.get("network_mode", "controlled-http" if tclass == "ai-agent" else "deny-all")).strip()
        policy = {
            "schema_version": "1.0",
            "id": nid,
            "display_name": display_name or nid,
            "badge_color": str(body.get("badge_color", "#4f46e5")).strip() or "#4f46e5",
            "trust_class": tclass,
            "require_ed25519_signature": bool(body.get("require_ed25519_signature", tclass != "untrusted")),
            "os_principal": {
                "windows_appcontainer_prefix": f"TifaLAB.NS.{nid}",
                "integrity_level": str(body.get("integrity_level", "VM" if tclass == "untrusted" else "Low")),
                "deny_other_namespaces": bool(body.get("deny_other_namespaces", True)),
            },
            "shared_volumes": [],
            "network_zone": {
                "mode": net_mode,
                "block_rfc1918": True,
                "allow_loopback_intra_ns_only": net_mode == "internal-mesh",
                "egress_allowlist": [h.strip() for h in str(body.get("egress_allowlist", "")).split(",") if h.strip()],
            },
            "mcp_policy": {
                "allow_intra_ns": bool(body.get("allow_intra_ns", True)),
                "allow_cross_ns_inbound": False,
                "allow_cross_ns_outbound": False,
                "allowed_intra_ns_mcp": ["*"] if body.get("allow_intra_ns", True) else [],
            },
            "resource_quota": {
                "max_total_ram_mb": int(body.get("max_total_ram_mb", 1200) or 1200),
                "max_concurrent_heavy_slots": int(body.get("max_concurrent_heavy_slots", 1) or 1),
                "max_active_procs": int(body.get("max_active_procs", 24) or 24),
                "max_disk_mb": int(body.get("max_disk_mb", 4096) or 4096),
            },
            "cross_ns_bridges": [],
        }
        try:
            created = NamespaceManager(_find_ns_root()).create_namespace(policy, overwrite=False)
            return jsonify({"success": True, "namespace": created})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/namespaces/<ns_id>/update", methods=["POST"])
    def api_namespaces_update(ns_id: str) -> Response:
        from ..namespaces import NamespaceManager
        nm = NamespaceManager(_find_ns_root())
        body = request.get_json(silent=True) or {}
        try:
            pol = nm.load_namespace(ns_id)
            if isinstance(body.get("resource_quota"), dict):
                for k in ("max_total_ram_mb", "max_active_procs", "max_disk_mb"):
                    if k in body["resource_quota"]:
                        pol["resource_quota"][k] = max(1, int(body["resource_quota"][k]))
            if isinstance(body.get("network_zone"), dict):
                nz = body["network_zone"]
                if nz.get("mode") in ("internal-mesh", "deny-all", "controlled-http", "vm-disabled"):
                    pol["network_zone"]["mode"] = nz["mode"]
                if "egress_allowlist" in nz:
                    raw = nz["egress_allowlist"]
                    pol["network_zone"]["egress_allowlist"] = [h.strip() for h in raw.split(",") if h.strip()] if isinstance(raw, str) else list(raw)
            if "allow_intra_ns" in body:
                pol["mcp_policy"]["allow_intra_ns"] = bool(body["allow_intra_ns"])
            if "deny_other_namespaces" in body:
                pol["os_principal"]["deny_other_namespaces"] = bool(body["deny_other_namespaces"])
            nm.policy_path(ns_id).write_text(json.dumps(pol, indent=2), encoding="utf-8")
            return jsonify({"success": True, "policy": pol})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/namespaces/<ns_id>/audit")
    def api_namespaces_audit(ns_id: str) -> Response:
        from ..namespaces import NamespaceManager
        nm = NamespaceManager(_find_ns_root())
        try:
            nm.load_namespace(ns_id)
            q_dir = nm.ns_root(ns_id) / "shared" / "eco-input" / "quarantine_imports"
            q_files = [
                {"path": str(p), "name": p.name, "bytes": p.stat().st_size}
                for p in sorted(q_dir.rglob("*")) if p.is_file()
            ][:100] if q_dir.is_dir() else []
            return jsonify({"success": True, "audit": _tail_jsonl(nm.audit_log_path(ns_id), 100), "quarantine_files": q_files})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/vault/dedicated")
    def api_vault_dedicated() -> Response:
        items: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for r, ns_id, is_leg in _scan_universal_targets():
            croot = r / "containers"
            if not croot.is_dir():
                continue
            for d in sorted(croot.iterdir()):
                mp = d / "meta.json"
                if not (d.is_dir() and mp.is_file()) or d.name in seen:
                    continue
                seen.add(d.name)
                try:
                    meta = json.loads(mp.read_text(encoding="utf-8-sig"))
                except Exception:
                    continue
                disk = _analyze_disk_cached(Path(meta["image_dir"]) if meta.get("image_dir") else None, d)
                dv = meta.get("dedicated_vault") or {
                    "work_dir": meta.get("workspace_dir") or str(d / "overlay" / "fs" / "UserProfile" / "workspace"),
                    "work_mode": "rw",
                    "output_dir": str(d / "overlay" / "fs" / "UserProfile" / "outputs"),
                }
                res = meta.get("resources") or {}
                items.append({
                    "id": d.name,
                    "name": meta.get("name", d.name),
                    "namespace": ns_id or meta.get("namespace", ""),
                    "work_dir": dv.get("work_dir", ""),
                    "work_mode": dv.get("work_mode", "rw"),
                    "work_bytes": disk["work_vault_bytes"] or disk["workspace_bytes"],
                    "output_dir": dv.get("output_dir", ""),
                    "output_bytes": disk["output_vault_bytes"],
                    "container_bytes": disk["container_bytes"],
                    "volume_min_mb": res.get("volume_min_mb", 64),
                    "volume_max_mb": res.get("volume_max_mb", 2048),
                })
        return jsonify({"success": True, "vaults": items})

    @app.route("/api/namespaces/bridge", methods=["POST"])
    def api_namespaces_bridge() -> Response:
        from ..namespaces import NamespaceManager
        body = request.get_json(silent=True) or {}
        source_ns = str(body.get("source_ns", "")).strip()
        target_ns = str(body.get("target_ns", "")).strip()
        source_file = str(body.get("source_file", "")).strip()
        confirmed = bool(body.get("confirmed", False))
        if not source_ns or not target_ns or not source_file:
            return jsonify({"success": False, "error": "source_ns, target_ns, and source_file are required"}), 400
        ns_root = _find_ns_root()
        nm = NamespaceManager(ns_root)
        try:
            rec = nm.bridge_file_between_namespaces(
                source_ns=source_ns,
                source_file=Path(source_file),
                target_ns=target_ns,
                confirm_cb=lambda _info: confirmed,
            )
            return jsonify({"success": True, "receipt": rec})
        except PermissionError as exc:
            return jsonify({"success": False, "error": str(exc)}), 403
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    return app, token, engine
