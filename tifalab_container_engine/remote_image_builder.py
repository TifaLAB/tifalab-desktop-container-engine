# -*- coding: utf-8 -*-
"""
On-The-Fly Remote Download -> Quarantine Static Scan -> Signed Image Builder.

Downloads a third-party app archive STRICTLY into an ephemeral quarantine folder
(never running the download on the host and never saving to host Downloads/Program Files),
verifies HTTPS + SSRF + SHA-256 + anti-zip-bomb/zip-slip/symlink rules, statically scans
every PE binary with `pefile`, builds an immutable Ed25519-signed image + overlay container
+ per-app stub EXE + Firewall plan + Tier 2 Windows Sandbox (.wsb), and IMMEDIATELY WIPES
the raw quarantine download!
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import socket
import stat
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .adapter import _WinJobObject
from .crypto_trust import canonical_json_bytes, generate_ed25519_keypair, load_private_key, load_public_key, sha256_file
from .hw_broker import generate_virtual_hw_profile
from .preflight_probe import probe_host_capabilities, scan_installer_risk
from .tier2_vm import generate_windows_sandbox_wsb
from .vendor_bubble import VendorContainerBubble
from .win_sandbox_launch import compile_per_app_stub_exe, spawn_in_low_il_restricted_token


_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024  # 256 MiB hard cap
_MAX_EXTRACT_BYTES = 512 * 1024 * 1024   # 512 MiB hard anti-zip-bomb cap
_MAX_EXTRACT_MEMBERS = 5000


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _assert_public_https_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Only HTTPS URLs with hostname are allowed: {url}")
    # Resolve hostname and block loopback/private/link-local SSRF targets
    infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"Cannot resolve host: {parsed.hostname}")
    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
            raise PermissionError(f"Refusing non-public download IP {ip_obj} for {parsed.hostname}")
    return parsed


def _strip_url_query(url: str) -> str:
    """Drop query strings and fragments so signed CDN tokens are never persisted in manifests."""
    parsed = urllib.parse.urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every HTTP 30x redirect target BEFORE urllib connects to it (blocks SSRF hops)."""

    max_redirects = 5

    def __init__(self) -> None:
        super().__init__()
        self._redirect_count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        self._redirect_count += 1
        if self._redirect_count > self.max_redirects:
            raise PermissionError(f"Exceeded max redirect hops ({self.max_redirects})")
        abs_url = urllib.parse.urljoin(req.full_url, str(newurl))
        _assert_public_https_url(abs_url)
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _stream_download_quarantine(url: str, dest_file: Path, expected_sha256: Optional[str] = None) -> Dict[str, Any]:
    _assert_public_https_url(url)
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "TifaLAB-Container-Builder/1.0"})
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    h = hashlib.sha256()
    total = 0
    with opener.open(req, timeout=45) as resp:
        # Defense-in-depth re-check final URL and strip transient CDN query/fragment tokens
        _assert_public_https_url(resp.geturl())
        final_url = _strip_url_query(resp.geturl())
        with dest_file.open("wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_DOWNLOAD_BYTES:
                    raise ValueError(f"Download exceeded safety cap ({_MAX_DOWNLOAD_BYTES} bytes)")
                h.update(chunk)
                out.write(chunk)
    digest = h.hexdigest()
    if expected_sha256:
        clean_exp = expected_sha256.strip().lower()
        if digest != clean_exp:
            dest_file.unlink(missing_ok=True)
            raise PermissionError(f"SHA-256 mismatch! expected={clean_exp} got={digest}")
    return {"bytes": total, "sha256": digest, "final_url": final_url}


def _safe_extract_zip(zip_path: Path, target_dir: Path) -> int:
    target_root = target_dir.resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    total_out = 0
    members = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            members += 1
            if members > _MAX_EXTRACT_MEMBERS:
                raise ValueError(f"Zip exceeded member limit ({_MAX_EXTRACT_MEMBERS})")
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ":" in name or ".." in name.split("/"):
                raise PermissionError(f"Blocked unsafe zip entry: {info.filename}")
            # Block Unix symlinks inside archives
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise PermissionError(f"Blocked symlink in zip: {info.filename}")
            dest = (target_root / name).resolve()
            dest.relative_to(target_root)
            if info.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as fin, dest.open("wb") as fout:
                while True:
                    chunk = fin.read(256 * 1024)
                    if not chunk:
                        break
                    total_out += len(chunk)
                    if total_out > _MAX_EXTRACT_BYTES:
                        raise ValueError(f"Zip bomb guard triggered (>{_MAX_EXTRACT_BYTES} bytes)")
                    fout.write(chunk)
    return members


def _build_sbom_and_hash(rootfs_dir: Path) -> tuple[Dict[str, Any], str]:
    files: List[Dict[str, Any]] = []
    for p in sorted(rootfs_dir.rglob("*")):
        if p.is_file():
            rel = p.relative_to(rootfs_dir).as_posix()
            files.append({"path": rel, "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    joined = "\n".join(f"{f['path']}:{f['sha256']}" for f in files)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()
    sbom = {
        "schema": "tifalab.rootfs_sbom.v1",
        "generated_at": _utc_now(),
        "file_count": len(files),
        "total_bytes": sum(f["bytes"] for f in files),
        "rootfs_digest_sha256": digest,
        "files": files,
    }
    return sbom, digest


def build_image_from_remote_zip(
    url: str,
    app_id: str,
    version: str,
    engine_root: Path,
    entry_exe_name: str,
    display_name: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    portable_local_conf: bool = True,
    egress_mode: str = "deny-all",
    create_container: bool = True,
    use_hardlink: bool = False,
    namespace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Download an official portable zip into an ephemeral quarantine folder, statically scan
    every binary without executing it, build an Ed25519-signed immutable image + ready
    overlay container + per-app stub + Firewall plan + Tier 2 .wsb config, then shred
    the quarantine download completely!
    """
    root = Path(engine_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    keys_dir = root / "keys"
    priv_path = keys_dir / "engine-local.priv.pem"
    pub_path = keys_dir / "engine-local.pub.pem"
    if not priv_path.is_file():
        generate_ed25519_keypair(keys_dir, key_id="engine-local")

    quarantine_dir = root / ".quarantine" / secrets.token_hex(8)
    image_dir = root / "images" / app_id / version
    rootfs_dir = image_dir / "rootfs"
    dl_file = quarantine_dir / "payload.zip"

    try:
        dl = _stream_download_quarantine(url, dl_file, expected_sha256=expected_sha256)
        unpacked_dir = quarantine_dir / "unpacked"
        member_count = _safe_extract_zip(dl_file, unpacked_dir)

        # Static PE risk scan across ALL executables & check for .sys drivers (zero execution!)
        caps = probe_host_capabilities(root.anchor or None)
        sys_drivers = [str(p.relative_to(unpacked_dir)) for p in unpacked_dir.rglob("*.sys")]
        exe_scans: List[Dict[str, Any]] = []
        for exe in sorted(unpacked_dir.rglob("*.exe")):
            exe_scans.append(scan_installer_risk(exe, host_caps=caps))
        if not exe_scans:
            raise ValueError("Archive contains no executable (.exe)")

        entry_candidates = [p for p in unpacked_dir.rglob(entry_exe_name) if p.is_file()]
        if not entry_candidates:
            raise FileNotFoundError(f"Expected entrypoint '{entry_exe_name}' not found inside archive")
        entry_rel = entry_candidates[0].relative_to(unpacked_dir).as_posix()

        # Copy verified files cleanly into immutable image rootfs/
        if image_dir.exists():
            shutil.rmtree(image_dir)
        rootfs_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(unpacked_dir, rootfs_dir, dirs_exist_ok=True)
        if portable_local_conf:
            # Forces Notepad++ (and similar portable apps) to keep config strictly inside container folder!
            (rootfs_dir / "doLocalConf.xml").write_text("", encoding="utf-8")

        sbom, rootfs_digest = _build_sbom_and_hash(rootfs_dir)
        (image_dir / "sbom.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

        max_risk = max(s["risk_score"] for s in exe_scans)
        recommended_tier = "tier2-microvm-gui" if sys_drivers or max_risk >= 85 else "tier1a-win-box"
        manifest: Dict[str, Any] = {
            "schema_version": "1.0",
            "id": app_id,
            "name": display_name or app_id,
            "version": version,
            "source_url": _strip_url_query(url),
            "source_final_url": dl["final_url"],
            "source_zip_sha256": dl["sha256"],
            "source_zip_bytes": dl["bytes"],
            "extracted_members": member_count,
            "rootfs_digest_sha256": rootfs_digest,
            "entry_relative_path": entry_rel,
            "sys_drivers_found": sys_drivers,
            "recommended_tier": recommended_tier,
            "max_static_risk_score": max_risk,
            "exe_scan_count": len(exe_scans),
            "exe_scans_summary": [
                {
                    "exe": Path(s["file"]).name,
                    "arch": s["arch"],
                    "signed": s["has_signature_table"],
                    "elevation": s["requested_elevation"],
                    "risk_score": s["risk_score"],
                    "hw_categories": s["hw_categories_spotted"],
                }
                for s in exe_scans
            ],
            "egress_mode": egress_mode,
            "built_at": _utc_now(),
        }
        # Sign manifest + rootfs digest with local Ed25519 engine key
        priv = load_private_key(priv_path)
        sig_hex = priv.sign(canonical_json_bytes(manifest)).hex()
        (image_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        (image_dir / "signature.json").write_text(
            json.dumps({"alg": "Ed25519", "key_id": "engine-local", "signature_hex": sig_hex}, indent=2),
            encoding="utf-8",
        )

        # Optionally provision writable container overlay copy (master image remains untouched!)
        if not create_container:
            return {
                "app_id": app_id,
                "version": version,
                "image_dir": str(image_dir),
                "container_dir": "",
                "entry_exe": "",
                "stub_exe": "",
                "wsb_path": "",
                "manifest": manifest,
                "sbom_file_count": sbom["file_count"],
                "sbom_total_bytes": sbom["total_bytes"],
                "quarantine_deleted": True,
                "quarantine_shredded": True,  # Legacy alias; implemented via OS directory deletion (shutil.rmtree)
            }

        ctr_info = create_container_instance(
            image_dir=image_dir,
            target_root=root,
            instance_id=app_id,
            display_name=display_name or app_id,
            namespace_id=namespace_id,
            app_kind="gui",
            egress_mode=egress_mode,
            ram_min_mb=128,
            ram_max_mb=512,
            pids_limit=12,
            use_hardlink=use_hardlink,
            overwrite=True,
        )
        wsb_info = generate_windows_sandbox_wsb(
            app_id,
            rootfs_dir,
            Path(ctr_info["container_dir"]) / f"{app_id}.wsb",
            memory_mb=2048,
            allow_networking=False,
            allow_audio_input=False,
            allow_video_input=False,
            allow_clipboard=False,
            allow_printers=False,
            auto_command=rf"C:\Users\WDAGUtilityAccount\Desktop\TifaLAB_In\{entry_rel.replace('/', os.sep)} -multiInst -nosession -noPlugin",
        )

        return {
            "app_id": app_id,
            "version": version,
            "image_dir": str(image_dir),
            "container_dir": ctr_info["container_dir"],
            "entry_exe": ctr_info["entry_exe"],
            "stub_exe": ctr_info["stub_exe"],
            "wsb_path": wsb_info["wsb_path"],
            "wsb_can_launch_now": wsb_info["can_launch_now"],
            "wsb_blockers": wsb_info["blockers"],
            "manifest": manifest,
            "sbom_file_count": sbom["file_count"],
            "sbom_total_bytes": sbom["total_bytes"],
            "quarantine_deleted": True,
            "quarantine_shredded": True,  # Legacy alias; implemented via OS directory deletion (shutil.rmtree)
        }
    finally:
        # ALWAYS delete ephemeral quarantine download so raw payload never stays loose on host
        if quarantine_dir.exists():
            shutil.rmtree(quarantine_dir, ignore_errors=True)
        q_parent = root / ".quarantine"
        if q_parent.exists() and not any(q_parent.iterdir()):
            q_parent.rmdir()


def verify_universal_image_signature(
    image_dir: Path,
    pub_key_path: Optional[Path] = None,
    verify_rootfs_hash: bool = True,
) -> Dict[str, Any]:
    """
    Cryptographically verify a Universal App image's Ed25519 signature (`signature.json`
    over canonical `manifest.json`) AND optionally re-hash `rootfs/` + entry binary!
    """
    idir = Path(image_dir).resolve()
    mp = idir / "manifest.json"
    sp = idir / "signature.json"
    if not mp.is_file():
        return {"valid": False, "detail": "missing_manifest", "entry_sha256_match": False}
    if not sp.is_file():
        return {"valid": False, "detail": "missing_signature", "entry_sha256_match": False}

    try:
        manifest = json.loads(mp.read_text(encoding="utf-8-sig"))
        sig_obj = json.loads(sp.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"valid": False, "detail": f"corrupt_metadata:{exc}", "entry_sha256_match": False}

    # Auto-locate engine-local.pub.pem up the tree (<root>/images/<app>/<ver> or <root>/namespaces/<ns>/images/<app>/<ver>)
    candidates: List[Path] = []
    if pub_key_path:
        candidates.append(Path(pub_key_path))
    for anc in (idir.parent.parent.parent, idir.parent.parent.parent.parent, idir.parent.parent.parent.parent.parent):
        kdir = anc / "keys"
        if kdir.is_dir():
            candidates.extend(sorted(kdir.glob("*.pub.pem")))
    pub_file = next((c for c in candidates if c.is_file()), None)
    if pub_file is None:
        return {"valid": False, "detail": "missing_public_key", "key_id": sig_obj.get("key_id", ""), "entry_sha256_match": False}

    try:
        pub = load_public_key(pub_file)
        sig_bytes = bytes.fromhex(str(sig_obj.get("signature_hex", "")))
        pub.verify(sig_bytes, canonical_json_bytes(manifest))
    except Exception as exc:
        return {"valid": False, "detail": f"bad_signature:{exc}", "key_id": sig_obj.get("key_id", ""), "entry_sha256_match": False}

    entry_match = True
    rootfs_match = True
    rootfs_dir = idir / "rootfs"
    if verify_rootfs_hash and rootfs_dir.is_dir():
        expected_digest = str(manifest.get("rootfs_digest_sha256", "")).lower()
        if expected_digest:
            _sbom, live_digest = _build_sbom_and_hash(rootfs_dir)
            rootfs_match = (live_digest.lower() == expected_digest)
        entry_rel = str(manifest.get("entry_relative_path", ""))
        src_sha = str(manifest.get("source_binary_sha256", "")).lower()
        if entry_rel and src_sha:
            ep = rootfs_dir / entry_rel
            entry_match = ep.is_file() and sha256_file(ep).lower() == src_sha

    valid = bool(rootfs_match and entry_match)
    detail = "verified" if valid else ("rootfs_hash_mismatch" if not rootfs_match else "entry_sha256_mismatch")
    return {
        "valid": valid,
        "detail": detail,
        "key_id": sig_obj.get("key_id", "engine-local"),
        "pub_key_path": str(pub_file),
        "rootfs_digest_sha256": manifest.get("rootfs_digest_sha256", ""),
        "rootfs_match": rootfs_match,
        "entry_sha256_match": entry_match,
    }


def _copy_or_hardlink_tree(src_dir: Path, dst_dir: Path, use_hardlink: bool = False) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for src in src_dir.rglob("*"):
        rel = src.relative_to(src_dir)
        dst = dst_dir / rel
        if src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            dst.unlink()
        if use_hardlink:
            try:
                os.link(src, dst)
                continue
            except OSError:
                pass
        shutil.copy2(src, dst)


def create_container_instance(
    image_dir: Path,
    target_root: Path,
    instance_id: Optional[str] = None,
    display_name: Optional[str] = None,
    namespace_id: Optional[str] = None,
    app_kind: Optional[str] = None,
    egress_mode: Optional[str] = None,
    allowlist: Optional[List[str]] = None,
    ram_min_mb: int = 128,
    ram_max_mb: int = 512,
    cpu_cores_min: int = 1,
    cpu_cores_max: Optional[int] = None,
    cpu_rate_pct: Optional[int] = None,
    pids_limit: int = 16,
    volume_min_mb: int = 64,
    volume_max_mb: int = 2048,
    work_vault_dir: Optional[str] = None,
    work_vault_mode: str = "rw",
    output_vault_dir: Optional[str] = None,
    network_name: Optional[str] = None,
    use_hardlink: bool = False,
    extra_args: Optional[List[str]] = None,
    env_overrides: Optional[Dict[str, str]] = None,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """
    Create a configurable container instance from ANY signed Universal Image directory
    into `target_root` (either an engine root OR `<engine_root>/namespaces/<ns_id>`).
    """
    idir = Path(image_dir).resolve()
    mp = idir / "manifest.json"
    rootfs_dir = idir / "rootfs"
    if not mp.is_file() or not rootfs_dir.is_dir():
        raise FileNotFoundError(f"Invalid Universal Image directory: {idir}")
    manifest = json.loads(mp.read_text(encoding="utf-8-sig"))
    base_id = str(manifest["id"])
    aid = str(instance_id or base_id).strip().lower()
    vb = VendorContainerBubble(target_root, aid)
    if vb.meta_path.is_file() and not overwrite:
        raise FileExistsError(f"Container '{aid}' already exists at {vb.root}")

    resolved_name = (display_name or "").strip() or manifest.get("name") or aid
    entry_rel = str(manifest.get("entry_relative_path", ""))
    if not entry_rel:
        exes = sorted(rootfs_dir.rglob("*.exe"))
        if not exes:
            raise ValueError("Image contains no executable (.exe)")
        entry_rel = exes[0].relative_to(rootfs_dir).as_posix()

    if app_kind not in ("gui", "cli"):
        app_kind = "cli" if ("claude" in aid or "cli" in aid or manifest.get("app_kind") == "cli") else "gui"
    eff_egress = egress_mode if egress_mode in ("deny-all", "controlled-http", "allowlist") else manifest.get("egress_mode", "deny-all")
    clean_allowlist = [str(h).strip() for h in (allowlist or []) if str(h).strip()]
    max_cpus = os.cpu_count() or 1
    c_min = max(1, min(max_cpus, int(cpu_cores_min or 1)))
    c_max = max(c_min, min(max_cpus, int(cpu_cores_max or max_cpus)))
    r_min = max(32, int(ram_min_mb or 128))
    r_max = max(r_min, int(ram_max_mb or 512))
    v_min = max(16, int(volume_min_mb or 64))
    v_max = max(v_min, int(volume_max_mb or 2048))
    p_lim = max(1, min(512, int(pids_limit or 16)))

    for sub in (
        vb.fs_dir / "ProgramFiles" / aid,
        vb.fs_dir / "ProgramFilesX86",
        vb.fs_dir / "ProgramData",
        vb.fs_dir / "AppData_Local",
        vb.fs_dir / "AppData_Roaming",
        vb.fs_dir / "UserProfile" / "Desktop",
        vb.fs_dir / "UserProfile" / "Documents",
        vb.fs_dir / "UserProfile" / "Downloads",
        vb.fs_dir / "UserProfile" / "workspace",
        vb.fs_dir / "UserProfile" / "outputs",
        vb.fs_dir / "SystemTemp",
        vb.reg_dir,
        vb.stub_dir,
        vb.snapshots_dir,
        vb.logs_dir,
    ):
        sub.mkdir(parents=True, exist_ok=True)

    runtime_app_dir = vb.fs_dir / "ProgramFiles" / aid
    if any(runtime_app_dir.iterdir()):
        shutil.rmtree(runtime_app_dir)
    _copy_or_hardlink_tree(rootfs_dir, runtime_app_dir, use_hardlink=use_hardlink)

    default_work = vb.fs_dir / "UserProfile" / "workspace"
    default_out = vb.fs_dir / "UserProfile" / "outputs"
    eff_work = Path(work_vault_dir).resolve() if (work_vault_dir and str(work_vault_dir).strip()) else default_work
    eff_out = Path(output_vault_dir).resolve() if (output_vault_dir and str(output_vault_dir).strip()) else default_out
    eff_work.mkdir(parents=True, exist_ok=True)
    eff_out.mkdir(parents=True, exist_ok=True)

    vb.hklm_path.write_text("{}", encoding="utf-8")
    vb.hkcu_path.write_text("{}", encoding="utf-8")
    vb.hw_profile_path.write_text(json.dumps(generate_virtual_hw_profile(aid, secrets.token_hex(32)), indent=2), encoding="utf-8")
    stub = compile_per_app_stub_exe(aid, vb.stub_dir)

    entry_exe = (runtime_app_dir / entry_rel).resolve()
    meta: Dict[str, Any] = {
        "schema_version": "1.0",
        "id": aid,
        "image_id": base_id,
        "name": resolved_name,
        "version": str(manifest.get("version", "1.0.0")),
        "namespace": namespace_id or "",
        "app_kind": app_kind,
        "tier": manifest.get("recommended_tier", "tier1a-win-box"),
        "backend": "low-il-job-overlay",
        "image_dir": str(idir),
        "runtime_dir": str(runtime_app_dir),
        "entry_exe": str(entry_exe),
        "workspace_dir": str(eff_work),
        "stub_exe": stub.get("stub_exe", ""),
        "dedicated_vault": {
            "enabled": True,
            "work_dir": str(eff_work),
            "work_mode": "ro" if work_vault_mode == "ro" else "rw",
            "output_dir": str(eff_out),
        },
        "network": {
            "egress_mode": eff_egress,
            "block_rfc1918": True,
            "allowlist": clean_allowlist,
            "network_name": (network_name or "").strip(),
        },
        "gui_isolation": {
            "isolated_desktop": False,
            "uipi_low_integrity": True,
            "clipboard_mode": "isolated",
            "block_screen_capture": False,
            "block_global_hooks": False,
            "badge_color": "#0284C7",
            "badge_label": f"BOX: {resolved_name}",
        },
        "resources": {
            "ram_min_mb": r_min,
            "ram_mb": r_max,
            "cpu_cores_min": c_min,
            "cpu_cores_max": c_max,
            "cpu_rate_pct": int(cpu_rate_pct) if cpu_rate_pct else None,
            "pids_limit": p_lim,
            "volume_min_mb": v_min,
            "volume_max_mb": v_max,
        },
        "extra_args": [str(a) for a in (extra_args or []) if str(a).strip()],
        "env_overrides": {str(k).strip(): str(v) for k, v in (env_overrides or {}).items() if str(k).strip()},
        "hardlinked": bool(use_hardlink),
        "created_at": _utc_now(),
    }
    vb.meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    vb.policy_path.write_text(json.dumps({"schema_version": "1.0", "app_id": aid, "remembered_grants": {}}, indent=2), encoding="utf-8")

    fw_plan = vb.build_firewall_plan_for_stub()
    fw_plan["additional_block_targets"] = [str(entry_exe)]
    (vb.root / "firewall_plan.json").write_text(json.dumps(fw_plan, indent=2), encoding="utf-8")

    wsb = generate_windows_sandbox_wsb(
        aid,
        rootfs_dir,
        vb.root / f"{aid}.wsb",
        memory_mb=max(1024, min(4096, r_max)),
        allow_networking=(eff_egress != "deny-all"),
        allow_audio_input=False,
        allow_video_input=False,
        allow_clipboard=False,
        allow_printers=False,
        auto_command=rf"C:\Users\WDAGUtilityAccount\Desktop\TifaLAB_In\{entry_rel.replace('/', os.sep)}",
    )
    return {
        "app_id": aid,
        "version": meta["version"],
        "namespace": meta["namespace"],
        "image_dir": str(idir),
        "container_dir": str(vb.root),
        "entry_exe": str(entry_exe),
        "stub_exe": stub.get("stub_exe", ""),
        "wsb_path": wsb["wsb_path"],
        "meta": meta,
    }


def build_image_from_local_folder(
    folder_path: str | Path,
    app_id: str,
    version: str,
    engine_root: Path,
    entry_exe_rel: str = "",
    display_name: Optional[str] = None,
    app_kind: str = "gui",
    egress_mode: str = "deny-all",
    create_container: bool = False,
    use_hardlink: bool = True,
    namespace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Package ANY local folder (source/build output/portable app directory) into an
    immutable Ed25519-signed TifaLAB image (without executing anything inside it!).
    """
    src_dir = Path(folder_path).resolve()
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {src_dir}")

    root = Path(engine_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    keys_dir = root / "keys"
    priv_path = keys_dir / "engine-local.priv.pem"
    if not priv_path.is_file():
        generate_ed25519_keypair(keys_dir, key_id="engine-local")

    caps = probe_host_capabilities(root.anchor or None)
    scan = scan_installer_risk(src_dir, host_caps=caps)

    exes = sorted(p.relative_to(src_dir).as_posix() for p in src_dir.rglob("*.exe") if p.is_file())
    entry_rel = entry_exe_rel.strip().replace("\\", "/")
    if not entry_rel:
        if exes:
            entry_rel = exes[0]
        else:
            raise ValueError("No .exe found inside folder. Specify entry_exe_rel or choose an EXE/portable folder.")
    elif not (src_dir / entry_rel).is_file():
        raise FileNotFoundError(f"Entry executable '{entry_rel}' not found inside {src_dir}")

    image_dir = root / "images" / app_id / version
    rootfs_dir = image_dir / "rootfs"
    if image_dir.exists():
        shutil.rmtree(image_dir)
    rootfs_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        src_dir,
        rootfs_dir,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".env", ".ssh"),
    )

    sbom, rootfs_digest = _build_sbom_and_hash(rootfs_dir)
    (image_dir / "sbom.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    manifest: Dict[str, Any] = {
        "schema_version": "1.0",
        "id": app_id,
        "name": display_name or src_dir.name,
        "version": version,
        "app_kind": "cli" if app_kind == "cli" else "gui",
        "source_type": "local-folder",
        "source_binary_sha256": sha256_file(rootfs_dir / entry_rel),
        "rootfs_digest_sha256": rootfs_digest,
        "entry_relative_path": entry_rel,
        "sys_drivers_found": scan.get("sys_drivers_found", []),
        "recommended_tier": scan.get("recommended_tier", "tier1a-win-box"),
        "max_static_risk_score": scan.get("risk_score", 0),
        "egress_mode": egress_mode,
        "built_at": _utc_now(),
    }
    priv = load_private_key(priv_path)
    sig_hex = priv.sign(canonical_json_bytes(manifest)).hex()
    (image_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (image_dir / "signature.json").write_text(
        json.dumps({"alg": "Ed25519", "key_id": "engine-local", "signature_hex": sig_hex}, indent=2),
        encoding="utf-8",
    )

    ctr_info = None
    if create_container:
        ctr_info = create_container_instance(
            image_dir=image_dir,
            target_root=root,
            instance_id=app_id,
            display_name=display_name or src_dir.name,
            namespace_id=namespace_id,
            app_kind=app_kind,
            egress_mode=egress_mode,
            ram_max_mb=1024 if app_kind == "cli" else 512,
            pids_limit=24 if app_kind == "cli" else 12,
            use_hardlink=use_hardlink,
            overwrite=True,
        )

    return {
        "app_id": app_id,
        "version": version,
        "image_dir": str(image_dir),
        "entry_relative_path": entry_rel,
        "risk_score": scan.get("risk_score", 0),
        "recommended_tier": manifest["recommended_tier"],
        "sbom_file_count": sbom["file_count"],
        "sbom_total_bytes": sbom["total_bytes"],
        "container": ctr_info,
    }


def launch_container_low_il_gui(
    engine_root: Path,
    app_id: str,
    extra_args: Optional[List[str]] = None,
    ram_limit_mb: Optional[int] = None,
    active_process_limit: Optional[int] = None,
    cpu_cores_max: Optional[int] = None,
    cpu_rate_pct: Optional[int] = None,
    peer_env: Optional[Dict[str, str]] = None,
    verify_signature: bool = False,
) -> Dict[str, Any]:
    """
    Launch a built container app visibly under a REAL Windows Low-IL Restricted Token
    (S-1-16-4096, DISABLE_MAX_PRIVILEGE) + Job Object (JobMemoryLimit + CPU core affinity/rate
    + KILL_ON_JOB_CLOSE) + redirected overlay/vault/peer environment variables.
    """
    vb = VendorContainerBubble(engine_root, app_id)
    meta = vb.load_meta()
    if verify_signature and meta.get("image_dir"):
        sig = verify_universal_image_signature(Path(meta["image_dir"]))
        if not sig.get("valid"):
            raise PermissionError(f"Blocked launch: image signature check failed ({sig.get('detail')})")

    entry_exe = Path(meta["entry_exe"]).resolve()
    if not entry_exe.is_file():
        raise FileNotFoundError(f"Container entry executable not found: {entry_exe}")

    res = meta.get("resources") or {}
    eff_ram_max = int(ram_limit_mb) if ram_limit_mb is not None else int(res.get("ram_mb", 512) or 512)
    eff_ram_min = int(res.get("ram_min_mb", 0) or 0)
    eff_pids = int(active_process_limit) if active_process_limit is not None else int(res.get("pids_limit", 16) or 16)
    eff_cores = cpu_cores_max if cpu_cores_max is not None else res.get("cpu_cores_max")
    eff_rate = cpu_rate_pct if cpu_rate_pct is not None else res.get("cpu_rate_pct")

    env = vb.build_fake_admin_env()
    env["TIFALAB_IMAGE_VERSION"] = str(meta.get("version", "1.0.0"))
    if meta.get("namespace"):
        env["TIFALAB_NAMESPACE"] = str(meta["namespace"])

    # Dedicated Work / Output Vaults
    dv = meta.get("dedicated_vault") or {}
    work_vault_raw = dv.get("work_dir") or meta.get("workspace_dir")
    out_vault_raw = dv.get("output_dir")
    work_vault = Path(work_vault_raw).resolve() if work_vault_raw else entry_exe.parent
    work_vault.mkdir(parents=True, exist_ok=True)
    env["TIFALAB_WORK_VAULT"] = str(work_vault)
    env["TIFALAB_WORK_VAULT_MODE"] = str(dv.get("work_mode", "rw"))
    if out_vault_raw:
        out_vault = Path(out_vault_raw).resolve()
        out_vault.mkdir(parents=True, exist_ok=True)
        env["TIFALAB_OUTPUT_VAULT"] = str(out_vault)

    is_cli = meta.get("app_kind") == "cli" or "claude" in app_id.lower()
    cwd = work_vault if is_cli else entry_exe.parent
    if is_cli:
        sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        env["HOME"] = env["USERPROFILE"]
        env["PATH"] = os.pathsep.join([
            os.path.join(sys_root, "System32"),
            r"C:\Program Files\Git\bin",
            r"C:\Program Files\Git\cmd",
        ])
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            env["CLAUDE_CODE_GIT_BASH_PATH"] = str(git_bash)
        env["DISABLE_AUTOUPDATER"] = "1"

    # Inject explicit container env overrides (non-empty strings only)
    for k, v in (meta.get("env_overrides") or {}).items():
        if k and v is not None:
            env[str(k)] = str(v)

    # Inject ONLY explicitly authorized intra-namespace peer descriptors!
    if peer_env:
        env.update(peer_env)

    merged_args = [str(a) for a in (extra_args if extra_args is not None else (meta.get("extra_args") or []))]
    cmd = [str(entry_exe), *merged_args]

    ok, info = spawn_in_low_il_restricted_token(
        cmd,
        cwd,
        env,
        show_gui=not is_cli,
        new_console=is_cli,
    )
    if not ok:
        raise RuntimeError(f"Failed to spawn Low-IL process: {info}")

    job = _WinJobObject(
        ram_limit_mb=eff_ram_max,
        active_process_limit=eff_pids,
        cpu_cores_max=int(eff_cores) if eff_cores else None,
        cpu_rate_pct=int(eff_rate) if eff_rate else None,
        min_ram_mb=eff_ram_min or None,
    )
    job_assigned = job.assign(info["pid"])
    return {
        "pid": info["pid"],
        "integrity_sid": info["integrity_sid"],
        "entry_exe": str(entry_exe),
        "job_assigned": job_assigned,
        "job_object": job,
        "applied_limits": job.applied_limits,
        "env_appdata": env["APPDATA"],
        "env_userprofile": env["USERPROFILE"],
        "work_vault": env.get("TIFALAB_WORK_VAULT", ""),
        "output_vault": env.get("TIFALAB_OUTPUT_VAULT", ""),
    }


def build_image_from_local_exe(
    exe_path: str | Path,
    app_id: str,
    version: str,
    engine_root: Path,
    display_name: Optional[str] = None,
    app_kind: str = "gui",
    egress_mode: str = "deny-all",
    include_parent_folder: bool = False,
    create_container: bool = True,
    use_hardlink: bool = False,
    namespace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Convert a local Windows `.exe` (portable app or installer) into an immutable
    Ed25519-signed TifaLAB image + ready-to-launch Low-IL container overlay + stub EXE
    + Firewall plan + Tier 2 Windows Sandbox (.wsb), WITHOUT executing the binary!
    """
    src = Path(exe_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Executable not found: {src}")

    root = Path(engine_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    keys_dir = root / "keys"
    priv_path = keys_dir / "engine-local.priv.pem"
    if not priv_path.is_file():
        generate_ed25519_keypair(keys_dir, key_id="engine-local")

    caps = probe_host_capabilities(root.anchor or None)
    scan_target = src.parent if include_parent_folder else src
    scan = scan_installer_risk(scan_target, host_caps=caps)

    image_dir = root / "images" / app_id / version
    rootfs_dir = image_dir / "rootfs"
    if image_dir.exists():
        shutil.rmtree(image_dir)
    rootfs_dir.mkdir(parents=True, exist_ok=True)

    if include_parent_folder:
        shutil.copytree(src.parent, rootfs_dir, dirs_exist_ok=True)
        entry_rel = src.name
    else:
        shutil.copy2(src, rootfs_dir / src.name)
        entry_rel = src.name

    sbom, rootfs_digest = _build_sbom_and_hash(rootfs_dir)
    (image_dir / "sbom.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    manifest: Dict[str, Any] = {
        "schema_version": "1.0",
        "id": app_id,
        "name": display_name or src.stem,
        "version": version,
        "source_type": "local-exe-folder" if include_parent_folder else "local-exe",
        "source_binary_sha256": scan["sha256"],
        "rootfs_digest_sha256": rootfs_digest,
        "entry_relative_path": entry_rel,
        "sys_drivers_found": scan["sys_drivers_found"],
        "recommended_tier": scan["recommended_tier"],
        "max_static_risk_score": scan["risk_score"],
        "egress_mode": egress_mode,
        "built_at": _utc_now(),
    }
    priv = load_private_key(priv_path)
    sig_hex = priv.sign(canonical_json_bytes(manifest)).hex()
    (image_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (image_dir / "signature.json").write_text(
        json.dumps({"alg": "Ed25519", "key_id": "engine-local", "signature_hex": sig_hex}, indent=2),
        encoding="utf-8",
    )

    if not create_container:
        return {
            "app_id": app_id,
            "version": version,
            "image_dir": str(image_dir),
            "container_dir": "",
            "entry_exe": "",
            "stub_exe": "",
            "wsb_path": "",
            "risk_score": scan["risk_score"],
            "recommended_tier": scan["recommended_tier"],
            "sbom_file_count": sbom["file_count"],
            "sbom_total_bytes": sbom["total_bytes"],
        }

    ctr_info = create_container_instance(
        image_dir=image_dir,
        target_root=root,
        instance_id=app_id,
        display_name=display_name or src.stem,
        namespace_id=namespace_id,
        app_kind=app_kind,
        egress_mode=egress_mode,
        ram_min_mb=128,
        ram_max_mb=1024 if app_kind == "cli" else 512,
        pids_limit=24 if app_kind == "cli" else 12,
        use_hardlink=use_hardlink,
        overwrite=True,
    )
    return {
        "app_id": app_id,
        "version": version,
        "image_dir": str(image_dir),
        "container_dir": ctr_info["container_dir"],
        "entry_exe": ctr_info["entry_exe"],
        "stub_exe": ctr_info["stub_exe"],
        "wsb_path": ctr_info["wsb_path"],
        "risk_score": scan["risk_score"],
        "recommended_tier": scan["recommended_tier"],
        "sbom_file_count": sbom["file_count"],
        "sbom_total_bytes": sbom["total_bytes"],
    }
