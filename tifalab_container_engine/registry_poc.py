# -*- coding: utf-8 -*-
"""
Local OCI-Compatible TifaLAB Registry POC (Zot / Cloudflare R2 blueprint).

Implements the real OCI Distribution Spec v1.1 core endpoints:
  - GET  /v2/                           (health / spec check)
  - GET  /v2/_catalog                   (list published TifaLAB images & free/paid tier)
  - PUT  /v2/<name>/blobs/<sha256>      (publish content-addressed blob)
  - GET  /v2/<name>/blobs/<sha256>      (pull blob — skipped locally if cached!)
  - PUT  /v2/<name>/manifests/<ref>     (publish OCI-style bundle index + paid flag)
  - GET  /v2/<name>/manifests/<ref>     (pull manifest — requires Ed25519 pull token if paid!)

Swapping this POC to Zot (Apache 2.0) or Cloudflare R2 + CloudFront later uses the
exact same content-addressed blob layout & signed manifest contract!
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .crypto_trust import load_private_key, load_public_key, sha256_bytes, sha256_file, sign_token_payload, verify_token_payload
from .licensing import verify_license_for_app
from .store import EngineStore


_REPO_SEG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_MAX_PUT_BYTES = 128 * 1024 * 1024  # 128 MiB cap per uploaded blob/manifest


def _validate_repo_and_ref(name: str, ref: Optional[str] = None) -> tuple[str, Optional[str]]:
    clean_name = name.strip("/")
    if not clean_name or "\\" in name or ":" in name or name.startswith("/"):
        raise PermissionError(f"Invalid repository name: '{name}'")
    for seg in clean_name.split("/"):
        if not seg or seg in (".", "..") or not _REPO_SEG_RE.match(seg):
            raise PermissionError(f"Invalid repository segment: '{seg}'")
    clean_ref = None
    if ref is not None:
        if not ref or "/" in ref or "\\" in ref or ":" in ref or ref in (".", "..") or not _REPO_SEG_RE.match(ref):
            raise PermissionError(f"Invalid image ref: '{ref}'")
        clean_ref = ref
    return clean_name, clean_ref


def issue_publish_token(private_key_path: Path, repos: List[str], publisher_id: str = "ci-builder", ttl_sec: int = 3600) -> str:
    """Issue a short-lived Ed25519 publisher token required for OCI Registry PUT operations."""
    now = int(time.time())
    payload = {
        "schema": "tifalab.publish_token.v1",
        "publisher_id": publisher_id,
        "repos": repos,
        "iat": now,
        "exp": now + ttl_sec,
    }
    return sign_token_payload(payload, load_private_key(private_key_path))


def _blob_path(reg_dir: Path, digest_hex: str) -> Path:
    clean = digest_hex.removeprefix("sha256:")
    root = (reg_dir / "blobs" / "sha256").resolve()
    cand = (root / clean[:2] / clean).resolve()
    cand.relative_to(root)
    return cand


def _manifest_path(reg_dir: Path, name: str, ref: str) -> Path:
    clean_name, clean_ref = _validate_repo_and_ref(name, ref)
    assert clean_ref is not None
    root = (reg_dir / "manifests").resolve()
    cand = (root / clean_name / f"{clean_ref}.json").resolve()
    cand.relative_to(root)
    return cand


class LocalOCIRegistryServer:
    """Thread-safe local HTTP OCI Registry server with paid-image entitlement gating."""

    def __init__(self, registry_dir: Path, public_key_path: Path, host: str = "127.0.0.1", port: int = 0) -> None:
        self.registry_dir = Path(registry_dir).resolve()
        self.public_key_path = Path(public_key_path).resolve()
        (self.registry_dir / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
        (self.registry_dir / "manifests").mkdir(parents=True, exist_ok=True)
        self.host = host
        self._server = self._build_server(host, port)
        self.port = int(self._server.server_address[1])
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def _build_server(self, host: str, port: int) -> ThreadingHTTPServer:
        reg_dir = self.registry_dir
        pub_path = self.public_key_path

        def _check_entitlement(manifest: Dict[str, Any], auth_header: str) -> Tuple[bool, str]:
            if not manifest.get("paid", False):
                return True, "free"
            if not auth_header.startswith("Bearer "):
                return False, "Paid image requires 'Authorization: Bearer <signed-license-or-pull-token>'"
            tok = auth_header.split(" ", 1)[1].strip()
            app_id = manifest.get("app_id", "")
            ok, msg, _ = verify_license_for_app(tok, pub_path, app_id)
            if ok:
                return True, "licensed"
            # Also accept short-TTL pull token schema
            try:
                claims = verify_token_payload(tok, load_public_key(pub_path))
                if claims.get("schema") == "tifalab.pull_token.v1" and time.time() <= claims.get("exp", 0):
                    if "*" in claims.get("repos", []) or manifest.get("name") in claims.get("repos", []):
                        return True, "pull_token"
            except Exception:
                pass
            return False, msg

        def _check_publisher(repo_name: str, auth_header: str) -> Tuple[bool, str]:
            if not auth_header.startswith("Bearer "):
                return False, "PUT requires 'Authorization: Bearer <signed-publish-token>'"
            tok = auth_header.split(" ", 1)[1].strip()
            try:
                claims = verify_token_payload(tok, load_public_key(pub_path))
                if claims.get("schema") != "tifalab.publish_token.v1":
                    return False, "Invalid token schema for publishing"
                if time.time() > float(claims.get("exp", 0)):
                    return False, "Publish token expired"
                repos = claims.get("repos") or []
                if "*" not in repos and repo_name not in repos:
                    return False, f"Publish token not authorized for repo '{repo_name}'"
                return True, str(claims.get("publisher_id", "publisher"))
            except Exception as exc:
                return False, f"Invalid publish token: {exc}"

        class RegistryHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def _json(self, code: int, data: Any) -> None:
                raw = json.dumps(data).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/v2/":
                    self._json(200, {"registry": "tifalab-oci-poc", "spec": "OCI-Distribution-1.1"})
                    return
                if path == "/v2/_catalog":
                    repos = []
                    mdir = reg_dir / "manifests"
                    for mf in sorted(mdir.rglob("*.json")):
                        data = json.loads(mf.read_text(encoding="utf-8"))
                        repos.append({
                            "name": data.get("name"),
                            "ref": data.get("ref"),
                            "app_id": data.get("app_id"),
                            "paid": bool(data.get("paid", False)),
                            "total_bytes": sum(l["size"] for l in data.get("layers", [])),
                        })
                    self._json(200, {"repositories": repos})
                    return

                parts = path.strip("/").split("/")
                if len(parts) >= 4 and parts[0] == "v2" and "manifests" in parts:
                    idx = parts.index("manifests")
                    name = "/".join(parts[1:idx])
                    ref = "/".join(parts[idx + 1 :])
                    try:
                        mp = _manifest_path(reg_dir, name, ref)
                    except (PermissionError, ValueError):
                        self._json(400, {"error": "invalid_path"})
                        return
                    if not mp.is_file():
                        self._json(404, {"error": "manifest_not_found"})
                        return
                    manifest = json.loads(mp.read_text(encoding="utf-8"))
                    ok, reason = _check_entitlement(manifest, self.headers.get("Authorization", ""))
                    if not ok:
                        self._json(403, {"error": "entitlement_required", "detail": reason})
                        return
                    self._json(200, manifest)
                    return

                if len(parts) >= 4 and parts[0] == "v2" and "blobs" in parts:
                    idx = parts.index("blobs")
                    name = "/".join(parts[1:idx])
                    digest = parts[idx + 1]
                    if not digest.startswith("sha256:") or len(digest) != 71:
                        self._json(400, {"error": "invalid_digest"})
                        return
                    # Enforce paid entitlement for blobs belonging exclusively to paid manifests in this repo
                    try:
                        clean_name, _ = _validate_repo_and_ref(name)
                    except PermissionError:
                        self._json(400, {"error": "invalid_repo"})
                        return
                    repo_mdir = (reg_dir / "manifests" / clean_name).resolve()
                    try:
                        repo_mdir.relative_to((reg_dir / "manifests").resolve())
                    except ValueError:
                        self._json(400, {"error": "invalid_repo"})
                        return
                    auth_hdr = self.headers.get("Authorization", "")
                    if repo_mdir.is_dir():
                        referencing = []
                        for mf in repo_mdir.glob("*.json"):
                            mdata = json.loads(mf.read_text(encoding="utf-8"))
                            if any(l.get("digest") == digest for l in mdata.get("layers", [])):
                                referencing.append(mdata)
                        if referencing and all(bool(m.get("paid", False)) for m in referencing):
                            if not any(_check_entitlement(m, auth_hdr)[0] for m in referencing):
                                self._json(403, {"error": "entitlement_required", "detail": "Paid blob requires valid license or pull token"})
                                return
                    bp = _blob_path(reg_dir, digest)
                    if not bp.is_file():
                        self._json(404, {"error": "blob_not_found"})
                        return
                    raw = bp.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Docker-Content-Digest", digest)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                self._json(404, {"error": "not_found"})

            def do_PUT(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                parts = path.strip("/").split("/")
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._json(400, {"error": "invalid_content_length"})
                    return
                if length < 0 or length > _MAX_PUT_BYTES:
                    self._json(413, {"error": "payload_too_large"})
                    return

                if len(parts) >= 4 and parts[0] == "v2" and "blobs" in parts:
                    idx = parts.index("blobs")
                    name = "/".join(parts[1:idx])
                    digest = parts[idx + 1]
                    ok_pub, pub_msg = _check_publisher(name, self.headers.get("Authorization", ""))
                    if not ok_pub:
                        self._json(401, {"error": "publisher_auth_required", "detail": pub_msg})
                        return
                    if not digest.startswith("sha256:") or len(digest) != 71:
                        self._json(400, {"error": "invalid_digest"})
                        return
                    body = self.rfile.read(length)
                    actual = "sha256:" + sha256_bytes(body)
                    if digest != actual:
                        self._json(400, {"error": "digest_mismatch", "expected": digest, "actual": actual})
                        return
                    bp = _blob_path(reg_dir, digest)
                    bp.parent.mkdir(parents=True, exist_ok=True)
                    if not bp.is_file():
                        bp.write_bytes(body)
                    self._json(201, {"digest": actual, "size": len(body)})
                    return

                if len(parts) >= 4 and parts[0] == "v2" and "manifests" in parts:
                    idx = parts.index("manifests")
                    name = "/".join(parts[1:idx])
                    ref = "/".join(parts[idx + 1 :])
                    ok_pub, pub_msg = _check_publisher(name, self.headers.get("Authorization", ""))
                    if not ok_pub:
                        self._json(401, {"error": "publisher_auth_required", "detail": pub_msg})
                        return
                    try:
                        mp = _manifest_path(reg_dir, name, ref)
                    except (PermissionError, ValueError):
                        self._json(400, {"error": "invalid_path"})
                        return
                    body = self.rfile.read(length)
                    mp.parent.mkdir(parents=True, exist_ok=True)
                    mp.write_bytes(body)
                    self._json(201, {"name": name, "ref": ref})
                    return

                self._json(404, {"error": "not_found"})

        return ThreadingHTTPServer((host, port), RegistryHandler)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def push_bundle_to_registry(
    registry_url: str,
    bundle_dir: Path,
    repo_name: str,
    paid: bool = False,
    publish_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Upload every file in a signed .tflc bundle as deduplicated SHA-256 OCI blobs + manifest."""
    bundle_dir = Path(bundle_dir).resolve()
    base = registry_url.rstrip("/")
    headers = {"Authorization": f"Bearer {publish_token}"} if publish_token else {}
    tifalab_json = json.loads((bundle_dir / "tifalab.json").read_text(encoding="utf-8"))
    ref = tifalab_json["version"]
    layers: List[Dict[str, Any]] = []
    uploaded_bytes = 0

    for f in sorted(bundle_dir.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(bundle_dir).as_posix()
        if "__pycache__" in rel.split("/") or rel.endswith(".pyc"):
            continue
        raw = f.read_bytes()
        digest = "sha256:" + sha256_bytes(raw)
        req = urllib.request.Request(f"{base}/v2/{repo_name}/blobs/{digest}", data=raw, headers=headers, method="PUT")
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            if resp.status not in (200, 201):
                raise RuntimeError(f"Blob push failed: {rel} ({resp.status})")
        uploaded_bytes += len(raw)
        layers.append({"path": rel, "digest": digest, "size": len(raw)})

    oci_manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.tifalab.bundle.manifest.v1+json",
        "name": repo_name,
        "ref": ref,
        "app_id": tifalab_json["id"],
        "paid": bool(paid),
        "layers": layers,
    }
    mraw = json.dumps(oci_manifest, indent=2).encode("utf-8")
    mreq = urllib.request.Request(f"{base}/v2/{repo_name}/manifests/{ref}", data=mraw, headers=headers, method="PUT")
    with urllib.request.urlopen(mreq, timeout=15.0) as resp:
        if resp.status not in (200, 201):
            raise RuntimeError(f"Manifest push failed ({resp.status})")
    return {"repo": repo_name, "ref": ref, "paid": paid, "files": len(layers), "total_bytes": uploaded_bytes}


def pull_bundle_from_registry(
    registry_url: str,
    repo_name: str,
    ref: str,
    store: EngineStore,
    public_key_path: Path,
    license_token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Docker-style `tifacn pull`:
      1. Fetch manifest (passing signed Bearer license/pull token for paid apps!)
      2. Reuse already-cached SHA-256 blobs from `<engine>/store/blob_cache` (delta pull!)
      3. Verify SHA-256 of every blob
      4. Assemble bundle in staging temp dir -> verify Ed25519 signature -> install into EngineStore!
    """
    base = registry_url.rstrip("/")
    headers = {}
    if license_token:
        headers["Authorization"] = f"Bearer {license_token}"
    mreq = urllib.request.Request(f"{base}/v2/{repo_name}/manifests/{ref}", headers=headers)
    with urllib.request.urlopen(mreq, timeout=15.0) as resp:
        manifest = json.loads(resp.read().decode("utf-8"))

    blob_cache = store.root / "store" / "blob_cache"
    blob_cache.mkdir(parents=True, exist_ok=True)
    cache_hits = 0
    downloaded_bytes = 0
    reused_bytes = 0

    with tempfile.TemporaryDirectory(prefix="tifacn_pull_") as td:
        stage = Path(td)
        for layer in manifest["layers"]:
            digest = layer["digest"]
            clean = digest.removeprefix("sha256:")
            cached = blob_cache / clean[:2] / clean
            if cached.is_file() and sha256_file(cached) == clean:
                raw = cached.read_bytes()
                cache_hits += 1
                reused_bytes += len(raw)
            else:
                breq = urllib.request.Request(f"{base}/v2/{repo_name}/blobs/{digest}", headers=headers)
                with urllib.request.urlopen(breq, timeout=30.0) as resp:
                    raw = resp.read()
                if sha256_bytes(raw) != clean:
                    raise RuntimeError(f"Blob integrity check failed for {layer['path']}")
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(raw)
                downloaded_bytes += len(raw)

            rel_layer = str(layer["path"])
            if rel_layer.startswith("/") or "\\" in rel_layer or ":" in rel_layer or ".." in Path(rel_layer).parts:
                raise PermissionError(f"Unsafe path in registry manifest: {rel_layer}")
            target = (stage / rel_layer).resolve()
            try:
                target.relative_to(stage.resolve())
            except ValueError as exc:
                raise PermissionError(f"Path escape in registry manifest: {rel_layer}") from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)

        installed = store.install_bundle(stage, public_key_path)

    return {
        "repo": repo_name,
        "ref": ref,
        "paid": bool(manifest.get("paid", False)),
        "cache_hits": cache_hits,
        "downloaded_bytes": downloaded_bytes,
        "reused_bytes": reused_bytes,
        "installed": installed,
    }
