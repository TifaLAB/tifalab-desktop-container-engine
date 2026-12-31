# -*- coding: utf-8 -*-
"""
OS-Backed Desktop Secrets Vault (DPAPI / SecretService / Keychain + AES-256-GCM Fallback).

Stores per-namespace secrets encrypted at rest (never plaintext `.env` files),
issues short-lived container-scoped leases, supports 1-click rotation & revocation,
and provides automatic log/audit redaction.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
_TOKEN_REDACT_RES = (
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_id(raw: str, label: str) -> str:
    val = str(raw or "").strip()
    if not _SAFE_ID_RE.match(val) or ".." in val:
        raise ValueError(f"Invalid {label}: {raw!r}")
    return val


def redact_secrets(text: str, secret_values: Iterable[str] = ()) -> str:
    """Scrub exact secret values and common API token formats from logs/messages."""
    out = str(text or "")
    for sv in sorted({s for s in secret_values if s and len(s) >= 4}, key=len, reverse=True):
        out = out.replace(sv, "[REDACTED]")
    for rx in _TOKEN_REDACT_RES:
        out = rx.sub("[REDACTED_TOKEN]", out)
    return out


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(plaintext: bytes) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("DPAPI is Windows-only")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    blob_in = _DATA_BLOB(len(plaintext), in_buf)
    blob_out = _DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1
    ok = crypt32.CryptProtectData(ctypes.byref(blob_in), "TifaLAB-Secret", None, None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise OSError(f"CryptProtectData failed: err={ctypes.get_last_error()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        k32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("DPAPI is Windows-only")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    blob_in = _DATA_BLOB(len(ciphertext), in_buf)
    blob_out = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise OSError(f"CryptUnprotectData failed: err={ctypes.get_last_error()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        k32.LocalFree(blob_out.pbData)


class SecretsVault:
    """Per-namespace encrypted secrets store with scoped leases, TTL, rotation, and revocation."""

    def __init__(self, engine_root: Path, backend_override: Optional[str] = None) -> None:
        self.engine_root = Path(engine_root).resolve()
        self.vault_root = self.engine_root / "secrets_vault"
        self.vault_root.mkdir(parents=True, exist_ok=True)
        self.backend = self._detect_backend(backend_override)
        self._leases: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _detect_backend(override: Optional[str] = None) -> str:
        if override:
            return override
        if sys.platform == "win32":
            return "dpapi"
        if sys.platform == "darwin" and shutil.which("security"):
            return "macos-keychain"
        if sys.platform.startswith("linux") and shutil.which("secret-tool"):
            return "secret-service"
        return "aesgcm-local"

    def _ns_dir(self, ns_id: str) -> Path:
        ns = _validate_id(ns_id, "namespace_id")
        d = self.vault_root / ns
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _meta_path(self, ns_id: str) -> Path:
        return self._ns_dir(ns_id) / "index.json"

    def _load_meta(self, ns_id: str) -> Dict[str, Any]:
        p = self._meta_path(ns_id)
        if not p.is_file():
            return {"schema_version": "1.0", "namespace_id": ns_id, "secrets": {}}
        return json.loads(p.read_text(encoding="utf-8"))

    def _save_meta(self, ns_id: str, data: Dict[str, Any]) -> None:
        p = self._meta_path(ns_id)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, p)

    def _local_key_path(self, ns_id: str) -> Path:
        return self._ns_dir(ns_id) / ".vault.key"

    def _get_or_create_aes_key(self, ns_id: str) -> bytes:
        kp = self._local_key_path(ns_id)
        if kp.is_file():
            return kp.read_bytes()
        key = os.urandom(32)
        kp.write_bytes(key)
        try:
            os.chmod(kp, 0o600)
        except OSError:
            pass
        return key

    def _encrypt_blob(self, ns_id: str, secret_id: str, plaintext: bytes) -> Dict[str, str]:
        if self.backend == "dpapi" and sys.platform == "win32":
            ct = _dpapi_protect(plaintext)
            return {"backend": "dpapi", "blob": base64.b64encode(ct).decode("ascii")}
        if self.backend == "macos-keychain" and sys.platform == "darwin":
            svc = f"com.tifalab.vault.{ns_id}"
            proc = subprocess.run(
                ["security", "add-generic-password", "-U", "-s", svc, "-a", secret_id, "-w", base64.b64encode(plaintext).decode("ascii")],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode == 0:
                return {"backend": "macos-keychain", "service": svc, "account": secret_id}
        if self.backend == "secret-service" and sys.platform.startswith("linux"):
            proc = subprocess.run(
                ["secret-tool", "store", "--label", f"TifaLAB {ns_id}/{secret_id}", "tifalab_ns", ns_id, "tifalab_secret", secret_id],
                input=base64.b64encode(plaintext).decode("ascii"),
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode == 0:
                return {"backend": "secret-service", "ns": ns_id, "secret": secret_id}

        # Authenticated local AES-256-GCM fallback (mode 0600 key file)
        key = self._get_or_create_aes_key(ns_id)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext, f"{ns_id}:{secret_id}".encode("utf-8"))
        return {
            "backend": "aesgcm-local",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "blob": base64.b64encode(ct).decode("ascii"),
        }

    def _decrypt_blob(self, ns_id: str, secret_id: str, record: Dict[str, Any]) -> bytes:
        be = record.get("backend")
        if be == "dpapi":
            return _dpapi_unprotect(base64.b64decode(record["blob"]))
        if be == "macos-keychain":
            proc = subprocess.run(
                ["security", "find-generic-password", "-s", record["service"], "-a", record["account"], "-w"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Keychain read failed: {proc.stderr.strip()}")
            return base64.b64decode(proc.stdout.strip())
        if be == "secret-service":
            proc = subprocess.run(
                ["secret-tool", "lookup", "tifalab_ns", ns_id, "tifalab_secret", secret_id],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"SecretService lookup failed: {proc.stderr.strip()}")
            return base64.b64decode(proc.stdout.strip())
        key = self._get_or_create_aes_key(ns_id)
        nonce = base64.b64decode(record["nonce"])
        ct = base64.b64decode(record["blob"])
        return AESGCM(key).decrypt(nonce, ct, f"{ns_id}:{secret_id}".encode("utf-8"))

    def put_secret(
        self,
        ns_id: str,
        secret_id: str,
        value: str,
        allowed_containers: Optional[List[str]] = None,
        inject_as: Optional[str] = None,
        ttl_sec: int = 7200,
    ) -> Dict[str, Any]:
        ns = _validate_id(ns_id, "namespace_id")
        sid = _validate_id(secret_id, "secret_id")
        if not isinstance(value, str) or not value:
            raise ValueError("Secret value must be a non-empty string")
        scope = [_validate_id(c, "container_id") for c in (allowed_containers or [])]
        enc = self._encrypt_blob(ns, sid, value.encode("utf-8"))

        meta = self._load_meta(ns)
        meta["secrets"][sid] = {
            "id": sid,
            "inject_as": inject_as or sid.upper(),
            "allowed_containers": scope,
            "ttl_sec": max(60, int(ttl_sec)),
            "updated_at": _utc_now(),
            "enc": enc,
        }
        self._save_meta(ns, meta)
        return {
            "namespace_id": ns,
            "secret_id": sid,
            "backend": enc["backend"],
            "allowed_containers": scope,
            "ttl_sec": max(60, int(ttl_sec)),
        }

    def list_secrets(self, ns_id: str) -> List[Dict[str, Any]]:
        """List secret metadata ONLY (never returns plaintext values)."""
        meta = self._load_meta(ns_id)
        out: List[Dict[str, Any]] = []
        for sid, rec in sorted(meta.get("secrets", {}).items()):
            out.append({
                "id": sid,
                "inject_as": rec.get("inject_as", sid.upper()),
                "allowed_containers": list(rec.get("allowed_containers", [])),
                "ttl_sec": rec.get("ttl_sec", 7200),
                "backend": rec.get("enc", {}).get("backend", "unknown"),
                "updated_at": rec.get("updated_at", ""),
            })
        return out

    def issue_lease(
        self,
        ns_id: str,
        secret_id: str,
        container_id: str,
        ttl_sec: Optional[int] = None,
    ) -> Dict[str, Any]:
        ns = _validate_id(ns_id, "namespace_id")
        sid = _validate_id(secret_id, "secret_id")
        cid = _validate_id(container_id, "container_id")
        meta = self._load_meta(ns)
        rec = meta.get("secrets", {}).get(sid)
        if not rec:
            raise FileNotFoundError(f"Secret '{sid}' not found in namespace '{ns}'")
        allowed = rec.get("allowed_containers") or []
        if allowed and cid not in allowed:
            raise PermissionError(f"Container '{cid}' is not authorized to lease secret '{sid}' in '{ns}'")
        eff_ttl = max(1, min(int(ttl_sec or rec.get("ttl_sec", 3600)), int(rec.get("ttl_sec", 7200))))
        lease_id = f"lease-{secrets.token_hex(12)}"
        expires_at = time.time() + eff_ttl
        self._leases[lease_id] = {
            "lease_id": lease_id,
            "namespace_id": ns,
            "secret_id": sid,
            "container_id": cid,
            "inject_as": rec.get("inject_as", sid.upper()),
            "expires_at": expires_at,
            "revoked": False,
        }
        return dict(self._leases[lease_id])

    def read_leased_value(self, lease_id: str, container_id: str) -> str:
        lease = self._leases.get(lease_id)
        if not lease or lease.get("revoked"):
            raise PermissionError("Secret lease is invalid or revoked")
        if lease["container_id"] != container_id:
            raise PermissionError("Secret lease container mismatch")
        if time.time() > float(lease["expires_at"]):
            raise PermissionError("Secret lease expired")
        meta = self._load_meta(lease["namespace_id"])
        rec = meta.get("secrets", {}).get(lease["secret_id"])
        if not rec:
            raise PermissionError("Secret was deleted")
        return self._decrypt_blob(lease["namespace_id"], lease["secret_id"], rec["enc"]).decode("utf-8")

    def revoke_lease(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        if not lease:
            return False
        lease["revoked"] = True
        return True

    def revoke_secret(self, ns_id: str, secret_id: str) -> Dict[str, Any]:
        ns = _validate_id(ns_id, "namespace_id")
        sid = _validate_id(secret_id, "secret_id")
        meta = self._load_meta(ns)
        rec = meta.get("secrets", {}).pop(sid, None)
        self._save_meta(ns, meta)
        revoked_leases = 0
        for lease in self._leases.values():
            if lease["namespace_id"] == ns and lease["secret_id"] == sid and not lease["revoked"]:
                lease["revoked"] = True
                revoked_leases += 1
        if rec:
            be = rec.get("enc", {}).get("backend")
            if be == "macos-keychain" and sys.platform == "darwin":
                subprocess.run(["security", "delete-generic-password", "-s", rec["enc"]["service"], "-a", rec["enc"]["account"]], capture_output=True)
            elif be == "secret-service" and sys.platform.startswith("linux"):
                subprocess.run(["secret-tool", "clear", "tifalab_ns", ns, "tifalab_secret", sid], capture_output=True)
        return {"namespace_id": ns, "secret_id": sid, "deleted": rec is not None, "revoked_leases": revoked_leases}
