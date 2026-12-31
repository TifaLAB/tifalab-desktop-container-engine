# -*- coding: utf-8 -*-
"""Cryptographic trust layer: Ed25519 signing, SHA-256 bundle hashing, AES-256-GCM backup crypto."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic JSON encoding for signing & policy hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_bundle_dir(bundle_dir: Path) -> str:
    """
    Compute a deterministic SHA-256 digest of a .tflc bundle directory.
    Excludes the `signature` block inside `tifalab.json` and `__pycache__`/`.pyc`.
    """
    bundle_dir = Path(bundle_dir).resolve()
    entries = []
    for p in sorted(bundle_dir.rglob("*"), key=lambda x: x.relative_to(bundle_dir).as_posix()):
        if not p.is_file():
            continue
        rel = p.relative_to(bundle_dir).as_posix()
        if "__pycache__" in rel.split("/") or rel.endswith(".pyc"):
            continue
        if rel == "tifalab.json":
            raw = json.loads(p.read_text(encoding="utf-8"))
            raw.pop("signature", None)
            digest = sha256_bytes(canonical_json_bytes(raw))
        else:
            digest = sha256_file(p)
        entries.append(f"{rel}:{digest}")
    return sha256_bytes("\n".join(entries).encode("utf-8"))


def compute_policy_hash(manifest: Dict[str, Any]) -> str:
    """Hash security-critical policy fields to detect container flag/policy drift."""
    policy_slice = {
        "id": manifest.get("id"),
        "version": manifest.get("version"),
        "entrypoint": manifest.get("entrypoint"),
        "gui": manifest.get("gui"),
        "security": manifest.get("security"),
        "resources": manifest.get("resources"),
        "storage": manifest.get("storage"),
        "mcp": manifest.get("mcp"),
        "common_deps": manifest.get("common_deps", []),
    }
    return sha256_bytes(canonical_json_bytes(policy_slice))


def generate_ed25519_keypair(out_dir: Path, key_id: str = "tifalab-dev-1") -> Tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path = out_dir / f"{key_id}.priv.pem"
    pub_path = out_dir / f"{key_id}.pub.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path


def load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")
    return key


def sign_bundle_manifest(bundle_dir: Path, private_key_path: Path, key_id: str = "tifalab-dev-1") -> Dict[str, Any]:
    bundle_dir = Path(bundle_dir).resolve()
    mpath = bundle_dir / "tifalab.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    manifest.pop("signature", None)
    digest = hash_bundle_dir(bundle_dir)
    payload = canonical_json_bytes({"id": manifest["id"], "version": manifest["version"], "bundle_digest_sha256": digest})
    sig = load_private_key(private_key_path).sign(payload)
    manifest["signature"] = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "bundle_digest_sha256": digest,
        "value_b64": base64.b64encode(sig).decode("ascii"),
    }
    mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest["signature"]


def verify_bundle_signature(bundle_dir: Path, public_key_path: Path) -> Tuple[bool, str]:
    bundle_dir = Path(bundle_dir).resolve()
    mpath = bundle_dir / "tifalab.json"
    if not mpath.is_file():
        return False, "Missing tifalab.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    sig_block = manifest.get("signature")
    if not isinstance(sig_block, dict) or sig_block.get("algorithm") != "ed25519":
        return False, "Missing or unsupported ed25519 signature"
    expected_digest = hash_bundle_dir(bundle_dir)
    if sig_block.get("bundle_digest_sha256") != expected_digest:
        return False, f"Bundle digest mismatch (tampered!): expected={expected_digest[:12]} signed={str(sig_block.get('bundle_digest_sha256'))[:12]}"
    payload = canonical_json_bytes(
        {"id": manifest.get("id"), "version": manifest.get("version"), "bundle_digest_sha256": expected_digest}
    )
    try:
        raw_sig = base64.b64decode(sig_block["value_b64"])
        load_public_key(public_key_path).verify(raw_sig, payload)
    except (InvalidSignature, KeyError, ValueError) as exc:
        return False, f"Signature verification failed: {exc}"
    return True, expected_digest


def sign_token_payload(payload: Dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    body = base64.urlsafe_b64encode(canonical_json_bytes(payload)).decode("ascii").rstrip("=")
    sig = base64.urlsafe_b64encode(private_key.sign(body.encode("ascii"))).decode("ascii").rstrip("=")
    return f"{body}.{sig}"


def verify_token_payload(token: str, public_key: Ed25519PublicKey) -> Dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("Malformed signed token")
    body_b64, sig_b64 = parts
    padded_body = body_b64 + "=" * (-len(body_b64) % 4)
    padded_sig = sig_b64 + "=" * (-len(sig_b64) % 4)
    public_key.verify(base64.urlsafe_b64decode(padded_sig), body_b64.encode("ascii"))
    return json.loads(base64.urlsafe_b64decode(padded_body).decode("utf-8"))


def _derive_aes_key(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_aes256_gcm(plaintext: bytes, passphrase: str) -> bytes:
    """Format: MAGIC(8) + SALT(16) + NONCE(12) + CIPHERTEXT+TAG."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_aes_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext, b"TFLBAK1")
    return b"TFLBAK01" + salt + nonce + ct


def decrypt_aes256_gcm(blob: bytes, passphrase: str) -> bytes:
    if len(blob) < 8 + 16 + 12 + 16 or blob[:8] != b"TFLBAK01":
        raise ValueError("Invalid .tflbak archive header")
    salt = blob[8:24]
    nonce = blob[24:36]
    ct = blob[36:]
    key = _derive_aes_key(passphrase, salt)
    return AESGCM(key).decrypt(nonce, ct, b"TFLBAK1")
