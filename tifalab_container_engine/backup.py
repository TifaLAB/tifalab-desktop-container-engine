# -*- coding: utf-8 -*-
"""Encrypted .tflbak backup & verified restore using sqlite3 online backup() + AES-256-GCM."""
from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict

from .crypto_trust import decrypt_aes256_gcm, encrypt_aes256_gcm, sha256_file
from .io_broker import IOBroker


MAX_BACKUP_MEMBERS = 50_000
MAX_BACKUP_EXTRACTED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB default anti-zip-bomb ceiling


def create_encrypted_backup(broker: IOBroker, out_path: Path, passphrase: str) -> Dict[str, Any]:
    """
    Create a consistent encrypted .tflbak archive:
      1. Hot SQLite backup via Connection.backup() (safe during active WAL!)
      2. Pack DB snapshot + Vault blobs + sha256 manifest into zip
      3. Encrypt with AES-256-GCM (Scrypt KDF)
    """
    out_path = Path(out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    manifest: Dict[str, Any] = {"schema": "tflbak.v1", "blobs": {}}

    with tempfile.TemporaryDirectory(prefix="tflbak_") as td:
        snap_db = Path(td) / "broker.sqlite"
        src = sqlite3.connect(str(broker.db_path), timeout=5.0)
        dst = sqlite3.connect(str(snap_db))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        manifest["db_sha256"] = sha256_file(snap_db)
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(snap_db, arcname="db/broker.sqlite")
            for p in sorted(broker.objects_dir.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(broker.objects_dir).as_posix()
                manifest["blobs"][rel] = sha256_file(p)
                zf.write(p, arcname=f"objects/{rel}")
            zf.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))

    enc = encrypt_aes256_gcm(buf.getvalue(), passphrase)
    part = out_path.with_name(out_path.name + ".part")
    part.write_bytes(enc)
    os.replace(part, out_path)
    return {"backup_path": str(out_path), "encrypted_bytes": len(enc), "blob_count": len(manifest["blobs"])}


def restore_encrypted_backup(
    backup_path: Path,
    target_vault_dir: Path,
    target_db_dir: Path,
    passphrase: str,
    max_members: int = MAX_BACKUP_MEMBERS,
    max_extracted_bytes: int = MAX_BACKUP_EXTRACTED_BYTES,
) -> Dict[str, Any]:
    """Decrypt .tflbak into staging with anti-zip-bomb limits, run integrity_check + sha256 verify, then restore."""
    raw = Path(backup_path).read_bytes()
    plaintext = decrypt_aes256_gcm(raw, passphrase)

    target_vault_dir = Path(target_vault_dir).resolve()
    target_db_dir = Path(target_db_dir).resolve()
    with tempfile.TemporaryDirectory(prefix="tflrestore_") as td:
        stage = Path(td).resolve()
        extracted_total = 0
        with zipfile.ZipFile(io.BytesIO(plaintext), mode="r") as zf:
            infos = zf.infolist()
            if len(infos) > max_members:
                raise PermissionError(f"Backup archive exceeds max member count ({len(infos)} > {max_members})")
            for info in infos:
                member = info.filename
                if member.startswith("/") or "\\" in member or ":" in member or ".." in Path(member).parts:
                    raise PermissionError(f"Unsafe archive entry blocked: {member}")
                # Block symlinks packed inside zip metadata
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise PermissionError(f"Symlink entry blocked in backup archive: {member}")
                if info.is_dir():
                    continue
                dest_entry = (stage / member).resolve()
                try:
                    dest_entry.relative_to(stage)
                except ValueError as exc:
                    raise PermissionError(f"Archive path escape blocked: {member}") from exc
                dest_entry.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as zin, dest_entry.open("wb") as zout:
                    while True:
                        chunk = zin.read(1024 * 1024)
                        if not chunk:
                            break
                        extracted_total += len(chunk)
                        if extracted_total > max_extracted_bytes:
                            raise PermissionError(f"Backup archive exceeds max extracted size ({max_extracted_bytes} B)")
                        zout.write(chunk)

        manifest = json.loads((stage / "manifest.json").read_text(encoding="utf-8"))
        staged_db = stage / "db" / "broker.sqlite"
        if sha256_file(staged_db) != manifest["db_sha256"]:
            raise RuntimeError("Backup DB checksum mismatch!")

        conn = sqlite3.connect(str(staged_db))
        try:
            chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if chk != "ok":
                raise RuntimeError(f"SQLite integrity_check failed: {chk}")
        finally:
            conn.close()

        for rel, expected_sha in manifest["blobs"].items():
            bp = stage / "objects" / rel
            if not bp.is_file() or sha256_file(bp) != expected_sha:
                raise RuntimeError(f"Backup blob checksum mismatch: {rel}")

        # Swap safely into target dirs
        (target_vault_dir / "objects").mkdir(parents=True, exist_ok=True)
        (target_vault_dir / ".staging").mkdir(parents=True, exist_ok=True)
        target_db_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(staged_db, target_db_dir / "broker.sqlite")
        # Remove stale WAL/SHM from any previous DB before starting clean
        for ext in ("-wal", "-shm"):
            stale = target_db_dir / f"broker.sqlite{ext}"
            stale.unlink(missing_ok=True)
        for rel in manifest["blobs"]:
            dest = target_vault_dir / "objects" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(stage / "objects" / rel, dest)

    return {"restored_blobs": len(manifest["blobs"]), "integrity_check": "ok"}
