# -*- coding: utf-8 -*-
"""
IO Broker: Tier A Content-Addressed Local-S3 Vault (cas-vault-v1) +
Single-Writer SQLite WAL Broker + Tier 1/2/3 Host Import/Export Gates.
"""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .crypto_trust import sha256_file
from .disk_profile import DiskProfile


TIER2_LARGE_FILE_THRESHOLD_BYTES = 200 * 1024 * 1024  # 200 MB
_VAULT_SEG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def validate_vault_key(prefix: str, logical_name: Optional[str] = None) -> str:
    """Reject traversal, backslashes, leading slashes, Windows ADS colons, and control chars."""
    if not isinstance(prefix, str) or not prefix:
        raise PermissionError("Empty Local-S3 prefix rejected")
    if prefix.startswith("/") or prefix.endswith("/") or "\\" in prefix or ":" in prefix or "\x00" in prefix:
        raise PermissionError(f"Unsafe characters in Local-S3 prefix: '{prefix}'")
    parts = prefix.split("/")
    for seg in parts:
        if not seg or seg in (".", "..") or not _VAULT_SEG_RE.match(seg) or len(seg) > 128:
            raise PermissionError(f"Invalid Local-S3 prefix segment: '{seg}'")
    if logical_name is not None:
        if not isinstance(logical_name, str) or not logical_name or len(logical_name) > 255:
            raise PermissionError("Invalid Local-S3 logical_name length")
        if "/" in logical_name or "\\" in logical_name or ":" in logical_name or "\x00" in logical_name:
            raise PermissionError(f"Unsafe characters in Local-S3 logical_name: '{logical_name}'")
        if logical_name in (".", "..") or not _VAULT_SEG_RE.match(logical_name):
            raise PermissionError(f"Invalid Local-S3 logical_name: '{logical_name}'")
    return "/".join(parts)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class IOBroker:
    """
    Exclusive owner of:
      1. Content-addressed Local-S3 Vault (`vault/objects/<xx>/<yy>/<sha256>`)
         with same-volume `.staging/` -> fsync -> atomic os.replace().
      2. Broker SQLite WAL metadata DB (`db/broker.sqlite`).
      3. Prefix ACL enforcement (app1 cannot read app2 private objects!).
      4. Host Import (Tier 1 staged copy / Tier 2 single-file RO cap) & Tier 3 streaming export.
    """

    def __init__(self, vault_dir: Path, db_dir: Path, disk_profile: Optional[DiskProfile] = None) -> None:
        self.vault_dir = Path(vault_dir).resolve()
        self.objects_dir = self.vault_dir / "objects"
        self.staging_dir = self.vault_dir / ".staging"
        self.db_dir = Path(db_dir).resolve()
        self.db_path = self.db_dir / "broker.sqlite"
        self.disk_profile = disk_profile
        self._write_lock = threading.RLock()
        self._busy_count = 0
        self._busy_wait_ms = 0.0
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS blobs (
                        sha256 TEXT PRIMARY KEY,
                        size_bytes INTEGER NOT NULL,
                        ref_count INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS objects (
                        prefix TEXT NOT NULL,
                        logical_name TEXT NOT NULL,
                        sha256 TEXT NOT NULL REFERENCES blobs(sha256),
                        size_bytes INTEGER NOT NULL,
                        owner_app TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (prefix, logical_name)
                    );
                    CREATE TABLE IF NOT EXISTS cap_imports (
                        cap_id TEXT PRIMARY KEY,
                        app_id TEXT NOT NULL,
                        host_path TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        active INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS io_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        op TEXT NOT NULL,
                        app_id TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        latency_ms REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS job_checkpoints (
                        job_id TEXT NOT NULL,
                        chunk_id TEXT NOT NULL,
                        output_sha256 TEXT NOT NULL,
                        committed_at TEXT NOT NULL,
                        PRIMARY KEY (job_id, chunk_id)
                    );
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def _object_path(self, digest: str) -> Path:
        return self.objects_dir / digest[:2] / digest[2:4] / digest

    def _buf_size(self) -> int:
        return self.disk_profile.stream_buffer_bytes if self.disk_profile else 1024 * 1024

    def _record_audit(self, conn: sqlite3.Connection, op: str, app_id: str, detail: str, latency_ms: float) -> None:
        conn.execute(
            "INSERT INTO io_audit (ts, op, app_id, detail, latency_ms) VALUES (?, ?, ?, ?, ?)",
            (_utc_now(), op, app_id, detail, round(latency_ms, 3)),
        )

    def put_file(self, src_path: Path, prefix: str, logical_name: str, owner_app: str) -> Dict[str, Any]:
        """
        Tier A atomic Local-S3 PUT:
          stream src -> same-volume .staging/<tmp> -> sha256 -> fsync -> atomic os.replace()
        Deduplicates identical blobs automatically.
        """
        t0 = time.perf_counter()
        src_path = Path(src_path).resolve()
        if not src_path.is_file():
            raise FileNotFoundError(src_path)
        prefix = validate_vault_key(prefix, logical_name)

        buf_sz = self._buf_size()
        tmp_path = self.staging_dir / f"put_{os.getpid()}_{time.time_ns()}.part"
        total_bytes = 0
        dedup_hit = False
        fsync_ms = 0.0
        rename_ms = 0.0

        import hashlib

        h = hashlib.sha256()
        with src_path.open("rb") as fin, tmp_path.open("wb") as fout:
            while True:
                chunk = fin.read(buf_sz)
                if not chunk:
                    break
                h.update(chunk)
                fout.write(chunk)
                total_bytes += len(chunk)
            t_fs = time.perf_counter()
            fout.flush()
            os.fsync(fout.fileno())
            fsync_ms = (time.perf_counter() - t_fs) * 1000.0

        digest = h.hexdigest()
        dest = self._object_path(digest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        cross_volume = os.stat(tmp_path).st_dev != os.stat(dest.parent).st_dev

        if dest.is_file():
            dedup_hit = True
            tmp_path.unlink(missing_ok=True)
        else:
            t_rn = time.perf_counter()
            os.replace(tmp_path, dest)
            rename_ms = (time.perf_counter() - t_rn) * 1000.0

        with self._write_lock:
            conn = self._connect()
            try:
                now = _utc_now()
                conn.execute(
                    "INSERT OR IGNORE INTO blobs (sha256, size_bytes, ref_count, created_at) VALUES (?, ?, 0, ?)",
                    (digest, total_bytes, now),
                )
                prev = conn.execute(
                    "SELECT sha256 FROM objects WHERE prefix = ? AND logical_name = ?",
                    (prefix, logical_name),
                ).fetchone()
                if prev is not None and prev["sha256"] != digest:
                    conn.execute("UPDATE blobs SET ref_count = MAX(0, ref_count - 1) WHERE sha256 = ?", (prev["sha256"],))
                if prev is None or prev["sha256"] != digest:
                    conn.execute("UPDATE blobs SET ref_count = ref_count + 1 WHERE sha256 = ?", (digest,))
                conn.execute(
                    """
                    INSERT INTO objects (prefix, logical_name, sha256, size_bytes, owner_app, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(prefix, logical_name) DO UPDATE SET
                        sha256=excluded.sha256, size_bytes=excluded.size_bytes, owner_app=excluded.owner_app, created_at=excluded.created_at
                    """,
                    (prefix, logical_name, digest, total_bytes, owner_app, now),
                )
                wall_ms = (time.perf_counter() - t0) * 1000.0
                self._record_audit(conn, "put", owner_app, f"{prefix}/{logical_name} ({digest[:12]})", wall_ms)
                conn.commit()
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    self._busy_count += 1
                raise
            finally:
                conn.close()

        return {
            "prefix": prefix,
            "logical_name": logical_name,
            "sha256": digest,
            "size_bytes": total_bytes,
            "dedup_hit": dedup_hit,
            "cross_volume_copy": cross_volume,
            "fsync_ms": round(fsync_ms, 3),
            "rename_ms": round(rename_ms, 3),
            "wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    def get_object_path(self, prefix: str, logical_name: str, requesting_app: str, allowed_prefix: str) -> Path:
        """Enforce prefix ACL so app1 cannot read app2 private blobs."""
        prefix = validate_vault_key(prefix, logical_name)
        allowed = validate_vault_key(allowed_prefix)
        if not (prefix == allowed or prefix.startswith(allowed + "/")):
            raise PermissionError(f"ACL denied: app '{requesting_app}' may only access prefix '{allowed}', not '{prefix}'")
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT sha256 FROM objects WHERE prefix = ? AND logical_name = ?",
                (prefix, logical_name),
            ).fetchone()
            if row is None:
                raise FileNotFoundError(f"Object not found: {prefix}/{logical_name}")
            p = self._object_path(row["sha256"])
            if not p.is_file():
                raise FileNotFoundError(f"Blob missing on disk: {row['sha256']}")
            return p
        finally:
            conn.close()

    def import_host_file(
        self,
        host_path: Path,
        app_id: str,
        allowed_prefix: str,
        logical_name: Optional[str] = None,
        large_threshold_bytes: int = TIER2_LARGE_FILE_THRESHOLD_BYTES,
    ) -> Dict[str, Any]:
        """
        Smart Host Import Gate (user-approved single file only):
          - <= threshold: Tier 1 staged copy into Local-S3 Vault
          - > threshold : Tier 2 single-file RO capability lease (zero-copy!)
        """
        host_path = Path(host_path).resolve()
        if not host_path.is_file():
            raise FileNotFoundError(host_path)
        size = host_path.stat().st_size
        safe_allowed = validate_vault_key(allowed_prefix)
        name = logical_name or host_path.name
        if size <= large_threshold_bytes:
            res = self.put_file(host_path, f"{safe_allowed}/imports", name, app_id)
            return {"tier": "tier1-staged-copy", "sha256": res["sha256"], "size_bytes": size, "dedup_hit": res["dedup_hit"], "logical_name": name, "prefix": res["prefix"]}

        cap_id = f"cap_{os.urandom(8).hex()}"
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO cap_imports (cap_id, app_id, host_path, mode, size_bytes, active, created_at) VALUES (?, ?, ?, 'ro', ?, 1, ?)",
                    (cap_id, app_id, str(host_path), size, _utc_now()),
                )
                self._record_audit(conn, "import_cap_ro", app_id, f"{cap_id} ({size} B)", 0.1)
                conn.commit()
            finally:
                conn.close()
        return {"tier": "tier2-capability-ro", "cap_id": cap_id, "mode": "ro", "size_bytes": size, "host_path": str(host_path)}

    def revoke_import_cap(self, cap_id: str) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE cap_imports SET active = 0 WHERE cap_id = ?", (cap_id,))
                conn.commit()
            finally:
                conn.close()

    def export_to_host(self, prefix: str, logical_name: str, dest_path: Path, requesting_app: str, allowed_prefix: str) -> Dict[str, Any]:
        """
        Tier 3 zero-RAM-buffer streaming Export Gate:
          stream from Vault -> dest.part -> sha256 verify -> atomic os.replace()
        """
        t0 = time.perf_counter()
        blob_path = self.get_object_path(prefix, logical_name, requesting_app, allowed_prefix)
        expected_sha = blob_path.name
        dest_path = Path(dest_path).resolve()
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = dest_path.with_name(dest_path.name + ".part")
        buf_sz = self._buf_size()

        import hashlib

        h = hashlib.sha256()
        total = 0
        with blob_path.open("rb") as fin, part_path.open("wb") as fout:
            while True:
                chunk = fin.read(buf_sz)
                if not chunk:
                    break
                h.update(chunk)
                fout.write(chunk)
                total += len(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        if h.hexdigest() != expected_sha:
            part_path.unlink(missing_ok=True)
            raise RuntimeError("Export checksum verification failed; .part discarded")
        os.replace(part_path, dest_path)
        wall_ms = (time.perf_counter() - t0) * 1000.0
        with self._write_lock:
            conn = self._connect()
            try:
                self._record_audit(conn, "export", requesting_app, f"{prefix}/{logical_name} -> {dest_path.name}", wall_ms)
                conn.commit()
            finally:
                conn.close()
        return {"exported_to": str(dest_path), "sha256": expected_sha, "size_bytes": total, "wall_ms": round(wall_ms, 3)}

    def record_checkpoint(self, job_id: str, chunk_id: str, output_sha256: str) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO job_checkpoints (job_id, chunk_id, output_sha256, committed_at) VALUES (?, ?, ?, ?)",
                    (job_id, chunk_id, output_sha256, _utc_now()),
                )
                conn.commit()
            finally:
                conn.close()

    def get_checkpoints(self, job_id: str) -> List[str]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT chunk_id FROM job_checkpoints WHERE job_id = ? ORDER BY chunk_id", (job_id,)).fetchall()
            return [r["chunk_id"] for r in rows]
        finally:
            conn.close()

    def checkpoint_wal(self) -> Tuple[int, int, float]:
        t0 = time.perf_counter()
        with self._write_lock:
            conn = self._connect()
            try:
                row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                busy, log_frames, ckpt_frames = int(row[0]), int(row[1]), int(row[2])
            finally:
                conn.close()
        return log_frames, ckpt_frames, round((time.perf_counter() - t0) * 1000.0, 3)

    def stats(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            blobs = conn.execute("SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes),0) AS bytes FROM blobs").fetchone()
            objs = conn.execute("SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes),0) AS logical FROM objects").fetchone()
            logical = int(objs["logical"])
            physical = int(blobs["bytes"])
            return {
                "blob_count": int(blobs["cnt"]),
                "object_count": int(objs["cnt"]),
                "physical_bytes": physical,
                "logical_bytes": logical,
                "dedup_saved_bytes": max(0, logical - physical),
                "sqlite_busy_count": self._busy_count,
                "db_bytes": self.db_path.stat().st_size if self.db_path.is_file() else 0,
                "staging_residual_bytes": sum(p.stat().st_size for p in self.staging_dir.rglob("*") if p.is_file()),
            }
        finally:
            conn.close()

    def list_objects(self) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT prefix, logical_name, sha256, size_bytes, owner_app, created_at FROM objects ORDER BY prefix, logical_name").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()
