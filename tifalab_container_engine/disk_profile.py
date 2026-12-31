# -*- coding: utf-8 -*-
"""SSD vs HDD adaptive I/O profile detection for 8 GB laptop performance."""
from __future__ import annotations

import os
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict


@dataclass(frozen=True)
class DiskProfile:
    disk_class: str  # "ssd" | "hdd"
    stream_buffer_bytes: int
    max_concurrent_heavy_io: int
    wal_checkpoint_pages: int
    batch_wal_commits: bool
    prefer_ring_buffer: bool
    idle_backup_priority: str
    probe_ms: float
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _linux_rotational_flag(path: Path) -> str | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        dev = os.stat(path).st_dev
        for block in Path("/sys/block").iterdir():
            q = block / "queue" / "rotational"
            if not q.is_file():
                continue
            dev_file = block / "dev"
            if not dev_file.is_file():
                continue
            maj = int(dev_file.read_text().strip().split(":")[0])
            if os.major(dev) == maj:
                return "hdd" if q.read_text().strip() == "1" else "ssd"
    except Exception:
        return None
    return None


def _macos_ssd_hint() -> str | None:
    if sys.platform != "darwin":
        return None
    try:
        import subprocess

        proc = subprocess.run(["diskutil", "info", "/"], capture_output=True, text=True, timeout=4)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "Solid State:" in line:
                    return "ssd" if "Yes" in line else "hdd"
    except Exception:
        return None
    return None


def detect_disk_profile(target_dir: Path, force_mode: str = "auto") -> DiskProfile:
    """
    Determine SSD vs HDD tuning profile.
    Supports `force_mode` in {"auto", "ssd", "hdd"} for reproducible HDD testing.
    """
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    if force_mode == "hdd":
        return _hdd_profile(0.0, "forced:hdd")
    if force_mode == "ssd":
        return _ssd_profile(0.0, "forced:ssd")

    linux_hint = _linux_rotational_flag(target_dir)
    if linux_hint == "hdd":
        return _hdd_profile(0.0, "sysfs:rotational=1")
    if linux_hint == "ssd":
        return _ssd_profile(0.0, "sysfs:rotational=0")

    mac_hint = _macos_ssd_hint()
    if mac_hint == "hdd":
        return _hdd_profile(0.0, "diskutil:solid_state=no")
    if mac_hint == "ssd":
        return _ssd_profile(0.0, "diskutil:solid_state=yes")

    # Lightweight random small-write latency probe (16 x 4 KB fsync-free + 1 final fsync)
    start = time.perf_counter()
    try:
        with tempfile.NamedTemporaryFile(dir=target_dir, prefix=".tfl_probe_", delete=True) as tmp:
            payload = os.urandom(4096)
            for off in (0, 65536, 16384, 98304, 32768, 131072, 4096, 81920):
                tmp.seek(off)
                tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
    except OSError:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return _ssd_profile(elapsed_ms, "probe_fallback:ssd")

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    if elapsed_ms >= 35.0:
        return _hdd_profile(elapsed_ms, f"probe_latency={elapsed_ms:.1f}ms>=35ms")
    return _ssd_profile(elapsed_ms, f"probe_latency={elapsed_ms:.1f}ms<35ms")


def _ssd_profile(probe_ms: float, reason: str) -> DiskProfile:
    return DiskProfile(
        disk_class="ssd",
        stream_buffer_bytes=1024 * 1024,  # 1 MB
        max_concurrent_heavy_io=2,
        wal_checkpoint_pages=1000,
        batch_wal_commits=False,
        prefer_ring_buffer=False,
        idle_backup_priority="below_normal",
        probe_ms=round(probe_ms, 2),
        reason=reason,
    )


def _hdd_profile(probe_ms: float, reason: str) -> DiskProfile:
    return DiskProfile(
        disk_class="hdd",
        stream_buffer_bytes=8 * 1024 * 1024,  # 8 MB sequential chunks
        max_concurrent_heavy_io=1,
        wal_checkpoint_pages=4000,
        batch_wal_commits=True,
        prefer_ring_buffer=True,
        idle_backup_priority="background_idle",
        probe_ms=round(probe_ms, 2),
        reason=reason,
    )
