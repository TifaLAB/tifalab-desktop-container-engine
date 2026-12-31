# -*- coding: utf-8 -*-
"""8 GB RAM-weighted 1-slot job scheduler + CPU headroom (cores - 2) + HDD IO serializer."""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from typing import Any, Dict, Iterator

import psutil

from .disk_profile import DiskProfile


def recommended_worker_threads() -> int:
    """Keep 1-2 physical cores free so GUI/OS never hitch during heavy jobs."""
    cores = os.cpu_count() or 2
    return max(1, cores - 2) if cores >= 4 else max(1, cores - 1)


class ResourceGovernor:
    """Enforces RAM budget headroom and single-slot serialization for heavy workers."""

    def __init__(self, total_budget_mb: float = 6500.0, disk_profile: DiskProfile | None = None) -> None:
        self.total_budget_mb = float(total_budget_mb)
        self.disk_profile = disk_profile
        self._lock = threading.Lock()
        self._active_weight = 0.0
        self._active_ram_mb = 0.0
        self._active_jobs: Dict[str, Dict[str, Any]] = {}

    def host_ram_snapshot(self) -> Dict[str, float]:
        vm = psutil.virtual_memory()
        return {
            "host_total_mb": round(vm.total / (1024 * 1024), 1),
            "host_used_mb": round((vm.total - vm.available) / (1024 * 1024), 1),
            "host_available_mb": round(vm.available / (1024 * 1024), 1),
        }

    def can_admit(self, slot_weight: float, ram_mb: float) -> tuple[bool, str]:
        with self._lock:
            if self.disk_profile and self.disk_profile.disk_class == "hdd" and self._active_jobs:
                return False, "HDD profile strictly serializes heavy jobs (1 active max)"
            if self._active_weight + slot_weight > 1.0001:
                return False, f"Slot budget full ({self._active_weight:.2f} + {slot_weight:.2f} > 1.0)"
            if self._active_ram_mb + ram_mb > self.total_budget_mb:
                return False, f"RAM budget exceeded ({self._active_ram_mb + ram_mb:.0f} > {self.total_budget_mb:.0f} MB)"
            return True, "ok"

    @contextmanager
    def acquire_lease(self, job_id: str, slot_weight: float, ram_mb: float) -> Iterator[Dict[str, Any]]:
        ok, reason = self.can_admit(slot_weight, ram_mb)
        if not ok:
            raise RuntimeError(f"Job '{job_id}' queued/rejected by ResourceGovernor: {reason}")
        with self._lock:
            self._active_weight += slot_weight
            self._active_ram_mb += ram_mb
            lease = {
                "job_id": job_id,
                "slot_weight": slot_weight,
                "ram_mb": ram_mb,
                "recommended_threads": recommended_worker_threads(),
            }
            self._active_jobs[job_id] = lease
        try:
            yield lease
        finally:
            with self._lock:
                self._active_weight = max(0.0, self._active_weight - slot_weight)
                self._active_ram_mb = max(0.0, self._active_ram_mb - ram_mb)
                self._active_jobs.pop(job_id, None)

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "active_weight": round(self._active_weight, 2),
                "active_ram_mb": round(self._active_ram_mb, 1),
                "active_jobs": list(self._active_jobs.values()),
                "recommended_threads": recommended_worker_threads(),
                **self.host_ram_snapshot(),
            }
