# -*- coding: utf-8 -*-
"""
TifaLAB Container Engine Core Orchestrator (Step 1 Prototype):
  - reconcile(): K8s-style desired-state check (missing / digest drift / policy drift)
  - start_app() / stop_app(): Ed25519 verify + optional license check + Job Object spawn
    + /api/health & /api/contract handshake + MCP Mesh registration + S0-S9 telemetry JSONL!
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil

from .adapter import RunningProcess, allocate_ephemeral_loopback_port, spawn_native_isolated
from .crypto_trust import compute_policy_hash, verify_bundle_signature
from .disk_profile import DiskProfile, detect_disk_profile
from .host_shell import wait_for_health_and_contract
from .io_broker import IOBroker
from .licensing import verify_license_for_app
from .mcp_mesh import MCPMeshRouter
from .scheduler import ResourceGovernor
from .schemas import assert_valid_tifalab_manifest, load_json_file
from .store import EngineStore


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TifaLabEngine:
    def __init__(self, root_dir: Path, force_disk_mode: str = "auto", ram_budget_mb: float = 6500.0) -> None:
        self.store = EngineStore(root_dir)
        self.store.init_layout()
        self.disk_profile: DiskProfile = detect_disk_profile(self.store.vault_dir, force_mode=force_disk_mode)
        self.broker = IOBroker(self.store.vault_dir, self.store.db_dir, disk_profile=self.disk_profile)
        self.governor = ResourceGovernor(total_budget_mb=ram_budget_mb, disk_profile=self.disk_profile)
        self.telemetry_path = self.store.logs_dir / "step_telemetry.jsonl"
        self.running: Dict[str, RunningProcess] = {}
        self.ui_shells: Dict[str, List[subprocess.Popen[Any]]] = {}
        self._cpu_count = float(os.cpu_count() or 1)
        self.mcp_mesh: Optional[MCPMeshRouter] = None
        self._proc_cache: Dict[int, psutil.Process] = {}
        self._engine_proc = psutil.Process(os.getpid())
        self._engine_proc.cpu_percent(interval=None)
        self.public_key_path: Optional[Path] = None
        self.private_key_path: Optional[Path] = None

    def sample_process_tree(self, pid: int) -> Dict[str, Any]:
        """Cached psutil tree sampler so cpu_pct reports real deltas (not 0.0 on first call)."""
        try:
            root = self._proc_cache.get(pid)
            if root is None or not root.is_running():
                root = psutil.Process(pid)
                root.cpu_percent(interval=None)
                self._proc_cache[pid] = root
            procs = [root] + root.children(recursive=True)
            uss = 0
            rss = 0
            cpu = 0.0
            threads = 0
            sockets = 0
            names: List[str] = []
            for p in procs:
                try:
                    cached = self._proc_cache.get(p.pid)
                    if cached is None:
                        p.cpu_percent(interval=None)
                        self._proc_cache[p.pid] = p
                        cached = p
                    mi = cached.memory_full_info()
                    uss += getattr(mi, "uss", mi.rss)
                    rss += mi.rss
                    cpu += cached.cpu_percent(interval=None)
                    threads += cached.num_threads()
                    if hasattr(cached, "net_connections"):
                        sockets += len(cached.net_connections(kind="inet"))
                    names.append(cached.name())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    self._proc_cache.pop(p.pid, None)
            return {
                "proc_count": len(procs),
                "names": sorted(set(names)),
                "uss_mb": round(uss / (1024 * 1024), 2),
                "rss_mb": round(rss / (1024 * 1024), 2),
                "cpu_pct": round(cpu / self._cpu_count, 2),
                "threads": threads,
                "inet_sockets": sockets,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            self._proc_cache.pop(pid, None)
            return {"proc_count": 0, "names": [], "uss_mb": 0.0, "rss_mb": 0.0, "cpu_pct": 0.0, "threads": 0, "inet_sockets": 0}

    def engine_self_stats(self) -> Dict[str, Any]:
        mi = self._engine_proc.memory_full_info()
        return {
            "pid": self._engine_proc.pid,
            "uss_mb": round(getattr(mi, "uss", mi.rss) / (1024 * 1024), 2),
            "rss_mb": round(mi.rss / (1024 * 1024), 2),
            "cpu_pct": round(self._engine_proc.cpu_percent(interval=None) / self._cpu_count, 2),
        }

    def register_ui_shell(self, app_id: str, proc: subprocess.Popen[Any]) -> None:
        alive = [p for p in self.ui_shells.get(app_id, []) if p.poll() is None]
        alive.append(proc)
        self.ui_shells[app_id] = alive

    def count_open_ui_shells(self, app_id: str) -> int:
        alive = [p for p in self.ui_shells.get(app_id, []) if p.poll() is None]
        if alive:
            self.ui_shells[app_id] = alive
        else:
            self.ui_shells.pop(app_id, None)
        return len(alive)

    def close_ui_shells(self, app_id: str, timeout_sec: float = 3.0) -> int:
        procs = self.ui_shells.pop(app_id, [])
        closed = 0
        for p in procs:
            if p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=timeout_sec)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=1.5)
                except OSError:
                    pass
                closed += 1
        return closed

    def attach_trust_key(self, public_key_path: Path) -> None:
        self.public_key_path = Path(public_key_path)
        self.mcp_mesh = MCPMeshRouter(self.store.logs_dir / "mcp_audit.jsonl", self.public_key_path)

    def _emit_step(self, app_id: str, step: str, start_ts: float, pid: Optional[int] = None, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ram_info = {"uss_mb": 0.0, "rss_mb": 0.0, "cpu_pct": 0.0, "sockets": 0}
        if pid:
            try:
                p = psutil.Process(pid)
                mi = p.memory_full_info()
                ram_info = {
                    "uss_mb": round(getattr(mi, "uss", mi.rss) / (1024 * 1024), 2),
                    "rss_mb": round(mi.rss / (1024 * 1024), 2),
                    "cpu_pct": round(p.cpu_percent(interval=0.0), 2),
                    "sockets": len(p.net_connections(kind="inet")) if hasattr(p, "net_connections") else 0,
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        rec = {
            "schema": "tifalab.step_telemetry.v1",
            "ts": _utc_now(),
            "app_id": app_id,
            "step": step,
            "wall_ms": round((time.perf_counter() - start_ts) * 1000.0, 2),
            "disk_class": self.disk_profile.disk_class,
            "process": ram_info,
            "vault": self.broker.stats(),
            "extra": extra or {},
        }
        with self.telemetry_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        return rec

    def reconcile(self, public_key_path: Path) -> List[Dict[str, Any]]:
        """K8s-style reconciliation check comparing desired-state.json against installed bundles."""
        state = self.store.load_desired_state()
        results: List[Dict[str, Any]] = []
        for desired in state.get("apps", []):
            app_id = desired["id"]
            ver = desired["version"]
            bpath = self.store.get_bundle_path(app_id, ver)
            if not bpath.is_dir():
                results.append({"app_id": app_id, "version": ver, "status": "missing", "action": "repair_required"})
                continue
            ok, digest_or_err = verify_bundle_signature(bpath, public_key_path)
            if not ok:
                results.append({"app_id": app_id, "version": ver, "status": "tampered", "detail": digest_or_err, "action": "quarantine_and_repair"})
                continue
            if digest_or_err != desired["digest_sha256"]:
                results.append({"app_id": app_id, "version": ver, "status": "digest_drift", "action": "restore_signed_digest"})
                continue
            manifest = load_json_file(bpath / "tifalab.json")
            ph = compute_policy_hash(manifest)
            if ph != desired["policy_hash"]:
                results.append({"app_id": app_id, "version": ver, "status": "policy_drift", "action": "recreate_with_strict_policy"})
                continue
            abi_ok, abi_errs = self.store.check_common_deps(manifest)
            if not abi_ok:
                results.append({"app_id": app_id, "version": ver, "status": "abi_mismatch", "detail": abi_errs, "action": "sync_common"})
                continue
            is_running = app_id in self.running and self.running[app_id].is_alive()
            results.append({"app_id": app_id, "version": ver, "status": "healthy", "running": is_running, "action": "none"})
        return results

    def start_app(
        self,
        app_id: str,
        public_key_path: Path,
        license_token: Optional[str] = None,
        isolation_mode: Optional[str] = None,
        enable_hw_broker: Optional[bool] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        self.attach_trust_key(public_key_path)
        state = self.store.load_desired_state()
        desired = next((a for a in state["apps"] if a["id"] == app_id), None)
        if not desired:
            raise FileNotFoundError(f"App '{app_id}' is not installed in desired-state.json")

        bpath = self.store.get_bundle_path(app_id, desired["version"])
        ok, digest_or_err = verify_bundle_signature(bpath, public_key_path)
        if not ok:
            raise PermissionError(f"Refusing to start tampered app '{app_id}': {digest_or_err}")
        manifest = load_json_file(bpath / "tifalab.json")
        assert_valid_tifalab_manifest(manifest)

        if compute_policy_hash(manifest) != desired["policy_hash"]:
            raise PermissionError(f"Refusing to start '{app_id}': policy drift detected!")

        if manifest.get("license", {}).get("required"):
            if not license_token:
                raise PermissionError(f"App '{app_id}' requires a valid offline license token")
            lok, lmsg, _ = verify_license_for_app(
                license_token,
                public_key_path,
                app_id,
                watermark_path=self.store.keys_dir / "license.watermark.json",
            )
            if not lok:
                raise PermissionError(f"License denied: {lmsg}")

        port = allocate_ephemeral_loopback_port()
        token = secrets.token_hex(32)
        scratch = self.store.scratch_dir / f"{app_id}_{int(time.time_ns())}"
        extra_env: Dict[str, str] = {}
        lock_path = self.store.common_dir / "manifest.lock.json"
        if lock_path.is_file():
            lock_libs = json.loads(lock_path.read_text(encoding="utf-8")).get("libs", {})
            for dep in manifest.get("common_deps") or []:
                if dep.get("lib") == "ffmpeg":
                    key = f"{dep['abi']}/{dep['lib']}=={dep['version']}"
                    if key in lock_libs:
                        extra_env["TIFALAB_FFMPEG_PATH"] = str(self.store.common_dir / lock_libs[key]["file"])

        # Optional per-container Hardware & Permission Approval Broker IPC server
        broker_srv = None
        use_broker = bool(enable_hw_broker) if enable_hw_broker is not None else bool(manifest.get("hardware_broker", {}).get("enabled", False))
        if use_broker:
            from .hw_broker import BrokerIPCServer, HardwareBrokerEngine, generate_virtual_hw_profile

            bdir = self.store.root / "hw_broker" / app_id
            bdir.mkdir(parents=True, exist_ok=True)
            hw_prof_path = bdir / "virtual_hw_profile.json"
            if not hw_prof_path.is_file():
                seed_secret = secrets.token_hex(16)
                hw_prof_path.write_text(json.dumps(generate_virtual_hw_profile(app_id, seed_secret), indent=2), encoding="utf-8")
            hw_eng = HardwareBrokerEngine(
                app_id=app_id,
                policy_path=bdir / "policy.json",
                hw_profile_path=hw_prof_path,
                audit_log_path=self.store.logs_dir / f"{app_id}.hw_audit.jsonl",
            )
            broker_srv = BrokerIPCServer(hw_eng)
            broker_srv.start()
            extra_env["TIFALAB_BROKER_URL"] = broker_srv.base_url
            extra_env["TIFALAB_BROKER_TOKEN"] = broker_srv.token
            extra_env["TIFALAB_VIRTUAL_HW_PROFILE"] = str(hw_prof_path)

        try:
            rp = spawn_native_isolated(
                manifest,
                bpath,
                scratch,
                port,
                token,
                extra_env=extra_env,
                log_dir=self.store.logs_dir,
                isolation_mode=isolation_mode,
            )
        except Exception:
            if broker_srv is not None:
                broker_srv.stop()
            raise
        self.running[app_id] = rp
        if broker_srv is not None:
            if not hasattr(self, "_hw_brokers"):
                self._hw_brokers: Dict[str, Any] = {}
            self._hw_brokers[app_id] = broker_srv
        self._emit_step(app_id, "S1_SHELL_BOOT", t0, rp.pid, {
            "port": port,
            "integrity_sid": rp.integrity_sid,
            "isolation_backend": rp.isolation_backend,
            "hw_broker_enabled": broker_srv is not None,
        })

        t_conn = time.perf_counter()
        expected_cv = manifest["gui"].get("ui_contract_version", "1.0")
        healthy, info = wait_for_health_and_contract(rp.url, token, expected_contract=expected_cv, timeout_sec=10.0)
        if not healthy:
            exit_rc = rp.proc.poll() if rp.proc is not None else None
            backend = rp.isolation_backend
            err_tail = ""
            stderr_log = self.store.logs_dir / f"{app_id}.stderr.log"
            if stderr_log.is_file():
                try:
                    err_tail = stderr_log.read_text(encoding="utf-8", errors="replace").strip()[-1500:]
                except OSError:
                    pass
            rp.stop()
            self.running.pop(app_id, None)
            if broker_srv is not None:
                broker_srv.stop()
                self._hw_brokers.pop(app_id, None)
            extra = f" | backend={backend} rc={exit_rc}"
            if err_tail:
                extra += f" stderr={err_tail}"
            raise RuntimeError(f"App '{app_id}' failed health/contract handshake: {info}{extra}")

        assert self.mcp_mesh is not None
        self.mcp_mesh.register_app(manifest, rp.url, token)
        self._emit_step(app_id, "S2_BROKER_CONNECT", t_conn, rp.pid, {"contract": info})
        return {
            "app_id": app_id,
            "version": desired["version"],
            "pid": rp.pid,
            "url": rp.url,
            "token": token,
            "contract": info,
            "integrity_sid": rp.integrity_sid,
            "isolation_backend": rp.isolation_backend,
            "hw_broker_url": broker_srv.base_url if broker_srv is not None else "",
        }

    def stop_app(self, app_id: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        closed_shells = self.close_ui_shells(app_id)
        if hasattr(self, "_hw_brokers"):
            bsrv = self._hw_brokers.pop(app_id, None)
            if bsrv is not None:
                bsrv.stop()
        rp = self.running.pop(app_id, None)
        if rp is None:
            return {"app_id": app_id, "status": "not_running", "closed_ui_shells": closed_shells}
        state = self.store.load_desired_state()
        desired = next((a for a in state["apps"] if a["id"] == app_id), None)
        if desired and self.mcp_mesh is not None:
            bpath = self.store.get_bundle_path(app_id, desired["version"])
            if (bpath / "tifalab.json").is_file():
                ns = load_json_file(bpath / "tifalab.json")["mcp"]["namespace"]
                self.mcp_mesh.unregister_app(ns)
        rp.stop()
        # S8 scratch purge
        residual = 0
        if rp.scratch_dir.exists():
            shutil.rmtree(rp.scratch_dir, ignore_errors=True)
            residual = sum(p.stat().st_size for p in rp.scratch_dir.rglob("*") if p.is_file()) if rp.scratch_dir.exists() else 0
        log_f, ckpt_f, ckpt_ms = self.broker.checkpoint_wal()
        rec = self._emit_step(app_id, "S9_SHUTDOWN", t0, None, {"scratch_residual_bytes": residual, "wal_ckpt_frames": ckpt_f, "wal_ckpt_ms": ckpt_ms, "closed_ui_shells": closed_shells})
        return {"app_id": app_id, "status": "stopped", "closed_ui_shells": closed_shells, "scratch_residual_bytes": residual, "wal_ckpt_ms": ckpt_ms, "telemetry": rec["step"]}

    def ps(self) -> List[Dict[str, Any]]:
        out = []
        for app_id, rp in list(self.running.items()):
            alive = rp.is_alive()
            uss_mb = 0.0
            if alive:
                try:
                    mi = psutil.Process(rp.pid).memory_full_info()
                    uss_mb = round(getattr(mi, "uss", mi.rss) / (1024 * 1024), 2)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            out.append({"app_id": app_id, "pid": rp.pid, "url": rp.url, "alive": alive, "uss_mb": uss_mb})
        return out
