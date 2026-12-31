# -*- coding: utf-8 -*-
"""
Platform Execution Adapters:
  1. WindowsNative8GBAdapter: real Windows Job Object (kill-on-close + memory limit)
     + isolated env + ephemeral 127.0.0.1 port + bearer token + clean tree kill.
  2. LinuxCrunSpecBuilder: emits hardened rootless OCI config.json (userns, RO rootfs,
     CAP_DROP=ALL, no_new_privileges, seccomp, cgroups v2, zero X11).
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


def allocate_ephemeral_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _WinJobObject:
    """Minimal 64-bit-safe Windows Job Object enforcing memory, CPU core affinity/rate, & KILL_ON_JOB_CLOSE."""

    JOB_OBJECT_LIMIT_WORKINGSET = 0x00000001
    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_AFFINITY = 0x00000010
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectExtendedLimitInformation = 9
    JobObjectCpuRateControlInformation = 15
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x1
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x4

    def __init__(
        self,
        ram_limit_mb: int,
        active_process_limit: int = 16,
        cpu_cores_max: Optional[int] = None,
        cpu_rate_pct: Optional[int] = None,
        min_ram_mb: Optional[int] = None,
    ) -> None:
        self.handle = None
        self.applied_limits: Dict[str, Any] = {
            "ram_limit_mb": int(ram_limit_mb),
            "min_ram_mb": int(min_ram_mb) if min_ram_mb else 0,
            "active_process_limit": int(active_process_limit),
            "cpu_cores_max": int(cpu_cores_max) if cpu_cores_max else None,
            "cpu_affinity_applied": False,
            "cpu_rate_pct": int(cpu_rate_pct) if cpu_rate_pct else None,
            "cpu_rate_applied": False,
        }
        if sys.platform != "win32":
            return

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wt.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wt.DWORD),
                ("SchedulingClass", wt.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        class JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("ControlFlags", wt.DWORD),
                ("CpuRate", wt.DWORD),
            ]

        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = wt.HANDLE
        k32.CreateJobObjectW.argtypes = [wt.LPVOID, wt.LPCWSTR]
        k32.SetInformationJobObject.restype = wt.BOOL
        k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
        k32.AssignProcessToJobObject.restype = wt.BOOL
        k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
        k32.TerminateJobObject.restype = wt.BOOL
        k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
        k32.CloseHandle.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]

        hjob = k32.CreateJobObjectW(None, None)
        if not hjob:
            return
        flags = (
            self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | self.JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | self.JOB_OBJECT_LIMIT_JOB_MEMORY
            | self.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        )
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = flags
        info.BasicLimitInformation.ActiveProcessLimit = max(1, int(active_process_limit))
        cap_bytes = max(32, int(ram_limit_mb)) * 1024 * 1024
        info.ProcessMemoryLimit = cap_bytes
        info.JobMemoryLimit = cap_bytes

        # Pin CPU affinity mask to at most `cpu_cores_max` logical cores when requested
        total_cpus = os.cpu_count() or 1
        affinity_mask = 0
        if cpu_cores_max is not None and 1 <= int(cpu_cores_max) < total_cpus:
            affinity_mask = (1 << int(cpu_cores_max)) - 1
            info.BasicLimitInformation.LimitFlags |= self.JOB_OBJECT_LIMIT_AFFINITY
            info.BasicLimitInformation.Affinity = affinity_mask

        ok = k32.SetInformationJobObject(hjob, self.JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info))
        if not ok and affinity_mask:
            # Retry without affinity flag if restricted by host topology
            info.BasicLimitInformation.LimitFlags = flags
            info.BasicLimitInformation.Affinity = 0
            affinity_mask = 0
            ok = k32.SetInformationJobObject(hjob, self.JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info))
        if not ok:
            k32.CloseHandle(hjob)
            return
        self.applied_limits["cpu_affinity_applied"] = bool(affinity_mask)

        # Optional hard CPU rate cap (1..100 % -> 100..10000 in 1/100th percent units)
        if cpu_rate_pct is not None and 1 <= int(cpu_rate_pct) < 100:
            rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION()
            rate.ControlFlags = self.JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | self.JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
            rate.CpuRate = max(100, min(10000, int(cpu_rate_pct) * 100))
            ok_rate = k32.SetInformationJobObject(
                hjob, self.JobObjectCpuRateControlInformation, ctypes.byref(rate), ctypes.sizeof(rate)
            )
            self.applied_limits["cpu_rate_applied"] = bool(ok_rate)

        self.handle = hjob
        self._k32 = k32

    def assign(self, pid: int) -> bool:
        if not self.handle or sys.platform != "win32":
            return False
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        self._k32.OpenProcess.restype = wt.HANDLE
        self._k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        hproc = self._k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
        if not hproc:
            return False
        try:
            return bool(self._k32.AssignProcessToJobObject(self.handle, hproc))
        finally:
            self._k32.CloseHandle(hproc)

    def terminate_and_close(self) -> None:
        if not self.handle:
            return
        try:
            self._k32.TerminateJobObject(self.handle, 0)
        finally:
            self._k32.CloseHandle(self.handle)
            self.handle = None


class RunningProcess:
    def __init__(
        self,
        app_id: str,
        proc: Optional[subprocess.Popen[bytes]],
        port: int,
        token: str,
        scratch_dir: Path,
        job: Optional[_WinJobObject],
        log_handles: Optional[List[Any]] = None,
        external_pid: Optional[int] = None,
        integrity_sid: str = "",
        isolation_backend: str = "standard",
    ) -> None:
        self.app_id = app_id
        self.proc = proc
        self._external_pid = int(external_pid) if external_pid else None
        self.integrity_sid = integrity_sid
        self.isolation_backend = isolation_backend
        self.port = port
        self.token = token
        self.scratch_dir = scratch_dir
        self.job = job
        self._log_handles = log_handles or []

    @property
    def pid(self) -> int:
        if self.proc is not None:
            return int(self.proc.pid)
        return int(self._external_pid or 0)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def is_alive(self) -> bool:
        if self.proc is not None:
            return self.proc.poll() is None
        if not self._external_pid:
            return False
        import psutil

        try:
            p = psutil.Process(self._external_pid)
            return p.is_running() and p.status() != psutil.STATUS_ZOMBIE
        except psutil.Error:
            return False

    def stop(self, timeout_sec: float = 5.0) -> None:
        if self.proc is not None and self.proc.poll() is None:
            if os.name == "posix":
                import signal
                from .sandbox_adapters import terminate_posix_process_group

                try:
                    terminate_posix_process_group(self.proc.pid, signal.SIGTERM)
                    self.proc.wait(timeout=timeout_sec)
                except subprocess.TimeoutExpired:
                    terminate_posix_process_group(self.proc.pid, signal.SIGKILL)
                    self.proc.wait(timeout=2.0)
            else:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=timeout_sec)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
        elif self._external_pid and self.is_alive():
            if self.job is not None:
                self.job.terminate_and_close()
            else:
                import psutil

                try:
                    p = psutil.Process(self._external_pid)
                    p.terminate()
                    p.wait(timeout=timeout_sec)
                except psutil.Error:
                    pass
        for h in self._log_handles:
            try:
                h.close()
            except OSError:
                pass
        self._log_handles.clear()
        if self.job is not None:
            self.job.terminate_and_close()


def spawn_native_isolated(
    manifest: Dict[str, Any],
    bundle_dir: Path,
    scratch_dir: Path,
    port: int,
    session_token: str,
    extra_env: Optional[Dict[str, str]] = None,
    log_dir: Optional[Path] = None,
    isolation_mode: Optional[str] = None,
) -> RunningProcess:
    """Launch a tifalab-container rootfs entrypoint with OS-native isolation."""
    # Delegate cleanly to Linux/macOS native adapters on POSIX hosts
    if sys.platform != "win32":
        from .sandbox_adapters import get_sandbox_adapter

        return get_sandbox_adapter().spawn_isolated(
            manifest,
            bundle_dir,
            scratch_dir,
            port,
            session_token,
            extra_env=extra_env,
            log_dir=log_dir,
        )

    bundle_dir = Path(bundle_dir).resolve()
    rootfs_dir = bundle_dir / "rootfs"
    scratch_dir = Path(scratch_dir).resolve()
    scratch_dir.mkdir(parents=True, exist_ok=True)

    # Resolve entrypoint: substitute ${PYTHON} with current interpreter cleanly
    cmd: List[str] = [sys.executable if tok == "${PYTHON}" else tok for tok in manifest["entrypoint"]]
    # Convert relative script paths inside rootfs/
    resolved_cmd: List[str] = []
    for tok in cmd:
        cand = rootfs_dir / tok
        resolved_cmd.append(str(cand) if cand.is_file() else tok)

    # Minimal allowlisted environment (do NOT leak host secrets / SSH / AWS keys!)
    sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    safe_path = os.path.dirname(sys.executable)
    if sys.platform == "win32":
        safe_path = os.pathsep.join([safe_path, os.path.join(sys_root, "System32")])
    safe_env = {
        "SYSTEMROOT": sys_root,
        "WINDIR": os.environ.get("WINDIR", sys_root),
        "PATH": safe_path,
        "TEMP": str(scratch_dir),
        "TMP": str(scratch_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "TIFALAB_APP_ID": manifest["id"],
        "TIFALAB_APP_VERSION": manifest["version"],
        "TIFALAB_BIND_HOST": "127.0.0.1",
        "TIFALAB_PORT": str(port),
        "TIFALAB_SESSION_TOKEN": session_token,
        "TIFALAB_CSP": manifest["gui"]["csp"],
        "TIFALAB_UI_CONTRACT_VERSION": manifest["gui"].get("ui_contract_version", "1.0"),
        "TIFALAB_SCRATCH_DIR": str(scratch_dir),
        "TIFALAB_EGRESS_MODE": manifest["security"]["egress_mode"],
        "TIFALAB_BLOCK_RFC1918": "1" if manifest["security"].get("block_rfc1918", True) else "0",
    }
    if extra_env:
        safe_env.update(extra_env)

    ram_mb = int(manifest["resources"]["ram_mb"])
    pids_limit = int(manifest["resources"].get("pids_limit", 16))
    job = _WinJobObject(ram_limit_mb=ram_mb, active_process_limit=pids_limit) if sys.platform == "win32" else None

    # Resolve Windows token isolation mode (`low-il` enforced via CreateRestrictedToken + S-1-16-4096)
    req_mode = (
        isolation_mode
        or manifest.get("security", {}).get("isolation_mode")
        or os.environ.get("TIFALAB_WIN_ISOLATION", "standard")
    ).strip().lower()

    if req_mode in ("low-il", "appcontainer") and sys.platform == "win32":
        from .win_sandbox_launch import inspect_process_integrity_sid, set_dir_low_il, spawn_in_low_il_restricted_token

        set_dir_low_il(scratch_dir)
        ok_low, low_info = spawn_in_low_il_restricted_token(resolved_cmd, rootfs_dir, safe_env, show_gui=False)
        if ok_low and low_info.get("pid"):
            child_pid = int(low_info["pid"])
            if job is not None:
                job.assign(child_pid)
            live_sid = inspect_process_integrity_sid(child_pid)
            return RunningProcess(
                manifest["id"],
                proc=None,
                port=port,
                token=session_token,
                scratch_dir=scratch_dir,
                job=job,
                log_handles=[],
                external_pid=child_pid,
                integrity_sid=live_sid,
                isolation_backend="windows-job+low-il",
            )
        if req_mode == "low-il":
            if job is not None:
                job.terminate_and_close()
            raise RuntimeError(f"Low-IL spawn failed for '{manifest['id']}': {low_info.get('error', 'unknown')}")

    # CRITICAL: Never use undrained subprocess.PIPE on Windows — once the pipe buffer
    # fills (e.g., Werkzeug access logs every 1.2s poll), the container deadlocks forever!
    log_handles: List[Any] = []
    if log_dir is not None:
        log_dir = Path(log_dir).resolve()
        log_dir.mkdir(parents=True, exist_ok=True)
        out_f = (log_dir / f"{manifest['id']}.stdout.log").open("ab")
        err_f = (log_dir / f"{manifest['id']}.stderr.log").open("ab")
        log_handles.extend([out_f, err_f])
        stdout_target: Any = out_f
        stderr_target: Any = err_f
    else:
        stdout_target = subprocess.DEVNULL
        stderr_target = subprocess.DEVNULL

    proc = subprocess.Popen(
        resolved_cmd,
        cwd=str(rootfs_dir),
        env=safe_env,
        stdout=stdout_target,
        stderr=stderr_target,
        shell=False,
    )
    live_sid = ""
    if job is not None:
        job.assign(proc.pid)
    if sys.platform == "win32":
        from .win_sandbox_launch import inspect_process_integrity_sid

        live_sid = inspect_process_integrity_sid(proc.pid)
    return RunningProcess(
        manifest["id"],
        proc,
        port,
        session_token,
        scratch_dir,
        job,
        log_handles=log_handles,
        integrity_sid=live_sid,
        isolation_backend="windows-job",
    )


def generate_linux_oci_config(manifest: Dict[str, Any], rootfs_rel: str = "rootfs") -> Dict[str, Any]:
    """Generate a hardened rootless OCI config.json for `crun` / `runc` (Stage 2 Linux backend)."""
    sec = manifest["security"]
    res = manifest["resources"]
    mem_bytes = int(res["ram_mb"]) * 1024 * 1024
    cpu_quota = int(res["cpu_cap_pct"]) * 1000  # period 100000 us
    namespaces = [
        {"type": "pid"},
        {"type": "ipc"},
        {"type": "uts"},
        {"type": "mount"},
        {"type": "user"},
    ]
    if sec["egress_mode"] == "deny-all":
        namespaces.append({"type": "network"})

    return {
        "ociVersion": "1.0.2",
        "process": {
            "terminal": False,
            "user": {"uid": 10001, "gid": 10001},
            "args": manifest["entrypoint"],
            "env": [
                "PATH=/usr/local/bin:/usr/bin:/bin",
                f"TIFALAB_APP_ID={manifest['id']}",
                f"TIFALAB_EGRESS_MODE={sec['egress_mode']}",
            ],
            "cwd": "/",
            "noNewPrivileges": bool(sec["no_new_privileges"]),
            "capabilities": {"bounding": [], "effective": [], "inheritable": [], "permitted": [], "ambient": []},
        },
        "root": {"path": rootfs_rel, "readonly": bool(sec["read_only_rootfs"])},
        "hostname": manifest["id"],
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "noexec", "nodev", f"size={res['scratch_quota_mb']}m"]},
            {"destination": "/run", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "noexec", "nodev", "size=16m"]},
        ],
        "linux": {
            "uidMappings": [{"containerID": 0, "hostID": 100000, "size": 65536}],
            "gidMappings": [{"containerID": 0, "hostID": 100000, "size": 65536}],
            "namespaces": namespaces,
            "resources": {
                "memory": {"limit": mem_bytes},
                "pids": {"limit": int(res.get("pids_limit", 64))},
                "cpu": {"quota": cpu_quota, "period": 100000},
            },
            "maskedPaths": [
                "/proc/acpi",
                "/proc/asound",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/sys/firmware",
            ],
            "readonlyPaths": [
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger",
            ],
            "seccomp": {
                "defaultAction": "SCMP_ACT_ERRNO",
                "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
                "syscalls": [
                    {
                        "names": _get_linux_seccomp_syscalls(),
                        "action": "SCMP_ACT_ALLOW",
                    }
                ],
            },
        },
    }


def _get_linux_seccomp_syscalls() -> List[str]:
    from .sandbox_adapters import LINUX_PYTHON3_SECCOMP_SYSCALLS

    return list(LINUX_PYTHON3_SECCOMP_SYSCALLS)


def get_sandbox_adapter(platform_override: Optional[str] = None):
    from .sandbox_adapters import get_sandbox_adapter as _factory

    return _factory(platform_override)
