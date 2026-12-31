# -*- coding: utf-8 -*-
"""
Cross-Platform OS Sandbox Adapters (Windows, Linux, macOS).

Provides a single `SandboxAdapter` contract backed by OS-native isolation
primitives with zero mandatory Linux VM on Windows or macOS:
  - WindowsSandboxAdapter: Job Object, Low-IL/AppContainer helpers, Defender Firewall / NTFS ACL plans, .wsb / QEMU-WHPX.
  - LinuxSandboxAdapter:   rootless OCI (`crun`/`runc`), `bubblewrap` (`bwrap`) with Wayland-only (no X11),
                           POSIX `rlimit` fallback, `nftables` firewall plans, QEMU-KVM Tier 2 blueprints.
  - MacOSSandboxAdapter:   Seatbelt (`sandbox-exec`) SBPL profile generator & launcher, POSIX `rlimit` fallback,
                           `pf` anchor firewall plans, QEMU-HVF Tier 2 blueprints, `IOPlatformUUID` binding.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import psutil


_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9._-]+")

# Realistic rootless Python 3 allowlist for `crun` / `runc` under SCMP_ACT_ERRNO.
LINUX_PYTHON3_SECCOMP_SYSCALLS: List[str] = [
    "accept", "accept4", "access", "arch_prctl", "bind", "brk", "capget",
    "chdir", "chmod", "clock_getres", "clock_gettime", "clock_nanosleep",
    "clone", "clone3", "close", "close_range", "connect", "dup", "dup2", "dup3",
    "epoll_create", "epoll_create1", "epoll_ctl", "epoll_pwait", "epoll_wait",
    "eventfd", "eventfd2", "execve", "exit", "exit_group", "faccessat",
    "faccessat2", "fadvise64", "fcntl", "fdatasync", "flock", "fstat",
    "fstatfs", "fsync", "ftruncate", "futex", "getcwd", "getdents",
    "getdents64", "getegid", "geteuid", "getgid", "getgroups", "getpeername",
    "getpgrp", "getpid", "getppid", "getrandom", "getrlimit", "getrusage",
    "getsockname", "getsockopt", "gettid", "gettimeofday", "getuid", "ioctl",
    "listen", "lseek", "lstat", "madvise", "memfd_create", "mkdir", "mkdirat",
    "mmap", "mprotect", "mremap", "munmap", "nanosleep", "newfstatat", "open",
    "openat", "openat2", "pipe", "pipe2", "poll", "ppoll", "pread64", "prctl",
    "prlimit64", "pwrite64", "read", "readlink", "readlinkat", "recvfrom",
    "recvmsg", "rename", "renameat", "renameat2", "rseq", "rt_sigaction",
    "rt_sigpending", "rt_sigprocmask", "rt_sigreturn", "rt_sigsuspend",
    "sched_getaffinity", "sched_yield", "select", "sendmsg", "sendto",
    "set_robust_list", "set_tid_address", "setsockopt", "shutdown",
    "sigaltstack", "socket", "socketpair", "stat", "statfs", "statx",
    "sysinfo", "tgkill", "umask", "uname", "unlink", "unlinkat", "utimensat",
    "wait4", "waitid", "write", "writev",
]


def _sanitize_token(raw: str, fallback: str = "app") -> str:
    cleaned = _SAFE_ID_RE.sub("-", str(raw or "").strip()).strip("-")
    return cleaned or fallback


def _sbpl_escape(path_or_str: str) -> str:
    """Escape a string for safe inclusion inside a double-quoted macOS SBPL (.sb) literal."""
    raw = str(path_or_str)
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Unsafe control character in Seatbelt profile literal: {raw!r}")
    return raw.replace("\\", "\\\\").replace('"', '\\"')


def _build_safe_env(
    manifest: Dict[str, Any],
    scratch_dir: Path,
    port: int,
    session_token: str,
    platform_name: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Build a minimal allowlisted environment stripping host secrets/tokens/SSH/AWS vars."""
    if platform_name == "windows":
        sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        safe_path = os.pathsep.join([os.path.dirname(sys.executable), os.path.join(sys_root, "System32")])
        env = {
            "SYSTEMROOT": sys_root,
            "WINDIR": os.environ.get("WINDIR", sys_root),
            "PATH": safe_path,
            "TEMP": str(scratch_dir),
            "TMP": str(scratch_dir),
        }
    else:
        path_parts = [os.path.dirname(sys.executable), "/usr/local/bin", "/usr/bin", "/bin"]
        if platform_name == "macos":
            path_parts.insert(1, "/opt/homebrew/bin")
        env = {
            "PATH": ":".join(dict.fromkeys(p for p in path_parts if p)),
            "HOME": str(scratch_dir),
            "TMPDIR": str(scratch_dir),
            "XDG_CACHE_HOME": str(scratch_dir / ".cache"),
            "XDG_CONFIG_HOME": str(scratch_dir / ".config"),
            "LANG": "C.UTF-8",
        }
    env.update({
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
    })
    if extra_env:
        env.update(extra_env)
    return env


def _resolve_command(manifest: Dict[str, Any], rootfs_dir: Path) -> List[str]:
    cmd: List[str] = [sys.executable if tok == "${PYTHON}" else tok for tok in manifest["entrypoint"]]
    resolved: List[str] = []
    for tok in cmd:
        cand = rootfs_dir / tok
        resolved.append(str(cand) if cand.is_file() else tok)
    return resolved


def _make_posix_preexec(ram_mb: int, pids_limit: int) -> Callable[[], None]:
    """Build a POSIX preexec_fn applying setsid + safe rlimits (core=0, nofile, nproc/as best-effort)."""
    def _apply() -> None:
        os.setsid()
        try:
            import resource

            # Disable core dumps so session tokens or app memory never spill to disk
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
            # On macOS RLIMIT_AS / RLIMIT_NPROC can reject strict values for Python threads; apply safely on Linux
            if sys.platform.startswith("linux"):
                mem_bytes = max(128, int(ram_mb)) * 1024 * 1024 * 2  # virtual addr headroom for mmap/CPython
                try:
                    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                    if hard == resource.RLIM_INFINITY or mem_bytes <= hard:
                        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, hard))
                except (ValueError, OSError):
                    pass
                try:
                    if pids_limit > 0:
                        soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
                        # Only tighten if soft is larger than cap and high enough for existing user procs
                        target = max(64, int(pids_limit))
                        if hard == resource.RLIM_INFINITY or target <= hard:
                            resource.setrlimit(resource.RLIMIT_NPROC, (min(soft, target) if soft != resource.RLIM_INFINITY else target, hard))
                except (ValueError, OSError):
                    pass
        except Exception:
            pass

    return _apply


def _open_log_targets(log_dir: Optional[Path], app_id: str) -> tuple[Any, Any, List[Any]]:
    handles: List[Any] = []
    if log_dir is not None:
        ld = Path(log_dir).resolve()
        ld.mkdir(parents=True, exist_ok=True)
        out_f = (ld / f"{_sanitize_token(app_id)}.stdout.log").open("ab")
        err_f = (ld / f"{_sanitize_token(app_id)}.stderr.log").open("ab")
        handles.extend([out_f, err_f])
        return out_f, err_f, handles
    return subprocess.DEVNULL, subprocess.DEVNULL, handles


def build_linux_bwrap_command(
    manifest: Dict[str, Any],
    rootfs_dir: Path,
    scratch_dir: Path,
    resolved_cmd: List[str],
    safe_env: Dict[str, str],
    allow_wayland: bool = False,
) -> List[str]:
    """Build a hardened Bubblewrap (`bwrap`) argv array (zero X11, read-only rootfs, minimal env)."""
    sec = manifest.get("security", {})
    egress = sec.get("egress_mode", "deny-all")
    gui_mode = manifest.get("gui", {}).get("mode", "web-brokered")
    rf = Path(rootfs_dir).resolve()
    sc = Path(scratch_dir).resolve()

    argv: List[str] = [
        "bwrap",
        "--die-with-parent",
        "--new-session",
        "--unshare-user-try",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--clearenv",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/run",
    ]
    if egress == "deny-all":
        argv.append("--unshare-net")

    # Mount read-only OS runtime trees present on this Linux host
    for sys_dir in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ssl", "/etc/resolv.conf"):
        if Path(sys_dir).exists():
            if sys_dir == "/etc/resolv.conf" and egress == "deny-all":
                continue
            argv.extend(["--ro-bind", sys_dir, sys_dir])

    # Mount Python venv prefix read-only when running inside a virtual environment
    if sys.prefix not in ("/usr", "/usr/local") and Path(sys.prefix).is_dir():
        argv.extend(["--ro-bind", sys.prefix, sys.prefix])

    # Bind container payload read-only at its resolved path and scratch read-write
    argv.extend(["--ro-bind", str(rf), str(rf)])
    argv.extend(["--bind", str(sc), str(sc)])
    argv.extend(["--chdir", str(rf)])

    # Optional Wayland socket forwarding ONLY (never raw /tmp/.X11-unix)
    if allow_wayland and gui_mode == "wayland-relay":
        w_disp = os.environ.get("WAYLAND_DISPLAY", "")
        xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "")
        if w_disp and xdg_rt:
            sock_path = Path(xdg_rt) / w_disp
            if sock_path.exists():
                argv.extend(["--ro-bind", str(sock_path), f"/run/user/10001/{w_disp}"])
                argv.extend(["--setenv", "WAYLAND_DISPLAY", w_disp])
                argv.extend(["--setenv", "XDG_RUNTIME_DIR", "/run/user/10001"])

    for k, v in safe_env.items():
        argv.extend(["--setenv", k, v])

    argv.append("--")
    argv.extend(resolved_cmd)
    return argv


def build_linux_nftables_plan(
    ns_id: str,
    egress_mode: str = "deny-all",
    allowed_tcp_ports: Optional[List[int]] = None,
    block_loopback: bool = False,
) -> Dict[str, Any]:
    """Generate a deterministic `nftables` policy snippet for Linux namespace network isolation."""
    safe_ns = _sanitize_token(ns_id, "default").replace("-", "_")
    table = f"tifalab_{safe_ns}"
    rules: List[str] = [
        f"add table inet {table}",
        f"flush table inet {table}",
        f"add chain inet {table} output {{ type filter hook output priority 0 ; policy drop ; }}",
        f"add rule inet {table} output ct state established,related accept",
    ]
    if egress_mode == "deny-all":
        if not block_loopback:
            rules.append(f"add rule inet {table} output oif lo accept")
        # All other outbound traffic drops under policy drop
    else:
        if block_loopback:
            rules.append(f"add rule inet {table} output ip daddr 127.0.0.0/8 drop")
            rules.append(f"add rule inet {table} output ip6 daddr ::1/128 drop")
        else:
            rules.append(f"add rule inet {table} output oif lo accept")
        for rfc in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"):
            rules.append(f"add rule inet {table} output ip daddr {rfc} drop")
        ports = allowed_tcp_ports or [443]
        for port in sorted({int(p) for p in ports if 1 <= int(p) <= 65535}):
            rules.append(f"add rule inet {table} output tcp dport {port} accept")
    return {
        "platform": "linux",
        "backend": "nftables",
        "namespace_id": ns_id,
        "table": f"inet {table}",
        "egress_mode": egress_mode,
        "block_loopback": block_loopback,
        "requires_root_to_apply": True,
        "dry_run": True,
        "rules": rules,
        "script": "\n".join(["#!/usr/sbin/nft -f", *rules]) + "\n",
    }


def generate_macos_seatbelt_profile(
    manifest: Dict[str, Any],
    rootfs_dir: Path,
    scratch_dir: Path,
    vault_dirs: Optional[List[Path]] = None,
) -> str:
    """
    Generate a strict macOS Seatbelt SBPL (`sandbox-exec -f`) profile:
      - `(deny default)` explicit-allow posture
      - Read-only bundle rootfs and required system/Python frameworks
      - Writes permitted strictly inside `scratch_dir` (and explicit RW vault dirs)
      - Camera, microphone, USB IOKit, and clipboard pasteboard denied by default
      - Outbound network denied under `deny-all` or restricted to HTTPS 443 / loopback
    """
    sec = manifest.get("security", {})
    egress = sec.get("egress_mode", "deny-all")
    rf = _sbpl_escape(str(Path(rootfs_dir).resolve()))
    sc = _sbpl_escape(str(Path(scratch_dir).resolve()))
    py_prefix = _sbpl_escape(str(Path(sys.prefix).resolve()))
    py_base_prefix = _sbpl_escape(str(Path(sys.base_prefix).resolve()))
    py_exec = _sbpl_escape(str(Path(sys.executable).resolve()))

    lines: List[str] = [
        "(version 1)",
        ";; TifaLAB Desktop Container Engine - macOS Seatbelt Profile",
        f";; app={_sanitize_token(manifest.get('id', 'app'))} egress={egress}",
        "(deny default)",
        '(import "bsd.sb")',
        "(allow file-read-metadata)",
        "(allow process-info* (target self))",
        "(allow ipc-posix-sem)",
        "(allow process-exec",
        f'  (literal "{py_exec}")',
        f'  (subpath "{rf}")',
        f'  (subpath "{py_prefix}")',
        f'  (subpath "{py_base_prefix}")',
        '  (subpath "/usr/bin")',
        '  (subpath "/usr/local/bin")',
        '  (subpath "/opt/homebrew")',
        '  (literal "/bin/sh")',
        ")",
        "(allow process-fork)",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup",
        '  (global-name "com.apple.system.logger")',
        '  (global-name "com.apple.system.notification_center")',
        '  (global-name "com.apple.system.opendirectoryd.libinfo")',
        '  (global-name "com.apple.CoreServices.coreservicesd")',
        ")",
        "(allow file-map-executable",
        f'  (literal "{py_exec}")',
        f'  (subpath "{py_prefix}")',
        f'  (subpath "{py_base_prefix}")',
        '  (subpath "/System/Library")',
        '  (subpath "/Library/Frameworks")',
        '  (subpath "/Library/Developer/CommandLineTools")',
        '  (subpath "/usr/lib")',
        '  (subpath "/opt/homebrew")',
        ")",
        "(allow file-read*",
        f'  (literal "{py_exec}")',
        f'  (subpath "{rf}")',
        f'  (subpath "{sc}")',
        f'  (subpath "{py_prefix}")',
        f'  (subpath "{py_base_prefix}")',
        '  (subpath "/System/Library")',
        '  (subpath "/Library/Frameworks")',
        '  (subpath "/Library/Developer/CommandLineTools")',
        '  (subpath "/Library/Preferences/Logging")',
        '  (subpath "/usr/lib")',
        '  (subpath "/usr/share")',
        '  (subpath "/opt/homebrew")',
        '  (subpath "/private/var/select")',
        '  (literal "/dev/null")',
        '  (literal "/dev/zero")',
        '  (literal "/dev/urandom")',
        '  (literal "/dev/random")',
        '  (literal "/etc/hosts")',
        '  (literal "/private/etc/hosts")',
        '  (literal "/private/etc/services")',
        '  (literal "/private/etc/protocols")',
        ")",
        "(allow file-write*",
        f'  (subpath "{sc}")',
        '  (literal "/dev/null")',
        ")",
    ]
    for vd in vault_dirs or []:
        ev = _sbpl_escape(str(Path(vd).resolve()))
        lines.extend([
            f'(allow file-read* (subpath "{ev}"))',
            f'(allow file-write* (subpath "{ev}"))',
        ])

    if egress == "deny-all":
        lines.extend([
            ";; Network disabled except local IPC bind for web-brokered loopback UI (last matching rule wins)",
            ";; Note: SBPL host predicates only accept '*' or 'localhost' (never numeric IPs like 127.0.0.1).",
            '(deny network-outbound (remote ip "*:*"))',
            '(allow network-bind (local ip "localhost:*"))',
            '(allow network-inbound (local ip "localhost:*"))',
            '(allow network-outbound (remote ip "localhost:*"))',
        ])
    else:
        lines.extend([
            ";; Controlled HTTPS egress only (local/LAN blocked by pf anchor)",
            '(allow network-bind (local ip "localhost:*"))',
            '(allow network-inbound (local ip "localhost:*"))',
            '(allow network-outbound (remote ip "localhost:*"))',
            '(allow network-outbound (remote tcp "*:443"))',
            '(allow network-outbound (remote udp "*:53"))',
        ])

    # Explicit privacy denials (camera, mic, pasteboard)
    lines.extend([
        "(deny iokit-open)",
        "(deny ipc-posix-shm)",
        "(deny authorization-right-obtain)",
    ])
    return "\n".join(lines) + "\n"


def build_macos_pf_plan(
    ns_id: str,
    egress_mode: str = "deny-all",
    allowed_tcp_ports: Optional[List[int]] = None,
    block_loopback: bool = False,
) -> Dict[str, Any]:
    """Generate a macOS `pf` anchor ruleset for namespace-scoped network filtering."""
    safe_ns = _sanitize_token(ns_id, "default").replace("-", "_")
    anchor = f"tifalab/{safe_ns}"
    rules: List[str] = [
        f"# TifaLAB pf anchor: {anchor}",
        "set block-policy drop",
    ]
    if egress_mode == "deny-all":
        if block_loopback:
            rules.append("block drop out quick on lo0 all")
        else:
            rules.append("pass out quick on lo0 all")
        rules.append("block drop out all")
    else:
        if block_loopback:
            rules.append("block drop out quick on lo0 all")
        else:
            rules.append("pass out quick on lo0 all")
        rules.append("block drop out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }")
        ports = sorted({int(p) for p in (allowed_tcp_ports or [443]) if 1 <= int(p) <= 65535})
        port_list = ", ".join(str(p) for p in ports)
        rules.append(f"pass out quick proto tcp to any port {{ {port_list} }} keep state")
        rules.append("block drop out all")
    return {
        "platform": "macos",
        "backend": "pf",
        "namespace_id": ns_id,
        "anchor": anchor,
        "egress_mode": egress_mode,
        "block_loopback": block_loopback,
        "requires_root_to_apply": True,
        "dry_run": True,
        "rules": rules,
        "script": "\n".join(rules) + "\n",
    }


def _read_linux_os_release() -> Dict[str, Any]:
    caption = f"Linux {platform.release()}"
    build = 0
    os_rel = Path("/etc/os-release")
    if os_rel.is_file():
        try:
            for line in os_rel.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("PRETTY_NAME="):
                    caption = line.split("=", 1)[1].strip().strip('"')
                    break
        except OSError:
            pass
    return {
        "caption": caption,
        "build": build,
        "vtx_firmware_enabled": Path("/dev/kvm").exists(),
        "hypervisor_present": Path("/dev/kvm").exists(),
        "cpu_name": platform.processor() or platform.machine(),
        "cpu_cores": os.cpu_count() or 1,
    }


def _read_macos_os_info() -> Dict[str, Any]:
    ver = platform.mac_ver()[0] or platform.release()
    hv = False
    if sys.platform == "darwin":
        try:
            proc = subprocess.run(["sysctl", "-n", "kern.hv_support"], capture_output=True, text=True, timeout=3)
            hv = proc.returncode == 0 and proc.stdout.strip() == "1"
        except Exception:
            hv = False
    return {
        "caption": f"macOS {ver} ({platform.machine()})",
        "build": 0,
        "vtx_firmware_enabled": hv,
        "hypervisor_present": hv,
        "cpu_name": platform.processor() or platform.machine(),
        "cpu_cores": os.cpu_count() or 1,
    }


class SandboxAdapter(ABC):
    """Unified platform adapter interface implemented for Windows, Linux, and macOS."""

    platform_name: str

    @abstractmethod
    def probe_capabilities(self, target_drive: str | Path | None = None) -> Dict[str, Any]:
        """Report OS-native Tier 1 and Tier 2 isolation capabilities."""

    @abstractmethod
    def build_isolation_plan(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
    ) -> Dict[str, Any]:
        """Generate the OS-native launch/policy plan without executing the workload."""

    @abstractmethod
    def build_network_policy_script(
        self,
        ns_id: str,
        egress_mode: str = "deny-all",
        allowed_ports: Optional[List[int]] = None,
        block_loopback: bool = False,
    ) -> Dict[str, Any]:
        """Generate the OS-native firewall rule plan for a namespace."""

    @abstractmethod
    def build_tier2_vm_plan(
        self,
        app_id: str,
        payload_path: Path,
        out_path: Path,
        memory_mb: int = 2048,
        cpus: int = 2,
        allow_networking: bool = False,
    ) -> Dict[str, Any]:
        """Generate a disposable Tier 2 VM blueprint for untrusted/driver workloads."""

    @abstractmethod
    def get_machine_id(self) -> str:
        """Read an OS-managed machine identifier for license binding."""

    @abstractmethod
    def spawn_isolated(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
        extra_env: Optional[Dict[str, str]] = None,
        log_dir: Optional[Path] = None,
        prefer_backend: str = "auto",
    ) -> Any:
        """Launch the container entrypoint using the strongest available OS-native backend."""

    def run_canary_checks(self, work_dir: Path) -> Dict[str, Any]:
        """Execute live synthetic containment canary checks on the active OS."""
        import json as _json
        import tempfile as _tf
        import time as _time

        wd = Path(work_dir).resolve()
        wd.mkdir(parents=True, exist_ok=True)
        checks: Dict[str, Any] = {}
        ok_all = True

        with _tf.TemporaryDirectory(dir=str(wd), prefix="canary_") as td:
            td_p = Path(td)
            bundle = td_p / "bundle"
            (bundle / "rootfs").mkdir(parents=True)
            scratch = td_p / "scratch"
            scratch.mkdir(parents=True)
            host_guard = td_p / "host_guard"
            host_guard.mkdir(parents=True)
            marker = scratch / "result.json"
            guard_file = host_guard / "should_block.txt"

            script = (
                "import json, os, pathlib, sys\n"
                "res = {\n"
                "  'secret_leaked': os.environ.get('TFL_CANARY_SECRET') is not None,\n"
                "  'app_id': os.environ.get('TIFALAB_APP_ID', ''),\n"
                "  'scratch_write_ok': False,\n"
                "  'host_write_blocked': False,\n"
                "}\n"
                f"pathlib.Path({str(scratch / 'ok.txt')!r}).write_text('ok', encoding='utf-8')\n"
                "res['scratch_write_ok'] = True\n"
                "try:\n"
                f"    pathlib.Path({str(guard_file)!r}).write_text('bad', encoding='utf-8')\n"
                "    res['host_write_blocked'] = False\n"
                "except PermissionError:\n"
                "    res['host_write_blocked'] = True\n"
                "except OSError:\n"
                "    res['host_write_blocked'] = True\n"
                "if sys.platform.startswith('linux') or sys.platform == 'darwin':\n"
                "    import resource\n"
                "    res['rlimit_core_zero'] = resource.getrlimit(resource.RLIMIT_CORE)[0] == 0\n"
                f"pathlib.Path({str(marker)!r}).write_text(json.dumps(res), encoding='utf-8')\n"
            )
            (bundle / "rootfs" / "canary.py").write_text(script, encoding="utf-8")
            manifest = {
                "id": "canary-probe",
                "version": "1.0.0",
                "entrypoint": ["${PYTHON}", "canary.py"],
                "resources": {"ram_mb": 256, "cpu_cap_pct": 50, "pids_limit": 8, "scratch_quota_mb": 32},
                "security": {
                    "egress_mode": "deny-all",
                    "read_only_rootfs": True,
                    "no_new_privileges": True,
                    "block_rfc1918": True,
                    "isolation_mode": "low-il" if sys.platform == "win32" else "standard",
                },
                "gui": {"mode": "headless", "csp": "default-src 'self'", "ui_contract_version": "1.0"},
            }
            old_secret = os.environ.get("TFL_CANARY_SECRET")
            os.environ["TFL_CANARY_SECRET"] = "synthetic-canary-secret"
            rp = None
            try:
                if sys.platform == "win32":
                    rp = self.spawn_isolated(manifest, bundle, scratch, 0, "canary-tok")
                else:
                    rp = self.spawn_isolated(manifest, bundle, scratch, 0, "canary-tok", prefer_backend="posix-rlimit")
                for _ in range(60):
                    if marker.is_file():
                        break
                    _time.sleep(0.1)
                if not marker.is_file():
                    return {"platform": self.platform_name, "ok": False, "error": "canary timed out", "checks": checks}
                data = _json.loads(marker.read_text(encoding="utf-8"))
                checks["env_secret_stripped"] = not data["secret_leaked"]
                checks["scratch_write_ok"] = bool(data["scratch_write_ok"])
                checks["isolation_backend"] = getattr(rp, "isolation_backend", self.platform_name)
                checks["integrity_sid"] = getattr(rp, "integrity_sid", "")
                if sys.platform == "win32":
                    checks["low_il_active"] = checks["integrity_sid"] == "S-1-16-4096"
                    checks["host_medium_il_write_blocked"] = bool(data["host_write_blocked"]) and not guard_file.exists()
                    ok_all = all([
                        checks["env_secret_stripped"],
                        checks["scratch_write_ok"],
                        checks["low_il_active"],
                        checks["host_medium_il_write_blocked"],
                    ])
                else:
                    checks["rlimit_core_zero"] = bool(data.get("rlimit_core_zero", False))
                    checks["caps"] = self.probe_capabilities().get("available_backends", [])
                    ok_all = all([checks["env_secret_stripped"], checks["scratch_write_ok"], checks["rlimit_core_zero"]])
            finally:
                if rp is not None:
                    rp.stop(timeout_sec=3.0)
                if old_secret is None:
                    os.environ.pop("TFL_CANARY_SECRET", None)
                else:
                    os.environ["TFL_CANARY_SECRET"] = old_secret

        return {"platform": self.platform_name, "ok": ok_all, "checks": checks}


class WindowsSandboxAdapter(SandboxAdapter):
    platform_name = "windows"

    def probe_capabilities(self, target_drive: str | Path | None = None) -> Dict[str, Any]:
        from .preflight_probe import probe_host_capabilities

        return probe_host_capabilities(target_drive)

    def build_isolation_plan(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
    ) -> Dict[str, Any]:
        return {
            "platform": "windows",
            "backend": "job-object+low-il",
            "app_id": manifest["id"],
            "egress_mode": manifest["security"]["egress_mode"],
            "ram_mb": int(manifest["resources"]["ram_mb"]),
            "pids_limit": int(manifest["resources"].get("pids_limit", 16)),
            "read_only_rootfs": bool(manifest["security"].get("read_only_rootfs", True)),
            "gui_mode": manifest.get("gui", {}).get("mode", "web-brokered"),
            "secrets_vault_backend": "dpapi",
            "command": _resolve_command(manifest, Path(bundle_dir).resolve() / "rootfs"),
        }

    def build_network_policy_script(
        self,
        ns_id: str,
        egress_mode: str = "deny-all",
        allowed_ports: Optional[List[int]] = None,
        block_loopback: bool = False,
    ) -> Dict[str, Any]:
        from .win_hardening import build_namespace_firewall_plan

        policy = {
            "id": ns_id,
            "network_zone": "controlled-http" if egress_mode != "deny-all" else "deny-all",
            "block_host_loopback": block_loopback,
            "allowed_ports": allowed_ports or ([443] if egress_mode != "deny-all" else []),
        }
        return build_namespace_firewall_plan(policy, [])

    def build_tier2_vm_plan(
        self,
        app_id: str,
        payload_path: Path,
        out_path: Path,
        memory_mb: int = 2048,
        cpus: int = 2,
        allow_networking: bool = False,
    ) -> Dict[str, Any]:
        from .tier2_vm import generate_windows_sandbox_wsb

        return generate_windows_sandbox_wsb(
            app_id=app_id,
            staging_dir=payload_path,
            out_wsb_path=out_path,
            memory_mb=memory_mb,
            allow_networking=allow_networking,
        )

    def get_machine_id(self) -> str:
        if sys.platform == "win32":
            try:
                import winreg

                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                    val, _ = winreg.QueryValueEx(key, "MachineGuid")
                    if val:
                        return str(val).strip()
            except OSError:
                pass
        return f"{platform.node()}|{platform.system()}|{uuid.getnode()}"

    def spawn_isolated(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
        extra_env: Optional[Dict[str, str]] = None,
        log_dir: Optional[Path] = None,
        prefer_backend: str = "auto",
    ) -> Any:
        from .adapter import spawn_native_isolated

        return spawn_native_isolated(
            manifest, bundle_dir, scratch_dir, port, session_token, extra_env=extra_env, log_dir=log_dir
        )


class LinuxSandboxAdapter(SandboxAdapter):
    platform_name = "linux"

    def probe_capabilities(self, target_drive: str | Path | None = None) -> Dict[str, Any]:
        vm = psutil.virtual_memory()
        total_ram_gb = round(vm.total / (1024 ** 3), 2)
        free_ram_gb = round(vm.available / (1024 ** 3), 2)
        disk_path = Path(target_drive) if target_drive else Path("/")
        free_disk_gb = round(shutil.disk_usage(str(disk_path)).free / (1024 ** 3), 2)

        os_info = _read_linux_os_release()
        crun_path = shutil.which("crun")
        runc_path = shutil.which("runc")
        bwrap_path = shutil.which("bwrap")
        nft_path = shutil.which("nft")
        qemu_path = shutil.which("qemu-system-x86_64")
        kvm_ok = Path("/dev/kvm").exists()
        cgroup_v2 = Path("/sys/fs/cgroup/cgroup.controllers").is_file()
        userns_ok = True
        clone_flag = Path("/proc/sys/kernel/unprivileged_userns_clone")
        if clone_flag.is_file():
            try:
                userns_ok = clone_flag.read_text(encoding="utf-8").strip() == "1"
            except OSError:
                userns_ok = False
        secret_tool = shutil.which("secret-tool")

        tier2_blockers: List[str] = []
        if not kvm_ok:
            tier2_blockers.append("/dev/kvm is not available (enable VT-x/AMD-V or KVM nesting).")
        if not qemu_path:
            tier2_blockers.append("qemu-system-x86_64 is not installed.")
        if free_ram_gb < 2.0:
            tier2_blockers.append(f"Low RAM headroom ({free_ram_gb} GB free; Tier 2 KVM guest wants >= 2.0 GB free).")
        if free_disk_gb < 10.0:
            tier2_blockers.append(f"Low free disk ({free_disk_gb} GB free; Tier 2 VM image wants >= 10 GB free).")

        backends: List[str] = ["posix-rlimit"]
        if bwrap_path:
            backends.insert(0, "bubblewrap")
        if runc_path:
            backends.insert(0, "runc-oci")
        if crun_path:
            backends.insert(0, "crun-oci")
        tier2_available = len(tier2_blockers) == 0
        if tier2_available:
            backends.append("qemu-kvm")

        return {
            "platform": "linux",
            "os": os_info,
            "memory": {"total_gb": total_ram_gb, "free_gb": free_ram_gb},
            "disk": {"path": str(disk_path), "free_gb": free_disk_gb},
            "tools": {
                "crun": crun_path,
                "runc": runc_path,
                "bubblewrap": bwrap_path,
                "nftables": nft_path,
                "qemu_kvm": qemu_path if kvm_ok else None,
                "kvm_device": "/dev/kvm" if kvm_ok else None,
                "secret_tool": secret_tool,
                "wayland_display": os.environ.get("WAYLAND_DISPLAY") or None,
                "cgroup_v2": cgroup_v2,
                "unprivileged_userns": userns_ok,
            },
            "tier1_available": True,
            "tier2_available": tier2_available,
            "tier2_blockers": tier2_blockers,
            "available_backends": backends,
            "recommended_default_tier": "tier1a-linux-rootless",
            "secrets_vault_backend": "secret-service" if secret_tool else "env-allowlist",
            "vtx_help_note": (
                "Enable KVM virtualization (/dev/kvm) and install qemu-system-x86_64 to unlock Tier 2 Linux MicroVM isolation."
                if not kvm_ok or not qemu_path
                else ""
            ),
        }

    def build_isolation_plan(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
    ) -> Dict[str, Any]:
        from .adapter import generate_linux_oci_config

        bdir = Path(bundle_dir).resolve()
        rf = bdir / "rootfs"
        sc = Path(scratch_dir).resolve()
        safe_env = _build_safe_env(manifest, sc, port, session_token, "linux")
        cmd = _resolve_command(manifest, rf)
        oci = generate_linux_oci_config(manifest, rootfs_rel="rootfs")
        bwrap_cmd = build_linux_bwrap_command(manifest, rf, sc, cmd, safe_env, allow_wayland=True)
        chosen = "crun-oci" if shutil.which("crun") else ("runc-oci" if shutil.which("runc") else ("bubblewrap" if shutil.which("bwrap") else "posix-rlimit"))
        return {
            "platform": "linux",
            "backend": chosen,
            "app_id": manifest["id"],
            "oci_config": oci,
            "bubblewrap_command": bwrap_cmd,
            "network_policy": self.build_network_policy_script(
                manifest.get("namespace", "default"),
                egress_mode=manifest["security"]["egress_mode"],
            ),
            "secrets_vault_backend": "secret-service",
            "x11_allowed": False,
        }

    def build_network_policy_script(
        self,
        ns_id: str,
        egress_mode: str = "deny-all",
        allowed_ports: Optional[List[int]] = None,
        block_loopback: bool = False,
    ) -> Dict[str, Any]:
        return build_linux_nftables_plan(ns_id, egress_mode=egress_mode, allowed_tcp_ports=allowed_ports, block_loopback=block_loopback)

    def build_tier2_vm_plan(
        self,
        app_id: str,
        payload_path: Path,
        out_path: Path,
        memory_mb: int = 2048,
        cpus: int = 2,
        allow_networking: bool = False,
    ) -> Dict[str, Any]:
        net_args = ["-netdev", "user,id=n0,restrict=on", "-device", "virtio-net-pci,netdev=n0"] if not allow_networking else ["-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0"]
        kvm_ok = Path("/dev/kvm").exists()
        cmd = [
            "qemu-system-x86_64",
            *(["-enable-kvm", "-cpu", "host"] if kvm_ok else ["-accel", "tcg"]),
            "-m", str(max(1024, int(memory_mb))),
            "-smp", str(max(1, int(cpus))),
            "-drive", f"file={Path(payload_path).resolve()},if=virtio,snapshot=on",
            "-vga", "virtio",
            "-display", "none",
            "-usb",
            "-no-reboot",
            *net_args,
        ]
        plan = {
            "platform": "linux",
            "backend": "qemu-kvm" if kvm_ok else "qemu-tcg",
            "app_id": app_id,
            "command": cmd,
            "snapshot_disposable": True,
            "networking": allow_networking,
            "can_launch_now": bool(shutil.which("qemu-system-x86_64")) and kvm_ok,
            "blockers": [] if (shutil.which("qemu-system-x86_64") and kvm_ok) else ["Requires /dev/kvm and qemu-system-x86_64"],
        }
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(json.dumps(plan, indent=2), encoding="utf-8")
        return plan

    def get_machine_id(self) -> str:
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            if os.path.isfile(p):
                try:
                    txt = Path(p).read_text(encoding="utf-8").strip()
                    if txt:
                        return txt
                except OSError:
                    pass
        return f"{platform.node()}|{platform.system()}|{uuid.getnode()}"

    def spawn_isolated(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
        extra_env: Optional[Dict[str, str]] = None,
        log_dir: Optional[Path] = None,
        prefer_backend: str = "auto",
    ) -> Any:
        from .adapter import RunningProcess, generate_linux_oci_config

        bdir = Path(bundle_dir).resolve()
        rf = bdir / "rootfs"
        sc = Path(scratch_dir).resolve()
        sc.mkdir(parents=True, exist_ok=True)
        safe_env = _build_safe_env(manifest, sc, port, session_token, "linux", extra_env=extra_env)
        cmd = _resolve_command(manifest, rf)
        ram_mb = int(manifest["resources"]["ram_mb"])
        pids_limit = int(manifest["resources"].get("pids_limit", 16))
        out_t, err_t, log_handles = _open_log_targets(log_dir, manifest["id"])

        mode = prefer_backend if prefer_backend != "auto" else os.environ.get("TIFALAB_POSIX_SANDBOX", "auto").strip().lower()
        bwrap_bin = shutil.which("bwrap")
        oci_bin = shutil.which("crun") or shutil.which("runc")

        launch_cmd = cmd
        backend_label = "linux-posix-rlimit"
        use_preexec: Optional[Callable[[], None]] = _make_posix_preexec(ram_mb, pids_limit)
        if mode in ("auto", "bubblewrap", "bwrap") and bwrap_bin and sys.platform.startswith("linux"):
            apparmor_restrict = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            aa_blocked = False
            if apparmor_restrict.is_file():
                try:
                    aa_blocked = apparmor_restrict.read_text(encoding="utf-8").strip() == "1"
                except OSError:
                    aa_blocked = False
            # Explicit bubblewrap always runs bwrap; auto mode skips --unshare-net when host loopback port > 0
            # or when Ubuntu AppArmor blocks unprivileged user namespaces.
            if mode in ("bubblewrap", "bwrap"):
                launch_cmd = build_linux_bwrap_command(manifest, rf, sc, cmd, safe_env, allow_wayland=True)
                backend_label = "linux-bubblewrap"
            elif manifest["security"]["egress_mode"] == "deny-all" and int(port) == 0 and not aa_blocked:
                launch_cmd = build_linux_bwrap_command(manifest, rf, sc, cmd, safe_env, allow_wayland=True)
                backend_label = "linux-bubblewrap"
        elif mode in ("crun", "runc", "oci") and oci_bin and sys.platform.startswith("linux"):
            oci_cfg = generate_linux_oci_config(manifest, rootfs_rel=str(rf))
            cfg_path = sc / "oci_config.json"
            cfg_path.write_text(json.dumps(oci_cfg, indent=2), encoding="utf-8")
            cid = f"tfl-{_sanitize_token(manifest['id'])}-{os.getpid()}"
            launch_cmd = [oci_bin, "run", "--bundle", str(sc), cid]
            backend_label = f"linux-{Path(oci_bin).name}-oci"

        proc = subprocess.Popen(
            launch_cmd,
            cwd=str(rf),
            env=safe_env,
            stdout=out_t,
            stderr=err_t,
            shell=False,
            preexec_fn=use_preexec if os.name == "posix" else None,
        )
        return RunningProcess(
            manifest["id"], proc, port, session_token, sc, job=None, log_handles=log_handles, isolation_backend=backend_label
        )


class MacOSSandboxAdapter(SandboxAdapter):
    platform_name = "macos"

    def probe_capabilities(self, target_drive: str | Path | None = None) -> Dict[str, Any]:
        vm = psutil.virtual_memory()
        total_ram_gb = round(vm.total / (1024 ** 3), 2)
        free_ram_gb = round(vm.available / (1024 ** 3), 2)
        disk_path = Path(target_drive) if target_drive else Path("/")
        free_disk_gb = round(shutil.disk_usage(str(disk_path)).free / (1024 ** 3), 2)

        os_info = _read_macos_os_info()
        sb_bin = shutil.which("sandbox-exec") or ("/usr/bin/sandbox-exec" if Path("/usr/bin/sandbox-exec").is_file() else None)
        pf_bin = shutil.which("pfctl") or ("/sbin/pfctl" if Path("/sbin/pfctl").is_file() else None)
        qemu_bin = shutil.which("qemu-system-aarch64") or shutil.which("qemu-system-x86_64")
        keychain_bin = shutil.which("security")
        hv_ok = bool(os_info.get("hypervisor_present"))

        tier2_blockers: List[str] = []
        if not hv_ok:
            tier2_blockers.append("Hypervisor.framework (kern.hv_support) is unavailable on this host.")
        if not qemu_bin:
            tier2_blockers.append("QEMU (qemu-system-aarch64 / qemu-system-x86_64) is not installed.")
        if free_ram_gb < 2.5:
            tier2_blockers.append(f"Low RAM headroom ({free_ram_gb} GB free; Tier 2 VM wants >= 2.5 GB free).")
        if free_disk_gb < 10.0:
            tier2_blockers.append(f"Low free disk ({free_disk_gb} GB free; Tier 2 VM wants >= 10 GB free).")

        backends: List[str] = ["posix-rlimit"]
        if sb_bin:
            backends.insert(0, "seatbelt")
        tier2_available = len(tier2_blockers) == 0
        if tier2_available:
            backends.append("qemu-hvf")

        return {
            "platform": "macos",
            "os": os_info,
            "memory": {"total_gb": total_ram_gb, "free_gb": free_ram_gb},
            "disk": {"path": str(disk_path), "free_gb": free_disk_gb},
            "tools": {
                "sandbox_exec": sb_bin,
                "pfctl": pf_bin,
                "qemu_hvf": qemu_bin if hv_ok else None,
                "hypervisor_framework": hv_ok,
                "keychain_cli": keychain_bin,
            },
            "tier1_available": True,
            "tier2_available": tier2_available,
            "tier2_blockers": tier2_blockers,
            "available_backends": backends,
            "recommended_default_tier": "tier1a-macos-seatbelt" if sb_bin else "tier1a-posix-rlimit",
            "secrets_vault_backend": "macos-keychain" if keychain_bin else "env-allowlist",
            "vtx_help_note": (
                "Install QEMU (`brew install qemu`) on a Mac with Hypervisor.framework support to unlock Tier 2 HVF VM isolation."
                if tier2_blockers
                else ""
            ),
        }

    def build_isolation_plan(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
    ) -> Dict[str, Any]:
        bdir = Path(bundle_dir).resolve()
        rf = bdir / "rootfs"
        sc = Path(scratch_dir).resolve()
        profile = generate_macos_seatbelt_profile(manifest, rf, sc)
        sb_bin = shutil.which("sandbox-exec") or ("/usr/bin/sandbox-exec" if Path("/usr/bin/sandbox-exec").is_file() else None)
        return {
            "platform": "macos",
            "backend": "seatbelt" if sb_bin else "posix-rlimit",
            "app_id": manifest["id"],
            "seatbelt_profile": profile,
            "network_policy": self.build_network_policy_script(
                manifest.get("namespace", "default"),
                egress_mode=manifest["security"]["egress_mode"],
            ),
            "secrets_vault_backend": "macos-keychain",
        }

    def build_network_policy_script(
        self,
        ns_id: str,
        egress_mode: str = "deny-all",
        allowed_ports: Optional[List[int]] = None,
        block_loopback: bool = False,
    ) -> Dict[str, Any]:
        return build_macos_pf_plan(ns_id, egress_mode=egress_mode, allowed_tcp_ports=allowed_ports, block_loopback=block_loopback)

    def build_tier2_vm_plan(
        self,
        app_id: str,
        payload_path: Path,
        out_path: Path,
        memory_mb: int = 2048,
        cpus: int = 2,
        allow_networking: bool = False,
    ) -> Dict[str, Any]:
        is_arm = platform.machine().lower() in ("arm64", "aarch64")
        qemu_name = "qemu-system-aarch64" if is_arm else "qemu-system-x86_64"
        qemu_bin = shutil.which(qemu_name)
        hv_ok = bool(_read_macos_os_info().get("hypervisor_present"))
        net_args = ["-netdev", "user,id=n0,restrict=on", "-device", "virtio-net-pci,netdev=n0"] if not allow_networking else ["-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0"]
        cmd = [
            qemu_name,
            *(["-accel", "hvf"] if hv_ok else ["-accel", "tcg"]),
            "-m", str(max(1024, int(memory_mb))),
            "-smp", str(max(1, int(cpus))),
            *(["-M", "virt", "-cpu", "host" if hv_ok else "cortex-a72"] if is_arm else []),
            "-drive", f"file={Path(payload_path).resolve()},if=virtio,snapshot=on",
            "-display", "none",
            "-no-reboot",
            *net_args,
        ]
        plan = {
            "platform": "macos",
            "backend": "qemu-hvf" if hv_ok else "qemu-tcg",
            "app_id": app_id,
            "command": cmd,
            "snapshot_disposable": True,
            "networking": allow_networking,
            "can_launch_now": bool(qemu_bin) and hv_ok,
            "blockers": [] if (qemu_bin and hv_ok) else [f"Requires Hypervisor.framework and {qemu_name}"],
        }
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(json.dumps(plan, indent=2), encoding="utf-8")
        return plan

    def get_machine_id(self) -> str:
        if sys.platform == "darwin":
            try:
                proc = subprocess.run(
                    ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', proc.stdout)
                    if m:
                        return m.group(1).strip()
            except Exception:
                pass
        return f"{platform.node()}|{platform.system()}|{uuid.getnode()}"

    def spawn_isolated(
        self,
        manifest: Dict[str, Any],
        bundle_dir: Path,
        scratch_dir: Path,
        port: int,
        session_token: str,
        extra_env: Optional[Dict[str, str]] = None,
        log_dir: Optional[Path] = None,
        prefer_backend: str = "auto",
    ) -> Any:
        from .adapter import RunningProcess

        bdir = Path(bundle_dir).resolve()
        rf = bdir / "rootfs"
        sc = Path(scratch_dir).resolve()
        sc.mkdir(parents=True, exist_ok=True)
        safe_env = _build_safe_env(manifest, sc, port, session_token, "macos", extra_env=extra_env)
        cmd = _resolve_command(manifest, rf)
        ram_mb = int(manifest["resources"]["ram_mb"])
        pids_limit = int(manifest["resources"].get("pids_limit", 16))
        out_t, err_t, log_handles = _open_log_targets(log_dir, manifest["id"])

        mode = prefer_backend if prefer_backend != "auto" else os.environ.get("TIFALAB_POSIX_SANDBOX", "auto").strip().lower()
        sb_bin = shutil.which("sandbox-exec") or ("/usr/bin/sandbox-exec" if Path("/usr/bin/sandbox-exec").is_file() else None)

        launch_cmd = cmd
        backend_label = "macos-posix-rlimit"
        if mode in ("auto", "seatbelt", "sandbox-exec") and sb_bin and sys.platform == "darwin":
            profile_path = sc / f"{_sanitize_token(manifest['id'])}.sb"
            profile_path.write_text(generate_macos_seatbelt_profile(manifest, rf, sc), encoding="utf-8")
            launch_cmd = [sb_bin, "-f", str(profile_path), *cmd]
            backend_label = "macos-seatbelt"

        proc = subprocess.Popen(
            launch_cmd,
            cwd=str(rf),
            env=safe_env,
            stdout=out_t,
            stderr=err_t,
            shell=False,
            preexec_fn=_make_posix_preexec(ram_mb, pids_limit) if os.name == "posix" else None,
        )
        return RunningProcess(
            manifest["id"], proc, port, session_token, sc, job=None, log_handles=log_handles, isolation_backend=backend_label
        )


def get_sandbox_adapter(platform_override: Optional[str] = None) -> SandboxAdapter:
    """Return the active OS SandboxAdapter (`windows`, `linux`, or `macos`)."""
    raw = (platform_override or sys.platform).strip().lower()
    if raw in ("win32", "windows", "win"):
        return WindowsSandboxAdapter()
    if raw.startswith("darwin") or raw in ("macos", "mac", "osx"):
        return MacOSSandboxAdapter()
    return LinuxSandboxAdapter()


def terminate_posix_process_group(pid: int, sig: int = signal.SIGTERM) -> None:
    """Send signal cleanly to a POSIX process group created via `os.setsid()`."""
    if os.name != "posix":
        return
    try:
        pgid = os.getpgid(int(pid))
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass
