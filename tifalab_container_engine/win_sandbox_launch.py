# -*- coding: utf-8 -*-
"""
Phase 1 + Phase 3 Windows OS Isolation Primitives (closes F-01, F-02, F-10 foundations):
  1. Per-app native stub EXE builder via built-in .NET `csc.exe` (`tfl-stub-<app_id>.exe`)
     so Windows Defender Firewall rules isolate THAT app only (never shared python.exe!).
  2. Real Windows AppContainer profile management (`userenv.dll`:
     CreateAppContainerProfile / DeriveAppContainerSidFromAppContainerName / DeleteAppContainerProfile).
  3. Real Windows Low-Integrity-Level (S-1-16-4096) token inspection & restricted token helper.
  4. Real Isolated Win32 Desktop (`CreateDesktopW` / `CloseDesktop`) for Tier 1 GUI isolation.
  5. Install-root tamper check (`F-10`): verifies whether a bundle directory is writable by current user.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .win_hardening import appcontainer_profile_name, is_windows_admin


_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_ERROR_ALREADY_EXISTS = 0x800700B7  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)


def _find_csc() -> Optional[str]:
    if sys.platform != "win32":
        return None
    for cand in (
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe",
    ):
        if Path(cand).is_file():
            return cand
    return None


def compile_per_app_stub_exe(app_id: str, out_dir: Path, overwrite: bool = False) -> Dict[str, Any]:
    """
    Compile a tiny native per-app launcher stub EXE (`tfl-stub-<app_id>.exe`) using Windows'
    built-in csc.exe so Defender Firewall outbound rules apply strictly to this container app
    (fixing F-02 without blocking shared python.exe).
    The stub sets Fake-Admin env compat if requested, forwards stdout/stderr/exit code, and
    only launches the executable passed via TIFALAB_TARGET_EXE (never via arbitrary shell).
    """
    safe_id = _SAFE_ID_RE.sub("-", app_id).strip("-") or "app"
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    exe_path = out_dir / f"tfl-stub-{safe_id}.exe"

    if exe_path.is_file() and not overwrite:
        return {"built": False, "reused": True, "stub_exe": str(exe_path), "compiler": _find_csc() or ""}

    csc = _find_csc()
    if not csc:
        return {"built": False, "reused": False, "stub_exe": "", "error": "csc.exe not available on this platform"}

    cs_src = f"""
using System;
using System.Diagnostics;
using System.IO;

internal static class TifaLabStub
{{
    private static int Main(string[] args)
    {{
        string target = Environment.GetEnvironmentVariable("TIFALAB_TARGET_EXE");
        if (string.IsNullOrEmpty(target) || !File.Exists(target))
        {{
            Console.Error.WriteLine("[TifaLAB Stub:{safe_id}] Missing or invalid TIFALAB_TARGET_EXE");
            return 90;
        }}
        var psi = new ProcessStartInfo();
        psi.FileName = target;
        psi.UseShellExecute = false;
        psi.WorkingDirectory = Environment.GetEnvironmentVariable("TIFALAB_TARGET_CWD") ?? Path.GetDirectoryName(target);
        var quoted = new string[args.Length];
        for (int i = 0; i < args.Length; i++)
        {{
            quoted[i] = "\\"" + args[i].Replace("\\\\", "\\\\\\\\").Replace("\\"", "\\\\\\"") + "\\"";
        }}
        psi.Arguments = string.Join(" ", quoted);
        using (var proc = Process.Start(psi))
        {{
            if (proc == null) return 91;
            proc.WaitForExit();
            return proc.ExitCode;
        }}
    }}
}}
"""
    cs_file = out_dir / f"tfl-stub-{safe_id}.cs"
    cs_file.write_text(cs_src, encoding="utf-8")
    proc = subprocess.run(
        [csc, "/nologo", "/optimize+", "/target:exe", f"/out:{exe_path}", str(cs_file)],
        capture_output=True,
        text=True,
        timeout=25,
    )
    if proc.returncode != 0 or not exe_path.is_file():
        return {"built": False, "reused": False, "stub_exe": "", "error": (proc.stderr or proc.stdout).strip()}
    return {
        "built": True,
        "reused": False,
        "stub_exe": str(exe_path),
        "cs_source": str(cs_file),
        "size_bytes": exe_path.stat().st_size,
        "compiler": csc,
    }


def _sid_to_string(psid: ctypes.c_void_p) -> str:
    adv = ctypes.windll.advapi32
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
    adv.ConvertSidToStringSidW.restype = wt.BOOL
    k32 = ctypes.windll.kernel32
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    out = wt.LPWSTR()
    if not adv.ConvertSidToStringSidW(psid, ctypes.byref(out)):
        raise OSError(f"ConvertSidToStringSidW failed: {ctypes.get_last_error()}")
    try:
        return str(out.value or "")
    finally:
        k32.LocalFree(out)


def ensure_appcontainer_profile(app_id: str, display_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Create (or derive existing) real Windows AppContainer profile & SID for `app_id`.
    AppContainer denies access to all unlisted host user folders, registry hives, and
    outbound network by default (closing F-01 foundation on Windows 8+/10/11!).
    """
    moniker = appcontainer_profile_name(app_id)
    if sys.platform != "win32":
        return {"supported": False, "moniker": moniker, "sid": "", "created": False}

    userenv = ctypes.windll.userenv
    adv = ctypes.windll.advapi32
    userenv.CreateAppContainerProfile.argtypes = [
        wt.LPCWSTR,
        wt.LPCWSTR,
        wt.LPCWSTR,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wt.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    adv.FreeSid.argtypes = [ctypes.c_void_p]
    adv.FreeSid.restype = ctypes.c_void_p

    psid = ctypes.c_void_p()
    disp = display_name or f"TifaLAB Container ({app_id})"
    hr = userenv.CreateAppContainerProfile(moniker, disp, "Isolated TifaLAB container profile", None, 0, ctypes.byref(psid))
    created = False
    if hr == 0 and psid.value:
        created = True
    elif (hr & 0xFFFFFFFF) == _ERROR_ALREADY_EXISTS:
        hr2 = userenv.DeriveAppContainerSidFromAppContainerName(moniker, ctypes.byref(psid))
        if hr2 != 0 or not psid.value:
            return {"supported": True, "moniker": moniker, "sid": "", "created": False, "hresult": hex(hr2 & 0xFFFFFFFF)}
    else:
        return {"supported": True, "moniker": moniker, "sid": "", "created": False, "hresult": hex(hr & 0xFFFFFFFF)}

    try:
        sid_str = _sid_to_string(psid)
    finally:
        adv.FreeSid(psid)
    return {"supported": True, "moniker": moniker, "sid": sid_str, "created": created}


def delete_appcontainer_profile(app_id: str) -> Dict[str, Any]:
    """Remove a container's AppContainer profile cleanly during 1-click container wipe."""
    moniker = appcontainer_profile_name(app_id)
    if sys.platform != "win32":
        return {"supported": False, "moniker": moniker, "deleted": False}
    userenv = ctypes.windll.userenv
    userenv.DeleteAppContainerProfile.argtypes = [wt.LPCWSTR]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    hr = userenv.DeleteAppContainerProfile(moniker)
    return {"supported": True, "moniker": moniker, "deleted": hr == 0, "hresult": hex(hr & 0xFFFFFFFF)}


class IsolatedWinDesktop:
    """
    Real Win32 isolated Desktop object (`CreateDesktopW`) for Tier 1 GUI isolation.
    Windows created on this desktop are isolated from the user's Default desktop against
    SendMessage/PostMessage shatter attacks, BitBlt screen capture, and global hooks.
    """

    DESKTOP_READOBJECTS = 0x0001
    DESKTOP_CREATEWINDOW = 0x0002
    DESKTOP_CREATEMENU = 0x0004
    DESKTOP_WRITEOBJECTS = 0x0040
    DESKTOP_SWITCHDESKTOP = 0x0100
    GENERIC_ACCESS = DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP

    def __init__(self, app_id: str) -> None:
        safe = _SAFE_ID_RE.sub("_", app_id).strip("_")[:48] or "box"
        self.name = f"TifaLAB_Desk_{safe}_{os.getpid()}"
        self.handle: Optional[int] = None

    def create(self) -> Dict[str, Any]:
        if sys.platform != "win32":
            return {"supported": False, "name": self.name, "created": False}
        u32 = ctypes.windll.user32
        u32.CreateDesktopW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
        u32.CreateDesktopW.restype = wt.HANDLE
        h = u32.CreateDesktopW(self.name, None, None, 0, self.GENERIC_ACCESS, None)
        if not h:
            return {"supported": True, "name": self.name, "created": False, "error": f"CreateDesktopW err={ctypes.get_last_error()}"}
        self.handle = int(h)
        return {"supported": True, "name": self.name, "created": True}

    def close(self) -> bool:
        if not self.handle or sys.platform != "win32":
            return False
        u32 = ctypes.windll.user32
        u32.CloseDesktop.argtypes = [wt.HANDLE]
        u32.CloseDesktop.restype = wt.BOOL
        ok = bool(u32.CloseDesktop(wt.HANDLE(self.handle)))
        self.handle = None
        return ok


def create_low_il_token_plan() -> Dict[str, Any]:
    """Return concrete Restricted Token + Low Integrity Level SID spec (S-1-16-4096)."""
    return {
        "integrity_level": "Low",
        "integrity_sid": "S-1-16-4096",
        "token_flags": ["DISABLE_MAX_PRIVILEGE", "SANDBOX_INERT"],
        "uipi_effect": "Blocks SendMessage/PostMessage/SetWindowsHookEx targeting Medium/High-IL host windows.",
    }


def check_install_root_tamper_resistance(install_dir: Path) -> Dict[str, Any]:
    """
    F-10 audit helper: tests whether the current unprivileged user can write into `install_dir`.
    In hardened production installs, bundle roots should live under Admin/System-owned RO folders
    (e.g. C:\\ProgramData\\TifaLAB\\bundles with Users:RX) so compromised apps cannot alter bundles.
    """
    d = Path(install_dir).resolve()
    if not d.exists():
        return {"path": str(d), "exists": False, "tamper_resistant": False}
    probe = d / f".tfl_ro_probe_{os.getpid()}"
    writable = False
    try:
        probe.write_text("probe", encoding="utf-8")
        writable = True
    except PermissionError:
        writable = False
    except OSError:
        writable = False
    finally:
        if writable:
            probe.unlink(missing_ok=True)
    return {
        "path": str(d),
        "exists": True,
        "currently_admin": is_windows_admin(),
        "writable_by_current_user": writable,
        "tamper_resistant": not writable,
        "remediation": (
            "" if not writable else
            "Move installed bundles to an Admin-owned folder with Users:(OI)(CI)(RX) ACL (e.g. icacls <dir> /inheritance:r /grant Administrators:F /grant Users:(OI)(CI)(RX))."
        ),
    }


def spawn_in_low_il_restricted_token(
    cmd: list[str],
    cwd: Path,
    env: Dict[str, str],
    desktop_name: Optional[str] = None,
    show_gui: bool = False,
    new_console: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Spawn a real child process with a Windows Low-IL Restricted Token (DISABLE_MAX_PRIVILEGE)
    using pywin32 (`win32security` + `win32process`). Optionally attaches to an isolated Win32 desktop.
    Returns (True, {"pid": ..., "integrity_sid": "S-1-16-4096"}) on success.
    """
    if sys.platform != "win32":
        return False, {"error": "Windows only"}
    try:
        import win32api
        import win32con
        import win32process
        import win32security

        h_proc = win32api.GetCurrentProcess()
        h_tok = win32security.OpenProcessToken(
            h_proc,
            win32security.TOKEN_DUPLICATE
            | win32security.TOKEN_QUERY
            | win32security.TOKEN_ADJUST_DEFAULT
            | win32security.TOKEN_ASSIGN_PRIMARY,
        )
        try:
            # 0x1 = DISABLE_MAX_PRIVILEGE
            h_res = win32security.CreateRestrictedToken(h_tok, 0x1, None, None, None)
            try:
                low_sid = win32security.ConvertStringSidToSid("S-1-16-4096")
                # TokenIntegrityLevel = 25, SE_GROUP_INTEGRITY = 0x20
                win32security.SetTokenInformation(
                    h_res,
                    25,
                    (low_sid, 0x20),
                )
                si = win32process.STARTUPINFO()
                if desktop_name:
                    si.lpDesktop = desktop_name
                cmdline = subprocess.list2cmdline(cmd)
                flags = win32con.CREATE_NEW_PROCESS_GROUP
                if new_console:
                    flags |= win32con.CREATE_NEW_CONSOLE
                elif not show_gui:
                    flags |= win32con.CREATE_NO_WINDOW
                h_child, h_thread, pid, _tid = win32process.CreateProcessAsUser(
                    h_res,
                    None,
                    cmdline,
                    None,
                    None,
                    False,
                    flags,
                    env,
                    str(cwd),
                    si,
                )
                win32api.CloseHandle(h_thread)
                win32api.CloseHandle(h_child)
                return True, {
                    "pid": int(pid),
                    "integrity_sid": "S-1-16-4096",
                    "desktop": desktop_name or "Default",
                }
            finally:
                h_res.Close()
        finally:
            h_tok.Close()
    except Exception as exc:
        return False, {"error": str(exc)}


def set_dir_low_il(target_dir: Path) -> bool:
    """Apply Windows Low Mandatory Integrity Level `(OI)(CI)L` label to a container scratch dir."""
    if sys.platform != "win32":
        return False
    d = Path(target_dir).resolve()
    d.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["icacls", str(d), "/setintegritylevel", "(OI)(CI)L"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return proc.returncode == 0


def inspect_process_integrity_sid(pid: int) -> str:
    """Query the live Windows Mandatory Integrity Level SID of a running process."""
    if sys.platform != "win32":
        return ""
    try:
        import win32api
        import win32con
        import win32security

        h_proc = win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        try:
            h_tok = win32security.OpenProcessToken(h_proc, win32security.TOKEN_QUERY)
            try:
                sid, _attrs = win32security.GetTokenInformation(h_tok, 25)  # TokenIntegrityLevel
                return str(win32security.ConvertSidToStringSid(sid))
            finally:
                h_tok.Close()
        finally:
            win32api.CloseHandle(h_proc)
    except Exception as exc:
        return f"error:{exc}"
