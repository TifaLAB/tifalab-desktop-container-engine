# -*- coding: utf-8 -*-
"""
Phase 0 Pre-Flight Capability & Third-Party Installer Risk Scanner.

Detects:
  1. Real host isolation readiness (OS edition/build, CPU cores, RAM/disk free,
     BIOS VT-x VirtualizationFirmwareEnabled, Windows Sandbox, Hyper-V,
     Sandboxie-Plus SbieSvc/Start.exe, built-in .NET csc.exe compiler).
  2. Static PE / Installer risk profile using `pefile` (without executing the binary!):
     - architecture (x86/x64/arm64)
     - embedded manifest requestedExecutionLevel (asInvoker / requireAdministrator)
     - Authenticode signature table presence (SECURITY data directory)
     - installer framework hint (Inno Setup, NSIS, WiX/MSI, Squirrel/Electron)
     - privileged / driver / GUI-snoop / HWID-probe imports
     - sibling or embedded `.sys` driver files
     - recommended tier: tier1a-win-box | tier1b-install-bubble | tier2-microvm-gui
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil


_REQ_EXEC_RE = re.compile(r'requestedExecutionLevel[^>]*level=["\']([^"\']+)["\']', re.IGNORECASE)

_IMPORT_RISK_MAP: Dict[str, tuple[str, int, str]] = {
    # Driver / SCM / Persistence -> escalates toward Tier 2!
    "zwloaddriver": ("kernel_driver", 45, "Loads kernel driver directly"),
    "ntloaddriver": ("kernel_driver", 45, "Loads kernel driver directly"),
    "openscmanagerw": ("windows_service", 25, "Connects to Service Control Manager"),
    "openscmanagera": ("windows_service", 25, "Connects to Service Control Manager"),
    "createservicew": ("windows_service", 35, "Installs Windows Service or driver"),
    "createservicea": ("windows_service", 35, "Installs Windows Service or driver"),
    "startservicew": ("windows_service", 20, "Starts Windows Service"),
    # Elevation / Admin checks -> Tier 1B Fake-Admin Bubble
    "isuseranadmin": ("elevation_check", 12, "Checks Administrator privilege"),
    "checktokenmembership": ("elevation_check", 10, "Checks token group membership"),
    "shellexecuteexw": ("elevation_spawn", 10, "May spawn elevated child process"),
    # GUI Snooping / Keylogging -> GUI Isolation Guard
    "setwindowshookexw": ("gui_hook", 22, "Installs global window/keyboard hook"),
    "setwindowshookexa": ("gui_hook", 22, "Installs global window/keyboard hook"),
    "getasynckeystate": ("key_poll", 12, "Polls async keyboard state"),
    "bitblt": ("screen_capture", 15, "Reads screen/window bitmap pixels"),
    "printwindow": ("screen_capture", 12, "Captures window contents"),
    "getclipboarddata": ("clipboard_read", 10, "Reads host clipboard"),
    # Hardware Fingerprinting / Devices -> Smart HW Approval Popup
    "getadaptersaddresses": ("hw_network", 10, "Queries network adapters / MAC address"),
    "getadaptersinfo": ("hw_network", 10, "Queries network adapters / MAC address"),
    "getsystemfirmwaretable": ("hw_identity", 14, "Reads SMBIOS/BIOS firmware tables"),
    "deviceiocontrol": ("hw_storage_or_usb", 12, "Queries raw disk/device IOCTL properties"),
    "getvolumeinformationw": ("hw_storage", 8, "Reads disk volume serial number"),
    "setupdigetclassdevsw": ("hw_peripherals", 12, "Enumerates USB/HID/hardware devices"),
    "capcreatecapturewindoww": ("privacy_camera", 25, "Opens webcam capture"),
    "waveinopen": ("privacy_mic", 22, "Opens microphone recording stream"),
    # Registry / System writes -> CoW Overlay
    "regcreatekeyexw": ("registry_write", 6, "Creates/writes registry keys"),
    "regsetvalueexw": ("registry_write", 6, "Modifies registry values"),
}

_INSTALLER_MARKERS: List[tuple[bytes, str]] = [
    (b"Inno Setup", "inno-setup"),
    (b"NullsoftInst", "nsis"),
    (b"Nullsoft Install System", "nsis"),
    (b"WixBundle", "wix"),
    (b"WiX Toolset", "wix"),
    (b"Squirrel.Windows", "squirrel-electron"),
    (b"Update.exe", "squirrel-electron"),
]

_ELF_MACHINES: Dict[int, str] = {
    0x03: "x86",
    0x28: "arm",
    0x3E: "x64",
    0xB7: "arm64",
    0xF3: "riscv64",
}

_MACHO_CPUTYPES: Dict[int, str] = {
    0x00000007: "x86",
    0x01000007: "x64",
    0x0000000C: "arm",
    0x0100000C: "arm64",
}

_ELF_RISK_MARKERS: List[tuple[bytes, str, int, str]] = [
    (b"init_module", "kernel_driver", 45, "Loads Linux kernel module"),
    (b"finit_module", "kernel_driver", 45, "Loads Linux kernel module from file descriptor"),
    (b"delete_module", "kernel_driver", 30, "Unloads Linux kernel module"),
    (b"ptrace", "process_inject", 25, "Attaches to or modifies another process"),
    (b"umount2", "linux_mount", 20, "Unmounts filesystems"),
    (b"capset", "capability_change", 22, "Modifies Linux process capabilities"),
    (b"setuid", "elevation_check", 18, "Changes process user ID"),
    (b"setgid", "elevation_check", 12, "Changes process group ID"),
    (b"XOpenDisplay", "gui_hook", 22, "Connects to X11 display (no Wayland isolation)"),
    (b"XGrabKeyboard", "gui_hook", 25, "Grabs global X11 keyboard input"),
    (b"dlopen", "dynamic_load", 8, "Dynamically loads shared libraries"),
    (b"getifaddrs", "hw_network", 10, "Enumerates network interfaces / addresses"),
    (b"/etc/machine-id", "hw_identity", 14, "Reads host Linux machine-id"),
    (b"/sys/class/dmi/id", "hw_identity", 14, "Reads DMI/SMBIOS firmware tables"),
    (b"ioperm", "hw_storage_or_usb", 22, "Requests direct I/O port access"),
    (b"iopl", "hw_storage_or_usb", 22, "Raises I/O privilege level"),
    (b"/dev/video", "privacy_camera", 25, "Opens webcam video device"),
    (b"snd_pcm_open", "privacy_mic", 18, "Opens ALSA audio capture/playback device"),
    (b"wl_data_device", "clipboard_read", 10, "Accesses Wayland clipboard interface"),
]

_MACHO_RISK_MARKERS: List[tuple[bytes, str, int, str]] = [
    (b"AuthorizationExecuteWithPrivileges", "macos_daemon", 35, "Executes privileged helper with admin rights"),
    (b"SMJobBless", "macos_daemon", 35, "Installs privileged launchd helper daemon"),
    (b"IOServiceOpen", "hw_peripherals", 18, "Opens direct IOKit hardware driver user client"),
    (b"CGEventTapCreate", "gui_hook", 22, "Installs global macOS keyboard/mouse event tap"),
    (b"CGWindowListCreateImage", "screen_capture", 18, "Captures screen or other app window contents"),
    (b"CGDisplayCreateImage", "screen_capture", 18, "Captures display framebuffer"),
    (b"AVCaptureDevice", "privacy_camera", 25, "Accesses macOS camera or microphone capture"),
    (b"NSPasteboard", "clipboard_read", 10, "Reads macOS pasteboard/clipboard"),
    (b"NSTask", "elevation_spawn", 10, "Spawns external subprocess"),
    (b"setuid", "elevation_check", 18, "Changes process user ID"),
    (b"dlopen", "dynamic_load", 8, "Dynamically loads dylib/bundle"),
    (b"IOPlatformUUID", "hw_identity", 14, "Reads macOS hardware platform UUID"),
    (b"IOPlatformSerialNumber", "hw_identity", 14, "Reads macOS hardware serial number"),
    (b"getifaddrs", "hw_network", 10, "Enumerates network interfaces / addresses"),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_vtx_and_os_windows() -> Dict[str, Any]:
    """Query OS caption, build, VirtualizationFirmwareEnabled without requiring Admin."""
    info: Dict[str, Any] = {
        "caption": sys.platform,
        "build": 0,
        "vtx_firmware_enabled": False,
        "hypervisor_present": False,
        "cpu_name": "",
        "cpu_cores": os.cpu_count() or 1,
    }
    if sys.platform != "win32":
        return info
    ps_cmd = (
        "$os=Get-CimInstance Win32_OperatingSystem;"
        "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;"
        "$cs=Get-CimInstance Win32_ComputerSystem;"
        "[PSCustomObject]@{caption=$os.Caption;build=[int]$os.BuildNumber;"
        "vtx=[bool]$cpu.VirtualizationFirmwareEnabled;hv=[bool]$cs.HypervisorPresent;"
        "cpu=$cpu.Name;cores=[int]$cpu.NumberOfCores} | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            import json

            parsed = json.loads(proc.stdout.strip())
            info["caption"] = str(parsed.get("caption", ""))
            info["build"] = int(parsed.get("build", 0) or 0)
            info["vtx_firmware_enabled"] = bool(parsed.get("vtx", False))
            info["hypervisor_present"] = bool(parsed.get("hv", False))
            info["cpu_name"] = str(parsed.get("cpu", ""))
            info["cpu_cores"] = int(parsed.get("cores", info["cpu_cores"]) or info["cpu_cores"])
    except Exception as exc:
        info["probe_warning"] = str(exc)
    return info


def _find_csc_compiler() -> Optional[str]:
    if sys.platform != "win32":
        return None
    for cand in (
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe",
    ):
        if Path(cand).is_file():
            return cand
    return shutil.which("csc.exe")


def _find_sandboxie_plus() -> Optional[str]:
    if sys.platform != "win32":
        return None
    for cand in (
        r"C:\Program Files\Sandboxie-Plus\Start.exe",
        r"C:\Program Files\Sandboxie\Start.exe",
    ):
        if Path(cand).is_file():
            return cand
    return shutil.which("Start.exe")


def _find_windows_sandbox() -> Optional[str]:
    if sys.platform != "win32":
        return None
    cand = Path(r"C:\Windows\System32\WindowsSandbox.exe")
    return str(cand) if cand.is_file() else shutil.which("WindowsSandbox.exe")


def probe_host_capabilities(target_drive: str | Path | None = None) -> Dict[str, Any]:
    """Return real host readiness for Tier 1 (0 VM RAM) and Tier 2 (MicroVM / Sandbox) across Windows, Linux, and macOS."""
    if sys.platform != "win32":
        from .sandbox_adapters import get_sandbox_adapter

        return get_sandbox_adapter().probe_capabilities(target_drive)

    vm = psutil.virtual_memory()
    total_ram_gb = round(vm.total / (1024 ** 3), 2)
    free_ram_gb = round(vm.available / (1024 ** 3), 2)
    disk_path = Path(target_drive) if target_drive else (Path("C:/") if sys.platform == "win32" else Path("/"))
    du = shutil.disk_usage(str(disk_path))
    free_disk_gb = round(du.free / (1024 ** 3), 2)

    os_info = _detect_vtx_and_os_windows()
    csc_path = _find_csc_compiler()
    sbie_path = _find_sandboxie_plus()
    wsb_path = _find_windows_sandbox()
    qemu_path = shutil.which("qemu-system-x86_64")
    wsl_path = shutil.which("wsl.exe") or shutil.which("wsl")

    tier2_blockers: List[str] = []
    if sys.platform == "win32":
        if not os_info["vtx_firmware_enabled"] and not os_info["hypervisor_present"]:
            tier2_blockers.append("BIOS VT-x virtualization is OFF (VirtualizationFirmwareEnabled=False).")
        if "Home" in os_info["caption"] and not qemu_path:
            tier2_blockers.append("Windows Home lacks Windows Sandbox/Hyper-V (install QEMU-WHPX or upgrade to Pro).")
    if total_ram_gb < 12.0 and free_ram_gb < 3.0:
        tier2_blockers.append(f"Low RAM headroom ({free_ram_gb} GB free / {total_ram_gb} GB total; Tier 2 Windows guest wants >= 3.0 GB free).")
    if free_disk_gb < 10.0:
        tier2_blockers.append(f"Low free disk ({free_disk_gb} GB free; Tier 2 VM image wants >= 10 GB free).")
    if sys.platform == "win32" and not wsb_path and not qemu_path:
        tier2_blockers.append("No Tier 2 VM runtime installed/enabled yet (enable Windows Sandbox 'Containers-DisposableClientVM' or install QEMU-WHPX).")

    tier1_available = True
    tier2_available = len(tier2_blockers) == 0 and bool(wsb_path or qemu_path or os_info["hypervisor_present"])

    available_backends: List[str] = ["appcontainer-native", "native-shim"]
    if sbie_path:
        available_backends.append("sbie")
    if wsb_path and not tier2_blockers:
        available_backends.append("windows-sandbox")
    if qemu_path and not tier2_blockers:
        available_backends.append("qemu-whpx")

    return {
        "platform": sys.platform,
        "os": os_info,
        "memory": {"total_gb": total_ram_gb, "free_gb": free_ram_gb},
        "disk": {"path": str(disk_path), "free_gb": free_disk_gb},
        "tools": {
            "csc_compiler": csc_path,
            "sandboxie_plus": sbie_path,
            "windows_sandbox": wsb_path,
            "qemu_whpx": qemu_path,
            "wsl": wsl_path,
        },
        "tier1_available": tier1_available,
        "tier2_available": tier2_available,
        "tier2_blockers": tier2_blockers,
        "available_backends": available_backends,
        "recommended_default_tier": "tier2-microvm-gui" if tier2_available and total_ram_gb >= 16.0 else "tier1b-install-bubble",
        "vtx_help_note": (
            "Reboot into BIOS/UEFI -> Enable 'Intel Virtualization Technology (VT-x)' or 'SVM Mode' -> Save & Exit to unlock Tier 2 Windows Sandbox / Hyper-V."
            if sys.platform == "win32" and not os_info["vtx_firmware_enabled"] and not os_info["hypervisor_present"]
            else ""
        ),
    }


def _extract_manifest_elevation(pe: Any) -> str:
    """Read RT_MANIFEST XML from a PE object safely and return requestedExecutionLevel."""
    try:
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return "unknown"
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if entry.id == 24 and hasattr(entry, "directory"):  # RT_MANIFEST = 24
                for sub in entry.directory.entries:
                    if hasattr(sub, "directory"):
                        for lang in sub.directory.entries:
                            data_rva = lang.data.struct.OffsetToData
                            size = lang.data.struct.Size
                            raw = pe.get_memory_mapped_image()[data_rva : data_rva + size]
                            text = raw.decode("utf-8", errors="ignore")
                            m = _REQ_EXEC_RE.search(text)
                            if m:
                                return m.group(1)
                            try:
                                root = ET.fromstring(text.strip("\x00\ufeff "))
                                for el in root.iter():
                                    if el.tag.endswith("requestedExecutionLevel") and "level" in el.attrib:
                                        return str(el.attrib["level"])
                            except ET.ParseError:
                                pass
    except Exception:
        return "unknown"
    return "unknown"


def _detect_installer_kind(path: Path, sample_bytes: bytes) -> str:
    ext = path.suffix.lower()
    name_l = path.name.lower()
    if ext == ".msi":
        return "msi"
    if ext == ".msix":
        return "wix"
    if name_l.endswith((".ko", ".ko.xz", ".ko.zst")):
        return "linux-kernel-module"
    if ".kext" in [p.lower() for p in path.parts] or ext == ".kext":
        return "macos-kext"
    if ext == ".appimage":
        return "appimage"
    if ext == ".deb":
        return "deb"
    if ext == ".rpm":
        return "rpm"
    if ext == ".pkg":
        return "macos-pkg"
    if ext == ".dmg":
        return "macos-dmg"
    for marker, kind in _INSTALLER_MARKERS:
        if marker in sample_bytes:
            return kind
    if any(k in name_l for k in ("setup", "install", "installer")):
        return "unknown-exe"
    return "portable-exe"


def _scan_elf_binary(
    scan_file: Path,
    head: bytes,
    sample: bytes,
    kernel_modules_found: List[str],
) -> tuple[str, str, bool, List[Dict[str, Any]], int]:
    """Statically inspect an ELF binary or Linux kernel module without executing it."""
    arch = "unknown"
    binary_format = "elf"
    has_sig = b"~Module signature appended~" in sample
    findings: List[Dict[str, Any]] = []
    score = 0
    seen: set[str] = set()

    if len(head) >= 20:
        ei_class = head[4]
        ei_data = head[5]
        endian = "<" if ei_data == 1 else (">" if ei_data == 2 else "<")
        e_type, e_machine = struct.unpack(endian + "HH", head[16:20])
        arch = _ELF_MACHINES.get(e_machine, f"elf-0x{e_machine:x}")
        if ei_class == 1 and arch == "arm64":
            arch = "arm"
        is_ko_file = scan_file.name.lower().endswith((".ko", ".ko.xz", ".ko.zst"))
        if is_ko_file or (e_type == 1 and (b"vermagic=" in sample or b"__this_module" in sample)):
            name_hit = scan_file.name
            if name_hit not in kernel_modules_found:
                kernel_modules_found.append(name_hit)
            score += 50
            findings.append({
                "category": "kernel_driver_bundle",
                "severity": "critical",
                "detail": f"Linux kernel module detected: {name_hit}",
            })

    for marker, cat, pts, desc in _ELF_RISK_MARKERS:
        if marker in sample and (cat, marker) not in seen:
            seen.add((cat, marker))
            sev = "high" if pts >= 22 else ("medium" if pts >= 10 else "low")
            findings.append({
                "category": cat,
                "api": marker.decode("ascii", errors="ignore"),
                "severity": sev,
                "detail": desc,
            })
            score += pts

    return binary_format, arch, has_sig, findings, score


def _macho_has_code_signature(head: bytes, is_64: bool, endian: str) -> bool:
    """Walk Mach-O load commands to check for LC_CODE_SIGNATURE (0x1D)."""
    hdr_size = 32 if is_64 else 28
    if len(head) < hdr_size:
        return False
    ncmds, sizeofcmds = struct.unpack(endian + "II", head[16:24])
    offset = hdr_size
    limit = min(len(head), hdr_size + sizeofcmds)
    for _ in range(min(ncmds, 512)):
        if offset + 8 > limit:
            break
        cmd, cmdsize = struct.unpack(endian + "II", head[offset : offset + 8])
        if cmdsize < 8:
            break
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            return True
        offset += cmdsize
    return False


def _is_macho_or_fat(head: bytes) -> bool:
    if len(head) < 8:
        return False
    magic = head[:4]
    if magic in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return True
    if magic == b"\xca\xfe\xba\xbe":
        # Disambiguate Mach-O FAT universal binaries from Java .class files.
        nfat_arch = struct.unpack(">I", head[4:8])[0]
        return 1 <= nfat_arch <= 20
    return False


def _scan_macho_binary(
    scan_file: Path,
    head: bytes,
    sample: bytes,
    kernel_modules_found: List[str],
) -> tuple[str, str, bool, List[Dict[str, Any]], int]:
    """Statically inspect a Mach-O or FAT universal binary without executing it."""
    magic = head[:4]
    binary_format = "macho"
    arch = "unknown"
    has_sig = False
    findings: List[Dict[str, Any]] = []
    score = 0
    seen: set[str] = set()

    if magic == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        binary_format = "macho-fat"
        nfat_arch = struct.unpack(">I", head[4:8])[0]
        arches: List[str] = []
        for idx in range(min(nfat_arch, 16)):
            off = 8 + idx * 20
            if off + 16 > len(head):
                break
            cputype, _cpusub, slice_off, slice_size, _align = struct.unpack(">IIIII", head[off : off + 20])
            arches.append(_MACHO_CPUTYPES.get(cputype, f"0x{cputype:x}"))
            if slice_off + 32 <= len(head):
                smagic = head[slice_off : slice_off + 4]
                if smagic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
                    send = "<" if smagic == b"\xcf\xfa\xed\xfe" else ">"
                    if _macho_has_code_signature(head[slice_off : slice_off + slice_size], True, send):
                        has_sig = True
                elif smagic in (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"):
                    send = "<" if smagic == b"\xce\xfa\xed\xfe" else ">"
                    if _macho_has_code_signature(head[slice_off : slice_off + slice_size], False, send):
                        has_sig = True
        arch = "fat-universal" if not arches else f"fat-universal({','.join(dict.fromkeys(arches))})"
    else:
        endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
        is_64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
        if len(head) >= 8:
            cputype = struct.unpack(endian + "I", head[4:8])[0]
            arch = _MACHO_CPUTYPES.get(cputype, f"macho-0x{cputype:x}")
        has_sig = _macho_has_code_signature(head, is_64, endian)

    is_kext = any(p.lower().endswith(".kext") for p in scan_file.parts)
    if is_kext:
        kext_name = next((p for p in scan_file.parts if p.lower().endswith(".kext")), scan_file.name)
        if kext_name not in kernel_modules_found:
            kernel_modules_found.append(kext_name)
        score += 50
        findings.append({
            "category": "kernel_driver_bundle",
            "severity": "critical",
            "detail": f"macOS kernel extension (.kext) detected: {kext_name}",
        })

    for marker, cat, pts, desc in _MACHO_RISK_MARKERS:
        if marker in sample and (cat, marker) not in seen:
            seen.add((cat, marker))
            sev = "high" if pts >= 22 else ("medium" if pts >= 10 else "low")
            findings.append({
                "category": cat,
                "api": marker.decode("ascii", errors="ignore"),
                "severity": sev,
                "detail": desc,
            })
            score += pts

    return binary_format, arch, has_sig, findings, score


def scan_installer_risk(target_path: str | Path, host_caps: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Statically analyze a third-party PE (EXE/MSI), ELF (Linux / .ko), Mach-O / FAT (macOS / .kext),
    or app folder WITHOUT executing it.
    Outputs risk findings, detected HW/GUI/service capabilities, and recommended tier.
    """
    path = Path(target_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Installer path not found: {path}")

    sys_drivers_found: List[str] = []
    kernel_modules_found: List[str] = []
    scan_file = path
    if path.is_dir():
        sys_drivers_found = [str(p.relative_to(path)) for p in path.rglob("*.sys")]
        ko_hits = [str(p.relative_to(path)) for p in path.rglob("*.ko")]
        ko_hits.extend(str(p.relative_to(path)) for p in path.rglob("*.ko.xz"))
        ko_hits.extend(str(p.relative_to(path)) for p in path.rglob("*.ko.zst"))
        kext_hits = [str(p.relative_to(path)) for p in path.rglob("*.kext") if p.is_dir()]
        if path.name.lower().endswith(".kext"):
            kext_hits.insert(0, path.name)
        kernel_modules_found = sorted(set(sys_drivers_found + ko_hits + kext_hits))

        exes = sorted(path.glob("*.exe")) or sorted(path.rglob("*.exe"))
        if exes:
            scan_file = exes[0]
        else:
            candidates = sorted(
                p for p in path.rglob("*")
                if p.is_file() and (
                    p.suffix.lower() in (".so", ".ko", ".dylib", ".appimage", ".bin")
                    or "Contents/MacOS" in p.as_posix()
                    or os.access(p, os.X_OK)
                )
            )
            if candidates:
                scan_file = candidates[0]
    else:
        sibling_sys = list(path.parent.glob("*.sys"))
        if len(sibling_sys) <= 20:
            sys_drivers_found = [p.name for p in sibling_sys if p.stem.lower() in path.stem.lower()]
        sibling_ko = [p for p in path.parent.glob("*.ko*") if p.name.lower().endswith((".ko", ".ko.xz", ".ko.zst"))]
        if len(sibling_ko) <= 20:
            kernel_modules_found.extend(p.name for p in sibling_ko if p.stem.split(".")[0].lower() in path.stem.lower())
        if path.name.lower().endswith((".ko", ".ko.xz", ".ko.zst")):
            if path.name not in kernel_modules_found:
                kernel_modules_found.append(path.name)
        for part in path.parts:
            if part.lower().endswith(".kext") and part not in kernel_modules_found:
                kernel_modules_found.append(part)
        for d in sys_drivers_found:
            if d not in kernel_modules_found:
                kernel_modules_found.append(d)

    if scan_file.is_dir():
        raise ValueError(f"No executable found inside folder: {path}")

    size_bytes = scan_file.stat().st_size
    digest = _sha256_file(scan_file)
    with scan_file.open("rb") as f:
        head = f.read(min(size_bytes, 4 * 1024 * 1024))
        tail = b""
        if size_bytes > 4 * 1024 * 1024:
            f.seek(max(0, size_bytes - 2 * 1024 * 1024))
            tail = f.read()
    sample = head + tail

    installer_kind = _detect_installer_kind(scan_file, sample)
    binary_format = "unknown"
    platform_hint = "unknown"
    arch = "unknown"
    has_signature_table = False
    elevation = "unknown"
    findings: List[Dict[str, Any]] = []
    risk_score = 0
    seen_cats: set[str] = set()

    if scan_file.suffix.lower() == ".msi":
        binary_format = "msi"
        platform_hint = "windows"
        elevation = "requireAdministrator"
        risk_score += 20
        findings.append({"category": "msi_installer", "severity": "medium", "detail": "MSI package typically writes Program Files & HKLM via msiexec"})
    elif head[:2] == b"MZ":
        binary_format = "pe"
        platform_hint = "windows"
        try:
            import pefile

            pe = pefile.PE(str(scan_file), fast_load=False)
            try:
                machine = int(pe.FILE_HEADER.Machine)
                if machine == 0x8664:
                    arch = "x64"
                elif machine == 0x014C:
                    arch = "x86"
                elif machine == 0xAA64:
                    arch = "arm64"
                sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # IMAGE_DIRECTORY_ENTRY_SECURITY
                has_signature_table = sec_dir.VirtualAddress > 0 and sec_dir.Size > 0
                elevation = _extract_manifest_elevation(pe)

                if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        for imp in entry.imports:
                            if not imp.name:
                                continue
                            fname = imp.name.decode("ascii", errors="ignore").lower()
                            hit = _IMPORT_RISK_MAP.get(fname)
                            if hit and (hit[0], fname) not in seen_cats:
                                seen_cats.add((hit[0], fname))
                                cat, pts, desc = hit
                                sev = "high" if pts >= 22 else ("medium" if pts >= 10 else "low")
                                findings.append({"category": cat, "api": fname, "severity": sev, "detail": desc})
                                risk_score += pts
            finally:
                pe.close()
        except Exception as exc:
            findings.append({"category": "pe_parse_warning", "severity": "low", "detail": str(exc)})
    elif head[:4] == b"\x7fELF":
        platform_hint = "linux"
        binary_format, arch, has_signature_table, elf_findings, elf_score = _scan_elf_binary(
            scan_file, head, sample, kernel_modules_found
        )
        findings.extend(elf_findings)
        risk_score += elf_score
        if installer_kind == "portable-exe":
            installer_kind = "elf-binary"
    elif _is_macho_or_fat(head):
        platform_hint = "macos"
        binary_format, arch, has_signature_table, macho_findings, macho_score = _scan_macho_binary(
            scan_file, head, sample, kernel_modules_found
        )
        findings.extend(macho_findings)
        risk_score += macho_score
        if installer_kind == "portable-exe":
            installer_kind = "macho-binary"

    if not has_signature_table:
        risk_score += 15
        sig_label = (
            "No Authenticode signature table present"
            if platform_hint in ("windows", "unknown")
            else ("No Linux kernel module signature present" if platform_hint == "linux" else "No LC_CODE_SIGNATURE load command present")
        )
        findings.append({"category": "unsigned_binary", "severity": "medium", "detail": sig_label})

    if elevation in ("requireAdministrator", "highestAvailable"):
        risk_score += 15
        findings.append({"category": "requests_admin", "severity": "medium", "detail": f"Manifest requests elevation: {elevation}"})

    already_flagged_bundle = any(f["category"] == "kernel_driver_bundle" for f in findings)
    if (kernel_modules_found or sys_drivers_found) and not already_flagged_bundle:
        risk_score += 50
        listed = kernel_modules_found or sys_drivers_found
        findings.append({
            "category": "kernel_driver_bundle",
            "severity": "critical",
            "detail": f"Kernel driver/module files detected: {', '.join(listed[:5])}",
        })

    has_driver_or_service = any(
        f["category"] in ("kernel_driver", "kernel_driver_bundle", "windows_service", "macos_daemon")
        for f in findings
    )
    needs_install_bubble = (
        elevation in ("requireAdministrator", "highestAvailable")
        or installer_kind in ("nsis", "inno-setup", "msi", "wix", "squirrel-electron", "unknown-exe", "deb", "rpm", "macos-pkg")
        or any(f["category"] == "registry_write" for f in findings)
    )

    if has_driver_or_service or risk_score >= 85:
        recommended_tier = "tier2-microvm-gui"
        recommended_reason = "Detected kernel driver/module, privileged service/daemon, or high risk score — VM boundary recommended."
    elif needs_install_bubble:
        recommended_tier = "tier1b-install-bubble"
        recommended_reason = "Installer/elevation/registry activity detected — use Fake-Admin Virtual Program Files & Registry bubble."
    else:
        recommended_tier = "tier1a-win-box"
        recommended_reason = "Portable/standard binary — lightweight OS sandbox bubble is sufficient."

    caps = host_caps or probe_host_capabilities(scan_file.anchor or None)
    vm_blocked_warning = ""
    if recommended_tier == "tier2-microvm-gui" and not caps.get("tier2_available", False):
        vm_blocked_warning = (
            "Tier 2 MicroVM is recommended for this binary, but unavailable on this host: "
            + "; ".join(caps.get("tier2_blockers", []))
        )

    hw_categories_spotted = sorted({
        "system_identity" if f["category"] == "hw_identity" else
        "network_location" if f["category"] == "hw_network" else
        "storage_volumes" if f["category"] in ("hw_storage", "hw_storage_or_usb") else
        "peripherals_usb" if f["category"] == "hw_peripherals" else
        "privacy_capture" if f["category"] in ("privacy_camera", "privacy_mic", "screen_capture") else
        ""
        for f in findings
    } - {""})

    return {
        "file": str(scan_file),
        "size_bytes": size_bytes,
        "sha256": digest,
        "binary_format": binary_format,
        "platform_hint": platform_hint,
        "arch": arch,
        "installer_kind": installer_kind,
        "has_signature_table": has_signature_table,
        "requested_elevation": elevation,
        "sys_drivers_found": sys_drivers_found,
        "kernel_modules_found": kernel_modules_found,
        "risk_score": min(100, risk_score),
        "risk_level": "critical" if risk_score >= 70 else ("high" if risk_score >= 45 else ("medium" if risk_score >= 20 else "low")),
        "hw_categories_spotted": hw_categories_spotted,
        "findings": findings,
        "recommended_tier": recommended_tier,
        "recommended_reason": recommended_reason,
        "vm_blocked_warning": vm_blocked_warning,
        "host_tier2_available": bool(caps.get("tier2_available", False)),
    }
