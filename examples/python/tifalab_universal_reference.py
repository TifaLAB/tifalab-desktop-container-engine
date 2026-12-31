# -*- coding: utf-8 -*-  # Declare UTF-8 source encoding so symbols and Unicode stay portable.
"""  # Open module-level documentation string for public GitHub readers and enterprises.
TifaLAB Universal Desktop Container — Line-by-Line Commented Python Reference
=============================================================================
Every single line in this standalone, zero-dependency Python 3.10+ file is
commented intentionally—even simple imports, assignments, and returns—so
companies, junior engineers, and security auditors can read the entire engine
blueprint without guessing any hidden behavior.

Origin & Attribution: TifaLAB / Dr. Mostafa Eltayeb.
Run directly:  python examples/python/tifalab_universal_reference.py
"""  # Close module-level documentation string.

from __future__ import annotations  # Postpone evaluation of type hints for clean forward references.

from dataclasses import dataclass, field  # Import dataclass decorator and field helper for clean data records.
from datetime import datetime, timezone  # Import UTC date/time classes for audit log timestamps.
import hashlib  # Import SHA-256 hashing library for content digests and key derivation.
import hmac  # Import HMAC for deterministic fake HWIDs and constant-time token comparison.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # Import stdlib threaded HTTP server for local IPC demo.
import json  # Import JSON encoder/decoder for policies, delta hives, and IPC payloads.
import os  # Import OS helpers for environment path joining.
from pathlib import Path  # Import object-oriented filesystem path class that simplifies safe containment checks.
import re  # Import regular expressions for input sanitization and validation.
import secrets  # Import cryptographically secure random generator for IPC bearer tokens and nonces.
import shutil  # Import directory tree deletion helper for 1-click container wipes.
import tempfile  # Import temporary directory manager so this demo leaves zero clutter on disk.
import threading  # Import threading primitives (Lock, Event, Timer, Thread) for the 250 ms request coalescer.
import time  # Import monotonic/wall-clock timing utilities for TTL ticket expiration.
from typing import Any, Callable, Dict, List, Optional, Tuple  # Import typing helpers for self-documenting signatures.
import urllib.error  # Import HTTP error class to verify 401 Unauthorized rejections in the self-test.
import urllib.request  # Import HTTP client to send authenticated IPC self-test requests.


# =============================================================================
# SECTION 1: CONSTANTS & HARDWARE RISK POLICY CATALOG
# =============================================================================

# Define a regex that rejects invalid container IDs (prevents path traversal and shell trickery).
APP_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")  # Allow lowercase letters, digits, hyphens (3..63 chars).

# Define a regex matching dangerous ASCII control bytes to strip from brokered clipboard text.
CTRL_CHARS_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")  # Keep normal tabs (\x09), LF (\x0a), CR (\x0d).

# Define allowed host decisions returned by the trusted Host Approval Popup.
VALID_DECISIONS = (  # Store immutable tuple of all five policy choices.
    "allow_virtual",  # Return the deterministic spoofed hardware profile (recommended for IDs).
    "allow_real_once",  # Return the real host value for this single call only.
    "allow_real_remember",  # Return the real host value and persist consent in policy.json.
    "deny",  # Refuse the request with ERROR_ACCESS_DENIED or empty device list.
    "kill_quarantine",  # Immediately terminate the container Job Object / VM and flag audit log.
)  # Close VALID_DECISIONS tuple.

# Define all seven monitored hardware & privacy device categories with plain-English risk metadata.
HARDWARE_CATEGORIES: Dict[str, Dict[str, str]] = {  # Map category key to metadata dictionary.
    "system_identity": {  # Category 1: machine identity strings often read for licensing/fingerprinting.
        "label": "System Identity / HWID",  # Human-readable popup title.
        "risk": "medium",  # Risk badge color/severity level.
        "safe_default": "allow_virtual",  # Safe timeout choice keeps installers working without leaking host ID.
        "why": "MachineGuid, BIOS UUID, motherboard serial, computer name.",  # Plain-English explanation.
    },  # End system_identity metadata.
    "cpu_memory": {  # Category 2: processor and memory metadata.
        "label": "CPU & Memory Specs",  # Human-readable popup title.
        "risk": "low",  # Low risk compared to identity or privacy devices.
        "safe_default": "allow_virtual",  # Safe default returns realistic generic 4-core / 8 GB profile.
        "why": "CPU brand string, core count, RAM (raw x86 CPUID needs Tier 2 VM).",  # Honest CPUID note.
    },  # End cpu_memory metadata.
    "storage_volumes": {  # Category 3: disk and partition identifiers.
        "label": "Storage & Disk Serials",  # Human-readable popup title.
        "risk": "medium",  # Medium risk because disk serials track devices across reinstalls.
        "safe_default": "allow_virtual",  # Return synthetic disk serial & volume GUID by default.
        "why": "Physical disk serial number and volume GUID.",  # Plain-English explanation.
    },  # End storage_volumes metadata.
    "network_location": {  # Category 4: adapter MAC addresses and geolocation.
        "label": "Network & Location",  # Human-readable popup title.
        "risk": "medium",  # Medium risk due to router/MAC/SSID tracking.
        "safe_default": "allow_virtual",  # Return valid locally-administered unicast MAC and blank SSID.
        "why": "Adapter MAC address, Wi-Fi SSID, and location services.",  # Plain-English explanation.
    },  # End network_location metadata.
    "gpu_display": {  # Category 5: display adapter and monitor EDID serial.
        "label": "GPU & Display Info",  # Human-readable popup title.
        "risk": "low",  # Low risk hardware capability query.
        "safe_default": "allow_virtual",  # Return generic display adapter metadata by default.
        "why": "Graphics card name, VRAM, resolution, monitor EDID serial.",  # Plain-English explanation.
    },  # End gpu_display metadata.
    "peripherals_usb": {  # Category 6: physical USB devices, dongles, COM ports, printers.
        "label": "USB / COM / Bluetooth / Printers",  # Human-readable popup title.
        "risk": "high",  # High risk because peripherals can access external hardware or secrets.
        "safe_default": "deny",  # Fail closed on timeout until host explicitly approves a device.
        "why": "External USB devices, serial ports, Bluetooth, printers.",  # Plain-English explanation.
    },  # End peripherals_usb metadata.
    "privacy_capture": {  # Category 7: live recording devices and host screen pixels.
        "label": "Camera / Mic / Screen Capture",  # Human-readable popup title.
        "risk": "critical",  # Critical privacy risk: silent spying is strictly forbidden.
        "safe_default": "deny",  # Always deny on timeout unless user grants explicitly.
        "why": "Webcam video, microphone audio, loopback audio, screen capture.",  # Plain-English explanation.
    },  # End privacy_capture metadata.
}  # End HARDWARE_CATEGORIES dictionary.

# Define privileged Windows root prefixes redirected into the container's CoW overlay folder.
WINDOWS_REDIRECT_PREFIXES: List[Tuple[str, str]] = [  # Ordered longest-prefix-first so (x86) matches before base!
    ("c:\\program files (x86)", "ProgramFilesX86"),  # Map 32-bit Program Files into overlay/fs/ProgramFilesX86.
    ("c:\\program files", "ProgramFiles"),  # Map 64-bit Program Files into overlay/fs/ProgramFiles.
    ("c:\\programdata", "ProgramData"),  # Map shared app data into overlay/fs/ProgramData.
    ("c:\\windows\\temp", "SystemTemp"),  # Map system temporary directory into overlay/fs/SystemTemp.
]  # End WINDOWS_REDIRECT_PREFIXES list.


# =============================================================================
# SECTION 2: SMALL UTILITY HELPERS
# =============================================================================

def utc_now_iso() -> str:  # Define helper returning an ISO-8601 UTC timestamp string.
    """Return current UTC timestamp formatted for structured JSONL audit logs."""  # Brief docstring.
    return datetime.now(timezone.utc).isoformat()  # Read UTC clock and serialize to standard string.


def hmac_sha256_hex(secret_bytes: bytes, label: str) -> str:  # Define keyed HMAC-SHA256 helper.
    """Derive a deterministic, non-reversible hex string for a given label."""  # Brief docstring.
    return hmac.new(secret_bytes, label.encode("utf-8"), hashlib.sha256).hexdigest()  # Compute hex digest.


def format_uuid_v4_like(hex_text: str) -> str:  # Define UUID formatting helper for synthetic IDs.
    """Convert the first 32 hex characters into a valid UUID-shaped string."""  # Brief docstring.
    return (  # Assemble standard 8-4-4-4-12 UUID layout with version nibble 4 and variant nibble a.
        f"{hex_text[0:8]}-{hex_text[8:12]}-4{hex_text[13:16]}"  # First three hyphen-separated segments.
        f"-a{hex_text[17:20]}-{hex_text[20:32]}"  # Last two hyphen-separated segments.
    )  # Return formatted UUID string.


# =============================================================================
# SECTION 3: PHASE 0 — PRE-FLIGHT RISK SCANNER & TIER ROUTER
# =============================================================================

@dataclass  # Generate __init__, __repr__, and equality automatically for this immutable-style report.
class InstallerRiskReport:  # Structured decision returned before executing any third-party binary.
    file_name: str  # Basename of the scanned executable or package.
    installer_kind: str  # Detected packaging format (e.g., portable-exe, inno-setup, nsis, msi).
    requested_elevation: str  # Manifest level (asInvoker, highestAvailable, or requireAdministrator).
    has_sys_driver: bool  # True if a kernel-mode .sys driver was discovered alongside/inside the package.
    risk_score: int  # Numeric risk score clamped between 0 and 100.
    recommended_tier: str  # Chosen tier: tier1a-win-box, tier1b-install-bubble, or tier2-microvm-gui.
    reason: str  # Plain-English explanation shown to the host user before launching.


def classify_installer_risk(  # Route any vendor installer safely WITHOUT executing a single instruction.
    file_name: str,  # File name of the installer or portable app.
    sample_bytes: bytes,  # Header/tail bytes read statically from disk.
    requested_elevation: str = "asInvoker",  # Elevation value extracted from PE RT_MANIFEST XML.
    bundled_sys_drivers: Optional[List[str]] = None,  # Optional list of .sys driver files in package.
    is_signed: bool = False,  # Whether an Authenticode signature table exists in PE headers.
) -> InstallerRiskReport:  # Return structured risk report.
    """Statically inspect binary metadata and choose the safest compatible container tier."""  # Docstring.
    drivers = bundled_sys_drivers or []  # Replace None with empty list so len()/bool() checks stay simple.
    lower_name = file_name.lower()  # Normalize file name to lowercase for case-insensitive extension checks.
    score = 0  # Start risk score accumulator at zero.

    if lower_name.endswith(".msi"):  # Check for Windows Installer package extension.
        kind = "msi"  # Label packaging format as MSI.
        score += 20  # MSI packages routinely write Program Files and HKLM registry keys.
    elif b"Inno Setup" in sample_bytes:  # Look for well-known Inno Setup marker bytes.
        kind = "inno-setup"  # Label packaging format as Inno Setup.
        score += 15  # Installers need Tier 1B virtual filesystem + registry overlay.
    elif b"NullsoftInst" in sample_bytes:  # Look for well-known NSIS installer marker bytes.
        kind = "nsis"  # Label packaging format as NSIS.
        score += 15  # NSIS also writes install folders, registry entries, and shortcuts.
    else:  # Default fallback when no installer framework marker matched.
        kind = "portable-exe"  # Treat as standalone portable binary initially.

    if not is_signed:  # Check whether publisher Authenticode signature is missing.
        score += 15  # Increase risk score for unsigned third-party software.
    if requested_elevation in ("requireAdministrator", "highestAvailable"):  # Check UAC elevation demand.
        score += 15  # Elevate risk score because installer tries to write privileged OS locations.
    if drivers:  # Check whether kernel-mode .sys drivers were detected in the bundle.
        score += 50  # Kernel drivers bypass user-mode containment entirely and require a VM boundary!

    clamped_score = min(100, score)  # Clamp numeric score so it never exceeds 100.

    if drivers or clamped_score >= 85:  # High-risk or kernel-driver condition triggers Tier 2 VM escalation.
        tier = "tier2-microvm-gui"  # Route to disposable Hyper-V / Windows Sandbox / QEMU-WHPX VM.
        reason = "Kernel driver or high risk score detected; VM boundary required."  # Clear user explanation.
    elif kind != "portable-exe" or requested_elevation != "asInvoker":  # Installer/admin check triggers Tier 1B.
        tier = "tier1b-install-bubble"  # Route to Fake-Admin CoW Program Files & Registry bubble.
        reason = "Installer or elevation request detected; trap writes in Tier 1B overlay."  # Explanation.
    else:  # Low-risk portable binary can stay in lightest container tier.
        tier = "tier1a-win-box"  # Route to AppContainer / Low-IL bubble with zero VM RAM overhead.
        reason = "Portable app without elevation or driver indicators."  # Explanation.

    return InstallerRiskReport(  # Construct and return the final immutable-style report object.
        file_name=file_name,  # Save original file name.
        installer_kind=kind,  # Save detected packaging kind.
        requested_elevation=requested_elevation,  # Save manifest elevation string.
        has_sys_driver=bool(drivers),  # Save boolean flag indicating kernel driver presence.
        risk_score=clamped_score,  # Save clamped 0..100 risk score.
        recommended_tier=tier,  # Save chosen isolation tier.
        reason=reason,  # Save human-readable routing rationale.
    )  # End return statement.


# =============================================================================
# SECTION 4: PHASE 2 — TIER 1B COPY-ON-WRITE OVERLAY & FAKE-ADMIN BUBBLE
# =============================================================================

class VendorOverlayBubble:  # Manages isolated virtual Program Files, delta Registry hives, and clean wipe.
    """Redirect privileged filesystem and registry writes into a disposable per-app directory."""  # Docstring.

    def __init__(self, engine_root: Path, app_id: str) -> None:  # Initialize bubble for one app_id.
        clean_id = app_id.strip().lower()  # Normalize identifier to lowercase without surrounding whitespace.
        if not APP_ID_PATTERN.match(clean_id):  # Enforce strict allowlist regex before touching disk paths.
            raise ValueError(f"Invalid app_id: {app_id!r}")  # Fail fast on malformed or unsafe container IDs.
        self.app_id = clean_id  # Persist validated container identifier.
        self.root = (Path(engine_root).resolve() / "containers" / clean_id).resolve()  # Resolve absolute root.
        self.fs_dir = self.root / "overlay" / "fs"  # Root of virtual Copy-on-Write filesystem tree.
        self.reg_dir = self.root / "overlay" / "reg"  # Root of virtual Registry delta hive JSON files.
        self.hklm_path = self.reg_dir / "HKLM_delta.json"  # Virtual HKEY_LOCAL_MACHINE overlay file.
        self.hkcu_path = self.reg_dir / "HKCU_delta.json"  # Virtual HKEY_CURRENT_USER overlay file.
        self.policy_path = self.root / "policy.json"  # Persistent user-approved permissions file.
        self.hw_profile_path = self.root / "virtual_hw_profile.json"  # Deterministic fake hardware identity file.
        self.audit_log_path = self.root / "logs" / "broker_audit.jsonl"  # Append-only audit log path.

    def create_layout(self) -> None:  # Create every isolated overlay directory and empty delta hive.
        """Provision an empty virtual Windows filesystem and registry tree on disk."""  # Docstring.
        subdirs = [  # List all virtual folders exposed inside the container environment.
            self.fs_dir / "ProgramFiles",  # Replaces real C:\Program Files.
            self.fs_dir / "ProgramFilesX86",  # Replaces real C:\Program Files (x86).
            self.fs_dir / "ProgramData",  # Replaces real C:\ProgramData.
            self.fs_dir / "AppData_Local",  # Replaces real %LOCALAPPDATA%.
            self.fs_dir / "AppData_Roaming",  # Replaces real %APPDATA%.
            self.fs_dir / "UserProfile" / "Desktop",  # Replaces real user Desktop folder.
            self.fs_dir / "UserProfile" / "Documents",  # Replaces real user Documents folder.
            self.fs_dir / "SystemTemp",  # Replaces real C:\Windows\Temp.
            self.reg_dir,  # Directory holding virtual HKLM/HKCU JSON hives.
            self.audit_log_path.parent,  # Directory holding broker_audit.jsonl.
        ]  # Close subdirs list.
        for folder in subdirs:  # Loop over every required virtual directory.
            folder.mkdir(parents=True, exist_ok=True)  # Create folder idempotently without error if present.
        if not self.hklm_path.is_file():  # Initialize HKLM delta hive only if missing.
            self.hklm_path.write_text("{}", encoding="utf-8")  # Write empty JSON object representing zero keys.
        if not self.hkcu_path.is_file():  # Initialize HKCU delta hive only if missing.
            self.hkcu_path.write_text("{}", encoding="utf-8")  # Write empty JSON object representing zero keys.

    def resolve_virtual_path(self, requested_host_path: str) -> Path:  # Map privileged path safely into overlay.
        """Translate a host path like C:\\Program Files\\App\\x.cfg into overlay/fs/ProgramFiles/App/x.cfg."""  # Doc.
        normalized = requested_host_path.replace("/", "\\").strip()  # Standardize slashes to Windows style.
        lower = normalized.lower()  # Lowercase copy for case-insensitive prefix matching.
        bucket = "UserProfile"  # Default bucket if path doesn't match a system prefix.
        remainder = ""  # Path segment appearing after the matched prefix.

        for prefix, bucket_name in WINDOWS_REDIRECT_PREFIXES:  # Check privileged prefixes in order.
            if lower == prefix or lower.startswith(prefix + "\\"):  # Match exact folder or child path only.
                bucket = bucket_name  # Select matching overlay subfolder name.
                remainder = normalized[len(prefix) :].lstrip("\\")  # Slice relative tail after prefix.
                break  # Stop after first matching prefix.
        else:  # Execute only when none of the privileged prefixes matched.
            remainder = re.sub(r"^[a-zA-Z]:\\", "", normalized).lstrip("\\")  # Strip drive letter safely.

        parts = [seg for seg in remainder.split("\\") if seg and seg != "."]  # Drop empty or dot segments.
        if any(seg == ".." or ":" in seg for seg in parts):  # Block parent traversal and NTFS alternate streams.
            raise PermissionError(f"Blocked unsafe overlay path: {requested_host_path!r}")  # Fail closed!

        bucket_root = (self.fs_dir / bucket).resolve()  # Compute canonical absolute root of target bucket.
        destination = (bucket_root / Path(*parts)).resolve() if parts else bucket_root  # Resolve final path.
        destination.relative_to(bucket_root)  # Raise ValueError if destination ever escapes bucket_root.
        return destination  # Return guaranteed-contained absolute path inside overlay.

    def write_virtual_file(self, host_target_path: str, data: bytes) -> Path:  # Save bytes strictly in overlay.
        """Write file data into the isolated overlay without ever touching the real host path."""  # Docstring.
        dest = self.resolve_virtual_path(host_target_path)  # Translate and validate containment first.
        dest.parent.mkdir(parents=True, exist_ok=True)  # Ensure parent directories exist inside overlay.
        dest.write_bytes(data)  # Write raw bytes to the virtual destination.
        return dest  # Return overlay path where data was safely trapped.

    def write_virtual_registry(self, hive: str, key: str, name: str, value: Any) -> None:  # Save virtual reg entry.
        """Record HKLM or HKCU changes into an isolated JSON delta file instead of the host Registry."""  # Doc.
        hive_upper = hive.strip().upper()  # Normalize hive name (e.g., hklm -> HKLM).
        target = self.hklm_path if hive_upper in ("HKLM", "HKEY_LOCAL_MACHINE") else self.hkcu_path  # Pick file.
        data = json.loads(target.read_text(encoding="utf-8"))  # Load existing delta dictionary from disk.
        clean_key = key.strip("\\").replace("/", "\\")  # Normalize registry key separators.
        if ".." in clean_key:  # Reject traversal-like patterns in synthetic keys.
            raise PermissionError(f"Unsafe registry key: {key!r}")  # Fail closed.
        data.setdefault(clean_key, {})[name] = value  # Insert or overwrite named value under the key.
        target.write_text(json.dumps(data, indent=2), encoding="utf-8")  # Persist pretty JSON atomically.

    def build_fake_admin_env(self) -> Dict[str, str]:  # Build minimal environment suppressing real host UAC.
        """Construct allowlisted environment variables redirecting installers into the overlay."""  # Docstring.
        sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows")  # Read Windows system directory or safe default.
        return {  # Return minimal environment dict (do NOT leak host SSH/cloud secrets!).
            "SYSTEMROOT": sys_root,  # Preserve OS loader path so standard DLLs load.
            "__COMPAT_LAYER": "RunAsInvoker",  # Tell Windows loader NOT to trigger a real host UAC prompt.
            "PROGRAMFILES": str(self.fs_dir / "ProgramFiles"),  # Point Program Files to overlay folder.
            "PROGRAMFILES(X86)": str(self.fs_dir / "ProgramFilesX86"),  # Point 32-bit Program Files to overlay.
            "PROGRAMDATA": str(self.fs_dir / "ProgramData"),  # Point shared app data to overlay folder.
            "LOCALAPPDATA": str(self.fs_dir / "AppData_Local"),  # Point local app data to overlay folder.
            "APPDATA": str(self.fs_dir / "AppData_Roaming"),  # Point roaming app data to overlay folder.
            "USERPROFILE": str(self.fs_dir / "UserProfile"),  # Hide real user home directory from installer.
            "TEMP": str(self.fs_dir / "SystemTemp"),  # Redirect temp files into container overlay.
            "TMP": str(self.fs_dir / "SystemTemp"),  # Redirect secondary temp variable into container overlay.
            "TIFALAB_CONTAINER_ID": self.app_id,  # Expose container ID to optional TifaLAB helper DLL.
            "TIFALAB_FAKE_ADMIN": "1",  # Signal Fake-Admin compatibility shim inside the bubble.
        }  # End environment dictionary.

    def wipe(self) -> bool:  # Implement 1-click clean uninstall leaving zero host residue.
        """Delete the entire container overlay, delta hives, policies, and logs permanently."""  # Docstring.
        if self.root.exists():  # Check whether the container folder exists before deleting.
            shutil.rmtree(self.root)  # Recursively remove every isolated artifact in one step.
        return not self.root.exists()  # Return True confirming zero residue remains.


# =============================================================================
# SECTION 5: PHASE 3 — HOST-PROTECTIVE CLIPBOARD BROKER GATE
# =============================================================================

class ClipboardBrokerGate:  # Prevents silent continuous snooping of the host clipboard by isolated apps.
    """Allow host clipboard text inside a container ONLY via explicit one-shot sanitized paste."""  # Docstring.

    def __init__(self, mode: str = "isolated", max_bytes: int = 262_144) -> None:  # Initialize gate settings.
        if mode not in ("isolated", "paste-once-broker"):  # Validate clipboard isolation mode.
            raise ValueError(f"Unsupported clipboard mode: {mode!r}")  # Fail fast on unknown modes.
        self.mode = mode  # Remember active clipboard policy.
        self.max_bytes = max_bytes  # Enforce upper byte limit (256 KiB default) to block memory abuse.
        self._private_text = ""  # Maintain isolated clipboard buffer belonging only to this container.
        self._one_shot_ticket: Optional[Tuple[str, float]] = None  # Hold (sanitized_text, expiry_unix_sec).

    def _sanitize(self, raw_text: str) -> str:  # Strip dangerous control bytes and truncate oversized text.
        cleaned = CTRL_CHARS_PATTERN.sub("", raw_text)  # Remove non-printable ASCII control bytes.
        encoded = cleaned.encode("utf-8")  # Measure exact UTF-8 byte length.
        if len(encoded) > self.max_bytes:  # Enforce maximum allowed paste size.
            return encoded[: self.max_bytes].decode("utf-8", errors="ignore")  # Safe UTF-8 truncation.
        return cleaned  # Return sanitized text untouched when already within byte limit.

    def write_inside_container(self, text: str) -> None:  # Container copies text inside its own room.
        """Store text in the container-private clipboard without touching the real host clipboard."""  # Doc.
        self._private_text = self._sanitize(text)  # Sanitize and store privately.

    def approve_host_paste_once(self, host_text: str, ttl_sec: float = 10.0) -> None:  # Host explicit paste action.
        """Grant exactly ONE time-limited paste of sanitized host clipboard text."""  # Docstring.
        self._one_shot_ticket = (self._sanitize(host_text), time.time() + ttl_sec)  # Arm expiring ticket.

    def read_from_container(self) -> Dict[str, Any]:  # Called whenever app invokes GetClipboardData().
        """Serve one-shot host paste if armed and unexpired; otherwise return private buffer or block."""  # Doc.
        if self._one_shot_ticket is not None:  # Check whether user explicitly pressed Paste Once.
            text, expires_at = self._one_shot_ticket  # Unpack ticket text and deadline.
            self._one_shot_ticket = None  # Consume immediately so future polls cannot re-read host text!
            if time.time() <= expires_at:  # Verify ticket did not expire before app read it.
                return {"allowed": True, "source": "host-paste-once", "text": text}  # Deliver once cleanly.
        if self.mode == "isolated":  # Normal isolated mode returns only the container's own buffer.
            return {"allowed": True, "source": "container-private", "text": self._private_text}  # Return private text.
        return {"allowed": False, "source": "blocked", "text": ""}  # Deny silent access in broker-only mode.


# =============================================================================
# SECTION 6: PHASE 4 — DETERMINISTIC VIRTUAL HW PROFILE & COALESCED BROKER
# =============================================================================

def generate_virtual_hw_profile(app_id: str, seed_secret: str) -> Dict[str, Any]:  # Build repeatable fake HWID.
    """Generate a valid, stable synthetic hardware identity so apps keep working without real host IDs."""  # Doc.
    seed = hashlib.sha256(f"tfl-hw-v1:{app_id}:{seed_secret}".encode("utf-8")).digest()  # Derive 32-byte key.
    mac_hex = hmac_sha256_hex(seed, "mac")  # Derive deterministic bytes for fake network adapter MAC.
    # Set bit 1 = 1 (locally administered) and bit 0 = 0 (unicast) -> second hex digit MUST be '2'.
    mac_parts = [f"{mac_hex[0]}2", mac_hex[2:4], mac_hex[4:6], mac_hex[6:8], mac_hex[8:10], mac_hex[10:12]]  # 6 octets.

    return {  # Return full 7-category virtual hardware profile dictionary.
        "app_id": app_id,  # Bind profile metadata to container ID.
        "system_identity": {  # Synthetic OS identity fields.
            "machine_guid": format_uuid_v4_like(hmac_sha256_hex(seed, "machine_guid")),  # Fake MachineGuid.
            "bios_uuid": format_uuid_v4_like(hmac_sha256_hex(seed, "bios_uuid")),  # Fake SMBIOS/BIOS UUID.
            "baseboard_serial": f"TFL-MB-{hmac_sha256_hex(seed, 'mb')[:10].upper()}",  # Fake motherboard serial.
            "computer_name": f"TFLBOX-{hmac_sha256_hex(seed, 'host')[:6].upper()}",  # Fake computer hostname.
        },  # End system_identity block.
        "cpu_memory": {  # Generic CPU/RAM description (note: raw CPUID needs Tier 2 VM).
            "brand_string": "Virtual Generic x64 Processor @ 2.40GHz",  # Safe generic CPU name.
            "logical_cores": 4,  # Realistic core count expected by desktop apps.
            "total_ram_mb": 8192,  # Realistic 8 GB RAM report.
        },  # End cpu_memory block.
        "storage_volumes": {  # Synthetic storage serials.
            "system_disk_serial": f"TFLDISK-{hmac_sha256_hex(seed, 'disk')[:12].upper()}",  # Fake disk serial.
            "system_volume_guid": f"\\\\?\\Volume{{{format_uuid_v4_like(hmac_sha256_hex(seed, 'vol'))}}}\\",  # Fake GUID.
        },  # End storage_volumes block.
        "network_location": {  # Synthetic network adapter identity.
            "mac_address": ":".join(mac_parts).upper(),  # Valid locally-administered unicast MAC address.
            "wifi_ssid": "",  # Never leak nearby physical Wi-Fi network names.
            "gps_enabled": False,  # Disable geolocation by default.
        },  # End network_location block.
        "gpu_display": {  # Safe generic GPU description.
            "adapter_name": "TifaLAB Virtual Display Adapter",  # Generic adapter name.
            "vram_mb": 2048,  # Generic VRAM figure for compatibility checks.
        },  # End gpu_display block.
        "peripherals_usb": {"usb_devices": [], "com_ports": [], "printers": []},  # Hide all host peripherals.
        "privacy_capture": {"cameras": [], "microphones": [], "allow_screen_capture": False},  # Hide capture devices.
    }  # End virtual hardware profile.


@dataclass  # Dataclass representing one intercepted hardware or device query.
class HardwareQuery:  # Sent from the container stub/shim over authenticated IPC.
    category: str  # Must match a key in HARDWARE_CATEGORIES.
    api_name: str  # Name of the Win32/WMI/COM API that triggered the request.
    nonce: str = field(default_factory=lambda: secrets.token_hex(8))  # Unique ID linking request to audit log.


@dataclass  # Internal synchronization box held while a burst waits inside the coalescing window.
class _PendingRequest:  # One waiting caller thread.
    query: HardwareQuery  # Original query submitted by the container process.
    done: threading.Event = field(default_factory=threading.Event)  # Signals caller when host decides.
    decision: str = "deny"  # Safe fail-closed default before popup resolves.


# Type alias describing the trusted host popup callback signature.
PopupCallback = Callable[[List[Dict[str, Any]], str], Dict[str, str]]  # Receives grouped cards + app_id -> decisions.


class CoalescedHardwareBroker:  # Thread-safe policy engine, 250 ms burst batcher, and JSONL audit logger.
    """Batch bursty hardware queries into ONE host popup card and enforce revocable decisions."""  # Docstring.

    def __init__(  # Configure paths, callback, and coalescing timing.
        self,  # Self reference.
        app_id: str,  # Container identifier.
        policy_path: Path,  # Persistent policy.json storing remembered grants.
        hw_profile_path: Path,  # Path to virtual_hw_profile.json.
        audit_log_path: Path,  # Path to append-only broker_audit.jsonl.
        popup_cb: Optional[PopupCallback] = None,  # Optional host UI callback (None uses safe defaults).
        coalesce_ms: int = 120,  # Batch window in milliseconds (250 ms recommended in production).
    ) -> None:  # End __init__ signature.
        self.app_id = app_id  # Save container identifier.
        self.policy_path = Path(policy_path)  # Wrap policy path as Path object.
        self.hw_profile_path = Path(hw_profile_path)  # Wrap profile path as Path object.
        self.audit_log_path = Path(audit_log_path)  # Wrap audit path as Path object.
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)  # Ensure log directory exists.
        self.popup_cb = popup_cb  # Store optional host popup callback.
        self.coalesce_ms = coalesce_ms  # Save coalescing delay in milliseconds.
        self._lock = threading.Lock()  # Guard shared pending list, timer, and grant caches.
        self._pending: List[_PendingRequest] = []  # Queue of queries waiting for current batch flush.
        self._timer: Optional[threading.Timer] = None  # Active flush timer (created lazily on first miss).
        self._session_grants: Dict[str, str] = {}  # Temporary grants cleared on container stop.
        self.popup_count = 0  # Counter proving multiple simultaneous queries triggered only one popup!

    def _load_policy(self) -> Dict[str, Any]:  # Read policy.json safely.
        if self.policy_path.is_file():  # Check if persistent policy exists on disk.
            return json.loads(self.policy_path.read_text(encoding="utf-8"))  # Parse and return stored JSON.
        return {"remembered_grants": {}}  # Return blank default policy when none saved yet.

    def _save_policy(self, policy: Dict[str, Any]) -> None:  # Persist updated remembered grants.
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")  # Write formatted JSON.

    def _append_audit(self, query: HardwareQuery, decision: str, source: str) -> None:  # Log every event.
        record = {  # Build structured audit record suitable for SIEM ingestion.
            "ts": utc_now_iso(),  # UTC timestamp.
            "app_id": self.app_id,  # Container ID.
            "nonce": query.nonce,  # Request correlation nonce.
            "category": query.category,  # Hardware/device category.
            "api_name": query.api_name,  # Intercepted API name.
            "decision": decision,  # Applied decision string.
            "source": source,  # Whether from remembered_policy, session_grant, host_popup, or timeout.
        }  # Close record dict.
        with self.audit_log_path.open("a", encoding="utf-8") as handle:  # Open log strictly in append mode.
            handle.write(json.dumps(record) + "\n")  # Write single JSONL line.

    def _materialize(self, category: str, decision: str, real_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:  # Build response.
        if decision == "deny" or decision == "kill_quarantine":  # Block access for deny or kill decisions.
            return {"allowed": False, "decision": decision, "data": {}}  # Return empty payload (never leak data).
        if decision == "allow_virtual":  # Serve consistent fake hardware profile.
            profile = json.loads(self.hw_profile_path.read_text(encoding="utf-8"))  # Read seeded profile file.
            return {"allowed": True, "spoofed": True, "decision": decision, "data": profile.get(category, {})}  # Safe fake.
        return {"allowed": True, "spoofed": False, "decision": decision, "data": real_data or {}}  # Approved real data.

    def request_access(self, query: HardwareQuery, real_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:  # Main entry.
        """Check cached grants first; otherwise coalesce bursts and ask the trusted host popup."""  # Doc.
        if query.category not in HARDWARE_CATEGORIES:  # Reject unrecognized categories immediately (fail closed!).
            self._append_audit(query, "deny", "unknown_category")  # Record rejected attempt in audit log.
            return self._materialize(query.category, "deny", None)  # Return access denied.

        with self._lock:  # Acquire mutex before reading caches or modifying pending queue.
            remembered = self._load_policy().get("remembered_grants", {}).get(query.category)  # Check saved grant.
            if remembered in VALID_DECISIONS:  # Reuse previously approved permanent decision.
                self._append_audit(query, remembered, "remembered_policy")  # Audit cache hit.
                return self._materialize(query.category, remembered, real_data)  # Return immediately (0 popup).
            session_hit = self._session_grants.get(query.category)  # Check session-only grant cache.
            if session_hit in VALID_DECISIONS:  # Reuse session grant.
                self._append_audit(query, session_hit, "session_grant")  # Audit session cache hit.
                return self._materialize(query.category, session_hit, real_data)  # Return immediately (0 popup).

            pending = _PendingRequest(query=query)  # Wrap query with its own wake-up Event.
            self._pending.append(pending)  # Enqueue into the active coalescing batch.
            if self._timer is None:  # Start the flush timer ONLY for the first query in a burst.
                self._timer = threading.Timer(self.coalesce_ms / 1000.0, self._flush_batch)  # Schedule batch flush.
                self._timer.daemon = True  # Never keep the Python process alive just for a timer.
                self._timer.start()  # Begin countdown window.

        if not pending.done.wait(timeout=15.0):  # Wait up to 15 s for host decision so installers never hang.
            safe = HARDWARE_CATEGORIES[query.category]["safe_default"]  # Look up category safe fallback.
            self._append_audit(query, safe, "timeout_safe_default")  # Audit timeout fallback.
            return self._materialize(query.category, safe, real_data)  # Resolve safely without deadlock.
        return self._materialize(query.category, pending.decision, real_data)  # Return host-chosen outcome.

    def _flush_batch(self) -> None:  # Runs once per burst to show ONE grouped popup.
        with self._lock:  # Atomically detach the queued burst and reset timer handle.
            batch = self._pending[:]  # Copy current pending requests.
            self._pending.clear()  # Clear shared queue for any subsequent burst.
            self._timer = None  # Allow next burst to schedule a fresh timer.
        if not batch:  # Guard against empty flush race.
            return  # Nothing to prompt.

        grouped: Dict[str, Dict[str, Any]] = {}  # Merge repeated APIs by category into compact cards.
        for item in batch:  # Iterate every queued request in this burst.
            cat = item.query.category  # Extract category key.
            meta = HARDWARE_CATEGORIES[cat]  # Look up human-readable metadata and safe default.
            card = grouped.setdefault(cat, {"category": cat, "label": meta["label"], "count": 0, "apis": []})  # Init card.
            card["count"] += 1  # Increment call count displayed on popup card.
            card["apis"].append(item.query.api_name)  # Record API name so user sees exact source.

        decisions: Dict[str, str] = {}  # Initialize host decision map.
        source = "auto_safe_no_ui"  # Label used when running headless without popup callback.
        if self.popup_cb is not None:  # Call trusted host UI callback when attached.
            self.popup_count += 1  # Record that exactly one popup prompt occurred for the whole burst.
            decisions = self.popup_cb(list(grouped.values()), self.app_id) or {}  # Invoke popup callback.
            source = "host_popup"  # Mark audit source as interactive host choice.

        with self._lock:  # Safely commit chosen policies and wake all waiting caller threads.
            pol = self._load_policy()  # Load policy.json once for the entire batch.
            dirty = False  # Track whether policy.json needs saving.
            for item in batch:  # Resolve every waiting request in this burst.
                cat = item.query.category  # Category key.
                chosen = decisions.get(cat, HARDWARE_CATEGORIES[cat]["safe_default"])  # Fallback if omitted.
                if chosen not in VALID_DECISIONS:  # Validate decision string against strict allowlist.
                    chosen = HARDWARE_CATEGORIES[cat]["safe_default"]  # Override invalid string safely.
                if chosen == "allow_real_remember":  # Persist only explicit "Remember" consents.
                    pol.setdefault("remembered_grants", {})[cat] = chosen  # Save grant for future restarts.
                    dirty = True  # Flag file write.
                elif chosen in ("allow_virtual", "deny"):  # Cache virtual/deny decisions for this session.
                    self._session_grants[cat] = chosen  # Avoid prompting the user repeatedly in one session.
                self._append_audit(item.query, chosen, source)  # Append audit record.
                item.decision = chosen  # Store final decision inside caller box.
                item.done.set()  # Wake up waiting caller thread immediately!
            if dirty:  # Write policy.json only if remembered grants changed.
                self._save_policy(pol)  # Persist updated consents.

    def revoke_grant(self, category: str) -> bool:  # Let user revoke any remembered grant in one click.
        """Remove both session and persistent consent for one hardware category."""  # Docstring.
        with self._lock:  # Lock policy state during mutation.
            self._session_grants.pop(category, None)  # Drop session cache entry if present.
            pol = self._load_policy()  # Load persistent policy.
            removed = pol.get("remembered_grants", {}).pop(category, None) is not None  # Pop saved grant.
            self._save_policy(pol)  # Persist updated policy without the revoked category.
            return removed  # Report whether a persistent grant existed and was removed.


# =============================================================================
# SECTION 7: TOKEN-AUTHENTICATED LOOPBACK IPC SERVER
# =============================================================================

def start_authenticated_ipc_server(broker: CoalescedHardwareBroker) -> Tuple[ThreadingHTTPServer, str]:  # Start IPC.
    """Expose POST /ipc/hw-request strictly on 127.0.0.1 protected by a 256-bit bearer token."""  # Docstring.
    token = secrets.token_hex(32)  # Generate fresh 256-bit random token for this container session.

    class IPCHandler(BaseHTTPRequestHandler):  # Minimal stdlib HTTP request handler.
        def log_message(self, format: str, *args: Any) -> None:  # Suppress noisy stderr access logs.
            return  # Return immediately with no console output.

        def _reply(self, status: int, body: Dict[str, Any]) -> None:  # Send JSON response helper.
            encoded = json.dumps(body).encode("utf-8")  # Serialize dict to UTF-8 JSON bytes.
            self.send_response(status)  # Write HTTP status line.
            self.send_header("Content-Type", "application/json")  # Declare JSON content type.
            self.send_header("Content-Length", str(len(encoded)))  # Provide exact byte length.
            self.end_headers()  # Finish HTTP headers block.
            self.wfile.write(encoded)  # Stream JSON body to client socket.

        def do_POST(self) -> None:  # Handle POST requests from the container stub/shim.
            if self.path != "/ipc/hw-request":  # Reject any unexpected route.
                self._reply(404, {"error": "not_found"})  # Return HTTP 404.
                return  # Stop processing.
            got_token = self.headers.get("X-TifaLAB-Broker-Token", "")  # Read caller auth header.
            if not hmac.compare_digest(got_token, token):  # Constant-time check prevents timing attacks!
                self._reply(401, {"error": "unauthorized"})  # Fail closed with HTTP 401.
                return  # Stop processing.
            length = int(self.headers.get("Content-Length", "0"))  # Read JSON body byte length.
            raw = self.rfile.read(min(length, 65_536))  # Cap read to 64 KiB to prevent memory DoS.
            payload = json.loads(raw.decode("utf-8"))  # Decode JSON request object.
            q = HardwareQuery(category=str(payload["category"]), api_name=str(payload["api_name"]))  # Build query.
            self._reply(200, broker.request_access(q))  # Ask broker and return typed safe JSON decision.

    server = ThreadingHTTPServer(("127.0.0.1", 0), IPCHandler)  # Bind ONLY to loopback ephemeral port.
    thread = threading.Thread(target=server.serve_forever, daemon=True)  # Run server on daemon background thread.
    thread.start()  # Start listening immediately.
    return server, token  # Return live server handle and secret token for the caller/stub.


# =============================================================================
# SECTION 8: SELF-CONTAINED RUNNABLE DEMONSTRATION
# =============================================================================

def run_demo() -> None:  # Execute end-to-end proof verifying every concept works cleanly.
    """Run all core mechanisms inside a temporary folder and print concise verification results."""  # Docstring.
    report_inno = classify_installer_risk("AcmeSetup.exe", b"MZ...Inno Setup...", "requireAdministrator")  # Scan Inno.
    assert report_inno.recommended_tier == "tier1b-install-bubble"  # Confirm installer routes to Tier 1B.

    report_drv = classify_installer_risk("NetFilter.exe", b"MZ...", "requireAdministrator", ["nf.sys"])  # Scan driver.
    assert report_drv.recommended_tier == "tier2-microvm-gui"  # Confirm .sys driver escalates to Tier 2 VM.

    tmp_dir = Path(tempfile.mkdtemp(prefix="tfl_ref_"))  # Create disposable workspace directory.
    try:  # Guarantee temporary folder cleanup even if an assertion fails.
        bubble = VendorOverlayBubble(tmp_dir, "acme-demo")  # Construct Tier 1B overlay bubble.
        bubble.create_layout()  # Create virtual filesystem + empty delta registry hives.
        vpath = bubble.write_virtual_file(r"C:\Program Files\Acme\config.ini", b"mode=safe")  # Trap write in overlay.
        assert vpath.is_file() and "overlay" in str(vpath).lower()  # Verify write landed inside overlay only.
        bubble.write_virtual_registry("HKLM", r"SOFTWARE\Acme", "Installed", True)  # Trap HKLM write safely.
        fake_env = bubble.build_fake_admin_env()  # Build Fake-Admin compatibility environment.
        assert fake_env["__COMPAT_LAYER"] == "RunAsInvoker"  # Verify host UAC suppression flag is present.

        clip = ClipboardBrokerGate(mode="isolated")  # Create isolated clipboard broker gate.
        clip.write_inside_container("internal\x00note")  # Write text containing a forbidden NUL byte.
        assert clip.read_from_container()["text"] == "internalnote"  # Verify NUL byte was stripped safely.
        clip.approve_host_paste_once("USER_COPIED_TEXT")  # Explicitly authorize ONE host paste.
        assert clip.read_from_container()["source"] == "host-paste-once"  # First read receives pasted text.
        assert clip.read_from_container()["source"] == "container-private"  # Second poll cannot re-read host!

        p1 = generate_virtual_hw_profile("acme-demo", "secret-seed")  # Generate fake hardware profile #1.
        p2 = generate_virtual_hw_profile("acme-demo", "secret-seed")  # Regenerate with identical seed.
        assert p1["system_identity"]["machine_guid"] == p2["system_identity"]["machine_guid"]  # Confirm stability.
        assert p1["network_location"]["mac_address"][1] == "2"  # Confirm valid locally-administered unicast MAC.
        bubble.hw_profile_path.write_text(json.dumps(p1, indent=2), encoding="utf-8")  # Save profile to disk.

        def mock_host_popup(cards: List[Dict[str, Any]], app_id: str) -> Dict[str, str]:  # Simulated host popup UI.
            print(f"[Host Popup] App={app_id} | Grouped cards={len(cards)}")  # Print coalesced summary.
            return {  # Return simulated host choices across all four queried categories.
                "system_identity": "allow_virtual",  # Serve deterministic fake MachineGuid.
                "network_location": "allow_virtual",  # Serve deterministic fake MAC.
                "storage_volumes": "allow_real_remember",  # Persist explicit consent for demonstration.
                "privacy_capture": "deny",  # Block microphone access cleanly.
            }  # End decision dictionary.

        broker = CoalescedHardwareBroker(  # Construct thread-safe coalesced broker.
            "acme-demo", bubble.policy_path, bubble.hw_profile_path, bubble.audit_log_path, popup_cb=mock_host_popup
        )  # End constructor call.
        outcomes: Dict[str, Dict[str, Any]] = {}  # Store each thread's returned decision dictionary.
        burst = [  # Create four concurrent hardware/device calls simulating an installer burst.
            ("id", HardwareQuery("system_identity", "RegQueryValueExW(MachineGuid)")),  # Query 1: identity.
            ("mac", HardwareQuery("network_location", "GetAdaptersAddresses")),  # Query 2: MAC address.
            ("disk", HardwareQuery("storage_volumes", "DeviceIoControl")),  # Query 3: disk serial.
            ("mic", HardwareQuery("privacy_capture", "waveInOpen")),  # Query 4: microphone.
        ]  # End burst list.
        workers = [  # Launch one thread per query simultaneously.
            threading.Thread(target=lambda k=k, q=q: outcomes.__setitem__(k, broker.request_access(q, {"disk": "R1"})))
            for k, q in burst  # Iterate over all four burst queries.
        ]  # End workers list.
        for worker in workers:  # Start all four threads together.
            worker.start()  # Fire query into broker concurrently.
        for worker in workers:  # Wait for every query thread to finish.
            worker.join(timeout=5.0)  # Join with 5-second safety bound.

        assert broker.popup_count == 1  # CRITICAL CHECK: 4 simultaneous queries produced exactly 1 popup!
        assert outcomes["id"]["spoofed"] is True  # Verify fake MachineGuid returned.
        assert outcomes["mic"]["allowed"] is False  # Verify microphone denied.
        assert broker.revoke_grant("storage_volumes") is True  # Verify remembered grant revokes cleanly.

        server, ipc_tok = start_authenticated_ipc_server(broker)  # Start loopback IPC demo server.
        try:  # Ensure IPC server shuts down cleanly after verification.
            port = server.server_address[1]  # Read ephemeral loopback port number.
            body = json.dumps({"category": "system_identity", "api_name": "GetSystemFirmwareTable"}).encode("utf-8")  # Body.
            try:  # Verify unauthenticated call fails with HTTP 401.
                urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/ipc/hw-request", data=body, method="POST"))
                raise AssertionError("Unauthenticated IPC call should have failed with 401!")  # Fail if accepted.
            except urllib.error.HTTPError as err:  # Catch expected rejection.
                assert err.code == 401  # Confirm strict fail-closed HTTP 401 response.
            auth_req = urllib.request.Request(  # Build authenticated request carrying session token header.
                f"http://127.0.0.1:{port}/ipc/hw-request",  # Target loopback IPC endpoint.
                data=body,  # Attach JSON payload.
                method="POST",  # Use HTTP POST method.
                headers={"X-TifaLAB-Broker-Token": ipc_tok, "Content-Type": "application/json"},  # Attach token.
            )  # End Request construction.
            with urllib.request.urlopen(auth_req, timeout=3.0) as resp:  # Send authenticated IPC call.
                reply = json.loads(resp.read().decode("utf-8"))  # Decode JSON broker response.
                assert reply["spoofed"] is True  # Confirm fake identity returned consistently over IPC.
        finally:  # Always stop IPC HTTP server thread cleanly.
            server.shutdown()  # Stop serve_forever loop.
            server.server_close()  # Release bound loopback socket.

        assert bubble.wipe() is True  # Confirm 1-click container uninstall deletes all overlay data.
        print("[OK] TifaLAB Universal Desktop Container Python reference passed all checks!")  # Success message.
    finally:  # Always remove temporary demo workspace directory.
        shutil.rmtree(tmp_dir, ignore_errors=True)  # Delete temp dir quietly even after early wipe.


if __name__ == "__main__":  # Run self-test demonstration only when executed directly as a script.
    run_demo()  # Call main demonstration function.
