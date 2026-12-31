# -*- coding: utf-8 -*-
"""
Windows AppContainer & Defender Firewall Hardening Module.

Generates (and optionally applies, when run elevated) least-privilege OS-level
containment rules derived directly from `tifalab.json`:
  - Per-app Windows Defender Firewall outbound rules (deny-all / allowlist / block RFC1918)
  - AppContainer profile SID naming & NTFS ACL plan (RO .common & bundle, RW scratch only,
    explicit deny recommendations for SSH keys, browser profiles, and startup folders)
"""
from __future__ import annotations

import ctypes
import hashlib
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List


_RFC1918_AND_LOCAL = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "fe80::/10",
]


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def appcontainer_profile_name(app_id: str) -> str:
    """Deterministic Windows AppContainer profile moniker per TifaLAB app."""
    safe = "".join(ch if (ch.isalnum() or ch in ".-") else "-" for ch in app_id)
    digest = hashlib.sha256(app_id.encode("utf-8")).hexdigest()[:8]
    return f"TifaLAB.Container.{safe}.{digest}"


def build_firewall_plan(manifest: Dict[str, Any], program_path: str) -> Dict[str, Any]:
    """Build exact Windows Defender Firewall PowerShell commands matching manifest.security."""
    app_id = manifest["id"]
    sec = manifest["security"]
    egress = sec["egress_mode"]
    block_rfc1918 = bool(sec.get("block_rfc1918", True))
    group = f"TifaLAB-Container-{app_id}"
    cmds: List[str] = []
    rules: List[Dict[str, Any]] = []

    # Clean old rules in this group first (idempotent)
    cmds.append(f"Get-NetFirewallRule -Group '{group}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")

    if egress == "deny-all":
        rule_name = f"TifaLAB-BlockAllOut-{app_id}"
        rules.append({"name": rule_name, "direction": "Outbound", "action": "Block", "remote": "Any"})
        cmds.append(
            f"New-NetFirewallRule -DisplayName '{rule_name}' -Group '{group}' "
            f"-Direction Outbound -Action Block -Program '{program_path}' -Profile Any"
        )
    elif egress == "controlled-http":
        if block_rfc1918:
            rule_name = f"TifaLAB-BlockLAN-{app_id}"
            rlist = ",".join(f"'{cidr}'" for cidr in _RFC1918_AND_LOCAL)
            rules.append({"name": rule_name, "direction": "Outbound", "action": "Block", "remote": _RFC1918_AND_LOCAL})
            cmds.append(
                f"New-NetFirewallRule -DisplayName '{rule_name}' -Group '{group}' "
                f"-Direction Outbound -Action Block -Program '{program_path}' -RemoteAddress @({rlist}) -Profile Any"
            )
        # Allow only HTTP/HTTPS outbound (443, 80) to public internet
        allow_name = f"TifaLAB-AllowWebOut-{app_id}"
        rules.append({"name": allow_name, "direction": "Outbound", "action": "Allow", "ports": [80, 443], "proto": "TCP"})
        cmds.append(
            f"New-NetFirewallRule -DisplayName '{allow_name}' -Group '{group}' "
            f"-Direction Outbound -Action Allow -Protocol TCP -RemotePort @(80,443) -Program '{program_path}' -Profile Any"
        )
    elif egress == "allowlist":
        # Block all first, then note DNS/FQDN resolution requirement for allowlisted hosts
        block_name = f"TifaLAB-BlockDefaultOut-{app_id}"
        rules.append({"name": block_name, "direction": "Outbound", "action": "Block", "remote": "Any"})
        cmds.append(
            f"New-NetFirewallRule -DisplayName '{block_name}' -Group '{group}' "
            f"-Direction Outbound -Action Block -Program '{program_path}' -Profile Any"
        )
        for host in sec.get("egress_allowlist") or []:
            rules.append({"name": f"TifaLAB-AllowFQDN-{app_id}-{host}", "direction": "Outbound", "action": "AllowViaBrokerProxy", "fqdn": host})

    return {
        "app_id": app_id,
        "group": group,
        "egress_mode": egress,
        "program_path": program_path,
        "requires_admin_to_apply": True,
        "currently_admin": is_windows_admin(),
        "rules": rules,
        "powershell_commands": cmds,
    }


def build_appcontainer_acl_plan(
    manifest: Dict[str, Any],
    bundle_dir: Path,
    common_dir: Path,
    scratch_dir: Path,
) -> Dict[str, Any]:
    """Build AppContainer profile + least-privilege NTFS ACL plan."""
    app_id = manifest["id"]
    moniker = appcontainer_profile_name(app_id)
    sid_placeholder = f"*S-1-15-2-<{moniker}>"
    sensitive_host_paths = [
        "%USERPROFILE%\\.ssh",
        "%USERPROFILE%\\.aws",
        "%LOCALAPPDATA%\\Google\\Chrome\\User Data",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data",
        "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    ]
    icacls_commands = [
        f'icacls "{Path(bundle_dir).resolve()}" /grant "{sid_placeholder}:(OI)(CI)(RX)"',
        f'icacls "{Path(common_dir).resolve()}" /grant "{sid_placeholder}:(OI)(CI)(RX)"',
        f'icacls "{Path(scratch_dir).resolve()}" /grant "{sid_placeholder}:(OI)(CI)(M)"',
    ]
    return {
        "app_id": app_id,
        "appcontainer_moniker": moniker,
        "isolation_note": "AppContainer denies access to all unlisted user folders by default (explicit-allow capability model).",
        "grants": [
            {"path": str(Path(bundle_dir).resolve()), "rights": "RX (Read & Execute ONLY)"},
            {"path": str(Path(common_dir).resolve()), "rights": "RX (Read & Execute ONLY)"},
            {"path": str(Path(scratch_dir).resolve()), "rights": "M (Modify/Write in job scratch ONLY)"},
        ],
        "implicitly_blocked_host_paths": sensitive_host_paths,
        "icacls_commands": icacls_commands,
    }


def generate_hardening_plan(
    manifest: Dict[str, Any],
    bundle_dir: Path,
    common_dir: Path,
    scratch_dir: Path,
    program_path: str | None = None,
) -> Dict[str, Any]:
    prog = program_path or sys.executable
    return {
        "app_id": manifest["id"],
        "version": manifest["version"],
        "firewall": build_firewall_plan(manifest, prog),
        "appcontainer": build_appcontainer_acl_plan(manifest, bundle_dir, common_dir, scratch_dir),
    }


def apply_firewall_plan(plan: Dict[str, Any], dry_run: bool = True) -> Dict[str, Any]:
    """Apply Windows Defender Firewall commands safely (defaults to dry_run=True!)."""
    cmds = plan["firewall"]["powershell_commands"]
    if dry_run:
        return {"applied": False, "dry_run": True, "commands": cmds}
    if sys.platform != "win32":
        return {"applied": False, "error": "Windows Defender Firewall requires Windows"}
    if not is_windows_admin():
        return {"applied": False, "error": "Administrator privileges required to apply Windows Firewall rules (run elevated or use --dry-run)"}
    full_script = "; ".join(cmds)
    proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", full_script], capture_output=True, text=True, timeout=30)
    return {"applied": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}


def namespace_appcontainer_name(ns_id: str) -> str:
    """Deterministic Windows AppContainer profile moniker per namespace group."""
    safe = "".join(ch if (ch.isalnum() or ch in ".-") else "-" for ch in ns_id)
    digest = hashlib.sha256(f"ns:{ns_id}".encode("utf-8")).hexdigest()[:8]
    return f"TifaLAB.NS.{safe}.{digest}"


def build_namespace_acl_plan(
    ns_policy: Dict[str, Any],
    namespaces_root: Path,
    other_ns_ids: List[str],
    container_dirs: List[Path] | None = None,
    resolve_real_sid: bool = False,
) -> Dict[str, Any]:
    """
    Build least-privilege NTFS ACL plan isolating a namespace from sibling namespaces.
    Generates EXPLICIT NTFS DENY rules so `ai-agents` / `external-tools` cannot even READ
    `namespaces/tifalab-eco/` (closing the Low-IL world-readable gap!), plus optional
    Low-IL overlay write labels (fixing INV-05!) and optional real AppContainer SID lookup.
    """
    ns_id = ns_policy["id"]
    ns_dir = (Path(namespaces_root).resolve() / ns_id).resolve()
    moniker = namespace_appcontainer_name(ns_id)
    sid_placeholder = f"*S-1-15-2-<{moniker}>"
    resolved_sid = ""
    if resolve_real_sid and sys.platform == "win32":
        try:
            userenv = ctypes.windll.userenv
            adv = ctypes.windll.advapi32
            import ctypes.wintypes as _wt
            userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [_wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
            userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
            adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_wt.LPWSTR)]
            adv.ConvertSidToStringSidW.restype = _wt.BOOL
            adv.FreeSid.argtypes = [ctypes.c_void_p]
            ctypes.windll.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            psid = ctypes.c_void_p()
            hr = userenv.DeriveAppContainerSidFromAppContainerName(moniker, ctypes.byref(psid))
            if hr == 0 and psid.value:
                out = _wt.LPWSTR()
                if adv.ConvertSidToStringSidW(psid, ctypes.byref(out)):
                    resolved_sid = str(out.value or "")
                    ctypes.windll.kernel32.LocalFree(out)
                adv.FreeSid(psid)
        except Exception:
            resolved_sid = ""
    sid_token = f"*{resolved_sid}" if resolved_sid else sid_placeholder

    cmds: List[str] = []
    denies: List[str] = []
    grants: List[Dict[str, str]] = []
    overlay_commands: List[str] = []

    # Own containers & inbox only
    own_containers = ns_dir / "containers"
    own_inbox = ns_dir / "inbox"
    grants.append({"path": str(own_containers), "rights": "M"})
    grants.append({"path": str(own_inbox), "rights": "RX"})
    cmds.append(f'icacls "{own_containers}" /grant "{sid_token}:(OI)(CI)(M)"')
    cmds.append(f'icacls "{own_inbox}" /grant "{sid_token}:(OI)(CI)(RX)"')

    # Intra-namespace shared volumes (only present on first-party groups like tifalab-eco)
    for vol in ns_policy.get("shared_volumes") or []:
        vp = ns_dir / vol["host_rel"]
        right = "M" if vol["mode"] == "rw" else "RX"
        grants.append({"path": str(vp), "rights": right})
        cmds.append(f'icacls "{vp}" /grant "{sid_token}:(OI)(CI)({right})"')

    # EXPLICIT NTFS DENY on every other namespace (takes precedence over ALLOW in Windows!)
    if ns_policy.get("os_principal", {}).get("deny_other_namespaces", True):
        for other_id in sorted(set(other_ns_ids)):
            if other_id == ns_id:
                continue
            other_dir = (Path(namespaces_root).resolve() / other_id).resolve()
            denies.append(str(other_dir))
            cmds.append(f'icacls "{other_dir}" /deny "{sid_token}:(OI)(CI)(F)"')

    # Optional per-container Low-IL overlay write labels (closes INV-05!)
    for cdir in (container_dirs or []):
        ov = Path(cdir).resolve() / "overlay"
        if ov.is_dir():
            overlay_commands.append(f'icacls "{ov}" /setintegritylevel "(OI)(CI)L" /T')

    return {
        "namespace": ns_id,
        "appcontainer_moniker": moniker,
        "resolved_sid": resolved_sid,
        "uses_placeholder_sid": not bool(resolved_sid),
        "requires_admin_to_apply": True,
        "currently_admin": is_windows_admin(),
        "grants": grants,
        "explicit_denies": denies,
        "overlay_low_il_commands": overlay_commands,
        "icacls_commands": cmds,
    }


def build_namespace_firewall_plan(ns_policy: Dict[str, Any], program_paths: List[str]) -> Dict[str, Any]:
    """
    Build Windows Defender Firewall rules enforcing namespace network zones:
      - `deny-all` / `vm-disabled`: block ALL outbound including loopback & LAN
      - `controlled-http`: block RFC1918 + 127.0.0.0/8 + ::1 + link-local; allow TCP 443 only
      - `internal-mesh`: block RFC1918 except intra-namespace loopback broker
    """
    ns_id = ns_policy["id"]
    nz = ns_policy.get("network_zone", {})
    mode = nz.get("mode", "deny-all")
    group = f"TifaLAB-NS-{ns_id}"
    cmds: List[str] = [f"Get-NetFirewallRule -Group '{group}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"]
    rules: List[Dict[str, Any]] = []

    for prog in program_paths:
        slug = hashlib.sha256(prog.encode("utf-8")).hexdigest()[:6]
        if mode in ("deny-all", "vm-disabled"):
            rn = f"TFL-NS-{ns_id}-BlockAll-{slug}"
            rules.append({"name": rn, "program": prog, "action": "Block", "remote": "Any"})
            cmds.append(
                f"New-NetFirewallRule -DisplayName '{rn}' -Group '{group}' "
                f"-Direction Outbound -Action Block -Program '{prog}' -Profile Any"
            )
        elif mode == "controlled-http":
            # Explicitly block 127.0.0.0/8 & ::1 so ai-agents cannot reach tifalab-eco loopback APIs!
            blocked = list(_RFC1918_AND_LOCAL) + ["::1/128"]
            rlist = ",".join(f"'{cidr}'" for cidr in blocked)
            rn_blk = f"TFL-NS-{ns_id}-BlockLANLoop-{slug}"
            rn_ok = f"TFL-NS-{ns_id}-Allow443-{slug}"
            rules.append({"name": rn_blk, "program": prog, "action": "Block", "remote": blocked})
            rules.append({"name": rn_ok, "program": prog, "action": "Allow", "proto": "TCP", "ports": [443]})
            cmds.append(
                f"New-NetFirewallRule -DisplayName '{rn_blk}' -Group '{group}' "
                f"-Direction Outbound -Action Block -Program '{prog}' -RemoteAddress @({rlist}) -Profile Any"
            )
            cmds.append(
                f"New-NetFirewallRule -DisplayName '{rn_ok}' -Group '{group}' "
                f"-Direction Outbound -Action Allow -Protocol TCP -RemotePort 443 -Program '{prog}' -Profile Any"
            )
        elif mode == "internal-mesh":
            lan_only = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
            rlist = ",".join(f"'{cidr}'" for cidr in lan_only)
            rn_lan = f"TFL-NS-{ns_id}-BlockLAN-{slug}"
            rules.append({"name": rn_lan, "program": prog, "action": "Block", "remote": lan_only})
            cmds.append(
                f"New-NetFirewallRule -DisplayName '{rn_lan}' -Group '{group}' "
                f"-Direction Outbound -Action Block -Program '{prog}' -RemoteAddress @({rlist}) -Profile Any"
            )

    return {
        "namespace": ns_id,
        "group": group,
        "network_mode": mode,
        "allow_loopback_intra_ns_only": bool(nz.get("allow_loopback_intra_ns_only", False)),
        "requires_admin_to_apply": True,
        "currently_admin": is_windows_admin(),
        "rules": rules,
        "powershell_commands": cmds,
    }
