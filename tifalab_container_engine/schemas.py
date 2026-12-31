# -*- coding: utf-8 -*-
"""Pure-Python validator for tifalab.json & desired-state.json manifests."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List


_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")
_PREFIX_RE = re.compile(r"^[a-z0-9/_-]+$")
_NS_RE = re.compile(r"^[a-z0-9_]+$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")

_VALID_GUI_MODES = {"headless", "web-brokered", "tkinter-native", "wayland-relay", "microvm-gui"}
_VALID_EGRESS = {"deny-all", "allowlist", "controlled-http"}
_VALID_SQLITE = {"none", "private-wal", "broker-wal"}
_VALID_INPUT = {"none", "staged-copy", "capability-ro"}
_VALID_EXPORT = {"none", "permission-gate"}
_VALID_RISK = {"read", "write", "network", "privileged"}
_VALID_PROFILES = {"low-mem-8gb", "standard-16gb", "enterprise-strict"}
_VALID_ISOLATION_MODES = {"auto", "standard", "low-il", "appcontainer"}
_VALID_AUDIO_CAM_MODES = {False, "on-click", "session"}
_VALID_SCREEN_MODES = {False, "picker-only", "session"}


class ManifestValidationError(ValueError):
    """Raised when a manifest fails security or schema invariants."""


def validate_tifalab_manifest(manifest: Dict[str, Any]) -> List[str]:
    """Validate a tifalab.json dictionary. Returns list of errors (empty = valid)."""
    errs: List[str] = []
    if not isinstance(manifest, dict):
        return ["Manifest must be a JSON object"]

    if manifest.get("schema_version") != "1.0":
        errs.append("schema_version must be '1.0'")

    app_id = manifest.get("id", "")
    if not isinstance(app_id, str) or not _ID_RE.match(app_id):
        errs.append("id must match ^[a-z0-9][a-z0-9-]{2,62}$")

    for req in ("name", "version"):
        if not isinstance(manifest.get(req), str) or not manifest[req].strip():
            errs.append(f"{req} must be a non-empty string")

    ep = manifest.get("entrypoint")
    if not isinstance(ep, list) or not ep or not all(isinstance(x, str) and x for x in ep):
        errs.append("entrypoint must be a non-empty list of strings")

    # GUI section
    gui = manifest.get("gui")
    if not isinstance(gui, dict):
        errs.append("gui must be an object")
    else:
        if gui.get("mode") not in _VALID_GUI_MODES:
            errs.append(f"gui.mode must be one of {sorted(_VALID_GUI_MODES)}")
        if not isinstance(gui.get("csp"), str) or not gui["csp"].strip():
            errs.append("gui.csp must be a non-empty CSP policy string")
        elif "unsafe-eval" in gui["csp"]:
            errs.append("gui.csp must not permit unsafe-eval")

    # Security section (fail-closed!)
    sec = manifest.get("security")
    if not isinstance(sec, dict):
        errs.append("security must be an object")
    else:
        if sec.get("allow_x11") is True:
            errs.append("security.allow_x11=true is strictly forbidden (use wayland-relay or web-brokered)")
        for bfield in ("read_only_rootfs", "drop_all_caps", "no_new_privileges"):
            if not isinstance(sec.get(bfield), bool):
                errs.append(f"security.{bfield} must be a boolean")
        if sec.get("egress_mode") not in _VALID_EGRESS:
            errs.append(f"security.egress_mode must be one of {sorted(_VALID_EGRESS)}")
        if sec.get("egress_mode") == "allowlist":
            al = sec.get("egress_allowlist")
            if not isinstance(al, list) or not all(isinstance(x, str) and x for x in al):
                errs.append("security.egress_allowlist must be a list of strings when egress_mode='allowlist'")
        if "isolation_mode" in sec and sec["isolation_mode"] not in _VALID_ISOLATION_MODES:
            errs.append(f"security.isolation_mode must be one of {sorted(_VALID_ISOLATION_MODES)}")

    # Resources section
    res = manifest.get("resources")
    if not isinstance(res, dict):
        errs.append("resources must be an object")
    else:
        ram = res.get("ram_mb")
        if not isinstance(ram, int) or isinstance(ram, bool) or not (32 <= ram <= 16384):
            errs.append("resources.ram_mb must be an integer between 32 and 16384")
        sw = res.get("slot_weight")
        if not isinstance(sw, (int, float)) or isinstance(sw, bool) or not (0.1 <= float(sw) <= 1.0):
            errs.append("resources.slot_weight must be a number between 0.1 and 1.0")
        cpu = res.get("cpu_cap_pct")
        if not isinstance(cpu, int) or isinstance(cpu, bool) or not (5 <= cpu <= 100):
            errs.append("resources.cpu_cap_pct must be an integer between 5 and 100")
        sq = res.get("scratch_quota_mb")
        if not isinstance(sq, int) or isinstance(sq, bool) or sq < 16:
            errs.append("resources.scratch_quota_mb must be an integer >= 16")

    # Storage section
    st = manifest.get("storage")
    if not isinstance(st, dict):
        errs.append("storage must be an object")
    else:
        vp = st.get("vault_prefix", "")
        if not isinstance(vp, str) or not _PREFIX_RE.match(vp) or ".." in vp:
            errs.append("storage.vault_prefix must match ^[a-z0-9/_-]+$ without '..'")
        if st.get("sqlite_mode") not in _VALID_SQLITE:
            errs.append(f"storage.sqlite_mode must be one of {sorted(_VALID_SQLITE)}")
        if st.get("input_mode") not in _VALID_INPUT:
            errs.append(f"storage.input_mode must be one of {sorted(_VALID_INPUT)}")
        if st.get("export_mode") not in _VALID_EXPORT:
            errs.append(f"storage.export_mode must be one of {sorted(_VALID_EXPORT)}")

    # MCP section
    mcp = manifest.get("mcp")
    if not isinstance(mcp, dict):
        errs.append("mcp must be an object")
    else:
        ns = mcp.get("namespace", "")
        if not isinstance(ns, str) or not _NS_RE.match(ns):
            errs.append("mcp.namespace must match ^[a-z0-9_]+$")
        tools = mcp.get("tools")
        if not isinstance(tools, list):
            errs.append("mcp.tools must be a list")
        else:
            seen = set()
            for idx, tool in enumerate(tools):
                if not isinstance(tool, dict):
                    errs.append(f"mcp.tools[{idx}] must be an object")
                    continue
                tname = tool.get("name", "")
                if not isinstance(tname, str) or not tname:
                    errs.append(f"mcp.tools[{idx}].name must be non-empty")
                elif tname in seen:
                    errs.append(f"mcp.tools duplicate name '{tname}'")
                seen.add(tname)
                if tool.get("risk_level") not in _VALID_RISK:
                    errs.append(f"mcp.tools[{idx}].risk_level invalid")
                if not isinstance(tool.get("requires_confirmation"), bool):
                    errs.append(f"mcp.tools[{idx}].requires_confirmation must be boolean")

    # Optional devices policy (fail-closed: all hardware defaults to False, background spying forbidden!)
    if "devices" in manifest:
        dev = manifest["devices"]
        if not isinstance(dev, dict):
            errs.append("devices must be an object")
        else:
            for field in ("microphone", "camera", "system_audio"):
                if field in dev and dev[field] not in _VALID_AUDIO_CAM_MODES:
                    errs.append(f"devices.{field} must be false, 'on-click', or 'session'")
            if "screen_capture" in dev and dev["screen_capture"] not in _VALID_SCREEN_MODES:
                errs.append("devices.screen_capture must be false, 'picker-only', or 'session'")
            if dev.get("allow_background") is True:
                errs.append("devices.allow_background=true is strictly forbidden (zero silent recording)")
            if "max_session_sec" in dev:
                ms = dev["max_session_sec"]
                if not isinstance(ms, int) or isinstance(ms, bool) or not (1 <= ms <= 14400):
                    errs.append("devices.max_session_sec must be an integer between 1 and 14400")

    # Optional .common deps
    if "common_deps" in manifest:
        cdeps = manifest["common_deps"]
        if not isinstance(cdeps, list):
            errs.append("common_deps must be a list")
        else:
            for idx, d in enumerate(cdeps):
                if not isinstance(d, dict) or not all(isinstance(d.get(k), str) and d.get(k) for k in ("lib", "version", "abi")):
                    errs.append(f"common_deps[{idx}] requires string fields lib, version, abi")

    return errs


def assert_valid_tifalab_manifest(manifest: Dict[str, Any]) -> None:
    errs = validate_tifalab_manifest(manifest)
    if errs:
        raise ManifestValidationError("Invalid tifalab.json:\n  - " + "\n  - ".join(errs))


def validate_desired_state(state: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    if not isinstance(state, dict):
        return ["desired-state must be a JSON object"]
    if state.get("schema_version") != "1.0":
        errs.append("schema_version must be '1.0'")
    if not isinstance(state.get("stack_id"), str) or not state["stack_id"].strip():
        errs.append("stack_id must be non-empty string")
    if "profile" in state and state["profile"] not in _VALID_PROFILES:
        errs.append(f"profile must be one of {sorted(_VALID_PROFILES)}")
    apps = state.get("apps")
    if not isinstance(apps, list):
        errs.append("apps must be a list")
    else:
        for idx, app in enumerate(apps):
            if not isinstance(app, dict):
                errs.append(f"apps[{idx}] must be an object")
                continue
            if not isinstance(app.get("id"), str) or not _ID_RE.match(app["id"]):
                errs.append(f"apps[{idx}].id invalid")
            if not isinstance(app.get("version"), str) or not app["version"].strip():
                errs.append(f"apps[{idx}].version invalid")
            for hf in ("digest_sha256", "policy_hash"):
                val = app.get(hf, "")
                if not isinstance(val, str) or not _HEX64_RE.match(val):
                    errs.append(f"apps[{idx}].{hf} must be 64-char lowercase sha256 hex")
            if not isinstance(app.get("enabled"), bool):
                errs.append(f"apps[{idx}].enabled must be boolean")
    return errs


def load_json_file(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
