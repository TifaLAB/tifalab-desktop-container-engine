# -*- coding: utf-8 -*-
"""Offline Ed25519-signed license lease issuer & verifier (eco-updater-license prototype)."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .crypto_trust import load_private_key, load_public_key, sign_token_payload, verify_token_payload


_CLOCK_ROLLBACK_GRACE_SEC = 300  # tolerate up to 5 min NTP jitter


def _os_machine_id() -> str:
    """Read OS-managed machine ID (Windows MachineGuid / Linux machine-id / macOS IOPlatformUUID)."""
    from .sandbox_adapters import get_sandbox_adapter

    return get_sandbox_adapter().get_machine_id()


def device_fingerprint_hash() -> str:
    """Privacy-safe local device hash bound to OS machine identifier."""
    raw = f"{_os_machine_id()}|{platform.system()}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _check_and_advance_watermark(watermark_path: Path, now_ts: int) -> tuple[bool, str]:
    last_seen = 0
    if watermark_path.is_file():
        try:
            data = json.loads(watermark_path.read_text(encoding="utf-8"))
            last_seen = int(data.get("last_seen_ts", 0))
        except (OSError, ValueError, json.JSONDecodeError):
            last_seen = 0
    if last_seen and now_ts + _CLOCK_ROLLBACK_GRACE_SEC < last_seen:
        return False, f"System clock rollback detected (now={now_ts} < last_seen={last_seen})"
    if now_ts > last_seen:
        watermark_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = watermark_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"last_seen_ts": now_ts}), encoding="utf-8")
        os.replace(tmp, watermark_path)
    return True, "ok"


def issue_license_token(
    private_key_path: Path,
    account_id: str,
    plan: str,
    entitled_apps: List[str],
    features: List[str] | None = None,
    ttl_days: int = 365,
    offline_grace_days: int = 30,
    bind_device: bool = True,
) -> str:
    now = int(time.time())
    payload: Dict[str, Any] = {
        "schema": "tifalab.license.v1",
        "account_id": account_id,
        "plan": plan,
        "entitled_apps": entitled_apps,
        "features": features or [],
        "device_hash": device_fingerprint_hash() if bind_device else None,
        "issued_at": now,
        "expires_at": now + ttl_days * 86400,
        "offline_grace_days": offline_grace_days,
    }
    return sign_token_payload(payload, load_private_key(private_key_path))


def verify_license_for_app(
    token: str,
    public_key_path: Path,
    app_id: str,
    watermark_path: Optional[Path] = None,
) -> tuple[bool, str, Dict[str, Any]]:
    try:
        payload = verify_token_payload(token, load_public_key(public_key_path))
    except Exception as exc:
        return False, f"Invalid license signature: {exc}", {}

    if payload.get("device_hash") and payload["device_hash"] != device_fingerprint_hash():
        return False, "License bound to a different device", payload
    now = int(time.time())
    if watermark_path is not None:
        wm_ok, wm_msg = _check_and_advance_watermark(Path(watermark_path), now)
        if not wm_ok:
            return False, wm_msg, payload
    if now > int(payload.get("expires_at", 0)):
        return False, "License expired (user data export remains unlocked)", payload
    apps = payload.get("entitled_apps") or []
    if "*" not in apps and app_id not in apps:
        return False, f"App '{app_id}' not entitled under plan '{payload.get('plan')}'", payload
    return True, "ok", payload
