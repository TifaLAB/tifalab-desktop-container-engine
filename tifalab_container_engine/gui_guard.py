# -*- coding: utf-8 -*-
"""
Phase 3 Host-Protective GUI Isolation Layer.

Protects the host GUI from third-party desktop apps:
  - Isolated clipboard policy by default (`isolated` | `paste-once-broker` | `read-only-broker`)
  - One-shot sanitized text/image paste helper (strips control bytes & caps size!)
  - Host-drawn container border badge spec (cannot be hidden or spoofed by app inside desktop)
  - Screen-capture, global-hook, and UIPI protection matrix
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, Optional


_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ClipboardBrokerGate:
    """Blocks silent continuous clipboard snooping; only releases content on explicit user action."""

    def __init__(self, app_id: str, mode: str = "isolated", max_bytes: int = 256 * 1024) -> None:
        if mode not in ("isolated", "paste-once-broker", "read-only-broker"):
            raise ValueError(f"Invalid clipboard mode: {mode}")
        self.app_id = app_id
        self.mode = mode
        self.max_bytes = max_bytes
        self._container_clipboard: str = ""
        self._one_shot_ticket: Optional[tuple[str, float]] = None

    def set_container_clipboard(self, text: str) -> None:
        """Internal clipboard stays strictly inside the container."""
        self._container_clipboard = self._sanitize(text)

    def authorize_host_paste_once(self, host_text: str, ttl_sec: float = 10.0) -> Dict[str, Any]:
        """Host user presses Ctrl+Shift+V / 'Paste Once' button to grant ONE sanitized paste."""
        clean = self._sanitize(host_text)
        self._one_shot_ticket = (clean, time.time() + ttl_sec)
        return {"authorized": True, "bytes": len(clean.encode("utf-8")), "ttl_sec": ttl_sec}

    def read_clipboard_from_container(self) -> Dict[str, Any]:
        """Called when the isolated app invokes GetClipboardData()."""
        if self._one_shot_ticket is not None:
            payload, expires_at = self._one_shot_ticket
            self._one_shot_ticket = None
            if time.time() <= expires_at:
                return {"source": "host-paste-once", "allowed": True, "text": payload}
        if self.mode == "isolated":
            return {"source": "container-private", "allowed": True, "text": self._container_clipboard}
        return {"source": "blocked", "allowed": False, "text": ""}

    def _sanitize(self, text: str) -> str:
        clean = _CTRL_RE.sub("", str(text or ""))
        raw = clean.encode("utf-8")
        if len(raw) > self.max_bytes:
            clean = raw[: self.max_bytes].decode("utf-8", errors="ignore")
        return clean


def build_gui_protection_descriptor(meta: Dict[str, Any]) -> Dict[str, Any]:
    """Summarize exact active GUI shields & host-drawn frame badge for a vendor container."""
    gi = meta.get("gui_isolation", {})
    net_mode = meta.get("network", {}).get("egress_mode", "deny-all")
    tier = meta.get("tier", "tier1b-install-bubble")
    return {
        "app_id": meta["id"],
        "tier": tier,
        "isolated_desktop": bool(gi.get("isolated_desktop", True)),
        "uipi_low_integrity": bool(gi.get("uipi_low_integrity", True)),
        "clipboard_mode": gi.get("clipboard_mode", "isolated"),
        "block_screen_capture": bool(gi.get("block_screen_capture", True)),
        "block_global_hooks": bool(gi.get("block_global_hooks", True)),
        "frame_badge": {
            "color": gi.get("badge_color", "#0284C7"),
            "label": f"[{gi.get('badge_label', meta['id'])} · {tier} · Net:{net_mode}]",
            "kill_switch_enabled": True,
        },
        "protections": {
            "blocks_bitblt_host_capture": bool(gi.get("block_screen_capture", True)),
            "blocks_wh_keyboard_ll_host_snoop": bool(gi.get("block_global_hooks", True)),
            "blocks_sendmessage_shatter_attacks": bool(gi.get("uipi_low_integrity", True)) or bool(gi.get("isolated_desktop", True)),
            "blocks_silent_clipboard_snooping": gi.get("clipboard_mode", "isolated") != "read-only-broker",
        },
    }
