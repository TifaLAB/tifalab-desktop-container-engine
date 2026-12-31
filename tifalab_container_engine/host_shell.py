# -*- coding: utf-8 -*-
"""Thin Host Shell (web-brokered): startup handshake + fallback recovery HTML + optional PyWebView."""
from __future__ import annotations

import html
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


def wait_for_health_and_contract(base_url: str, token: str, expected_contract: str = "1.0", timeout_sec: float = 10.0) -> Tuple[bool, Dict[str, Any]]:
    deadline = time.time() + timeout_sec
    last_err = ""
    while time.time() < deadline:
        try:
            hreq = urllib.request.Request(f"{base_url}/api/health", headers={"X-TifaLAB-Token": token})
            with urllib.request.urlopen(hreq, timeout=1.0) as resp:
                if resp.status != 200:
                    continue
            creq = urllib.request.Request(f"{base_url}/api/contract", headers={"X-TifaLAB-Token": token})
            with urllib.request.urlopen(creq, timeout=1.5) as resp:
                contract = json.loads(resp.read().decode("utf-8"))
            if contract.get("ui_contract_version") != expected_contract:
                return False, {"error": "ui_contract_mismatch", "expected": expected_contract, "got": contract.get("ui_contract_version")}
            return True, contract
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_err = str(exc)
            time.sleep(0.15)
    return False, {"error": "timeout", "detail": last_err}


def build_recovery_html(app_id: str, reason: str) -> str:
    """Embedded local recovery screen so GUI never shows a frozen blank white window."""
    safe_id = html.escape(app_id)
    safe_reason = html.escape(reason)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'unsafe-inline'"/>
<title>TifaLAB Recovery — {safe_id}</title>
</head>
<body style="font-family:Segoe UI,sans-serif;background:#f8fafc;color:#0f172a;padding:40px;">
  <h2>Container Unavailable: {safe_id}</h2>
  <p>The isolated app backend could not start cleanly or failed its contract check.</p>
  <pre style="background:#fff;border:1px solid #cbd5e1;padding:12px;">{safe_reason}</pre>
  <p>Recommended actions: <strong>Restart</strong> · <strong>Repair Image</strong> · <strong>Rollback to N-1</strong> · <strong>Export Logs</strong></p>
</body>
</html>"""


def open_webview_window(title: str, url: str, width: int = 960, height: int = 640) -> None:
    """Open thin native PyWebView window (uses OS WebView2/WKWebView/WebKitGTK)."""
    import webview  # imported lazily so headless CLI/tests stay lightweight

    webview.create_window(title, url, width=width, height=height, background_color="#0f172a")
    webview.start()


def spawn_host_shell(
    title: str,
    url: str,
    width: int = 960,
    height: int = 640,
    cwd: Optional[Path] = None,
) -> subprocess.Popen[bytes]:
    """
    Launch thin PyWebView host_shell passing the authenticated URL via stdin pipe
    so the secret `?t=<token>` never appears in OS process argv / CommandLine!
    """
    cmd = (
        [sys.executable, "--host-shell-mode"]
        if getattr(sys, "frozen", False)
        else [sys.executable, "-m", "tifalab_container_engine.host_shell"]
    )
    proc = subprocess.Popen(
        [
            *cmd,
            "--title",
            title,
            "--stdin-url",
            "--width",
            str(int(width)),
            "--height",
            str(int(height)),
        ],
        cwd=str(cwd) if cwd is not None else None,
        stdin=subprocess.PIPE,
        shell=False,
    )
    if proc.stdin is not None:
        proc.stdin.write((url.strip() + "\n").encode("utf-8"))
        proc.stdin.flush()
        proc.stdin.close()
    return proc


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="TifaLAB thin native PyWebView host-shell window")
    parser.add_argument("--title", default="TifaLAB App")
    parser.add_argument("--url", default=None, help="Legacy URL arg (avoid for URLs containing secret tokens)")
    parser.add_argument("--stdin-url", action="store_true", help="Read URL securely from stdin (zero argv token leak)")
    parser.add_argument("--width", type=int, default=960)
    parser.add_argument("--height", type=int, default=640)
    args = parser.parse_args()
    target_url = sys.stdin.readline().strip() if args.stdin_url else (args.url or "")
    if not target_url.startswith(("http://127.0.0.1:", "http://localhost:", "https://")):
        raise SystemExit("Refusing to open invalid or non-loopback host_shell URL")
    open_webview_window(args.title, target_url, width=args.width, height=args.height)
