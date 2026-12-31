# -*- coding: utf-8 -*-
"""
Frozen-safe portable entrypoint for TifaLAB Container Engine (Windows EXE).
  - Double-clicking with NO args launches Engine Desktop in a native PyWebView window
    using persistent state at <PORTABLE_ROOT>/app/data/engine_state.
  - Supports `--host-shell-mode` for child isolated app PyWebView windows.
  - Supports `--smoke-port <N>` / `--no-open` / `--web` / all CLI subcommands!
"""
from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path


def _portable_root() -> Path:
    env_root = os.environ.get("TIFALAB_PORTABLE_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    exe_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    # When running from <Portable>/app/bin/<Exe>.exe, step up two directories
    if exe_dir.name.lower() == "bin" and exe_dir.parent.name.lower() == "app":
        return exe_dir.parent.parent
    return exe_dir


def _set_app_id(app_id: str) -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def _resolve_icon_path() -> Path | None:
    candidates = []
    if getattr(sys, "frozen", False):
        meipass = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidates.append(meipass / "icons" / "app.ico")
    pr = _portable_root()
    candidates.extend([
        pr / "app" / "icons" / "app.ico",
        Path(__file__).resolve().parent / "icons" / "app.ico",
    ])
    for c in candidates:
        if c.is_file():
            return c
    return None


def _safe_print(msg: str) -> None:
    if sys.stdout is None:
        return
    try:
        print(msg, flush=True)
    except Exception:
        pass


def _run_smoke_test(app, token: str, smoke_log: str | None) -> int:
    import json

    checks: dict[str, object] = {}
    errors: list[str] = []

    required_mods = ["cryptography", "flask", "psutil", "pefile", "sqlite3", "tkinter", "webview"]
    if sys.platform == "win32":
        required_mods.extend(["win32security", "win32process", "win32api", "win32con", "clr"])
    for mod in required_mods:
        try:
            __import__(mod)
            checks[f"import:{mod}"] = "ok"
        except Exception as exc:
            checks[f"import:{mod}"] = f"error:{exc}"
            errors.append(f"import {mod}: {exc}")

    # Confirm zero external MCP packages leaked into the frozen runtime
    for forbidden in ("mcp", "fastmcp"):
        try:
            __import__(forbidden)
            checks[f"no_mcp:{forbidden}"] = "error:present"
            errors.append(f"unexpected external MCP package bundled: {forbidden}")
        except ImportError:
            checks[f"no_mcp:{forbidden}"] = "absent"

    try:
        client = app.test_client()
        r_index = client.get(f"/?t={token}", follow_redirects=True)
        checks["http_index"] = r_index.status_code
        if r_index.status_code != 200 or b"TifaLAB" not in r_index.data:
            errors.append(f"index unexpected response: {r_index.status_code}")

        r_health = client.get("/api/health", headers={"X-TifaLAB-Token": token})
        checks["http_health"] = r_health.status_code
        if r_health.status_code != 200:
            errors.append(f"/api/health unexpected status: {r_health.status_code}")

        r_css = client.get("/static/css/engine_desktop.css")
        r_js = client.get("/static/js/engine_desktop_studio.js")
        checks["http_css"] = r_css.status_code
        checks["http_studio_js"] = r_js.status_code
        if r_css.status_code != 200 or r_js.status_code != 200:
            errors.append(f"static asset status css={r_css.status_code} js={r_js.status_code}")
    except Exception as exc:
        errors.append(f"flask smoke test error: {exc}")

    report = {
        "ok": len(errors) == 0,
        "frozen": bool(getattr(sys, "frozen", False)),
        "portable_root": str(_portable_root()),
        "checks": checks,
        "errors": errors,
    }
    payload = json.dumps(report, indent=2)
    if smoke_log:
        lp = Path(smoke_log)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lp.write_text(payload + "\n", encoding="utf-8")
    _safe_print(payload)
    return 0 if not errors else 1


def main() -> int:
    _set_app_id("TifaLAB.ContainerEngine.Desktop")
    args = sys.argv[1:]

    # 1. Child thin host-shell window mode (replaces `python -m ...host_shell` when frozen)
    if args and args[0] == "--host-shell-mode":
        import argparse
        from tifalab_container_engine.host_shell import open_webview_window

        p = argparse.ArgumentParser()
        p.add_argument("--title", default="TifaLAB App")
        p.add_argument("--url", default=None)
        p.add_argument("--stdin-url", action="store_true")
        p.add_argument("--width", type=int, default=960)
        p.add_argument("--height", type=int, default=640)
        ns = p.parse_args(args[1:])
        target = sys.stdin.readline().strip() if ns.stdin_url else (ns.url or "")
        if not target.startswith(("http://127.0.0.1:", "http://localhost:", "https://")):
            return 2
        open_webview_window(ns.title, target, width=ns.width, height=ns.height)
        return 0

    pr = _portable_root()
    if (pr / "app").is_dir():
        for sub in ("config", "data", "logs"):
            (pr / "app" / sub).mkdir(parents=True, exist_ok=True)
        default_state = pr / "app" / "data" / "engine_state"
    else:
        default_state = pr / ".tifalab_engine_state"
    default_state.mkdir(parents=True, exist_ok=True)

    # 2. If user passed explicit CLI subcommand (other than bare desktop flags), delegate to cli.main()
    subcommands = {
        "init", "keygen", "validate", "sign", "verify", "gen-oci", "install",
        "reconcile", "disk-profile", "issue-license", "verify-license",
        "import-file", "export-file", "backup", "restore", "stats",
        "preflight", "scan-installer", "vendor-init", "vendor-sbie",
        "vendor-wipe", "tier2-wsb", "hw-popup-demo", "desktop",
    }
    if any(a in subcommands for a in args):
        from tifalab_container_engine.cli import main as cli_main
        final_args = args if "--root" in args else ["--root", str(default_state), *args]
        return int(cli_main(final_args))

    # 3. Normal desktop double-click launch!
    import argparse
    from tifalab_container_engine.adapter import allocate_ephemeral_loopback_port
    from tifalab_container_engine.desktop.server import create_desktop_app

    dp = argparse.ArgumentParser(description="TifaLAB Container Engine Desktop")
    dp.add_argument("--root", default=str(default_state))
    dp.add_argument("--port", type=int, default=0)
    dp.add_argument("--mode", choices=("desktop", "web", "headless"), default="desktop")
    dp.add_argument("--web", action="store_true")
    dp.add_argument("--no-open", action="store_true")
    dp.add_argument("--smoke-test", action="store_true")
    dp.add_argument("--smoke-log", default=None)
    ns = dp.parse_args(args)

    state_root = Path(ns.root).resolve()
    state_root.mkdir(parents=True, exist_ok=True)
    port = ns.port or allocate_ephemeral_loopback_port()
    app, token, eng = create_desktop_app(state_root, disk_mode="auto")

    if ns.smoke_test:
        try:
            return _run_smoke_test(app, token, ns.smoke_log)
        finally:
            for app_id in list(eng.running.keys()):
                eng.stop_app(app_id)

    launch_url = f"http://127.0.0.1:{port}/?t={token}"
    _safe_print(f"TifaLAB Container Engine listening on http://127.0.0.1:{port}")
    _safe_print(f"State root: {state_root}")

    effective_mode = "web" if ns.web else ns.mode
    if effective_mode in ("web", "headless") or ns.no_open:
        if effective_mode == "web" and not ns.no_open:
            threading.Timer(0.6, lambda: webbrowser.open(launch_url)).start()
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)
        return 0

    srv_thread = threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True),
        daemon=True,
    )
    srv_thread.start()
    time.sleep(0.5)
    try:
        import webview
        icon_p = _resolve_icon_path()
        kwargs = {
            "width": 1320,
            "height": 840,
            "min_size": (960, 620),
            "background_color": "#0f141b",
        }
        from tifalab_container_engine import get_engine_version
        ver = get_engine_version()
        webview.create_window(f"TifaLAB Container Engine ({ver})", launch_url, **kwargs)
        webview.start(icon=str(icon_p) if icon_p else None)
    except Exception as exc:
        _safe_print(f"[!] PyWebView fallback to browser: {exc}")
        webbrowser.open(launch_url)
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
    finally:
        for app_id in list(eng.running.keys()):
            eng.stop_app(app_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
