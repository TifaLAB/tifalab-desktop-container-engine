# -*- coding: utf-8 -*-
"""
Minimal isolated web-brokered GUI app inside examples/hello-gui-app/rootfs/.
Enforces:
  - Strict loopback bind (127.0.0.1:<ephemeral>)
  - Mandatory per-run bearer token header (`X-TifaLAB-Token`) on APIs
  - Strict Content-Security-Policy header
  - `/api/health`, `/api/contract`, and `/api/mcp/execute`
"""
from __future__ import annotations

import hmac
import json
import os
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


APP_ID = os.environ.get("TIFALAB_APP_ID", "hello-gui-app")
APP_VERSION = os.environ.get("TIFALAB_APP_VERSION", "1.0.0")
BIND_HOST = os.environ.get("TIFALAB_BIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("TIFALAB_PORT", "0"))
TOKEN = os.environ.get("TIFALAB_SESSION_TOKEN", "")
CSP = os.environ.get("TIFALAB_CSP", "default-src 'self'")
CONTRACT_VERSION = os.environ.get("TIFALAB_UI_CONTRACT_VERSION", "1.0")
SCRATCH_DIR = Path(os.environ.get("TIFALAB_SCRATCH_DIR", "."))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authorized(self) -> bool:
        got = self.headers.get("X-TifaLAB-Token", "")
        return bool(TOKEN) and hmac.compare_digest(got, TOKEN)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            body = f"<!doctype html><html><head><title>{APP_ID}</title></head><body><h1>TifaLAB Safe GUI Container: {APP_ID} v{APP_VERSION}</h1><p>Isolated web-brokered runtime active.</p></body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return

        if self.path == "/api/health":
            self._send_json(200, {"ok": True, "app_id": APP_ID, "version": APP_VERSION})
        elif self.path == "/api/contract":
            self._send_json(200, {"app_id": APP_ID, "version": APP_VERSION, "ui_contract_version": CONTRACT_VERSION, "gui_mode": "web-brokered"})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        if self.path != "/api/mcp/execute":
            self._send_json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        name = req.get("name", "")
        args = req.get("arguments") or {}
        if name == "ping":
            self._send_json(200, {"success": True, "echo": args.get("message", "pong"), "app_id": APP_ID})
        elif name == "stage_note":
            SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
            note_file = SCRATCH_DIR / "staged_note.json"
            note_file.write_text(json.dumps({"title": args.get("title"), "body": args.get("body")}), encoding="utf-8")
            self._send_json(200, {"success": True, "staged": note_file.name})
        else:
            self._send_json(400, {"success": False, "error": f"unknown tool: {name}"})


class LoopbackHTTPServer(ThreadingHTTPServer):
    """Avoid reverse-DNS `socket.getfqdn()` stalls inside deny-all sandboxes (e.g. macOS Seatbelt)."""

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


if __name__ == "__main__":
    srv = LoopbackHTTPServer((BIND_HOST, PORT), Handler)
    srv.serve_forever()
