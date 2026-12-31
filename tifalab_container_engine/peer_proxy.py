# -*- coding: utf-8 -*-
"""
Lightweight In-Process Peer Proxy Broker (Zero Extra Daemon).

Enforces intra-namespace container-to-container links on `127.0.0.1` without
requiring Administrator Firewall edits for every link:
  - Strictly rejects cross-namespace routes (`PermissionError`).
  - Strictly allows loopback upstream targets only (prevents SSRF).
  - Authenticates callers with a per-route 256-bit token (`X-TifaLAB-Peer-Token`)
    and strips that token before forwarding upstream.
  - Enforces sliding-window per-route rate limits (returns HTTP 429).
  - Supports Sleep-to-Zero `wake_callback(target_id)` (`wake-on-peer`).
  - Appends every allowed/denied call to JSONL audit log.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Tuple


_ALLOWED_LOOPBACK = {"127.0.0.1", "localhost"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class PeerRoute:
    route_id: str
    namespace_id: str
    source_id: str
    target_id: str
    target_host: str
    target_port: int
    token: str
    rate_limit_per_min: int = 120
    allowed_methods: Tuple[str, ...] = ("GET", "POST")
    history: Deque[float] = field(default_factory=deque)


class PeerProxyBroker:
    """In-process loopback HTTP proxy enforcing intra-namespace peer links and wake-on-peer."""

    def __init__(
        self,
        audit_log_path: Optional[Path] = None,
        wake_callback: Optional[Callable[[str, str], bool]] = None,
    ) -> None:
        self.audit_log_path = Path(audit_log_path).resolve() if audit_log_path else None
        if self.audit_log_path:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.wake_callback = wake_callback
        self._lock = threading.Lock()
        self._routes: Dict[str, PeerRoute] = {}
        self._server = self._build_server()
        self.port = int(self._server.server_address[1])
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _audit(self, event: Dict[str, Any]) -> None:
        if not self.audit_log_path:
            return
        event.setdefault("ts", _utc_now())
        with self._lock:
            with self.audit_log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")

    def register_route(
        self,
        source_ns: str,
        source_id: str,
        target_ns: str,
        target_id: str,
        target_port: int,
        target_host: str = "127.0.0.1",
        rate_limit_per_min: int = 120,
        allowed_methods: Tuple[str, ...] = ("GET", "POST"),
    ) -> Dict[str, Any]:
        if source_ns != target_ns:
            self._audit({
                "action": "register_denied",
                "reason": "cross_namespace_denied",
                "source_ns": source_ns,
                "target_ns": target_ns,
                "source_id": source_id,
                "target_id": target_id,
            })
            raise PermissionError(f"Cross-namespace peer route denied: {source_ns} -> {target_ns}")
        if target_host not in _ALLOWED_LOOPBACK:
            raise PermissionError(f"Peer proxy only permits loopback targets, got: {target_host}")
        port = int(target_port)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid target port: {port}")

        route_id = f"{source_ns}/{source_id}-to-{target_id}"
        token = secrets.token_hex(32)
        with self._lock:
            self._routes[route_id] = PeerRoute(
                route_id=route_id,
                namespace_id=source_ns,
                source_id=source_id,
                target_id=target_id,
                target_host=target_host,
                target_port=port,
                token=token,
                rate_limit_per_min=max(1, int(rate_limit_per_min)),
                allowed_methods=tuple(m.upper() for m in allowed_methods),
            )
        return {
            "route_id": route_id,
            "proxy_url": f"{self.base_url}/peer/{route_id}",
            "token": token,
            "namespace_id": source_ns,
            "target_port": port,
        }

    def update_target_port(self, route_id: str, target_port: int) -> None:
        with self._lock:
            r = self._routes.get(route_id)
            if r is not None:
                r.target_port = int(target_port)

    def remove_route(self, route_id: str) -> bool:
        with self._lock:
            return self._routes.pop(route_id, None) is not None

    def _build_server(self) -> ThreadingHTTPServer:
        broker = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle_proxy(self) -> None:
                if not self.path.startswith("/peer/"):
                    self._send_json(404, {"error": "not_found"})
                    return
                rest = self.path[len("/peer/") :]
                # Expected: <ns>/<source>-to-<target>/<subpath>
                parts = rest.split("/", 2)
                if len(parts) < 2:
                    self._send_json(400, {"error": "invalid_route"})
                    return
                route_id = f"{parts[0]}/{parts[1]}"
                subpath = "/" + (parts[2] if len(parts) == 3 else "")
                if ".." in subpath:
                    self._send_json(400, {"error": "path_traversal_blocked"})
                    return

                with broker._lock:
                    route = broker._routes.get(route_id)
                if route is None:
                    broker._audit({"action": "forward_denied", "reason": "unknown_route", "route_id": route_id})
                    self._send_json(403, {"error": "route_denied"})
                    return

                got_tok = self.headers.get("X-TifaLAB-Peer-Token", "")
                if not hmac.compare_digest(got_tok, route.token):
                    broker._audit({"action": "forward_denied", "reason": "bad_token", "route_id": route_id})
                    self._send_json(401, {"error": "unauthorized"})
                    return

                if self.command.upper() not in route.allowed_methods:
                    broker._audit({"action": "forward_denied", "reason": "method_denied", "route_id": route_id, "method": self.command})
                    self._send_json(405, {"error": "method_not_allowed"})
                    return

                now = time.monotonic()
                rate_limited = False
                with broker._lock:
                    while route.history and now - route.history[0] > 60.0:
                        route.history.popleft()
                    if len(route.history) >= route.rate_limit_per_min:
                        rate_limited = True
                    else:
                        route.history.append(now)
                if rate_limited:
                    broker._audit({"action": "forward_denied", "reason": "rate_limited", "route_id": route_id})
                    self._send_json(429, {"error": "rate_limited"})
                    return

                # Trigger optional Sleep-to-Zero wake-on-peer hook
                if broker.wake_callback:
                    try:
                        broker.wake_callback(route.namespace_id, route.target_id)
                    except Exception:
                        pass

                length = int(self.headers.get("Content-Length", "0") or 0)
                if length > 2 * 1024 * 1024:
                    self._send_json(413, {"error": "payload_too_large"})
                    return
                data = self.rfile.read(length) if length > 0 else None

                # Strip peer bearer token before forwarding upstream
                fwd_headers = {}
                ct = self.headers.get("Content-Type")
                if ct:
                    fwd_headers["Content-Type"] = ct
                target_url = f"http://{route.target_host}:{route.target_port}{subpath}"
                req = urllib.request.Request(target_url, data=data, headers=fwd_headers, method=self.command.upper())
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        raw = resp.read(4 * 1024 * 1024)
                        broker._audit({"action": "forwarded", "route_id": route_id, "status": resp.status, "method": self.command})
                        self.send_response(resp.status)
                        self.send_header("Content-Type", resp.headers.get("Content-Type", "application/octet-stream"))
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                except urllib.error.HTTPError as exc:
                    try:
                        raw = exc.read()
                        broker._audit({"action": "forwarded", "route_id": route_id, "status": exc.code, "method": self.command})
                        self.send_response(exc.code)
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                    finally:
                        exc.close()
                except Exception as exc:
                    broker._audit({"action": "upstream_error", "route_id": route_id, "error": str(exc)})
                    self._send_json(502, {"error": "upstream_unavailable"})

            def do_GET(self) -> None:  # noqa: N802
                self._handle_proxy()

            def do_POST(self) -> None:  # noqa: N802
                self._handle_proxy()

        return ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
