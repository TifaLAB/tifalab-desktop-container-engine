# -*- coding: utf-8 -*-
"""
Policy-enforced MCP Mesh Router (keeps Orchestrator Chatbot strictly inside the container!):
  - Ed25519-signed scoped tokens (`allowed_apps`, `allowed_tools`)
  - Closed JSON tool allowlist + rejects path traversal & shell metacharacters
  - Human-in-the-loop confirmation gate for write/network/privileged tools
  - Per-turn rate limit
  - Immutable JSONL audit log
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from urllib.parse import urlparse

from .crypto_trust import load_private_key, load_public_key, sha256_bytes, sign_token_payload, verify_token_payload


_SHELL_META_RE = re.compile(r"[;&|`$<>]|\.\.[/\\]")
_URL_META_RE = re.compile(r"[;|`$<>]|\.\.[/\\]")
_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata.azure.internal"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent 30x HTTP redirects from bypassing SSRF checks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise PermissionError(f"HTTP redirect blocked by MCP Mesh policy ({code})")


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _check_url_ssrf(url: str, resolve_dns: bool = False) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise PermissionError("Invalid or unsafe URL scheme")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        raise PermissionError(f"Blocked internal/local hostname: '{host}'")

    # Catch standard IPv4/IPv6 literals as well as decimal/hex/octal IPv4 encodings (e.g. 2130706433, 0x7f000001)
    ip_candidate = None
    try:
        ip_candidate = ipaddress.ip_address(host)
    except ValueError:
        try:
            packed = socket.inet_aton(host)
            ip_candidate = ipaddress.ip_address(socket.inet_ntoa(packed))
        except OSError:
            pass
    if ip_candidate is not None and _is_non_public_ip(ip_candidate):
        raise PermissionError(f"Blocked non-public IP literal: '{host}'")

    if resolve_dns and ip_candidate is None:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise PermissionError(f"DNS resolution failed for '{host}': {exc}") from exc
        for info in infos:
            resolved_ip = ipaddress.ip_address(info[4][0])
            if _is_non_public_ip(resolved_ip):
                raise PermissionError(f"Host '{host}' resolves to blocked non-public IP '{resolved_ip}'")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class MCPMeshRouter:
    def __init__(
        self,
        audit_log_path: Path,
        public_key_path: Path,
        max_calls_per_session: int = 10,
        resolve_dns: bool = True,
        allow_private_urls: bool = False,
    ) -> None:
        self.audit_log_path = Path(audit_log_path).resolve()
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.public_key_path = Path(public_key_path)
        self.max_calls_per_session = max_calls_per_session
        self.resolve_dns = resolve_dns
        self.allow_private_urls = allow_private_urls
        self._apps: Dict[str, Dict[str, Any]] = {}
        self._call_counts: Dict[str, int] = {}
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def register_app(self, manifest: Dict[str, Any], endpoint_url: str, session_token: str, group_ns: str = "tifalab-eco") -> None:
        ns = manifest["mcp"]["namespace"]
        tools = {t["name"]: t for t in manifest["mcp"]["tools"]}
        self._apps[ns] = {
            "app_id": manifest["id"],
            "namespace": ns,
            "group_ns": group_ns,
            "endpoint_url": endpoint_url.rstrip("/"),
            "session_token": session_token,
            "tools": tools,
        }

    def unregister_app(self, namespace: str) -> None:
        self._apps.pop(namespace, None)

    def list_tools(self, scoped_token: str) -> List[Dict[str, Any]]:
        claims = verify_token_payload(scoped_token, load_public_key(self.public_key_path))
        allowed_apps = set(claims.get("allowed_apps") or [])
        allowed_tools = set(claims.get("allowed_tools") or ["*"])
        out: List[Dict[str, Any]] = []
        for ns, meta in self._apps.items():
            if "*" not in allowed_apps and ns not in allowed_apps and meta["app_id"] not in allowed_apps:
                continue
            for tname, tdef in meta["tools"].items():
                fq = f"{ns}.{tname}"
                if "*" not in allowed_tools and fq not in allowed_tools:
                    continue
                out.append({"name": fq, "risk_level": tdef["risk_level"], "requires_confirmation": tdef["requires_confirmation"], "description": tdef.get("description", "")})
        return out

    @staticmethod
    def issue_scoped_token(
        private_key_path: Path,
        session_id: str,
        allowed_apps: List[str],
        allowed_tools: Optional[List[str]] = None,
        ttl_sec: int = 300,
        group_ns: str = "tifalab-eco",
    ) -> str:
        now = int(time.time())
        payload = {
            "schema": "tifalab.mcp_token.v1",
            "session_id": session_id,
            "ns": group_ns,
            "allowed_apps": allowed_apps,
            "allowed_tools": allowed_tools or ["*"],
            "iat": now,
            "exp": now + ttl_sec,
        }
        return sign_token_payload(payload, load_private_key(private_key_path))

    def _audit(self, session_id: str, fq_tool: str, status: str, detail: str, args_hash: str) -> None:
        rec = {"ts": _utc_now(), "session_id": session_id, "tool": fq_tool, "status": status, "detail": detail, "args_sha256": args_hash}
        with self.audit_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    @staticmethod
    def _validate_args_safe(
        arguments: Dict[str, Any],
        tool_def: Dict[str, Any],
        resolve_dns: bool = False,
        allow_private_urls: bool = False,
    ) -> None:
        for req in tool_def.get("required_args") or []:
            if req not in arguments:
                raise ValueError(f"Missing required argument: '{req}'")
        allowed = tool_def.get("allowed_args")
        if allowed is not None:
            extras = set(arguments.keys()) - set(allowed)
            if extras:
                raise PermissionError(f"Unexpected arguments blocked: {sorted(extras)}")
        for k, v in arguments.items():
            if not isinstance(v, str):
                continue
            if k in ("url", "fallback_url") or k.endswith("_url"):
                if _URL_META_RE.search(v):
                    raise PermissionError(f"Unsafe characters / path traversal blocked in URL arg '{k}'")
                parsed = urlparse(v)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    raise PermissionError(f"Invalid or unsafe URL scheme in arg '{k}'")
                if not allow_private_urls:
                    _check_url_ssrf(v, resolve_dns=resolve_dns)
            elif _SHELL_META_RE.search(v):
                raise PermissionError(f"Unsafe characters / path traversal blocked in arg '{k}'")

    def execute(
        self,
        scoped_token: str,
        fq_tool: str,
        arguments: Dict[str, Any],
        confirm_cb: Optional[Callable[[str, Dict[str, Any]], bool]] = None,
    ) -> Dict[str, Any]:
        claims = verify_token_payload(scoped_token, load_public_key(self.public_key_path))
        sid = str(claims.get("session_id", "unknown"))
        args_hash = sha256_bytes(json.dumps(arguments, sort_keys=True).encode("utf-8"))[:16]

        if int(time.time()) > int(claims.get("exp", 0)):
            self._audit(sid, fq_tool, "denied", "expired_token", args_hash)
            raise PermissionError("MCP scoped token expired")

        count = self._call_counts.get(sid, 0) + 1
        if count > self.max_calls_per_session:
            self._audit(sid, fq_tool, "denied", "rate_limit_exceeded", args_hash)
            raise PermissionError(f"Rate limit exceeded ({self.max_calls_per_session} calls/session)")
        self._call_counts[sid] = count

        if "." not in fq_tool:
            self._audit(sid, fq_tool, "denied", "invalid_tool_name", args_hash)
            raise PermissionError("Tool name must be '<namespace>.<tool>'")
        ns, tname = fq_tool.split(".", 1)
        meta = self._apps.get(ns)
        if not meta:
            self._audit(sid, fq_tool, "denied", "unknown_namespace", args_hash)
            raise PermissionError(f"Namespace '{ns}' is not registered in MCP Mesh")

        # Hard cross-namespace boundary check (ai-agents / external-tools CANNOT invoke tifalab-eco MCP!)
        tok_group_ns = str(claims.get("ns", "tifalab-eco"))
        target_group_ns = str(meta.get("group_ns", "tifalab-eco"))
        if tok_group_ns != target_group_ns:
            self._audit(sid, fq_tool, "denied", f"cross_namespace_denied:{tok_group_ns}->{target_group_ns}", args_hash)
            raise PermissionError(f"cross_namespace_denied: token ns '{tok_group_ns}' cannot invoke tool in ns '{target_group_ns}'")

        allowed_apps = set(claims.get("allowed_apps") or [])
        allowed_tools = set(claims.get("allowed_tools") or ["*"])
        if "*" not in allowed_apps and ns not in allowed_apps and meta["app_id"] not in allowed_apps:
            self._audit(sid, fq_tool, "denied", "scope_app_denied", args_hash)
            raise PermissionError(f"Scope denied for app namespace '{ns}'")
        if "*" not in allowed_tools and fq_tool not in allowed_tools:
            self._audit(sid, fq_tool, "denied", "scope_tool_denied", args_hash)
            raise PermissionError(f"Scope denied for tool '{fq_tool}'")

        tool_def = meta["tools"].get(tname)
        if not tool_def:
            self._audit(sid, fq_tool, "denied", "unknown_tool", args_hash)
            raise PermissionError(f"Tool '{fq_tool}' not in closed allowlist")

        try:
            self._validate_args_safe(arguments, tool_def, resolve_dns=self.resolve_dns, allow_private_urls=self.allow_private_urls)
        except Exception as exc:
            self._audit(sid, fq_tool, "denied", f"arg_validation:{exc}", args_hash)
            raise

        if tool_def.get("requires_confirmation"):
            approved = bool(confirm_cb(fq_tool, arguments)) if confirm_cb is not None else False
            if not approved:
                self._audit(sid, fq_tool, "denied", "user_confirmation_required", args_hash)
                raise PermissionError(f"Tool '{fq_tool}' requires explicit human confirmation")

        # Forward to isolated container over loopback with container's own per-run bearer token (no redirects!)
        body = json.dumps({"name": tname, "arguments": arguments}).encode("utf-8")
        req = urllib.request.Request(
            f"{meta['endpoint_url']}/api/mcp/execute",
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-TifaLAB-Token": meta["session_token"],
            },
            method="POST",
        )
        with self._opener.open(req, timeout=10.0) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        self._audit(sid, fq_tool, "ok", "executed", args_hash)
        return result
