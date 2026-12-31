# -*- coding: utf-8 -*-
"""Unit tests for #3 (SecretsVault, PeerProxyBroker, StackManager) and #4 (ELF/Mach-O scanner, Tier2VMSupervisor)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from tifalab_container_engine.cli import main as cli_main
from tifalab_container_engine.peer_proxy import PeerProxyBroker
from tifalab_container_engine.preflight_probe import scan_installer_risk
from tifalab_container_engine.secrets_vault import SecretsVault, redact_secrets
from tifalab_container_engine.stack_manager import StackManager, compute_stack_diff, validate_stack_manifest
from tifalab_container_engine.tier2_vm import Tier2VMSupervisor


def _make_synthetic_elf(e_machine: int = 0x3E, e_type: int = 2, payload: bytes = b"") -> bytes:
    """Build a minimal 64-bit little-endian ELF header + payload for static scanner tests."""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = e_ident + struct.pack("<HHIQQQIHHHHHH", e_type, e_machine, 1, 0, 64, 0, 0, 64, 0, 0, 0, 0, 0)
    return header + payload


def _make_synthetic_macho64(cputype: int = 0x0100000C, signed: bool = False, payload: bytes = b"") -> bytes:
    """Build a minimal 64-bit little-endian Mach-O header (+ optional LC_CODE_SIGNATURE)."""
    cmds = struct.pack("<II", 0x1D, 16) + b"\x00" * 8 if signed else b""
    ncmds = 1 if signed else 0
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, ncmds, len(cmds), 0, 0)
    return header + cmds + payload


def _make_synthetic_macho_fat(slices: list[tuple[int, bytes]]) -> bytes:
    """Build a minimal FAT universal Mach-O binary."""
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    arch_entries = bytearray()
    body = bytearray()
    base_offset = 8 + len(slices) * 20
    for cputype, data in slices:
        off = base_offset + len(body)
        arch_entries.extend(struct.pack(">IIIII", cputype, 0, off, len(data), 0))
        body.extend(data)
    return header + bytes(arch_entries) + bytes(body)


class TestSecretsVault(unittest.TestCase):
    def test_aesgcm_roundtrip_scope_expiry_revoke_and_no_plaintext(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = SecretsVault(Path(tmp), backend_override="aesgcm-local")
            secret_value = "test-secret-value-alpha-9876"
            info = vault.put_secret(
                "ns-alpha",
                "api-key",
                secret_value,
                allowed_containers=["worker-a"],
                inject_as="API_KEY",
                ttl_sec=60,
            )
            self.assertEqual(info["backend"], "aesgcm-local")

            index_text = (Path(tmp) / "secrets_vault" / "ns-alpha" / "index.json").read_text(encoding="utf-8")
            self.assertNotIn(secret_value, index_text)

            listed = vault.list_secrets("ns-alpha")
            self.assertEqual(len(listed), 1)
            self.assertNotIn(secret_value, json.dumps(listed))

            # Scope enforcement
            with self.assertRaises(PermissionError):
                vault.issue_lease("ns-alpha", "api-key", "worker-b")

            # Valid lease
            lease = vault.issue_lease("ns-alpha", "api-key", "worker-a", ttl_sec=1)
            self.assertEqual(vault.read_leased_value(lease["lease_id"], "worker-a"), secret_value)
            with self.assertRaises(PermissionError):
                vault.read_leased_value(lease["lease_id"], "worker-b")

            # TTL expiry
            time.sleep(1.1)
            with self.assertRaises(PermissionError):
                vault.read_leased_value(lease["lease_id"], "worker-a")

            # Revoke lease & secret
            lease2 = vault.issue_lease("ns-alpha", "api-key", "worker-a", ttl_sec=60)
            self.assertTrue(vault.revoke_lease(lease2["lease_id"]))
            with self.assertRaises(PermissionError):
                vault.read_leased_value(lease2["lease_id"], "worker-a")

            lease3 = vault.issue_lease("ns-alpha", "api-key", "worker-a", ttl_sec=60)
            rev = vault.revoke_secret("ns-alpha", "api-key")
            self.assertTrue(rev["deleted"])
            # Revokes both the active lease3 and the earlier expired-but-unrevoked lease1.
            self.assertEqual(rev["revoked_leases"], 2)
            with self.assertRaises(PermissionError):
                vault.read_leased_value(lease3["lease_id"], "worker-a")

    @unittest.skipUnless(sys.platform == "win32", "DPAPI is Windows-only")
    def test_windows_dpapi_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = SecretsVault(Path(tmp), backend_override="dpapi")
            secret_value = "dpapi-protected-sample-value-42"
            res = vault.put_secret("ns-win", "db-pass", secret_value, allowed_containers=["app-1"])
            self.assertEqual(res["backend"], "dpapi")
            index_text = (Path(tmp) / "secrets_vault" / "ns-win" / "index.json").read_text(encoding="utf-8")
            self.assertNotIn(secret_value, index_text)
            lease = vault.issue_lease("ns-win", "db-pass", "app-1")
            self.assertEqual(vault.read_leased_value(lease["lease_id"], "app-1"), secret_value)

    def test_redact_secrets(self) -> None:
        raw = "leak=my-exact-secret token=sk-proj-1234567890abcdefghijklmno gh=ghp_1234567890abcdefghij"
        out = redact_secrets(raw, ["my-exact-secret"])
        self.assertNotIn("my-exact-secret", out)
        self.assertNotIn("sk-proj-1234567890", out)
        self.assertNotIn("ghp_1234567890", out)
        self.assertIn("[REDACTED]", out)
        self.assertIn("[REDACTED_TOKEN]", out)


class TestPeerProxyBroker(unittest.TestCase):
    def test_proxy_forward_strip_auth_ssrf_cross_ns_wake_ratelimit_and_audit(self) -> None:
        seen_headers: list[dict[str, str]] = []
        woke: list[tuple[str, str]] = []

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream = HTTPServer(("127.0.0.1", 0), Upstream)
        u_port = int(upstream.server_address[1])
        u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        u_thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                audit = Path(tmp) / "peer_audit.jsonl"
                broker = PeerProxyBroker(
                    audit_log_path=audit,
                    wake_callback=lambda ns, tid: (woke.append((ns, tid)) or True),
                )
                broker.start()
                try:
                    # Cross-namespace denied
                    with self.assertRaises(PermissionError):
                        broker.register_route("ns-a", "c1", "ns-b", "c2", u_port)

                    # Non-loopback SSRF denied
                    with self.assertRaises(PermissionError):
                        broker.register_route("ns-a", "c1", "ns-a", "c2", 80, target_host="example.com")

                    route = broker.register_route("ns-a", "app", "ns-a", "svc", u_port, rate_limit_per_min=2)
                    url = route["proxy_url"] + "/ping"

                    # Missing/wrong token -> 401
                    req_bad = urllib.request.Request(url, headers={"X-TifaLAB-Peer-Token": "wrong"})
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req_bad, timeout=5)
                    self.assertEqual(ctx.exception.code, 401)
                    ctx.exception.close()

                    # Unknown route -> 403
                    req_unk = urllib.request.Request(f"{broker.base_url}/peer/ns-a/no-such/ping")
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req_unk, timeout=5)
                    self.assertEqual(ctx.exception.code, 403)
                    ctx.exception.close()

                    # Valid requests (2 allowed, 3rd rate-limited -> 429)
                    for _ in range(2):
                        req_ok = urllib.request.Request(url, headers={"X-TifaLAB-Peer-Token": route["token"]})
                        with urllib.request.urlopen(req_ok, timeout=5) as resp:
                            self.assertEqual(resp.status, 200)
                            payload = json.loads(resp.read().decode("utf-8"))
                            self.assertEqual(payload["path"], "/ping")

                    req_rl = urllib.request.Request(url, headers={"X-TifaLAB-Peer-Token": route["token"]})
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req_rl, timeout=5)
                    self.assertEqual(ctx.exception.code, 429)
                    ctx.exception.close()

                    # Peer token must be stripped before reaching upstream
                    self.assertEqual(len(seen_headers), 2)
                    for hdrs in seen_headers:
                        self.assertNotIn("x-tifalab-peer-token", hdrs)

                    # Wake callback invoked
                    self.assertEqual(woke, [("ns-a", "svc"), ("ns-a", "svc")])

                    # Audit log contains denials and forwards
                    events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines() if line.strip()]
                    actions = {e["action"] for e in events}
                    self.assertIn("register_denied", actions)
                    self.assertIn("forward_denied", actions)
                    self.assertIn("forwarded", actions)
                finally:
                    broker.stop()
        finally:
            upstream.shutdown()
            upstream.server_close()


class TestStackManager(unittest.TestCase):
    def _sample_stack(self) -> dict:
        return {
            "schema_version": "1.0",
            "stack_id": "demo-stack",
            "namespace": "ns-eco",
            "containers": [
                {"id": "hub", "start_policy": "eager", "idle_sleep_min": 0},
                {"id": "worker", "start_policy": "wake-on-peer", "idle_sleep_min": 5},
                {"id": "editor", "start_policy": "on-demand", "idle_sleep_min": 2},
            ],
            "networks": [
                {"name": "internal", "links": [{"from": "hub", "to": "worker"}]}
            ],
        }

    def test_validation_and_cross_ns_rejection(self) -> None:
        stack = self._sample_stack()
        self.assertEqual(validate_stack_manifest(stack), [])

        bad = json.loads(json.dumps(stack))
        bad["networks"][0]["links"][0]["namespace"] = "ns-other"
        errs = validate_stack_manifest(bad)
        self.assertTrue(any("crosses namespace" in e for e in errs))

        bad2 = json.loads(json.dumps(stack))
        bad2["networks"][0]["links"][0]["to"] = "ghost"
        errs2 = validate_stack_manifest(bad2)
        self.assertTrue(any("unknown container" in e for e in errs2))

    def test_reconcile_sleep_to_zero_and_wake_on_peer(self) -> None:
        stack = self._sample_stack()
        running: set[str] = set()
        clock = [1000.0]

        mgr = StackManager(
            start_fn=lambda cid: (running.add(cid) or True),
            stop_fn=lambda cid: (running.discard(cid) or True),
            is_running_fn=lambda cid: cid in running,
            clock_fn=lambda: clock[0],
        )

        r1 = mgr.reconcile_stack(stack)
        self.assertEqual(r1["started"], ["hub"])
        self.assertEqual(r1["wake_on_peer"], ["worker"])
        self.assertEqual(r1["on_demand_stopped"], ["editor"])
        self.assertEqual(running, {"hub"})

        # Wake worker via peer traffic; on-demand editor refuses wake-on-peer
        self.assertTrue(mgr.wake_on_peer(stack, "worker"))
        self.assertFalse(mgr.wake_on_peer(stack, "editor"))
        self.assertIn("worker", running)

        # Advance 6 minutes -> worker sleeps to zero, hub stays up
        clock[0] += 360.0
        diff = compute_stack_diff(stack, sorted(running), last_activity={"worker": 1000.0}, now_ts=clock[0])
        self.assertEqual(diff["to_stop_idle"], ["worker"])

        r2 = mgr.reconcile_stack(stack)
        self.assertEqual(r2["stopped"], ["worker"])
        self.assertEqual(running, {"hub"})


class TestCrossOSScanners(unittest.TestCase):
    def _fake_caps(self, tier2_avail: bool = False) -> dict:
        return {"tier2_available": tier2_avail, "tier2_blockers": [] if tier2_avail else ["No hypervisor"]}

    def test_elf_x64_and_kernel_module_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_bin = Path(tmp) / "helper_app"
            p_bin.write_bytes(_make_synthetic_elf(0x3E, 2, b"XOpenDisplay\x00getifaddrs\x00"))
            r_bin = scan_installer_risk(p_bin, host_caps=self._fake_caps(False))
            self.assertEqual(r_bin["binary_format"], "elf")
            self.assertEqual(r_bin["platform_hint"], "linux")
            self.assertEqual(r_bin["arch"], "x64")
            self.assertIn("network_location", r_bin["hw_categories_spotted"])

            p_ko = Path(tmp) / "mydrv.ko"
            p_ko.write_bytes(_make_synthetic_elf(0x3E, 1, b"vermagic=6.8\x00init_module\x00"))
            r_ko = scan_installer_risk(p_ko, host_caps=self._fake_caps(False))
            self.assertEqual(r_ko["binary_format"], "elf")
            self.assertEqual(r_ko["installer_kind"], "linux-kernel-module")
            self.assertEqual(r_ko["recommended_tier"], "tier2-microvm-gui")
            self.assertIn("mydrv.ko", r_ko["kernel_modules_found"])
            self.assertTrue(r_ko["vm_blocked_warning"])

    def test_macho_arm64_and_fat_kext_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_arm = Path(tmp) / "viewer"
            p_arm.write_bytes(_make_synthetic_macho64(0x0100000C, signed=True, payload=b"AVCaptureDevice\x00NSPasteboard\x00"))
            r_arm = scan_installer_risk(p_arm, host_caps=self._fake_caps(False))
            self.assertEqual(r_arm["binary_format"], "macho")
            self.assertEqual(r_arm["platform_hint"], "macos")
            self.assertEqual(r_arm["arch"], "arm64")
            self.assertTrue(r_arm["has_signature_table"])
            self.assertIn("privacy_capture", r_arm["hw_categories_spotted"])

            kext_exe = Path(tmp) / "Sample.kext" / "Contents" / "MacOS" / "Sample"
            kext_exe.parent.mkdir(parents=True, exist_ok=True)
            fat_blob = _make_synthetic_macho_fat([
                (0x01000007, _make_synthetic_macho64(0x01000007, signed=False, payload=b"IOServiceOpen\x00")),
                (0x0100000C, _make_synthetic_macho64(0x0100000C, signed=False, payload=b"IOServiceOpen\x00")),
            ])
            kext_exe.write_bytes(fat_blob)
            r_kext = scan_installer_risk(kext_exe, host_caps=self._fake_caps(False))
            self.assertEqual(r_kext["binary_format"], "macho-fat")
            self.assertEqual(r_kext["platform_hint"], "macos")
            self.assertIn("x64", r_kext["arch"])
            self.assertIn("arm64", r_kext["arch"])
            self.assertEqual(r_kext["recommended_tier"], "tier2-microvm-gui")
            self.assertIn("Sample.kext", r_kext["kernel_modules_found"])

    def test_java_class_not_misidentified_as_macho_fat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_cls = Path(tmp) / "Hello.class"
            # Java 17 class header: CAFEBABE + minor=0 + major=61 (0x0000003D)
            p_cls.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 16)
            r = scan_installer_risk(p_cls, host_caps=self._fake_caps(False))
            self.assertEqual(r["binary_format"], "unknown")


class TestTier2VMSupervisor(unittest.TestCase):
    def test_fail_closed_and_mock_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            started_cmds: list[list[str]] = []
            stopped_ids: list[str] = []

            sup = Tier2VMSupervisor(
                Path(tmp) / "vms",
                runner=lambda cmd, _plan: (started_cmds.append(cmd) or {"pid": 99999, "handle_id": "mock-1"}),
                stopper=lambda entry: (stopped_ids.append(entry["app_id"]) or True),
            )

            blocked_plan = {
                "app_id": "driver-setup",
                "command": ["qemu-system-x86_64", "-m", "2048"],
                "can_launch_now": False,
                "blockers": ["VT-x disabled"],
            }
            # Dry-run succeeds even when unavailable
            dr = sup.launch(blocked_plan, dry_run=True)
            self.assertEqual(dr["state"], "dry-run")

            # Live launch fails closed without falling back to Tier 1
            with self.assertRaises(PermissionError):
                sup.launch(blocked_plan, dry_run=False)
            self.assertEqual(started_cmds, [])

            # Mock available launch -> status -> list -> stop
            ok_plan = {**blocked_plan, "can_launch_now": True, "blockers": []}
            launched = sup.launch(ok_plan, dry_run=False)
            self.assertEqual(launched["state"], "running")
            self.assertEqual(len(started_cmds), 1)
            self.assertEqual(sup.status("driver-setup")["state"], "running")
            self.assertEqual(len(sup.list_vms()), 1)

            stopped = sup.stop("driver-setup")
            self.assertTrue(stopped["stopped"])
            self.assertEqual(stopped["state"], "stopped")
            self.assertEqual(stopped_ids, ["driver-setup"])

            audit_actions = [e["action"] for e in sup.read_audit()]
            self.assertEqual(audit_actions, ["launch_dry_run", "launch_denied", "launched", "stopped"])


class TestCLISubcommands(unittest.TestCase):
    def test_secrets_stack_and_tier2_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "engine"
            env_name = "TIFALAB_TEST_CLI_SECRET"
            os.environ[env_name] = "cli-secret-xyz-111"
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main([
                        "--root", str(root), "secrets-put",
                        "--ns", "ns-cli", "--id", "tok",
                        "--value-env", env_name, "--backend", "aesgcm-local",
                    ])
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(buf.getvalue())["backend"], "aesgcm-local")

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(["--root", str(root), "secrets-list", "--ns", "ns-cli"])
                self.assertEqual(rc, 0)
                self.assertNotIn("cli-secret-xyz-111", buf.getvalue())
                self.assertEqual(len(json.loads(buf.getvalue())["secrets"]), 1)

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(["--root", str(root), "secrets-revoke", "--ns", "ns-cli", "--id", "tok"])
                self.assertEqual(rc, 0)
                self.assertTrue(json.loads(buf.getvalue())["deleted"])
            finally:
                os.environ.pop(env_name, None)

            stack_path = Path(tmp) / "stack.json"
            stack_path.write_text(json.dumps({
                "schema_version": "1.0",
                "stack_id": "cli-stack",
                "namespace": "ns-cli",
                "containers": [
                    {"id": "hub", "start_policy": "eager"},
                    {"id": "peer", "start_policy": "wake-on-peer"},
                ],
            }), encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["--root", str(root), "stack-validate", str(stack_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["valid"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["--root", str(root), "stack-diff", str(stack_path), "--running", "hub"])
            self.assertEqual(rc, 0)
            diff = json.loads(buf.getvalue())
            self.assertEqual(diff["healthy"], ["hub"])
            self.assertEqual(diff["wake_on_peer"], ["peer"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["--root", str(root), "tier2-status"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["vms"], [])


if __name__ == "__main__":
    unittest.main()
