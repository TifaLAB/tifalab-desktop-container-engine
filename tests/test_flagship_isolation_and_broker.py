# -*- coding: utf-8 -*-
"""Flagship tests: unified native isolation enforcement (#1) & Hardware Broker IPC client (#2)."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from tifalab_container_engine.cli import main as cli_main
from tifalab_container_engine.hw_broker import (
    BrokerIPCServer,
    HardwareBrokerClient,
    HardwareBrokerEngine,
    generate_virtual_hw_profile,
    get_native_hook_coverage,
)
from tifalab_container_engine.sandbox_adapters import get_sandbox_adapter
from tifalab_container_engine.schemas import validate_tifalab_manifest


class TestFlagshipIsolationAndBroker(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_flagship_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_schema_validates_isolation_mode_fail_closed(self) -> None:
        m = {
            "schema_version": "1.0",
            "id": "demo-box",
            "name": "Demo Box",
            "version": "1.0.0",
            "entrypoint": ["${PYTHON}", "app.py"],
            "gui": {"mode": "headless", "csp": "default-src 'self'"},
            "security": {
                "read_only_rootfs": True,
                "drop_all_caps": True,
                "no_new_privileges": True,
                "egress_mode": "deny-all",
                "isolation_mode": "low-il",
            },
            "resources": {"ram_mb": 128, "slot_weight": 0.25, "cpu_cap_pct": 50, "scratch_quota_mb": 32},
            "storage": {"vault_prefix": "apps/demo-box", "sqlite_mode": "private-wal", "input_mode": "staged-copy", "export_mode": "permission-gate"},
            "mcp": {"namespace": "demo_box", "tools": []},
        }
        self.assertEqual(validate_tifalab_manifest(m), [])
        m["security"]["isolation_mode"] = "unsafe-root"
        self.assertTrue(any("isolation_mode" in e for e in validate_tifalab_manifest(m)))

    def test_hw_broker_client_profile_coalesced_request_auth_and_revoke(self) -> None:
        prof_path = self.root / "virtual_hw_profile.json"
        prof_path.write_text(json.dumps(generate_virtual_hw_profile("demo-box", "seed-123"), indent=2), encoding="utf-8")
        seen_batches = []

        def fake_popup(batch, _app_id, _timeout):
            seen_batches.append(batch)
            return {g["category"]: "allow_virtual" for g in batch}

        broker = HardwareBrokerEngine(
            app_id="demo-box",
            policy_path=self.root / "policy.json",
            hw_profile_path=prof_path,
            audit_log_path=self.root / "audit.jsonl",
            prompt_callback=fake_popup,
            coalesce_ms=100,
            timeout_sec=5,
        )
        srv = BrokerIPCServer(broker)
        srv.start()
        try:
            # Unauthorized GET fails closed with 401
            req_bad = urllib.request.Request(f"{srv.base_url}/ipc/hw-profile", headers={"X-TifaLAB-Broker-Token": "wrong"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_bad, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            client = HardwareBrokerClient(srv.base_url, srv.token)
            prof = client.get_virtual_profile()
            self.assertTrue(prof["spoofed"])
            self.assertIn("machine_guid", prof["profile"]["system_identity"])

            res = client.request_access("system_identity", "RegQueryValueExW(MachineGuid)", process_name="demo.exe")
            self.assertTrue(res["allowed"])
            self.assertTrue(res["spoofed"])
            self.assertEqual(res["data"]["machine_guid"], prof["profile"]["system_identity"]["machine_guid"])
            self.assertEqual(len(seen_batches), 1)

            # Audit trail captured decision and revoke clears grant cleanly
            self.assertGreaterEqual(len(broker.get_audit_history()), 1)
            rev = broker.revoke_grant("system_identity")
            self.assertEqual(rev["category"], "system_identity")
        finally:
            srv.stop()

        cov = get_native_hook_coverage()
        self.assertTrue(cov["cooperative_broker_ipc"])
        self.assertFalse(cov["windows"]["native_dll_compiled"])

    def test_live_cross_os_canary_check_and_cli(self) -> None:
        report = get_sandbox_adapter().run_canary_checks(self.root / "canary")
        self.assertTrue(report["ok"], msg=f"Canary check failed: {report}")
        self.assertTrue(report["checks"]["env_secret_stripped"])
        self.assertTrue(report["checks"]["scratch_write_ok"])
        if sys.platform == "win32":
            self.assertTrue(report["checks"]["low_il_active"])
            self.assertTrue(report["checks"]["host_medium_il_write_blocked"])
        else:
            self.assertTrue(report["checks"]["rlimit_core_zero"])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["--root", str(self.root / "cli_state"), "hw-hook-status"])
        self.assertEqual(rc, 0)
        self.assertIn("cooperative_broker_ipc", json.loads(buf.getvalue()))


if __name__ == "__main__":
    unittest.main()
