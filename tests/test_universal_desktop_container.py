# -*- coding: utf-8 -*-
"""
Verification suite for TifaLAB Universal Desktop Container (Phases 0-5 / U01-U10).
Tests real Windows primitives (csc.exe stub EXE, AppContainer profile create/delete,
CreateDesktopW, Low-IL restricted token) alongside overlay, GUI guard, HW coalescer,
BrokerIPCServer token auth, Sandboxie profile, and Tier 2 .wsb generation.
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from tifalab_container_engine.gui_guard import ClipboardBrokerGate, build_gui_protection_descriptor
from tifalab_container_engine.hw_broker import (
    BrokerIPCServer,
    HardwareBrokerEngine,
    HardwareQuery,
    generate_virtual_hw_profile,
)
from tifalab_container_engine.preflight_probe import probe_host_capabilities, scan_installer_risk
from tifalab_container_engine.tier2_vm import generate_windows_sandbox_wsb
from tifalab_container_engine.vendor_bubble import VendorContainerBubble
from tifalab_container_engine.win_sandbox_launch import (
    IsolatedWinDesktop,
    check_install_root_tamper_resistance,
    compile_per_app_stub_exe,
    delete_appcontainer_profile,
    ensure_appcontainer_profile,
    spawn_in_low_il_restricted_token,
)


class TestUniversalDesktopContainer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_univ_")
        self.tmp = Path(self._tmp.name)
        self.fake_exe = self.tmp / "AcmeVendorSetup.exe"
        # Minimal dummy file with Inno Setup marker + MZ header check fallback
        self.fake_exe.write_bytes(b"MZ" + b"\x00" * 64 + b"Inno Setup dummy test fixture")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_phase0_preflight_and_risk_scanner_u09(self) -> None:
        caps = probe_host_capabilities(self.tmp.anchor or None)
        self.assertTrue(caps["tier1_available"])
        expected_backend = "appcontainer-native" if sys.platform == "win32" else "posix-rlimit"
        self.assertIn(expected_backend, caps["available_backends"])
        self.assertIn("vtx_firmware_enabled", caps["os"])

        # Inno installer fixture -> tier1b-install-bubble
        scan_inno = scan_installer_risk(self.fake_exe, host_caps=caps)
        self.assertEqual(scan_inno["installer_kind"], "inno-setup")
        self.assertEqual(scan_inno["recommended_tier"], "tier1b-install-bubble")

        # U09: Bundle containing a .sys driver file -> escalates to tier2-microvm-gui!
        drv_dir = self.tmp / "driver_pkg"
        drv_dir.mkdir()
        (drv_dir / "setup.exe").write_bytes(b"MZ" + b"\x00" * 128)
        (drv_dir / "evil_filter.sys").write_bytes(b"SYS_DUMMY")
        scan_drv = scan_installer_risk(drv_dir, host_caps=caps)
        self.assertEqual(scan_drv["recommended_tier"], "tier2-microvm-gui")
        self.assertIn("evil_filter.sys", scan_drv["sys_drivers_found"])

    @unittest.skipUnless(sys.platform == "win32", "Windows-only OS isolation tests")
    def test_phase1_windows_stub_appcontainer_desktop_and_low_il(self) -> None:
        # 1. Real per-app native stub EXE via csc.exe (closes F-02 target)
        stub = compile_per_app_stub_exe("acme-test-unit", self.tmp / "stubs")
        self.assertTrue(stub["built"], stub)
        self.assertTrue(Path(stub["stub_exe"]).is_file())
        self.assertGreater(stub["size_bytes"], 2048)

        # 2. Real Windows AppContainer profile create + derive + delete (closes F-01 foundation)
        uid = "unit-ac-test-99"
        ac = ensure_appcontainer_profile(uid)
        self.assertTrue(ac["supported"])
        self.assertTrue(ac["sid"].startswith("S-1-15-2-"), ac)
        ac_again = ensure_appcontainer_profile(uid)
        self.assertEqual(ac["sid"], ac_again["sid"])
        deleted = delete_appcontainer_profile(uid)
        self.assertTrue(deleted["deleted"], deleted)

        # 3. Real isolated Win32 Desktop CreateDesktopW + CloseDesktop (Phase 3 GUI isolation)
        desk = IsolatedWinDesktop("unit_gui_box")
        cr = desk.create()
        self.assertTrue(cr["created"], cr)
        self.assertTrue(desk.close())

        # 4. Real F-10 tamper check reports user-writable temp dir honestly
        tr = check_install_root_tamper_resistance(self.tmp)
        self.assertTrue(tr["writable_by_current_user"])
        self.assertFalse(tr["tamper_resistant"])

        # 5. Real Low-IL restricted token child process spawn (wait for exit before tearDown deletes cwd!)
        ok, info = spawn_in_low_il_restricted_token(
            [sys.executable, "-c", "import sys; sys.exit(0)"],
            self.tmp,
            {"SYSTEMROOT": r"C:\Windows"},
        )
        self.assertTrue(ok, info)
        self.assertEqual(info["integrity_sid"], "S-1-16-4096")
        import psutil
        try:
            psutil.Process(info["pid"]).wait(timeout=10)
        except psutil.NoSuchProcess:
            pass

    def test_phase2_vendor_bubble_overlay_registry_sbie_and_clean_wipe_u01_u10(self) -> None:
        vb = VendorContainerBubble(self.tmp / "engine", "acme-vendor")
        meta = vb.init_bubble(self.fake_exe, display_name="Acme Vendor", egress_mode="deny-all", build_stub=False)
        self.assertEqual(meta["tier"], "tier1b-install-bubble")

        # U01: Virtual Program Files write never touches real C:\Program Files
        vf = vb.write_virtual_file(r"C:\Program Files\AcmeTest\app.cfg", b"isolated=1")
        self.assertTrue(vf.is_file())
        self.assertIn("overlay", str(vf).lower())
        self.assertFalse(Path(r"C:\Program Files\AcmeTest\app.cfg").exists())

        # Traversal blocked
        with self.assertRaises(PermissionError):
            vb.resolve_virtual_path(r"C:\Program Files\..\..\Windows\System32\cmd.exe")

        # Virtual HKLM delta hive write/read
        vb.write_virtual_registry("HKLM", r"SOFTWARE\AcmeTest", "LicenseMode", "virtual")
        self.assertEqual(vb.read_virtual_registry("HKLM", r"SOFTWARE\AcmeTest", "LicenseMode"), "virtual")

        # Fake-Admin env suppresses UAC & redirects known folders
        env = vb.build_fake_admin_env()
        self.assertEqual(env["__COMPAT_LAYER"], "RunAsInvoker")
        self.assertIn("ProgramFiles", env["PROGRAMFILES"])

        # Sandboxie-Plus ini generation
        ini = vb.generate_sandboxie_profile()
        self.assertIn("FakeAdminRights=y", ini)
        self.assertIn("NoScreenCapture=y", ini)
        self.assertIn("NetworkAccess=*,Block", ini)

        # Firewall plan targets stub EXE (not shared python.exe)
        fw = vb.build_firewall_plan_for_stub()
        self.assertNotIn("python.exe", fw["program_path"].lower())
        self.assertIn("tfl-stub-acme-vendor.exe", fw["program_path"].lower())

        # Snapshot + rollback
        snap = vb.create_snapshot("clean")
        vb.write_virtual_file(r"C:\Program Files\AcmeTest\dirty.tmp", b"dirty")
        vb.rollback_snapshot(snap["snapshot_id"])
        self.assertFalse(vb.resolve_virtual_path(r"C:\Program Files\AcmeTest\dirty.tmp").exists())
        self.assertTrue(vb.resolve_virtual_path(r"C:\Program Files\AcmeTest\app.cfg").exists())

        # U10: 1-Click wipe leaves zero overlay residue
        wiped = vb.wipe_container()
        self.assertTrue(wiped["wiped"])
        self.assertFalse(vb.root.exists())

    def test_phase3_clipboard_gate_and_gui_badge_u06(self) -> None:
        gate = ClipboardBrokerGate("acme", mode="isolated")
        gate.set_container_clipboard("inside-only\x00secret")
        r1 = gate.read_clipboard_from_container()
        self.assertEqual(r1["source"], "container-private")
        self.assertEqual(r1["text"], "inside-onlysecret")

        # Host explicitly grants ONE sanitized paste
        gate.authorize_host_paste_once("HOST_PASTE_OK", ttl_sec=5.0)
        r2 = gate.read_clipboard_from_container()
        self.assertEqual(r2["source"], "host-paste-once")
        self.assertEqual(r2["text"], "HOST_PASTE_OK")
        # Ticket consumed — next read cannot snoop again!
        r3 = gate.read_clipboard_from_container()
        self.assertEqual(r3["source"], "container-private")

        badge = build_gui_protection_descriptor({"id": "acme", "tier": "tier1b-install-bubble", "network": {"egress_mode": "deny-all"}})
        self.assertTrue(badge["protections"]["blocks_bitblt_host_capture"])
        self.assertTrue(badge["protections"]["blocks_wh_keyboard_ll_host_snoop"])
        self.assertTrue(badge["frame_badge"]["kill_switch_enabled"])

    def test_phase4_hw_profile_coalescer_ipc_and_revoke_u03_u04_u08(self) -> None:
        # Deterministic fake profile identical across restarts!
        p1 = generate_virtual_hw_profile("acme", "seed-xyz")
        p2 = generate_virtual_hw_profile("acme", "seed-xyz")
        p3 = generate_virtual_hw_profile("other", "seed-xyz")
        self.assertEqual(p1["system_identity"]["machine_guid"], p2["system_identity"]["machine_guid"])
        self.assertNotEqual(p1["system_identity"]["machine_guid"], p3["system_identity"]["machine_guid"])
        self.assertEqual(p1["network_location"]["mac_address"][1], "2")  # locally-administered unicast

        pol_path = self.tmp / "policy.json"
        hw_path = self.tmp / "virtual_hw_profile.json"
        aud_path = self.tmp / "broker_audit.jsonl"
        hw_path.write_text(json.dumps(p1), encoding="utf-8")

        seen_batches: list = []

        def fake_popup(groups, app_id, timeout_sec):  # noqa: ANN001
            seen_batches.append(groups)
            return {
                "system_identity": "allow_virtual",
                "network_location": "allow_virtual",
                "privacy_capture": "deny",
                "storage_volumes": "allow_real_remember",
            }

        broker = HardwareBrokerEngine("acme", pol_path, hw_path, aud_path, prompt_callback=fake_popup, coalesce_ms=120)

        # U03 + U08: Fire 4 concurrent queries in a burst -> MUST trigger ONLY 1 popup!
        results: dict = {}
        queries = [
            ("id", HardwareQuery("system_identity", "RegQueryValueExW")),
            ("net", HardwareQuery("network_location", "GetAdaptersAddresses")),
            ("mic", HardwareQuery("privacy_capture", "waveInOpen")),
            ("disk", HardwareQuery("storage_volumes", "DeviceIoControl")),
        ]
        threads = [
            threading.Thread(target=lambda k=k, q=q: results.setdefault(k, broker.request_access(q, real_value={"disk": "REAL"})))
            for k, q in queries
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertEqual(broker.popup_count, 1, f"Expected 1 coalesced popup, got {broker.popup_count}")
        self.assertTrue(results["id"]["spoofed"])
        self.assertEqual(results["id"]["data"]["machine_guid"], p1["system_identity"]["machine_guid"])
        self.assertFalse(results["mic"]["allowed"])
        self.assertEqual(results["disk"]["data"]["disk"], "REAL")

        # Remembered grant skips popup; revoking clears it
        rev = broker.revoke_grant("storage_volumes")
        self.assertTrue(rev["revoked"])
        self.assertGreaterEqual(len(broker.get_audit_history()), 4)

        # Token-authenticated loopback BrokerIPCServer rejects unauth with 401 and serves valid token
        ipc = BrokerIPCServer(broker)
        ipc.start()
        try:
            payload = json.dumps({"category": "system_identity", "api_name": "GetSystemFirmwareTable"}).encode("utf-8")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(urllib.request.Request(f"{ipc.base_url}/ipc/hw-request", data=payload, method="POST"))
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            req = urllib.request.Request(
                f"{ipc.base_url}/ipc/hw-request",
                data=payload,
                method="POST",
                headers={"X-TifaLAB-Broker-Token": ipc.token, "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(body["spoofed"])
                self.assertEqual(body["data"]["machine_guid"], p1["system_identity"]["machine_guid"])
        finally:
            ipc.stop()

    def test_phase5_tier2_wsb_hardened_defaults(self) -> None:
        wsb_out = self.tmp / "untrusted.wsb"
        info = generate_windows_sandbox_wsb("untrusted-x", self.tmp / "stage", wsb_out, memory_mb=2048)
        xml_txt = wsb_out.read_text(encoding="utf-8")
        self.assertIn("<Networking>Disable</Networking>", xml_txt)
        self.assertIn("<AudioInput>Disable</AudioInput>", xml_txt)
        self.assertIn("<VideoInput>Disable</VideoInput>", xml_txt)
        self.assertIn("<ClipboardRedirection>Disable</ClipboardRedirection>", xml_txt)
        self.assertIn("<ReadOnly>true</ReadOnly>", xml_txt)
        self.assertIn("<ProtectedClient>Enable</ProtectedClient>", xml_txt)
        self.assertEqual(info["wsb_path"], str(wsb_out.resolve()))

    def test_remote_builder_blocks_ssrf_redirects_and_strips_url_secrets(self) -> None:
        from tifalab_container_engine.remote_image_builder import _SafeRedirectHandler, _strip_url_query

        # Query string & fragment tokens must never persist inside signed manifests
        cleaned = _strip_url_query("https://example.com/releases/app.zip?token=supersecret&sig=abc#frag")
        self.assertEqual(cleaned, "https://example.com/releases/app.zip")

        handler = _SafeRedirectHandler()
        dummy_req = urllib.request.Request("https://example.com/start.zip")
        # Redirect to loopback IP must be blocked BEFORE urllib connects
        with self.assertRaises(PermissionError):
            handler.redirect_request(dummy_req, None, 302, "Found", {}, "https://127.0.0.1/secret.zip")
        # Redirect downgrade from HTTPS -> HTTP must be rejected
        with self.assertRaises(ValueError):
            handler.redirect_request(dummy_req, None, 302, "Found", {}, "http://example.com/app.zip")


if __name__ == "__main__":
    unittest.main()
