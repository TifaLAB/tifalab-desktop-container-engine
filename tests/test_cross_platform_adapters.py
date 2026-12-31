# -*- coding: utf-8 -*-
"""Cross-platform sandbox adapter tests (Windows, Linux, and macOS)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tifalab_container_engine.adapter import generate_linux_oci_config
from tifalab_container_engine.cli import main as cli_main
from tifalab_container_engine.sandbox_adapters import (
    LINUX_PYTHON3_SECCOMP_SYSCALLS,
    LinuxSandboxAdapter,
    MacOSSandboxAdapter,
    WindowsSandboxAdapter,
    build_linux_bwrap_command,
    build_linux_nftables_plan,
    build_macos_pf_plan,
    generate_macos_seatbelt_profile,
    get_sandbox_adapter,
)
from tifalab_container_engine.tier2_vm import generate_tier2_plan


def _sample_manifest(egress_mode: str = "deny-all", gui_mode: str = "web-brokered") -> dict:
    return {
        "id": "demo-app",
        "version": "1.0.0",
        "entrypoint": ["${PYTHON}", "app.py"],
        "namespace": "external-tools",
        "resources": {"ram_mb": 256, "cpu_cap_pct": 50, "pids_limit": 16, "scratch_quota_mb": 64},
        "security": {
            "egress_mode": egress_mode,
            "read_only_rootfs": True,
            "no_new_privileges": True,
            "block_rfc1918": True,
        },
        "gui": {"mode": gui_mode, "csp": "default-src 'self'", "ui_contract_version": "1.0"},
    }


class TestCrossPlatformAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tfl_xplat_")
        self.root = Path(self._tmp.name)
        self.bundle = self.root / "bundle"
        (self.bundle / "rootfs").mkdir(parents=True)
        (self.bundle / "rootfs" / "app.py").write_text("print('ok')\n", encoding="utf-8")
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_factory_dispatch(self) -> None:
        self.assertIsInstance(get_sandbox_adapter("windows"), WindowsSandboxAdapter)
        self.assertIsInstance(get_sandbox_adapter("win32"), WindowsSandboxAdapter)
        self.assertIsInstance(get_sandbox_adapter("linux"), LinuxSandboxAdapter)
        self.assertIsInstance(get_sandbox_adapter("darwin"), MacOSSandboxAdapter)
        self.assertIsInstance(get_sandbox_adapter("macos"), MacOSSandboxAdapter)

    def test_linux_oci_seccomp_bwrap_nftables_and_kvm(self) -> None:
        m = _sample_manifest("deny-all")
        oci = generate_linux_oci_config(m)
        syscalls = oci["linux"]["seccomp"]["syscalls"][0]["names"]
        self.assertEqual(oci["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertGreaterEqual(len(syscalls), 80)
        for req in ("futex", "getrandom", "openat", "mmap", "epoll_wait", "execve"):
            self.assertIn(req, syscalls)
            self.assertIn(req, LINUX_PYTHON3_SECCOMP_SYSCALLS)
        self.assertTrue(oci["root"]["readonly"])
        self.assertTrue(oci["process"]["noNewPrivileges"])
        self.assertIn({"type": "network"}, oci["linux"]["namespaces"])

        # Bubblewrap argv guarantees --clearenv, --unshare-net, RO rootfs, zero X11 socket
        bwrap = build_linux_bwrap_command(
            m,
            self.bundle / "rootfs",
            self.scratch,
            [sys.executable, str(self.bundle / "rootfs" / "app.py")],
            {"TIFALAB_APP_ID": "demo-app"},
            allow_wayland=True,
        )
        self.assertEqual(bwrap[0], "bwrap")
        self.assertIn("--clearenv", bwrap)
        self.assertIn("--unshare-net", bwrap)
        self.assertIn("--die-with-parent", bwrap)
        joined = " ".join(bwrap)
        self.assertNotIn(".X11-unix", joined)
        self.assertIn(f"--ro-bind {str((self.bundle / 'rootfs').resolve())}", joined)

        # nftables policy denies LAN & loopback for ai-agents controlled-http
        nft = build_linux_nftables_plan("ai-agents", egress_mode="controlled-http", allowed_tcp_ports=[443], block_loopback=True)
        self.assertEqual(nft["backend"], "nftables")
        self.assertTrue(nft["requires_root_to_apply"])
        self.assertIn("127.0.0.0/8 drop", nft["script"])
        self.assertIn("::1/128 drop", nft["script"])
        self.assertIn("192.168.0.0/16 drop", nft["script"])
        self.assertIn("tcp dport 443 accept", nft["script"])

        # Tier 2 QEMU-KVM blueprint defaults to snapshot=on and restrict=on
        out_plan = self.root / "linux_tier2.json"
        vm = generate_tier2_plan("demo-app", self.root / "img.qcow2", out_plan, platform_override="linux")
        self.assertEqual(vm["platform"], "linux")
        self.assertTrue(vm["snapshot_disposable"])
        self.assertTrue(any("restrict=on" in tok for tok in vm["command"]))
        self.assertTrue(out_plan.is_file())

    def test_macos_seatbelt_pf_hvf_and_injection_defense(self) -> None:
        m_deny = _sample_manifest("deny-all")
        sb_deny = generate_macos_seatbelt_profile(m_deny, self.bundle / "rootfs", self.scratch)
        self.assertIn("(version 1)", sb_deny)
        self.assertIn("(deny default)", sb_deny)
        self.assertIn('(deny network-outbound (remote ip "*:*"))', sb_deny)
        self.assertIn("(deny iokit-open)", sb_deny)
        self.assertIn("(deny ipc-posix-shm)", sb_deny)
        # Ensure deny precedes loopback allow (last-match-wins in SBPL)
        self.assertLess(sb_deny.index('(deny network-outbound (remote ip "*:*"))'), sb_deny.index('(allow network-outbound (remote ip "localhost:*"))'))

        m_http = _sample_manifest("controlled-http")
        sb_http = generate_macos_seatbelt_profile(m_http, self.bundle / "rootfs", self.scratch)
        self.assertIn('(allow network-outbound (remote tcp "*:443"))', sb_http)

        # Reject SBPL newline injection in paths
        with self.assertRaises(ValueError):
            generate_macos_seatbelt_profile(m_deny, self.bundle / "rootfs", Path("bad\n(allow default)"))

        # pf anchor plan denies RFC1918 & loopback when configured
        pf = build_macos_pf_plan("ai-agents", egress_mode="controlled-http", allowed_tcp_ports=[443], block_loopback=True)
        self.assertEqual(pf["backend"], "pf")
        self.assertIn("block drop out quick on lo0 all", pf["script"])
        self.assertIn("10.0.0.0/8", pf["script"])
        self.assertIn("port { 443 }", pf["script"])

        # Tier 2 QEMU-HVF plan
        out_plan = self.root / "macos_tier2.json"
        vm = generate_tier2_plan("demo-app", self.root / "img.qcow2", out_plan, platform_override="macos")
        self.assertEqual(vm["platform"], "macos")
        self.assertTrue(vm["snapshot_disposable"])
        self.assertTrue(any("restrict=on" in tok for tok in vm["command"]))
        self.assertTrue(out_plan.is_file())

    def test_windows_adapter_plan_and_cli_sandbox_plan(self) -> None:
        manifest_path = self.bundle / "tifalab.json"
        manifest_path.write_text(json.dumps(_sample_manifest("deny-all")), encoding="utf-8")

        win_plan = WindowsSandboxAdapter().build_isolation_plan(
            _sample_manifest("deny-all"), self.bundle, self.scratch, 0, "tok"
        )
        self.assertEqual(win_plan["platform"], "windows")
        self.assertEqual(win_plan["secrets_vault_backend"], "dpapi")

        import contextlib, io
        for plat in ("windows", "linux", "macos"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["--root", str(self.root / "state"), "sandbox-plan", str(manifest_path), "--platform", plat])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["platform"], plat)

    @unittest.skipIf(sys.platform == "win32", "POSIX-only live spawn test")
    def test_posix_spawn_strips_host_secrets_and_cleans_group(self) -> None:
        marker = self.scratch / "env_check.json"
        (self.bundle / "rootfs" / "app.py").write_text(
            "import json, os, pathlib, time\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps({{'leak': os.environ.get('TFL_HOST_SECRET'), 'app': os.environ.get('TIFALAB_APP_ID')}}))\n"
            "time.sleep(10)\n",
            encoding="utf-8",
        )
        old = os.environ.get("TFL_HOST_SECRET")
        os.environ["TFL_HOST_SECRET"] = "must-not-leak"
        try:
            adapter = get_sandbox_adapter()
            rp = adapter.spawn_isolated(
                _sample_manifest("deny-all"),
                self.bundle,
                self.scratch,
                port=0,
                session_token="test-token",
                prefer_backend="posix-rlimit",
            )
            try:
                import time

                for _ in range(30):
                    if marker.is_file():
                        break
                    time.sleep(0.1)
                self.assertTrue(marker.is_file(), "Child process did not write marker file")
                data = json.loads(marker.read_text(encoding="utf-8"))
                self.assertIsNone(data["leak"])
                self.assertEqual(data["app"], "demo-app")
            finally:
                rp.stop(timeout_sec=3.0)
                self.assertFalse(rp.is_alive())
        finally:
            if old is None:
                os.environ.pop("TFL_HOST_SECRET", None)
            else:
                os.environ["TFL_HOST_SECRET"] = old

    @unittest.skipUnless(sys.platform != "win32", "POSIX capability probe test")
    def test_posix_preflight_capabilities_shape(self) -> None:
        caps = get_sandbox_adapter().probe_capabilities()
        self.assertIn(caps["platform"], ("linux", "macos"))
        self.assertTrue(caps["tier1_available"])
        self.assertIn("available_backends", caps)
        self.assertIn("posix-rlimit", caps["available_backends"])


if __name__ == "__main__":
    unittest.main()
