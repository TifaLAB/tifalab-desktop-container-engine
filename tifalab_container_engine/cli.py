# -*- coding: utf-8 -*-
"""tifalab-ctl CLI for the tifalab-container-engine prototype."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapter import generate_linux_oci_config
from .backup import create_encrypted_backup, restore_encrypted_backup
from .crypto_trust import generate_ed25519_keypair, sign_bundle_manifest, verify_bundle_signature
from .disk_profile import detect_disk_profile
from .engine import TifaLabEngine
from .licensing import issue_license_token, verify_license_for_app
from .schemas import load_json_file, validate_tifalab_manifest


def _print_json(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tifalab-ctl", description="TifaLAB Container Engine Prototype CLI")
    parser.add_argument("--root", default=".tifalab_engine_state", help="Engine state root directory")
    parser.add_argument("--disk-mode", default="auto", choices=["auto", "ssd", "hdd"], help="Disk profile override")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize engine store, vault, db, and desired-state.json")

    p_kg = sub.add_parser("keygen", help="Generate Ed25519 signing keypair")
    p_kg.add_argument("--out", required=True)
    p_kg.add_argument("--key-id", default="tifalab-dev-1")

    p_val = sub.add_parser("validate", help="Validate a tifalab.json manifest")
    p_val.add_argument("manifest")

    p_sign = sub.add_parser("sign", help="Sign a .tflc bundle directory with Ed25519")
    p_sign.add_argument("bundle")
    p_sign.add_argument("--priv-key", required=True)
    p_sign.add_argument("--key-id", default="tifalab-dev-1")

    p_ver = sub.add_parser("verify", help="Verify a signed .tflc bundle directory")
    p_ver.add_argument("bundle")
    p_ver.add_argument("--pub-key", required=True)

    p_oci = sub.add_parser("gen-oci", help="Generate hardened Linux rootless OCI config.json from tifalab.json")
    p_oci.add_argument("manifest")
    p_oci.add_argument("--out", required=True)

    p_inst = sub.add_parser("install", help="Verify & install a signed .tflc bundle into engine store")
    p_inst.add_argument("bundle")
    p_inst.add_argument("--pub-key", required=True)

    p_rec = sub.add_parser("reconcile", help="Run K8s-style reconciliation check on desired-state.json")
    p_rec.add_argument("--pub-key", required=True)

    sub.add_parser("disk-profile", help="Detect SSD vs HDD adaptive I/O profile")

    p_lic = sub.add_parser("issue-license", help="Issue offline Ed25519-signed license lease")
    p_lic.add_argument("--priv-key", required=True)
    p_lic.add_argument("--account", required=True)
    p_lic.add_argument("--plan", default="pro")
    p_lic.add_argument("--apps", required=True, help="Comma-separated app IDs or '*'")
    p_lic.add_argument("--ttl-days", type=int, default=365)

    p_vlic = sub.add_parser("verify-license", help="Verify offline license lease")
    p_vlic.add_argument("--pub-key", required=True)
    p_vlic.add_argument("--app-id", required=True)
    p_vlic.add_argument("--token", required=True)

    p_imp = sub.add_parser("import-file", help="Import a host file via Tier 1 copy or Tier 2 RO capability")
    p_imp.add_argument("file")
    p_imp.add_argument("--app-id", required=True)
    p_imp.add_argument("--prefix", required=True)

    p_exp = sub.add_parser("export-file", help="Stream an artifact from Vault to host destination")
    p_exp.add_argument("--prefix", required=True)
    p_exp.add_argument("--name", required=True)
    p_exp.add_argument("--dest", required=True)
    p_exp.add_argument("--app-id", required=True)
    p_exp.add_argument("--allowed-prefix", required=True)

    p_bk = sub.add_parser("backup", help="Create encrypted .tflbak snapshot")
    p_bk.add_argument("--out", required=True)
    p_bk.add_argument("--passphrase", required=True)

    p_rs = sub.add_parser("restore", help="Verify & restore encrypted .tflbak snapshot")
    p_rs.add_argument("backup")
    p_rs.add_argument("--passphrase", required=True)

    sub.add_parser("stats", help="Show Vault, DB, and Scheduler stats")

    p_desk = sub.add_parser("desktop", help="Launch Docker Desktop-style TifaLAB Engine Desktop GUI")
    p_desk.add_argument("--pub-key", default=None, help="Optional Ed25519 public key path (auto-detected from <root>/keys)")
    p_desk.add_argument("--priv-key", default=None, help="Optional Ed25519 private key path (dev license helper)")
    p_desk.add_argument("--port", type=int, default=0, help="Loopback port (0 = ephemeral free port)")
    p_desk.add_argument("--web", action="store_true", help="Open in default browser instead of PyWebView window")
    p_desk.add_argument("--no-open", action="store_true", help="Start server without opening a window/browser")

    sub.add_parser("preflight", help="Check host OS readiness for Tier 1 (0 VM) & Tier 2 (VT-x/RAM/Disk/Sandbox)")

    p_scan = sub.add_parser("scan-installer", help="Statically analyze any third-party EXE/MSI/folder without executing it")
    p_scan.add_argument("target")

    p_vinit = sub.add_parser("vendor-init", help="Create an isolated Tier 1B virtual container bubble for a third-party app")
    p_vinit.add_argument("app_id")
    p_vinit.add_argument("installer")
    p_vinit.add_argument("--name", default=None)
    p_vinit.add_argument("--backend", default="native-shim", choices=["appcontainer-native", "native-shim", "sbie", "windows-sandbox", "hyperv", "qemu-whpx"])
    p_vinit.add_argument("--egress", default="deny-all", choices=["deny-all", "controlled-http", "allowlist"])

    p_vsbie = sub.add_parser("vendor-sbie", help="Print hardened Sandboxie-Plus ini profile for a vendor container")
    p_vsbie.add_argument("app_id")

    p_vwipe = sub.add_parser("vendor-wipe", help="1-click clean wipe of a vendor container overlay, hives & stub")
    p_vwipe.add_argument("app_id")
    p_vwipe.add_argument("--delete-appcontainer", action="store_true")

    p_wsb = sub.add_parser("tier2-wsb", help="Generate hardened Windows Sandbox (.wsb) config for untrusted/driver app")
    p_wsb.add_argument("app_id")
    p_wsb.add_argument("--staging", required=True)
    p_wsb.add_argument("--out", required=True)
    p_wsb.add_argument("--ram-mb", type=int, default=2048)

    p_hwd = sub.add_parser("hw-popup-demo", help="Open a live preview of the Host Hardware & Permission Approval Popup")
    p_hwd.add_argument("--app-id", default="acme-vendor-demo")
    p_hwd.add_argument("--timeout", type=int, default=20)

    sub.add_parser("ns-init", help="Initialize default 4 namespaces (tifalab-eco, external-tools, ai-agents, untrusted-vm)")
    sub.add_parser("ns-list", help="List all namespaces and their containers/volumes")

    p_nsacl = sub.add_parser("ns-acl", help="Generate NTFS DENY ACL + Firewall zone plan for a namespace")
    p_nsacl.add_argument("ns_id")

    p_nsmig = sub.add_parser("ns-migrate", help="Non-destructively copy flat containers/images into namespaces")
    p_nsmig.add_argument("--flat-root", required=True)
    p_sp = sub.add_parser("sandbox-plan", help="Generate native OS sandbox & firewall plan (windows, linux, or macos)")
    p_sp.add_argument("manifest", help="Path to tifalab.json manifest")
    p_sp.add_argument("--platform", choices=("windows", "linux", "macos"), default=None)
    sub.add_parser("canary-check", help="Run live synthetic isolation canary checks on this OS")
    sub.add_parser("hw-hook-status", help="Show cooperative broker IPC and native API-hook status across OSes")

    p_sput = sub.add_parser("secrets-put", help="Store an encrypted secret in the OS-backed Secrets Vault")
    p_sput.add_argument("--ns", required=True, help="Namespace ID")
    p_sput.add_argument("--id", required=True, help="Secret ID")
    p_sput_src = p_sput.add_mutually_exclusive_group(required=True)
    p_sput_src.add_argument("--value-stdin", action="store_true", help="Read secret value from stdin (avoids argv leak)")
    p_sput_src.add_argument("--value-env", help="Read secret value from environment variable name")
    p_sput.add_argument("--allow", default="", help="Comma-separated allowed container IDs (empty = namespace-wide)")
    p_sput.add_argument("--inject-as", default=None, help="Target env var name when leased")
    p_sput.add_argument("--ttl-sec", type=int, default=7200)
    p_sput.add_argument("--backend", default=None, choices=("dpapi", "secret-service", "macos-keychain", "aesgcm-local"))

    p_slist = sub.add_parser("secrets-list", help="List secret metadata in a namespace (never prints plaintext)")
    p_slist.add_argument("--ns", required=True, help="Namespace ID")

    p_srev = sub.add_parser("secrets-revoke", help="Delete a secret and revoke all active leases")
    p_srev.add_argument("--ns", required=True, help="Namespace ID")
    p_srev.add_argument("--id", required=True, help="Secret ID")

    p_stval = sub.add_parser("stack-validate", help="Validate a declarative stack.json file")
    p_stval.add_argument("stack_file")

    p_stdiff = sub.add_parser("stack-diff", help="Compute desired-vs-running diff for a stack.json file")
    p_stdiff.add_argument("stack_file")
    p_stdiff.add_argument("--running", default="", help="Comma-separated currently running container IDs")

    p_t2st = sub.add_parser("tier2-status", help="List tracked Tier 2 disposable VM states")
    p_t2st.add_argument("--app-id", default=None)

    args = parser.parse_args(argv)
    root = Path(args.root)

    if args.cmd == "keygen":
        priv, pub = generate_ed25519_keypair(Path(args.out), args.key_id)
        _print_json({"private_key": str(priv), "public_key": str(pub)})
        return 0
    if args.cmd == "validate":
        errs = validate_tifalab_manifest(load_json_file(Path(args.manifest)))
        _print_json({"valid": len(errs) == 0, "errors": errs})
        return 0 if not errs else 1
    if args.cmd == "sign":
        _print_json(sign_bundle_manifest(Path(args.bundle), Path(args.priv_key), args.key_id))
        return 0
    if args.cmd == "verify":
        ok, info = verify_bundle_signature(Path(args.bundle), Path(args.pub_key))
        _print_json({"valid": ok, "detail": info})
        return 0 if ok else 1
    if args.cmd == "gen-oci":
        cfg = generate_linux_oci_config(load_json_file(Path(args.manifest)))
        outp = Path(args.out)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        _print_json({"oci_config": str(outp)})
        return 0
    if args.cmd == "issue-license":
        tok = issue_license_token(Path(args.priv_key), args.account, args.plan, [a.strip() for a in args.apps.split(",")], ttl_days=args.ttl_days)
        _print_json({"token": tok})
        return 0
    if args.cmd == "verify-license":
        ok, msg, payload = verify_license_for_app(args.token, Path(args.pub_key), args.app_id)
        _print_json({"valid": ok, "message": msg, "payload": payload})
        return 0 if ok else 1

    if args.cmd == "desktop":
        import threading
        import time
        import webbrowser
        from .adapter import allocate_ephemeral_loopback_port
        from .desktop.server import create_desktop_app

        port = args.port or allocate_ephemeral_loopback_port()
        app, token, _eng = create_desktop_app(
            root,
            pub_key=Path(args.pub_key) if args.pub_key else None,
            priv_key=Path(args.priv_key) if args.priv_key else None,
            disk_mode=args.disk_mode,
        )
        launch_url = f"http://127.0.0.1:{port}/?t={token}"
        print(f"TifaLAB Engine Desktop listening on http://127.0.0.1:{port}")
        print(f"Open authenticated URL: {launch_url}")

        if args.web or args.no_open:
            if not args.no_open:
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
            webview.create_window("TifaLAB Engine Desktop", launch_url, width=1320, height=840, min_size=(960, 620), background_color="#0f141b")
            webview.start()
        except Exception as exc:
            print(f"[!] PyWebView unavailable ({exc}); falling back to browser.")
            webbrowser.open(launch_url)
            try:
                while True:
                    time.sleep(1.0)
            except KeyboardInterrupt:
                pass
        finally:
            for app_id in list(_eng.running.keys()):
                _eng.stop_app(app_id)
        return 0

    eng = TifaLabEngine(root, force_disk_mode=args.disk_mode)
    if args.cmd == "init":
        _print_json({"root": str(eng.store.root), "disk_profile": eng.disk_profile.to_dict()})
    elif args.cmd == "disk-profile":
        _print_json(detect_disk_profile(eng.store.vault_dir, args.disk_mode).to_dict())
    elif args.cmd == "install":
        _print_json(eng.store.install_bundle(Path(args.bundle), Path(args.pub_key)))
    elif args.cmd == "reconcile":
        _print_json(eng.reconcile(Path(args.pub_key)))
    elif args.cmd == "import-file":
        _print_json(eng.broker.import_host_file(Path(args.file), args.app_id, args.prefix))
    elif args.cmd == "export-file":
        _print_json(eng.broker.export_to_host(args.prefix, args.name, Path(args.dest), args.app_id, args.allowed_prefix))
    elif args.cmd == "backup":
        _print_json(create_encrypted_backup(eng.broker, Path(args.out), args.passphrase))
    elif args.cmd == "restore":
        _print_json(restore_encrypted_backup(Path(args.backup), eng.store.vault_dir, eng.store.db_dir, args.passphrase))
    elif args.cmd == "stats":
        _print_json({"disk_profile": eng.disk_profile.to_dict(), "vault": eng.broker.stats(), "governor": eng.governor.status()})
    elif args.cmd == "preflight":
        from .preflight_probe import probe_host_capabilities
        _print_json(probe_host_capabilities(root.anchor or None))
    elif args.cmd == "scan-installer":
        from .preflight_probe import scan_installer_risk
        _print_json(scan_installer_risk(args.target))
    elif args.cmd == "vendor-init":
        from .vendor_bubble import VendorContainerBubble
        vb = VendorContainerBubble(root, args.app_id)
        _print_json(vb.init_bubble(args.installer, display_name=args.name, backend=args.backend, egress_mode=args.egress))
    elif args.cmd == "vendor-sbie":
        from .vendor_bubble import VendorContainerBubble
        print(VendorContainerBubble(root, args.app_id).generate_sandboxie_profile())
    elif args.cmd == "vendor-wipe":
        from .vendor_bubble import VendorContainerBubble
        _print_json(VendorContainerBubble(root, args.app_id).wipe_container(remove_appcontainer_profile=args.delete_appcontainer))
    elif args.cmd == "tier2-wsb":
        from .tier2_vm import generate_windows_sandbox_wsb
        _print_json(generate_windows_sandbox_wsb(args.app_id, Path(args.staging), Path(args.out), memory_mb=args.ram_mb))
    elif args.cmd == "hw-popup-demo":
        from .hw_broker import HARDWARE_CATEGORIES, show_host_approval_popup
        sample = [
            {"category": "system_identity", "label": HARDWARE_CATEGORIES["system_identity"]["label"], "risk": "medium", "why": HARDWARE_CATEGORIES["system_identity"]["why"], "safe_default": "allow_virtual", "count": 3, "apis": ["RegQueryValueExW(MachineGuid)", "GetSystemFirmwareTable", "GetComputerNameW"]},
            {"category": "network_location", "label": HARDWARE_CATEGORIES["network_location"]["label"], "risk": "medium", "why": HARDWARE_CATEGORIES["network_location"]["why"], "safe_default": "allow_virtual", "count": 2, "apis": ["GetAdaptersAddresses"]},
            {"category": "privacy_capture", "label": HARDWARE_CATEGORIES["privacy_capture"]["label"], "risk": "critical", "why": HARDWARE_CATEGORIES["privacy_capture"]["why"], "safe_default": "deny", "count": 1, "apis": ["waveInOpen"]},
        ]
        _print_json(show_host_approval_popup(sample, args.app_id, timeout_sec=args.timeout))
    elif args.cmd == "ns-init":
        from .namespaces import NamespaceManager
        _print_json(NamespaceManager(root).init_default_namespaces())
    elif args.cmd == "ns-list":
        from .namespaces import NamespaceManager
        nm = NamespaceManager(root)
        _print_json({"namespaces": nm.list_namespaces(), "containers": nm.list_containers_grouped()})
    elif args.cmd == "ns-acl":
        from .namespaces import NamespaceManager
        from .win_hardening import build_namespace_acl_plan, build_namespace_firewall_plan
        nm = NamespaceManager(root)
        all_ids = [p["id"] for p in nm.list_namespaces()]
        pol = nm.load_namespace(args.ns_id)
        progs = [
            str(Path(c["meta"]["entry_exe"]))
            for c in nm.list_containers_grouped().get(args.ns_id, [])
            if c["meta"].get("entry_exe")
        ]
        _print_json({
            "acl": build_namespace_acl_plan(pol, nm.namespaces_dir, all_ids),
            "firewall": build_namespace_firewall_plan(pol, progs),
        })
    elif args.cmd == "ns-migrate":
        from .namespaces import NamespaceManager
        _print_json(NamespaceManager(root).migrate_flat_root_non_destructive(Path(args.flat_root)))
    elif args.cmd == "sandbox-plan":
        import json as _json
        from .sandbox_adapters import get_sandbox_adapter
        m_path = Path(args.manifest).resolve()
        manifest = _json.loads(m_path.read_text(encoding="utf-8"))
        adapter = get_sandbox_adapter(args.platform)
        _print_json(adapter.build_isolation_plan(manifest, m_path.parent, root / "scratch" / manifest["id"], 0, "dry-run-token"))
    elif args.cmd == "canary-check":
        from .sandbox_adapters import get_sandbox_adapter
        report = get_sandbox_adapter().run_canary_checks(root / "canary_work")
        _print_json(report)
        return 0 if report.get("ok") else 1
    elif args.cmd == "hw-hook-status":
        from .hw_broker import get_native_hook_coverage
        _print_json(get_native_hook_coverage())
    elif args.cmd == "secrets-put":
        import os
        from .secrets_vault import SecretsVault
        if args.value_stdin:
            secret_val = sys.stdin.read().rstrip("\r\n")
        else:
            secret_val = os.environ.get(args.value_env, "")
        if not secret_val:
            _print_json({"error": "empty_secret_value"})
            return 1
        allow = [c.strip() for c in args.allow.split(",") if c.strip()]
        sv = SecretsVault(root, backend_override=args.backend)
        _print_json(sv.put_secret(args.ns, args.id, secret_val, allowed_containers=allow, inject_as=args.inject_as, ttl_sec=args.ttl_sec))
    elif args.cmd == "secrets-list":
        from .secrets_vault import SecretsVault
        _print_json({"namespace_id": args.ns, "secrets": SecretsVault(root).list_secrets(args.ns)})
    elif args.cmd == "secrets-revoke":
        from .secrets_vault import SecretsVault
        _print_json(SecretsVault(root).revoke_secret(args.ns, args.id))
    elif args.cmd == "stack-validate":
        from .stack_manager import validate_stack_manifest
        data = load_json_file(Path(args.stack_file))
        errs = validate_stack_manifest(data)
        _print_json({"valid": len(errs) == 0, "errors": errs})
        return 0 if not errs else 1
    elif args.cmd == "stack-diff":
        from .stack_manager import compute_stack_diff
        data = load_json_file(Path(args.stack_file))
        running = [c.strip() for c in args.running.split(",") if c.strip()]
        _print_json(compute_stack_diff(data, running))
    elif args.cmd == "tier2-status":
        from .tier2_vm import Tier2VMSupervisor
        sup = Tier2VMSupervisor(root / "tier2_vms")
        if args.app_id:
            _print_json(sup.status(args.app_id))
        else:
            _print_json({"vms": sup.list_vms()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
