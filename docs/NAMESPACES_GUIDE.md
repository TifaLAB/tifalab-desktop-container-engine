# Namespace Isolation Guide

> **Word document:** [TifaLAB_Namespaces_Guide.docx](TifaLAB_Namespaces_Guide.docx) · **Diagram:** [namespace_isolation_architecture.drawio.svg](../diagrams/namespace_isolation_architecture.drawio.svg) ([source](../diagrams/namespace_isolation_architecture.drawio))

---

## 1. Overview

A **namespace** is a physical trust boundary inside `tifalab-container-engine`. Applications are grouped by trust level and sharing requirements rather than placed inside a single shared root:

- **Your own TifaLAB apps** go into **`tifalab-eco`**. Because they belong together, they can safely share `.common` libraries, **Input / Output** folders, a dedicated file Vault, a single-writer database, and internal MCP tools.
- **Third-party desktop apps** (like **Notepad++**) go into **`external-tools`**. They stay in their own room with **no internet** and **no access** to your TifaLAB files.
- **AI coding agents** (for example, **Claude Code**) belong in **`ai-agents`**. Access stays confined to each agent's own `workspace/`, isolated from first-party applications and external tools.
- **Unknown / risky downloads** go into **`untrusted-vm`** (a disposable virtual machine with **zero** shared folders).

Think of namespaces as separate logical workspaces with independent storage, credentials, and network policies.

---

## 2. How Namespaces Help You (Real Benefits)

| Benefit | What It Stops or Improves |
| --- | --- |
| **Protects Your Important Apps** | Notepad++ and Claude Code **cannot** read, edit, or delete files inside `tifalab-eco` (`common-ro`, `eco-input`, `eco-output`, Vault, or SQLite DB). |
| **Stops AI Agent Accidents** | A prompt-injected or buggy coding agent stays trapped inside `ai-agents\containers\<agent>\overlay\fs\UserProfile\workspace\`. |
| **Separates External Tools From Each Other** | Even two external apps don't get mixed together — Claude Code cannot tamper with Notepad++ either. |
| **Fast Multi-Container Teamwork** | TifaLAB apps inside `tifalab-eco` share `.common` libraries, models, and Input/Output folders cleanly without duplicating big files. |
| **Protects 8 GB RAM Laptops** | Each namespace has its own **RAM quota** (`3,500 MB` eco, `1,200 MB` AI agents, `600 MB` external tools) so a busy agent cannot freeze your main apps. |
| **Clean, Easy Auditing** | Every namespace keeps its own `namespace_audit.jsonl` log, making reviews and troubleshooting simple. |
| **Zero Extra VM Overhead** | Grouping apps into namespaces costs **0 MB of extra RAM** compared to running a separate VM for every app. |

---

## 3. The 4 Default Namespaces

| Namespace ID | Trust Class | Example Apps | Shared Volumes | Network Zone | RAM Quota |
| --- | --- | --- | --- | --- | --- |
| **`tifalab-eco`** | `first-party-signed` | Signed `.tflc` TifaLAB apps | `common-ro` (`ro`), `eco-input` (`rw`), `eco-output` (`rw`), `eco-scratch` (`rw`) | `internal-mesh` (intra-NS loopback allowed; LAN blocked) | `3,500 MB` |
| **`external-tools`** | `third-party-verified` | Notepad++, media viewers | **None** | `deny-all` (blocks outbound internet & LAN) | `600 MB` |
| **`ai-agents`** | `ai-agent` | Claude Code CLI, coding agents | **None** (private `workspace/` only) | `controlled-http` (TCP `443` only; LAN and `127.0.0.1` blocked) | `1,200 MB` |
| **`untrusted-vm`** | `untrusted` | Unknown `.exe`, `.sys` drivers | **None** | `vm-disabled` (Tier 2 Windows Sandbox `.wsb`) | `2,048 MB` |

---

## 4. Folder Layout on Disk

```text
<engine_root>/
  namespaces/
    tifalab-eco/
      namespace.json              # Policy, volumes, network zone, RAM quota
      store/bundles/              # Signed TifaLAB apps ONLY
      shared/
        common-ro/                # Read-only shared libraries / models
        eco-input/
          quarantine_imports/     # Untrusted files copied back from external NS land here first!
        eco-output/               # Shared output folder for TifaLAB apps
        eco-scratch/              # Temporary shared job space
      vault/                      # Dedicated cas-vault-v1 (physically separate!)
      db/broker.sqlite            # Dedicated SQLite WAL DB (physically separate!)
      logs/namespace_audit.jsonl
    external-tools/
      namespace.json
      images/notepad-plus-plus/
      containers/notepad-plus-plus/
      inbox/                      # Single-file dropbox approved by host user
      logs/namespace_audit.jsonl
    ai-agents/
      namespace.json
      images/claude-code/
      containers/claude-code/     # Private overlay + workspace/
      inbox/
      logs/namespace_audit.jsonl
    untrusted-vm/
      namespace.json
      staging_ro/                 # Read-only folder mapped into Windows Sandbox (.wsb)
      logs/namespace_audit.jsonl
```

---

## 5. The 5 Real Protection Layers

1. **Physical Folders + Explicit NTFS `DENY` ACLs (`win_hardening.py`):**
   Every namespace receives a unique AppContainer moniker (`TifaLAB.NS.<id>.<hash>`). The generated ACL plan emits explicit NTFS `/deny` entries against every other namespace, closing the default `Low-IL` read gap on Windows.
2. **Network & Loopback Firewall Zone:**
   Even if a web app inside `tifalab-eco` runs on `127.0.0.1:<port>`, the `ai-agents` Firewall plan blocks `127.0.0.0/8`, `::1/128`, and RFC1918 LAN ranges while allowing only TCP `443` for cloud AI APIs. `external-tools` blocks **all** outbound traffic.
3. **Separate Vault & SQLite Database:**
   Each namespace gets its own `IOBroker` (`vault/` + `db/broker.sqlite`). Even if software has a bug, an `external-tools` broker physically cannot look up a `tifalab-eco` file.
4. **Namespace-Scoped `MCP Mesh` Tokens:**
   Every Ed25519 MCP token carries `"ns": "<namespace_id>"`. Calling a `tifalab-eco` tool with an `ai-agents` token fails immediately with **`cross_namespace_denied`**.
5. **Permission-First 1-Way Cross-Namespace Bridge:**
   No symlinks and no live cross-namespace folder mounts are ever created. Crossing a file requires an explicit host confirmation, copies **only that single file**, checks **SHA-256**, and writes audit records to **both** namespaces. Any file coming **back** into `tifalab-eco` lands in `eco-input/quarantine_imports/` until you accept it.

---

## 6. How to Use Namespaces (Step-by-Step)

### A. From the Command Line (CLI)
```powershell
# 1. Create the 4 default namespaces inside your container root
python -m tifalab_container_engine --root .\my_containers ns-init

# 2. List all namespaces, policies, and assigned apps
python -m tifalab_container_engine --root .\my_containers ns-list

# 3. Generate the NTFS DENY ACL + Defender Firewall plan for a namespace
python -m tifalab_container_engine --root .\my_containers ns-acl ai-agents

# 4. Safely COPY existing flat containers into namespaces (keeps originals as backup!)
python -m tifalab_container_engine --root .\my_containers ns-migrate --flat-root .\my_containers
```

### B. From the Desktop App (Engine Desktop UI)
1. Open **Engine Desktop** and click **`Namespaces`** in the left sidebar.
2. Click **`Init 4 Namespaces`** to create `tifalab-eco`, `external-tools`, `ai-agents`, and `untrusted-vm`.
3. Click **`ACL/FW Plan`** on any row to see how many explicit NTFS `DENY` rules and Firewall rules protect that group.
4. Click **`Bridge File (1-Way)`** when you want to send a single file between two namespaces — type **`YES`** to approve the verified SHA-256 copy.

### C. From Python Code (Intra-NS Sharing + Cross-NS Bridge)
```python
from pathlib import Path
from tifalab_container_engine.namespaces import NamespaceManager

nm = NamespaceManager(Path(r".\my_containers"))
nm.init_default_namespaces()

# 1. Intra-namespace sharing (TifaLAB apps in tifalab-eco ONLY)
eco_in = nm.resolve_shared_volume("tifalab-eco", "eco-input", require_write=True)
report = eco_in / "summary.txt"
report.write_text("Quarterly summary", encoding="utf-8")

# 2. Separate Vault per namespace
eco_vault = nm.get_broker("tifalab-eco")
eco_vault.put_file(report, "ns/tifalab-eco/shared/eco-input", "summary.txt", "pdf-app")

# 3. Safe 1-way copy from tifalab-eco -> external-tools/inbox/ (requires confirmation!)
receipt = nm.bridge_file_between_namespaces(
    source_ns="tifalab-eco",
    source_file=report,
    target_ns="external-tools",
    confirm_cb=lambda info: input(f"Allow copy {info['file_name']}? (y/n): ").lower() == "y",
)
print("Copied safely to:", receipt["dest_path"])
```

---

## 7. Honest Notes & Admin Step for Full OS Enforcement
- **Folders, policies, Vault/DB split, MCP `ns` checks, RAM quotas, and the 1-way Bridge work immediately without Admin rights.**
- **Applying explicit NTFS `/deny` ACLs and Windows Defender Firewall rules live requires running the generated commands once as Administrator** (`ns-acl <ns_id>` outputs the exact PowerShell/`icacls` commands; review them first before applying).
- **Real malware or `.sys` kernel drivers** still belong strictly inside **`untrusted-vm`** (Tier 2 Windows Sandbox / Hyper-V / QEMU-WHPX), because Tier 1 namespaces share the host Windows kernel.

---

## 8. Built-In Verification Tests (`NS01`–`NS08`)
Run the full automated suite anytime:
```powershell
python -m unittest discover -s tests -p "test_namespaces.py" -v
```
Verifies: `NS01` intra-namespace sharing & physical Vault separation · `NS02–NS04` explicit NTFS `DENY` plans · `NS05` `cross_namespace_denied` MCP token block · `NS06` loopback `127.0.0.0/8` + `::1` Firewall block for `ai-agents` · `NS07` approval-gated 1-way bridge & `quarantine_imports/` return · `NS08` namespace RAM quota & non-destructive migration.

---

## 9. Latest Live View (`v_1.0_007` — Hash-ID Custom Names)
Custom namespaces now use **permanent hash IDs** (`ns-<16 hex chars>`) with friendly display labels (for example, *TifaLAB Ecosystem* and *Default Desktop Apps*). See both lanes inside the live **Container Mesh Map** in [LATEST_STATUS.md](LATEST_STATUS.md):

![Default Desktop Apps Namespace in Mesh Map](images/mesh_map_default_apps.png)

---

*Authored by **TifaLAB / Dr. Mostafa Eltayeb** — Noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE); commercial/enterprise use requires a written contract ([../LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)).*
