# TifaLAB Container Engine — Engineering Comparison Guide

Step-by-step comparison of Docker Engine and TifaLAB Container Engine covering specifications (Step 1), safety and performance impact (Step 2), daemon trade-offs (Step 3), and cross-platform architecture (Step 4). For current `v_1.0_007` status and captures, see [LATEST_STATUS.md](LATEST_STATUS.md). For the full 26-dimension scorecard, see [DOCKER_VS_TIFALAB_COMPARISON.md](DOCKER_VS_TIFALAB_COMPARISON.md).

---

## Step 1 — The Specs: Docker Engine Definition vs. TifaLAB Container Engine

![Docker Engine Specs vs. TifaLAB Container Engine](../diagrams/steps_guide_docker_vs_tifalab_specs.drawio.svg)

*Editable diagram:* [steps_guide_docker_vs_tifalab_specs.drawio](../diagrams/steps_guide_docker_vs_tifalab_specs.drawio)

### 1.1 Official Docker Engine Definition (Reference Baseline)

> *"Docker Engine is an open source containerization technology for building and containerizing your applications. Docker Engine acts as a client-server application with:*
> - *A server with a long-running daemon process [`dockerd`](https://docs.docker.com/reference/cli/dockerd).*
> - *APIs which specify interfaces that programs can use to talk to and instruct the Docker daemon.*
> - *A command line interface (CLI) client [`docker`](https://docs.docker.com/reference/cli/docker/).*
>
> *The CLI uses [Docker APIs](https://docs.docker.com/reference/api/engine/) to control or interact with the Docker daemon through scripting or direct CLI commands. Many other Docker applications use the underlying API and CLI. The daemon creates and manages Docker objects, such as images, containers, networks, and volumes."*

---

### 1.2 Clause-by-Clause Comparison: Docker Engine vs. TifaLAB

| # | Docker Engine Spec Clause | Docker Engine | TifaLAB Container Engine (Actual Codebase) | Match / Difference |
| --- | --- | --- | --- | --- |
| **1** | **Containerization technology** for building & containerizing apps | Apache-2.0 (`moby` / Docker Engine); builds Linux/Windows OCI images via `Dockerfile` + BuildKit | **PolyForm Noncommercial 1.0.0 + Commercial Contract** (`tifalab-container-engine`, [LICENSE](../LICENSE), [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)); builds **signed `.tflc` bundles** (Python/WebView + `.common` + OCI `config.json`) AND **Universal Desktop Images** (local `.exe`, local folder, HTTPS portable `.zip` via quarantine scan + cleanup, ready-made imports) | **Equivalent (Desktop-Extended, Dual-Licensed)** |
| **2** | **Server with a long-running daemon** (`dockerd`) | **Always-on privileged daemon** (`dockerd`, root/SYSTEM; requires WSL 2 or Hyper-V Linux VM on Windows) | **No persistent system daemon.** CLIs run daemonless (similar to Podman) directly against `TifaLabEngine` and disk state. Engine Desktop (`desktop/server.py`) runs an on-demand, user-space loopback Flask server (`127.0.0.1:<ephemeral>`) only while open. | **Intentional Difference (0 idle RAM, no root daemon)** |
| **3** | **APIs** specifying interfaces to instruct the engine | Docker Engine HTTP REST API over `/var/run/docker.sock` or `\\.\pipe\docker_engine` *(socket access is root/Admin equivalent)* | **Four explicit interfaces:** (1) Loopback REST API (`desktop/server.py`, 256-bit `X-TifaLAB-Token` or `HttpOnly` cookie + strict CSP), (2) Python module API (`TifaLabEngine`, `NamespaceManager`, `NetworkManager`, `IOBroker`), (3) MCP Mesh JSON API (`/api/mcp/execute`, Ed25519-scoped tokens + human approval gate), (4) Local OCI Registry HTTP POC (`registry_poc.py`, default `:5970`) | **Equivalent + Scoped Auth (No Ambient Root Socket)** |
| **4** | **CLI client** (`docker`) | Single unified CLI binary: `docker` | **Two CLIs today:** (a) **`tifalab-ctl`** ([cli.py](../tifalab_container_engine/cli.py) / `python -m tifalab_container_engine`) — full lifecycle, crypto, backup, desktop GUI, preflight, PE scan, vendor bubble, Tier 2 `.wsb`, namespaces; (b) **`tifacn`** ([tifacn_cli.py](../tifalab_container_engine/tifacn_cli.py)) — Docker-style registry CLI (`init`, `login`, `push`, `pull`, `images`, `reconcile`, `stats`, `harden`, `registry-serve`) | **Partial — Split CLIs (Consolidate Next)** |
| **5** | **CLI talks to daemon via APIs** (scripting / direct commands) | `docker` CLI **always** calls `dockerd` over the Docker API socket (fails if `dockerd` is stopped) | **Today:** Both `tifalab-ctl` and `tifacn` import `TifaLabEngine` directly (daemonless) and operate even when the GUI server is stopped. GUI and HTTP scripts call `/api/*` on the active Engine Desktop server. | **Different Model (Podman-style Direct Library)** |
| **6** | **Other applications use the underlying API & CLI** | Docker Desktop, Docker Compose, VS Code Dev Containers, CI runners, Kubernetes CRIs | **Engine Desktop** (PyWebView/Flask), **AI Agents & Chatbots** (scoped **MCP Mesh**), and desktop build/automation scripts | **Equivalent (Desktop & AI-Agent First)** |
| **7** | **Creates & manages objects:** images, containers, networks, volumes | Manages **Images**, **Containers**, **Networks**, **Volumes** | Manages all 4 **plus** desktop-security objects (**Namespaces**, **Peer Links**, **Dedicated Work/Output Vaults**, **Local-S3 CAS Vault**, **`.common` ABI cache**, **HW Profiles/Grants**, **Ed25519 Keys/Licenses**, **`.wsb`**, **`.tflbak`**) — see Table 1.3 | **Superset (Isolation-First Objects)** |

---

### 1.3 Core Object-by-Object Mapping

| Docker Object | Docker Implementation | TifaLAB Equivalent | Key Code Location |
| --- | --- | --- | --- |
| **Image** | Immutable OCI tar layers pulled from Docker Hub / registry; optional Cosign signing | **Two image types:** (1) Signed **`.tflc` app bundle** + shared read-only **`.common`** ABI cache + `sbom.spdx.json` + OCI `config.json`; (2) Signed **Universal Desktop Image** (`manifest.json` + `sbom.json` + `signature.json` + `rootfs/`, optional NTFS hardlink dedup) | `store.py`, `remote_image_builder.py`, `registry_poc.py`, `crypto_trust.py` |
| **Container** | Isolated process (`runc`/Linux namespaces/cgroups or HCS Windows container) | **Tier 1 (Zero-VM):** Windows `Low-IL` (`S-1-16-4096`) / `AppContainer` (`S-1-15-2-*`) + `Job Object` (`JobMemoryLimit`, CPU core affinity/rate, `ActiveProcessLimit`, `KILL_ON_JOB_CLOSE`) + CoW overlay + Fake-Admin virtual registry. **Tier 2:** `.wsb` / QEMU-WHPX disposable VM. **Linux:** rootless OCI `config.json` for `crun`/`runc`. | `adapter.py`, `vendor_bubble.py`, `win_sandbox_launch.py`, `tier2_vm.py` |
| **Network** | Virtual bridge / overlay / macvlan + `iptables` + embedded DNS | **Named intra-namespace networks** (`networks.json`) + explicit **Peer Links** (`source -> target`, allowed loopback ports, protocol, scoped peer token, optional peer-exchange folder, MCP allowlist) + **Defender Firewall** rule plans. Cross-namespace links are denied by default. | `container_studio.py`, `mcp_mesh.py`, `win_hardening.py` |
| **Volume** | Bind mounts (`-v host:container`), named volumes, `tmpfs` | **Dedicated Work Vault** (RO/RW files to work on) + **Dedicated Output Vault** + isolated `overlay/` & `SystemTemp` + **Local-S3 Content-Addressed Vault** (`io_broker.py` + SQLite WAL dedup) + encrypted `.tflbak` backups | `io_broker.py`, `container_studio.py`, `backup.py` |
| *(TifaLAB Extra)* **Namespace (Trust Zone)** | Logical prefix only (full multi-tenant isolation requires K8s) | **Physical folder boundary** (`namespaces/<ns_id>/`) with dedicated Vault, SQLite DB, audit log, RAM/PID/disk quota, and explicit NTFS `/deny` + Firewall plans (`tifalab-eco`, `external-tools`, `ai-agents`, `untrusted-vm`) | `namespaces.py`, `win_hardening.py` |
| *(TifaLAB Extra)* **HW Profile & Grants** | None (raw device flags like `--device`) | Fake deterministic hardware fingerprints + **250 ms coalesced approval popup** + deny-by-default mic/cam/USB + revoke | `hw_broker.py` |
| *(TifaLAB Extra)* **Cross-NS Bridge** | N/A | Manual confirmed **one-way SHA-256 copy** (never a live mount); returns to `tifalab-eco` land in `quarantine_imports/` | `namespaces.py` |

---

### 1.4 Actual API & CLI Surface Inventory (Verified Today)

#### CLI Entrypoints
- **`tifalab-ctl`** ([cli.py](../tifalab_container_engine/cli.py)): `init`, `keygen`, `validate`, `sign`, `verify`, `gen-oci`, `install`, `reconcile`, `disk-profile`, `issue-license`, `verify-license`, `import-file`, `export-file`, `backup`, `restore`, `stats`, `desktop`, `preflight`, `scan-installer`, `vendor-init`, `vendor-sbie`, `vendor-wipe`, `tier2-wsb`, `hw-popup-demo`, `ns-init`, `ns-list`, `ns-acl`, `ns-migrate`
- **`tifacn`** ([tifacn_cli.py](../tifalab_container_engine/tifacn_cli.py)): `init`, `login`, `push`, `pull`, `images`, `reconcile`, `stats`, `harden`, `registry-serve` *(Note: docstring also lists `ps` and `desktop`, which are not yet implemented in `tifacn_cli.py`.)*

#### HTTP REST API (`desktop/server.py`, Loopback-Only + 256-bit Token + Strict CSP)
- **Health & Overview:** `GET /api/health`, `GET /api/overview`, `POST /api/reconcile`
- **`.tflc` Containers & Images:** `GET /api/containers`, `POST /api/containers/<id>/{start,stop,restart,open}`, `GET /api/images`, `GET /api/images/<id>/<ver>/details`, `POST /api/images/install`
- **Universal Apps & Images:** `GET /api/universal/containers`, `POST /api/universal/{convert-exe,build-folder,download-image,import-image}`, `POST /api/universal/images/inspect`, `POST /api/universal/containers/create`, `GET|POST /api/universal/containers/<id>/config`, `POST /api/universal/containers/<id>/{launch,stop,reveal,revoke,dedup,probes}`, `GET /api/universal/containers/<id>/audit`, `POST /api/universal/containers/<id>/vault/{push,diff}`
- **Networks & Peers:** `GET|POST /api/networks`, `DELETE /api/networks/<ns>/<net>`, `POST /api/networks/<ns>/<net>/members`, `POST /api/networks/<ns>/<net>/peers`, `DELETE /api/networks/<ns>/<net>/peers/<link>`
- **Namespaces & Bridge:** `GET /api/namespaces`, `POST /api/namespaces/{init,create,bridge}`, `POST /api/namespaces/<ns>/update`, `GET /api/namespaces/<ns>/{acl-plan,audit}`
- **Vaults, Backups, MCP, Telemetry, Settings:** `GET /api/vault`, `GET /api/vault/dedicated`, `POST /api/vault/{import,export,checkpoint,clean-scratch,backup}`, `GET /api/mcp`, `GET /api/telemetry`, `GET|POST /api/settings/engine`, `POST /api/settings/disk-mode`, `POST /api/license/{verify,issue-dev}`

---

### 1.5 Why TifaLAB Intentionally Avoids a Privileged `dockerd`

1. **Zero Ambient Root/SYSTEM Attack Surface:** In Docker, anyone who can touch `/var/run/docker.sock` or `\\.\pipe\docker_engine` effectively owns the host. TifaLAB requires **zero Admin daily** and protects its loopback API with a **per-run 256-bit random token** (`hmac.compare_digest`).
2. **Zero Idle RAM on 8 GB Laptops:** A background VM + `dockerd` consumes **~1.5–2.2 GB** even when idle. TifaLAB CLI uses **0 MB idle**; Engine Desktop uses **~15–60 MB** only while open.
3. **Resilience Without Hypervisors:** TifaLAB runs identically on Windows 10/11 **even with WSL 2 and Hyper-V both turned OFF** (Docker's "Case 4" failure mode).
4. **Honest Trade-Off:** Without a persistent daemon, background auto-restart/self-healing only runs while Engine Desktop (or a scheduled/CLI `reconcile`) is active, and CLI calls cannot yet attach to an in-memory running `TifaLabEngine` instance over HTTP.

---

### 1.6 Step 1 — Identified Gaps & Concrete Next Actions

1. **Unify the Two CLIs (`tifacn` + `tifalab-ctl`):** Merge into a single intuitive `tifacn` command surface (adding missing `ps` & `desktop`, plus `network`, `vault`, `ns`, `box`, and `stack` subcommands).
2. **Optional `--connect` API Client Mode:** Keep daemonless-direct as the default (`0 MB` idle RAM), and add optional `--connect http://127.0.0.1:<port>` so scripts and CLIs can inspect and control live GUI-launched containers through the authenticated REST API.
3. **Formal API Contract (`contracts/engine-api.openapi.json`):** Document and schema-validate every `/api/*` endpoint (matching the existing `contracts/*.schema.json` discipline).
4. **Next Steps to Append Here:**
   - **Step 3:** Architecture of **Images & Layer Storage** (OCI tarballs vs. `.tflc` + `.common` + Universal `rootfs/` + NTFS hardlinks)
   - **Step 4:** Architecture of **Networking & Security** (CNI/iptables vs. Namespaces + Peer Proxy + Defender Firewall + MCP Mesh)
   - **Step 5:** Architecture of **Secrets & Volumes** (Docker Secrets/Volumes vs. DPAPI Secrets Vault + Dedicated Work/Output Vaults + Local-S3 CAS)

---

## Step 2 — Safety & Performance Impact of Step 1's Tech Spec Differences

![Step 2: Safety and Performance Impact of Step 1 Tech Specs](../diagrams/steps_guide_step2_safety_performance.drawio.svg)

*Editable diagram:* [steps_guide_step2_safety_performance.drawio](../diagrams/steps_guide_step2_safety_performance.drawio)

> **Short Answer:** For **everyday desktop apps, portable EXEs, CLIs, and AI coding agents** on an **8 GB Windows laptop**, **TifaLAB Tier 1** is **faster across RAM, startup, NTFS I/O, disk, and native GUI** — and **safer against desktop-app & control-plane threats** (no root socket, write/registry/secret containment, hardware approval popup). However, **Docker's VM backend (and TifaLAB Tier 2 `.wsb` / QEMU-WHPX)** is **safer against host-kernel exploits and malicious `.sys` drivers**, and **Docker WSL 2** is **faster for native Linux-only server stacks inside `ext4` VHDX**.

---

### 2.1 Safety Impact (Protecting the Host PC From Desktop Apps)

Each technical difference identified in **Step 1** directly changes the real-world attack surface on a desktop PC:

| Step 1 Spec Difference | Docker Engine (WSL 2 / Hyper-V) | TifaLAB Container Engine (Tier 1 / Tier 2) | Safer for Desktop? |
| --- | --- | --- | --- |
| **No `dockerd` root daemon vs. Daemonless + On-Demand Engine** | Compromising or reaching `docker.sock` / `\\.\pipe\docker_engine` gives **root / SYSTEM-equivalent control** (can mount `C:\` and escape). | **No ambient root socket, no background SYSTEM daemon.** CLIs run with the user's non-admin token; Engine Desktop binds `127.0.0.1:<ephemeral>` with a fresh **256-bit token** per run (`hmac.compare_digest`) + strict CSP. | **TifaLAB Tier 1 (SAFER)** |
| **API Auth Model** (1 socket vs. 4 gated interfaces) | Single broad socket API; third-party tools often get full daemon access. | Scoped per interface: `X-TifaLAB-Token` / `HttpOnly SameSite=Strict` cookie for REST, **Ed25519-scoped MCP Mesh tokens** + human confirmation gate for AI tool calls, entitlement checks on OCI Registry POC. | **TifaLAB Tier 1 (SAFER)** |
| **Host Write, Registry & Secret Hygiene** | Developers commonly pass `-v C:\Users:/host` or `--env-file .env`, silently exposing host secrets & files; no Windows registry virtualization. | `Low-IL` blocked **5 / 5** write probes (`~\.claude`, `~\Desktop`, host app folders, sibling namespaces); CoW overlay + delta `HKLM`/`HKCU` JSON keep host OS clean; env allowlist leaked **`0` sensitive keys** (`INV-06`). | **TifaLAB Tier 1 (SAFER)** |
| **Desktop GUI, Hardware IDs, Mic/Cam & Clipboard** | Server-first mindset; no built-in desktop permission popup, HWID spoofing, or UIPI window isolation. | **UIPI `Low-IL`** (+ optional `CreateDesktopW` isolated desktop), **250 ms coalesced Hardware Approval Popup**, deterministic fake HWID profiles, mic/cam/USB **DENY by default** + revoke. | **TifaLAB Tier 1 (SAFER)** |
| **Cross-App Read Exposure & Loopback TCP** | Separate Linux VM filesystem & virtual bridge **isolate reads and loopback by default** (unless you bind-mount host drives). | **Current Tier 1 gap (`INV-04` & `INV-07`):** `Low-IL` alone can still **read** world-readable sibling folders and reach `127.0.0.1:<port>` TCP *(mitigated by HTTP 401 token auth)* until **one-time Admin NTFS `/deny` + Defender Firewall `.ps1`** is applied or **AppContainer (`S-1-15-2-*`)** explicit-allow is wired. | **Docker VM Stronger Today** *(until ACL/FW or AppContainer applied)* |
| **Shared Host Kernel vs. Hypervisor VM Boundary** | **Strong kernel wall** — a Linux kernel panic or exploit inside WSL 2 / Hyper-V VM does not directly own the Windows kernel. | **Tier 1 limit:** Shares the host Windows kernel, so untrusted `.sys` kernel drivers and malware require **TifaLAB Tier 2 (`.wsb` / QEMU-WHPX)**, which provides a VM boundary with mic, camera, network, clipboard, and printer redirection disabled by default. | **Tie: Docker VM & TifaLAB Tier 2** |
| **Supply-Chain & Tamper Checks** | Optional Cosign / Docker Content Trust (many users skip signing locally). | **Ed25519 + SHA-256 verification** on every bundle & Universal Image (tampering fails closed when `verify_sig_on_launch` is enabled), plus static PE/ZIP quarantine scan and cleanup before execution. | **TifaLAB (Safer by Default)** |
| **Split CLIs (`tifalab-ctl` + `tifacn`)** | One mature `docker` CLI (consistent flags, easier auditing). | Minor usability and audit overhead while split (for example, `ps` and `desktop` are missing from `tifacn`). | **Docker Cleaner Today** *(Fix: unify CLIs)* |

> **Key safety lesson:** A VM protects the host Windows kernel from a malicious Linux binary, not host files exposed through broad `-v` mounts or an unrestricted root socket. Tier 1 addresses common desktop risks (unauthorized writes, Registry clutter, env secrets, orphan processes, HWID/device access, UIPI); Tier 2 addresses kernel and driver threats.

---

### 2.2 Performance Impact (CPU, RAM, Startup, Disk, I/O & Battery)

Numbers below include representative measurements on an 8 GB dual-core Windows laptop under low free-memory headroom:

| Performance Dimension | Docker Engine (WSL 2 / Hyper-V) | TifaLAB Container Engine | Desktop Impact & Winner |
| --- | --- | --- | --- |
| **Idle RAM** *(before opening 1st app)* | **~1.5 – 2.2 GB** for Linux VM + `dockerd` (Hyper-V reserves static RAM) | **0 MB** idle (daemonless CLI) · **~15 – 60 MB** while Engine Desktop GUI is open | **TifaLAB ~30× lighter** — avoids swap thrashing on 8 GB laptops. |
| **Cold Startup Latency** | **~10 – 30 s** cold VM boot before container starts | **`~170 ms`** representative (`claude.exe --version`, `~10 MB` peak RSS) | **TifaLAB instant** — feels like a native desktop app. |
| **File I/O on Windows Projects** | **`/mnt/c/...` (9P bridge):** **5× – 20× slower** on Git, `.venv`, `node_modules` | **Native NTFS directly** (zero VM filesystem bridge) + adaptive `disk_profile.py` SSD (`1 MB`) / HDD (`8 MB` seq) buffers | **TifaLAB 5× – 20× faster** on Windows Work Vaults. |
| **GPU, Display & Audio** | Needs WSLg / X11 / VNC translation layer; extra latency & RAM | **Native Win32 / PyWebView / Console** — direct host display, zero encoding overhead | **TifaLAB wins** for GUIs, media & screen tools. |
| **Disk Footprint** | `vhdx` often grows **5 – 20+ GB** + GB-scale OS base images | `.tflc` delta + shared **`.common`** ABI cache + **NTFS hardlink dedup** (reclaims `313.32 MB` per AI container) | **TifaLAB leaner** *(enable hardlink dedup; otherwise copies double image size).* |
| **Process Tree & Orphan Cleanup** | Managed by cgroups + PID namespace | Windows **Job Object** (`~0%` CPU overhead); **`INV-09` killed parent + child immediately** — `100%` RAM returned on window close | **Tie (Both Clean & Instant)** |
| **Warm CLI Command Latency** | **~30 ms** *(talks over warm socket to always-on `dockerd`)* | **~100 – 250 ms** *(cold Python interpreter start per CLI call)* | **Docker faster per rapid CLI call** *(minor trade-off for 0 MB idle RAM).* |
| **Signature Verify Cost on Large Binaries** | Skipped by default on local runs | **`4,779 ms` cold** full SHA-256 of 313 MB `claude.exe` → **`32 ms` cached** (`mtime`-aware `120 s` TTL in `server.py`) | **Noticeable on 1st cold launch only** *(security cost you can toggle in Settings).* |
| **Battery & Background Wakeups** | Always-on VM timer interrupts & daemon polling drain laptop battery | **0 background daemon** when closed; configurable GUI poll interval (`1–60 s`) | **TifaLAB better battery life.** |
| **Native Linux Server Workloads** | **Fastest** inside WSL 2 `ext4` VHDX (`redis`, `postgres`, Linux `gcc`) | Not designed to run Linux server binaries on Windows without Linux/VM | **Docker WSL 2 wins** for Linux server workloads. |

---

### 2.3 Net Impact Summary — Which Spec Wins for Each Scenario?

| Real Desktop Scenario | Recommended Spec | Why |
| --- | --- | --- |
| **Everyday Windows Desktop / Portable Apps** (`notepad++.exe`, tools) | **TifaLAB Tier 1** *(+ Hardlink + Admin ACL/FW)* | Instant launch, ~15–60 MB RAM, CoW overlay, zero host registry clutter, native GUI. |
| **AI Coding Agents** (`claude.exe` CLI) | **TifaLAB Tier 1** *(+ `overlay\` Low-IL + Dedicated Vault + ACL/FW `.ps1`)* | `168 ms` startup, `0` leaked env secrets, `1024 MB` RAM cap, peer-network ready, zero WSL 2 I/O slowdown on repos. |
| **8 GB RAM / HDD Laptops** | **TifaLAB Tier 1** | Survives with `0.5–1.0 GB` free RAM and **zero hypervisor**; adaptive HDD sequential I/O serializer prevents disk thrashing. |
| **Unknown Installers / `.sys` Kernel Drivers / Malware Triage** | **TifaLAB Tier 2 (`.wsb` / QEMU-WHPX)** or dedicated VM | Hard hypervisor kernel boundary mandatory — Tier 1 shared kernel is **not** enough. |
| **Linux Server Stacks** (`postgres`, `redis`, `nginx`, K8s dev) | **Docker (WSL 2 `ext4` / remote Linux)** | Native Linux kernel & fast `ext4` VHDX beat any Windows-native wrapper. |

### 2.4 Direct Engineering Actions From Step 2
1. **Close the two Tier 1 safety gaps** (`INV-04` read exposure & `INV-07` loopback TCP) by running the exported namespace **`.ps1` script** once as Admin — and wire **AppContainer (`S-1-15-2-*`)** + **in-process Peer Proxy** so future containers get default-deny reads *and* enforced peer ports automatically.
2. **Keep Hardlink Dedup ON** by default (saves `~313 MB` per AI container on constrained SSDs).
3. **Keep cold SHA-256 caching (`mtime`-aware)** — gives full tamper detection with `32 ms` steady-state monitoring cost instead of `4.8 s` stalls.
4. **Never force a persistent `dockerd`-style daemon** — keep **daemonless-direct** CLI + **on-demand Engine Desktop API** so idle RAM stays `0 MB` on laptops.

---

## Step 3 — Advantages `dockerd` Gives Docker Over TifaLAB (and the Hybrid Sweet Spot)

![Step 3: Daemon vs. Daemonless vs. Optional Micro-Agent](../diagrams/steps_guide_step3_daemon_tradeoffs.drawio.svg)

*Editable diagram:* [steps_guide_step3_daemon_tradeoffs.drawio](../diagrams/steps_guide_step3_daemon_tradeoffs.drawio)

> **Honest Assessment:** Choosing **no always-on daemon** saves RAM and removes the root-socket attack surface — but Docker's `dockerd` genuinely wins in **8 specific engineering areas**. Below is the exact list, what TifaLAB gives up today, and how an **optional non-admin Micro-Agent (`~10–25 MB`, auto-exits when idle)** captures **7 of those 8 wins** without copying `dockerd`'s risks or `~2 GB` VM tax.

---

### 3.1 The 8 Real Advantages of Docker's `dockerd` Daemon

| # | Advantage of `dockerd` | What Docker Gets Automatically | What TifaLAB Gives Up Today | Can a Non-Admin Micro-Agent Match It? |
| --- | --- | --- | --- | --- |
| **1** | **Always-On Supervision & Auto-Restart** | 24/7 health probes, `restart: always / unless-stopped`, and auto-start at boot — even when GUI & CLI are closed | Supervision stops when Engine Desktop closes; Job Object handles live inside the spawning Python process | **YES** (while >=1 managed box is active, auto-restarts crashed apps & holds Job handles) |
| **2** | **Single Source of Truth for Live State** | Every CLI, GUI, IDE, and script queries **one** in-memory owner; `ps`, `stop`, `stats`, and `networks` always agree instantly | CLI and GUI read JSON files separately and rely on `live_status.json` fallback for externally launched boxes | **YES** (one loopback owner with live process registry + `JobObject` stats) |
| **3** | **Automatic Privileged Network & OS Setup** | Runs with root / `SYSTEM` privileges so virtual bridges, NAT, `iptables`/WFP rules, and mounts apply **without manual scripts** | Strict NTFS `/deny` ACLs (`INV-04`) and Defender Firewall rules (`INV-07`) require a one-time manual Admin `.ps1` script | **NO (OS limit)** — Windows requires Admin/SYSTEM for kernel Firewall/ACL edits *(app-layer Peer Proxy works non-admin).* |
| **4** | **Embedded DNS, Event Streams & Detached Logs** | Built-in DNS (`redis` -> IP), persistent `stdout`/`stderr` ring buffers (`docker logs -f`), and `docker events` even after CLI disconnects | Detached event streams and an always-on Peer Proxy disappear when the GUI closes | **YES** (in-process Peer Proxy + JSONL ring buffer + SSE/WebSocket events) |
| **5** | **Safe Multi-Client Concurrency & Locking** | Serializes concurrent image pulls, builds, volume edits, GC, and state writes across multiple terminals/apps | Relies on atomic file replacement (safe for single writes, weaker for multi-step cross-file transactions) | **YES** (single writer queue + SQLite WAL transaction lock) |
| **6** | **Fast Warm CLI Calls (`~20–30 ms`)** | Warm socket IPC to resident `dockerd` with image metadata, digests, and layer caches already in RAM | Cold Python interpreter start (`~100–250 ms`) + cold hash cache (`4.78 s` cold for 313 MB `claude.exe` vs. `32 ms` cached) | **YES** (`--connect` to warm agent gives `~20–40 ms` calls + warm `mtime` SHA-256 cache) |
| **7** | **Standardized Remote API & Ecosystem** | One versioned HTTP API over Unix socket, named pipe, or SSH/TLS (`DOCKER_HOST=ssh://...`) driving CI, Compose, Dev Containers & K8s | Loopback REST API exists (`desktop/server.py`), but CLIs lack a `--connect` mode for local/remote scripting | **YES** (pair `--connect` + OpenAPI contract `contracts/engine-api.openapi.json`) |
| **8** | **Background Housekeeping & GC** | Scheduled image pruning, dangling volume cleanup, log rotation, and backups run automatically in the background | Cleanup/GC/dedup runs only when the user clicks a button or invokes a CLI command | **YES** (idle-sleep timer, log rotation, hardlink GC while active) |

---

### 3.2 Three-Model Comparison (Choosing the Right Future Architecture)

| Dimension | Docker (`dockerd` Always-On) | TifaLAB Today (Daemonless + GUI) | TifaLAB Hybrid (Opt. Non-Admin Micro-Agent) |
| --- | --- | --- | --- |
| **Idle RAM (no apps running)** | `~1.5 – 2.2 GB` *(Windows VM)* | **`0 MB` CLI** / `~15 – 60 MB` GUI | **`0 MB` when idle** *(auto-exits)* · `~10 – 25 MB` active |
| **Admin / Root Required?** | **Yes** *(socket ≈ root takeover)* | **No** | **No** *(`127.0.0.1` + 256-bit token / DPAPI)* |
| **Auto-Restart & Live `ps`** | **Yes (24/7)** | Partial *(GUI-open only)* | **Yes** *(while >=1 box is running)* |
| **Peer Proxy & `logs -f`** | **Yes** | GUI-bound | **Yes** *(shared across CLI + GUI)* |
| **Multi-Client Locking** | **Yes** | Atomic JSON only | **Yes** *(SQLite WAL + single writer)* |
| **Kernel Firewall / NTFS ACL** | **Automatic (via root daemon)** | One-time Admin `.ps1` | One-time Admin `.ps1` *(+ non-admin AppContainer)* |
| **Works in Case 4 (WSL2 & Hyper-V OFF)?** | **No (Fails)** | **Yes** | **Yes** |

---

### 3.3 Action Plan for Step 3 (Recommended Design)

1. **Do NOT copy `dockerd`'s privileged always-on daemon.** Keep non-admin user-space execution as a hard security invariant.
2. **Add an optional `tfl-agent` Micro-Agent** (pure Python, `~10–25 MB`, launched transparently by `tifacn` or Engine Desktop):
   - Auto-starts on first managed container launch; auto-exits after all containers stop (`0 MB` idle RAM).
   - Binds strictly to `127.0.0.1:<ephemeral>`, writes discovery file inside user-only `%LOCALAPPDATA%\TifaLAB\agent.json` with a **256-bit per-run bearer token** (protected by OS user ACL — no ambient root socket).
   - Owns live `Job Object` handles, in-process Peer Proxy (enforcing intra-NS links), SQLite WAL lock, warm SHA-256 cache, log ring-buffers (`logs -f`), and idle-sleep GC.
3. **Add `--connect` mode to the unified `tifacn` CLI** (falls back to daemonless-direct when `tfl-agent` is not running).

### Next Steps to Append
- **Step 5:** Architecture of **Images & Layer Storage** (OCI tarballs vs. `.tflc` + `.common` + Universal `rootfs/` + NTFS hardlinks)
- **Step 6:** Architecture of **Networking, Secrets & Volumes** (CNI/Docker Secrets vs. Namespaces + Peer Proxy + DPAPI Secrets Vault + Dedicated Work/Output Vaults)

---

## Step 4 — Cross-Platform Reality: One Engine App or Three? What About Containers?

![Step 4: Cross-Platform TifaLAB Engine and Containers vs. Docker](../diagrams/steps_guide_step4_cross_platform.drawio.svg)

*Editable diagram:* [steps_guide_step4_cross_platform.drawio](../diagrams/steps_guide_step4_cross_platform.drawio)

> **Direct Answers:**
> - **Is TifaLAB Engine cross-platform?** **Yes by architecture — Windows-first today.** ~85–90% of the engine (GUI, CLIs, Vaults, Local-S3, Networks, Namespaces, Ed25519 trust, MCP Mesh, Backup) already runs in pure Python/HTML/JS across Windows, Linux, and macOS. Today, kernel-level containment enforcement is **built on Windows**, **partial on Linux** (OCI spec generated; runtime call next), and **planned on macOS**.
> - **Do we need 3 different apps?** No. One engine application (`tifalab-container-engine`) uses three thin, swappable OS Sandbox Adapters (~10–15% of the codebase) behind a single contract.
> - **What about containers?** Python/WebView `.tflc` bundles are cross-platform (one bundle runs on all three OSes with per-ABI `.common` binaries). Native OS binaries (`claude.exe`, `notepad++.exe`) remain OS-specific, matching standard container runtime constraints.

---

### 4.1 Engine Architecture: Shared Core vs. 3 Thin OS Adapters

| Layer | Share of Codebase | Windows (`win-amd64`) | Linux (`linux-amd64/arm64`) | macOS (`darwin-arm64/x64`) |
| --- | --- | --- | --- | --- |
| **Engine Core** (`engine.py`, `store.py`, `namespaces.py`, `container_studio.py`, `io_broker.py`, `crypto_trust.py`, `licensing.py`, `mcp_mesh.py`, `backup.py`, `scheduler.py`) | **~85–90% (Shared)** | **Built & Verified** | **Runs Today** | **Runs Today** *(untested)* |
| **Engine Desktop GUI & REST API** (`desktop/server.py`, `templates/`, `static/` via Flask + PyWebView) | **Shared** | **Built & Verified** | **Runs Today** | **Runs Today** |
| **Process / RAM / CPU Isolation** | ~5% (Adapter) | `Job Object` (`adapter.py`) — **Built** | `generate_linux_oci_config()` (`cgroups v2` / `pids` / `seccomp`) — **Partial** *(wire `crun`/`runc`/`bwrap`)* | `POSIX rlimit` / `QoS` / `launchd` — **Planned** |
| **Filesystem & Write Isolation** | ~5% (Adapter) | `Low-IL` / `AppContainer` + CoW overlay + delta `HKLM`/`HKCU` — **Built** *(AppContainer spawn wiring next)* | `userns` + RO `rootfs` + `overlayfs` / `bwrap` — **Planned** | `sandbox-exec` (Seatbelt) / `App Sandbox` + APFS CoW clones — **Planned** |
| **Network & Firewall Enforcement** | ~3% (Adapter) | `csc.exe` stub + `Defender Firewall` + `icacls /deny` — **Built (plan + `.ps1`)** | `netns` + `nftables` / `iptables` — **Planned** | `pf` firewall / App Sandbox entitlements — **Planned** |
| **Secrets Vault** | ~1% (Adapter) | Windows **DPAPI** (`CryptProtectData`) — **Planned** | `SecretService` / keyring — **Planned** | macOS **Keychain** — **Planned** |
| **Tier 2 Disposable VM** | ~1% (Adapter) | **Windows Sandbox (`.wsb`)** / QEMU-WHPX — **Blueprint Built** | **KVM / QEMU** — **Blueprint Built** | **`Virtualization.framework` / QEMU-HVF** — **Planned** |
| **Disk & Machine ID Probes** (`disk_profile.py`, `licensing.py`) | Shared w/ branch | `MachineGuid` + NTFS probes — **Built** | `_linux_rotational_flag()` + `machine-id` — **Built** | `IOKit` / `diskutil` + `IOPlatformUUID` — **Planned** |

> **Honest status today:** *No* — all 3 OSes do **not** yet have identical **kernel-enforced** feature parity. The Python engine/GUI/Vault/Network core works cross-platform now, **Windows is production-prototype complete**, **Linux emits hardened OCI specs** (needs `crun`/`bwrap` execution wired), and **macOS needs its Seatbelt/App Sandbox adapter**.

---

### 4.2 Container Portability: TifaLAB vs. Docker (Apples-to-Apples)

| Container Type | Windows Host | Linux Host | macOS Host | Docker Equivalent |
| --- | --- | --- | --- | --- |
| **TifaLAB `.tflc` Bundle** *(Python + WebView / Headless)* | **Runs natively** (`win-amd64` `.common`) | **Runs natively** (`linux-amd64` `.common` + OCI `config.json`) | **Runs natively** (`darwin-arm64` `.common`) | Closest to multi-arch interpreted OCI images (without a Linux VM) |
| **TifaLAB Universal Native Binary** *(`claude.exe`, `notepad++.exe`)* | **Runs natively** (`Low-IL` / `Job Object`, 0 VM) | **Needs Linux ELF build** *(or Wine/VM)* | **Needs macOS Mach-O build** *(or VM)* | Equivalent to a Windows container — cannot execute directly on Linux or macOS kernels |
| **Docker Linux Container** *(`ubuntu`, `redis`, `postgres` ELF)* | Runs **inside WSL 2 / Hyper-V Linux VM** (`~1.5–2.2 GB` RAM) | **Runs natively** (no VM) | Runs **inside hidden Linux VM** (Apple VZ / QEMU) | Multi-OS portability applies to Linux ELF containers only |
| **Native Desktop GUI Apps** *(Win32, Cocoa, GTK)* | **First-class** (TifaLAB Tier 1) | First-class *(once `bwrap`/Wayland adapter wired)* | First-class *(once Seatbelt adapter wired)* | Docker does not isolate native Win32 or macOS GUI applications |

---

### 4.3 How Docker Achieves Cross-Platform vs. How TifaLAB Should

- **Docker's trade-off:** Ship **3 OS builds of Docker Desktop** (`Win`, `Mac`, `Linux`) whose main job on Windows & macOS is booting a **hidden Linux VM** so the *same* Linux container runs identically everywhere. **Pro:** Perfect Linux container parity. **Con:** `~1.5–2.2 GB` idle VM RAM on Windows/Mac, slow `/mnt/c` I/O, and zero support for native Windows/macOS desktop apps.
- **TifaLAB's smarter trade-off:** Ship **1 shared Engine codebase** packaged with OS-native installers (`build_portable.bat`, `.sh` for Linux, `.sh` for macOS) backed by **3 thin `SandboxAdapter` implementations**:
  - **Same UX, same GUI, same `stack.json`, same Ed25519 keys, same Vaults, same Namespaces, same MCP Mesh, same Peer Networks** across all three operating systems.
  - **OS-native isolation primitives** underneath (no Linux VM required on Windows or macOS, targeting ~15–60 MB RAM).
  - **Honest ABI rule:** Declare `"arch"` cleanly on every image; `.tflc` bundles run everywhere with per-ABI `.common/`, while native Universal binaries ship one image per OS (`claude-code:2.1.358-win`, `-linux`, `-mac`).

### 4.4 Step 4 Action Plan (Single App, Full 3-OS Parity)
1. **Define one abstract `SandboxAdapter` interface** (`spawn`, `apply_limits`, `apply_network_policy`, `inspect_integrity`, `cleanup_orphans`, `probe_capabilities`) and move `win_sandbox_launch.py` / `win_hardening.py` behind `WindowsSandboxAdapter`.
2. **Implement `LinuxSandboxAdapter`** (~250 lines): execute existing `generate_linux_oci_config()` with **`crun` / `runc`** (fallback to **`bubblewrap`** for desktop GUI apps over Wayland) + `nftables` + `SecretService`.
3. **Implement `MacOSSandboxAdapter`** (~250 lines): `sandbox-exec` Seatbelt profile + `pf` rules + `Keychain` + APFS clones + `Virtualization.framework` for Tier 2.
4. **Ship unified `tifacn` + Engine Desktop** via one Python package (`pip` / portable bundle per OS) — one codebase, three native targets.
