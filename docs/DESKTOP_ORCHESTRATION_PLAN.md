# Lightweight Kubernetes-Inspired Desktop Orchestration — Plan & Feasibility Report

![Server Kubernetes vs. TifaLAB Lightweight Desktop Orchestrator](../diagrams/desktop_orchestrator_vs_k8s.drawio.svg)

*Editable diagram:* [desktop_orchestrator_vs_k8s.drawio](../diagrams/desktop_orchestrator_vs_k8s.drawio)

---

## Executive Verdict: Is This Idea Suitable for Desktop?

**YES — strongly suitable — *only* if you build a "Desktop Isolation & Security Control Plane" and NOT a miniature server cluster.**

| Approach | RAM Overhead (Before Your App Opens) | UX Fit | Verdict |
| --- | --- | --- | --- |
| **Literal K8s on Desktop** (`kind` / `minikube` / `k3s` + `etcd` + replicas + Ingress) | **~1.5 – 4.0 GB+** | Poor (YAML/CLI-heavy, headless-only, VM required) | **NOT suitable** for 8 GB laptops or everyday desktop GUIs. |
| **TifaLAB Lightweight Desktop Orchestrator** (single Python process + JSON/SQLite WAL + Job Objects + OS Vaults + Peer Proxy) | **~15 – 60 MB** | Excellent (click-driven GUI, Sleep-to-Zero, human popups) | **HIGHLY suitable** — and **~65% of the core already exists** in this repository. |

> **Core shift in mindset:** Server Kubernetes optimizes for **uptime, replicas, and horizontal scale across many servers**. A Desktop Orchestrator optimizes for **isolation, safe data/vault boundaries, explicit container-to-container links, secret hygiene, low RAM, and human-in-the-loop permissions on one machine**.

---

## Part 1: Complete List of Main Kubernetes Features

Grouped cleanly across all 10 domains of server Kubernetes:

1. **Workloads & Lifecycle**
   - `Pod` (smallest unit; 1+ tightly coupled containers sharing net/IPC/volumes)
   - `Deployment` (declarative desired version + rolling updates + rollback)
   - `ReplicaSet` (maintains `N` identical copies running)
   - `StatefulSet` (ordered startup, stable identities, sticky disks)
   - `DaemonSet` (runs 1 agent on every cluster node)
   - `Job` & `CronJob` (run-to-completion batch tasks & scheduled runs)
   - `Init Containers` & `Sidecar Containers` (setup hooks & helper proxies)
2. **High Availability & Autoscaling**
   - Multi-node HA control plane (`kube-apiserver`, `kube-scheduler`, `kube-controller-manager`)
   - Distributed consensus store (`etcd` with Raft quorum)
   - `HPA` (Horizontal Pod Autoscaler), `VPA` (Vertical), Cluster Autoscaler
   - `PodDisruptionBudget`, Topology Spread Constraints, Node Drain/Eviction
3. **Scheduling & Compute Resources**
   - `kube-scheduler` bin-packing across nodes
   - `Resource Requests & Limits` (CPU, RAM, ephemeral storage)
   - `ResourceQuota` & `LimitRange` (per-namespace ceilings/defaults)
   - `NodeSelector`, `Affinity / Anti-Affinity`, `Taints & Tolerations`, `PriorityClass`
4. **Networking & Service Discovery**
   - Flat Pod-to-Pod overlay network (`CNI` plugins: Calico, Cilium, Flannel)
   - `Service` (ClusterIP, NodePort, LoadBalancer, ExternalName) + `CoreDNS`
   - `Ingress` & `Gateway API` (L7 HTTP/TLS routing from outside internet)
   - `NetworkPolicy` (L3/L4 allow/deny firewall rules between Pods/Namespaces)
   - Service Mesh (`Istio` / `Linkerd` — mTLS, retries, traffic splitting, authz)
5. **Storage & Volumes**
   - `Volume` types (`emptyDir`, `hostPath`, `tmpfs`, projected)
   - `PersistentVolume (PV)` & `PersistentVolumeClaim (PVC)` + `StorageClass`
   - `CSI` drivers (cloud block/NFS/S3 provisioning), volume snapshots & expansion
6. **Configuration & Secrets**
   - `ConfigMap` (non-sensitive runtime config)
   - `Secret` (credentials, API keys, TLS certs, base64 + optional KMS encryption at rest)
   - External Secrets Operators / Vault CSI injection & short-lived projected tokens
7. **Security, Identity & Multi-Tenancy**
   - `Namespace` (logical isolation boundary + scoping)
   - `ServiceAccount` & short-lived JWT/OIDC tokens
   - `RBAC` (`Role`, `ClusterRole`, `RoleBinding`)
   - `Pod Security Standards` (`restricted`, `baseline`, `privileged`), `seccomp`, `AppArmor`, `CAP_DROP`, read-only rootfs, `allowPrivilegeEscalation: false`
   - Admission Controllers (`Validating` / `Mutating` webhooks, `OPA Gatekeeper` / `Kyverno`)
   - Runtime Sandboxing (`gVisor`, `Kata Containers` microVMs)
   - Supply Chain Verification (`Cosign` signatures, `SBOM`, image pull policies)
8. **Declarative State & Reconciliation**
   - Continuous control loop (`watch -> diff actual vs desired -> reconcile`)
   - Optimistic concurrency, `finalizers` (clean teardown), drift detection, self-healing
9. **Observability & Health**
   - `Liveness`, `Readiness`, and `Startup` probes
   - Structured `Events`, Pod logs (`kubectl logs`), metrics (`metrics-server`/Prometheus), audit log
10. **Packaging & Extensibility**
    - `Helm` charts / `Kustomize` overlays (reusable multi-app stacks)
    - `CRD`s (Custom Resource Definitions) & `Operator` pattern
    - Multi-cluster federation & GitOps (`ArgoCD` / `Flux`)

---

## Part 2: Adapting Kubernetes to a Desktop & GUI Mindset

Every feature falls cleanly into **SKIP**, **KEEP & ADAPT**, or **ADD (Desktop-First)**:

| Category | K8s Feature | Desktop Decision | TifaLAB Equivalent (Status in This Repo) |
| --- | --- | --- | --- |
| **Skip (Server Bloat)** | `etcd`, HA Control Plane, `ReplicaSet`, `HPA`, `DaemonSet`, `LoadBalancer`, `Ingress`, `CNI`, `Node Drain`, `Taints`, `Helm/CRD` sprawl, Multi-node federation | **DROP** | Single local PC, 1 user, 1 active instance per task. Use one Python process + JSON/SQLite WAL. |
| **Keep & Adapt** | `Namespace` | **KEEP** | Trust-zone folders (`tifalab-eco`, `external-tools`, `ai-agents`, `untrusted-vm`) with separate Vault/DB and restricted cross-access ([namespaces.py](../tifalab_container_engine/namespaces.py) — **Built**) |
| **Keep & Adapt** | `Pod` / `Deployment` | **ADAPT → "Stack / App Box"** | 1 image → 1+ isolated boxes (`meta.json`), grouped declaratively in a **Workspace Stack (`stack.json`)** (`.tflc` in `desired-state.json` — **Partial**) |
| **Keep & Adapt** | `PVC` / `PV` / `emptyDir` | **ADAPT → "Dedicated Vaults"** | Explicit **Work Vault** (RO/RW files to work on), **Output Vault**, isolated `overlay/` & `SystemTemp`, plus Local-S3 CAS dedup (`io_broker.py` + `dedicated_vault` — **Built**) |
| **Keep & Adapt** | `NetworkPolicy` + `Service` + `mTLS Mesh` | **ADAPT → "Peer Networks"** | Explicit intra-NS **Peer Links** (`claude-code` → companion container inside `ai-agents`) + loopback port/MCP allowlist (`container_studio.py` + `mcp_mesh.py` — **Built; needs Peer Proxy enforcement**) |
| **Keep & Adapt** | `Secret` & `ConfigMap` | **ADAPT → "OS Secrets Vault"** | **Planned:** Encrypt with Windows **DPAPI / OS Keyring** (no plaintext `.env`), inject in-memory or via allowlisted env/pipe only, redact in logs, short TTL, rotate/revoke |
| **Keep & Adapt** | `ResourceQuota` & `Limits` | **KEEP** | Windows **Job Object** (`JobMemoryLimit`, `Affinity` cores, `CpuRateControl`, `ActiveProcessLimit`) + NS RAM quota (`adapter.py`, `scheduler.py` — **Built**) |
| **Keep & Adapt** | `RBAC` & `Admission Webhooks` | **ADAPT → "Human Gates"** | Pre-launch Ed25519 verify + static PE risk gate + **Human Approval Popups** (`confirm_cb`, `hw_broker.py` — **Built**) |
| **Keep & Adapt** | `Reconciliation Loop` | **KEEP (Lightweight)** | Single-process diff loop verifying signature/policy/drift/crash and honoring `enabled` + `rollback_version` (`engine.py` — `.tflc` built; extend to Universal Apps and Stacks) |
| **Keep & Adapt** | `Probes` & `Audit` | **KEEP (Security-First)** | Health handshake + **`INV-01`–`INV-10` Containment Probes** + immutable JSONL audit (`container_studio.py` — **Built**) |
| **Keep & Adapt** | `Pod Security` / `gVisor` / `Kata` | **ADAPT → Tier 1 / Tier 2** | **Tier 1:** `Low-IL` / `AppContainer` (0 VM); **Tier 2:** `.wsb` / QEMU-WHPX for `.sys` drivers (`win_sandbox_launch.py`, `tier2_vm.py` — **Tier 2 blueprint built; AppContainer wiring next**) |
| **Keep & Adapt** | `Helm` Charts | **ADAPT → "Signed Stack Templates"** | Simple single-file `.tflstack.json` (e.g., *"Claude Code + Local RAG + RO Repo Vault"*) — **Planned** |
| **Add (Desktop-Only)** | *Not in K8s* | **GUI / Window Isolation** | UIPI Low-IL + optional `CreateDesktopW` isolated desktop against keylogging/BitBlt screen capture (**Foundations built**) |
| **Add (Desktop-Only)** | *Not in K8s* | **Smart Hardware Broker** | 250 ms coalesced popup + fake HWID profiles + mic/cam/USB deny-by-default (`hw_broker.py` — **Built**) |
| **Add (Desktop-Only)** | *Not in K8s* | **Fake-Admin CoW Bubble** | Redirects `Program Files`/`HKLM` into overlay deltas so installers never touch host OS (`vendor_bubble.py` — **Built**) |
| **Add (Desktop-Only)** | *Not in K8s* | **Quarantine Scan & Cleanup** | Download HTTPS zip → scan PE/`.sys` offline → sign Ed25519 → delete raw download (`remote_image_builder.py` — **Built**) |
| **Add (Desktop-Only)** | *Not in K8s* | **Sleep-to-Zero RAM Mode** | Opposite of K8s always-on: auto-stop idle boxes to return 100% RAM on 8 GB laptops, wake on click/MCP — **Planned** |
| **Add (Desktop-Only)** | *Not in K8s* | **1-Way Cross-NS Bridge** | Explicit confirmed SHA-256 copy; returns into `tifalab-eco` always land in `quarantine_imports/` (`namespaces.py` — **Built**) |

---

## Part 3: Smart Plan — "TifaLAB Desktop Orchestrator" (5 Focused Phases)

Build **on top of what already exists** — zero new daemons, zero `etcd`, zero YAML complexity.

### Target Concept: One Declarative File (`stack.json`)
Instead of 12 Kubernetes YAML manifests, a desktop workflow is represented as one human-readable, Ed25519-signable JSON file (editable through the GUI wizard):

```json
{
  "schema_version": "1.0",
  "stack_id": "claude-dev-studio",
  "namespace": "ai-agents",
  "profile": "low-mem-8gb",
  "secrets": [
    { "id": "anthropic_key", "backend": "os-dpapi", "inject_as": "ANTHROPIC_API_KEY", "ttl_min": 120, "scope": ["claude-work"] }
  ],
  "vaults": [
    { "id": "project-in", "host_path": "D:/work/my-app", "mode": "ro", "max_mb": 2048 },
    { "id": "agent-out", "managed": true, "mode": "rw", "max_mb": 1024 }
  ],
  "networks": [
    {
      "id": "ai-bus",
      "mode": "isolated-peer",
      "links": [
        { "from": "claude-work", "to": "local-rag", "ports": [8123], "allow_mcp": true, "broker_auth": "ephemeral-token" }
      ]
    }
  ],
  "containers": [
    {
      "id": "claude-work",
      "image": "claude-code:2.1.358",
      "ram_min_mb": 128, "ram_max_mb": 1024, "cpu_cores_max": 2, "pids_limit": 24,
      "mounts": ["project-in", "agent-out"],
      "egress": "allowlist:api.anthropic.com",
      "idle_sleep_min": 0,
      "start_policy": "on-demand"
    },
    {
      "id": "local-rag",
      "image": "rag-index:1.0.0",
      "ram_min_mb": 128, "ram_max_mb": 512, "cpu_cores_max": 1, "pids_limit": 12,
      "mounts": ["project-in"],
      "egress": "deny-all",
      "idle_sleep_min": 15,
      "start_policy": "wake-on-peer"
    }
  ]
}
```

### Phase-by-Phase Roadmap (Ordered by Security & Value per Line of Code)

| Phase | Goal | Key Deliverables | Effort |
| --- | --- | --- | --- |
| **Phase A: Unified Stack & Reconciler** | Extend K8s-style `reconcile()` from `.tflc` only to **Universal Apps + Namespaces + Networks + Vaults**. | `stack_manager.py`: validate `stack.json`, compute diff (*actual vs desired*), **1-click Start/Stop Stack**, dependency-ordered startup (Vaults → Peer Proxy → Target → Client), Ed25519 drift alert + clean rollback. | Small |
| **Phase B: Desktop Secrets Vault** *(Key missing K8s feature)* | Stop storing API keys in `.env` files or host environment variables. | `secrets_vault.py`: store encrypted per-namespace secrets via **Windows DPAPI** (`CryptProtectData`) / OS Keyring (macOS Keychain / Linux SecretService); per-container scoped leases injected at spawn or via named pipe; automatic log/audit redaction; rotation, expiry TTL, and one-click revoke in Settings. | Small–Med |
| **Phase C: Enforced Peer Proxy & AppContainer** *(Closes `INV-04` & `INV-07`)* | Enforce container-to-container rules and read isolation without requiring Admin Firewall changes for every app. | 1) Lightweight in-process **Peer Proxy Broker** inside TifaLAB Engine providing a scoped ephemeral endpoint/token that forwards only to `local-rag:8123` (logs and rate-limits calls). 2) Wire **AppContainer (`STARTUPINFOEX` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`)** inside `win_sandbox_launch.py` so reads outside `overlay\` / declared Vaults are denied by default. | Medium |
| **Phase D: Sleep-to-Zero Scheduler & Storage GC** | Keep 8 GB laptops responsive across multiple installed stacks. | Extend `ResourceGovernor`: `wake-on-click` / `wake-on-peer` startup (starts `local-rag` when `claude-work` calls its broker port), `idle_sleep_min` graceful stop releasing memory, RAM-pressure warning, automatic hardlink image GC, and `volume_max_mb` soft-block alerts. | Small–Med |
| **Phase E: Signed Stack Templates & Safe Export** | Reusable stack packaging without YAML complexity. | Shareable **`.tflstack`** archive (manifests, policies, and image references—never secrets), GUI **Templates** picker (*AI Coding Sandbox*, *Isolated Media Pipeline*, *Offline Document Tools*), encrypted **`.tflbak`** snapshot/restore per stack (reusing `backup.py`). | Small |

### What Is Explicitly *Out of Scope* (Do NOT Build)
- No `etcd`, no Raft, no multi-node clustering, no K8s API server wire compatibility.
- No automatic horizontal scaling (`replicas > 1` unless the user explicitly clicks *"Clone Box"*).
- No background container daemon eating > 100 MB RAM when nothing is running.
- No auto-running untrusted `.exe`/`.sys` in Tier 1 (always escalate to Tier 2 `.wsb` / VM).
- No silent cross-namespace bridges or ambient host-secret inheritance.

---

## Part 4: Suitability & Risk Report

### Scorecard: K8s-Inspired Desktop Orchestration (With the Scope Above)

| Criterion | Score | Assessment |
| --- | --- | --- |
| **8 GB RAM / CPU Fit** | **9 / 10** | Single Python process (~15–60 MB) + Sleep-to-Zero + hardlinks keeps overhead < 1% of host RAM (vs ~25–50% for WSL 2/K8s on 8 GB). |
| **Security & Isolation Gain** | **9 / 10** | Namespaces + Dedicated Vaults + DPAPI Secrets Vault + Peer Proxy + AppContainer directly solve the exact risks of AI coding agents & third-party desktop apps. |
| **Desktop UX Clarity** | **8.5 / 10** | Works cleanly through wizards (**Stack → Containers → Vaults → Links → Secrets**) — zero YAML debugging for end users. |
| **Implementation Complexity** | **8 / 10** | ~65% already built (`engine.py`, `namespaces.py`, `container_studio.py`, `mcp_mesh.py`, `io_broker.py`, `hw_broker.py`, `backup.py`). Remaining work is focused & modular. |
| **Offline / No-Admin Reliability** | **9 / 10** | Works with **WSL 2 OFF, Hyper-V OFF, Internet OFF, and Admin OFF** (optional one-time Admin `.ps1` hardens NTFS/Firewall further). |
| **Kernel Threat Boundary (Tier 1)** | **6 / 10** | Honest limit: shared host kernel cannot stop malicious `.sys` drivers or kernel exploits — Tier 2 VM (`.wsb` / QEMU-WHPX) remains mandatory there. |
| **Over-Engineering Risk (if copied blindly)** | **High if undisciplined** | If scope creeps into replicas, custom DNS, L7 Ingress, or CRDs, it becomes slow and unmaintainable. Strict *non-goals* above prevent this. |

### 5 Anti-Patterns to Watch Out For
1. **The "Mini-K8s Trap":** Adding background controllers/sidecars per container until RAM climbs past 500 MB. *Guard:* Keep **one** shared Peer Proxy + Reconciler inside the engine process.
2. **YAML Fatigue:** Forcing desktop users to write specs by hand. *Guard:* GUI writes `stack.json`; CLI/files are strictly optional for power users and Git versioning.
3. **Fake Isolation Badges:** Showing "isolated" when NTFS `/deny` or Firewall isn't actually applied. *Guard:* Keep the honest `INV-01`–`INV-10` status badges (**PASS / GAP / ACTION NEEDED**), and move enforcement toward **AppContainer + Peer Proxy** which work cleanly per-process.
4. **Secret Sprawl:** Copying secrets into container `meta.json`, `.env`, or crash logs. *Guard:* Only store **secret IDs** in `stack.json`/`meta.json`; keep encrypted values exclusively in **DPAPI / OS Keyring** and scrub secret values from logs.
5. **Always-On Services on Laptops:** Leaving helper containers running on battery/low RAM. *Guard:* Default helper containers to `wake-on-peer` + `idle_sleep_min: 15`.

### Bottom-Line Recommendation
**Build it — starting with Phase B (DPAPI Secrets Vault) and Phase C (in-process Peer Proxy + AppContainer wiring), then Phase A (`stack.json` one-click stacks).**

Those three pieces close the two real gaps from the Claude Code containment investigation (`INV-04` read exposure & `INV-07` loopback reachability), remove plaintext API keys completely, and give you the **exact isolation superpowers people love about Kubernetes** — tailored 100% for a **fast, lightweight, GUI-first desktop engine**.
