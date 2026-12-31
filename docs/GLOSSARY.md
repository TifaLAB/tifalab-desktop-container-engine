# Glossary

| Term | Definition |
| --- | --- |
| **Container** | Isolated runtime environment sharing the host OS kernel while restricting filesystem, network, and device visibility. |
| **Container Engine** | Host-side control plane that validates, signs, isolates, launches, monitors, audits, and removes containers. |
| **Virtual Machine / MicroVM** | Virtualized guest running a separate OS kernel; required for untrusted malware and `.sys` kernel drivers. |
| **Tier 1A (`win-box`)** | Non-VM isolation combining `AppContainer` or `Low-IL`, a Job Object, a per-app stub launcher, and Firewall policy. |
| **Tier 1B (`install-bubble`)** | Tier 1A extended with `RunAsInvoker` compatibility and Copy-on-Write `Program Files` and Registry overlays. |
| **Tier 2 (`microvm-gui`)** | Disposable virtual machine isolation (Windows Sandbox `.wsb`, Hyper-V, QEMU-WHPX, Kata, or Firecracker). |
| **Copy-on-Write (CoW) Overlay** | Container-local directory (`overlay\fs\`) capturing writes targeted at `Program Files`, `ProgramData`, or `%USERPROFILE%`. |
| **Delta Registry Hive** | Container-local `HKLM_delta.json` and `HKCU_delta.json` files recording registry modifications outside the host Registry. |
| **Fake-Admin (`RunAsInvoker`)** | Environment flag that suppresses UAC elevation prompts and keeps installers running unprivileged inside the overlay. |
| **AppContainer (`S-1-15-2-*`)** | Windows explicit-allow sandbox identity denying unlisted filesystem, network, microphone, and camera access by default. |
| **Low Integrity Level (`Low-IL`, `S-1-16-4096`)** | Windows mandatory integrity label preventing writes to `Medium-IL` host locations and restricting higher-integrity window messages. |
| **UIPI** | User Interface Privilege Isolation blocking `SendMessage`, `PostMessage`, and hooks from lower-integrity processes to higher-integrity windows. |
| **Isolated Desktop (`CreateDesktopW`)** | Separate Win32 desktop preventing host windows from appearing in `BitBlt` captures or receiving global keyboard hooks. |
| **Job Object** | Windows kernel object enforcing aggregate RAM limits (`JOB_OBJECT_LIMIT_JOB_MEMORY`), process caps, and `KILL_ON_JOB_CLOSE`. |
| **Per-App Stub EXE** | Small (`~4.6 KB`) compiled launcher unique to each container so Defender Firewall rules scope to that app rather than shared `python.exe`. |
| **Clipboard Broker Gate** | Keeps container clipboard state isolated and permits host text entry only via an expiring, one-shot sanitized transfer. |
| **Request Coalescer (`250 ms`)** | Batching layer that merges bursts of hardware queries into a single approval prompt. |
| **Deterministic Virtual HW Profile** | Seeded synthetic serials, GUIDs, and MAC addresses that remain consistent across restarts while hiding real host identifiers. |
| **Locally-Administered MAC** | IEEE-valid virtual Ethernet MAC (`x2:..`) avoiding collisions with physical vendor OUIs. |
| **Quarantine Cleanup** | Deleting the temporary download folder inside a `finally:` block immediately after building the signed image. |
| **Ed25519 Signature and SBOM** | Cryptographic integrity signature and per-file SHA-256 inventory verified before image execution. |
| **`cas-vault-v1`** | Content-addressed local object store supporting same-volume atomic writes, deduplication, and prefix ACLs. |
| **MCP Mesh** | Allowlisted, token-scoped tool router for AI agents enforcing SSRF checks and confirmation gates. |
| **Namespace** | Physical trust boundary with dedicated storage, Vault, database, RAM quota, network policy, and audit log. |
| **Hash ID (`ns-...`)** | Permanent identifier assigned to a custom namespace so renaming its display label does not break paths, links, or policies. |
| **Network and Peer Link** | Explicit, port-scoped link (`source -> target`) between two containers in the same namespace; cross-namespace links are denied by default. |
| **Cross-Namespace Barrier** | Boundary shown on the Mesh Map indicating blocked access between separate namespaces. |
| **Mesh Map** | Live graph in the desktop manager displaying namespaces, container states, ports, RAM caps, links, and barriers. |
| **Dedicated Vault** | Container- or namespace-scoped input and output directories replacing broad host drive mounts. |
| **Hardlink Deduplication** | Sharing identical read-only binary blocks on NTFS to avoid duplicate storage across containers (`~313 MB` saved per large AI CLI copy). |
| **Containment Probe (`INV-01`–`INV-10`)** | Automated runtime checks verifying write restrictions, environment allowlisting, process cleanup, and isolation invariants. |
| **Red-Team Canary (`U01`–`U10`)** | Synthetic test probes validating OS-level enforcement rather than declarative configuration alone. |
