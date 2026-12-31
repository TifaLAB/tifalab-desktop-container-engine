# Documentation Index

All documentation in this directory is prepared for public distribution, verified free of private paths and credentials, and organized by task.

---

## Getting Started

| Document | Formats | Description |
| --- | --- | --- |
| [Current Status (`v_1.0_007`)](LATEST_STATUS.md) | Markdown, PNG screenshots | Implementation status, Container Mesh Map walkthrough, and verification results for `v1.0.7` |
| [System Overview](NON_TECHNICAL_GUIDE.md) | Markdown, [DOCX](TifaLAB_Non_Technical_Guide.docx) | High-level overview of isolation tiers, quarantine zones, and runtime protections |
| [Glossary](GLOSSARY.md) | Markdown | Definitions of terms used across specifications and tooling |
| [Repository File Reference](EVERY_FILE_EXPLAINED.md) | Markdown, [DOCX](TifaLAB_Every_File_Explained.docx) | Per-file responsibility guide for the public repository |

---

## Docker Comparisons

| Document | Formats | Description |
| --- | --- | --- |
| [Docker vs. TifaLAB Comparison](DOCKER_VS_TIFALAB_COMPARISON.md) | Markdown | 26-dimension comparison, verified implementation matrix, and weighted scores |
| [Windows Backends Comparison](TIFALAB_VS_DOCKER_BACKENDS.md) | Markdown, [DOCX](TifaLAB_vs_Docker_Backends.docx) | Placement relative to WSL 2, Hyper-V, Windows Containers (HCS), and non-virtualized hosts |
| [Engineering Comparison Guide (Steps 1–4)](Steps_Guide.md) | Markdown | Spec clauses, safety and performance impact, daemon trade-offs, and cross-platform design |
| [GUI, Security, and Performance (Step 5)](Step_5_GUI_Security_Performance.md) | Markdown | Three-way trade-off scorecard comparing Docker Desktop, Tier 1, and Tier 2 |

---

## Architecture and Security

| Document | Formats | Description |
| --- | --- | --- |
| [Namespace Isolation Guide](NAMESPACES_GUIDE.md) | Markdown, [DOCX](TifaLAB_Namespaces_Guide.docx) | Hash-ID namespaces, separate Vaults and databases, NTFS `/deny` plans, and one-way file bridges |
| [Building and Downloading Images](ON_THE_FLY_IMAGES.md) | Markdown | Creating Ed25519-signed images from local folders, installers, or HTTPS archives |
| [Host–Container Bridges](SAFE_HOST_CONTAINER_BRIDGE.md) | Markdown | Permission-gated bridges for files, clipboard paste, MCP Mesh calls, and hardware requests |
| [Specification and Blueprint](SPEC_AND_BLUEPRINT.md) | Markdown | Package schemas, Tier 1A / 1B / 2 design, directory layout, `L0`–`L3` gates, and `U01`–`U10` checks |
| [Desktop Orchestration Plan](DESKTOP_ORCHESTRATION_PLAN.md) | Markdown, [DOCX](TifaLAB_Desktop_Orchestration_Plan.docx) | Adapting Kubernetes control-plane concepts for a single desktop host |
| [Technical Q&A and Implementation Notes](TECH_QA_AND_LESSONS.md) | Markdown | Engineering findings from live testing (Notepad++ `Low-IL`, `HypervisorPresent`, stub launchers, `CPUID`, GPLv3) |
| [Security Policy](../SECURITY.md) | Markdown | Threat boundaries (Tier 1 vs. Tier 2) and vulnerability reporting |
| [License Notice](../LICENSE-NOTICE.md) | Markdown | `PolyForm-Noncommercial-1.0.0` summary and optional external `Sandboxie-Plus` (GPLv3) boundary |
| [Commercial / Enterprise License](../LICENSE-COMMERCIAL.md) | Markdown | Terms for commercial, business, or enterprise deployment contracts |

---

## Screenshots and Diagrams

### Screenshots (`docs/images/`)
- [Container Mesh Map — Trusted Ecosystem (`v_1.0_007`)](images/mesh_map_ecosystem.png)
- [Container Mesh Map — Default Desktop Apps (`v_1.0_007`)](images/mesh_map_default_apps.png)

### Architecture Diagrams (`diagrams/`)
Each diagram includes editable `.drawio` XML and a rendered `.drawio.svg` preview:
- [Windows Backends Comparison](../diagrams/tifalab_vs_docker_backends.drawio.svg) ([source](../diagrams/tifalab_vs_docker_backends.drawio))
- [Universal Desktop Isolation Architecture](../diagrams/universal_desktop_isolation_architecture.drawio.svg) ([source](../diagrams/universal_desktop_isolation_architecture.drawio))
- [Namespace Isolation Architecture](../diagrams/namespace_isolation_architecture.drawio.svg) ([source](../diagrams/namespace_isolation_architecture.drawio))
- [Hardware Broker Coalescer Flow](../diagrams/hw_broker_coalescer_flow.drawio.svg) ([source](../diagrams/hw_broker_coalescer_flow.drawio))
- [Step 1 — Docker Specs vs. TifaLAB](../diagrams/steps_guide_docker_vs_tifalab_specs.drawio.svg) ([source](../diagrams/steps_guide_docker_vs_tifalab_specs.drawio))
- [Step 2 — Safety and Performance Impact](../diagrams/steps_guide_step2_safety_performance.drawio.svg) ([source](../diagrams/steps_guide_step2_safety_performance.drawio))
- [Step 3 — Daemon vs. Daemonless vs. Micro-Agent](../diagrams/steps_guide_step3_daemon_tradeoffs.drawio.svg) ([source](../diagrams/steps_guide_step3_daemon_tradeoffs.drawio))
- [Step 4 — Cross-Platform Architecture](../diagrams/steps_guide_step4_cross_platform.drawio.svg) ([source](../diagrams/steps_guide_step4_cross_platform.drawio))
- [Server Kubernetes vs. Desktop Orchestrator](../diagrams/desktop_orchestrator_vs_k8s.drawio.svg) ([source](../diagrams/desktop_orchestrator_vs_k8s.drawio))
