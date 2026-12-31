# Security Policy and Threat Boundaries

## Reporting a Vulnerability
If you discover a sandbox escape, privilege-escalation path, IPC authentication bypass, or policy-validation flaw in **TifaLAB Desktop Container Engine**, report it privately through your organization's security contact or GitHub Private Vulnerability Reporting prior to public disclosure.

Include:
- Target OS build, architecture (`x64` / `x86` / `arm64`), and virtualization state (`VT-x` / Hyper-V / KVM).
- Active tier (`tier1a-win-box`, `tier1b-install-bubble`, `tier2-microvm-gui`) and backend (`appcontainer-native`, `native-shim`, `sbie`, `windows-sandbox`, `qemu-whpx`).
- Minimal reproducible proof of concept using synthetic canary files only (no personal credentials or live malware).

## Threat Boundaries

No container runtime provides absolute isolation across all threat classes. Select the tier that matches the risk profile of the workload:

| Threat Scenario | Tier 1A / 1B (Shared Host Kernel) | Tier 1B + External `Sandboxie-Plus` (`SbieDrv`) | Tier 2 (MicroVM / Windows Sandbox) |
| --- | --- | --- | --- |
| Accidental file, `Program Files`, or Registry modification | Contained (virtual overlay) | Contained (kernel minifilter) | Contained (disposable guest OS) |
| Unwanted outbound internet or LAN traffic | Contained when per-app stub Firewall rules are applied | Contained (WFP Firewall) | Contained (disabled vNIC) |
| Silent webcam, microphone, or screen capture | Mediated via AppContainer / broker | Blocked (`NoScreenCapture=y`) | Blocked (no device passthrough) |
| Clipboard snooping and global keylogging | Mitigated (isolated desktop and paste gate) | Blocked (`BlockWinHooks=y`) | Contained (pixel-only relay) |
| Malicious zero-day kernel exploit or `.sys` driver | Not sufficient — use Tier 2 | Not sufficient — use Tier 2 | Strongly contained (VM boundary) |
| Raw x86 `CPUID` hardware fingerprinting | Not maskable in user mode | Not maskable in user mode | Maskable at the hypervisor |
| Kernel anti-cheat or physical USB security dongles | Incompatible (requires host driver or passthrough) | Incompatible | Requires explicit passthrough or host mode |

## Verification Requirement
Do not rely on declarative JSON policies alone. Validate builds against the automated canary suites (`T01`–`T12` and `U01`–`U10`) documented in [docs/SPEC_AND_BLUEPRINT.md](docs/SPEC_AND_BLUEPRINT.md).
