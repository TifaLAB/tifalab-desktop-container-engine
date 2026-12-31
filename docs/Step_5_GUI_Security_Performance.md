# GUI, Security, and Performance Comparison (Step 5)

Docker relies on a single VM-backed runtime (strong kernel isolation, higher memory and I/O overhead for desktop GUIs). TifaLAB separates workloads into **Tier 1** (lightweight native isolation for everyday desktop applications) and **Tier 2** (disposable VM isolation for untrusted software). Current status: [LATEST_STATUS.md](LATEST_STATUS.md).

---

## 1. Scorecard: GUI vs. Security vs. Performance (Windows Desktop)

| Dimension | Docker Desktop (WSL 2 / Hyper-V VM) | TifaLAB Tier 1 (Zero-VM Native) | TifaLAB Tier 2 (`.wsb` / QEMU-WHPX) |
| --- | --- | --- | --- |
| **Desktop GUI UX** | **3 / 10** — Built for headless servers. Needs WSLg / X11 / VNC; cannot run native Win32 or macOS apps; no hardware popup or UIPI guard. | **9.5 / 10** — Native Win32 / PyWebView / CLI console, zero lag, guided wizards, 250 ms HW Approval Popup, dedicated Work/Output Vaults. | **6 / 10** — Runs real Windows GUIs cleanly inside a sandboxed desktop window, but disposable (clipboard/mic/cam/net off by default). |
| **Security — App / Data / Control Plane** *(writes, secrets, root socket, HWID, mic/cam)* | **6 / 10** — Root `docker.sock`/pipe takeover risk; easy to accidentally expose host files via `-v C:\Users:/host`; zero HWID/mic/cam prompt UX. | **8.5 / 10** *(9.5 after Admin `.ps1` / AppContainer)* — No root daemon, 256-bit token + CSP, `Low-IL` write block, `0` leaked env keys, CoW registry, Ed25519 verify, 1-way bridge. *(Gap today: cross-NS read/loopback TCP until ACL/FW `.ps1` runs.)* | **9.5 / 10** — Everything hidden from host by default; single RO staging folder; all devices & networking disabled. |
| **Security — Kernel & `.sys` Drivers** *(malware, rootkits, OS zero-days)* | **9.5 / 10** — Separate Linux kernel inside a hypervisor VM. | **4 / 10** — Shares the host Windows kernel (not suitable for untrusted `.sys` drivers or malware). | **9.5 / 10** — Full hypervisor disposable VM; state discarded on close. |
| **Performance** *(RAM, boot, I/O, GPU, battery)* | **4 / 10** — `~1.5–2.2 GB` idle VM RAM, `10–30 s` cold boot, `/mnt/c` I/O `5×–20×` slower, `5–20+ GB` VHDX. *(Fastest only inside Linux `ext4` VHDX.)* | **9.5 / 10** — `0 MB` idle CLI / `~15–60 MB` GUI, **`~168 ms`** startup (`claude.exe`), native NTFS I/O, native GPU, hardlink dedup (`-313 MB/app`). | **5 / 10** — `~1–2 GB+` RAM guest, slower boot (needs `>= 3 GB` free RAM; blocked on constrained `8 GB` hosts when memory is tight). |

---

## 2. Which Approach Is Best for Each Priority?

- **Best for GUI:** **TifaLAB Tier 1** provides native windows, direct GPU/audio access, approval prompts, and visual Vault, network, and peer management.
- **Best for Performance (on Laptops / Windows):** **TifaLAB Tier 1** uses substantially less idle RAM, starts immediately, accesses NTFS directly, and avoids background VM wakeups. *(Exception: Docker WSL 2 wins for pure Linux server stacks inside `ext4`.)*
- **Best for Security:** Depends on the threat class.
  - Protecting against **misbehaving desktop apps, AI agents, secret leaks, registry clutter, root sockets, and HW fingerprinting** → **TifaLAB Tier 1** *(with Admin `.ps1` / AppContainer enabled)*.
  - Protecting against **unknown/malicious binaries, `.sys` kernel drivers, and kernel exploits** → **Tie: TifaLAB Tier 2 (`.wsb`/VM) & Docker VM** (both enforce a real hypervisor wall).

---

## 3. The Core Trade-Off (Why Neither Single Mode Wins Alone)

- **Docker bets on one heavy VM** → strong kernel wall + Linux parity, *sacrificing* **laptop performance and desktop GUI**.
- **TifaLAB splits into two tiers** → **Tier 1** wins **GUI + Performance + App-Level Safety** daily at `~15–60 MB`; **Tier 2** steps in *only when risk demands a VM*, giving you VM-grade kernel safety without paying the VM tax on every app.
