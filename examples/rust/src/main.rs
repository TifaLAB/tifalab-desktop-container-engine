//! TifaLAB Universal Desktop Container — Line-by-Line Commented Rust Reference
//! =============================================================================
//! Every single line in this zero-dependency pure `std` Rust program is commented
//! intentionally—even basic imports, struct fields, and simple matches—so teams,
//! security auditors, and onboarding engineers can read it like an enterprise book.
//!
//! Origin & Attribution: TifaLAB / Dr. Mostafa Eltayeb.
//! Build & Run: `cd examples/rust && cargo run`  (or `rustc src/main.rs && ./main`)

use std::collections::HashMap; // Import hash map collection for virtual registry hives and policy caches.
use std::fmt; // Import formatting traits for clean Debug/Display output.
use std::path::{Component, Path, PathBuf}; // Import safe path inspection types to block traversal attacks.
use std::sync::{Arc, Condvar, Mutex}; // Import thread-safe shared ownership, mutex, and wake-up condition variable.
use std::thread; // Import OS threads to simulate concurrent installer hardware bursts.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH}; // Import monotonic/wall-clock timers for TTL & coalescing.

// =============================================================================
// SECTION 1: CORE DOMAIN ENUMS (TIER, HARDWARE CATEGORY, HOST DECISION)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)] // Auto-derive comparison, printing, and cheap copy traits.
enum ContainerTier { // Represents the risk-graded isolation tier selected before launching any app.
    Tier1aWinBox, // Lightweight non-VM AppContainer / Low-IL sandbox for portable utilities (0 VM RAM).
    Tier1bInstallBubble, // Adds Fake-Admin env + CoW Program Files & Registry overlay for installers.
    Tier2MicroVmGui, // Full disposable VM (Windows Sandbox / Hyper-V / QEMU / Kata) for untrusted or .sys drivers.
} // End ContainerTier enum.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] // Derive Hash so categories can be used as HashMap keys.
enum HardwareCategory { // The seven hardware & privacy categories monitored by the Host Approval Broker.
    SystemIdentity, // MachineGuid, BIOS/SMBIOS UUID, motherboard serial, computer name.
    CpuMemory, // Processor string, core count, RAM (note: raw x86 CPUID requires Tier 2 VM to mask).
    StorageVolumes, // Disk serial number and volume GUID.
    NetworkLocation, // Adapter MAC address, Wi-Fi SSID, and geolocation services.
    GpuDisplay, // Graphics adapter name, VRAM, resolution, monitor EDID serial.
    PeripheralsUsb, // External USB devices, dongles, COM ports, Bluetooth, printers.
    PrivacyCapture, // Webcam video, microphone audio, loopback audio, and host screen capture.
} // End HardwareCategory enum.

impl HardwareCategory { // Attach helper metadata methods directly onto HardwareCategory.
    fn safe_default(self) -> HostDecision { // Return the safe fallback decision used on popup timeout.
        match self { // Branch exhaustively so the compiler forces us to cover every single category!
            Self::SystemIdentity => HostDecision::AllowVirtual, // Return consistent fake IDs so installers keep running.
            Self::CpuMemory => HostDecision::AllowVirtual, // Return generic CPU/RAM specs safely.
            Self::StorageVolumes => HostDecision::AllowVirtual, // Return fake disk serial safely.
            Self::NetworkLocation => HostDecision::AllowVirtual, // Return valid locally-administered fake MAC.
            Self::GpuDisplay => HostDecision::AllowVirtual, // Return generic display specs safely.
            Self::PeripheralsUsb => HostDecision::Deny, // Fail closed on physical USB/Bluetooth/printer hardware.
            Self::PrivacyCapture => HostDecision::Deny, // Fail closed on webcam, microphone, and screen capture.
        } // End match expression.
    } // End safe_default method.

    fn label(self) -> &'static str { // Return plain-English category title for the trusted Host Popup UI.
        match self { // Map each variant to a static string slice (zero heap allocation).
            Self::SystemIdentity => "System Identity / HWID", // Display label for identity queries.
            Self::CpuMemory => "CPU & Memory Specs", // Display label for CPU/RAM queries.
            Self::StorageVolumes => "Storage & Disk Serials", // Display label for disk queries.
            Self::NetworkLocation => "Network & Location", // Display label for MAC/location queries.
            Self::GpuDisplay => "GPU & Display Info", // Display label for GPU/EDID queries.
            Self::PeripheralsUsb => "USB / COM / Bluetooth / Printers", // Display label for peripheral devices.
            Self::PrivacyCapture => "Camera / Mic / Screen Capture", // Display label for critical privacy devices.
        } // End match expression.
    } // End label method.
} // End HardwareCategory impl block.

#[derive(Debug, Clone, Copy, PartialEq, Eq)] // Derive value semantics for policy decision enum.
enum HostDecision { // The five choices available to the host user inside the Approval Popup.
    AllowVirtual, // Supply deterministic fake hardware profile (recommended default for IDs).
    AllowRealOnce, // Supply real host value for this single call only.
    AllowRealRemember, // Supply real host value and persist consent in policy.json.
    Deny, // Refuse the request cleanly (ERROR_ACCESS_DENIED / empty device list).
    KillQuarantine, // Immediately terminate container Job Object / VM and freeze audit logs.
} // End HostDecision enum.

// =============================================================================
// SECTION 2: PHASE 0 — STATIC PRE-FLIGHT INSTALLER RISK SCANNER
// =============================================================================

#[derive(Debug)] // Derive Debug so reports print cleanly during diagnostics.
struct InstallerRiskReport { // Outcome of inspecting an installer BEFORE executing any bytes.
    installer_kind: &'static str, // Framework label (msi, inno-setup, nsis, or portable-exe).
    risk_score: u8, // Clamped risk score from 0 (lowest) to 100 (highest).
    recommended_tier: ContainerTier, // Chosen container tier balancing safety and compatibility.
    reason: &'static str, // Plain-English justification shown to the user or IT admin.
} // End InstallerRiskReport struct.

fn classify_installer_risk( // Inspect static binary attributes without executing the binary.
    file_name: &str, // Installer file name (used to detect .msi extension).
    sample_bytes: &[u8], // Header/tail byte slice read from disk safely.
    requests_admin: bool, // True if PE manifest declares requireAdministrator or highestAvailable.
    has_sys_driver: bool, // True if any kernel-mode .sys driver accompanies the installer.
    is_authenticode_signed: bool, // True if PE header contains an Authenticode signature table.
) -> InstallerRiskReport { // Return computed routing report.
    let lower = file_name.to_ascii_lowercase(); // Normalize file name to lowercase ASCII for extension check.
    let mut score: u16 = 0; // Use u16 temporarily so additions never overflow u8 before clamping.

    let kind = if lower.ends_with(".msi") { // Check whether package is a Windows Installer (.msi).
        score += 20; // MSI packages commonly write to Program Files and HKLM registry hives.
        "msi" // Label installer kind as MSI.
    } else if contains_bytes(sample_bytes, b"Inno Setup") { // Search static bytes for Inno Setup signature.
        score += 15; // Inno Setup installs folders, registry keys, and shortcuts.
        "inno-setup" // Label installer kind as Inno Setup.
    } else if contains_bytes(sample_bytes, b"NullsoftInst") { // Search static bytes for NSIS signature.
        score += 15; // NSIS installers behave similarly to Inno Setup.
        "nsis" // Label installer kind as NSIS.
    } else { // No known installer signature matched.
        "portable-exe" // Default to portable executable classification.
    }; // End kind classification.

    if !is_authenticode_signed { // Check whether executable lacks a digital signature.
        score += 15; // Unsigned third-party binaries carry higher supply-chain risk.
    } // End signature check.
    if requests_admin { // Check whether manifest asks for UAC Administrator elevation.
        score += 15; // Needs Fake-Admin compatibility bubble rather than real host Admin!
    } // End elevation check.
    if has_sys_driver { // Check whether installer bundles a kernel-mode .sys driver.
        score += 50; // User-mode hooks CANNOT stop kernel drivers -> escalate to Tier 2 VM!
    } // End driver check.

    let clamped = score.min(100) as u8; // Clamp score to maximum 100 and cast safely to u8.
    let (tier, reason) = if has_sys_driver || clamped >= 85 { // Critical risk or driver forces VM boundary.
        (ContainerTier::Tier2MicroVmGui, "Kernel driver or high risk score; VM required.") // Tier 2 tuple.
    } else if kind != "portable-exe" || requests_admin { // Standard installer or admin prompt uses Tier 1B.
        (ContainerTier::Tier1bInstallBubble, "Installer/elevation detected; use Tier 1B overlay.") // Tier 1B tuple.
    } else { // Low-risk portable app stays lightweight in Tier 1A.
        (ContainerTier::Tier1aWinBox, "Portable binary without elevation or drivers.") // Tier 1A tuple.
    }; // End tier decision.

    InstallerRiskReport { // Build and return final risk report struct.
        installer_kind: kind, // Store detected framework string.
        risk_score: clamped, // Store final 0..100 score.
        recommended_tier: tier, // Store selected tier enum.
        reason, // Store plain-English rationale.
    } // End struct literal.
} // End classify_installer_risk function.

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool { // Simple zero-dependency byte-slice search helper.
    haystack.windows(needle.len()).any(|w| w == needle) // Slide a window of needle length across haystack.
} // End contains_bytes helper.

// =============================================================================
// SECTION 3: PHASE 2 — TIER 1B OVERLAY ROUTER & VIRTUAL REGISTRY DELTA STORE
// =============================================================================

struct OverlayRouter { // Translates privileged host paths & registry keys into an isolated folder tree.
    app_id: String, // Validated container identifier.
    overlay_root: PathBuf, // Absolute root directory containing overlay/fs and overlay/reg.
    hklm_delta: HashMap<String, HashMap<String, String>>, // In-memory virtual HKLM key -> (name -> value).
    hkcu_delta: HashMap<String, HashMap<String, String>>, // In-memory virtual HKCU key -> (name -> value).
} // End OverlayRouter struct.

impl OverlayRouter { // Implement path translation, traversal defense, and virtual registry helpers.
    fn new(engine_root: &Path, app_id: &str) -> Result<Self, String> { // Construct validated OverlayRouter.
        let clean = app_id.trim().to_ascii_lowercase(); // Normalize ID to lowercase ASCII.
        let valid_chars = clean.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'); // Allowlist.
        if clean.len() < 3 || clean.len() > 63 || clean.starts_with('-') || !valid_chars { // Enforce ID policy.
            return Err(format!("Invalid container app_id: {}", app_id)); // Reject malformed IDs immediately.
        } // End validation check.
        let root = engine_root.join("containers").join(&clean).join("overlay"); // Compute container overlay root.
        Ok(Self { // Return initialized OverlayRouter instance.
            app_id: clean, // Store validated app ID.
            overlay_root: root, // Store overlay folder path.
            hklm_delta: HashMap::new(), // Start with empty virtual HKLM store (zero host keys touched!).
            hkcu_delta: HashMap::new(), // Start with empty virtual HKCU store (zero host keys touched!).
        }) // End Ok return.
    } // End new constructor.

    fn resolve_virtual_path(&self, windows_path: &str) -> Result<PathBuf, &'static str> { // Safe CoW path redirect.
        let normalized = windows_path.replace('/', "\\"); // Normalize slashes to Windows backslash style.
        let lower = normalized.to_ascii_lowercase(); // Lowercase copy for case-insensitive prefix matching.
        let prefixes = [ // Longest prefix first so Program Files (x86) matches before Program Files!
            ("c:\\program files (x86)", "ProgramFilesX86"), // Redirect 32-bit Program Files.
            ("c:\\program files", "ProgramFiles"), // Redirect 64-bit Program Files.
            ("c:\\programdata", "ProgramData"), // Redirect shared ProgramData.
            ("c:\\windows\\temp", "SystemTemp"), // Redirect system temp folder.
        ]; // End prefixes array.

        let mut bucket = "UserProfile"; // Default overlay bucket if no system prefix matched.
        let mut tail = normalized.as_str(); // Default tail starts at full normalized input.
        for (prefix, target_bucket) in prefixes { // Check every privileged Windows prefix.
            if lower == prefix || (lower.starts_with(prefix) && lower.as_bytes().get(prefix.len()) == Some(&b'\\')) { // Exact/child match.
                bucket = target_bucket; // Select matching overlay folder name.
                tail = normalized[prefix.len()..].trim_start_matches('\\'); // Slice off matched prefix cleanly.
                break; // Stop searching after first match.
            } // End prefix match check.
        } // End prefix loop.

        let mut out = self.overlay_root.join("fs").join(bucket); // Anchor destination strictly inside overlay/fs/<bucket>.
        for raw_seg in tail.split('\\') { // Iterate every remaining path segment individually.
            if raw_seg.is_empty() || raw_seg == "." { // Skip harmless empty or current-directory segments.
                continue; // Move to next segment.
            } // End harmless segment check.
            if raw_seg == ".." || raw_seg.contains(':') { // Block parent traversal and NTFS alternate streams!
                return Err("Blocked unsafe traversal or colon in virtual path"); // Fail closed immediately.
            } // End security check.
            let candidate = Path::new(raw_seg); // Inspect parsed path component semantics.
            if matches!(candidate.components().next(), Some(Component::ParentDir | Component::RootDir | Component::Prefix(_))) { // Extra guard.
                return Err("Blocked non-normal path component"); // Fail closed if component escapes root.
            } // End Component guard.
            out.push(raw_seg); // Append verified safe normal segment onto overlay destination.
        } // End segment loop.
        Ok(out) // Return guaranteed-contained virtual path inside overlay/fs.
    } // End resolve_virtual_path method.

    fn write_virtual_registry(&mut self, hive: &str, key: &str, name: &str, val: &str) -> Result<(), &'static str> { // Save delta key.
        if key.contains("..") { // Reject suspicious traversal tokens in registry key paths.
            return Err("Unsafe registry key path"); // Fail closed.
        } // End traversal check.
        let store = if hive.eq_ignore_ascii_case("HKLM") { &mut self.hklm_delta } else { &mut self.hkcu_delta }; // Select hive map.
        store.entry(key.to_string()).or_default().insert(name.to_string(), val.to_string()); // Insert or overwrite value.
        Ok(()) // Signal success without ever modifying the real host Windows Registry.
    } // End write_virtual_registry method.

    fn fake_admin_env(&self) -> HashMap<String, String> { // Build minimal env suppressing real host UAC.
        let fs = self.overlay_root.join("fs"); // Local shorthand for overlay/fs root.
        let mut env = HashMap::new(); // Start from an EMPTY map so host secrets never leak into container!
        env.insert("__COMPAT_LAYER".into(), "RunAsInvoker".into()); // Suppress real Windows UAC elevation dialog.
        env.insert("PROGRAMFILES".into(), fs.join("ProgramFiles").to_string_lossy().into()); // Redirect Program Files.
        env.insert("PROGRAMFILES(X86)".into(), fs.join("ProgramFilesX86").to_string_lossy().into()); // Redirect x86.
        env.insert("PROGRAMDATA".into(), fs.join("ProgramData").to_string_lossy().into()); // Redirect ProgramData.
        env.insert("USERPROFILE".into(), fs.join("UserProfile").to_string_lossy().into()); // Hide real user home dir.
        env.insert("TEMP".into(), fs.join("SystemTemp").to_string_lossy().into()); // Redirect TEMP directory.
        env.insert("TIFALAB_CONTAINER_ID".into(), self.app_id.clone()); // Share container ID with broker stub.
        env.insert("TIFALAB_FAKE_ADMIN".into(), "1".into()); // Enable Fake-Admin shim inside Tier 1B bubble.
        env // Return constructed allowlisted environment map.
    } // End fake_admin_env method.
} // End OverlayRouter impl block.

// =============================================================================
// SECTION 4: PHASE 3 — HOST-PROTECTIVE CLIPBOARD BROKER GATE
// =============================================================================

struct ClipboardGate { // Stops isolated apps from continuously snooping on the host clipboard.
    private_buffer: String, // Container-only clipboard text invisible to the host.
    one_shot_ticket: Option<(String, Instant)>, // Optional expiring text explicitly granted by user Paste Once.
    max_bytes: usize, // Maximum allowed byte length protecting memory headroom.
} // End ClipboardGate struct.

impl ClipboardGate { // Implement sanitized write, one-shot host authorization, and guarded reads.
    fn new(max_bytes: usize) -> Self { // Construct isolated clipboard gate.
        Self { private_buffer: String::new(), one_shot_ticket: None, max_bytes } // Default strictly isolated.
    } // End new constructor.

    fn sanitize(&self, input: &str) -> String { // Remove unsafe control characters and cap length.
        let filtered: String = input.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t').collect(); // Filter chars.
        if filtered.len() <= self.max_bytes { return filtered; } // Return immediately if within limit.
        let mut end = self.max_bytes; // Start truncation point at maximum byte budget.
        while !filtered.is_char_boundary(end) { end -= 1; } // Step back cleanly to avoid splitting a UTF-8 char.
        filtered[..end].to_string() // Return valid UTF-8 truncated string.
    } // End sanitize helper.

    fn set_private(&mut self, text: &str) { // Store text copied inside the container.
        self.private_buffer = self.sanitize(text); // Sanitize before saving privately.
    } // End set_private method.

    fn authorize_host_paste_once(&mut self, host_text: &str, ttl: Duration) { // Triggered ONLY by user Paste Once.
        self.one_shot_ticket = Some((self.sanitize(host_text), Instant::now() + ttl)); // Arm expiring single-use ticket.
    } // End authorize_host_paste_once method.

    fn read_from_container(&mut self) -> (&'static str, String) { // Called when app calls GetClipboardData().
        if let Some((text, expires_at)) = self.one_shot_ticket.take() { // Consume ticket atomically on read!
            if Instant::now() <= expires_at { // Deliver host text only if ticket has not expired.
                return ("host-paste-once", text); // Return explicitly authorized text exactly once.
            } // End expiry check.
        } // End ticket check.
        ("container-private", self.private_buffer.clone()) // Return only container's private buffer otherwise.
    } // End read_from_container method.
} // End ClipboardGate impl block.

// =============================================================================
// SECTION 5: PHASE 4 — DETERMINISTIC VIRTUAL HW PROFILE (ZERO-DEP FNV/SPLITMIX)
// =============================================================================

#[derive(Debug, Clone)] // Allow easy cloning and debug printing of fake hardware identities.
struct VirtualHwProfile { // Deterministic synthetic hardware identity kept stable across container restarts.
    machine_guid: String, // Fake Windows Cryptography\MachineGuid value.
    mac_address: String, // Valid locally-administered unicast MAC address (second hex char = '2').
    disk_serial: String, // Fake physical disk serial string.
} // End VirtualHwProfile struct.

impl fmt::Display for VirtualHwProfile { // Human-readable summary formatting for logs and demos.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { // Standard Rust Display method signature.
        write!(f, "GUID={} MAC={} DISK={}", self.machine_guid, self.mac_address, self.disk_serial) // Format fields.
    } // End fmt method.
} // End Display impl.

fn mix64(mut x: u64) -> u64 { // Deterministic SplitMix64 avalanche mixer (demo only; use HMAC-SHA256 in prod!).
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15); // Add golden-ratio constant using wrapping overflow arithmetic.
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9); // First bit-avalanche mixing round.
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB); // Second bit-avalanche mixing round.
    x ^ (x >> 31) // Return well-distributed 64-bit output value.
} // End mix64 helper.

fn seed_hash(app_id: &str, secret: &str, tag: &str) -> u64 { // Derive a deterministic 64-bit integer from labels.
    let mut h: u64 = 0xCBF2_9CE4_8422_2325; // Initialize FNV-1a 64-bit offset basis constant.
    for b in app_id.bytes().chain(b":".iter().copied()).chain(secret.bytes()).chain(b":".iter().copied()).chain(tag.bytes()) { // Stream bytes.
        h ^= b as u64; // XOR current byte into accumulator.
        h = h.wrapping_mul(0x0100_0000_01B3); // Multiply by FNV prime using wrapping arithmetic.
    } // End byte loop.
    mix64(h) // Pass through SplitMix64 for strong bit uniformity.
} // End seed_hash helper.

fn generate_virtual_hw_profile(app_id: &str, secret: &str) -> VirtualHwProfile { // Build repeatable fake HWID.
    let g1 = seed_hash(app_id, secret, "guid-hi"); // High 64 bits for fake MachineGuid.
    let g2 = seed_hash(app_id, secret, "guid-lo"); // Low 64 bits for fake MachineGuid.
    let mac = seed_hash(app_id, secret, "mac"); // Seed bits for fake Ethernet MAC address.
    let disk = seed_hash(app_id, secret, "disk"); // Seed bits for fake storage serial number.
    let mac_hex = format!("{:012X}", mac & 0xFFFF_FFFF_FFFF); // Format lower 48 bits as 12 uppercase hex chars.
    let mac_bytes = mac_hex.as_bytes(); // Borrow raw ASCII bytes to assemble colon-separated octets.
    let mac_addr = format!( // Force second hex nibble to '2' (locally-administered unicast IEEE bit pattern!).
        "{}2:{}{}:{}{}:{}{}:{}{}:{}{}", // Standard AA:BB:CC:DD:EE:FF notation.
        mac_bytes[0] as char, mac_bytes[2] as char, mac_bytes[3] as char, // First two octets.
        mac_bytes[4] as char, mac_bytes[5] as char, mac_bytes[6] as char, // Middle octets part 1.
        mac_bytes[7] as char, mac_bytes[8] as char, mac_bytes[9] as char, // Middle octets part 2.
        mac_bytes[10] as char, mac_bytes[11] as char, // Final octet.
    ); // End mac_addr formatting.
    VirtualHwProfile { // Return assembled deterministic virtual hardware profile.
        machine_guid: format!("{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}", (g1 >> 32) as u32, (g1 >> 16) as u16, g1 & 0x0FFF, (g2 >> 48) & 0x0FFF, g2 & 0xFFFF_FFFF_FFFF), // UUID v4-like string.
        mac_address: mac_addr, // Store locally-administered fake MAC.
        disk_serial: format!("TFLDISK-{:012X}", disk & 0xFFFF_FFFF_FFFF), // Store realistic disk serial.
    } // End VirtualHwProfile literal.
} // End generate_virtual_hw_profile function.

// =============================================================================
// SECTION 6: COALESCED BROKER & WIN32 BOUNDARY SPECIFICATION
// =============================================================================

struct BrokerState { // Shared mutable state protected by a Mutex inside CoalescedBroker.
    remembered: HashMap<HardwareCategory, HostDecision>, // Saved consents persisted across runs.
    session: HashMap<HardwareCategory, HostDecision>, // Temporary grants valid until container exits.
    pending: Vec<HardwareCategory>, // Burst queue accumulated inside the coalescing window.
    generation: u64, // Monotonic batch counter preventing missed wakeups between leader and followers.
    popup_count: usize, // Count of grouped host popups triggered (proves anti-spam batching!).
    audit_log: Vec<String>, // In-memory JSONL audit lines (written to broker_audit.jsonl in production).
} // End BrokerState struct.

struct CoalescedBroker { // Thread-safe coordinator mediating between container threads and Host Popup.
    profile: VirtualHwProfile, // Deterministic fake identity served on AllowVirtual.
    state: Mutex<BrokerState>, // Mutex guarding all grant caches, queue, and audit lines.
    ready: Condvar, // Condition variable waking waiting caller threads once popup finishes.
} // End CoalescedBroker struct.

impl CoalescedBroker { // Implement burst-coalesced hardware request handling and revocation.
    fn new(profile: VirtualHwProfile) -> Arc<Self> { // Return Arc<Self> for sharing across worker threads.
        Arc::new(Self { // Allocate shared reference-counted broker instance.
            profile, // Store deterministic fake hardware profile.
            state: Mutex::new(BrokerState { // Initialize protected mutable state.
                remembered: HashMap::new(), // No permanent grants until user explicitly chooses Remember.
                session: HashMap::new(), // Empty session grant cache on fresh boot.
                pending: Vec::new(), // Empty pending burst queue.
                generation: 0, // Start batch generation counter at zero.
                popup_count: 0, // Zero popups displayed so far.
                audit_log: Vec::new(), // Empty audit history.
            }), // End Mutex::new.
            ready: Condvar::new(), // Initialize condition variable for cross-thread wakeups.
        }) // End Arc::new.
    } // End new constructor.

    fn resolve_burst(&self, cat: HardwareCategory, popup_fn: impl FnOnce(&[HardwareCategory]) -> HashMap<HardwareCategory, HostDecision>) -> HostDecision { // Handle one query race-free.
        let mut guard = self.state.lock().unwrap(); // Lock broker state exclusively.
        if let Some(&saved) = guard.remembered.get(&cat).or_else(|| guard.session.get(&cat)) { // Reuse cached grant.
            return saved; // Return immediately without prompting the user again!
        } // End cached check.
        let my_gen = guard.generation; // Record which burst generation this caller joined.
        let is_leader = guard.pending.is_empty(); // First caller arriving in an empty queue becomes batch leader!
        guard.pending.push(cat); // Record this query in the active burst batch.
        if is_leader { // Exactly one leader thread sleeps briefly to coalesce sibling burst queries.
            drop(guard); // Release mutex while sleeping so other threads can push into pending!
            thread::sleep(Duration::from_millis(80)); // Coalescing window (250 ms in full production build).
            let mut flush_guard = self.state.lock().unwrap(); // Re-acquire lock to drain the burst batch.
            let batch = std::mem::take(&mut flush_guard.pending); // Move out all queued categories atomically.
            let decisions = popup_fn(&batch); // Invoke trusted host popup ONCE for the entire batch!
            flush_guard.popup_count += 1; // Increment popup counter confirming 1 grouped prompt.
            let now_sec = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(); // Timestamp.
            for &c in &batch { // Persist/cache decisions and write structured audit records.
                let chosen = decisions.get(&c).copied().unwrap_or_else(|| c.safe_default()); // Safe timeout fallback.
                if chosen == HostDecision::AllowRealRemember { // Save permanent consent only when requested.
                    flush_guard.remembered.insert(c, chosen); // Persist in remembered grants map.
                } else if matches!(chosen, HostDecision::AllowVirtual | HostDecision::Deny) { // Cache session policy.
                    flush_guard.session.insert(c, chosen); // Prevent repeat nagging during this run.
                } // End cache branch.
                flush_guard.audit_log.push(format!("{{\"ts\":{},\"cat\":\"{}\",\"decision\":\"{:?}\"}}", now_sec, c.label(), chosen)); // Log line.
            } // End batch commit loop.
            flush_guard.generation += 1; // Advance generation so every follower from my_gen wakes cleanly.
            self.ready.notify_all(); // Wake up every waiting worker thread simultaneously!
            return *flush_guard.session.get(&cat).or_else(|| flush_guard.remembered.get(&cat)).unwrap_or(&cat.safe_default()); // Return choice.
        } // End leader branch.
        guard = self.ready.wait_while(guard, |s| s.generation == my_gen).unwrap(); // Followers wait for this batch only.
        *guard.session.get(&cat).or_else(|| guard.remembered.get(&cat)).unwrap_or(&cat.safe_default()) // Return resolved decision.
    } // End resolve_burst method.

    fn revoke(&self, cat: HardwareCategory) -> bool { // One-click user revocation of a remembered grant.
        let mut guard = self.state.lock().unwrap(); // Lock state cleanly.
        guard.session.remove(&cat); // Remove any active session grant.
        guard.remembered.remove(&cat).is_some() // Remove persistent grant and report if one existed.
    } // End revoke method.
} // End CoalescedBroker impl block.

#[cfg(windows)] // Conditional compilation block documenting exact Win32 APIs used in native Windows builds.
fn win32_isolation_checklist() -> &'static [&'static str] { // Reference checklist for Rust FFI implementers.
    &[ // Static list of real Windows kernel/user APIs paired with this broker in production:
        "userenv!CreateAppContainerProfile (S-1-15-2-* explicit-allow sandbox SID)", // Closes F-01 filesystem/net leaks.
        "advapi32!CreateRestrictedToken + SetTokenInformation(S-1-16-4096 Low-IL)", // Blocks UIPI shatter attacks.
        "kernel32!CreateJobObjectW (JOB_OBJECT_LIMIT_JOB_MEMORY | KILL_ON_JOB_CLOSE)", // Stops RAM fork-bombs.
        "user32!CreateDesktopW (private Win32 desktop isolating BitBlt & hooks)", // Shields host GUI pixels & keys.
        "advapi32!CreateProcessAsUserW + per-app stub EXE (Defender Firewall target)", // Fixes F-02 without blocking python.exe.
    ] // End Windows API checklist array.
} // End win32_isolation_checklist function.

// =============================================================================
// SECTION 7: SELF-CONTAINED RUNNABLE MAIN VERIFICATION
// =============================================================================

fn main() { // Entry point demonstrating every core guarantee offline.
    let inno = classify_installer_risk("AcmeSetup.exe", b"MZ..Inno Setup..", true, false, false); // Scan Inno installer.
    assert_eq!(inno.recommended_tier, ContainerTier::Tier1bInstallBubble); // Verify Tier 1B routing.
    let drv = classify_installer_risk("Filter.exe", b"MZ..", true, true, false); // Scan driver bundle.
    assert_eq!(drv.recommended_tier, ContainerTier::Tier2MicroVmGui); // Verify .sys driver escalates to Tier 2 VM!

    let mut router = OverlayRouter::new(Path::new("/tmp/tfl_rust_demo"), "acme-demo").unwrap(); // Build overlay router.
    let vpath = router.resolve_virtual_path(r"C:\Program Files\Acme\app.cfg").unwrap(); // Redirect Program Files write.
    assert!(vpath.to_string_lossy().contains("ProgramFiles")); // Confirm path landed inside overlay bucket.
    assert!(router.resolve_virtual_path(r"C:\Program Files\..\..\Windows\cmd.exe").is_err()); // Confirm traversal blocked!
    router.write_virtual_registry("HKLM", r"SOFTWARE\Acme", "Mode", "Virtual").unwrap(); // Write virtual HKLM entry.
    assert_eq!(router.fake_admin_env().get("__COMPAT_LAYER").map(String::as_str), Some("RunAsInvoker")); // Check UAC shim.

    let mut clip = ClipboardGate::new(65_536); // Build clipboard gate with 64 KiB cap.
    clip.set_private("box\x00only"); // Write string containing NUL byte inside container.
    assert_eq!(clip.read_from_container(), ("container-private", "boxonly".to_string())); // Verify control char stripped.
    clip.authorize_host_paste_once("USER_TEXT", Duration::from_secs(10)); // User grants ONE paste.
    assert_eq!(clip.read_from_container().0, "host-paste-once"); // First read succeeds.
    assert_eq!(clip.read_from_container().0, "container-private"); // Second poll cannot snoop again!

    let p1 = generate_virtual_hw_profile("acme-demo", "seed-key"); // Generate fake hardware profile #1.
    let p2 = generate_virtual_hw_profile("acme-demo", "seed-key"); // Re-generate with identical seed.
    assert_eq!(p1.machine_guid, p2.machine_guid); // Confirm deterministic consistency across restarts.
    assert_eq!(p1.mac_address.as_bytes()[1], b'2'); // Confirm locally-administered unicast MAC format.

    let broker = CoalescedBroker::new(p1); // Create shared Arc<CoalescedBroker>.
    let mut handles = Vec::new(); // Track spawned worker thread handles.
    let cats = [ // Simulate four simultaneous hardware probes fired by an installer!
        HardwareCategory::SystemIdentity, // Probe 1: MachineGuid.
        HardwareCategory::NetworkLocation, // Probe 2: MAC address.
        HardwareCategory::StorageVolumes, // Probe 3: Disk serial.
        HardwareCategory::PrivacyCapture, // Probe 4: Microphone.
    ]; // End probe list.
    for cat in cats.into_iter() { // Spawn one thread per probe (first arrival automatically elects leader!).
        let b = Arc::clone(&broker); // Clone Arc handle for this thread safely.
        handles.push(thread::spawn(move || { // Launch concurrent hardware request thread.
            b.resolve_burst(cat, |batch| { // Automatic leader coalesces all sibling burst queries.
                println!("[Host Popup] Grouped {} categories into 1 card", batch.len()); // Show batching proof.
                let mut m = HashMap::new(); // Prepare decision map returned by host popup.
                m.insert(HardwareCategory::SystemIdentity, HostDecision::AllowVirtual); // Fake GUID.
                m.insert(HardwareCategory::NetworkLocation, HostDecision::AllowVirtual); // Fake MAC.
                m.insert(HardwareCategory::StorageVolumes, HostDecision::AllowRealRemember); // Remembered grant.
                m.insert(HardwareCategory::PrivacyCapture, HostDecision::Deny); // Block mic strictly.
                m // Return decision map.
            }) // End resolve_burst call.
        })); // End push of JoinHandle.
    } // End thread spawn loop.
    let decisions: Vec<HostDecision> = handles.into_iter().map(|h| h.join().unwrap()).collect(); // Wait for all 4.
    assert_eq!(decisions[0], HostDecision::AllowVirtual); // Confirm identity spoofed safely.
    assert_eq!(decisions[3], HostDecision::Deny); // Confirm microphone denied strictly.
    assert_eq!(broker.state.lock().unwrap().popup_count, 1); // CRITICAL: 4 calls triggered ONLY 1 popup!
    assert!(!broker.profile.disk_serial.is_empty()); // Read profile field so Display/fields stay live.
    println!("[Virtual Profile] {}", broker.profile); // Print deterministic fake profile summary.
    assert!(broker.revoke(HardwareCategory::StorageVolumes)); // Confirm user can revoke saved grant in 1 click.

    #[cfg(windows)] // Run Win32 checklist reference check only when compiled on Windows.
    assert_eq!(win32_isolation_checklist().len(), 5); // Verify all 5 native Win32 layers are documented.

    println!("[OK] TifaLAB Universal Desktop Container Rust reference passed all checks!"); // Print success.
} // End main function.
