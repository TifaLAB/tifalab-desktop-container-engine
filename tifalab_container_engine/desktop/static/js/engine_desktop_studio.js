(function () {
  "use strict";

  const D = window.TifaLabDesktop;
  if (!D) return;
  const { state, el, fmtBytes, shortSha, toast, api, clearAndFill, makeActionBtn, openCustomModal, switchTab, refreshAll } = D;

  function fieldBlock(labelText, ctrlNode, helpText) {
    const wrap = el("div");
    wrap.appendChild(el("label", "field-label", labelText));
    wrap.appendChild(ctrlNode);
    if (helpText) wrap.appendChild(el("div", "help-note", helpText));
    return wrap;
  }

  function makeSelect(options, selected) {
    const s = el("select", "input-ctrl");
    options.forEach((opt) => {
      const o = el("option", "", opt.label);
      o.value = opt.value;
      if (String(opt.value) === String(selected)) o.selected = true;
      s.appendChild(o);
    });
    return s;
  }

  function makeInput(value, placeholder, type) {
    const inp = el("input", "input-ctrl");
    inp.type = type || "text";
    inp.value = value !== undefined && value !== null ? String(value) : "";
    inp.placeholder = placeholder || "";
    return inp;
  }

  function makePathPicker(initialVal, placeholder, endpoint, title) {
    const row = el("div", "path-row");
    const inp = makeInput(initialVal, placeholder, "text");
    const btn = makeActionBtn("Browse", "folder-open", "btn-secondary", async () => {
      try {
        const res = await api(endpoint || "/api/universal/pick-folder", "POST", title ? { title } : {});
        if (!res.cancelled && res.path) {
          inp.value = res.path;
          inp.dispatchEvent(new Event("change"));
        }
      } catch (err) { toast(err.message, "err"); }
    });
    row.appendChild(inp);
    row.appendChild(btn);
    return { row, inp };
  }

  function makeMinMaxCard(title, unit, minBound, maxBound, initMin, initMax, step) {
    const card = el("div", "range-card");
    const head = el("div", "range-card-head");
    head.appendChild(el("span", "", title));
    const read = el("small", "", initMin + " – " + initMax + " " + unit);
    head.appendChild(read);
    card.appendChild(head);

    const grid = el("div", "wiz-grid-2");
    const minInp = makeInput(initMin, "", "number");
    minInp.min = String(minBound);
    minInp.max = String(maxBound);
    minInp.step = String(step || 1);
    const maxInp = makeInput(initMax, "", "number");
    maxInp.min = String(minBound);
    maxInp.max = String(maxBound);
    maxInp.step = String(step || 1);

    const maxSlider = el("input", "range-slider");
    maxSlider.type = "range";
    maxSlider.min = String(minBound);
    maxSlider.max = String(maxBound);
    maxSlider.step = String(step || 1);
    maxSlider.value = String(initMax);

    function sync() {
      let lo = Math.max(minBound, Math.min(maxBound, Number(minInp.value) || minBound));
      let hi = Math.max(lo, Math.min(maxBound, Number(maxInp.value) || lo));
      minInp.value = String(lo);
      maxInp.value = String(hi);
      maxSlider.value = String(hi);
      read.textContent = lo + " – " + hi + " " + unit;
    }
    minInp.addEventListener("change", sync);
    maxInp.addEventListener("change", sync);
    maxSlider.addEventListener("input", () => {
      maxInp.value = maxSlider.value;
      sync();
    });

    const minWrap = el("div");
    minWrap.appendChild(el("div", "cell-sub", "Min (" + unit + ")"));
    minWrap.appendChild(minInp);
    const maxWrap = el("div");
    maxWrap.appendChild(el("div", "cell-sub", "Max (" + unit + ")"));
    maxWrap.appendChild(maxInp);
    grid.appendChild(minWrap);
    grid.appendChild(maxWrap);
    card.appendChild(grid);
    card.appendChild(maxSlider);
    return {
      card,
      getMin: () => Number(minInp.value),
      getMax: () => Number(maxInp.value),
    };
  }

  function getCachedNamespaces() {
    const uNs = state.lastUniversal && state.lastUniversal.namespaces;
    if (uNs && uNs.length) return uNs;
    const raw = (state.lastNamespaces && state.lastNamespaces.namespaces) || [];
    return raw.map((x) => ({
      id: x.policy.id,
      display_name: x.policy.display_name || x.policy.id,
      trust_class: x.policy.trust_class || "",
      badge_color: x.policy.badge_color || "#2f81f7",
    }));
  }

  function nsBadgeNode(nsId, badgeColor) {
    const b = el("span", "badge badge-info", nsId || "legacy-flat");
    if (badgeColor && nsId) {
      b.style.background = badgeColor;
      b.style.color = "#fff";
    }
    return b;
  }

  // ---------------- 1. CREATE IMAGE WIZARD (4 sources: EXE, Folder, Remote URL, Ready-Made) ----------------
  function openCreateImageWizard(defaultSource) {
    let source = defaultSource || "exe";
    const nsList = getCachedNamespaces();
    const nsOptions = [{ value: "", label: "(Default Engine Root)" }].concat(
      nsList.map((n) => ({ value: n.id, label: n.id + " — " + n.display_name }))
    );
    const defaultNs = (state.lastUniversal && state.lastUniversal.settings && state.lastUniversal.settings.default_namespace) || "ai-agents";
    const fields = {};

    openCustomModal("1. Create Image in TifaLAB Engine", (body) => {
      const cards = el("div", "source-cards");
      const srcDefs = [
        { id: "exe", title: "Local EXE / Binary", sub: "Pick .exe or .msi (optional sibling DLLs)" },
        { id: "folder", title: "Local App Folder", sub: "Package a folder / build output" },
        { id: "url", title: "Remote HTTPS URL", sub: "Portable .zip (quarantine shredded)" },
      ];
      const srcDefsRow2 = el("div", "path-row");
      const readyBtn = makeActionBtn("Or Import Ready-Made Image (.tflc / manifest.json)", "import", "btn-secondary", () => {
        source = "ready";
        syncSourceUI();
      });
      srcDefsRow2.appendChild(readyBtn);

      const cardBtns = {};
      srcDefs.forEach((sd) => {
        const b = el("button", "source-card");
        b.type = "button";
        b.appendChild(el("strong", "", sd.title));
        b.appendChild(el("small", "", sd.sub));
        b.addEventListener("click", () => {
          source = sd.id;
          syncSourceUI();
        });
        cardBtns[sd.id] = b;
        cards.appendChild(b);
      });
      body.appendChild(cards);
      body.appendChild(srcDefsRow2);

      // Source-specific dynamic box
      const dyn = el("div", "form-body");
      dyn.style.padding = "6px 0 0";
      body.appendChild(dyn);

      // Common metadata
      const g2 = el("div", "wiz-grid-2");
      fields.app_id = makeInput("", "my-tool (auto if blank)");
      fields.name = makeInput("", "My Tool");
      fields.version = makeInput("1.0.0", "1.0.0");
      fields.ns = makeSelect(nsOptions, nsList.some((n) => n.id === defaultNs) ? defaultNs : "");
      fields.kind = makeSelect([
        { value: "gui", label: "Desktop GUI App" },
        { value: "cli", label: "CLI / AI Agent (new console)" },
      ], "gui");
      fields.egress = makeSelect([
        { value: "deny-all", label: "deny-all (Offline)" },
        { value: "controlled-http", label: "controlled-http (HTTPS only)" },
        { value: "allowlist", label: "allowlist (Strict hosts)" },
      ], "deny-all");
      g2.appendChild(fieldBlock("Image / App ID", fields.app_id));
      g2.appendChild(fieldBlock("Display Name", fields.name));
      g2.appendChild(fieldBlock("Version", fields.version));
      g2.appendChild(fieldBlock("Target Namespace", fields.ns));
      g2.appendChild(fieldBlock("App Type", fields.kind));
      g2.appendChild(fieldBlock("Default Network Egress", fields.egress));

      const optWrap = el("div", "settings-checks");
      const chkCreate = el("input");
      chkCreate.type = "checkbox";
      chkCreate.checked = true;
      const lblCreate = el("label", "check-row");
      lblCreate.appendChild(chkCreate);
      lblCreate.appendChild(el("span", "", "Also create a container instance right after building the image"));
      const chkHl = el("input");
      chkHl.type = "checkbox";
      chkHl.checked = true;
      const lblHl = el("label", "check-row");
      lblHl.appendChild(chkHl);
      lblHl.appendChild(el("span", "", "Deduplicate image ↔ container binary via NTFS hardlink (saves ~313 MB/app)"));
      optWrap.appendChild(lblCreate);
      optWrap.appendChild(lblHl);
      fields.create_container = chkCreate;
      fields.use_hardlink = chkHl;

      const commonWrap = el("div");
      commonWrap.appendChild(g2);
      commonWrap.appendChild(optWrap);
      body.appendChild(commonWrap);

      function syncSourceUI() {
        Object.keys(cardBtns).forEach((k) => cardBtns[k].classList.toggle("is-active", k === source));
        readyBtn.classList.toggle("btn-primary", source === "ready");
        readyBtn.classList.toggle("btn-secondary", source !== "ready");
        commonWrap.classList.toggle("is-hidden", source === "ready");
        dyn.innerHTML = "";

        if (source === "exe") {
          const pk = makePathPicker("", "C:\\path\\to\\app.exe", "/api/universal/pick-exe", "Select Executable");
          fields.exe_path = pk.inp;
          const inc = el("input");
          inc.type = "checkbox";
          const incLbl = el("label", "check-row");
          incLbl.appendChild(inc);
          incLbl.appendChild(el("span", "", "Include sibling files & DLLs from the same parent folder"));
          fields.include_parent = inc;
          dyn.appendChild(fieldBlock("Executable Path (.exe or .msi)", pk.row, "Static PE scan runs before copying — the binary is never executed during image build."));
          dyn.appendChild(incLbl);
        } else if (source === "folder") {
          const pk = makePathPicker("", "C:\\path\\to\\app-folder", "/api/universal/pick-folder", "Select Application Folder");
          fields.folder_path = pk.inp;
          const entrySel = makeSelect([{ value: "", label: "(Auto-detect first .exe)" }], "");
          const entryRow = el("div", "path-row");
          entryRow.appendChild(entrySel);
          const scanBtn = makeActionBtn("Find EXEs", "search", "btn-secondary", async () => {
            if (!pk.inp.value.trim()) return;
            try {
              const res = await api("/api/universal/list-folder-exes", "POST", { folder: pk.inp.value.trim() });
              entrySel.innerHTML = "";
              const firstOpt = el("option", "", res.exes.length ? "Pick entrypoint (" + res.exes.length + " found)" : "No .exe found");
              firstOpt.value = res.exes[0] || "";
              entrySel.appendChild(firstOpt);
              res.exes.forEach((ex) => {
                const o = el("option", "", ex);
                o.value = ex;
                entrySel.appendChild(o);
              });
              toast("Found " + res.exes.length + " executable(s)", "ok");
            } catch (err) { toast(err.message, "err"); }
          });
          entryRow.appendChild(scanBtn);
          pk.inp.addEventListener("change", () => scanBtn.click());
          fields.entry_exe_rel = entrySel;
          dyn.appendChild(fieldBlock("Folder Location", pk.row, "Skips .git, .env, .ssh, and __pycache__ automatically."));
          dyn.appendChild(fieldBlock("Entry Executable Inside Folder", entryRow));
        } else if (source === "url") {
          fields.url = makeInput("", "https://github.com/.../app.portable.x64.zip");
          fields.entry_exe = makeInput("", "notepad++.exe");
          fields.sha256 = makeInput("", "Optional SHA-256 checksum");
          dyn.appendChild(fieldBlock("Direct HTTPS Portable ZIP URL", fields.url, "Downloaded to ephemeral .quarantine/, scanned, signed, then quarantine is shredded."));
          const row = el("div", "wiz-grid-2");
          row.appendChild(fieldBlock("Entry EXE Inside ZIP", fields.entry_exe));
          row.appendChild(fieldBlock("Expected SHA-256 (optional)", fields.sha256));
          dyn.appendChild(row);
        } else {
          const pk = makePathPicker("", "C:\\path\\to\\signed-image-or-tflc", "/api/universal/pick-folder", "Select Ready-Made Image Folder");
          fields.ready_path = pk.inp;
          dyn.appendChild(fieldBlock("Ready-Made Image Folder (.tflc or Universal Image)", pk.row, "Accepts a folder containing either tifalab.json (.tflc bundle) or manifest.json + rootfs/ (Universal Image)."));
          dyn.appendChild(fieldBlock("Target Namespace (for Universal Images)", fields.ns));
        }
      }
      syncSourceUI();
    }, async () => {
      if (source === "ready") {
        const res = await api("/api/universal/import-image", "POST", {
          image_path: fields.ready_path.value.trim(),
          namespace_id: fields.ns.value,
        });
        toast(res.kind === "tflc"
          ? "Installed .tflc bundle " + res.installed.id + " v" + res.installed.version
          : "Imported Universal Image " + res.image.id + " v" + res.image.version + " (signed=" + res.image.signed + ")", "ok");
        await refreshAll(true);
        return;
      }
      if (source === "exe") {
        toast("Scanning, signing & building image...", "");
        const res = await api("/api/universal/convert-exe", "POST", {
          exe_path: fields.exe_path.value.trim(),
          app_id: fields.app_id.value.trim(),
          name: fields.name.value.trim(),
          version: fields.version.value.trim() || "1.0.0",
          app_kind: fields.kind.value,
          egress: fields.egress.value,
          namespace_id: fields.ns.value,
          include_parent: fields.include_parent.checked,
          create_container: fields.create_container.checked,
          use_hardlink: fields.use_hardlink.checked,
          auto_launch: false,
        });
        toast("Built image " + res.built.app_id + " v" + res.built.version, "ok");
      } else if (source === "folder") {
        toast("Scanning folder, signing & building image...", "");
        const res = await api("/api/universal/build-folder", "POST", {
          folder_path: fields.folder_path.value.trim(),
          entry_exe_rel: fields.entry_exe_rel.value,
          app_id: fields.app_id.value.trim(),
          name: fields.name.value.trim(),
          version: fields.version.value.trim() || "1.0.0",
          app_kind: fields.kind.value,
          egress: fields.egress.value,
          namespace_id: fields.ns.value,
          create_container: fields.create_container.checked,
          use_hardlink: fields.use_hardlink.checked,
        });
        toast("Built image " + res.built.app_id + " v" + res.built.version, "ok");
      } else {
        toast("Downloading into quarantine, scanning & signing...", "");
        const res = await api("/api/universal/download-image", "POST", {
          url: fields.url.value.trim(),
          entry_exe: fields.entry_exe.value.trim(),
          sha256: fields.sha256.value.trim(),
          app_id: fields.app_id.value.trim(),
          name: fields.name.value.trim(),
          version: fields.version.value.trim() || "1.0.0",
          egress: fields.egress.value,
          namespace_id: fields.ns.value,
          create_container: fields.create_container.checked,
          use_hardlink: fields.use_hardlink.checked,
          auto_launch: false,
        });
        toast("Built image " + res.built.app_id + " (quarantine shredded)", "ok");
      }
      await refreshAll(true);
    }, { wide: true, submitLabel: "Build Image" });
  }

  // ---------------- 2. NEW CONTAINER INSTANCE WIZARD (RAM/Cores/Volume Min-Max + Dedicated Vaults + Network & Peers) ----------------
  function openNewContainerWizard(preselectedImageDir) {
    const uData = state.lastUniversal || { images: [], containers: [], namespaces: [], networks: [], host_hw: {} };
    const images = uData.images || [];
    if (!images.length) {
      toast("No Universal Images yet — create an image first!", "err");
      openCreateImageWizard("exe");
      return;
    }
    const hw = uData.host_hw || { cpu_cores_logical: 4, ram_total_mb: 8000, disk_free_gb: 20 };
    const nsList = getCachedNamespaces();
    const refs = {};

    openCustomModal("2. Create Container Instance (Resources, Vaults & Network)", (body) => {
      const imgOpts = images.map((im) => ({
        value: im.image_dir,
        label: im.name + " (" + im.id + ":" + im.version + ")" + (im.signed ? " [Ed25519]" : " [UNSIGNED]"),
      }));
      refs.image = makeSelect(imgOpts, preselectedImageDir || imgOpts[0].value);
      body.appendChild(fieldBlock("Base Image", refs.image));

      const gTop = el("div", "wiz-grid-2");
      const defImg = images.find((i) => i.image_dir === refs.image.value) || images[0];
      refs.instance_id = makeInput(defImg.id + "-box", "e.g. claude-work-1");
      refs.name = makeInput(defImg.name, "Display name");
      const nsOpts = nsList.map((n) => ({ value: n.id, label: n.id + " (" + n.trust_class + ")" }));
      refs.ns = makeSelect(nsOpts.length ? nsOpts : [{ value: "", label: "(Engine Root)" }], defImg.namespace || (nsOpts[0] && nsOpts[0].value) || "");
      refs.kind = makeSelect([
        { value: "cli", label: "CLI / AI Agent (new console)" },
        { value: "gui", label: "Desktop GUI App" },
      ], defImg.app_kind || "gui");
      gTop.appendChild(fieldBlock("Instance ID (unique)", refs.instance_id));
      gTop.appendChild(fieldBlock("Display Name", refs.name));
      gTop.appendChild(fieldBlock("Namespace (Isolation Group)", refs.ns));
      gTop.appendChild(fieldBlock("App Type", refs.kind));
      body.appendChild(gTop);

      // Min/Max RAM, Cores, Volume
      body.appendChild(el("div", "help-note", "Host capacity: " + hw.cpu_cores_logical + " logical cores · " + (hw.ram_total_mb / 1024).toFixed(1) + " GB RAM · " + hw.disk_free_gb + " GB free disk"));
      const maxRamBound = Math.max(1024, Math.min(32768, Math.floor((hw.ram_total_mb || 8192) * 0.85)));
      refs.ram = makeMinMaxCard("RAM (JobMemoryLimit)", "MB", 64, maxRamBound, 128, Math.min(1024, maxRamBound), 64);
      refs.cores = makeMinMaxCard("CPU Cores (Affinity)", "cores", 1, hw.cpu_cores_logical || 4, 1, Math.min(2, hw.cpu_cores_logical || 4), 1);
      refs.vol = makeMinMaxCard("Volume Space (Monitored Quota)", "MB", 32, Math.max(2048, Math.floor((hw.disk_free_gb || 20) * 900)), 64, 2048, 64);
      const resGrid = el("div", "wiz-grid-3");
      resGrid.appendChild(refs.ram.card);
      resGrid.appendChild(refs.cores.card);
      resGrid.appendChild(refs.vol.card);
      body.appendChild(resGrid);

      const gPid = el("div", "wiz-grid-2");
      refs.pids = makeInput(24, "24", "number");
      refs.egress = makeSelect([
        { value: "deny-all", label: "deny-all (Offline)" },
        { value: "controlled-http", label: "controlled-http (HTTPS only)" },
        { value: "allowlist", label: "allowlist (Specific domains)" },
      ], defImg.app_kind === "cli" ? "controlled-http" : "deny-all");
      gPid.appendChild(fieldBlock("Max Child Processes (PIDs)", refs.pids));
      gPid.appendChild(fieldBlock("Internet Egress Mode", refs.egress));
      body.appendChild(gPid);

      // Dedicated Vaults (Files to work on + Outputs)
      const workPk = makePathPicker("", "(Leave blank for isolated container overlay/workspace)", "/api/universal/pick-folder", "Select Dedicated Work Vault Folder");
      const outPk = makePathPicker("", "(Leave blank for isolated container overlay/outputs)", "/api/universal/pick-folder", "Select Dedicated Output Vault Folder");
      refs.work_dir = workPk.inp;
      refs.work_mode = makeSelect([{ value: "rw", label: "Read / Write (RW)" }, { value: "ro", label: "Read-Only (RO)" }], "rw");
      refs.output_dir = outPk.inp;
      const vGrid = el("div", "wiz-grid-2");
      vGrid.appendChild(fieldBlock("Dedicated Work Vault (Files to Work On)", workPk.row));
      vGrid.appendChild(fieldBlock("Work Vault Access Mode", refs.work_mode));
      body.appendChild(vGrid);
      body.appendChild(fieldBlock("Dedicated Output Vault (Outputs Folder)", outPk.row));

      // Network & Peers inside same namespace
      const nGrid = el("div", "wiz-grid-2");
      refs.net_name = makeInput("", "e.g. ai-agents-mesh (optional)");
      refs.allowlist = makeInput(defImg.app_kind === "cli" ? "api.anthropic.com" : "", "comma-separated domains");
      nGrid.appendChild(fieldBlock("Join / Create Intra-NS Network", refs.net_name, "Auto-creates the network in the selected namespace if it doesn't exist yet."));
      nGrid.appendChild(fieldBlock("Egress Domain Allowlist", refs.allowlist));
      body.appendChild(nGrid);

      const peerBox = el("div", "checkbox-grid");
      refs.peerChecks = [];
      function renderPeerChoices() {
        peerBox.innerHTML = "";
        refs.peerChecks = [];
        const selNs = refs.ns.value;
        const peers = (uData.containers || []).filter((c) => c.namespace === selNs && !c.is_legacy_flat);
        if (!peers.length) {
          peerBox.appendChild(el("div", "cell-sub", "No other containers in '" + selNs + "' yet — you can link peers anytime under Networks & Peers."));
          return;
        }
        peers.forEach((p) => {
          const lbl = el("label", "peer-chip-check");
          const ck = el("input");
          ck.type = "checkbox";
          ck.value = p.id;
          lbl.appendChild(ck);
          lbl.appendChild(el("span", "", p.id));
          peerBox.appendChild(lbl);
          refs.peerChecks.push(ck);
        });
      }
      refs.ns.addEventListener("change", renderPeerChoices);
      renderPeerChoices();
      body.appendChild(fieldBlock("Allow Connection to Peer Containers (Same Namespace Only)", peerBox));

      refs.hardlink = el("input");
      refs.hardlink.type = "checkbox";
      refs.hardlink.checked = true;
      const hlLbl = el("label", "check-row");
      hlLbl.appendChild(refs.hardlink);
      hlLbl.appendChild(el("span", "", "Use NTFS hardlink to base image (saves duplicate disk space)"));
      body.appendChild(hlLbl);
    }, async () => {
      const peerTargets = refs.peerChecks.filter((c) => c.checked).map((c) => c.value);
      const res = await api("/api/universal/containers/create", "POST", {
        image_dir: refs.image.value,
        instance_id: refs.instance_id.value.trim(),
        name: refs.name.value.trim(),
        namespace_id: refs.ns.value,
        app_kind: refs.kind.value,
        egress_mode: refs.egress.value,
        allowlist: refs.allowlist.value,
        ram_min_mb: refs.ram.getMin(),
        ram_max_mb: refs.ram.getMax(),
        cpu_cores_min: refs.cores.getMin(),
        cpu_cores_max: refs.cores.getMax(),
        pids_limit: Number(refs.pids.value) || 24,
        volume_min_mb: refs.vol.getMin(),
        volume_max_mb: refs.vol.getMax(),
        work_vault_dir: refs.work_dir.value.trim(),
        work_vault_mode: refs.work_mode.value,
        output_vault_dir: refs.output_dir.value.trim(),
        network_name: refs.net_name.value.trim(),
        peer_targets: peerTargets,
        use_hardlink: refs.hardlink.checked,
      });
      toast("Created container '" + res.container.app_id + "' inside " + (res.container.namespace || "engine root"), "ok");
      await refreshAll(true);
    }, { wide: true, submitLabel: "Create Container" });
  }

  // ---------------- 3. CONTAINER CONFIG, VAULT SYNC, HARDWARE GRANTS & PROBES DRAWER ----------------
  async function openContainerConfigModal(c) {
    const m = c.meta || {};
    const hw = (state.lastUniversal && state.lastUniversal.host_hw) || { cpu_cores_logical: 4, ram_total_mb: 8000, disk_free_gb: 20 };
    const resCfg = m.resources || {};
    const dv = c.dedicated_vault || {};
    const netCfg = m.network || {};
    let activePane = "resources";
    let refs = {};

    openCustomModal("Container Settings — " + (m.name || c.id) + " (" + c.id + ")", (body) => {
      const tabs = el("div", "wizard-tabs");
      const panes = {};
      const tabBtns = {};
      [
        ["resources", "Resources (Min–Max)"],
        ["vaults", "Dedicated Vaults"],
        ["network", "Network & Peers"],
        ["security", "Grants, Disk & Probes"],
      ].forEach(([tid, label]) => {
        const b = el("button", "wiz-tab", label);
        b.type = "button";
        b.addEventListener("click", () => { activePane = tid; syncTabs(); });
        tabBtns[tid] = b;
        tabs.appendChild(b);
        panes[tid] = el("div", "form-body");
      });
      body.appendChild(tabs);
      Object.values(panes).forEach((p) => body.appendChild(p));

      function syncTabs() {
        Object.keys(tabBtns).forEach((k) => {
          tabBtns[k].classList.toggle("is-active", k === activePane);
          panes[k].classList.toggle("is-hidden", k !== activePane);
        });
      }

      // Pane 1: Resources
      const maxRamBound = Math.max(1024, Math.min(32768, Math.floor((hw.ram_total_mb || 8192) * 0.9)));
      refs.ram = makeMinMaxCard("RAM (JobMemoryLimit)", "MB", 64, maxRamBound, resCfg.ram_min_mb || 128, resCfg.ram_mb || 512, 64);
      refs.cores = makeMinMaxCard("CPU Cores (Affinity)", "cores", 1, hw.cpu_cores_logical || 4, resCfg.cpu_cores_min || 1, resCfg.cpu_cores_max || hw.cpu_cores_logical || 4, 1);
      refs.vol = makeMinMaxCard("Volume Space Quota", "MB", 32, Math.max(4096, Math.floor((hw.disk_free_gb || 20) * 900)), resCfg.volume_min_mb || 64, resCfg.volume_max_mb || 2048, 64);
      panes.resources.appendChild(refs.ram.card);
      panes.resources.appendChild(refs.cores.card);
      panes.resources.appendChild(refs.vol.card);
      const rg = el("div", "wiz-grid-3");
      refs.pids = makeInput(resCfg.pids_limit || 24, "24", "number");
      refs.rate = makeInput(resCfg.cpu_rate_pct || "", "100 = uncapped", "number");
      refs.extra_args = makeInput((m.extra_args || []).join(" "), "e.g. -multiInst -nosession");
      rg.appendChild(fieldBlock("Max Processes (PIDs)", refs.pids));
      rg.appendChild(fieldBlock("CPU Rate Hard Cap (%)", refs.rate));
      rg.appendChild(fieldBlock("Launch Args", refs.extra_args));
      panes.resources.appendChild(rg);

      // Pane 2: Dedicated Vaults + Safe Push + Output Diff
      const wPk = makePathPicker(dv.work_dir || "", "", "/api/universal/pick-folder", "Select Work Vault");
      const oPk = makePathPicker(dv.output_dir || "", "", "/api/universal/pick-folder", "Select Output Vault");
      refs.work_dir = wPk.inp;
      refs.work_mode = makeSelect([{ value: "rw", label: "Read / Write (RW)" }, { value: "ro", label: "Read-Only (RO)" }], dv.work_mode || "rw");
      refs.output_dir = oPk.inp;
      panes.vaults.appendChild(fieldBlock("Work Vault (Files to Work On)", wPk.row));
      panes.vaults.appendChild(fieldBlock("Work Vault Mode", refs.work_mode));
      panes.vaults.appendChild(fieldBlock("Output Vault (Container Outputs)", oPk.row));

      const pushSrc = makePathPicker("", "Host folder/file to copy IN (excludes .env/.ssh/.venv)", "/api/universal/pick-folder", "Select Host Folder to Push In");
      const pushOut = el("div", "result-line");
      const pushBtns = el("div", "btn-row-tight");
      pushBtns.appendChild(makeActionBtn("Dry-Run Push In", "eye", "btn-secondary", async () => {
        const res = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/vault/push", "POST", { source_path: pushSrc.inp.value.trim(), dry_run: true });
        pushOut.textContent = "Dry-run: would copy " + res.copied_count + " file(s) (" + fmtBytes(res.total_bytes) + "), skip " + res.skipped_count + " secret/junk item(s).";
      }));
      pushBtns.appendChild(makeActionBtn("Push In Now", "import", "btn-primary", async () => {
        const res = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/vault/push", "POST", { source_path: pushSrc.inp.value.trim(), dry_run: false });
        pushOut.textContent = "Copied " + res.copied_count + " file(s) into Work Vault (skipped " + res.skipped_count + ").";
        toast("Pushed " + res.copied_count + " safe files", "ok");
      }));
      panes.vaults.appendChild(fieldBlock("Safe Push Host Project Into Work Vault", pushSrc.row));
      panes.vaults.appendChild(pushBtns);
      panes.vaults.appendChild(pushOut);

      const diffHost = makePathPicker("", "Host repo/review folder to compare outputs against", "/api/universal/pick-folder", "Select Host Folder to Diff");
      const diffOut = el("div", "result-line");
      panes.vaults.appendChild(fieldBlock("Dry-Run Diff Output Vault → Host", diffHost.row));
      panes.vaults.appendChild(makeActionBtn("Run Read-Only Diff", "compare", "btn-secondary", async () => {
        const res = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/vault/diff", "POST", { host_dir: diffHost.inp.value.trim(), which: "output" });
        diffOut.textContent = "Added: " + res.added_count + " · Modified: " + res.modified_count + " · Unchanged: " + res.unchanged_count;
      }));
      panes.vaults.appendChild(diffOut);

      // Pane 3: Network & Peers
      refs.egress = makeSelect([
        { value: "deny-all", label: "deny-all (Offline)" },
        { value: "controlled-http", label: "controlled-http (HTTPS only)" },
        { value: "allowlist", label: "allowlist (Specific domains)" },
      ], netCfg.egress_mode || "deny-all");
      refs.allowlist = makeInput((netCfg.allowlist || []).join(", "), "api.anthropic.com");
      refs.net_name = makeInput(netCfg.network_name || (c.joined_networks || []).join(", "), "");
      panes.network.appendChild(fieldBlock("Egress Mode", refs.egress));
      panes.network.appendChild(fieldBlock("Allowed Domains", refs.allowlist));
      panes.network.appendChild(fieldBlock("Joined Networks (manage peers under Networks & Peers)", el("code", "", (c.joined_networks || []).join(", ") || "(none)")));
      const peerWrap = el("div", "form-body");
      peerWrap.style.padding = "4px 0";
      if ((c.peer_links || []).length) {
        c.peer_links.forEach((pl) => {
          peerWrap.appendChild(el("div", "net-link-row", c.id + " → " + pl.peer + " (" + pl.network + (pl.ports.length ? " ports " + pl.ports.join(",") : "") + (pl.allow_mcp ? " · MCP" : "") + ")"));
        });
      } else {
        peerWrap.appendChild(el("div", "cell-sub", "No peer links yet — click below to connect this container to another container inside '" + (c.namespace || "namespace") + "'."));
      }
      peerWrap.appendChild(makeActionBtn("Open Networks & Peers", "workflow", "btn-secondary", () => {
        D.closeModal();
        switchTab("networks");
      }));
      panes.network.appendChild(peerWrap);

      // Pane 4: Grants, Disk Dedup & Live Probes
      const d = c.disk || {};
      const dedupRow = el("div", "btn-row-tight");
      const dedupNote = el("div", "result-line",
        "Image: " + fmtBytes(d.image_bytes) + " · Container: " + fmtBytes(d.container_bytes) +
        " · Duplicate: " + fmtBytes(d.duplicate_bytes) + " · Hardlinked: " + fmtBytes(d.hardlinked_bytes));
      dedupRow.appendChild(makeActionBtn("Preview Dedup", "eye", "btn-secondary", async () => {
        const r = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/dedup", "POST", { dry_run: true });
        dedupNote.textContent = "Dry-run: " + r.linked_count + " file(s) would reclaim " + r.reclaimed_mb + " MB.";
      }));
      dedupRow.appendChild(makeActionBtn("Deduplicate (Hardlink)", "bolt", "btn-primary", async () => {
        const r = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/dedup", "POST", { dry_run: false });
        dedupNote.textContent = "Reclaimed " + r.reclaimed_mb + " MB across " + r.linked_count + " file(s)!";
        toast("Reclaimed " + r.reclaimed_mb + " MB via hardlink", "ok");
        await refreshAll(true);
      }));
      panes.security.appendChild(dedupNote);
      panes.security.appendChild(dedupRow);

      // Hardware Grants & Revoke (wires existing backend endpoints!)
      const grants = c.remembered_grants || {};
      const gWrap = el("div");
      const gKeys = Object.keys(grants);
      if (gKeys.length) {
        gKeys.forEach((cat) => {
          const r = el("div", "net-link-row");
          r.appendChild(el("span", "mono", cat + ": " + JSON.stringify(grants[cat])));
          r.appendChild(makeActionBtn("Revoke", "trash", "btn-danger", async () => {
            await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/revoke", "POST", { category: cat });
            toast("Revoked grant " + cat, "ok");
            r.remove();
          }));
          gWrap.appendChild(r);
        });
      } else {
        gWrap.appendChild(el("div", "cell-sub", "No remembered hardware grants (default least-privilege)."));
      }
      panes.security.appendChild(fieldBlock("Hardware Permissions", gWrap));

      const probeBox = el("div");
      panes.security.appendChild(makeActionBtn("Run INV-01..INV-10 Probes", "shield", "btn-secondary", async () => {
        probeBox.innerHTML = "";
        probeBox.appendChild(el("div", "cell-sub", "Running non-destructive probes..."));
        const res = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/probes", "POST", {});
        renderProbesInto(probeBox, res.report);
      }));
      panes.security.appendChild(probeBox);

      syncTabs();
    }, async () => {
      await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/config", "POST", {
        resources: {
          ram_min_mb: refs.ram.getMin(),
          ram_mb: refs.ram.getMax(),
          cpu_cores_min: refs.cores.getMin(),
          cpu_cores_max: refs.cores.getMax(),
          pids_limit: Number(refs.pids.value) || 24,
          cpu_rate_pct: refs.rate.value ? Number(refs.rate.value) : null,
          volume_min_mb: refs.vol.getMin(),
          volume_max_mb: refs.vol.getMax(),
        },
        dedicated_vault: {
          enabled: true,
          work_dir: refs.work_dir.value.trim(),
          work_mode: refs.work_mode.value,
          output_dir: refs.output_dir.value.trim(),
        },
        network: {
          egress_mode: refs.egress.value,
          allowlist: refs.allowlist.value,
        },
        extra_args: refs.extra_args.value.trim(),
      });
      toast("Saved settings for " + c.id, "ok");
      await refreshAll(true);
    }, { wide: true, submitLabel: "Save Container Settings" });
  }

  // ---------------- 4. UNIVERSAL IMAGE INSPECTOR MODAL ----------------
  async function openUniversalImageInspector(im) {
    try {
      const res = await api("/api/universal/images/inspect", "POST", { image_dir: im.image_dir });
      const mf = res.manifest || {};
      const sig = res.signature || {};
      const sbom = res.sbom || {};
      openCustomModal("Image Inspector — " + (mf.name || im.id) + ":" + im.version, (body) => {
        const top = el("div", "btn-row-tight");
        top.appendChild(el("span", "badge " + (sig.valid ? "badge-ok" : "badge-danger"), sig.valid ? ("Ed25519 Verified (" + sig.key_id + ")") : ("FAILED: " + sig.detail)));
        top.appendChild(el("span", "badge badge-info", mf.recommended_tier || im.tier || "-"));
        top.appendChild(el("span", "badge badge-warn", "Risk " + (mf.max_static_risk_score || 0)));
        if (im.namespace) top.appendChild(nsBadgeNode(im.namespace));
        body.appendChild(top);

        const kv = (k, v) => {
          const r = el("div", "kv-row");
          r.appendChild(el("span", "", k));
          r.appendChild(el("code", "", v));
          return r;
        };
        body.appendChild(kv("Image Directory", res.image_dir));
        body.appendChild(kv("Entry Executable", mf.entry_relative_path || "-"));
        body.appendChild(kv("Rootfs SHA-256", mf.rootfs_digest_sha256 || "-"));
        body.appendChild(kv("Entry SHA-256 Match", String(sig.entry_sha256_match)));
        body.appendChild(kv("Files / Size", (sbom.file_count || 0) + " files · " + fmtBytes(sbom.total_bytes || 0)));
        body.appendChild(kv("Used By Containers", (im.used_by || []).map((u) => u.id + (u.running ? " (running)" : "")).join(", ") || "None"));

        const files = (sbom.files || []).slice(0, 40);
        if (files.length) {
          const tw = el("div", "table-wrap");
          const tbl = el("table", "data-table");
          const thead = el("thead");
          const hr = el("tr");
          hr.appendChild(el("th", "", "File (first 40)"));
          hr.appendChild(el("th", "", "Size"));
          thead.appendChild(hr);
          tbl.appendChild(thead);
          const tb = el("tbody");
          files.forEach((f) => {
            const tr = el("tr");
            tr.appendChild(el("td", "mono", f.path));
            tr.appendChild(el("td", "mono", fmtBytes(f.bytes)));
            tb.appendChild(tr);
          });
          tbl.appendChild(tb);
          tw.appendChild(tbl);
          body.appendChild(tw);
        }
      }, async () => {
        openNewContainerWizard(im.image_dir);
        return true;
      }, { wide: true, submitLabel: "+ Create Container From This Image" });
    } catch (err) {
      toast(err.message, "err");
    }
  }

  // ---------------- 5. RENDER UNIVERSAL APPS & IMAGES ----------------
  function renderUniversalImagesRows(tbodyId, ims) {
    const rows = (ims || []).map((im) => {
      const tr = el("tr", "clickable-row");
      tr.addEventListener("click", () => openUniversalImageInspector(im));
      const tdN = el("td");
      tdN.appendChild(el("div", "cell-title", im.name || im.id));
      tdN.appendChild(el("div", "cell-sub", im.id + " · " + (im.source_type || "image") + (im.is_legacy_flat ? " · legacy-flat" : "")));
      tr.appendChild(tdN);
      const tdNs = el("td");
      tdNs.appendChild(nsBadgeNode(im.namespace));
      tr.appendChild(tdNs);
      tr.appendChild(el("td", "mono", im.version || "-"));
      tr.appendChild(el("td", "mono", (im.file_count || 0) + " files · " + fmtBytes(im.total_bytes)));
      const tdR = el("td");
      tdR.appendChild(el("span", "badge " + ((im.risk_score || 0) >= 85 ? "badge-danger" : "badge-warn"), String(im.risk_score || 0)));
      tr.appendChild(tdR);
      const used = (im.used_by || []).map((u) => u.id).join(", ");
      tr.appendChild(el("td", "cell-sub", used || "Unused"));
      const tdS = el("td");
      tdS.appendChild(el("span", "badge " + (im.signed ? "badge-ok" : "badge-danger"), im.signed ? "Ed25519 Verified" : im.sig_detail));
      tr.appendChild(tdS);
      const tdA = el("td");
      const wrap = el("div", "row-actions");
      wrap.appendChild(makeActionBtn("Inspect", "layers", "btn-secondary", (ev) => { ev.stopPropagation(); openUniversalImageInspector(im); }));
      wrap.appendChild(makeActionBtn("New Box", "plus", "btn-primary", (ev) => { ev.stopPropagation(); openNewContainerWizard(im.image_dir); }));
      tdA.appendChild(wrap);
      tr.appendChild(tdA);
      return tr;
    });
    clearAndFill(tbodyId, rows, "No universal images yet. Click 'Create Image' to pick an EXE, Folder, URL, or Ready Image.", 8);
  }

  function renderUniversal(data, pf) {
    const cs = data.containers || [];
    const ims = data.images || [];
    const hw = data.host_hw || {};
    document.getElementById("nav-count-universal").textContent = String(cs.length);
    document.getElementById("u-apps-count").textContent = String(cs.length);
    document.getElementById("u-imgs-count").textContent = String(ims.length);
    document.getElementById("u-roots-sub").textContent = (data.roots || []).join(" · ");
    const dupTotal = cs.reduce((acc, c) => acc + ((c.disk && c.disk.duplicate_bytes) || 0), 0);
    const dupSub = document.getElementById("u-dup-sub");
    if (dupSub) dupSub.textContent = dupTotal > 0 ? (fmtBytes(dupTotal) + " reclaimable via hardlink") : "Hardlinked / zero duplicates";
    if (hw.cpu_cores_logical) {
      document.getElementById("u-tier2-ready").textContent = hw.cpu_cores_logical + "c / " + (hw.ram_free_mb / 1024).toFixed(1) + "G";
      document.getElementById("u-tier2-sub").textContent = hw.disk_free_gb + " GB free · " + (pf && pf.preflight && pf.preflight.tier2_available ? "VM ready" : "Tier 1 only");
    }

    const cRows = cs.map((c) => {
      const m = c.meta || {};
      const r = m.resources || {};
      const tr = el("tr");

      // Status / IL
      const stTd = el("td");
      stTd.appendChild(el("span", "badge " + (c.running ? "badge-ok" : "badge-muted"), c.running ? ("Running · PID " + c.pid) : "Stopped"));
      stTd.appendChild(el("div", "cell-sub", c.running ? ((c.live_il_sid || "Low-IL") + " · " + c.proc_count + "p") : "S-1-16-4096"));
      tr.appendChild(stTd);

      // Container / Namespace
      const appTd = el("td");
      appTd.appendChild(el("div", "cell-title", m.name || c.id));
      const subRow = el("div", "btn-row-tight");
      subRow.appendChild(nsBadgeNode(c.namespace));
      subRow.appendChild(el("span", "cell-sub", c.id + " · v" + (m.version || "-") + (c.is_legacy_flat ? " [legacy]" : "")));
      appTd.appendChild(subRow);
      tr.appendChild(appTd);

      // RAM (Live / Min-Max)
      const ramMax = r.ram_mb || 512;
      const ramMin = r.ram_min_mb || 0;
      const ramTd = el("td", "mono");
      ramTd.appendChild(el("div", "", (c.running ? c.ram_mb.toFixed(1) : "0") + " / " + ramMax + " MB"));
      ramTd.appendChild(el("div", "cell-sub", "min " + ramMin + " · " + (r.pids_limit || 16) + " PIDs"));
      tr.appendChild(ramTd);

      // CPU Cores
      const cTd = el("td", "mono");
      cTd.appendChild(el("div", "", (r.cpu_cores_min || 1) + "–" + (r.cpu_cores_max || hw.cpu_cores_logical || 4) + " cores"));
      cTd.appendChild(el("div", "cell-sub", r.cpu_rate_pct ? ("cap " + r.cpu_rate_pct + "%") : (c.running ? c.cpu_pct.toFixed(1) + "% live" : "uncapped")));
      tr.appendChild(cTd);

      // Volume (Used / Max)
      const volMax = r.volume_max_mb || 2048;
      const volPct = Math.min(100, Math.round(((c.volume_used_mb || 0) / volMax) * 100));
      const vTd = el("td", "vault-bar-wrap");
      vTd.appendChild(el("div", "mono", c.volume_used_mb + " / " + volMax + " MB"));
      const bar = el("div", "mini-quota-bar");
      const fill = el("div", "mini-quota-fill" + (c.volume_over_quota ? " is-danger" : volPct > 80 ? " is-warn" : ""));
      fill.style.width = volPct + "%";
      bar.appendChild(fill);
      vTd.appendChild(bar);
      tr.appendChild(vTd);

      // Vaults / Network
      const vnTd = el("td");
      const nets = (c.joined_networks || []).join(", ");
      const peers = (c.peer_links || []).map((p) => p.peer).join(", ");
      vnTd.appendChild(el("div", "cell-sub", "Net: " + (nets || (m.network && m.network.egress_mode) || "deny-all")));
      vnTd.appendChild(el("div", "cell-sub", "Peers: " + (peers || "isolated") + " · Vault: " + ((c.dedicated_vault && c.dedicated_vault.work_mode) || "rw").toUpperCase()));
      tr.appendChild(vnTd);

      // Signature
      const secTd = el("td");
      secTd.appendChild(el("span", "badge " + (c.signed ? "badge-ok" : "badge-danger"), c.signed ? "Ed25519" : c.sig_detail));
      if (c.disk && c.disk.duplicate_bytes > 0) {
        const dupB = el("span", "badge badge-warn ml-4", "dup " + fmtBytes(c.disk.duplicate_bytes));
        secTd.appendChild(dupB);
      }
      tr.appendChild(secTd);

      // Actions
      const actTd = el("td");
      const actWrap = el("div", "row-actions");
      if (!c.running) {
        actWrap.appendChild(makeActionBtn("Launch", "play", "btn-primary", async () => {
          const res = await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/launch", "POST", {});
          toast("Launched " + (m.name || c.id) + " (PID " + res.pid + ", " + res.applied_limits.ram_limit_mb + " MB cap)", "ok");
          await refreshAll(true);
        }));
      } else {
        actWrap.appendChild(makeActionBtn("Stop", "square", "btn-danger", async () => {
          await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/stop", "POST", {});
          toast("Stopped " + (m.name || c.id), "ok");
          await refreshAll(true);
        }));
      }
      actWrap.appendChild(makeActionBtn("Configure", "sliders", "btn-secondary", () => openContainerConfigModal(c)));
      actWrap.appendChild(makeActionBtn("Folder", "folder-open", "btn-secondary", async () => {
        await api("/api/universal/containers/" + encodeURIComponent(c.id) + "/reveal", "POST", {});
      }));
      actTd.appendChild(actWrap);
      tr.appendChild(actTd);
      return tr;
    });
    clearAndFill("tbody-universal-containers", cRows, "No universal containers yet. Follow Step 1 -> Step 2 above.", 8);
    renderUniversalImagesRows("tbody-universal-images", ims);
  }

  function renderUniversalImagesInImagesTab(uData) {
    renderUniversalImagesRows("tbody-images-universal", (uData && uData.images) || []);
  }

  // ---------------- 6. NETWORKS & PEERS TAB (SVG TOPOLOGY + INTRA-NS PEER LINKS) ----------------
  function buildTopologySvg(data) {
    const NS = "http://www.w3.org/2000/svg";
    const mk = (tag, attrs, text) => {
      const n = document.createElementNS(NS, tag);
      Object.keys(attrs || {}).forEach((k) => n.setAttribute(k, String(attrs[k])));
      if (text !== undefined) n.textContent = String(text);
      return n;
    };
    const namespaces = data.namespaces || [];
    const nets = data.networks || [];
    const byNs = data.containers_by_ns || {};

    const colW = 230;
    const gap = 22;
    const pad = 18;
    const W = Math.max(760, pad * 2 + namespaces.length * colW + Math.max(0, namespaces.length - 1) * gap);
    const maxNodes = Math.max(2, ...namespaces.map((p) => (byNs[p.id] || []).length));
    const H = Math.max(220, 120 + maxNodes * 56);

    const svg = mk("svg", { viewBox: "0 0 " + W + " " + H, class: "topology-svg", role: "img", "aria-label": "Namespace Network Topology" });
    const defs = mk("defs");
    const marker = mk("marker", { id: "tfl-arrow", viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse" });
    marker.appendChild(mk("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#2f81f7" }));
    defs.appendChild(marker);
    svg.appendChild(defs);

    const nodePos = {};
    namespaces.forEach((pol, i) => {
      const x = pad + i * (colW + gap);
      const y = 18;
      const boxH = H - 36;
      const color = pol.badge_color || "#2f81f7";
      svg.appendChild(mk("rect", { x, y, width: colW, height: boxH, rx: 10, fill: "var(--surface)", stroke: color, "stroke-width": 1.5, "stroke-dasharray": "5 3" }));
      svg.appendChild(mk("rect", { x, y, width: colW, height: 30, rx: 9, fill: color }));
      svg.appendChild(mk("text", { x: x + 12, y: y + 19, fill: "#ffffff", "font-size": "12", "font-weight": "700", "font-family": "var(--mono)" }, pol.id));
      const nsNets = nets.filter((n) => n.namespace === pol.id);
      svg.appendChild(mk("text", { x: x + 12, y: y + 48, fill: "var(--text-muted)", "font-size": "10.5", "font-family": "var(--mono)" },
        (pol.network_zone && pol.network_zone.mode) + " · " + nsNets.length + " net(s)"));

      const cids = byNs[pol.id] || [];
      if (!cids.length) {
        svg.appendChild(mk("text", { x: x + colW / 2, y: y + 96, "text-anchor": "middle", fill: "var(--text-muted)", "font-size": "11" }, "(empty namespace)"));
      }
      cids.forEach((cid, ci) => {
        const cx = x + 14;
        const cy = y + 66 + ci * 56;
        svg.appendChild(mk("rect", { x: cx, y: cy, width: colW - 28, height: 38, rx: 8, fill: "var(--surface-2)", stroke: "var(--border)", "stroke-width": 1 }));
        svg.appendChild(mk("text", { x: cx + 10, y: cy + 23, fill: "var(--text)", "font-size": "11.5", "font-weight": "600", "font-family": "var(--mono)" }, cid));
        nodePos[pol.id + ":" + cid] = { x: cx + colW - 32, y: cy + 19, lx: cx + 4 };
      });
    });

    nets.forEach((net) => {
      (net.peer_links || []).forEach((lnk) => {
        const p1 = nodePos[net.namespace + ":" + lnk.source];
        const p2 = nodePos[net.namespace + ":" + lnk.target];
        if (!p1 || !p2) return;
        const midX = p1.x + 18;
        const path = "M " + p1.x + " " + p1.y + " C " + midX + " " + p1.y + ", " + midX + " " + p2.y + ", " + p2.x + " " + p2.y;
        svg.appendChild(mk("path", { d: path, fill: "none", stroke: "#2f81f7", "stroke-width": 2, "marker-end": "url(#tfl-arrow)" }));
      });
    });
    return svg;
  }

  function openCreateNetworkModal(nsList, byNs) {
    const refs = {};
    openCustomModal("Create Intra-Namespace Container Network", (body) => {
      refs.ns = makeSelect(nsList.map((p) => ({ value: p.id, label: p.id + " — " + p.display_name })), (nsList[0] && nsList[0].id) || "ai-agents");
      refs.name = makeInput("ai-agents-mesh", "e.g. ai-agents-mesh");
      refs.mode = makeSelect([
        { value: "internal-mesh", label: "internal-mesh (Intra-NS loopback & MCP)" },
        { value: "isolated-peer", label: "isolated-peer (Explicit peer links only)" },
        { value: "controlled-http", label: "controlled-http (Peers + HTTPS egress)" },
      ], "internal-mesh");
      refs.desc = makeInput("", "Purpose of this network");
      body.appendChild(fieldBlock("Namespace", refs.ns));
      body.appendChild(fieldBlock("Network Name", refs.name));
      body.appendChild(fieldBlock("Network Mode", refs.mode));
      body.appendChild(fieldBlock("Description", refs.desc));

      const mWrap = el("div", "checkbox-grid");
      refs.checks = [];
      function drawMembers() {
        mWrap.innerHTML = "";
        refs.checks = [];
        const cids = (byNs && byNs[refs.ns.value]) || [];
        if (!cids.length) {
          mWrap.appendChild(el("div", "cell-sub", "No containers in this namespace yet — you can enroll them anytime."));
          return;
        }
        cids.forEach((cid) => {
          const lbl = el("label", "peer-chip-check");
          const ck = el("input");
          ck.type = "checkbox";
          ck.value = cid;
          lbl.appendChild(ck);
          lbl.appendChild(el("span", "", cid));
          mWrap.appendChild(lbl);
          refs.checks.push(ck);
        });
      }
      refs.ns.addEventListener("change", drawMembers);
      drawMembers();
      body.appendChild(fieldBlock("Initial Member Containers", mWrap));
    }, async () => {
      await api("/api/networks", "POST", {
        namespace_id: refs.ns.value,
        name: refs.name.value.trim(),
        mode: refs.mode.value,
        description: refs.desc.value.trim(),
        members: refs.checks.filter((c) => c.checked).map((c) => c.value),
      });
      toast("Created network '" + refs.name.value.trim() + "'", "ok");
      await loadAndRenderNetworks();
      await refreshAll();
    }, { wide: false, submitLabel: "Create Network" });
  }

  function openAddPeerLinkModal(netData) {
    const nets = netData.networks || [];
    if (!nets.length) {
      toast("Create a network first!", "err");
      openCreateNetworkModal(netData.namespaces || [], netData.containers_by_ns || {});
      return;
    }
    const byNs = netData.containers_by_ns || {};
    const refs = {};
    openCustomModal("Connect Containers Inside Same Namespace (Peer Link)", (body) => {
      refs.net = makeSelect(nets.map((n) => ({ value: n.namespace + "::" + n.id, label: n.namespace + " / " + n.name })), nets[0].namespace + "::" + nets[0].id);
      const srcSel = el("select", "input-ctrl");
      const tgtSel = el("select", "input-ctrl");
      refs.src = srcSel;
      refs.tgt = tgtSel;

      function syncContainers() {
        const [nid] = refs.net.value.split("::");
        const cids = byNs[nid] || [];
        [srcSel, tgtSel].forEach((sel, idx) => {
          sel.innerHTML = "";
          if (!cids.length) {
            const o = el("option", "", "(no containers in " + nid + ")");
            o.value = "";
            sel.appendChild(o);
            return;
          }
          cids.forEach((cid, ci) => {
            const o = el("option", "", cid);
            o.value = cid;
            if (ci === idx && cids.length > 1) o.selected = true;
            sel.appendChild(o);
          });
        });
      }
      refs.net.addEventListener("change", syncContainers);
      syncContainers();

      body.appendChild(fieldBlock("Target Network", refs.net));
      const g2 = el("div", "wiz-grid-2");
      g2.appendChild(fieldBlock("Source Container (e.g. claude-code)", srcSel));
      g2.appendChild(fieldBlock("Target Container (same namespace)", tgtSel));
      body.appendChild(g2);

      const gP = el("div", "wiz-grid-2");
      refs.ports = makeInput("8000", "e.g. 8000, 8080");
      refs.proto = makeSelect([{ value: "TCP", label: "TCP" }, { value: "HTTP", label: "HTTP" }, { value: "UDP", label: "UDP" }], "TCP");
      gP.appendChild(fieldBlock("Allowed Loopback Port(s)", refs.ports));
      gP.appendChild(fieldBlock("Protocol", refs.proto));
      body.appendChild(gP);

      const chks = el("div", "settings-checks");
      const mkChk = (label, checked) => {
        const c = el("input"); c.type = "checkbox"; c.checked = checked;
        const l = el("label", "check-row"); l.appendChild(c); l.appendChild(el("span", "", label));
        chks.appendChild(l); return c;
      };
      refs.mcp = mkChk("Allow intra-namespace MCP Mesh tool access (scoped token)", true);
      refs.bidir = mkChk("Bidirectional (both containers can initiate connection)", false);
      refs.exchange = mkChk("Create dedicated peer-exchange folder for this pair", true);
      body.appendChild(chks);
      body.appendChild(el("div", "help-note", "Strict security rule: cross-namespace peer links are always blocked. To let Claude reach another app, place both containers inside the same namespace (e.g. ai-agents)."));
    }, async () => {
      const [nid, netId] = refs.net.value.split("::");
      await api("/api/networks/" + encodeURIComponent(nid) + "/" + encodeURIComponent(netId) + "/peers", "POST", {
        source: refs.src.value,
        target: refs.tgt.value,
        ports: refs.ports.value,
        protocol: refs.proto.value,
        allow_mcp: refs.mcp.checked,
        bidirectional: refs.bidir.checked,
        exchange_folder: refs.exchange.checked,
      });
      toast("Connected " + refs.src.value + " -> " + refs.tgt.value + " on " + netId, "ok");
      await loadAndRenderNetworks();
    }, { wide: false, submitLabel: "Add Peer Link" });
  }

  async function loadAndRenderNetworks() {
    const data = await api("/api/networks");
    state.lastNetworks = data;
    document.getElementById("nav-count-networks").textContent = String((data.networks || []).length);

    const topoWrap = document.getElementById("network-topology-wrap");
    if (topoWrap) {
      topoWrap.innerHTML = "";
      topoWrap.appendChild(buildTopologySvg(data));
    }

    const listWrap = document.getElementById("networks-list-container");
    if (!listWrap) return;
    listWrap.innerHTML = "";
    const nets = data.networks || [];
    if (!nets.length) {
      listWrap.appendChild(el("div", "empty-cell", "No intra-namespace networks defined yet. Click 'Create Network' to connect containers (for example inside ai-agents or tifalab-eco)."));
      return;
    }
    nets.forEach((net) => {
      const card = el("div", "net-card");
      const head = el("div", "net-card-head");
      const left = el("div");
      left.appendChild(el("div", "cell-title", net.name + " (" + net.id + ")"));
      left.appendChild(el("div", "cell-sub", net.namespace + " · " + net.mode + " · " + (net.virtual_subnet || "")));
      head.appendChild(left);
      const btns = el("div", "row-actions");
      btns.appendChild(makeActionBtn("FW Rules", "shield", "btn-secondary", () => {
        openCustomModal("Network Firewall Rules — " + net.id, (b) => {
          b.appendChild(el("pre", "code-box", (net.firewall_commands || []).join("\n")));
        }, null, { wide: true, hideSubmit: true });
      }));
      btns.appendChild(makeActionBtn("Delete", "trash", "btn-danger", async () => {
        await api("/api/networks/" + encodeURIComponent(net.namespace) + "/" + encodeURIComponent(net.id), "DELETE");
        toast("Deleted network " + net.id, "ok");
        await loadAndRenderNetworks();
      }));
      head.appendChild(btns);
      card.appendChild(head);

      const mRow = el("div", "net-members-row");
      mRow.appendChild(el("span", "cell-sub", "Members:"));
      (net.members || []).forEach((m) => mRow.appendChild(el("span", "badge badge-info", m)));
      if (!(net.members || []).length) mRow.appendChild(el("span", "cell-sub", "(none)"));
      card.appendChild(mRow);

      (net.peer_links || []).forEach((l) => {
        const lr = el("div", "net-link-row");
        const arrow = l.bidirectional ? " ⇄ " : " → ";
        lr.appendChild(el("span", "net-link-route", l.source + arrow + l.target +
          (l.ports && l.ports.length ? " :" + l.ports.join(",") : "") +
          (l.allow_mcp ? " [MCP]" : "") +
          (l.exchange_dir ? " [Share]" : "")));
        lr.appendChild(makeActionBtn("Unlink", "close", "btn-danger", async () => {
          await api("/api/networks/" + encodeURIComponent(net.namespace) + "/" + encodeURIComponent(net.id) + "/peers/" + encodeURIComponent(l.id), "DELETE");
          toast("Removed link " + l.source + " -> " + l.target, "ok");
          await loadAndRenderNetworks();
        }));
        card.appendChild(lr);
      });
      listWrap.appendChild(card);
    });
  }

  // ---------------- 7. ENHANCED NAMESPACES TAB ----------------
  function renderNamespaces(data) {
    const list = data.namespaces || [];
    document.getElementById("nav-count-namespaces").textContent = String(list.length);
    const rows = list.map((item) => {
      const p = item.policy || {};
      const tr = el("tr");
      const nTd = el("td");
      nTd.appendChild(nsBadgeNode(p.id, p.badge_color));
      nTd.appendChild(el("div", "cell-sub", p.display_name || ""));
      tr.appendChild(nTd);
      tr.appendChild(el("td", "", p.trust_class || "-"));
      const vols = (p.shared_volumes || []).map((v) => v.name + ":" + v.mode).join(", ") || "Isolated";
      tr.appendChild(el("td", "cell-sub", vols + " · " + (item.networks_count || 0) + " net / " + (item.peer_links_count || 0) + " peer"));
      tr.appendChild(el("td", "", (p.network_zone && p.network_zone.mode) || "-"));
      tr.appendChild(el("td", "mono", ((p.resource_quota && p.resource_quota.max_total_ram_mb) || 0) + " MB · " + ((p.resource_quota && p.resource_quota.max_active_procs) || 0) + "p"));
      const cnames = (item.containers || []).map((c) => c.meta.id).join(", ") || "0";
      tr.appendChild(el("td", "cell-sub", cnames));
      const aTd = el("td");
      const aw = el("div", "row-actions");
      aw.appendChild(makeActionBtn("ACL/FW Script", "shield", "btn-secondary", async () => {
        const res = await api("/api/namespaces/" + encodeURIComponent(p.id) + "/acl-plan");
        openCustomModal("ACL & Firewall Hardening Script — " + p.id, (b) => {
          b.appendChild(el("div", "help-note",
            "AppContainer SID: " + (res.acl.resolved_sid || "(placeholder — run CreateAppContainerProfile once)") +
            " · " + (res.acl.explicit_denies || []).length + " NTFS DENYs · " + (res.firewall.rules || []).length + " FW rules"));
          b.appendChild(el("pre", "code-box", res.combined_ps1_script || ""));
          const row = el("div", "btn-row-tight");
          row.appendChild(makeActionBtn("Copy Script", "copy", "btn-primary", async () => {
            try { await navigator.clipboard.writeText(res.combined_ps1_script || ""); toast("Copied PowerShell script", "ok"); }
            catch (_) { toast("Copy blocked by browser context", "err"); }
          }));
          row.appendChild(makeActionBtn("Download .ps1", "download", "btn-secondary", () => {
            const blob = new Blob([res.combined_ps1_script || ""], { type: "text/plain;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = "tifalab_harden_" + p.id + ".ps1";
            a.click();
            URL.revokeObjectURL(url);
          }));
          b.appendChild(row);
        }, null, { wide: true, hideSubmit: true });
      }));
      aw.appendChild(makeActionBtn("Quota", "sliders", "btn-secondary", () => openEditNamespaceModal(p)));
      aw.appendChild(makeActionBtn("Audit", "eye", "btn-secondary", async () => {
        const res = await api("/api/namespaces/" + encodeURIComponent(p.id) + "/audit");
        openCustomModal("Namespace Audit & Quarantine — " + p.id, (b) => {
          b.appendChild(el("div", "field-label", "Quarantine Imports (" + (res.quarantine_files || []).length + ")"));
          if ((res.quarantine_files || []).length) {
            res.quarantine_files.forEach((qf) => b.appendChild(el("div", "audit-item", qf.name + " (" + fmtBytes(qf.bytes) + ")")));
          } else {
            b.appendChild(el("div", "cell-sub", "No quarantined files waiting."));
          }
          b.appendChild(el("div", "field-label", "Audit Events (" + (res.audit || []).length + ")"));
          (res.audit || []).slice(0, 40).forEach((ev) => {
            b.appendChild(el("div", "audit-item", (ev.ts || "").slice(0, 19) + " · " + ev.event + " · " + JSON.stringify(ev).slice(0, 140)));
          });
        }, null, { wide: true, hideSubmit: true });
      }));
      aTd.appendChild(aw);
      tr.appendChild(aTd);
      return tr;
    });
    clearAndFill("tbody-namespaces", rows, "No namespaces initialized. Click 'Init Default 4'.", 7);
  }

  function openEditNamespaceModal(pol) {
    const rq = pol.resource_quota || {};
    const nz = pol.network_zone || {};
    const refs = {};
    openCustomModal("Edit Namespace — " + pol.id, (body) => {
      const g = el("div", "wiz-grid-3");
      refs.ram = makeInput(rq.max_total_ram_mb || 1200, "1200", "number");
      refs.procs = makeInput(rq.max_active_procs || 24, "24", "number");
      refs.disk = makeInput(rq.max_disk_mb || 4096, "4096", "number");
      g.appendChild(fieldBlock("Max Total RAM (MB)", refs.ram));
      g.appendChild(fieldBlock("Max Active Processes", refs.procs));
      g.appendChild(fieldBlock("Max Disk (MB)", refs.disk));
      body.appendChild(g);
      refs.mode = makeSelect([
        { value: "internal-mesh", label: "internal-mesh" },
        { value: "controlled-http", label: "controlled-http" },
        { value: "deny-all", label: "deny-all" },
        { value: "vm-disabled", label: "vm-disabled" },
      ], nz.mode || "deny-all");
      refs.allowlist = makeInput((nz.egress_allowlist || []).join(", "), "api.anthropic.com");
      body.appendChild(fieldBlock("Network Zone Mode", refs.mode));
      body.appendChild(fieldBlock("Egress Allowlist", refs.allowlist));
      refs.denyOther = el("input"); refs.denyOther.type = "checkbox"; refs.denyOther.checked = Boolean((pol.os_principal || {}).deny_other_namespaces !== false);
      const l1 = el("label", "check-row"); l1.appendChild(refs.denyOther); l1.appendChild(el("span", "", "Explicitly deny access to other namespaces (NTFS /deny plan)"));
      body.appendChild(l1);
    }, async () => {
      await api("/api/namespaces/" + encodeURIComponent(pol.id) + "/update", "POST", {
        resource_quota: { max_total_ram_mb: Number(refs.ram.value), max_active_procs: Number(refs.procs.value), max_disk_mb: Number(refs.disk.value) },
        network_zone: { mode: refs.mode.value, egress_allowlist: refs.allowlist.value },
        deny_other_namespaces: refs.denyOther.checked,
      });
      toast("Updated namespace " + pol.id, "ok");
      await refreshAll(true);
    }, { wide: false, submitLabel: "Save Quota" });
  }

  async function copyTextSafe(text, fallbackInput) {
    if (!text) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* fall through to legacy copy */ }
    if (fallbackInput) {
      try {
        fallbackInput.focus();
        fallbackInput.select();
        return document.execCommand("copy");
      } catch (_) { return false; }
    }
    return false;
  }

  function openCreateNamespaceModal() {
    const refs = {};
    openCustomModal("Create Custom Namespace", (body) => {
      const g = el("div", "wiz-grid-2");
      const idRow = el("div", "path-row hash-id-row");
      refs.id = makeInput("", "Generating hash…");
      refs.id.readOnly = true;
      refs.id.setAttribute("aria-readonly", "true");
      refs.id.classList.add("hash-id-input");
      const copyBtn = makeActionBtn("Copy", "copy", "btn-secondary", async () => {
        const val = refs.id.value.trim();
        if (!val) { toast("Namespace ID is still generating", "warn"); return; }
        const ok = await copyTextSafe(val, refs.id);
        toast(ok ? "Copied namespace ID: " + val : "Copy blocked by browser context", ok ? "ok" : "err");
      });
      copyBtn.disabled = true;
      idRow.appendChild(refs.id);
      idRow.appendChild(copyBtn);

      refs.name = makeInput("", "My Team Workspace");
      refs.tclass = makeSelect([
        { value: "ai-agent", label: "ai-agent" },
        { value: "third-party-verified", label: "third-party-verified" },
        { value: "first-party-signed", label: "first-party-signed" },
        { value: "untrusted", label: "untrusted (VM)" },
      ], "ai-agent");
      refs.mode = makeSelect([
        { value: "internal-mesh", label: "internal-mesh" },
        { value: "controlled-http", label: "controlled-http" },
        { value: "deny-all", label: "deny-all" },
      ], "controlled-http");
      refs.ram = makeInput(1200, "1200", "number");
      refs.procs = makeInput(24, "24", "number");
      g.appendChild(fieldBlock("Namespace ID", idRow, "Immutable SHA-256 hash (read-only)."));
      g.appendChild(fieldBlock("Display Name", refs.name));
      g.appendChild(fieldBlock("Trust Class", refs.tclass));
      g.appendChild(fieldBlock("Network Zone", refs.mode));
      g.appendChild(fieldBlock("Max Total RAM (MB)", refs.ram));
      g.appendChild(fieldBlock("Max Active Procs", refs.procs));
      body.appendChild(g);

      api("/api/namespaces/new-id").then((res) => {
        if (!refs.id.isConnected) return;
        refs.id.value = res.id || "";
        copyBtn.disabled = !refs.id.value;
      }).catch((err) => {
        if (!refs.id.isConnected) return;
        refs.id.placeholder = "Hash generation failed";
        toast(err.message || "Failed to generate namespace ID", "err");
      });
    }, async () => {
      const generatedId = refs.id.value.trim();
      if (!generatedId) {
        throw new Error("Namespace ID hash is not ready yet.");
      }
      await api("/api/namespaces/create", "POST", {
        id: generatedId,
        display_name: refs.name.value.trim(),
        trust_class: refs.tclass.value,
        network_mode: refs.mode.value,
        max_total_ram_mb: Number(refs.ram.value) || 1200,
        max_active_procs: Number(refs.procs.value) || 24,
      });
      toast("Created namespace " + generatedId, "ok");
      await refreshAll(true);
    }, { wide: false, submitLabel: "Create Namespace" });
  }

  // ---------------- 8. DEDICATED VAULTS TABLE ----------------
  async function loadAndRenderDedicatedVaults() {
    const res = await api("/api/vault/dedicated");
    const rows = (res.vaults || []).map((v) => {
      const tr = el("tr");
      tr.appendChild(el("td", "cell-title", v.name + " (" + v.id + ")"));
      const tdNs = el("td");
      tdNs.appendChild(nsBadgeNode(v.namespace));
      tr.appendChild(tdNs);
      const tdW = el("td");
      tdW.appendChild(el("div", "mono", v.work_mode.toUpperCase() + " · " + fmtBytes(v.work_bytes)));
      tdW.appendChild(el("div", "cell-sub", v.work_dir));
      tr.appendChild(tdW);
      const tdO = el("td");
      tdO.appendChild(el("div", "mono", fmtBytes(v.output_bytes)));
      tdO.appendChild(el("div", "cell-sub", v.output_dir));
      tr.appendChild(tdO);
      const totalMb = ((v.container_bytes + v.work_bytes + v.output_bytes) / (1024 * 1024)).toFixed(1);
      tr.appendChild(el("td", "mono", totalMb + " / " + v.volume_max_mb + " MB"));
      const tdA = el("td");
      tdA.appendChild(makeActionBtn("Configure", "sliders", "btn-secondary", () => {
        const match = (state.lastUniversal && state.lastUniversal.containers || []).find((c) => c.id === v.id);
        if (match) openContainerConfigModal(match);
      }));
      tr.appendChild(tdA);
      return tr;
    });
    clearAndFill("tbody-dedicated-vaults", rows, "No universal containers with dedicated vaults yet.", 6);
  }

  // ---------------- 9. SETTINGS & CONTAINMENT PROBES ----------------
  function renderProbesInto(target, report) {
    target.innerHTML = "";
    const sum = report.summary || {};
    const head = el("div", "btn-row-tight");
    head.appendChild(el("span", "badge " + (sum.gaps_or_partial === 0 && sum.action_needed === 0 ? "badge-ok" : "badge-warn"), sum.grade || "Done"));
    head.appendChild(el("span", "cell-sub", report.app_id + " · " + (report.namespace || "legacy")));
    target.appendChild(head);
    (report.probes || []).forEach((p) => {
      const row = el("div", "probe-row");
      row.appendChild(el("span", "mono", p.id));
      const mid = el("div");
      mid.appendChild(el("div", "probe-title", p.title));
      mid.appendChild(el("div", "probe-ev", p.evidence));
      if (p.remediation) mid.appendChild(el("div", "probe-rem", "Fix: " + p.remediation));
      row.appendChild(mid);
      const bCls = p.status === "PASS" ? "badge-ok" : (p.status === "SKIP" || p.status === "INFO") ? "badge-muted" : p.status === "FAIL" ? "badge-danger" : "badge-warn";
      row.appendChild(el("span", "badge " + bCls, p.status));
      target.appendChild(row);
    });
  }

  function refreshProbeSelect(uData) {
    const sel = document.getElementById("probe-container-select");
    if (!sel) return;
    const prev = sel.value;
    const cs = (uData && uData.containers) || [];
    sel.innerHTML = "";
    if (!cs.length) {
      const o = el("option", "", "(no containers)");
      o.value = "";
      sel.appendChild(o);
      return;
    }
    cs.forEach((c) => {
      const o = el("option", "", c.id + (c.namespace ? " (" + c.namespace + ")" : ""));
      o.value = c.id;
      if (c.id === prev) o.selected = true;
      sel.appendChild(o);
    });
  }

  async function loadAndRenderSettings() {
    const res = await api("/api/settings/engine");
    const s = res.settings || {};
    document.getElementById("set-scan-ns").checked = Boolean(s.scan_namespaces);
    document.getElementById("set-show-legacy").checked = Boolean(s.show_legacy_flat);
    document.getElementById("set-poll-ms").value = String(s.poll_interval_ms || 2500);
    document.getElementById("set-default-iso").value = s.default_isolation || "low-il";
    document.getElementById("set-default-ns").value = s.default_namespace || "ai-agents";
    document.getElementById("set-verify-sig").checked = Boolean(s.verify_sig_on_launch);
    document.getElementById("set-hardlink").checked = Boolean(s.default_hardlink_images);
    document.getElementById("set-kill-job").checked = Boolean(s.require_kill_on_job_close);
    document.getElementById("set-shred-q").checked = Boolean(s.auto_shred_quarantine);
    document.getElementById("set-env-allowlist").value = (s.env_allowlist_keys || []).join("\n");
    document.getElementById("set-bridge-excludes").value = (s.bridge_excludes || []).join(", ");

    const rList = document.getElementById("settings-roots-list");
    rList.innerHTML = "";
    (res.roots || []).forEach((rp, idx) => {
      const chip = el("div", "root-chip");
      chip.appendChild(el("span", "", rp));
      if (idx > 0) {
        chip.appendChild(makeActionBtn("Remove", "close", "btn-danger", async () => {
          await api("/api/universal/roots/remove", "POST", { path: rp });
          toast("Removed root " + rp, "ok");
          await loadAndRenderSettings();
          await refreshAll(true);
        }));
      } else {
        chip.appendChild(el("span", "badge badge-muted", "engine"));
      }
      rList.appendChild(chip);
    });
    if (state.lastUniversal) refreshProbeSelect(state.lastUniversal);
  }

  // ---------------- 10. WIRE STUDIO BUTTONS ----------------
  function bindStudioEvents() {
    const on = (id, fn) => {
      const n = document.getElementById(id);
      if (n) n.addEventListener("click", fn);
    };
    const replaceClick = (id, fn) => {
      const n = document.getElementById(id);
      if (!n) return;
      const clone = n.cloneNode(true);
      n.parentNode.replaceChild(clone, n);
      clone.addEventListener("click", fn);
    };

    // Quick workflow bars
    on("btn-quick-create-image", () => openCreateImageWizard("exe"));
    on("btn-quick-create-container", () => openNewContainerWizard());
    on("btn-quick-open-networks", () => switchTab("networks"));
    on("btn-u-wizard-image", () => openCreateImageWizard("exe"));
    on("btn-u-wizard-container", () => openNewContainerWizard());
    on("btn-u-wizard-network", () => switchTab("networks"));
    on("btn-img-create-uni", () => openCreateImageWizard("exe"));

    // Upgrade Universal Apps header buttons to clear wizards
    replaceClick("btn-u-convert-exe", () => openCreateImageWizard("exe"));
    replaceClick("btn-u-download-url", () => openNewContainerWizard());

    // Networks & Peers buttons
    on("btn-net-create", async () => {
      const data = state.lastNetworks || (await api("/api/networks"));
      openCreateNetworkModal(data.namespaces || [], data.containers_by_ns || {});
    });
    on("btn-net-add-peer", async () => {
      const data = state.lastNetworks || (await api("/api/networks"));
      openAddPeerLinkModal(data);
    });

    // Namespaces
    on("btn-ns-create", () => openCreateNamespaceModal());

    // Settings
    on("btn-set-add-root", async () => {
      try {
        const res = await api("/api/universal/roots/browse", "POST", {});
        if (!res.cancelled && res.added) {
          toast("Added root " + res.added, "ok");
          await loadAndRenderSettings();
          await refreshAll(true);
        }
      } catch (err) { toast(err.message, "err"); }
    });
    on("btn-save-engine-settings", async () => {
      try {
        await api("/api/settings/engine", "POST", {
          scan_namespaces: document.getElementById("set-scan-ns").checked,
          show_legacy_flat: document.getElementById("set-show-legacy").checked,
          poll_interval_ms: Number(document.getElementById("set-poll-ms").value) || 2500,
          default_isolation: document.getElementById("set-default-iso").value,
          default_namespace: document.getElementById("set-default-ns").value.trim(),
          verify_sig_on_launch: document.getElementById("set-verify-sig").checked,
          default_hardlink_images: document.getElementById("set-hardlink").checked,
          require_kill_on_job_close: document.getElementById("set-kill-job").checked,
          auto_shred_quarantine: document.getElementById("set-shred-q").checked,
          env_allowlist_keys: document.getElementById("set-env-allowlist").value,
          bridge_excludes: document.getElementById("set-bridge-excludes").value,
        });
        document.getElementById("set-save-status").textContent = "Saved!";
        toast("Engine settings saved", "ok");
        await refreshAll(true);
      } catch (err) { toast(err.message, "err"); }
    });
    on("btn-run-probes", async () => {
      const aid = document.getElementById("probe-container-select").value;
      if (!aid) { toast("Select a container first", "err"); return; }
      const box = document.getElementById("settings-probes-body");
      box.innerHTML = "";
      box.appendChild(el("div", "cell-sub", "Running INV-01..INV-10 probes on " + aid + "..."));
      try {
        const res = await api("/api/universal/containers/" + encodeURIComponent(aid) + "/probes", "POST", {});
        renderProbesInto(box, res.report);
      } catch (err) { toast(err.message, "err"); }
    });
  }

  window.TifaLabStudio = {
    openCreateImageWizard,
    openNewContainerWizard,
    openContainerConfigModal,
    openUniversalImageInspector,
    renderUniversal,
    renderUniversalImagesInImagesTab,
    renderNamespaces,
    loadAndRenderNetworks,
    loadAndRenderDedicatedVaults,
    loadAndRenderSettings,
    refreshProbeSelect,
  };

  bindStudioEvents();
})();
