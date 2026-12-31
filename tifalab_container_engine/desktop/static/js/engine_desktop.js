(function () {
  "use strict";

  const state = {
    activeTab: "containers",
    live: true,
    timer: null,
    inFlight: false,
    modalSubmit: null,
    selectedImage: null,
    selectedImageData: null,
    selectedLayerIdx: 0,
    inspTab: "layer",
  };

  const TAB_TITLES = {
    containers: "Containers",
    meshmap: "Container Mesh Map",
    images: "Images & .common",
    universal: "Universal Apps",
    networks: "Networks & Peers",
    namespaces: "Namespaces (Groups)",
    vault: "Volumes & Local-S3",
    mcp: "MCP Mesh & Audit",
    telemetry: "Performance & Logs",
    settings: "License & Settings",
  };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgIcon(name, size) {
    const ns = "http://www.w3.org/2000/svg";
    const s = document.createElementNS(ns, "svg");
    s.setAttribute("width", String(size || 13));
    s.setAttribute("height", String(size || 13));
    const u = document.createElementNS(ns, "use");
    u.setAttribute("href", "/static/assets/icons/icons.svg#icon-" + name);
    s.appendChild(u);
    return s;
  }

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v >= 1024 * 1024 * 1024) return (v / (1024 * 1024 * 1024)).toFixed(2) + " GB";
    if (v >= 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + " MB";
    if (v >= 1024) return (v / 1024).toFixed(1) + " KB";
    return v + " B";
  }

  function shortSha(s) {
    if (!s) return "-";
    return String(s).slice(0, 12) + "...";
  }

  function toast(msg, kind) {
    const stack = document.getElementById("toast-stack");
    const t = el("div", "toast" + (kind === "ok" ? " is-ok" : kind === "err" ? " is-err" : ""), msg);
    stack.appendChild(t);
    setTimeout(() => t.remove(), 3800);
  }

  async function api(path, method, body) {
    const opts = { method: method || "GET", headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json();
    if (!resp.ok || data.success === false) {
      throw new Error(data.error || "Request failed (" + resp.status + ")");
    }
    return data;
  }

  function clearAndFill(tbodyId, rows, emptyText, colSpan) {
    const tb = document.getElementById(tbodyId);
    tb.innerHTML = "";
    if (!rows.length) {
      const tr = el("tr");
      const td = el("td", "empty-cell", emptyText);
      td.colSpan = colSpan;
      tr.appendChild(td);
      tb.appendChild(tr);
      return;
    }
    rows.forEach((r) => tb.appendChild(r));
  }

  function openModal(title, fields, onSubmit, opts) {
    document.getElementById("modal-title").textContent = title;
    const card = document.querySelector(".modal-card");
    if (card) card.classList.toggle("is-wide", Boolean(opts && opts.wide));
    const submitBtn = document.getElementById("btn-modal-submit");
    if (submitBtn) {
      submitBtn.textContent = (opts && opts.submitLabel) || "Confirm";
      submitBtn.classList.toggle("is-hidden", Boolean(opts && opts.hideSubmit));
    }
    const body = document.getElementById("modal-body");
    body.innerHTML = "";
    const inputs = {};
    fields.forEach((f) => {
      const lbl = el("label", "field-label", f.label);
      const inp = el("input", "input-ctrl");
      inp.type = f.type || "text";
      inp.placeholder = f.placeholder || "";
      inp.value = f.value || "";
      body.appendChild(lbl);
      body.appendChild(inp);
      inputs[f.key] = inp;
    });
    state.modalSubmit = async () => {
      const vals = {};
      Object.keys(inputs).forEach((k) => { vals[k] = inputs[k].value; });
      await onSubmit(vals);
      closeModal();
    };
    document.getElementById("modal-backdrop").classList.remove("is-hidden");
  }

  function openCustomModal(title, buildFn, onSubmit, opts) {
    document.getElementById("modal-title").textContent = title;
    const card = document.querySelector(".modal-card");
    if (card) card.classList.toggle("is-wide", Boolean(!opts || opts.wide !== false));
    const submitBtn = document.getElementById("btn-modal-submit");
    if (submitBtn) {
      submitBtn.textContent = (opts && opts.submitLabel) || "Save";
      submitBtn.classList.toggle("is-hidden", Boolean(opts && opts.hideSubmit));
    }
    const body = document.getElementById("modal-body");
    body.innerHTML = "";
    buildFn(body);
    state.modalSubmit = onSubmit ? async () => {
      const keepOpen = await onSubmit();
      if (keepOpen !== true) closeModal();
    } : null;
    document.getElementById("modal-backdrop").classList.remove("is-hidden");
  }

  function closeModal() {
    document.getElementById("modal-backdrop").classList.add("is-hidden");
    const card = document.querySelector(".modal-card");
    if (card) card.classList.remove("is-wide");
    const submitBtn = document.getElementById("btn-modal-submit");
    if (submitBtn) {
      submitBtn.textContent = "Confirm";
      submitBtn.classList.remove("is-hidden");
    }
    state.modalSubmit = null;
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.getElementById("page-title").textContent = TAB_TITLES[tab] || tab;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("is-active", p.id === "panel-" + tab);
    });
    refreshAll();
  }

  function renderOverview(ov) {
    const ver = ov.engine.version || "";
    document.getElementById("sidebar-abi").textContent = ver ? (ver + " · " + ov.engine.abi) : ov.engine.abi;
    if (ver) document.title = "TifaLAB Engine Desktop · " + ver;
    document.getElementById("nav-count-containers").textContent = ov.counts.apps_total;
    document.getElementById("nav-count-images").textContent = ov.counts.images_total;
    document.getElementById("nav-count-vault").textContent = ov.counts.vault_objects;

    const dc = document.getElementById("badge-disk-class");
    dc.textContent = ov.disk_profile.disk_class.toUpperCase();
    dc.className = "badge " + (ov.disk_profile.disk_class === "ssd" ? "badge-info" : "badge-warn");

    const tk = document.getElementById("badge-trust-key");
    if (ov.engine.has_pub_key) {
      tk.textContent = "Ed25519: " + ov.engine.pub_key_name;
      tk.className = "badge badge-ok";
    } else {
      tk.textContent = "No Trust Key";
      tk.className = "badge badge-warn";
    }

    const used = ov.governor.host_used_mb || 0;
    const total = ov.governor.host_total_mb || 1;
    const pct = Math.min(100, Math.round((used / total) * 100));
    document.getElementById("top-ram-text").textContent = used.toFixed(0) + " / " + total.toFixed(0) + " MB (" + pct + "%)";
    const fill = document.getElementById("top-ram-fill");
    fill.style.width = pct + "%";
    fill.className = "progress-fill" + (pct >= 90 ? " is-danger" : pct >= 78 ? " is-warn" : "");

    document.getElementById("kpi-running").textContent = (ov.counts.apps_running || 0) + (ov.counts.universal_running || 0);
    const verified = ov.counts.apps_verified !== undefined ? ov.counts.apps_verified : ov.counts.apps_healthy;
    document.getElementById("kpi-total-sub").textContent =
      ov.counts.apps_total + " .tflc (" + verified + " verified) · " + (ov.counts.universal_total || 0) + " universal";
    const totalRam = (ov.engine.self.uss_mb || 0) + (ov.counts.universal_ram_mb || 0);
    document.getElementById("kpi-engine-ram").textContent = totalRam.toFixed(1) + " MB";
    document.getElementById("kpi-engine-cpu").textContent =
      ov.engine.self.cpu_pct.toFixed(1) + "% CPU · " + (ov.counts.universal_ram_mb || 0).toFixed(1) + " MB universal";
    document.getElementById("kpi-common-size").textContent =
      (ov.counts.namespaces_total || 0) + " NS / " + (ov.counts.networks_total || 0) + " Nets";
    const nsNetSub = document.getElementById("kpi-ns-net-sub");
    if (nsNetSub) nsNetSub.textContent = "Shared .common: " + fmtBytes(ov.disk_bytes.common);
    const netBadge = document.getElementById("nav-count-networks");
    if (netBadge && ov.counts.networks_total !== undefined) netBadge.textContent = String(ov.counts.networks_total);
    document.getElementById("kpi-vault-objs").textContent = ov.counts.vault_objects;
    document.getElementById("kpi-vault-size").textContent = fmtBytes(ov.vault.physical_bytes) + " physical";

    document.getElementById("set-root").textContent = ov.engine.root;
    const hw = ov.host_hw;
    document.getElementById("set-abi").textContent = hw
      ? (ov.engine.abi + " · " + hw.cpu_cores_logical + " cores · " + (hw.ram_total_mb / 1024).toFixed(1) + " GB RAM · " + hw.disk_free_gb + " GB free")
      : ov.engine.abi;
    document.getElementById("set-pub-key").textContent = ov.engine.pub_key_name || "none";
    document.getElementById("status-right").textContent = "Last sync: " + new Date().toLocaleTimeString();

    if (ov.settings && ov.settings.poll_interval_ms && ov.settings.poll_interval_ms !== state.pollMs) {
      state.pollMs = ov.settings.poll_interval_ms;
      if (state.timer) clearInterval(state.timer);
      state.timer = setInterval(() => { if (state.live) refreshAll(); }, state.pollMs);
    }
  }

  function makeActionBtn(label, iconName, cls, onClick) {
    const b = el("button", "btn btn-xs " + cls);
    b.type = "button";
    b.appendChild(svgIcon(iconName, 12));
    b.appendChild(el("span", "", label));
    b.addEventListener("click", onClick);
    return b;
  }

  function renderContainers(list) {
    const rows = list.map((c) => {
      const tr = el("tr");

      // Status
      const tdSt = el("td");
      const stBadge = el("span", "badge " + (c.running ? "badge-ok" : "badge-muted"), c.running ? "Running" : "Stopped");
      tdSt.appendChild(stBadge);
      if (c.ui_open && c.running) {
        tdSt.appendChild(el("div", "cell-sub", "UI open"));
      }
      tr.appendChild(tdSt);

      // App name
      const tdName = el("td");
      tdName.appendChild(el("div", "cell-title", c.name));
      tdName.appendChild(el("div", "cell-sub", c.id + " v" + c.version + " · " + fmtBytes(c.bundle_bytes)));
      tr.appendChild(tdName);

      // Mode / Egress
      const tdMode = el("td");
      tdMode.appendChild(el("span", "badge badge-info", c.gui_mode));
      tdMode.appendChild(el("div", "cell-sub", "egress: " + c.egress_mode));
      tr.appendChild(tdMode);

      // RAM
      const tdRam = el("td", "mono", c.running ? (c.stats.uss_mb.toFixed(1) + " / " + c.ram_cap_mb + " MB") : ("0 / " + c.ram_cap_mb + " MB"));
      tr.appendChild(tdRam);

      // CPU
      tr.appendChild(el("td", "mono", c.running ? (c.stats.cpu_pct.toFixed(1) + "%") : "-"));

      // Port / PID
      const tdPort = el("td", "mono");
      tdPort.textContent = c.running ? (c.url.replace("http://", "") + " / " + c.pid) : "-";
      tr.appendChild(tdPort);

      // Health
      const tdH = el("td");
      const hLabel = c.health_status === "stopped" ? (c.integrity_status === "verified" ? "verified" : "stopped") : c.health_status;
      const hCls = c.health_status === "healthy"
        ? "badge-ok"
        : (c.health_status === "stopped" && c.integrity_status === "verified")
          ? "badge-info"
          : c.health_status === "unverified" || c.health_status === "stopped"
            ? "badge-muted"
            : "badge-danger";
      tdH.appendChild(el("span", "badge " + hCls, hLabel));
      tr.appendChild(tdH);

      // Actions
      const tdAct = el("td");
      const wrap = el("div", "row-actions");
      if (!c.running) {
        wrap.appendChild(makeActionBtn("Start", "play", "btn-primary", () => containerAction(c.id, "start")));
      } else {
        wrap.appendChild(makeActionBtn("Open UI", "globe", "btn-secondary", () => containerAction(c.id, "open")));
        wrap.appendChild(makeActionBtn("Restart", "refresh", "btn-secondary", () => containerAction(c.id, "restart")));
        wrap.appendChild(makeActionBtn("Stop", "square", "btn-danger", () => containerAction(c.id, "stop")));
      }
      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      return tr;
    });
    clearAndFill("tbody-containers", rows, "No .tflc app bundles installed yet. Click 'Install Bundle' to add one.", 8);
  }

  async function containerAction(appId, action) {
    try {
      const res = await api("/api/containers/" + encodeURIComponent(appId) + "/" + action, "POST", {});
      if (action === "open") {
        toast("Opened " + res.url, "ok");
      } else {
        toast(appId + " -> " + action + " OK", "ok");
      }
      await refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function renderImages(data) {
    document.getElementById("nav-count-images").textContent = data.images.length;
    const imgRows = data.images.map((im) => {
      const tr = el("tr", "clickable-row");
      tr.addEventListener("click", () => openImageDetail(im.id, im.version));

      const tdN = el("td");
      tdN.appendChild(el("div", "cell-title", im.name));
      tdN.appendChild(el("div", "cell-sub", im.id + " · " + shortSha(im.sig_detail)));
      tr.appendChild(tdN);

      tr.appendChild(el("td", "mono", im.version));

      const tdUse = el("td");
      tdUse.appendChild(el("span", "badge " + (im.in_use ? "badge-ok" : "badge-muted"), im.in_use ? "IN USE" : "Unused"));
      tr.appendChild(tdUse);

      tr.appendChild(el("td", "mono", fmtBytes(im.bytes)));
      tr.appendChild(el("td", "mono", im.common_bytes > 0 ? fmtBytes(im.common_bytes) : "0 B"));
      tr.appendChild(el("td", "mono", String(im.layer_count || "-")));
      tr.appendChild(el("td", "", im.gui_mode));

      const tdS = el("td");
      tdS.appendChild(el("span", "badge " + (im.verified ? "badge-ok" : "badge-danger"), im.verified ? "Verified Ed25519" : "Unverified"));
      tr.appendChild(tdS);

      const tdAct = el("td");
      const btn = makeActionBtn("Inspect", "layers", "btn-secondary", (ev) => {
        ev.stopPropagation();
        openImageDetail(im.id, im.version);
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      return tr;
    });
    clearAndFill("tbody-images", imgRows, "No images stored.", 9);

    const commonRows = data.common_libs.map((l) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", l.key));
      tr.appendChild(el("td", "mono", l.file));
      tr.appendChild(el("td", "mono", fmtBytes(l.bytes)));
      tr.appendChild(el("td", "mono", shortSha(l.sha256)));
      return tr;
    });
    clearAndFill("tbody-common", commonRows, "No shared .common libraries registered.", 4);
  }

  function showImagesListView() {
    state.selectedImage = null;
    state.selectedImageData = null;
    document.getElementById("images-detail-view").classList.add("is-hidden");
    document.getElementById("images-list-view").classList.remove("is-hidden");
    document.getElementById("page-title").textContent = TAB_TITLES.images;
  }

  function switchInspTab(tab) {
    state.inspTab = tab;
    document.querySelectorAll(".insp-tab").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.insp === tab);
    });
    document.querySelectorAll(".insp-panel").forEach((p) => {
      p.classList.toggle("is-active", p.id === "insp-" + tab);
    });
  }

  function renderSelectedLayer() {
    const data = state.selectedImageData;
    if (!data || !data.layers.length) return;
    const layer = data.layers.find((l) => l.index === state.selectedLayerIdx) || data.layers[0];
    document.querySelectorAll(".layer-row").forEach((r) => {
      r.classList.toggle("is-selected", Number(r.dataset.idx) === layer.index);
    });
    document.getElementById("ld-inst").textContent = layer.instruction + " — " + layer.title;
    document.getElementById("ld-cmd").textContent = layer.command;
    document.getElementById("ld-size").textContent =
      fmtBytes(layer.bytes) + (layer.shared ? " (shared)" : "") + " · " + layer.file_count + " file(s)";
    document.getElementById("ld-digest").textContent = layer.digest || "(none)";
    document.getElementById("ld-desc").textContent = layer.description;

    const fRows = (layer.files || []).map((f) => {
      const tr = el("tr");
      const tdP = el("td", "mono", f.path);
      if (f.sha256) tdP.title = "sha256: " + f.sha256;
      tr.appendChild(tdP);
      tr.appendChild(el("td", "mono", fmtBytes(f.bytes)));
      return tr;
    });
    clearAndFill("tbody-ld-files", fRows, "Metadata / zero-byte layer (no bundle files copied).", 2);
  }

  function renderImageDetail(data) {
    state.selectedImageData = data;
    const im = data.image;
    document.getElementById("page-title").textContent = "Images / " + im.id;
    document.getElementById("img-det-crumb").textContent = im.id + ":" + im.version;
    document.getElementById("img-det-name").textContent = im.name;
    const useBadge = document.getElementById("img-det-inuse");
    useBadge.textContent = im.in_use ? ("IN USE · PID " + im.pid) : "Unused";
    useBadge.className = "badge " + (im.in_use ? "badge-ok" : "badge-muted");

    const sigBadge = document.getElementById("img-det-sig");
    sigBadge.textContent = im.verified ? ("Ed25519 Verified (" + im.key_id + ")") : "Signature FAILED";
    sigBadge.className = "badge " + (im.verified ? "badge-ok" : "badge-danger");

    document.getElementById("img-det-digest").textContent = shortSha(im.digest_sha256);
    document.getElementById("img-det-gui").textContent = im.gui_mode + " · " + im.arch.join(", ");
    document.getElementById("img-det-created").textContent = im.created_iso ? im.created_iso.slice(0, 10) : "-";
    document.getElementById("img-det-delta").textContent = fmtBytes(im.delta_bytes);
    document.getElementById("img-det-common").textContent = fmtBytes(im.common_bytes);
    document.getElementById("img-det-total-line").textContent =
      "Delta " + fmtBytes(im.delta_bytes) + " + Shared .common " + fmtBytes(im.common_bytes) +
      " = " + fmtBytes(im.total_effective_bytes) + " effective";

    // Hero actions wired to real container lifecycle
    renderDetailHeroActions(im);

    // Proportional Stacked Bar (real byte weights across bundle + .common)
    const bar = document.getElementById("img-stacked-bar");
    const leg = document.getElementById("img-bar-legend");
    bar.innerHTML = "";
    leg.innerHTML = "";
    const sizedLayers = data.layers.filter((l) => l.bytes > 0);
    const totalBar = sizedLayers.reduce((acc, l) => acc + l.bytes, 0) || 1;
    let colorIdx = 0;
    sizedLayers.forEach((l) => {
      const pct = Math.max(1.5, (l.bytes / totalBar) * 100);
      const cls = l.shared ? "seg-common" : ("seg-c" + (colorIdx++ % 6));
      const seg = el("div", "stacked-seg " + cls);
      seg.style.width = pct.toFixed(2) + "%";
      seg.title = l.title + " — " + fmtBytes(l.bytes) + " (" + ((l.bytes / totalBar) * 100).toFixed(1) + "%)";
      seg.addEventListener("click", () => {
        state.selectedLayerIdx = l.index;
        switchInspTab("layer");
        renderSelectedLayer();
      });
      bar.appendChild(seg);

      const li = el("span", "legend-item");
      li.appendChild(el("span", "legend-swatch " + cls));
      li.appendChild(el("span", "", l.title.replace("rootfs/", "") + " " + fmtBytes(l.bytes)));
      leg.appendChild(li);
    });

    // Left Layers List (Docker Desktop style)
    document.getElementById("img-layers-heading").textContent = "Layers (" + data.layers.length + ")";
    const listWrap = document.getElementById("img-layers-list");
    listWrap.innerHTML = "";
    const maxDelta = Math.max(1, ...data.layers.filter((l) => !l.shared).map((l) => l.bytes));
    data.layers.forEach((l) => {
      const row = el("div", "layer-row");
      row.dataset.idx = String(l.index);
      row.appendChild(el("div", "layer-idx", String(l.index)));

      const main = el("div", "layer-main");
      const line = el("div", "layer-title-line");
      const instCls = l.source_kind === "common" ? " is-common" : l.source_kind === "sign" ? " is-sign" : "";
      line.appendChild(el("span", "layer-inst" + instCls, l.instruction));
      line.appendChild(el("span", "layer-cmd", l.title));
      if (l.shared && l.bytes > 0) line.appendChild(el("span", "badge badge-warn", "shared"));
      main.appendChild(line);
      if (l.bytes > 0) {
        const track = el("div", "layer-mini-track");
        const fill = el("div", "layer-mini-fill" + (l.shared ? " is-common" : ""));
        fill.style.width = (l.shared ? 100 : Math.max(2, Math.round((l.bytes / maxDelta) * 100))) + "%";
        track.appendChild(fill);
        main.appendChild(track);
      }
      row.appendChild(main);
      row.appendChild(el("div", "layer-size", fmtBytes(l.bytes)));
      row.addEventListener("click", () => {
        state.selectedLayerIdx = l.index;
        switchInspTab("layer");
        renderSelectedLayer();
      });
      listWrap.appendChild(row);
    });

    // Build Recipe / Collection Pipeline + Dockerfile
    const pipeWrap = document.getElementById("img-pipeline-list");
    pipeWrap.innerHTML = "";
    (data.pipeline || []).forEach((st) => {
      const card = el("div", "pipe-step");
      card.appendChild(el("div", "pipe-num", st.step));
      const body = el("div", "");
      body.appendChild(el("div", "pipe-title", st.title));
      body.appendChild(el("div", "pipe-detail", st.detail));
      card.appendChild(body);
      pipeWrap.appendChild(card);
    });
    const dfBadge = document.getElementById("img-df-source");
    const dfBox = document.getElementById("img-dockerfile-box");
    if (data.dockerfile) {
      dfBadge.textContent = data.dockerfile.source;
      dfBadge.className = "badge badge-info";
      dfBox.textContent = data.dockerfile.content;
    } else if (im.gui_mode === "tkinter-native") {
      dfBadge.textContent = "Native OS GUI";
      dfBadge.className = "badge badge-warn";
      dfBox.textContent =
        "No OCI Dockerfile for " + im.id + " (" + im.gui_mode + ").\n" +
        "This app runs natively on tifalab-container-engine using the signed .tflc bundle above.\n" +
        "Its native GUI/audio/screen-capture APIs cannot run inside a headless Linux Docker VM.\n" +
        "(Deploying to Linux/macOS requires matching OS capture/audio drivers and .common binaries.)";
    } else {
      dfBadge.textContent = "Not Written Yet";
      dfBadge.className = "badge badge-muted";
      dfBox.textContent =
        "No optional OCI Dockerfile has been written for " + im.id + " yet.\n" +
        "Supported targets: " + (im.arch || []).join(", ") + " (" + im.gui_mode + ").\n" +
        "It already runs cross-platform on tifalab-container-engine (using host Python + native WebView).\n" +
        "Add a Linux Dockerfile only if you also want to deploy it on Docker Desktop / Kubernetes.";
    }

    // Packages / SBOM
    document.getElementById("img-sbom-ver").textContent = data.sbom_version ? ("Format: " + data.sbom_version) : "No SPDX file";
    const pkgRows = (data.packages || []).map((p) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono cell-title", p.name));
      tr.appendChild(el("td", "mono", p.version || "-"));
      const tdT = el("td");
      tdT.appendChild(el("span", "badge " + (p.shared ? "badge-warn" : "badge-info"), p.shared ? "shared .common" : "python/pkg"));
      tr.appendChild(tdT);
      tr.appendChild(el("td", "mono cell-sub", p.source || "-"));
      return tr;
    });
    clearAndFill("tbody-img-packages", pkgRows, "No SBOM packages listed for this image.", 4);

    // Security Audit
    const audRows = (data.security_audit || []).map((a) => {
      const tr = el("tr");
      tr.appendChild(el("td", "cell-title", a.check));
      const tdS = el("td");
      const sCls = a.status === "pass" ? "badge-ok" : a.status === "warn" ? "badge-warn" : a.status === "fail" ? "badge-danger" : "badge-info";
      tdS.appendChild(el("span", "badge " + sCls, a.status.toUpperCase()));
      tr.appendChild(tdS);
      tr.appendChild(el("td", "mono", a.value));
      tr.appendChild(el("td", "", a.detail));
      return tr;
    });
    clearAndFill("tbody-img-audit", audRows, "No audit checks returned.", 4);

    // Manifest JSON
    document.getElementById("img-manifest-box").textContent = JSON.stringify(data.manifest || {}, null, 2);

    // Default to first largest content layer (or index 0)
    if (!data.layers.some((l) => l.index === state.selectedLayerIdx)) {
      const firstRootfs = data.layers.find((l) => l.source_kind === "rootfs");
      state.selectedLayerIdx = firstRootfs ? firstRootfs.index : 0;
    }
    renderSelectedLayer();
    document.getElementById("images-list-view").classList.add("is-hidden");
    document.getElementById("images-detail-view").classList.remove("is-hidden");
  }

  async function openImageDetail(appId, version) {
    try {
      const isNew = !state.selectedImage || state.selectedImage.id !== appId || state.selectedImage.version !== version;
      state.selectedImage = { id: appId, version: version };
      if (isNew) {
        state.selectedLayerIdx = -1;
        switchInspTab("layer");
      }
      const data = await api("/api/images/" + encodeURIComponent(appId) + "/" + encodeURIComponent(version) + "/details");
      renderImageDetail(data);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function renderVault(data) {
    document.getElementById("v-physical").textContent = fmtBytes(data.stats.physical_bytes);
    document.getElementById("v-dedup").textContent = fmtBytes(data.stats.dedup_saved_bytes) + " saved by dedup";
    document.getElementById("v-db-size").textContent = fmtBytes(data.stats.db_bytes);
    document.getElementById("v-busy").textContent = data.stats.sqlite_busy_count + " SQLITE_BUSY";
    document.getElementById("v-scratch").textContent = fmtBytes(data.scratch_bytes);
    document.getElementById("v-staging").textContent = fmtBytes(data.stats.staging_residual_bytes) + " staging residual";
    document.getElementById("v-backups-count").textContent = data.backups.length;

    const objRows = data.objects.map((o) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", o.prefix));
      tr.appendChild(el("td", "cell-title", o.logical_name));
      tr.appendChild(el("td", "mono", o.owner_app));
      tr.appendChild(el("td", "mono", fmtBytes(o.size_bytes)));
      tr.appendChild(el("td", "mono", shortSha(o.sha256)));
      const tdA = el("td");
      tdA.appendChild(makeActionBtn("Export", "export", "btn-secondary", () => {
        openModal("Export Artifact (Tier 3 Permission Gate)", [
          { key: "dest_path", label: "Destination File Path on Host", placeholder: "C:\\Users\\...\\" + o.logical_name },
        ], async (vals) => {
          const res = await api("/api/vault/export", "POST", {
            prefix: o.prefix, logical_name: o.logical_name, owner_app: o.owner_app, dest_path: vals.dest_path,
          });
          toast("Exported -> " + res.result.exported_to, "ok");
        });
      }));
      tr.appendChild(tdA);
      return tr;
    });
    clearAndFill("tbody-vault-objects", objRows, "Local-S3 Vault is empty.", 6);

    const bkRows = data.backups.map((b) => {
      const tr = el("tr");
      tr.appendChild(el("td", "cell-title", b.name));
      tr.appendChild(el("td", "mono", fmtBytes(b.bytes)));
      tr.appendChild(el("td", "mono", b.path));
      return tr;
    });
    clearAndFill("tbody-backups", bkRows, "No encrypted .tflbak snapshots yet.", 3);
  }

  function renderMcp(data) {
    const tRows = data.tools.map((t) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", t.fq_name));
      tr.appendChild(el("td", "mono", t.app_id));
      const tdR = el("td");
      const rCls = t.risk_level === "read" ? "badge-ok" : t.risk_level === "privileged" ? "badge-danger" : "badge-warn";
      tdR.appendChild(el("span", "badge " + rCls, t.risk_level));
      tr.appendChild(tdR);
      tr.appendChild(el("td", "", t.requires_confirmation ? "Required" : "Auto"));
      const tdS = el("td");
      tdS.appendChild(el("span", "badge " + (t.live ? "badge-ok" : "badge-muted"), t.live ? "Live" : "Offline"));
      tr.appendChild(tdS);
      tr.appendChild(el("td", "", t.description));
      return tr;
    });
    clearAndFill("tbody-mcp-tools", tRows, "No MCP tools registered.", 6);

    const aRows = data.audit.map((a) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", (a.ts || "").replace("T", " ").slice(0, 19)));
      tr.appendChild(el("td", "mono", a.session_id));
      tr.appendChild(el("td", "mono", a.tool));
      const tdS = el("td");
      tdS.appendChild(el("span", "badge " + (a.status === "ok" ? "badge-ok" : "badge-danger"), a.status));
      tr.appendChild(tdS);
      tr.appendChild(el("td", "mono", a.detail));
      return tr;
    });
    clearAndFill("tbody-mcp-audit", aRows, "No MCP audit events recorded yet.", 5);
  }

  function renderTelemetry(data) {
    document.getElementById("t-disk-class").textContent = data.disk_profile.disk_class.toUpperCase();
    document.getElementById("t-disk-reason").textContent = data.disk_profile.reason;
    document.getElementById("t-buf-size").textContent = fmtBytes(data.disk_profile.stream_buffer_bytes);
    document.getElementById("t-io-max").textContent = "Max " + data.disk_profile.max_concurrent_heavy_io + " concurrent I/O";
    document.getElementById("t-slot-weight").textContent = data.governor.active_weight.toFixed(2) + " / 1.00";
    document.getElementById("t-threads").textContent = "Recommended threads: " + data.governor.recommended_threads;
    document.getElementById("t-bak-prio").textContent = data.disk_profile.idle_backup_priority;
    document.getElementById("t-ckpt-pages").textContent = "WAL ckpt: " + data.disk_profile.wal_checkpoint_pages + " pages";

    const rows = data.steps.map((s) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", (s.ts || "").replace("T", " ").slice(11, 19)));
      tr.appendChild(el("td", "mono", s.app_id));
      const tdSt = el("td");
      tdSt.appendChild(el("span", "badge badge-info", s.step));
      tr.appendChild(tdSt);
      tr.appendChild(el("td", "mono", Number(s.wall_ms || 0).toFixed(1)));
      tr.appendChild(el("td", "mono", Number((s.process || {}).uss_mb || 0).toFixed(2)));
      tr.appendChild(el("td", "mono", Number((s.process || {}).cpu_pct || 0).toFixed(1)));
      tr.appendChild(el("td", "mono", (s.process || {}).sockets || 0));
      tr.appendChild(el("td", "mono", (s.vault || {}).object_count || 0));
      return tr;
    });
    clearAndFill("tbody-telemetry", rows, "No step telemetry logged yet.", 8);
  }

  function renderDetailHeroActions(im) {
    const actWrap = document.getElementById("img-det-actions");
    actWrap.innerHTML = "";
    if (!im.in_use) {
      actWrap.appendChild(makeActionBtn("Run", "play", "btn-primary", async () => {
        await containerAction(im.id, "start");
        await openImageDetail(im.id, im.version);
      }));
    } else {
      actWrap.appendChild(makeActionBtn("Open UI", "globe", "btn-secondary", () => containerAction(im.id, "open")));
      actWrap.appendChild(makeActionBtn("Stop", "square", "btn-danger", async () => {
        await containerAction(im.id, "stop");
        await openImageDetail(im.id, im.version);
      }));
    }
  }

  function syncDetailInUse(ov) {
    if (!state.selectedImage || !state.selectedImageData || !ov.containers) return;
    const match = ov.containers.find((c) => c.id === state.selectedImage.id);
    if (!match) return;
    const im = state.selectedImageData.image;
    if (im.in_use === match.running && im.pid === match.pid) return;
    im.in_use = match.running;
    im.pid = match.pid;
    im.url = match.url;
    const useBadge = document.getElementById("img-det-inuse");
    useBadge.textContent = im.in_use ? ("IN USE · PID " + im.pid) : "Unused";
    useBadge.className = "badge " + (im.in_use ? "badge-ok" : "badge-muted");
    renderDetailHeroActions(im);
  }

  function renderUniversal(data, pf) {
    if (window.TifaLabStudio && window.TifaLabStudio.renderUniversal) {
      window.TifaLabStudio.renderUniversal(data, pf);
      return;
    }
  }

  function renderNamespaces(data) {
    if (window.TifaLabStudio && window.TifaLabStudio.renderNamespaces) {
      window.TifaLabStudio.renderNamespaces(data);
      return;
    }
  }

  async function refreshAll(forceDetailReload) {
    if (state.inFlight) return;
    state.inFlight = true;
    try {
      const needContainers = state.activeTab === "containers" || (state.activeTab === "images" && Boolean(state.selectedImage));
      const ovUrl = needContainers ? "/api/overview?include_containers=1" : "/api/overview";
      const ov = await api(ovUrl);
      renderOverview(ov);
      // Always keep Universal Apps & Namespaces badge counts + studio cache fresh
      try {
        const uData = await api("/api/universal/containers");
        state.lastUniversal = uData;
        const ub = document.getElementById("nav-count-universal");
        if (ub) ub.textContent = String((uData.containers || []).length);
        if (state.activeTab === "universal") {
          if (!state.preflight || forceDetailReload) {
            state.preflight = await api("/api/universal/preflight");
          }
          renderUniversal(uData, state.preflight);
        }
        if (state.activeTab === "images" && !state.selectedImage && window.TifaLabStudio) {
          window.TifaLabStudio.renderUniversalImagesInImagesTab(uData);
        }
        if (state.activeTab === "settings" && window.TifaLabStudio) {
          window.TifaLabStudio.refreshProbeSelect(uData);
        }
      } catch (_) {}
      try {
        const nsData = await api("/api/namespaces");
        state.lastNamespaces = nsData;
        const nb = document.getElementById("nav-count-namespaces");
        if (nb) nb.textContent = String((nsData.namespaces || []).length);
        if (state.activeTab === "namespaces") renderNamespaces(nsData);
      } catch (_) {}
      if (state.activeTab === "containers") renderContainers(ov.containers || []);
      else if (state.activeTab === "images") {
        if (state.selectedImage) {
          if (forceDetailReload) {
            await openImageDetail(state.selectedImage.id, state.selectedImage.version);
          } else {
            syncDetailInUse(ov);
          }
        } else {
          renderImages(await api("/api/images"));
        }
      }
      else if (state.activeTab === "meshmap" && window.TifaLabMeshMap) {
        await window.TifaLabMeshMap.loadAndRender();
      }
      else if (state.activeTab === "networks" && window.TifaLabStudio) {
        await window.TifaLabStudio.loadAndRenderNetworks();
      }
      else if (state.activeTab === "vault") {
        renderVault(await api("/api/vault"));
        if (window.TifaLabStudio) await window.TifaLabStudio.loadAndRenderDedicatedVaults();
      }
      else if (state.activeTab === "mcp") renderMcp(await api("/api/mcp"));
      else if (state.activeTab === "telemetry") renderTelemetry(await api("/api/telemetry"));
      else if (state.activeTab === "settings" && window.TifaLabStudio && (!state.settingsLoaded || forceDetailReload)) {
        state.settingsLoaded = true;
        await window.TifaLabStudio.loadAndRenderSettings();
      }
    } catch (err) {
      toast(err.message, "err");
    } finally {
      state.inFlight = false;
    }
  }

  function openInstallModal() {
    openModal("Install Signed .tflc Bundle", [
      { key: "bundle_path", label: "Absolute Path to Signed Bundle Directory", placeholder: "C:\\...\\examples\\hello-gui-app" },
    ], async (vals) => {
      const res = await api("/api/images/install", "POST", vals);
      toast("Installed " + res.installed.id + " v" + res.installed.version, "ok");
      await refreshAll();
    });
  }

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset.tab === "images") showImagesListView();
        switchTab(btn.dataset.tab);
      });
    });
    document.getElementById("btn-img-back").addEventListener("click", () => {
      showImagesListView();
      refreshAll();
    });
    document.getElementById("btn-img-copy-digest").addEventListener("click", async () => {
      const dig = state.selectedImageData && state.selectedImageData.image && state.selectedImageData.image.digest_sha256;
      if (!dig) return;
      try {
        await navigator.clipboard.writeText(dig);
        toast("Copied SHA-256 digest", "ok");
      } catch (_) {
        toast(dig, "ok");
      }
    });
    document.querySelectorAll(".insp-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchInspTab(btn.dataset.insp));
    });
    document.getElementById("btn-refresh").addEventListener("click", () => refreshAll(true));
    document.getElementById("btn-reconcile").addEventListener("click", async () => {
      try {
        const res = await api("/api/reconcile", "POST", {});
        const bad = res.results.filter((r) => r.status !== "healthy").length;
        toast("Reconcile complete: " + res.results.length + " checked, " + bad + " alerts", bad ? "err" : "ok");
        await refreshAll();
      } catch (err) { toast(err.message, "err"); }
    });
    document.getElementById("btn-toggle-poll").addEventListener("click", () => {
      state.live = !state.live;
      document.getElementById("poll-label").textContent = state.live ? "Live" : "Paused";
    });
    const themeSelect = document.getElementById("select-theme");
    if (themeSelect) {
      let savedTheme = "dark";
      try { savedTheme = localStorage.getItem("tfl_engine_theme") || "dark"; } catch (_) {}
      document.documentElement.setAttribute("data-theme", savedTheme);
      themeSelect.value = savedTheme;
      themeSelect.addEventListener("change", () => {
        const chosen = themeSelect.value || "dark";
        document.documentElement.setAttribute("data-theme", chosen);
        try { localStorage.setItem("tfl_engine_theme", chosen); } catch (_) {}
      });
    }

    const nsInitBtn = document.getElementById("btn-ns-init");
    if (nsInitBtn) {
      nsInitBtn.addEventListener("click", async () => {
        try {
          const res = await api("/api/namespaces/init", "POST", {});
          toast("Initialized " + res.count + " namespaces at " + res.root, "ok");
          await refreshAll(true);
        } catch (err) { toast(err.message, "err"); }
      });
    }

    const nsBridgeBtn = document.getElementById("btn-ns-bridge");
    if (nsBridgeBtn) {
      nsBridgeBtn.addEventListener("click", () => {
        openModal("Cross-Namespace 1-Way File Bridge (Requires Permission)", [
          { key: "source_ns", label: "Source Namespace", value: "tifalab-eco" },
          { key: "target_ns", label: "Target Namespace", value: "external-tools" },
          { key: "source_file", label: "Absolute File Path Inside Source Namespace", placeholder: "C:\\...\\namespaces\\tifalab-eco\\shared\\eco-output\\file.txt" },
          { key: "confirm", label: "Type YES to confirm one-way SHA-256 copy", value: "" },
        ], async (vals) => {
          const res = await api("/api/namespaces/bridge", "POST", {
            source_ns: vals.source_ns,
            target_ns: vals.target_ns,
            source_file: vals.source_file,
            confirmed: (vals.confirm || "").trim().toUpperCase() === "YES",
          });
          toast("Bridged -> " + res.receipt.dest_path, "ok");
          await refreshAll(true);
        });
      });
    }

    document.getElementById("btn-open-install").addEventListener("click", openInstallModal);
    document.getElementById("btn-open-install-2").addEventListener("click", openInstallModal);

    // 3 Universal App action buttons: Browse Folder, EXE -> Image, URL -> Image
    const uBrowseBtn = document.getElementById("btn-u-browse-root");
    if (uBrowseBtn) {
      uBrowseBtn.addEventListener("click", async () => {
        try {
          const res = await api("/api/universal/roots/browse", "POST", {});
          if (res.cancelled) {
            toast("Folder selection cancelled", "");
            return;
          }
          toast("Added containers root: " + res.added, "ok");
          state.preflight = null;
          await refreshAll(true);
        } catch (err) {
          toast(err.message, "err");
        }
      });
    }

    const uExeBtn = document.getElementById("btn-u-convert-exe");
    if (uExeBtn) {
      uExeBtn.addEventListener("click", async () => {
        let prefillExe = "";
        try {
          const pk = await api("/api/universal/pick-exe", "POST", {});
          if (!pk.cancelled && pk.path) prefillExe = pk.path;
        } catch (_) {}
        openModal("Convert Local EXE to Signed TifaLAB Image", [
          { key: "exe_path", label: "Executable Path (.exe or .msi)", value: prefillExe, placeholder: "C:\\path\\to\\App.exe" },
          { key: "app_id", label: "Container App ID (lowercase-dashes, optional)", placeholder: "my-tool" },
          { key: "name", label: "Display Name (optional)", placeholder: "My Tool" },
          { key: "version", label: "Version", value: "1.0.0" },
          { key: "app_kind", label: "App Type (gui or cli)", value: "gui" },
          { key: "egress", label: "Network Mode (deny-all or controlled-http)", value: "deny-all" },
          { key: "include_parent", label: "Include sibling folder DLLs? (yes/no)", value: "no" },
          { key: "auto_launch", label: "Launch isolated right after build? (yes/no)", value: "yes" },
        ], async (vals) => {
          toast("Scanning, signing & building image...", "");
          const res = await api("/api/universal/convert-exe", "POST", {
            exe_path: vals.exe_path,
            app_id: vals.app_id,
            name: vals.name,
            version: vals.version || "1.0.0",
            app_kind: (vals.app_kind || "gui").trim().toLowerCase(),
            egress: (vals.egress || "deny-all").trim(),
            include_parent: /^y(es)?|true|1$/i.test((vals.include_parent || "").trim()),
            auto_launch: /^y(es)?|true|1$/i.test((vals.auto_launch || "").trim()),
          });
          toast("Built " + res.built.app_id + " v" + res.built.version + " (risk " + res.built.risk_score + ")", "ok");
          state.preflight = null;
          await refreshAll(true);
        });
      });
    }

    const uUrlBtn = document.getElementById("btn-u-download-url");
    if (uUrlBtn) {
      uUrlBtn.addEventListener("click", () => {
        openModal("Download HTTPS Portable ZIP -> Signed Image (Quarantine Shredded)", [
          { key: "url", label: "Direct HTTPS Portable .zip URL", placeholder: "https://github.com/.../app.portable.x64.zip" },
          { key: "entry_exe", label: "Entry Executable Inside ZIP", placeholder: "notepad++.exe" },
          { key: "app_id", label: "Container App ID (lowercase-dashes)", placeholder: "my-app" },
          { key: "name", label: "Display Name", placeholder: "My App" },
          { key: "version", label: "Version", value: "1.0.0" },
          { key: "sha256", label: "Expected SHA-256 Checksum (optional)", placeholder: "" },
          { key: "egress", label: "Network Mode (deny-all or controlled-http)", value: "deny-all" },
          { key: "auto_launch", label: "Launch isolated right after build? (yes/no)", value: "yes" },
        ], async (vals) => {
          toast("Downloading into quarantine, scanning & signing...", "");
          const res = await api("/api/universal/download-image", "POST", {
            url: vals.url,
            entry_exe: vals.entry_exe,
            app_id: vals.app_id,
            name: vals.name,
            version: vals.version || "1.0.0",
            sha256: vals.sha256,
            egress: (vals.egress || "deny-all").trim(),
            local_conf: true,
            auto_launch: /^y(es)?|true|1$/i.test((vals.auto_launch || "").trim()),
          });
          toast("Built " + res.built.app_id + " (quarantine shredded!)", "ok");
          state.preflight = null;
          await refreshAll(true);
        });
      });
    }

    document.getElementById("btn-open-import").addEventListener("click", () => {
      openModal("Import Host File (Tier 1/2 Permission Gate)", [
        { key: "host_path", label: "Host File Path", placeholder: "C:\\path\\to\\file.mp4" },
        { key: "app_id", label: "Owner App ID", value: "hello-gui-app" },
        { key: "prefix", label: "Vault Prefix", value: "apps/hello-gui-app" },
      ], async (vals) => {
        const res = await api("/api/vault/import", "POST", vals);
        toast("Imported via " + res.result.tier, "ok");
        await refreshAll();
      });
    });

    document.getElementById("btn-open-backup").addEventListener("click", () => {
      openModal("Create Encrypted .tflbak Backup", [
        { key: "name", label: "Archive Name (optional)", placeholder: "snapshot.tflbak" },
        { key: "passphrase", label: "Encryption Passphrase (min 6 chars)", type: "password" },
      ], async (vals) => {
        const res = await api("/api/vault/backup", "POST", vals);
        toast("Saved backup (" + fmtBytes(res.backup.encrypted_bytes) + ")", "ok");
        await refreshAll();
      });
    });

    document.getElementById("btn-wal-ckpt").addEventListener("click", async () => {
      try {
        const res = await api("/api/vault/checkpoint", "POST", {});
        toast("WAL checkpoint done in " + res.wall_ms + " ms", "ok");
        await refreshAll();
      } catch (err) { toast(err.message, "err"); }
    });

    document.getElementById("btn-clean-scratch").addEventListener("click", async () => {
      try {
        const res = await api("/api/vault/clean-scratch", "POST", {});
        toast("Reclaimed " + fmtBytes(res.reclaimed_bytes) + " scratch", "ok");
        await refreshAll();
      } catch (err) { toast(err.message, "err"); }
    });

    document.getElementById("btn-apply-disk-mode").addEventListener("click", async () => {
      try {
        const mode = document.getElementById("select-disk-mode").value;
        const res = await api("/api/settings/disk-mode", "POST", { mode });
        toast("Disk profile -> " + res.disk_profile.disk_class.toUpperCase(), "ok");
        await refreshAll();
      } catch (err) { toast(err.message, "err"); }
    });

    document.getElementById("btn-issue-dev-lic").addEventListener("click", async () => {
      try {
        const appId = document.getElementById("lic-app-id").value.trim() || "*";
        const res = await api("/api/license/issue-dev", "POST", { apps: appId, plan: "pro" });
        document.getElementById("lic-token-box").value = res.token;
        document.getElementById("lic-result").textContent = "Issued dev token for " + appId;
      } catch (err) { toast(err.message, "err"); }
    });

    document.getElementById("btn-verify-lic").addEventListener("click", async () => {
      try {
        const appId = document.getElementById("lic-app-id").value.trim();
        const tok = document.getElementById("lic-token-box").value.trim();
        const res = await api("/api/license/verify", "POST", { app_id: appId, token: tok });
        document.getElementById("lic-result").textContent = (res.valid ? "VALID: " : "INVALID: ") + res.message;
      } catch (err) { toast(err.message, "err"); }
    });

    document.getElementById("btn-modal-close").addEventListener("click", closeModal);
    document.getElementById("btn-modal-cancel").addEventListener("click", closeModal);
    document.getElementById("btn-modal-submit").addEventListener("click", async () => {
      if (!state.modalSubmit) return;
      try {
        await state.modalSubmit();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  window.TifaLabDesktop = {
    state,
    el,
    svgIcon,
    fmtBytes,
    shortSha,
    toast,
    api,
    clearAndFill,
    makeActionBtn,
    openModal,
    openCustomModal,
    closeModal,
    switchTab,
    refreshAll,
  };

  bindEvents();
  refreshAll();
  state.pollMs = 2500;
  state.timer = setInterval(() => { if (state.live) refreshAll(); }, state.pollMs);
})();
