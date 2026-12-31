(function () {
  "use strict";

  const D = window.TifaLabDesktop;
  if (!D) return;
  const { state, el, api, toast, makeActionBtn, refreshAll } = D;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const mapState = {
    data: null,
    filter: "all",
    nsFilter: "",
    query: "",
    zoom: 1.0,
    selectedKey: "",
    hoveredKey: "",
    bound: false,
  };

  function svgEl(tag, attrs, text) {
    const n = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (attrs[k] !== undefined && attrs[k] !== null) n.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function keyOf(nsId, cid) {
    return nsId + "::" + cid;
  }

  function roleInfo(role) {
    const r = String(role || "").toLowerCase();
    if (r.includes("hub") || r.includes("router")) return { tag: "HUB", col: 0, accent: "#388bfd" };
    if (r.includes("common-mcp") || r.includes("ai-model")) return { tag: r.includes("common") ? "MCP" : "AI", col: 1, accent: "#a371f7" };
    if (r.includes("agent")) return { tag: "AGENT", col: 0, accent: "#f59e0b" };
    if (r.includes("gui")) return { tag: "GUI", col: 2, accent: "#3fb950" };
    return { tag: "BOX", col: 0, accent: "#64748b" };
  }

  function truncate(txt, maxLen) {
    const s = String(txt || "");
    return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
  }

  function isLightTheme() {
    const th = document.documentElement.getAttribute("data-theme") || "dark";
    return th === "light" || th === "sepia";
  }

  function matchesFilter(node, linkedKeys) {
    if (mapState.filter === "online" && node.status !== "online") return false;
    if (mapState.filter === "offline" && node.status !== "offline") return false;
    if (mapState.filter === "linked" && !linkedKeys.has(keyOf(node.ns_id, node.id))) return false;
    if (mapState.query) {
      const hay = (node.id + " " + node.name + " " + node.tier_role + " " + (node.port || "") + " " + node.ns_id + " " + node.mcp_provider).toLowerCase();
      if (!hay.includes(mapState.query)) return false;
    }
    return true;
  }

  function updateNsSelect(namespaces) {
    const sel = document.getElementById("rw-ns-filter");
    if (!sel) return;
    const prev = mapState.nsFilter;
    sel.innerHTML = "";
    const allOpt = el("option", "", "All Namespaces (" + namespaces.length + ")");
    allOpt.value = "";
    sel.appendChild(allOpt);
    namespaces.forEach((ns) => {
      const opt = el("option", "", ns.display_name + " (" + ns.online_count + "/" + ns.total_count + " on)");
      opt.value = ns.id;
      sel.appendChild(opt);
    });
    sel.value = namespaces.some((n) => n.id === prev) ? prev : "";
    mapState.nsFilter = sel.value;
  }

  function buildDefs(svg) {
    const defs = svgEl("defs");
    [
      { id: "rw-arrow-flowing", color: "#2dd4bf" },
      { id: "rw-arrow-degraded", color: "#d29922" },
      { id: "rw-arrow-offline", color: "#388bfd" },
    ].forEach((m) => {
      const mk = svgEl("marker", {
        id: m.id, viewBox: "0 0 10 10", refX: "8", refY: "5",
        markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse",
      });
      mk.appendChild(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: m.color }));
      defs.appendChild(mk);
    });
    svg.appendChild(defs);
  }

  function renderInspector() {
    const body = document.getElementById("rw-inspector-body");
    const acts = document.getElementById("rw-inspector-actions");
    if (!body || !acts || !mapState.data) return;
    body.innerHTML = "";
    acts.innerHTML = "";

    if (!mapState.selectedKey) {
      body.textContent = "Click any container station to inspect status, port, PID, RAM, Vault, and live peer connections. Hover to trace links.";
      return;
    }
    const [nsId, cid] = mapState.selectedKey.split("::");
    const node = (mapState.data.nodes || []).find((n) => n.ns_id === nsId && n.id === cid);
    if (!node) {
      body.textContent = "Selected container is no longer present.";
      return;
    }
    const ns = (mapState.data.namespaces || []).find((x) => x.id === nsId) || {};
    const title = el("div", "rw-insp-title");
    title.appendChild(el("span", "", node.name));
    title.appendChild(el("span", "rw-pill " + (node.status === "online" ? "rw-pill-online" : "rw-pill-offline"), node.status.toUpperCase()));
    title.appendChild(el("span", "badge badge-info", roleInfo(node.tier_role).tag));
    body.appendChild(title);

    const metaParts = [
      "id=" + node.id,
      "ns=" + (ns.display_name || nsId) + " (" + nsId + ")",
      "port=" + (node.port ? ":" + node.port + (node.port_open ? " OPEN" : " closed") : "none"),
      "ram=" + (node.rss_mb > 0 ? node.rss_mb.toFixed(1) + " MB" : "0 MB") + " / cap " + node.ram_cap_mb + " MB",
      "egress=" + node.egress_mode,
    ];
    if (node.pid) metaParts.push("pid=" + node.pid);
    if (node.mcp_provider) metaParts.push("mcp=" + node.mcp_provider);
    body.appendChild(el("div", "rw-insp-meta", metaParts.join("  ·  ")));

    const related = (mapState.data.edges || []).filter(
      (e) => e.ns_id === nsId && (e.source === cid || e.target === cid)
    );
    if (related.length) {
      const chips = el("div", "rw-insp-links");
      related.forEach((e) => {
        const dir = e.source === cid ? "→ " + e.target : "← " + e.source;
        const pts = e.ports && e.ports.length ? ":" + e.ports.join(",") : "";
        const txt = dir + pts + " [" + e.state + "]";
        chips.appendChild(el("span", "rw-insp-link-chip", txt));
      });
      body.appendChild(chips);
    }

    if (node.status === "online" && node.proc_running) {
      acts.appendChild(makeActionBtn("Stop", "square", "btn-danger", async () => {
        try {
          await api("/api/universal/containers/" + encodeURIComponent(node.id) + "/stop", "POST", {});
          toast("Stopped " + node.id, "ok");
          await loadAndRender();
        } catch (err) { toast(err.message, "err"); }
      }));
    } else if (node.entry_exists) {
      acts.appendChild(makeActionBtn("Start", "play", "btn-primary", async () => {
        try {
          await api("/api/universal/containers/" + encodeURIComponent(node.id) + "/launch", "POST", { namespace: node.ns_id });
          toast("Launched " + node.id, "ok");
          await loadAndRender();
        } catch (err) { toast(err.message, "err"); }
      }));
    }
    if (window.TifaLabStudio && state.lastUniversal) {
      const match = (state.lastUniversal.containers || []).find((c) => c.id === node.id);
      if (match) {
        acts.appendChild(makeActionBtn("Configure", "sliders", "btn-secondary", () => {
          window.TifaLabStudio.openContainerConfigModal(match);
        }));
      }
    }
    acts.appendChild(makeActionBtn("Clear", "close", "btn-secondary", () => {
      mapState.selectedKey = "";
      renderGraph();
      renderInspector();
    }));
  }

  function renderGraph() {
    const svg = document.getElementById("rw-mesh-svg");
    if (!svg || !mapState.data) return;
    svg.innerHTML = "";
    buildDefs(svg);

    const light = isLightTheme();
    const txtPrimary = light ? "#0f172a" : "#e6edf3";
    const txtMuted = light ? "#475569" : "#8b96a6";
    const laneBg = light ? "rgba(241, 245, 249, 0.9)" : "rgba(15, 23, 42, 0.72)";
    const nodeOffFill = light ? "#ffffff" : "#10161f";
    const nodeOffStroke = light ? "#94a3b8" : "#3b4758";

    const allNs = (mapState.data.namespaces || []).filter((n) => !mapState.nsFilter || n.id === mapState.nsFilter);
    const allNodes = mapState.data.nodes || [];
    const allEdges = mapState.data.edges || [];

    const linkedKeys = new Set();
    allEdges.forEach((e) => {
      linkedKeys.add(keyOf(e.ns_id, e.source));
      linkedKeys.add(keyOf(e.ns_id, e.target));
    });

    if (!allNs.length) {
      svg.setAttribute("viewBox", "0 0 1120 260");
      svg.appendChild(svgEl("text", { x: 560, y: 130, "text-anchor": "middle", fill: txtMuted, "font-size": 14 }, "No namespaces found. Add an Arena root or click 'Init Default 4' under Namespaces."));
      return;
    }

    const nodeW = 212;
    const nodeH = 68;
    const colGap = 110;
    const rowGap = 20;
    const lanePadX = 28;
    const laneHeaderH = 44;
    const lanePadBottom = 24;
    const laneGap = 46;
    const viewW = 1120;

    const posMap = {};
    const nodeGroups = [];
    const laneBoxes = [];
    const barrierYList = [];
    let curY = 20;

    allNs.forEach((ns, nsIdx) => {
      const nsNodes = allNodes.filter((n) => n.ns_id === ns.id);
      const cols = [[], [], []];
      nsNodes.forEach((n) => { cols[roleInfo(n.tier_role).col].push(n); });
      const activeCols = cols.filter((c) => c.length > 0);
      const maxRows = Math.max(1, ...activeCols.map((c) => c.length));
      const usedCols = Math.max(1, activeCols.length);
      const contentH = maxRows * nodeH + (maxRows - 1) * rowGap;
      const laneH = laneHeaderH + contentH + lanePadBottom;
      const laneW = viewW - 40;
      const laneX = 20;

      // Center columns across lane width cleanly
      const totalColsW = usedCols * nodeW + (usedCols - 1) * colGap;
      const startX = laneX + Math.max(lanePadX, (laneW - totalColsW) / 2);

      laneBoxes.push({ ns, x: laneX, y: curY, w: laneW, h: laneH });

      activeCols.forEach((colList, ci) => {
        const cx = startX + ci * (nodeW + colGap);
        const colH = colList.length * nodeH + (colList.length - 1) * rowGap;
        const startY = curY + laneHeaderH + (contentH - colH) / 2;
        colList.forEach((node, ri) => {
          const ny = startY + ri * (nodeH + rowGap);
          const k = keyOf(ns.id, node.id);
          posMap[k] = { x: cx, y: ny, w: nodeW, h: nodeH, cx: cx + nodeW / 2, cy: ny + nodeH / 2, node };
          nodeGroups.push({ k, node, x: cx, y: ny, w: nodeW, h: nodeH });
        });
      });

      curY += laneH;
      if (nsIdx < allNs.length - 1) {
        barrierYList.push({ y: curY + laneGap / 2, fromNs: ns, toNs: allNs[nsIdx + 1] });
        curY += laneGap;
      }
    });

    const totalH = Math.max(420, curY + 20);
    svg.setAttribute("viewBox", "0 0 " + viewW + " " + totalH);
    svg.style.width = Math.round(viewW * mapState.zoom) + "px";

    // Draw Namespace lanes first
    laneBoxes.forEach(({ ns, x, y, w, h }) => {
      const g = svgEl("g");
      g.appendChild(svgEl("rect", {
        x, y, width: w, height: h, rx: 12,
        fill: laneBg, stroke: ns.badge_color || "#388bfd", "stroke-width": 1.8, "stroke-dasharray": "7 4",
      }));
      // Header bar strip
      g.appendChild(svgEl("rect", {
        x: x + 1, y: y + 1, width: w - 2, height: 32, rx: 11,
        fill: ns.badge_color || "#388bfd", "fill-opacity": light ? "0.10" : "0.18",
      }));
      g.appendChild(svgEl("text", {
        x: x + 16, y: y + 21, fill: txtPrimary, "font-size": 12.5, "font-weight": 700,
      }, ns.display_name));
      g.appendChild(svgEl("text", {
        x: x + 230, y: y + 21, fill: txtMuted, "font-size": 10.5, "font-family": "Consolas, monospace",
      }, ns.id + "  ·  " + ns.trust_class + "  ·  " + ns.network_mode));
      const statusTxt = ns.online_count + " / " + ns.total_count + " online  ·  Quota " + ns.quota_ram_mb + " MB";
      g.appendChild(svgEl("text", {
        x: x + w - 16, y: y + 21, "text-anchor": "end",
        fill: ns.online_count > 0 ? "#2dd4bf" : txtMuted,
        "font-size": 10.5, "font-weight": 700, "font-family": "Consolas, monospace",
      }, statusTxt));
      svg.appendChild(g);
    });

    // Draw cross-namespace security barriers
    barrierYList.forEach(({ y }) => {
      svg.appendChild(svgEl("line", {
        x1: 30, y1: y, x2: viewW - 30, y2: y,
        stroke: "#f85149", "stroke-width": 2, "stroke-dasharray": "10 6",
      }));
      const bw = 300;
      const bx = (viewW - bw) / 2;
      svg.appendChild(svgEl("rect", {
        x: bx, y: y - 11, width: bw, height: 22, rx: 11,
        fill: light ? "#fee2e2" : "#2b1214", stroke: "#f85149", "stroke-width": 1.4,
      }));
      svg.appendChild(svgEl("text", {
        x: viewW / 2, y: y + 3.5, "text-anchor": "middle",
        fill: "#f85149", "font-size": 10, "font-weight": 800, "font-family": "Consolas, monospace",
      }, "CROSS-NS DENIED  ·  ACL + FW + TOKEN"));
    });

    // Focus highlight set (hover takes priority over click)
    const focusKey = mapState.hoveredKey || mapState.selectedKey;
    const neighborKeys = new Set();
    if (focusKey) neighborKeys.add(focusKey);
    const visEdges = allEdges.filter((e) => {
      if (mapState.nsFilter && e.ns_id !== mapState.nsFilter) return false;
      return posMap[keyOf(e.ns_id, e.source)] && posMap[keyOf(e.ns_id, e.target)];
    });
    if (focusKey) {
      visEdges.forEach((e) => {
        const sk = keyOf(e.ns_id, e.source);
        const tk = keyOf(e.ns_id, e.target);
        if (sk === focusKey || tk === focusKey) {
          neighborKeys.add(sk);
          neighborKeys.add(tk);
        }
      });
    }

    // Draw curved cubic-Bezier connections
    const edgeLayer = svgEl("g");
    visEdges.forEach((e) => {
      const sk = keyOf(e.ns_id, e.source);
      const tk = keyOf(e.ns_id, e.target);
      const a = posMap[sk];
      const b = posMap[tk];
      if (!a || !b) return;

      const sameCol = Math.abs(a.cx - b.cx) < 10;
      let d;
      if (sameCol) {
        const bend = 46;
        d = `M ${a.x + a.w} ${a.cy} C ${a.x + a.w + bend} ${a.cy}, ${b.x + b.w + bend} ${b.cy}, ${b.x + b.w} ${b.cy}`;
      } else {
        const rightwards = b.cx > a.cx;
        const x1 = rightwards ? a.x + a.w : a.x;
        const x2 = rightwards ? b.x : b.x + b.w;
        const mx = ((x1 + x2) / 2).toFixed(1);
        d = `M ${x1} ${a.cy} C ${mx} ${a.cy}, ${mx} ${b.cy}, ${x2} ${b.cy}`;
      }

      const col = e.state === "flowing" ? "#2dd4bf" : (e.state === "degraded" ? "#d29922" : "#388bfd");
      const animCls = e.state === "flowing" ? "rw-edge-flowing" : (e.state === "degraded" ? "rw-edge-degraded" : "rw-edge-offline");
      const sw = e.state === "flowing" ? 3.2 : (e.state === "degraded" ? 2.4 : 1.9);
      const isHit = focusKey && (sk === focusKey || tk === focusKey);
      const isDim = focusKey && !isHit;

      const eg = svgEl("g", { class: "rw-edge-wrap" + (isDim ? " rw-is-dimmed" : "") });
      eg.appendChild(svgEl("path", {
        d, fill: "none", stroke: col, "stroke-width": isHit ? sw + 1.0 : sw,
        class: animCls, "marker-end": `url(#rw-arrow-${e.state})`,
      }));
      if (isHit && e.ports && e.ports.length) {
        const lx = sameCol ? a.x + a.w + 32 : (a.cx + b.cx) / 2;
        const ly = (a.cy + b.cy) / 2 - 4;
        eg.appendChild(svgEl("rect", {
          x: lx - 22, y: ly - 9, width: 44, height: 15, rx: 4,
          fill: light ? "#ffffff" : "#0d1117", stroke: col, "stroke-width": 1,
        }));
        eg.appendChild(svgEl("text", {
          x: lx, y: ly + 2, "text-anchor": "middle",
          fill: col, "font-size": 9, "font-weight": 700, "font-family": "Consolas, monospace",
        }, ":" + e.ports[0]));
      }
      edgeLayer.appendChild(eg);
    });
    svg.appendChild(edgeLayer);

    // Draw station nodes
    nodeGroups.forEach(({ k, node, x, y, w, h }) => {
      const online = node.status === "online";
      const info = roleInfo(node.tier_role);
      const filteredOut = !matchesFilter(node, linkedKeys);
      const isDim = filteredOut || (focusKey && !neighborKeys.has(k));
      const isSel = mapState.selectedKey === k;

      const stroke = isSel ? "#ffffff" : (online ? "#2dd4bf" : nodeOffStroke);
      const fill = online ? (light ? "#ecfeff" : "#0d2829") : nodeOffFill;

      const g = svgEl("g", { class: "rw-node" + (isDim ? " rw-is-dimmed" : ""), "data-rw-key": k });
      if (online) {
        g.appendChild(svgEl("rect", {
          class: "rw-node-pulse", x: x - 4, y: y - 4, width: w + 8, height: h + 8, rx: 12,
          fill: "none", stroke: "#2dd4bf", "stroke-width": 2,
        }));
      }
      g.appendChild(svgEl("rect", {
        class: "rw-node-box", x, y, width: w, height: h, rx: 9,
        fill, stroke, "stroke-width": isSel ? 3.0 : (online ? 2.6 : 1.5),
      }));
      // Status indicator dot
      g.appendChild(svgEl("circle", {
        cx: x + 14, cy: y + 14, r: 4.5,
        fill: online ? "#2dd4bf" : "#475569",
      }));
      // Role badge (top-left beside dot)
      g.appendChild(svgEl("text", {
        x: x + 24, y: y + 17.5, fill: info.accent,
        "font-size": 9, "font-weight": 800, "font-family": "Consolas, monospace",
      }, info.tag));
      // Status pill (top-right)
      g.appendChild(svgEl("text", {
        x: x + w - 10, y: y + 17.5, "text-anchor": "end",
        fill: online ? "#2dd4bf" : txtMuted,
        "font-size": 9, "font-weight": 800, "font-family": "Consolas, monospace",
      }, online ? "ONLINE" : "OFFLINE"));
      // Container name
      g.appendChild(svgEl("text", {
        x: x + 12, y: y + 39, fill: online ? txtPrimary : (light ? "#334155" : "#cbd5e1"),
        "font-size": 11.8, "font-weight": 700,
      }, truncate(node.name, 25)));
      // Subline: port + RAM
      const portStr = node.port ? ":" + node.port : "no port";
      const ramStr = online && node.rss_mb > 0 ? node.rss_mb.toFixed(0) + " MB" : "cap " + node.ram_cap_mb + " MB";
      g.appendChild(svgEl("text", {
        x: x + 12, y: y + 56, fill: txtMuted,
        "font-size": 9.8, "font-family": "Consolas, monospace",
      }, portStr + "  ·  " + ramStr));

      g.addEventListener("mouseenter", () => {
        mapState.hoveredKey = k;
        renderGraph();
      });
      g.addEventListener("mouseleave", () => {
        if (mapState.hoveredKey === k) {
          mapState.hoveredKey = "";
          renderGraph();
        }
      });
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        mapState.selectedKey = k;
        renderGraph();
        renderInspector();
      });
      svg.appendChild(g);
    });
  }

  function updateSummary(data) {
    const s = data.summary || {};
    const setTxt = (id, t) => { const n = document.getElementById(id); if (n) n.textContent = t; };
    setTxt("rw-root-label", "Root: " + (data.root || "--"));
    setTxt("rw-stat-online", (s.online || 0) + " Online");
    setTxt("rw-stat-offline", (s.offline || 0) + " Offline");
    setTxt("rw-stat-links", (s.flowing_links || 0) + "/" + (s.links || 0) + " Flowing");
    setTxt("rw-stat-barriers", (s.barriers || 0) + " Cross-NS Barriers");
    setTxt("nav-count-meshmap", (s.online || 0) + "/" + (s.containers || 0));
  }

  function bindControls() {
    if (mapState.bound) return;
    mapState.bound = true;

    document.querySelectorAll("[data-rw-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        mapState.filter = btn.getAttribute("data-rw-filter") || "all";
        document.querySelectorAll("[data-rw-filter]").forEach((b) => {
          b.classList.toggle("is-active", b === btn);
        });
        renderGraph();
      });
    });

    const nsSel = document.getElementById("rw-ns-filter");
    if (nsSel) {
      nsSel.addEventListener("change", () => {
        mapState.nsFilter = nsSel.value;
        renderGraph();
      });
    }

    const search = document.getElementById("rw-search");
    if (search) {
      search.addEventListener("input", () => {
        mapState.query = search.value.trim().toLowerCase();
        renderGraph();
      });
    }

    const setZoom = (val) => {
      mapState.zoom = Math.max(0.6, Math.min(2.0, Number(val.toFixed(2))));
      const lbl = document.getElementById("rw-zoom-val");
      if (lbl) lbl.textContent = Math.round(mapState.zoom * 100) + "%";
      renderGraph();
    };
    const zo = document.getElementById("rw-zoom-out");
    const zi = document.getElementById("rw-zoom-in");
    const zr = document.getElementById("rw-zoom-reset");
    if (zo) zo.addEventListener("click", () => setZoom(mapState.zoom - 0.15));
    if (zi) zi.addEventListener("click", () => setZoom(mapState.zoom + 0.15));
    if (zr) zr.addEventListener("click", () => setZoom(1.0));
  }

  async function loadAndRender() {
    bindControls();
    try {
      const data = await api("/api/mesh-map");
      mapState.data = data;
      updateSummary(data);
      updateNsSelect(data.namespaces || []);
      renderGraph();
      renderInspector();
    } catch (err) {
      toast("Mesh Map load failed: " + err.message, "err");
    }
  }

  window.TifaLabMeshMap = { loadAndRender };
  bindControls();

  // Refresh badge count once at startup without blocking initial UI
  setTimeout(() => {
    api("/api/mesh-map").then((d) => {
      mapState.data = d;
      updateSummary(d);
    }).catch(() => {});
  }, 600);
})();
