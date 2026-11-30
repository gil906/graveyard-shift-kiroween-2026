(() => {
  const state = {
    samples: [],
    selectedSampleId: null,
    originalFiles: [],
    report: null,
    activeFile: null,
    activeFilter: "all",
    activeFindingId: null,
    selectedStepIds: new Set(),
    lastPatch: "",
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function escHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function init() {
    bindEvents();
    await Promise.all([loadSamples(), loadKiroMeta()]);
    if (state.samples.length > 0) {
      await runSampleAnalysis(state.samples[0].id);
    }
  }

  function bindEvents() {
    $("#dismissOnboardingBtn").addEventListener("click", () => {
      const steps = $("#onboardingSteps");
      const hidden = steps.hasAttribute("hidden");
      if (hidden) {
        steps.removeAttribute("hidden");
        $("#dismissOnboardingBtn").textContent = "Hide guide";
        $("#dismissOnboardingBtn").setAttribute("aria-expanded", "true");
      } else {
        steps.setAttribute("hidden", "");
        $("#dismissOnboardingBtn").textContent = "Show guide";
        $("#dismissOnboardingBtn").setAttribute("aria-expanded", "false");
      }
    });

    $("#fileUploadInput").addEventListener("change", handleFileUpload);

    $$(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $$("#categoryFilters .filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.activeFilter = pill.dataset.filter;
        $$("#categoryFilters .filter-pill").forEach((p) => p.classList.toggle("is-active", p === pill));
        renderFindings();
      });
    });

    $("#resurrectAllBtn").addEventListener("click", () => applyResurrection(null));
    $("#applySelectedBtn").addEventListener("click", () => applyResurrection(Array.from(state.selectedStepIds)));
    $("#downloadPatchBtn").addEventListener("click", downloadCombinedPatch);
    $("#downloadPatchToastBtn").addEventListener("click", downloadCombinedPatch);
    $("#resetSampleBtn").addEventListener("click", () => {
      if (state.selectedSampleId) {
        runSampleAnalysis(state.selectedSampleId);
      } else if (state.originalFiles.length > 0) {
        analyzeCustomFiles(state.report?.project_name || "Uploaded Codebase", state.originalFiles);
      }
    });

    $("#copyPostMortemBtn").addEventListener("click", copyPostMortemMarkdown);

    // Inspector Drawer
    $("#inspectorToggleBtn").addEventListener("click", () => toggleDrawer(true));
    $("#closeInspectorBtn").addEventListener("click", () => toggleDrawer(false));
    $("#drawerBackdrop").addEventListener("click", () => toggleDrawer(false));
    $("#downloadJsonBtn").addEventListener("click", downloadReportJson);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") toggleDrawer(false);
    });
  }

  function toggleDrawer(open) {
    const drawer = $("#inspectorDrawer");
    const backdrop = $("#drawerBackdrop");
    if (open) {
      drawer.removeAttribute("hidden");
      backdrop.removeAttribute("hidden");
    } else {
      drawer.setAttribute("hidden", "");
      backdrop.setAttribute("hidden", "");
    }
  }

  function switchTab(tabName) {
    $$(".tab-btn").forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    $$(".tab-panel").forEach((p) => {
      const active = p.id === `tab-${tabName}`;
      p.classList.toggle("is-active", active);
      if (active) p.removeAttribute("hidden");
      else p.setAttribute("hidden", "");
    });
  }

  async function loadSamples() {
    const res = await fetch("/api/samples");
    state.samples = await res.json();
    renderSampleCards();
  }

  function renderSampleCards() {
    const container = $("#sampleCards");
    container.innerHTML = state.samples
      .map(
        (s) => `
      <button type="button" class="sample-card ${state.selectedSampleId === s.id ? "is-selected" : ""}" data-sample-id="${escHtml(s.id)}">
        <div class="sample-card-top">
          <h3>${escHtml(s.name)}</h3>
          <span class="sample-era">${escHtml(s.file_count)} files</span>
        </div>
        <div class="sample-stack">${escHtml(s.stack)}</div>
        <p class="sample-tagline">${escHtml(s.tagline)}</p>
      </button>`
      )
      .join("");

    container.querySelectorAll(".sample-card").forEach((card) => {
      card.addEventListener("click", () => runSampleAnalysis(card.dataset.sampleId));
    });
  }

  async function runSampleAnalysis(sampleId) {
    state.selectedSampleId = sampleId;
    state.lastPatch = "";
    $("#resurrectionToast").setAttribute("hidden", "");
    renderSampleCards();

    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_id: sampleId }),
    });
    const report = await res.json();
    state.originalFiles = report.files.map((f) => ({ ...f }));
    applyReportToUI(report);
  }

  async function analyzeCustomFiles(projectName, files) {
    state.selectedSampleId = null;
    state.lastPatch = "";
    $("#resurrectionToast").setAttribute("hidden", "");
    renderSampleCards();

    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ project_name: projectName, files }),
    });
    const report = await res.json();
    state.originalFiles = report.files.map((f) => ({ ...f }));
    applyReportToUI(report);
  }

  async function handleFileUpload(event) {
    const fileList = event.target.files;
    if (!fileList || fileList.length === 0) return;
    const form = new FormData();
    for (const file of fileList) {
      form.append("files", file);
    }
    form.append("project_name", fileList.length === 1 ? fileList[0].name : `Uploaded (${fileList.length} files)`);

    const res = await fetch("/api/analyze/upload", { method: "POST", body: form });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Upload failed" }));
      alert(err.detail || "Upload failed");
      return;
    }
    const report = await res.json();
    state.selectedSampleId = null;
    state.originalFiles = report.files.map((f) => ({ ...f }));
    state.lastPatch = "";
    $("#resurrectionToast").setAttribute("hidden", "");
    renderSampleCards();
    applyReportToUI(report);
    event.target.value = "";
  }

  function applyReportToUI(report) {
    state.report = report;
    state.activeFile = report.files[0]?.path || null;
    state.selectedStepIds = new Set(report.resurrection_plan.map((s) => s.id));
    state.activeFindingId = null;

    renderKpis(report);
    renderFileTabs();
    renderFindings();
    renderCodeViewer();
    renderResurrectionPlan();
    renderGraveyardGraph();
    renderPostMortem();
    renderTelemetry(report);
  }

  function renderKpis(report) {
    const score = report.haunt_score;
    const circumference = 2 * Math.PI * 42;
    const offset = circumference - (score / 100) * circumference;
    const arc = $("#hauntScoreArc");
    arc.style.strokeDashoffset = String(offset);
    arc.style.stroke =
      score >= 60 ? "#ef4444" : score >= 36 ? "#f59e0b" : score > 15 ? "#8b5cf6" : "#10b981";

    $("#hauntScoreValue").textContent = String(score);
    const gradeEl = $("#healthGradeBadge");
    gradeEl.textContent = report.health_grade;
    gradeEl.className = `grade-badge grade-badge--${report.health_grade}`;

    $("#projectTitleDisplay").textContent = report.project_name;
    $("#reportSummaryText").textContent = report.summary;

    $("#metricDeadCode").textContent = String(report.metrics.dead_code_count);
    $("#metricCves").textContent = String(report.metrics.cve_count + report.metrics.rotting_dependency_count);
    $("#metricGhosts").textContent = String(report.metrics.architectural_ghost_count);
    $("#metricProjected").textContent = String(report.metrics.projected_haunt_score);

    $("#tabFindingsCount").textContent = String(report.findings.length);
    $("#tabPlanCount").textContent = String(report.resurrection_plan.length);
    $("#tabGraphCount").textContent = String(report.graph.nodes.length);

    $("#resurrectAllBtn").disabled = report.resurrection_plan.length === 0;
  }

  function renderFileTabs() {
    const container = $("#fileTabs");
    const files = state.report?.files || [];
    container.innerHTML = files
      .map(
        (f) =>
          `<button type="button" class="file-tab ${f.path === state.activeFile ? "is-active" : ""}" data-path="${escHtml(f.path)}">${escHtml(f.path)}</button>`
      )
      .join("");
    container.querySelectorAll(".file-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeFile = btn.dataset.path;
        renderFileTabs();
        renderCodeViewer();
      });
    });
  }

  function renderFindings() {
    const list = $("#findingsList");
    const findings = (state.report?.findings || []).filter(
      (f) => state.activeFilter === "all" || f.category === state.activeFilter
    );

    if (findings.length === 0) {
      list.innerHTML = `<p class="muted" style="padding:12px;">No ghosts detected in this category. Codebase is clean.</p>`;
      return;
    }

    list.innerHTML = findings
      .map(
        (f) => `
      <article class="finding-card ${state.activeFindingId === f.id ? "is-highlighted" : ""}" data-finding-id="${escHtml(f.id)}" data-file="${escHtml(f.file_path)}" data-line="${f.line}">
        <div class="finding-meta">
          <div class="badge-group">
            <span class="sev-badge sev-${escHtml(f.severity)}">${escHtml(f.severity)}</span>
            <span class="ghost-tag">${escHtml(f.ghost_type)}</span>
          </div>
          <span class="loc-tag">${escHtml(f.file_path)}:${f.line}</span>
        </div>
        <h4 class="finding-title">${escHtml(f.title)}</h4>
        <p class="finding-desc">${escHtml(f.description)}</p>
      </article>`
      )
      .join("");

    list.querySelectorAll(".finding-card").forEach((card) => {
      const activate = () => {
        state.activeFindingId = card.dataset.findingId;
        const targetFile = card.dataset.file;
        const targetLine = Number(card.dataset.line);
        if (targetFile !== state.activeFile) {
          state.activeFile = targetFile;
          renderFileTabs();
        }
        renderCodeViewer(targetLine);
        $("#codeLineIndicator").textContent = `${targetFile}:${targetLine}`;
      };
      card.addEventListener("mouseenter", activate);
      card.addEventListener("click", activate);
    });
  }

  function renderCodeViewer(highlightLine = null) {
    const viewer = $("#codeViewer");
    const file = (state.report?.files || []).find((f) => f.path === state.activeFile);
    if (!file) {
      viewer.innerHTML = `<p class="muted" style="padding:14px;">No file selected.</p>`;
      return;
    }

    const hauntedLines = new Set(
      (state.report?.findings || [])
        .filter((f) => f.file_path === file.path)
        .map((f) => f.line)
    );

    const lines = file.content.split("\n");
    viewer.innerHTML = lines
      .map((line, i) => {
        const ln = i + 1;
        const cls = [
          "code-line",
          hauntedLines.has(ln) ? "is-haunted" : "",
          highlightLine === ln ? "is-active-line" : "",
        ]
          .filter(Boolean)
          .join(" ");
        return `<div class="${cls}" data-line="${ln}"><span class="line-num">${ln}</span><span class="line-code">${escHtml(line) || " "}</span></div>`;
      })
      .join("");

    if (highlightLine) {
      const target = viewer.querySelector(`[data-line="${highlightLine}"]`);
      if (target) target.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }

  function renderResurrectionPlan() {
    const container = $("#resurrectionList");
    const steps = state.report?.resurrection_plan || [];
    if (steps.length === 0) {
      container.innerHTML = `<p class="muted">All automated resurrection fixes have been applied. Zero actionable patches remaining.</p>`;
      return;
    }

    container.innerHTML = steps
      .map((step) => {
        const checked = state.selectedStepIds.has(step.id) ? "checked" : "";
        const diffHtml = step.diff_preview
          .split("\n")
          .map((l) => {
            const cls = l.startsWith("+") && !l.startsWith("+++")
              ? "diff-line diff-add"
              : l.startsWith("-") && !l.startsWith("---")
              ? "diff-line diff-del"
              : l.startsWith("@@")
              ? "diff-line diff-hunk"
              : "diff-line";
            return `<span class="${cls}">${escHtml(l)}</span>`;
          })
          .join("");
        return `
        <div class="step-plan-card">
          <div class="step-plan-head">
            <div class="step-plan-left">
              <input type="checkbox" class="step-checkbox" data-step-id="${escHtml(step.id)}" ${checked} />
              <div>
                <h4 class="step-plan-title">${escHtml(step.title)}</h4>
                <p class="step-plan-summary">${escHtml(step.summary)}</p>
              </div>
            </div>
            <div class="step-plan-badges">
              <span class="sev-badge sev-${escHtml(step.severity)}">${escHtml(step.severity)}</span>
              <span class="risk-pill">-${step.risk_reduction} risk</span>
              <span class="effort-pill">${escHtml(step.effort)}</span>
            </div>
          </div>
          <pre class="diff-box">${diffHtml}</pre>
        </div>`;
      })
      .join("");

    container.querySelectorAll(".step-checkbox").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedStepIds.add(cb.dataset.stepId);
        else state.selectedStepIds.delete(cb.dataset.stepId);
      });
    });
  }

  async function applyResurrection(stepIds) {
    if (!state.report) return;
    const res = await fetch("/api/resurrect/apply", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        project_name: state.report.project_name,
        files: state.report.files,
        step_ids: stepIds,
      }),
    });
    const data = await res.json();
    state.lastPatch = data.combined_patch || "";
    applyReportToUI(data.updated_report);

    const toast = $("#resurrectionToast");
    $("#resurrectionToastText").textContent =
      `Resurrected ${data.applied_step_ids.length} fixes: Haunt Score dropped ${data.before_haunt_score} (${data.before_grade}) → ${data.after_haunt_score} (${data.after_grade}).`;
    toast.removeAttribute("hidden");
  }

  function downloadCombinedPatch() {
    const patchText =
      state.lastPatch ||
      (state.report?.resurrection_plan || []).map((s) => s.diff_preview).join("\n");
    if (!patchText) return;
    const blob = new Blob([patchText], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${(state.report?.project_name || "resurrection").toLowerCase().replace(/[^a-z0-9]+/g, "-")}.patch`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function renderGraveyardGraph() {
    const svg = $("#graveyardSvg");
    const graph = state.report?.graph;
    if (!graph || graph.nodes.length === 0) {
      svg.innerHTML = "";
      return;
    }

    const colX = { file: 150, package: 430, runtime: 430, ghost: 685 };
    const buckets = { left: [], mid: [], right: [] };
    graph.nodes.forEach((n) => {
      if (n.kind === "file") buckets.left.push(n);
      else if (n.kind === "ghost") buckets.right.push(n);
      else buckets.mid.push(n);
    });

    const positions = new Map();
    const layoutColumn = (arr, x) => {
      const gap = Math.min(82, 370 / Math.max(1, arr.length));
      const startY = 220 - ((arr.length - 1) * gap) / 2;
      arr.forEach((node, idx) => {
        positions.set(node.id, { x, y: Math.max(46, Math.min(395, startY + idx * gap)) });
      });
    };

    layoutColumn(buckets.left, colX.file);
    layoutColumn(buckets.mid, colX.package);
    layoutColumn(buckets.right, colX.ghost);

    const statusColor = {
      healthy: "#10b981",
      warning: "#38bdf8",
      haunted: "#f59e0b",
      critical: "#ef4444",
    };

    const headers = `
      <text x="150" y="24" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700">SOURCE FILES</text>
      <text x="430" y="24" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700">PACKAGES &amp; RUNTIMES</text>
      <text x="685" y="24" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700">ARCHITECTURAL GHOSTS</text>
    `;

    const edgesSvg = graph.edges
      .map((e) => {
        const s = positions.get(e.source);
        const t = positions.get(e.target);
        if (!s || !t) return "";
        const stroke = e.haunted ? "rgba(239, 68, 68, 0.55)" : "rgba(148, 163, 184, 0.25)";
        const dash = e.haunted ? 'stroke-dasharray="5 4"' : "";
        return `<line x1="${s.x}" y1="${s.y}" x2="${t.x}" y2="${t.y}" stroke="${stroke}" stroke-width="${e.haunted ? 2 : 1.3}" ${dash} />`;
      })
      .join("");

    const nodesSvg = graph.nodes
      .map((n) => {
        const pos = positions.get(n.id);
        const color = statusColor[n.status] || "#94a3b8";
        const label = n.label.length > 21 ? `${n.label.slice(0, 19)}…` : n.label;
        return `
        <g class="graph-node" data-node-id="${escHtml(n.id)}" transform="translate(${pos.x}, ${pos.y})">
          <rect x="-86" y="-20" width="172" height="40" rx="10" fill="#121620" stroke="${color}" stroke-width="1.6" />
          <circle cx="-70" cy="0" r="5" fill="${color}" />
          <text x="-58" y="-2" fill="#f1f5f9" font-size="11.5" font-weight="600">${escHtml(label)}</text>
          <text x="-58" y="12" fill="#94a3b8" font-size="9.5">${escHtml(n.kind.toUpperCase())}${n.cve_count ? ` · ${n.cve_count} CVE` : ""}</text>
        </g>`;
      })
      .join("");

    svg.innerHTML = headers + edgesSvg + nodesSvg;

    svg.querySelectorAll(".graph-node").forEach((el) => {
      const inspect = () => {
        const node = graph.nodes.find((n) => n.id === el.dataset.nodeId);
        if (node) renderGraphNodeDetail(node);
      };
      el.addEventListener("click", inspect);
      el.addEventListener("mouseenter", inspect);
    });

    const firstCritical = graph.nodes.find((n) => n.status === "critical") || graph.nodes[0];
    if (firstCritical) renderGraphNodeDetail(firstCritical);
  }

  function renderGraphNodeDetail(node) {
    const linked = (state.report?.findings || []).filter((f) => node.finding_ids.includes(f.id));
    const el = $("#graphNodeDetail");
    el.innerHTML = `
      <div>
        <div class="badge-group" style="margin-bottom:6px;">
          <span class="sev-badge sev-${node.status === "critical" ? "critical" : node.status === "haunted" ? "high" : "low"}">${escHtml(node.status)}</span>
          <span class="ghost-tag">${escHtml(node.kind)}</span>
        </div>
        <h4 style="margin:0 0 4px;">${escHtml(node.label)}</h4>
        ${node.latest_version && node.latest_version !== node.version ? `<p class="muted">Safe target: <code>${escHtml(node.latest_version)}</code></p>` : ""}
      </div>
      ${
        linked.length
          ? linked
              .map(
                (f) => `
            <div class="finding-card" style="cursor:default;">
              <div class="finding-meta">
                <span class="sev-badge sev-${escHtml(f.severity)}">${escHtml(f.severity)}</span>
                <span class="loc-tag">${escHtml(f.file_path)}:${f.line}</span>
              </div>
              <h4 class="finding-title">${escHtml(f.title)}</h4>
              <p class="finding-desc">${escHtml(f.remediation)}</p>
            </div>`
              )
              .join("")
          : `<p class="muted">No active findings attached directly to this node.</p>`
      }
    `;
  }

  function renderPostMortem() {
    const el = $("#postMortemTimeline");
    const events = state.report?.post_mortem || [];
    el.innerHTML = events
      .map(
        (ev) => `
      <div class="timeline-item" data-phase="${escHtml(ev.phase)}">
        <div class="timeline-time">${escHtml(ev.timestamp)}</div>
        <div>
          <span class="timeline-phase">${escHtml(ev.phase)}</span>
          <h4 class="timeline-title">${escHtml(ev.title)}</h4>
          <p class="timeline-detail">${escHtml(ev.detail)}</p>
        </div>
      </div>`
      )
      .join("");
  }

  async function copyPostMortemMarkdown() {
    if (!state.report) return;
    const lines = [
      `# Incident Post-Mortem — ${state.report.project_name}`,
      `**Haunt Score:** ${state.report.haunt_score}/100 (Grade ${state.report.health_grade})`,
      "",
      ...state.report.post_mortem.map(
        (e) => `- **${e.timestamp} [${e.phase}]** ${e.title} — ${e.detail}`
      ),
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      $("#copyPostMortemBtn").textContent = "Copied!";
      setTimeout(() => ($("#copyPostMortemBtn").textContent = "Copy Markdown"), 1800);
    } catch {
      $("#copyPostMortemBtn").textContent = "Copy failed";
    }
  }

  function renderTelemetry(report) {
    const t = report.telemetry;
    $("#telemetryList").innerHTML = `
      <dt>Report ID</dt><dd>${escHtml(report.report_id)}</dd>
      <dt>Engine Version</dt><dd>${escHtml(t.engine_version)}</dd>
      <dt>Scan Duration</dt><dd>${t.duration_ms} ms</dd>
      <dt>Rules Evaluated</dt><dd>${t.rules_evaluated}</dd>
      <dt>Python AST Parsed</dt><dd>${t.ast_files_parsed}</dd>
      <dt>JS/TS Scanned</dt><dd>${t.js_files_scanned}</dd>
      <dt>Manifests Scanned</dt><dd>${t.manifests_scanned}</dd>
      <dt>CVE Catalog Entries</dt><dd>${t.cve_catalog_entries}</dd>
    `;
  }

  async function loadKiroMeta() {
    try {
      const res = await fetch("/api/kiro/meta");
      const meta = await res.json();
      $("#kiroMetaContainer").innerHTML = `
        <div class="kiro-group">
          <strong>Specs (.kiro/specs/graveyard-shift)</strong>
          <ul>${meta.specs.map((f) => `<li><code>${escHtml(f)}</code></li>`).join("")}</ul>
        </div>
        <div class="kiro-group">
          <strong>Steering (.kiro/steering)</strong>
          <ul>${meta.steering.map((f) => `<li><code>${escHtml(f)}</code></li>`).join("")}</ul>
        </div>
        <div class="kiro-group">
          <strong>Agent Hooks (.kiro/hooks)</strong>
          <ul>${meta.hooks.map((h) => `<li>${escHtml(h.name)} (<code>${escHtml(h.trigger)}</code>)</li>`).join("")}</ul>
        </div>
      `;
    } catch {
      $("#kiroMetaContainer").textContent = "Unable to load Kiro metadata.";
    }
  }

  function downloadReportJson() {
    if (!state.report) return;
    const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${state.report.report_id.toLowerCase()}-report.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
