let telemetryChart = null;
let benchmarkChart = null;
let rocChart = null;
let lastAlertId = null;
let statusOverrideUntil = 0;
let activeTab = "monitor";

const VALID_TABS = new Set(["monitor", "files", "incidents", "analytics", "settings"]);

function fmtTime(epochSec) {
  if (!epochSec) return "--:--:--";
  return new Date(epochSec * 1000).toLocaleTimeString();
}

function fmtBytes(bytes) {
  if (bytes === undefined || bytes === null) return "--";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function switchTab(tabName) {
  if (!VALID_TABS.has(tabName)) tabName = "monitor";
  activeTab = tabName;

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });

  if (window.location.hash !== `#${tabName}`) {
    history.replaceState(null, "", `#${tabName}`);
  }

  if (tabName === "monitor" && telemetryChart) telemetryChart.resize();
  if (tabName === "analytics") {
    if (benchmarkChart) benchmarkChart.resize();
    if (rocChart) rocChart.resize();
  }
  if (tabName === "files") refreshExplorer();
  if (tabName === "settings") loadDirectoryPresets();
  refreshDashboard();
}

function initCharts() {
  const tCtx = document.getElementById("telemetryChart").getContext("2d");
  telemetryChart = new Chart(tCtx, {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label: "File Modification Rate (R_mod / window)",
          data: [],
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56, 189, 248, 0.14)",
          yAxisID: "y",
          tension: 0.25,
          fill: true,
          pointRadius: 3,
        },
        {
          label: "Mean Shannon Entropy H(X) (bits/byte)",
          data: [],
          borderColor: "#ef4444",
          backgroundColor: "rgba(239, 68, 68, 0.1)",
          yAxisID: "y1",
          tension: 0.25,
          borderDash: [4, 3],
          pointRadius: 3,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { labels: { color: "#e2e8f0" } } },
      scales: {
        x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
        y: {
          type: "linear",
          position: "left",
          beginAtZero: true,
          title: { display: true, text: "File Modifications / Window", color: "#38bdf8" },
          ticks: { color: "#94a3b8" },
          grid: { color: "#1e293b" },
        },
        y1: {
          type: "linear",
          position: "right",
          min: 0,
          max: 8.2,
          title: { display: true, text: "Shannon Entropy (bits/byte)", color: "#ef4444" },
          ticks: { color: "#94a3b8" },
          grid: { drawOnChartArea: false },
        },
      },
    },
  });

  const bCtx = document.getElementById("benchmarkChart").getContext("2d");
  benchmarkChart = new Chart(bCtx, {
    type: "bar",
    data: {
      labels: [],
      datasets: [
        { label: "Accuracy (%)", data: [], backgroundColor: "#0284c7" },
        { label: "F1-Score (%)", data: [], backgroundColor: "#22c55e" },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: "#e2e8f0" } } },
      scales: {
        x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
        y: { min: 85, max: 100, ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
      },
    },
  });

  const rCtx = document.getElementById("rocChart").getContext("2d");
  rocChart = new Chart(rCtx, {
    type: "line",
    data: { datasets: [] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: "#e2e8f0" } } },
      scales: {
        x: {
          type: "linear",
          min: 0,
          max: 1,
          title: { display: true, text: "False Positive Rate", color: "#94a3b8" },
          ticks: { color: "#94a3b8" },
          grid: { color: "#1e293b" },
        },
        y: {
          type: "linear",
          min: 0,
          max: 1.02,
          title: { display: true, text: "True Positive Rate", color: "#94a3b8" },
          ticks: { color: "#94a3b8" },
          grid: { color: "#1e293b" },
        },
      },
    },
  });
}

async function loadBenchmarks() {
  const res = await fetch("/api/benchmark");
  if (!res.ok) return;
  const data = await res.json();
  const models = Object.values(data.models || {});

  document.getElementById("datasetMetaText").textContent =
    `Stratified 70/30 evaluation (${data.train_samples} train / ${data.test_samples} test across ${data.dataset_total} windows)`;

  benchmarkChart.data.labels = models.map((m) => m.display_name);
  benchmarkChart.data.datasets[0].data = models.map((m) => m.accuracy_pct);
  benchmarkChart.data.datasets[1].data = models.map((m) => Number((m.f1 * 100).toFixed(2)));
  benchmarkChart.update();

  const colors = {
    random_forest: "#22c55e",
    mlp: "#38bdf8",
    logistic_regression: "#f59e0b",
  };
  rocChart.data.datasets = models.map((m) => ({
    label: `${m.display_name} (AUC=${m.roc_auc.toFixed(3)})`,
    data: m.roc_curve.map((pt) => ({ x: pt.fpr, y: pt.tpr })),
    borderColor: colors[m.key] || "#a855f7",
    borderWidth: 2,
    pointRadius: 0,
    tension: 0.15,
  }));
  rocChart.update();

  document.getElementById("latencySummary").textContent = models
    .map((m) => `${m.display_name}: ${m.latency_ms} ms`)
    .join(" | ");

  const cmGrid = document.getElementById("confusionGrid");
  cmGrid.innerHTML = models
    .map((m) => {
      const cm = m.confusion_matrix || [[0, 0], [0, 0]];
      return `
        <div class="cm-card">
          <strong>${escapeHtml(m.display_name)}</strong>
          <span class="helper-text">Acc: ${m.accuracy_pct}% | Prec: ${m.precision} | Rec: ${m.recall}</span>
          <table class="cm-table">
            <thead>
              <tr><th></th><th>Pred Benign</th><th>Pred Ransomware</th></tr>
            </thead>
            <tbody>
              <tr><th>Actual Benign</th><td><span class="badge-ok">${cm[0][0]} (TN)</span></td><td><span class="badge-warn">${cm[0][1]} (FP)</span></td></tr>
              <tr><th>Actual Ransomware</th><td><span class="badge-danger">${cm[1][0]} (FN)</span></td><td><span class="badge-ok">${cm[1][1]} (TP)</span></td></tr>
            </tbody>
          </table>
        </div>
      `;
    })
    .join("");
}

function renderFileActivityRows(files, tbodyId, emptyText) {
  const tbody = document.getElementById(tbodyId);
  if (!files.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">${emptyText}</td></tr>`;
    return;
  }
  const actionClass = (f) => {
    if (f.action === "CREATED") return "badge-create";
    if (f.action === "RENAMED") return f.ext_changed ? "badge-danger" : "badge-warn";
    if (f.action === "DELETED") return "badge-danger";
    return "badge-mod";
  };

  tbody.innerHTML = files
    .map(
      (f) => `
      <tr>
        <td>${fmtTime(f.timestamp)}</td>
        <td><code>${escapeHtml(f.filename)}</code></td>
        <td><span class="${actionClass(f)}">${escapeHtml(f.action)}</span></td>
        <td>${f.action === "DELETED" ? "--" : Number(f.entropy).toFixed(2)}</td>
        <td>${f.prediction === 1 ? '<span class="badge-danger">Blocked Burst</span>' : '<span class="badge-ok">Normal</span>'}</td>
      </tr>
    `
    )
    .join("");
}

async function refreshExplorer() {
  const res = await fetch("/api/sandbox/files");
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById("explorerDirText").textContent = data.watch_dir || "";
  const files = data.files || [];
  const tbody = document.getElementById("explorerBody");
  if (!files.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">Folder is empty.</td></tr>';
    return;
  }
  tbody.innerHTML = files
    .map(
      (f) => `
      <tr>
        <td><code>${escapeHtml(f.name)}</code></td>
        <td>${fmtBytes(f.size_bytes)}</td>
        <td>${fmtTime(f.modified_at)}</td>
        <td>${f.status === "locked" ? '<span class="badge-danger">LOCKED</span>' : '<span class="badge-ok">INTACT</span>'}</td>
      </tr>
    `
    )
    .join("");
}

async function loadDirectoryPresets() {
  const res = await fetch("/api/directories");
  if (!res.ok) return;
  const data = await res.json();
  const input = document.getElementById("watchDirInput");
  if (data.active_watch_dir && document.activeElement !== input) {
    input.value = data.active_watch_dir;
  }
  const row = document.getElementById("presetDirsRow");
  row.innerHTML = (data.presets || [])
    .map(
      (p) =>
        `<button type="button" class="btn btn-ghost preset-dir-btn" data-path="${escapeHtml(p.path)}">${escapeHtml(p.label)}</button>`
    )
    .join("");

  row.querySelectorAll(".preset-dir-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      input.value = btn.dataset.path;
    });
  });
}

async function refreshDashboard() {
  const q = encodeURIComponent(document.getElementById("fileSearchInput")?.value || "");
  const action = encodeURIComponent(document.getElementById("fileActionFilter")?.value || "ALL");

  const requests = [
    fetch("/api/dashboard/summary"),
    fetch("/api/telemetry/history?limit=35"),
    fetch("/api/incidents?limit=30"),
    fetch(`/api/file-activity?limit=50&action=${action}&q=${q}`),
  ];
  const [summaryRes, histRes, incRes, filesRes] = await Promise.all(requests);

  if (summaryRes.ok) {
    const s = await summaryRes.json();
    const pill = document.getElementById("sensorStatusPill");
    const statusText = document.getElementById("sensorStatusText");
    const startBtn = document.getElementById("startSensorBtn");
    const stopBtn = document.getElementById("stopSensorBtn");

    if (s.agent.active) {
      pill.classList.add("active");
      statusText.textContent = s.agent.running
        ? `SENSOR ACTIVE (PID ${s.agent.pid})`
        : "EXTERNAL AGENT ACTIVE";
      startBtn.disabled = s.agent.running;
      stopBtn.disabled = !s.agent.running;
    } else {
      pill.classList.remove("active");
      statusText.textContent = "SENSOR STOPPED";
      startBtn.disabled = false;
      stopBtn.disabled = true;
    }

    const sb = s.sandbox;
    document.getElementById("activeWatchDirText").textContent = sb.path;
    document.getElementById("kpiPreservation").textContent = `${sb.preservation_pct.toFixed(1)}%`;
    document.getElementById("kpiFileCounts").textContent =
      `${sb.files_intact} / ${sb.files_total} intact files (${sb.files_affected} affected)`;
    document.getElementById("kpiIncidents").textContent = String(s.incident_count);

    const incBadge = document.getElementById("navIncidentBadge");
    incBadge.textContent = String(s.incident_count);
    incBadge.classList.toggle("has-alerts", s.incident_count > 0);

    if (s.latest_incident) {
      const inc = s.latest_incident;
      document.getElementById("kpiLastPid").textContent =
        `Last blocked PID: ${inc.pid ?? "N/A"} (${inc.process_name})`;
      if (lastAlertId !== null && inc.id !== lastAlertId) {
        document.getElementById("alertBanner").classList.remove("hidden");
        document.getElementById("alertDetails").textContent =
          `${inc.action_taken} | Confidence ${(inc.confidence * 100).toFixed(1)}% | ` +
          `Preserved ${inc.files_intact}/${inc.files_total} files (${inc.preservation_pct}%)`;
      }
      lastAlertId = inc.id;
    } else {
      lastAlertId = 0;
      document.getElementById("kpiLastPid").textContent = "No terminated PIDs";
    }

    const w = s.latest_window;
    if (w) {
      const probPct = (w.probability * 100).toFixed(2);
      document.getElementById("kpiProbability").textContent = `${probPct}%`;
      document.getElementById("kpiPredictionState").textContent =
        w.prediction === 1 ? "MALICIOUS BURST DETECTED" : "Normal Baseline";
      document.getElementById("kpiLatency").textContent = `${w.latency_ms.toFixed(2)} ms`;
      document.getElementById("kpiActiveModel").textContent = `Active: ${w.model_name}`;
      document.getElementById("featMod").textContent = w.r_mod;
      document.getElementById("featCreate").textContent = w.r_create;
      document.getElementById("featDel").textContent = w.r_del;
      document.getElementById("featRen").textContent = w.r_ren;
      document.getElementById("featExt").textContent = Number(w.m_ext).toFixed(2);
      document.getElementById("featEnt").textContent = Number(w.h_avg).toFixed(2);
    }

    const sim = s.simulator;
    const simEl = document.getElementById("simStatusText");
    if (Date.now() >= statusOverrideUntil) {
      if (sim.running) {
        simEl.textContent = `Running '${sim.mode}' workload (PID ${sim.pid})...`;
      } else if (sim.mode) {
        simEl.textContent = `Last test '${sim.mode}' finished (exit code ${sim.exit_code}).`;
      }
    }
  }

  if (histRes.ok) {
    const h = await histRes.json();
    const rows = h.telemetry || [];
    telemetryChart.data.labels = rows.map((r) => fmtTime(r.timestamp));
    telemetryChart.data.datasets[0].data = rows.map((r) => r.r_mod);
    telemetryChart.data.datasets[1].data = rows.map((r) => r.h_avg);
    telemetryChart.update();
  }

  if (incRes.ok) {
    const incData = await incRes.json();
    const incidents = incData.incidents || [];
    const tbody = document.getElementById("incidentsBody");
    if (!incidents.length) {
      tbody.innerHTML =
        '<tr><td colspan="8" class="empty-cell">No containment incidents recorded yet.</td></tr>';
    } else {
      tbody.innerHTML = incidents
        .map(
          (i) => `
          <tr>
            <td>${fmtTime(i.timestamp)}</td>
            <td>${escapeHtml(i.model_name)}</td>
            <td><span class="badge-danger">${(i.confidence * 100).toFixed(1)}%</span></td>
            <td><code>${escapeHtml(i.terminated_pids || i.pid || "N/A")}</code></td>
            <td>
              <strong>${escapeHtml(i.process_name || "Unknown")}</strong>
              ${i.process_cmdline ? `<span class="cmdline-preview" title="${escapeHtml(i.process_cmdline)}">${escapeHtml(i.process_cmdline)}</span>` : ""}
            </td>
            <td>${i.r_mod} / ${Number(i.m_ext).toFixed(2)} / ${Number(i.h_avg).toFixed(2)}</td>
            <td><span class="badge-ok">${i.files_intact}/${i.files_total} (${i.preservation_pct}%)</span></td>
            <td>${escapeHtml(i.action_taken)}</td>
          </tr>
        `
        )
        .join("");
    }
  }

  if (filesRes.ok) {
    const fileData = await filesRes.json();
    const files = fileData.files || [];
    document.getElementById("navFileBadge").textContent = String(files.length);

    const activeBadge = document.getElementById("activeFileBadge");
    if (!files.length) {
      activeBadge.textContent = "No recent file changes";
      activeBadge.classList.remove("active");
    } else {
      const latest = files[0];
      activeBadge.textContent = `Latest: ${latest.filename} (${latest.action})`;
      activeBadge.classList.add("active");
    }

    renderFileActivityRows(
      files.slice(0, 10),
      "fileActivityPreviewBody",
      "Waiting for file modifications..."
    );
    renderFileActivityRows(
      files,
      "fileActivityFullBody",
      "No matching file activity recorded yet."
    );
  }

  if (activeTab === "files") {
    refreshExplorer();
  }
}

async function refreshWhitelist() {
  const res = await fetch("/api/whitelist");
  if (!res.ok) return;
  const data = await res.json();
  const list = document.getElementById("whitelistList");
  const items = data.whitelist || [];
  if (!items.length) {
    list.innerHTML = '<li class="helper-text">No custom whitelisted processes.</li>';
    return;
  }
  list.innerHTML = items
    .map(
      (item) => `
      <li class="whitelist-item">
        <span><strong>${escapeHtml(item.process_name)}</strong> ${item.notes ? "— " + escapeHtml(item.notes) : ""}</span>
        <button class="btn btn-ghost" onclick="removeWhitelist(${item.id})">Remove</button>
      </li>
    `
    )
    .join("");
}

async function removeWhitelist(id) {
  await fetch(`/api/whitelist/${id}`, { method: "DELETE" });
  refreshWhitelist();
}

async function startSensorWithCurrentSettings() {
  const payload = {
    model_name: document.getElementById("modelSelect").value,
    window_sec: Number(document.getElementById("windowSelect").value),
    threshold: Number(document.getElementById("thresholdInput").value),
    watch_dir: document.getElementById("watchDirInput").value,
    lock_on_contain: document.getElementById("lockOnContainCheck").checked,
  };
  const res = await fetch("/api/agent/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res;
}

async function clearAllHistory() {
  await fetch("/api/telemetry/clear", { method: "POST" });
  refreshDashboard();
}

function bindEvents() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("startSensorBtn").addEventListener("click", async () => {
    await startSensorWithCurrentSettings();
    refreshDashboard();
  });

  document.getElementById("stopSensorBtn").addEventListener("click", async () => {
    await fetch("/api/agent/stop", { method: "POST" });
    refreshDashboard();
  });

  document.getElementById("resetSandboxBtn").addEventListener("click", async () => {
    const btn = document.getElementById("resetSandboxBtn");
    const simEl = document.getElementById("simStatusText");
    btn.disabled = true;
    btn.textContent = "Resetting Sandbox...";
    try {
      const res = await fetch("/api/sandbox/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ count: 40 }),
      });
      if (res.ok) {
        statusOverrideUntil = Date.now() + 4000;
        simEl.textContent = "Sandbox reset: 40 clean benign files restored.";
      }
      document.getElementById("alertBanner").classList.add("hidden");
      await refreshDashboard();
    } finally {
      btn.disabled = false;
      btn.textContent = "Reset Sandbox (40 Benign Files)";
    }
  });

  document.getElementById("runBenignBtn").addEventListener("click", async () => {
    await fetch("/api/sandbox/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "benign" }),
    });
    refreshDashboard();
  });

  document.getElementById("runRansomBtn").addEventListener("click", async () => {
    await fetch("/api/sandbox/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "ransomware" }),
    });
    refreshDashboard();
  });

  document.getElementById("clearHistoryBtn").addEventListener("click", clearAllHistory);
  document.getElementById("clearIncidentsBtn").addEventListener("click", clearAllHistory);
  document.getElementById("refreshExplorerBtn").addEventListener("click", refreshExplorer);
  document.getElementById("fileSearchInput").addEventListener("input", refreshDashboard);
  document.getElementById("fileActionFilter").addEventListener("change", refreshDashboard);

  document.getElementById("dismissAlertBtn").addEventListener("click", () => {
    document.getElementById("alertBanner").classList.add("hidden");
  });

  document.getElementById("retrainModelsBtn").addEventListener("click", async () => {
    const btn = document.getElementById("retrainModelsBtn");
    btn.disabled = true;
    btn.textContent = "Training Models...";
    try {
      const res = await fetch("/api/models/retrain", { method: "POST" });
      if (res.ok) await loadBenchmarks();
    } finally {
      btn.disabled = false;
      btn.textContent = "Re-train & Benchmark Models";
    }
  });

  document.getElementById("applyWatchDirBtn").addEventListener("click", async () => {
    const statusEl = document.getElementById("settingsStatusText");
    const res = await startSensorWithCurrentSettings();
    if (res.ok) {
      const data = await res.json();
      statusEl.textContent = `Sensor restarted on '${data.config.watch_dir}' (PID ${data.pid}).`;
    } else {
      const err = await res.json();
      statusEl.textContent = `Error: ${err.error || "Failed to update folder."}`;
    }
    refreshDashboard();
  });

  document.getElementById("whitelistForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const process_name = document.getElementById("whitelistName").value;
    const notes = document.getElementById("whitelistNotes").value;
    await fetch("/api/whitelist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ process_name, notes }),
    });
    document.getElementById("whitelistName").value = "";
    document.getElementById("whitelistNotes").value = "";
    refreshWhitelist();
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initCharts();
  bindEvents();
  loadBenchmarks();
  loadDirectoryPresets();
  refreshWhitelist();

  const initialHash = window.location.hash.replace("#", "");
  if (VALID_TABS.has(initialHash)) {
    switchTab(initialHash);
  } else {
    refreshDashboard();
  }
  setInterval(refreshDashboard, 1000);
});
