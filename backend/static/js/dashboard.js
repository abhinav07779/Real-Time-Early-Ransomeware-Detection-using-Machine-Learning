let telemetryChart = null;
let benchmarkChart = null;
let rocChart = null;
let lastAlertId = null;
let statusOverrideUntil = 0;

function fmtTime(epochSec) {
  if (!epochSec) return "--:--:--";
  return new Date(epochSec * 1000).toLocaleTimeString();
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
      plugins: {
        legend: { labels: { color: "#e2e8f0" } },
      },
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

  const latText = models
    .map((m) => `${m.display_name}: ${m.latency_ms} ms`)
    .join(" | ");
  document.getElementById("latencySummary").textContent = latText;
}

async function refreshDashboard() {
  const [summaryRes, histRes, incRes] = await Promise.all([
    fetch("/api/dashboard/summary"),
    fetch("/api/telemetry/history?limit=35"),
    fetch("/api/incidents?limit=20"),
  ]);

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
    document.getElementById("kpiPreservation").textContent = `${sb.preservation_pct.toFixed(1)}%`;
    document.getElementById("kpiFileCounts").textContent =
      `${sb.files_intact} / ${sb.files_total} intact files (${sb.files_affected} affected)`;
    document.getElementById("kpiIncidents").textContent = String(s.incident_count);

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
            <td>${i.model_name}</td>
            <td><span class="badge-danger">${(i.confidence * 100).toFixed(1)}%</span></td>
            <td><code>${i.terminated_pids || i.pid || "N/A"}</code></td>
            <td>${i.process_name || "Unknown"}</td>
            <td>${i.r_mod} / ${Number(i.m_ext).toFixed(2)} / ${Number(i.h_avg).toFixed(2)}</td>
            <td><span class="badge-ok">${i.files_intact}/${i.files_total} (${i.preservation_pct}%)</span></td>
            <td>${i.action_taken}</td>
          </tr>
        `
        )
        .join("");
    }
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
        <span><strong>${item.process_name}</strong> ${item.notes ? "— " + item.notes : ""}</span>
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

function bindEvents() {
  document.getElementById("startSensorBtn").addEventListener("click", async () => {
    const payload = {
      model_name: document.getElementById("modelSelect").value,
      window_sec: Number(document.getElementById("windowSelect").value),
      threshold: Number(document.getElementById("thresholdInput").value),
    };
    await fetch("/api/agent/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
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

  document.getElementById("clearHistoryBtn").addEventListener("click", async () => {
    await fetch("/api/telemetry/clear", { method: "POST" });
    refreshDashboard();
  });

  document.getElementById("dismissAlertBtn").addEventListener("click", () => {
    document.getElementById("alertBanner").classList.add("hidden");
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
  refreshWhitelist();
  refreshDashboard();
  setInterval(refreshDashboard, 1000);
});
