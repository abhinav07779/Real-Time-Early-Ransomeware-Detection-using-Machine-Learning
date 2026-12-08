# Real-Time Early Ransomware Detection Using Machine Learning and Behavioral Analysis

A two-tier hybrid endpoint detection and automated containment system built from the architecture described in *"Real-Time Early Ransomware Detection Using Machine Learning and Behavioral Analysis"*.

## Architecture

- **Tier 1 — Local Endpoint Monitoring & Containment Agent (`agent/`)**
  - `watchdog` captures live file modification, creation, deletion, and rename events inside the monitored directory.
  - Non-overlapping sliding windows (`Δt = 2.0s` default) extract a 6-dimensional behavioral feature vector `x_t = [R_mod, R_create, R_del, R_ren, M_ext, H_avg]`, sampling up to the first 64 KB of modified/created files for Shannon byte entropy `H(X)`.
  - Loads a locally persisted classifier (`random_forest`, `logistic_regression`, or `mlp`) via `joblib` for sub-millisecond/low-millisecond inference (`< 1.5 ms`).
  - When `P(y = 1 | x_t) >= τ` (`τ = 0.80`), `psutil` identifies the offending process targeting the monitored directory, issues `SIGTERM` / `TerminateProcess`, computes file preservation, and streams the alert to the console.

- **Tier 2 — Centralized Flask Web Console & SQLite Audit Store (`backend/`)**
  - Flask REST API (`/api/telemetry`, `/api/alerts`, `/api/dashboard/summary`, `/api/benchmark`, `/api/agent/start`, `/api/agent/stop`, `/api/whitelist`, `/api/sandbox/*`).
  - SQLite WAL database (`data/ransomware_audit.db`) storing sliding-window telemetry, blocked PIDs, and whitelisted processes.
  - Real-time Chart.js SOC dashboard (`backend/templates/index.html`) displaying live modification rate vs. Shannon entropy, model accuracy/F1 benchmarks, ROC curves, and interactive sandbox controls.

- **ML Pipeline (`ml/`)**
  - `ml/generate_dataset.py`: Generates 3,000 labeled 2.0s sliding-window records (1,500 benign across editing, batch copying, compilation, and ZIP archiving; 1,500 ransomware across in-place, out-of-place, and throttled encryption bursts).
  - `ml/train_models.py`: Evaluates Logistic Regression, Random Forest (100 trees), and MLP (64, 32 ReLU) on a stratified 70/30 split and exports `.joblib` models + `models/metrics_benchmark.json`.

- **Safe Sandbox Testbed (`simulator/`)**
  - Strictly restricted to `sandbox_target/` via `assert_safe_sandbox_path()`.
  - Includes 40-file benign dataset generator (`setup_sandbox.py`), benign edits + ZIP archiver (`benign_workload.py`), and controlled AES-256-GCM simulator (`ransom_sim.py`).

## Quick Start

1. **Activate virtual environment & install dependencies** (already configured in `.venv`):
   ```powershell
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Generate dataset, train models, and populate the 40-file sandbox**:
   ```powershell
   python -m ml.train_models
   python -m simulator.setup_sandbox
   ```

3. **Launch the Flask Web Console**:
   ```powershell
   python -m backend.app
   ```
   Open `http://127.0.0.1:5000` in your browser.

4. **Test Real-Time Detection & Containment from the Dashboard**:
   - Click **Start Sensor** (uses Random Forest, `Δt = 2.0s`, `τ = 0.80`).
   - Click **Run Benign Workload (Edits + ZIP)** to verify routine high-entropy compression does not trigger false positives.
   - Click **Launch Ransomware Simulator** to watch `R_mod` and `H_avg` spike, the ML engine cross `τ = 0.80`, terminate the simulator PID mid-flight, and preserve ~85–90%+ of files.

5. **Run Automated Tests**:
   ```powershell
   pytest -v
   ```
