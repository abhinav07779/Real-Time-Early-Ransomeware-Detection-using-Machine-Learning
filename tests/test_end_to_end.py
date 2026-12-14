"""End-to-end automated verification tests for ML, API, and real-time containment."""

import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from agent.containment import compute_directory_preservation
from agent.monitor import EndpointAgent
from backend.app import create_app
from config import BASE_DIR, SANDBOX_DIR
from ml.entropy import file_header_entropy, shannon_entropy_bytes
from ml.generate_dataset import generate_dataset
from ml.train_models import train_and_benchmark
from simulator.setup_sandbox import populate_sandbox


def test_shannon_entropy_bounds():
    assert shannon_entropy_bytes(b"") == 0.0
    low_entropy = shannon_entropy_bytes(b"Hello security telemetry! " * 200)
    assert 3.0 < low_entropy < 5.2
    high_entropy = shannon_entropy_bytes(os.urandom(65536))
    assert high_entropy > 7.9


def test_file_header_entropy_missing_file(tmp_path: Path):
    assert file_header_entropy(tmp_path / "does_not_exist.txt") is None


def test_dataset_and_model_training(tmp_path: Path):
    dataset_path = tmp_path / "windows.csv"
    benchmark_path = tmp_path / "benchmark.json"
    df = generate_dataset(output_path=dataset_path, total_samples=3000, seed=42)
    assert len(df) == 3000
    assert int((df["label"] == 0).sum()) == 1500
    assert int((df["label"] == 1).sum()) == 1500

    summary = train_and_benchmark(
        dataset_path=dataset_path,
        benchmark_path=benchmark_path,
        seed=42,
    )
    assert summary["train_samples"] == 2100
    assert summary["test_samples"] == 900
    for model_key in ("logistic_regression", "random_forest", "mlp"):
        metrics = summary["models"][model_key]
        assert metrics["accuracy_pct"] >= 95.0
        assert metrics["roc_auc"] >= 0.97
        assert metrics["latency_ms"] < 10.0


def test_flask_api_and_sqlite_audit(tmp_path: Path):
    db_path = tmp_path / "test_audit.db"
    bench_path = tmp_path / "benchmark.json"
    bench_path.write_text('{"models": {}}', encoding="utf-8")

    app = create_app(db_path=db_path, benchmark_path=bench_path)
    client = app.test_client()

    t_resp = client.post(
        "/api/telemetry",
        json={
            "agent_id": "test-agent",
            "model_name": "random_forest",
            "window_sec": 2.0,
            "r_mod": 2,
            "r_create": 0,
            "r_del": 0,
            "r_ren": 0,
            "m_ext": 0.0,
            "h_avg": 4.6,
            "probability": 0.02,
            "prediction": 0,
            "latency_ms": 0.85,
            "file_events": [
                {
                    "timestamp": time.time(),
                    "action": "MODIFIED",
                    "filename": "report_01.txt",
                    "entropy": 4.6,
                    "ext_changed": False,
                }
            ],
        },
    )
    assert t_resp.status_code == 201

    files_resp = client.get("/api/file-activity?action=MODIFIED&q=report").get_json()
    assert len(files_resp["files"]) == 1
    assert files_resp["files"][0]["filename"] == "report_01.txt"
    assert files_resp["files"][0]["action"] == "MODIFIED"
    assert client.get("/api/file-activity?action=DELETED").get_json()["files"] == []

    a_resp = client.post(
        "/api/alerts",
        json={
            "agent_id": "test-agent",
            "model_name": "random_forest",
            "confidence": 0.99,
            "threshold": 0.80,
            "pid": 4242,
            "terminated_pids": [4242],
            "process_name": "python.exe",
            "action_taken": "Terminated PID(s) [4242]",
            "files_total": 40,
            "files_intact": 36,
            "files_affected": 4,
            "preservation_pct": 90.0,
        },
    )
    assert a_resp.status_code == 201

    summary = client.get("/api/dashboard/summary").get_json()
    assert summary["incident_count"] == 1
    assert summary["latest_window"]["r_mod"] == 2
    assert summary["latest_incident"]["pid"] == 4242

    csv_resp = client.get("/api/incidents/export")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    assert "4242" in csv_resp.get_data(as_text=True)

    dirs_resp = client.get("/api/directories").get_json()
    assert len(dirs_resp["presets"]) >= 1

    bad_dir_resp = client.post(
        "/api/agent/start",
        json={"watch_dir": str(tmp_path / "nonexistent_dir")},
    )
    assert bad_dir_resp.status_code == 400


def test_real_time_containment_end_to_end():
    """Spawn EndpointAgent + controlled ransom_sim and verify mid-flight PID termination."""
    populate_sandbox(SANDBOX_DIR, num_files=40)

    agent = EndpointAgent(
        watch_dir=SANDBOX_DIR,
        model_name="random_forest",
        window_seconds=1.0,
        threshold=0.80,
        backend_url="http://127.0.0.1:59999",  # offline-safe
    )
    agent_thread = threading.Thread(target=agent.start, daemon=True)
    agent_thread.start()
    time.sleep(0.6)

    sim_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "simulator.ransom_sim",
            "--target-dir",
            str(SANDBOX_DIR),
            "--delay",
            "0.25",
            "--initial-delay",
            "0.2",
        ],
        cwd=str(BASE_DIR),
    )

    try:
        # Wait up to 8 seconds for the agent to detect and terminate sim_proc
        return_code = sim_proc.wait(timeout=8.0)
        assert return_code != 0, "Expected simulator to be terminated mid-flight by agent"
    finally:
        if sim_proc.poll() is None:
            sim_proc.kill()
        agent.stop()
        agent_thread.join(timeout=3.0)

    total, intact, affected, preservation_pct = compute_directory_preservation(SANDBOX_DIR)
    assert total == 40
    assert affected > 0
    assert preservation_pct >= 70.0, f"Expected >=70% saved, got {preservation_pct}%"
    # Restore clean sandbox after test
    populate_sandbox(SANDBOX_DIR, num_files=40)
