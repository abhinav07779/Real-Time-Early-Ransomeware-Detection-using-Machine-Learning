"""Centralized Flask Web Console & REST API (Tier 2)."""

import atexit
import json
from pathlib import Path
import time

from flask import Flask, jsonify, render_template, request

from agent.containment import compute_directory_preservation
from backend.agent_manager import ManagedProcessController
from backend.database import AuditDatabase
from config import (
    BENCHMARK_PATH,
    DB_PATH,
    DEFAULT_BACKEND_HOST,
    DEFAULT_BACKEND_PORT,
    DEFAULT_BACKEND_URL,
    DEFAULT_CONFIDENCE_THRESHOLD,
    DEFAULT_MODEL_NAME,
    DEFAULT_WINDOW_SECONDS,
    MODEL_FILENAMES,
    SANDBOX_DIR,
    ensure_directories,
)
from simulator.setup_sandbox import populate_sandbox


def create_app(
    db_path: Path = DB_PATH,
    benchmark_path: Path = BENCHMARK_PATH,
    backend_url: str = DEFAULT_BACKEND_URL,
) -> Flask:
    """Create and configure the Flask security console application."""
    ensure_directories()
    app = Flask(__name__, template_folder="templates", static_folder="static")
    db = AuditDatabase(db_path=db_path)
    controller = ManagedProcessController(backend_url=backend_url)
    app.config["DB"] = db
    app.config["CONTROLLER"] = controller

    atexit.register(controller.shutdown_all)

    @app.route("/")
    def index():
        return render_template(
            "index.html",
            default_model=DEFAULT_MODEL_NAME,
            default_window=DEFAULT_WINDOW_SECONDS,
            default_threshold=DEFAULT_CONFIDENCE_THRESHOLD,
            sandbox_dir=str(SANDBOX_DIR),
        )

    @app.route("/api/telemetry", methods=["POST"])
    def ingest_telemetry():
        payload = request.get_json(silent=True) or {}
        row_id = db.insert_telemetry(payload)
        return jsonify({"status": "ok", "id": row_id}), 201

    @app.route("/api/alerts", methods=["POST"])
    def ingest_alert():
        payload = request.get_json(silent=True) or {}
        incident_id = db.insert_incident(payload)
        return jsonify({"status": "ok", "incident_id": incident_id}), 201

    @app.route("/api/dashboard/summary", methods=["GET"])
    def dashboard_summary():
        telemetry = db.get_recent_telemetry(limit=1)
        latest = telemetry[-1] if telemetry else None
        incidents = db.get_incidents(limit=100)
        total_files, intact_files, affected_files, preservation_pct = (
            compute_directory_preservation(SANDBOX_DIR)
        )
        agent_state = controller.agent_status()
        sim_state = controller.simulator_status()

        # Also check DB heartbeat in case agent was launched standalone via CLI
        agents_db = db.get_agents()
        standalone_active = False
        if not agent_state["running"] and agents_db:
            hb = agents_db[0].get("last_heartbeat") or 0.0
            win = float(agents_db[0].get("window_sec") or 2.0)
            if (time.time() - hb) <= max(6.0, win * 2.5):
                standalone_active = True

        return jsonify(
            {
                "agent": {
                    **agent_state,
                    "standalone_active": standalone_active,
                    "active": agent_state["running"] or standalone_active,
                },
                "simulator": sim_state,
                "sandbox": {
                    "path": str(SANDBOX_DIR),
                    "files_total": total_files,
                    "files_intact": intact_files,
                    "files_affected": affected_files,
                    "preservation_pct": preservation_pct,
                },
                "latest_window": latest,
                "incident_count": len(incidents),
                "latest_incident": incidents[0] if incidents else None,
            }
        )

    @app.route("/api/telemetry/history", methods=["GET"])
    def telemetry_history():
        limit = min(int(request.args.get("limit", 40)), 200)
        return jsonify({"telemetry": db.get_recent_telemetry(limit=limit)})

    @app.route("/api/incidents", methods=["GET"])
    def list_incidents():
        limit = min(int(request.args.get("limit", 30)), 200)
        return jsonify({"incidents": db.get_incidents(limit=limit)})

    @app.route("/api/benchmark", methods=["GET"])
    def get_benchmark():
        if not benchmark_path.exists():
            return jsonify({"error": "Benchmark metrics not generated yet."}), 404
        data = json.loads(benchmark_path.read_text(encoding="utf-8"))
        return jsonify(data)

    @app.route("/api/agent/start", methods=["POST"])
    def start_agent():
        body = request.get_json(silent=True) or {}
        model_name = body.get("model_name", DEFAULT_MODEL_NAME)
        if model_name not in MODEL_FILENAMES:
            return jsonify({"error": f"Unknown model '{model_name}'"}), 400
        window_sec = float(body.get("window_sec", DEFAULT_WINDOW_SECONDS))
        threshold = float(body.get("threshold", DEFAULT_CONFIDENCE_THRESHOLD))
        lock_on_contain = bool(body.get("lock_on_contain", False))

        if not SANDBOX_DIR.exists() or not any(SANDBOX_DIR.iterdir()):
            populate_sandbox(SANDBOX_DIR, 40)

        state = controller.start_agent(
            watch_dir=SANDBOX_DIR,
            model_name=model_name,
            window_sec=window_sec,
            threshold=threshold,
            lock_on_contain=lock_on_contain,
        )
        return jsonify(state)

    @app.route("/api/agent/stop", methods=["POST"])
    def stop_agent():
        state = controller.stop_agent()
        return jsonify(state)

    @app.route("/api/sandbox/reset", methods=["POST"])
    def reset_sandbox():
        body = request.get_json(silent=True) or {}
        num_files = int(body.get("count", 40))
        created = populate_sandbox(SANDBOX_DIR, num_files=num_files)
        return jsonify({"status": "reset", "files_created": created})

    @app.route("/api/sandbox/simulate", methods=["POST"])
    def simulate_workload():
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "ransomware")
        try:
            result = controller.start_simulator(mode=mode)
            return jsonify(result)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/telemetry/clear", methods=["POST"])
    def clear_telemetry():
        db.clear_history()
        return jsonify({"status": "cleared"})

    @app.route("/api/whitelist", methods=["GET", "POST"])
    def handle_whitelist():
        if request.method == "GET":
            return jsonify({"whitelist": db.get_whitelist()})
        body = request.get_json(silent=True) or {}
        process_name = body.get("process_name", "")
        notes = body.get("notes", "")
        if not db.add_whitelist(process_name, notes):
            return jsonify({"error": "process_name is required"}), 400
        return jsonify({"status": "added", "whitelist": db.get_whitelist()}), 201

    @app.route("/api/whitelist/<int:entry_id>", methods=["DELETE"])
    def delete_whitelist(entry_id: int):
        db.remove_whitelist(entry_id)
        return jsonify({"status": "deleted", "whitelist": db.get_whitelist()})

    return app


def main() -> None:
    app = create_app()
    print(f"[Flask Console] Serving SOC dashboard at {DEFAULT_BACKEND_URL}")
    app.run(
        host=DEFAULT_BACKEND_HOST,
        port=DEFAULT_BACKEND_PORT,
        debug=False,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
