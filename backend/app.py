"""Centralized Flask Web Console & REST API (Tier 2)."""

import atexit
import csv
import io
import json
import os
from pathlib import Path
import time

from flask import Flask, Response, jsonify, render_template, request

from agent.containment import (
    ENCRYPTED_EXTENSIONS,
    IGNORED_SCAN_DIRS,
    compute_directory_preservation,
)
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
from ml.train_models import train_and_benchmark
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
    app.config["ACTIVE_WATCH_DIR"] = SANDBOX_DIR

    atexit.register(controller.shutdown_all)

    def _current_watch_dir() -> Path:
        agent_cfg = controller.agent_status().get("config") or {}
        raw = agent_cfg.get("watch_dir") or app.config["ACTIVE_WATCH_DIR"]
        return Path(raw).resolve()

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
        watch_dir = _current_watch_dir()
        total_files, intact_files, affected_files, preservation_pct = (
            compute_directory_preservation(watch_dir)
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
                    "path": str(watch_dir),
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

    @app.route("/api/incidents/export", methods=["GET"])
    def export_incidents_csv():
        incidents = db.get_incidents(limit=500)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp",
                "agent_id",
                "model_name",
                "confidence",
                "threshold",
                "pid",
                "process_name",
                "process_cmdline",
                "action_taken",
                "files_total",
                "files_intact",
                "files_affected",
                "preservation_pct",
                "r_mod",
                "m_ext",
                "h_avg",
            ]
        )
        for inc in incidents:
            writer.writerow(
                [
                    inc.get("id"),
                    inc.get("timestamp"),
                    inc.get("agent_id"),
                    inc.get("model_name"),
                    inc.get("confidence"),
                    inc.get("threshold"),
                    inc.get("pid"),
                    inc.get("process_name"),
                    inc.get("process_cmdline"),
                    inc.get("action_taken"),
                    inc.get("files_total"),
                    inc.get("files_intact"),
                    inc.get("files_affected"),
                    inc.get("preservation_pct"),
                    inc.get("r_mod"),
                    inc.get("m_ext"),
                    inc.get("h_avg"),
                ]
            )
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=incidents_audit.csv"},
        )

    @app.route("/api/file-activity", methods=["GET"])
    def list_file_activity():
        limit = min(int(request.args.get("limit", 40)), 200)
        action = request.args.get("action")
        query = request.args.get("q")
        return jsonify(
            {
                "files": db.get_recent_file_activity(
                    limit=limit,
                    action=action,
                    query=query,
                )
            }
        )

    @app.route("/api/sandbox/files", methods=["GET"])
    def list_watched_files():
        watch_dir = _current_watch_dir()
        if not watch_dir.exists():
            return jsonify({"watch_dir": str(watch_dir), "files": []})

        items: list[dict] = []
        for root, dirs, filenames in os.walk(watch_dir):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_SCAN_DIRS)
            for fname in sorted(filenames):
                full_path = Path(root) / fname
                try:
                    stat = full_path.stat()
                    rel = str(full_path.relative_to(watch_dir))
                    is_locked = (
                        full_path.suffix.lower() in ENCRYPTED_EXTENSIONS
                        or "ransom_note" in fname.lower()
                    )
                    items.append(
                        {
                            "name": rel,
                            "size_bytes": stat.st_size,
                            "modified_at": stat.st_mtime,
                            "status": "locked" if is_locked else "intact",
                        }
                    )
                except OSError:
                    continue
                if len(items) >= 150:
                    break
            if len(items) >= 150:
                break

        return jsonify({"watch_dir": str(watch_dir), "files": items})

    @app.route("/api/directories", methods=["GET"])
    def list_directory_presets():
        home = Path.home()
        candidates = [
            ("Sandbox Target (Safe Default)", SANDBOX_DIR),
            ("Desktop", home / "Desktop"),
            ("Documents", home / "Documents"),
            ("Downloads", home / "Downloads"),
        ]
        presets = [
            {"label": label, "path": str(path.resolve())}
            for label, path in candidates
            if path.exists()
        ]
        return jsonify(
            {
                "active_watch_dir": str(_current_watch_dir()),
                "presets": presets,
            }
        )

    @app.route("/api/benchmark", methods=["GET"])
    def get_benchmark():
        if not benchmark_path.exists():
            return jsonify({"error": "Benchmark metrics not generated yet."}), 404
        data = json.loads(benchmark_path.read_text(encoding="utf-8"))
        return jsonify(data)

    @app.route("/api/models/retrain", methods=["POST"])
    def retrain_models():
        summary = train_and_benchmark(benchmark_path=benchmark_path)
        return jsonify(summary)

    @app.route("/api/agent/start", methods=["POST"])
    def start_agent():
        body = request.get_json(silent=True) or {}
        model_name = body.get("model_name", DEFAULT_MODEL_NAME)
        if model_name not in MODEL_FILENAMES:
            return jsonify({"error": f"Unknown model '{model_name}'"}), 400
        window_sec = float(body.get("window_sec", DEFAULT_WINDOW_SECONDS))
        threshold = float(body.get("threshold", DEFAULT_CONFIDENCE_THRESHOLD))
        lock_on_contain = bool(body.get("lock_on_contain", False))

        raw_watch_dir = (body.get("watch_dir") or "").strip()
        target_dir = Path(raw_watch_dir).expanduser().resolve() if raw_watch_dir else SANDBOX_DIR
        if target_dir == SANDBOX_DIR.resolve():
            if not SANDBOX_DIR.exists() or not any(SANDBOX_DIR.iterdir()):
                populate_sandbox(SANDBOX_DIR, 40)
        elif not target_dir.exists() or not target_dir.is_dir():
            return jsonify({"error": f"Directory not found: {target_dir}"}), 400

        app.config["ACTIVE_WATCH_DIR"] = target_dir
        state = controller.start_agent(
            watch_dir=target_dir,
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
