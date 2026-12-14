"""Local Endpoint Monitoring and Containment Agent (Tier 1)."""

import argparse
import os
from pathlib import Path
import queue
import signal
import socket
import sys
import threading
import time

import joblib
import numpy as np
import requests
from watchdog.observers import Observer

from agent.containment import ContainmentEngine
from agent.window_collector import SlidingWindowHandler, WindowSnapshot
from config import (
    DEFAULT_BACKEND_URL,
    DEFAULT_CONFIDENCE_THRESHOLD,
    DEFAULT_MODEL_NAME,
    DEFAULT_WINDOW_SECONDS,
    MODEL_FILENAMES,
    SANDBOX_DIR,
    ensure_directories,
)


class EndpointAgent:
    """Continuously monitors a directory using sliding windows and local ML inference."""

    def __init__(
        self,
        watch_dir: Path = SANDBOX_DIR,
        model_name: str = DEFAULT_MODEL_NAME,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
        backend_url: str = DEFAULT_BACKEND_URL,
        agent_id: str | None = None,
        lock_on_contain: bool = False,
        protected_pids: set[int] | None = None,
    ) -> None:
        ensure_directories()
        self.watch_dir = Path(watch_dir).resolve()
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        self.model_name = model_name
        self.window_seconds = float(window_seconds)
        self.threshold = float(threshold)
        self.backend_url = backend_url.rstrip("/")
        self.agent_id = agent_id or f"{socket.gethostname()}-agent"
        self.lock_on_contain = lock_on_contain

        self._model = self._load_model(model_name)
        self._handler = SlidingWindowHandler(watch_dir=self.watch_dir)
        self._containment = ContainmentEngine(
            watch_dir=self.watch_dir,
            protected_pids=protected_pids,
        )
        self._observer = Observer()
        self._stop_event = threading.Event()
        self._sender_queue: queue.Queue[tuple[str, dict]] = queue.Queue(maxsize=500)
        self._sender_thread = threading.Thread(
            target=self._telemetry_sender_loop,
            daemon=True,
        )
        self._cooldown_until = 0.0

    @staticmethod
    def _load_model(model_name: str):
        model_path = MODEL_FILENAMES.get(model_name)
        if not model_path or not model_path.exists():
            raise FileNotFoundError(
                f"Trained model '{model_name}' not found at {model_path}. "
                "Run `python -m ml.train_models` first."
            )
        return joblib.load(model_path)

    def reload_model(self, model_name: str) -> None:
        """Hot-swap the local classifier in memory."""
        self._model = self._load_model(model_name)
        self.model_name = model_name

    def _enqueue_post(self, endpoint: str, payload: dict) -> None:
        try:
            self._sender_queue.put_nowait((endpoint, payload))
        except queue.Full:
            pass

    def _telemetry_sender_loop(self) -> None:
        """Asynchronously stream telemetry snapshots and alerts to the Flask backend."""
        session = requests.Session()
        session.trust_env = False
        while not self._stop_event.is_set() or not self._sender_queue.empty():
            try:
                endpoint, payload = self._sender_queue.get(timeout=0.3)
            except queue.Empty:
                continue
            try:
                session.post(
                    f"{self.backend_url}{endpoint}",
                    json=payload,
                    timeout=1.5,
                )
            except requests.RequestException:
                # Never stall endpoint protection if console is offline
                pass
            finally:
                self._sender_queue.task_done()

    def _sync_whitelist(self) -> None:
        """Best-effort refresh of admin-whitelisted process names from backend."""
        try:
            with requests.Session() as session:
                session.trust_env = False
                resp = session.get(f"{self.backend_url}/api/whitelist", timeout=1.0)
            if resp.ok:
                items = resp.json().get("whitelist", [])
                self._containment.update_whitelist(
                    {item["process_name"] for item in items if item.get("process_name")}
                )
        except requests.RequestException:
            pass

    def evaluate_snapshot(self, snap: WindowSnapshot) -> tuple[float, int, float]:
        """Run local ML inference and return (probability, prediction, latency_ms)."""
        features = np.array([snap.to_feature_list()], dtype=np.float64)
        t0 = time.perf_counter_ns()
        prob = float(self._model.predict_proba(features)[0, 1])
        latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

        # Require actual file-system activity to avoid empty-window artifacts
        has_activity = (snap.r_mod + snap.r_create + snap.r_del + snap.r_ren) > 0
        if not has_activity:
            prob = 0.0
        prediction = 1 if prob >= self.threshold else 0
        return round(prob, 4), prediction, latency_ms

    def process_one_window(self) -> dict:
        """Flush current window, score with ML, contain if >= threshold, and emit telemetry."""
        snap = self._handler.flush_window()
        prob, pred, latency_ms = self.evaluate_snapshot(snap)

        telemetry_payload = {
            "timestamp": snap.timestamp,
            "agent_id": self.agent_id,
            "hostname": socket.gethostname(),
            "watch_dir": str(self.watch_dir),
            "model_name": self.model_name,
            "window_sec": self.window_seconds,
            "threshold": self.threshold,
            "agent_pid": os.getpid(),
            "r_mod": snap.r_mod,
            "r_create": snap.r_create,
            "r_del": snap.r_del,
            "r_ren": snap.r_ren,
            "m_ext": snap.m_ext,
            "h_avg": snap.h_avg,
            "probability": prob,
            "prediction": pred,
            "latency_ms": latency_ms,
            "file_events": snap.file_events,
        }
        self._enqueue_post("/api/telemetry", telemetry_payload)

        now = time.time()
        if pred == 1 and now >= self._cooldown_until:
            self._sync_whitelist()
            result = self._containment.contain(lock_directory=self.lock_on_contain)
            # Brief 2s cooldown after active kill so trailing OS events don't duplicate alerts
            self._cooldown_until = time.time() + 2.0
            alert_payload = {
                "timestamp": result.timestamp,
                "agent_id": self.agent_id,
                "model_name": self.model_name,
                "confidence": prob,
                "threshold": self.threshold,
                "pid": result.terminated_pids[0] if result.terminated_pids else None,
                "terminated_pids": result.terminated_pids,
                "process_name": (
                    ", ".join(result.terminated_names)
                    if result.terminated_names
                    else "Unknown/Exited"
                ),
                "process_cmdline": (
                    " | ".join(result.terminated_cmdlines)
                    if result.terminated_cmdlines
                    else ""
                ),
                "action_taken": result.action_taken,
                "files_total": result.files_total,
                "files_intact": result.files_intact,
                "files_affected": result.files_affected,
                "preservation_pct": result.preservation_pct,
                "r_mod": snap.r_mod,
                "m_ext": snap.m_ext,
                "h_avg": snap.h_avg,
            }
            self._enqueue_post("/api/alerts", alert_payload)
            telemetry_payload["containment"] = alert_payload

        return telemetry_payload

    def start(self) -> None:
        """Start watchdog observer, async sender thread, and sliding-window loop."""
        self._stop_event.clear()
        self._sender_thread.start()
        self._observer.schedule(self._handler, str(self.watch_dir), recursive=True)
        self._observer.start()
        print(
            f"[Agent:{self.agent_id}] Monitoring '{self.watch_dir}' | "
            f"model={self.model_name} | Δt={self.window_seconds}s | τ={self.threshold:.2f}"
        )

        try:
            while not self._stop_event.is_set():
                # Sleep in short increments so stop signals respond quickly
                end_time = time.monotonic() + self.window_seconds
                while not self._stop_event.is_set() and time.monotonic() < end_time:
                    time.sleep(min(0.1, max(0.01, end_time - time.monotonic())))
                if self._stop_event.is_set():
                    break
                snapshot = self.process_one_window()
                if (
                    snapshot["r_mod"]
                    + snapshot["r_create"]
                    + snapshot["r_del"]
                    + snapshot["r_ren"]
                ) > 0:
                    print(
                        f"[Window] R_mod={snapshot['r_mod']} R_cre={snapshot['r_create']} "
                        f"R_del={snapshot['r_del']} R_ren={snapshot['r_ren']} "
                        f"M_ext={snapshot['m_ext']:.2f} H_avg={snapshot['h_avg']:.2f} | "
                        f"P={snapshot['probability']:.3f} ({snapshot['latency_ms']:.2f} ms)"
                    )
                    if "containment" in snapshot:
                        c = snapshot["containment"]
                        print(
                            f"  [CONTAINMENT] {c['action_taken']} | "
                            f"Saved {c['files_intact']}/{c['files_total']} "
                            f"({c['preservation_pct']}%)"
                        )
        finally:
            self.stop()

    def stop(self) -> None:
        """Stop watchdog observer and flush telemetry queue."""
        if not self._stop_event.is_set():
            self._stop_event.set()
        if self._observer.is_alive():
            self._observer.stop()
            self._observer.join(timeout=2.0)
        if self._sender_thread.is_alive():
            self._sender_thread.join(timeout=2.0)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Real-Time Early Ransomware Monitoring & Containment Agent"
    )
    parser.add_argument("--watch-dir", type=Path, default=SANDBOX_DIR)
    parser.add_argument(
        "--model",
        choices=list(MODEL_FILENAMES.keys()),
        default=DEFAULT_MODEL_NAME,
    )
    parser.add_argument("--window", type=float, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--threshold", type=float, default=DEFAULT_CONFIDENCE_THRESHOLD)
    parser.add_argument("--backend-url", type=str, default=DEFAULT_BACKEND_URL)
    parser.add_argument("--lock-on-contain", action="store_true")
    args = parser.parse_args()

    agent = EndpointAgent(
        watch_dir=args.watch_dir,
        model_name=args.model,
        window_seconds=args.window,
        threshold=args.threshold,
        backend_url=args.backend_url,
        lock_on_contain=args.lock_on_contain,
    )

    def _handle_signal(_signum, _frame):
        print("\n[Agent] Shutting down cleanly...")
        agent.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    agent.start()


if __name__ == "__main__":
    main()
