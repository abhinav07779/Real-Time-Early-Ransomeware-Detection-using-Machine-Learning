"""Subprocess controller for starting/stopping the local agent and safe simulators."""

import os
from pathlib import Path
import subprocess
import sys
import threading

from config import BASE_DIR, SANDBOX_DIR


class ManagedProcessController:
    """Manages local endpoint agent and sandbox testbed simulator processes."""

    def __init__(self, backend_url: str) -> None:
        self.backend_url = backend_url
        self._lock = threading.Lock()
        self._agent_proc: subprocess.Popen | None = None
        self._agent_config: dict = {}
        self._sim_proc: subprocess.Popen | None = None
        self._sim_mode: str | None = None

    def is_agent_running(self) -> bool:
        with self._lock:
            return self._agent_proc is not None and self._agent_proc.poll() is None

    def agent_status(self) -> dict:
        with self._lock:
            running = self._agent_proc is not None and self._agent_proc.poll() is None
            return {
                "running": running,
                "pid": self._agent_proc.pid if running and self._agent_proc else None,
                "config": dict(self._agent_config),
            }

    def start_agent(
        self,
        watch_dir: Path = SANDBOX_DIR,
        model_name: str = "random_forest",
        window_sec: float = 2.0,
        threshold: float = 0.80,
        lock_on_contain: bool = False,
    ) -> dict:
        with self._lock:
            if self._agent_proc is not None and self._agent_proc.poll() is None:
                self._stop_proc(self._agent_proc)

            cmd = [
                sys.executable,
                "-m",
                "agent.monitor",
                "--watch-dir",
                str(watch_dir),
                "--model",
                model_name,
                "--window",
                str(window_sec),
                "--threshold",
                str(threshold),
                "--backend-url",
                self.backend_url,
            ]
            if lock_on_contain:
                cmd.append("--lock-on-contain")

            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            self._agent_proc = subprocess.Popen(
                cmd,
                cwd=str(BASE_DIR),
                env=env,
            )
            self._agent_config = {
                "watch_dir": str(watch_dir),
                "model_name": model_name,
                "window_sec": float(window_sec),
                "threshold": float(threshold),
                "lock_on_contain": bool(lock_on_contain),
            }
            return {
                "running": True,
                "pid": self._agent_proc.pid,
                "config": dict(self._agent_config),
            }

    def stop_agent(self) -> dict:
        with self._lock:
            if self._agent_proc is not None:
                self._stop_proc(self._agent_proc)
                self._agent_proc = None
            return {"running": False, "pid": None, "config": dict(self._agent_config)}

    def start_simulator(self, mode: str) -> dict:
        """Launch either benign workload or controlled sandbox ransomware simulator."""
        with self._lock:
            if self._sim_proc is not None and self._sim_proc.poll() is None:
                self._stop_proc(self._sim_proc)

            if mode == "benign":
                module_name = "simulator.benign_workload"
            elif mode == "ransomware":
                module_name = "simulator.ransom_sim"
            else:
                raise ValueError(f"Unsupported simulator mode: {mode}")

            cmd = [sys.executable, "-m", module_name, "--target-dir", str(SANDBOX_DIR)]
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            self._sim_proc = subprocess.Popen(cmd, cwd=str(BASE_DIR), env=env)
            self._sim_mode = mode
            return {"started": True, "mode": mode, "pid": self._sim_proc.pid}

    def simulator_status(self) -> dict:
        with self._lock:
            running = self._sim_proc is not None and self._sim_proc.poll() is None
            exit_code = None if running or self._sim_proc is None else self._sim_proc.returncode
            return {
                "running": running,
                "mode": self._sim_mode,
                "pid": self._sim_proc.pid if running and self._sim_proc else None,
                "exit_code": exit_code,
            }

    @staticmethod
    def _stop_proc(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()

    def shutdown_all(self) -> None:
        with self._lock:
            if self._sim_proc is not None:
                self._stop_proc(self._sim_proc)
                self._sim_proc = None
            if self._agent_proc is not None:
                self._stop_proc(self._agent_proc)
                self._agent_proc = None
