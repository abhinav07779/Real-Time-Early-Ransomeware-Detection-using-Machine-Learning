"""Automated process containment and directory preservation auditing via psutil."""

from dataclasses import dataclass
import os
from pathlib import Path
import time

import psutil

from config import PROTECTED_PROCESS_NAMES

ENCRYPTED_EXTENSIONS = {".locked", ".enc", ".encrypted", ".crypt", ".cry"}
IGNORED_SCAN_DIRS = {".venv", "__pycache__", ".git", ".pytest_cache", "node_modules"}


@dataclass
class ContainmentResult:
    """Outcome of automated containment execution."""

    terminated_pids: list[int]
    terminated_names: list[str]
    terminated_cmdlines: list[str]
    action_taken: str
    files_total: int
    files_intact: int
    files_affected: int
    preservation_pct: float
    timestamp: float


def compute_directory_preservation(watch_dir: Path, max_files: int = 2000) -> tuple[int, int, int, float]:
    """Count intact vs. encrypted/locked files inside the monitored directory."""
    if not watch_dir.exists():
        return 0, 0, 0, 100.0

    files: list[Path] = []
    for root, dirs, filenames in os.walk(watch_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_SCAN_DIRS]
        for fname in filenames:
            files.append(Path(root) / fname)
            if len(files) >= max_files:
                break
        if len(files) >= max_files:
            break

    total = len(files)
    if total == 0:
        return 0, 0, 0, 100.0

    affected = sum(
        1
        for p in files
        if p.suffix.lower() in ENCRYPTED_EXTENSIONS
        or "ransom_note" in p.name.lower()
    )
    # Exclude newly dropped ransom notes from total original file count if mixed,
    # keeping preservation percentage bounded cleanly in [0, 100].
    intact = max(0, total - affected)
    preservation_pct = round((intact / total) * 100.0, 2)
    return total, intact, affected, preservation_pct


class ContainmentEngine:
    """Identifies and terminates processes writing/locking files in `watch_dir`."""

    def __init__(
        self,
        watch_dir: Path,
        protected_pids: set[int] | None = None,
        whitelisted_names: set[str] | None = None,
    ) -> None:
        self.watch_dir = watch_dir.resolve()
        self.protected_pids = set(protected_pids or set())
        self.protected_pids.add(os.getpid())
        self.protected_pids.add(os.getppid())
        self.whitelisted_names = {
            name.lower() for name in (whitelisted_names or set())
        } | PROTECTED_PROCESS_NAMES

    def update_whitelist(self, names: set[str]) -> None:
        """Merge user-configured whitelisted process names with system defaults."""
        self.whitelisted_names = {n.lower() for n in names} | PROTECTED_PROCESS_NAMES

    def _safe_open_files(self, proc: psutil.Process, timeout: float = 0.05) -> list:
        """Query proc.open_files() with a short timeout to avoid Windows NtQueryObject hangs."""
        import threading

        result: list = []

        def _fetch() -> None:
            try:
                result.extend(proc.open_files())
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass

        worker = threading.Thread(target=_fetch, daemon=True)
        worker.start()
        worker.join(timeout=timeout)
        return result

    def _matches_watch_dir(self, proc: psutil.Process, check_open_files: bool = False) -> bool:
        """Return True if process targets watch_dir via cmdline, cwd, or (optionally) open_files."""
        watch_str = str(self.watch_dir).lower()
        watch_name = self.watch_dir.name.lower()

        try:
            cmdline = " ".join(proc.cmdline()).lower()
            if watch_str in cmdline or (
                watch_name and watch_name in cmdline and "monitor" not in cmdline
            ):
                return True
            if "ransom_sim" in cmdline:
                return True
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            pass

        try:
            cwd = proc.cwd()
            if cwd and str(Path(cwd).resolve()).lower().startswith(watch_str):
                return True
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            pass

        if check_open_files:
            for opened in self._safe_open_files(proc):
                try:
                    if str(Path(opened.path).resolve()).lower().startswith(watch_str):
                        return True
                except OSError:
                    continue

        return False

    @staticmethod
    def _terminate_proc(
        proc: psutil.Process,
        pid: int,
        name: str,
        cmdline_str: str,
        terminated_pids: list[int],
        terminated_names: list[str],
        terminated_cmdlines: list[str],
    ) -> None:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except psutil.TimeoutExpired:
                proc.kill()
            terminated_pids.append(pid)
            terminated_names.append(name)
            terminated_cmdlines.append(cmdline_str[:240])
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

    def contain(self, lock_directory: bool = False) -> ContainmentResult:
        """Terminate offending non-whitelisted processes and compute preservation stats."""
        terminated_pids: list[int] = []
        terminated_names: list[str] = []
        terminated_cmdlines: list[str] = []

        candidates: list[tuple[psutil.Process, int, str, str]] = []
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                pid = proc.info["pid"]
                name = (proc.info["name"] or "unknown").strip()
                if pid in self.protected_pids or pid <= 4:
                    continue
                if name.lower() in self.whitelisted_names:
                    continue
                cmdline_list = proc.info.get("cmdline") or []
                cmdline_str = " ".join(cmdline_list)
                lower_cmd = cmdline_str.lower()
                if "backend.app" in lower_cmd or "agent.monitor" in lower_cmd:
                    continue
                candidates.append((proc, pid, name, cmdline_str))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Pass 1: Fast non-blocking cmdline/cwd match
        matched_pids: set[int] = set()
        for proc, pid, name, cmdline_str in candidates:
            if self._matches_watch_dir(proc, check_open_files=False):
                matched_pids.add(pid)
                self._terminate_proc(
                    proc, pid, name, cmdline_str,
                    terminated_pids, terminated_names, terminated_cmdlines,
                )

        # Pass 2: Fallback to timeout-guarded open_files() only if Pass 1 found nothing
        if not matched_pids:
            for proc, pid, name, cmdline_str in candidates:
                if self._matches_watch_dir(proc, check_open_files=True):
                    self._terminate_proc(
                        proc, pid, name, cmdline_str,
                        terminated_pids, terminated_names, terminated_cmdlines,
                    )

        if lock_directory and self.watch_dir.exists():
            for item in self.watch_dir.rglob("*"):
                if item.is_file():
                    try:
                        os.chmod(item, 0o444)
                    except OSError:
                        pass

        total, intact, affected, preservation_pct = compute_directory_preservation(
            self.watch_dir
        )

        if terminated_pids:
            action = f"Terminated PID(s) {terminated_pids}"
        else:
            action = "Alert Triggered (No active target handle held)"

        if lock_directory:
            action += " + Directory Read-Only Locked"

        return ContainmentResult(
            terminated_pids=terminated_pids,
            terminated_names=terminated_names,
            terminated_cmdlines=terminated_cmdlines,
            action_taken=action,
            files_total=total,
            files_intact=intact,
            files_affected=affected,
            preservation_pct=preservation_pct,
            timestamp=time.time(),
        )
