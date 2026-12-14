"""Thread-safe watchdog file-system event collector and sliding-window feature extractor."""

from dataclasses import dataclass, field
from pathlib import Path
import threading
import time

from watchdog.events import FileSystemEvent, FileSystemEventHandler

from config import BASE_DIR, ENTROPY_SAMPLE_BYTES
from ml.entropy import file_header_entropy

IGNORED_PATH_PARTS = {".venv", "__pycache__", ".git", ".pytest_cache", "node_modules"}
PROJECT_DATA_DIR = (BASE_DIR / "data").resolve()


@dataclass
class WindowSnapshot:
    """Extracted 6-dimensional behavioral feature vector for one sliding window."""

    timestamp: float
    r_mod: int
    r_create: int
    r_del: int
    r_ren: int
    m_ext: float
    h_avg: float
    ext_changed_count: int = 0
    touched_files: list[str] = field(default_factory=list)
    file_events: list[dict] = field(default_factory=list)

    def to_feature_list(self) -> list[float]:
        """Return features in the exact canonical order expected by ML classifiers."""
        return [
            float(self.r_mod),
            float(self.r_create),
            float(self.r_del),
            float(self.r_ren),
            float(self.m_ext),
            float(self.h_avg),
        ]


class SlidingWindowHandler(FileSystemEventHandler):
    """Captures file-system I/O events and aggregates them over Δt windows."""

    MAX_EVENTS_PER_WINDOW = 60

    def __init__(
        self,
        sample_bytes: int = ENTROPY_SAMPLE_BYTES,
        watch_dir: Path | None = None,
    ) -> None:
        super().__init__()
        self._sample_bytes = sample_bytes
        self._watch_dir = Path(watch_dir).resolve() if watch_dir else None
        self._lock = threading.Lock()
        self._reset_counters()

    def _reset_counters(self) -> None:
        self._r_mod = 0
        self._r_create = 0
        self._r_del = 0
        self._r_ren = 0
        self._ext_changed = 0
        self._entropy_values: list[float] = []
        self._touched_files: set[str] = set()
        self._file_events: list[dict] = []

    def _should_ignore(self, path_str: str) -> bool:
        path = Path(path_str)
        if any(part in IGNORED_PATH_PARTS for part in path.parts):
            return True
        try:
            resolved = path.resolve()
            if resolved == PROJECT_DATA_DIR or PROJECT_DATA_DIR in resolved.parents:
                return True
        except OSError:
            pass
        return False

    def _display_name(self, path_str: str) -> str:
        path = Path(path_str)
        if self._watch_dir is not None:
            try:
                return str(path.resolve().relative_to(self._watch_dir))
            except ValueError:
                pass
        return path.name

    def _record_entropy(self, path_str: str) -> float | None:
        entropy = file_header_entropy(path_str, sample_bytes=self._sample_bytes)
        if entropy is not None:
            with self._lock:
                self._entropy_values.append(entropy)
        return entropy

    def _append_file_event(
        self,
        action: str,
        filename: str,
        entropy: float | None = None,
        ext_changed: bool = False,
    ) -> None:
        with self._lock:
            if len(self._file_events) >= self.MAX_EVENTS_PER_WINDOW:
                self._file_events.pop(0)
            self._file_events.append(
                {
                    "timestamp": time.time(),
                    "action": action,
                    "filename": filename,
                    "entropy": round(float(entropy), 3) if entropy is not None else 0.0,
                    "ext_changed": bool(ext_changed),
                }
            )

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        with self._lock:
            self._r_mod += 1
            self._touched_files.add(event.src_path)
        entropy = self._record_entropy(event.src_path)
        self._append_file_event("MODIFIED", self._display_name(event.src_path), entropy)

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        with self._lock:
            self._r_create += 1
            self._touched_files.add(event.src_path)
        entropy = self._record_entropy(event.src_path)
        self._append_file_event("CREATED", self._display_name(event.src_path), entropy)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        with self._lock:
            self._r_del += 1
            self._touched_files.add(event.src_path)
        self._append_file_event("DELETED", self._display_name(event.src_path), None)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.dest_path):
            return
        src_ext = Path(event.src_path).suffix.lower()
        dest_ext = Path(event.dest_path).suffix.lower()
        ext_changed = 1 if src_ext != dest_ext else 0

        with self._lock:
            self._r_ren += 1
            self._ext_changed += ext_changed
            self._touched_files.add(event.dest_path)
        entropy = self._record_entropy(event.dest_path)
        label = f"{self._display_name(event.src_path)} -> {self._display_name(event.dest_path)}"
        self._append_file_event("RENAMED", label, entropy, ext_changed=bool(ext_changed))

    def flush_window(self) -> WindowSnapshot:
        """Atomically harvest and reset all window metrics."""
        with self._lock:
            r_mod = self._r_mod
            r_create = self._r_create
            r_del = self._r_del
            r_ren = self._r_ren
            ext_changed = self._ext_changed
            entropies = list(self._entropy_values)
            touched = sorted(self._touched_files)
            file_events = list(self._file_events)
            self._reset_counters()

        m_ext = round(ext_changed / max(r_ren, 1), 4) if r_ren > 0 else 0.0
        h_avg = round(sum(entropies) / len(entropies), 4) if entropies else 0.0

        return WindowSnapshot(
            timestamp=time.time(),
            r_mod=r_mod,
            r_create=r_create,
            r_del=r_del,
            r_ren=r_ren,
            m_ext=m_ext,
            h_avg=h_avg,
            ext_changed_count=ext_changed,
            touched_files=touched,
            file_events=file_events,
        )
