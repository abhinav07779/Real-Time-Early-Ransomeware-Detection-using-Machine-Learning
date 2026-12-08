"""Central configuration for the Real-Time Early Ransomware Detection System."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
SANDBOX_DIR = BASE_DIR / "sandbox_target"
DB_PATH = DATA_DIR / "ransomware_audit.db"
DATASET_PATH = DATA_DIR / "behavioral_windows.csv"
BENCHMARK_PATH = MODELS_DIR / "metrics_benchmark.json"

# Sliding-window & detection defaults (from paper Section III-B & III-D)
DEFAULT_WINDOW_SECONDS = 2.0
DEFAULT_CONFIDENCE_THRESHOLD = 0.80
ENTROPY_SAMPLE_BYTES = 65536  # First 64 KB
DEFAULT_MODEL_NAME = "random_forest"

FEATURE_NAMES = [
    "R_mod",
    "R_create",
    "R_del",
    "R_ren",
    "M_ext",
    "H_avg",
]

MODEL_FILENAMES = {
    "random_forest": MODELS_DIR / "random_forest.joblib",
    "logistic_regression": MODELS_DIR / "logistic_regression.joblib",
    "mlp": MODELS_DIR / "mlp.joblib",
}

DEFAULT_BACKEND_HOST = "127.0.0.1"
DEFAULT_BACKEND_PORT = 5000
DEFAULT_BACKEND_URL = f"http://{DEFAULT_BACKEND_HOST}:{DEFAULT_BACKEND_PORT}"

# Processes that must NEVER be terminated by the containment module
PROTECTED_PROCESS_NAMES = {
    "system",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "winlogon.exe",
    "conhost.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "code.exe",
}


def ensure_directories() -> None:
    """Create required runtime directories if they do not exist."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
