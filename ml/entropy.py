"""Shannon byte entropy computation for file buffers and headers."""

from pathlib import Path
import numpy as np

from config import ENTROPY_SAMPLE_BYTES


def shannon_entropy_bytes(data: bytes) -> float:
    """Compute Shannon byte entropy H(X) in bits/byte (range [0.0, 8.0])."""
    if not data:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    probs = counts[counts > 0] / len(arr)
    return float(-np.sum(probs * np.log2(probs)))


def file_header_entropy(
    file_path: str | Path,
    sample_bytes: int = ENTROPY_SAMPLE_BYTES,
) -> float | None:
    """Read up to the first `sample_bytes` (64 KB) of a file and return its entropy."""
    try:
        with open(file_path, "rb") as handle:
            chunk = handle.read(sample_bytes)
        if not chunk:
            return None
        return shannon_entropy_bytes(chunk)
    except OSError:
        return None
