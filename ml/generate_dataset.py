"""Generate the 3,000-record labeled sliding-window behavioral dataset."""

from pathlib import Path
import numpy as np
import pandas as pd

from config import DATASET_PATH, FEATURE_NAMES, ensure_directories


def _sample_benign(rng: np.random.Generator, n_samples: int) -> list[dict]:
    """Simulate benign 2.0-second windows across four realistic user workloads."""
    rows: list[dict] = []
    # Proportions: idle/editing (45%), batch copy (20%), compilation (15%), ZIP archive (20%)
    workloads = rng.choice(
        ["editing", "batch_copy", "compilation", "zip_archive"],
        size=n_samples,
        p=[0.45, 0.20, 0.15, 0.20],
    )

    for workload in workloads:
        if workload == "editing":
            r_mod = int(rng.integers(0, 5))
            r_create = int(rng.integers(0, 3))
            r_del = int(rng.integers(0, 2))
            r_ren = int(rng.integers(0, 2))
            m_ext = float(rng.choice([0.0, 0.0, 0.0, 0.25])) if r_ren > 0 else 0.0
            h_avg = float(rng.normal(4.60, 0.65)) if (r_mod + r_create) > 0 else 0.0
        elif workload == "batch_copy":
            r_mod = int(rng.integers(2, 16))
            r_create = int(rng.integers(4, 24))
            r_del = int(rng.integers(0, 2))
            r_ren = int(rng.integers(0, 3))
            m_ext = float(rng.uniform(0.0, 0.10)) if r_ren > 0 else 0.0
            h_avg = float(rng.normal(5.30, 0.70))
        elif workload == "compilation":
            r_mod = int(rng.integers(5, 24))
            r_create = int(rng.integers(4, 20))
            r_del = int(rng.integers(2, 10))
            r_ren = int(rng.integers(1, 8))
            m_ext = float(rng.uniform(0.0, 0.25))
            h_avg = float(rng.normal(5.65, 0.60))
        else:  # zip_archive: high entropy + writes, low extension mutation on existing files
            r_mod = int(rng.integers(3, 20))
            r_create = int(rng.integers(1, 5))
            r_del = int(rng.integers(0, 2))
            r_ren = int(rng.integers(0, 3))
            m_ext = float(rng.uniform(0.0, 0.12)) if r_ren > 0 else 0.0
            h_avg = float(rng.uniform(7.10, 7.95))

        rows.append(
            {
                "R_mod": r_mod,
                "R_create": r_create,
                "R_del": r_del,
                "R_ren": r_ren,
                "M_ext": round(float(np.clip(m_ext, 0.0, 1.0)), 4),
                "H_avg": round(float(np.clip(h_avg, 0.0, 8.0)), 4),
                "label": 0,
                "workload": workload,
            }
        )
    return rows


def _sample_ransomware(rng: np.random.Generator, n_samples: int) -> list[dict]:
    """Simulate ransomware 2.0-second burst windows across varying encryption patterns."""
    rows: list[dict] = []
    # Patterns: in-place + rename (50%), out-of-place + delete (30%), throttled burst (20%)
    patterns = rng.choice(
        ["inplace_rename", "outofplace_delete", "throttled_burst"],
        size=n_samples,
        p=[0.50, 0.30, 0.20],
    )

    for pattern in patterns:
        if pattern == "inplace_rename":
            r_mod = int(rng.integers(10, 46))
            r_create = int(rng.integers(0, 5))
            r_del = int(rng.integers(0, 4))
            r_ren = int(rng.integers(8, 42))
            m_ext = float(rng.uniform(0.75, 1.0))
            h_avg = float(rng.uniform(7.50, 7.99))
        elif pattern == "outofplace_delete":
            r_mod = int(rng.integers(6, 30))
            r_create = int(rng.integers(8, 36))
            r_del = int(rng.integers(8, 36))
            r_ren = int(rng.integers(0, 10))
            m_ext = float(rng.uniform(0.45, 1.0)) if r_ren > 0 else float(rng.uniform(0.0, 0.20))
            h_avg = float(rng.uniform(7.55, 7.99))
        else:  # throttled_burst (early or throttled burst with clear mutation + entropy)
            r_mod = int(rng.integers(3, 15))
            r_create = int(rng.integers(0, 10))
            r_del = int(rng.integers(0, 8))
            r_ren = int(rng.integers(2, 14))
            m_ext = float(rng.uniform(0.60, 1.0))
            h_avg = float(rng.uniform(7.30, 7.98))

        rows.append(
            {
                "R_mod": r_mod,
                "R_create": r_create,
                "R_del": r_del,
                "R_ren": r_ren,
                "M_ext": round(float(np.clip(m_ext, 0.0, 1.0)), 4),
                "H_avg": round(float(np.clip(h_avg, 0.0, 8.0)), 4),
                "label": 1,
                "workload": pattern,
            }
        )
    return rows


def generate_dataset(
    output_path: Path = DATASET_PATH,
    total_samples: int = 3000,
    seed: int = 42,
) -> pd.DataFrame:
    """Build and save a balanced 3,000-row sliding-window dataset."""
    ensure_directories()
    rng = np.random.default_rng(seed)
    half = total_samples // 2

    benign_rows = _sample_benign(rng, half)
    ransom_rows = _sample_ransomware(rng, total_samples - half)

    df = pd.DataFrame(benign_rows + ransom_rows)
    # Introduce slight realistic boundary ambiguity (~1.2%) matching empirical noise
    noise_idx = rng.choice(df.index, size=max(1, int(0.012 * len(df))), replace=False)
    for idx in noise_idx:
        if df.loc[idx, "label"] == 0:
            df.loc[idx, "M_ext"] = round(float(rng.uniform(0.35, 0.70)), 4)
            df.loc[idx, "H_avg"] = round(float(rng.uniform(6.90, 7.65)), 4)
        else:
            df.loc[idx, "R_mod"] = int(rng.integers(2, 6))
            df.loc[idx, "M_ext"] = round(float(rng.uniform(0.10, 0.45)), 4)
            df.loc[idx, "H_avg"] = round(float(rng.uniform(6.20, 7.10)), 4)

    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    cols = FEATURE_NAMES + ["label", "workload"]
    df = df[cols]
    df.to_csv(output_path, index=False)
    return df


if __name__ == "__main__":
    dataset = generate_dataset()
    print(f"Generated {len(dataset)} sliding-window records at {DATASET_PATH}")
    print(dataset["label"].value_counts().rename({0: "benign", 1: "ransomware"}))
