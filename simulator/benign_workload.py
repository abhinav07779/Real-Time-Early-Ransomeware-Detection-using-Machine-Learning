"""Benign workload simulator (document editing + ZIP archiving) inside sandbox_target."""

import argparse
from pathlib import Path
import time
import zipfile

from config import SANDBOX_DIR
from simulator.setup_sandbox import assert_safe_sandbox_path, populate_sandbox


def run_benign_workload(target_dir: Path = SANDBOX_DIR) -> None:
    """Perform routine edits and create a compressed ZIP archive without renaming files."""
    safe_dir = assert_safe_sandbox_path(target_dir)
    if not safe_dir.exists() or not any(safe_dir.iterdir()):
        populate_sandbox(safe_dir, 40)

    txt_files = sorted(safe_dir.glob("*.txt"))[:5]
    print(f"[BenignWorkload] Performing routine edits on {len(txt_files)} documents...")
    for path in txt_files:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n[Audit Update] Routine benign document revision saved.\n")
        time.sleep(0.35)

    zip_path = safe_dir / "quarterly_backup_archive.zip"
    print(f"[BenignWorkload] Creating compressed archive {zip_path.name}...")
    all_docs = [p for p in sorted(safe_dir.iterdir()) if p.is_file() and p.suffix != ".zip"]
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for doc in all_docs[:15]:
            zf.write(doc, arcname=doc.name)
            time.sleep(0.08)

    print("[BenignWorkload] Completed routine edits and ZIP backup safely.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run benign file workload in sandbox.")
    parser.add_argument("--target-dir", type=Path, default=SANDBOX_DIR)
    args = parser.parse_args()
    run_benign_workload(args.target_dir)
