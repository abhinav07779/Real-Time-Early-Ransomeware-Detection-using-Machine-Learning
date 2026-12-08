"""Populate the isolated sandbox_target directory with 40 benign user documents."""

import argparse
import json
import os
from pathlib import Path
import shutil

from config import BASE_DIR, SANDBOX_DIR


def assert_safe_sandbox_path(target_dir: Path) -> Path:
    """Guarantee that simulation & reset scripts only ever touch `sandbox_target`."""
    resolved = target_dir.resolve()
    expected = SANDBOX_DIR.resolve()
    if resolved != expected and expected not in resolved.parents:
        raise ValueError(
            f"Safety guard triggered: target '{resolved}' must reside inside '{expected}'."
        )
    if BASE_DIR.resolve() not in resolved.parents:
        raise ValueError("Target path must reside inside the project directory.")
    return resolved


def unlock_and_clear(target_dir: Path) -> None:
    """Clear read-only flags and remove existing files in the sandbox directory."""
    safe_dir = assert_safe_sandbox_path(target_dir)
    if safe_dir.exists():
        for item in safe_dir.rglob("*"):
            try:
                os.chmod(item, 0o777)
            except OSError:
                pass
        shutil.rmtree(safe_dir, ignore_errors=True)
    safe_dir.mkdir(parents=True, exist_ok=True)


def populate_sandbox(target_dir: Path = SANDBOX_DIR, num_files: int = 40) -> int:
    """Create `num_files` (default 40) realistic benign text, CSV, JSON, and doc files."""
    safe_dir = assert_safe_sandbox_path(target_dir)
    unlock_and_clear(safe_dir)

    templates = [
        ("quarterly_financial_report_{i:02d}.txt", _make_text_report),
        ("employee_payroll_sheet_{i:02d}.csv", _make_csv_sheet),
        ("project_telemetry_config_{i:02d}.json", _make_json_config),
        ("meeting_minutes_sprint_{i:02d}.md", _make_markdown_notes),
    ]

    for idx in range(1, num_files + 1):
        pattern, generator = templates[(idx - 1) % len(templates)]
        file_path = safe_dir / pattern.format(i=idx)
        file_path.write_text(generator(idx), encoding="utf-8")

    return num_files


def _make_text_report(idx: int) -> str:
    lines = [
        f"Quarterly Operations & Security Audit Report #{idx}",
        "=" * 54,
        "Department: Enterprise Data Science & Security",
        "Status: Approved for Internal Distribution",
        "",
    ]
    paragraph = (
        f"Section {idx}.1: Routine system telemetry indicates normal baseline throughput "
        "across endpoint workstations. Document indexing, software builds, and scheduled "
        "backups completed within expected latency thresholds without anomalous file writes.\n"
    )
    return "\n".join(lines) + (paragraph * 35)


def _make_csv_sheet(idx: int) -> str:
    rows = ["record_id,department,quarter,budget_usd,utilization_pct,status"]
    for r in range(1, 140):
        rows.append(
            f"{idx * 1000 + r},Engineering,Q{(r % 4) + 1},{45000 + r * 120},{72.5 + (r % 20):.1f},OK"
        )
    return "\n".join(rows)


def _make_json_config(idx: int) -> str:
    payload = {
        "document_id": idx,
        "service": "endpoint-telemetry-policy",
        "environment": "staging-sandbox",
        "retention_days": 90,
        "monitored_extensions": [".txt", ".csv", ".json", ".md", ".pdf", ".docx"],
        "notes": "Structured JSON configuration for benign baseline validation. " * 25,
    }
    return json.dumps(payload, indent=2)


def _make_markdown_notes(idx: int) -> str:
    body = [
        f"# Architecture Review Notes — Session {idx}",
        "",
        "## Action Items",
        "- Verify sliding-window collector stability under routine workloads.",
        "- Confirm ZIP compression does not trigger false-positive containment.",
        "- Audit endpoint incident table in SQLite console.",
        "",
    ]
    return "\n".join(body) + ("Routine review notes and architectural summary.\n" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Populate isolated sandbox with benign files.")
    parser.add_argument("--target-dir", type=Path, default=SANDBOX_DIR)
    parser.add_argument("--count", type=int, default=40)
    args = parser.parse_args()
    created = populate_sandbox(args.target_dir, args.count)
    print(f"Populated {created} benign documents in {args.target_dir.resolve()}")
