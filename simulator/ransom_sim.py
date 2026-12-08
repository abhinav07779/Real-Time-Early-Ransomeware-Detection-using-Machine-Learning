"""Controlled, sandbox-restricted ransomware simulator for real-time containment testing."""

import argparse
import os
from pathlib import Path
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import SANDBOX_DIR
from simulator.setup_sandbox import assert_safe_sandbox_path, populate_sandbox


def run_controlled_encryption(
    target_dir: Path = SANDBOX_DIR,
    delay_per_file: float = 0.35,
    initial_delay: float = 1.5,
) -> int:
    """
    Simulate AES-256-GCM encryption + `.locked` renaming strictly inside `sandbox_target`.

    The delay allows an active 2.0s sliding-window agent to detect the burst mid-flight
    after ~4-8 files and terminate this process before full directory encryption.
    """
    safe_dir = assert_safe_sandbox_path(target_dir)
    if not safe_dir.exists() or not any(safe_dir.iterdir()):
        populate_sandbox(safe_dir, 40)

    if initial_delay > 0:
        print(f"[RansomSim] Waiting {initial_delay:.1f}s baseline period before burst...")
        time.sleep(initial_delay)

    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)

    candidates = [
        p
        for p in sorted(safe_dir.iterdir())
        if p.is_file() and p.suffix.lower() not in {".locked", ".zip"}
    ]

    print(
        f"[RansomSim] PID={os.getpid()} starting simulated AES-256 burst on "
        f"{len(candidates)} files inside {safe_dir}..."
    )

    encrypted_count = 0
    for file_path in candidates:
        try:
            plaintext = file_path.read_bytes()
            nonce = os.urandom(12)
            ciphertext = nonce + aesgcm.encrypt(nonce, plaintext, None)
            file_path.write_bytes(ciphertext)
            locked_path = file_path.with_name(file_path.name + ".locked")
            file_path.rename(locked_path)
            encrypted_count += 1
            time.sleep(delay_per_file)
        except OSError:
            continue

    print(f"[RansomSim] Finished encrypting {encrypted_count} files.")
    return encrypted_count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Safe sandbox-restricted ransomware simulator."
    )
    parser.add_argument("--target-dir", type=Path, default=SANDBOX_DIR)
    parser.add_argument("--delay", type=float, default=0.35)
    parser.add_argument("--initial-delay", type=float, default=1.5)
    args = parser.parse_args()
    run_controlled_encryption(
        target_dir=args.target_dir,
        delay_per_file=args.delay,
        initial_delay=args.initial_delay,
    )
