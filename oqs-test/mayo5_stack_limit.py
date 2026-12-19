#!/usr/bin/env python3
"""Reproduce MAYO-5 OpenSSH signing failure in a 1 MiB-stack container."""
import os
import resource
import signal
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSH_KEYGEN = ROOT / "ssh-keygen"
if not SSH_KEYGEN.is_file():
    raise SystemExit(f"OpenSSH ssh-keygen binary not found: {SSH_KEYGEN}")

soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
expected = 1024 * 1024
print(f"RLIMIT_STACK_SOFT_BYTES={soft}", flush=True)
print(f"RLIMIT_STACK_HARD_BYTES={hard}", flush=True)
if soft != expected or hard != expected:
    raise SystemExit(
        f"FAIL: container must start with stack soft/hard={expected}; "
        f"got soft={soft}, hard={hard}"
    )
print("CONFIRMED: container process stack limit is exactly 1 MiB", flush=True)

env = os.environ.copy()
lib_dirs = [
    ROOT / "oqs" / "lib",
    ROOT / "oqs" / "lib64",
    ROOT / "oqs-test" / "tmp" / "lib",
    ROOT / "oqs-test" / "tmp" / "lib64",
]
existing = [str(path) for path in lib_dirs if path.is_dir()]
if existing:
    env["LD_LIBRARY_PATH"] = os.pathsep.join(existing + [env.get("LD_LIBRARY_PATH", "")])

with tempfile.TemporaryDirectory(prefix="mayo5-stack-1m-") as tmp:
    key = Path(tmp) / "id_mayo5"
    message = Path(tmp) / "message"
    message.write_text("MAYO-5 1 MiB stack reproduction\n", encoding="utf-8")

    keygen = subprocess.run(
        [str(SSH_KEYGEN), "-q", "-t", "mayo5", "-f", str(key),
         "-N", "", "-C", "stack-1m-repro"],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
    )
    print(f"MAYO5_KEYGEN_EXIT_CODE={keygen.returncode}", flush=True)
    if keygen.stdout:
        print(keygen.stdout, end="", flush=True)
    if keygen.returncode != 0:
        raise SystemExit("FAIL: MAYO-5 key generation failed at container 1 MiB limit")

    sign = subprocess.run(
        [str(SSH_KEYGEN), "-Y", "sign", "-f", str(key),
         "-n", "test", str(message)],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
    )
    print(f"MAYO5_SIGN_RETURN_CODE={sign.returncode}", flush=True)
    if sign.stdout:
        print(sign.stdout, end="", flush=True)

    if sign.returncode != -signal.SIGSEGV:
        raise SystemExit(
            f"FAIL: expected signing SIGSEGV (-{signal.SIGSEGV}) "
            f"with container stack limit 1 MiB; got {sign.returncode}"
        )

print("EXPECTED_FAILURE_CONFIRMED: MAYO-5 signing SIGSEGV at container stack 1 MiB", flush=True)
