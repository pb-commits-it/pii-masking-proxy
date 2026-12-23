#!/usr/bin/env python3
"""Run a command while holding an exclusive flock on /tmp/field-ui-chrome.lock."""

from __future__ import annotations

import fcntl
import subprocess
import sys
import time

LOCK_PATH = "/tmp/field-ui-chrome.lock"


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: with_chrome_lock.py <cmd> [args...]", file=sys.stderr)
        return 2
    t0 = time.monotonic()
    with open(LOCK_PATH, "w", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        waited_ms = round((time.monotonic() - t0) * 1000.0, 1)
        print(f"[chrome-lock] acquired {LOCK_PATH} (waited {waited_ms} ms)")
        try:
            proc = subprocess.run(sys.argv[1:], check=False)
            return proc.returncode
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            held_ms = round((time.monotonic() - t0) * 1000.0, 1)
            print(f"[chrome-lock] released {LOCK_PATH} (total {held_ms} ms)")


if __name__ == "__main__":
    raise SystemExit(main())
