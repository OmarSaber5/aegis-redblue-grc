#!/usr/bin/env python3
"""
AEGIS one-command launcher — NO DOCKER, NO BASH needed. Works on Windows,
macOS and Linux. Installs dependencies (once), then starts all four services
locally in integrated mode and keeps them running until you press Ctrl+C.

    python scripts/run_local.py            # install deps (first time) + run
    python scripts/run_local.py --no-install   # skip the dependency step

Then open:  http://127.0.0.1:8019/docs (GRC), :8011 (Blue), :8018 (Red)
In another terminal:  python scripts/e2e.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable  # the exact python running this script

SERVICES = [  # (name, folder, port)
    ("lab-target", "lab_target", 8099),
    ("grc", "grc", 8019),
    ("blue", "blue", 8011),
    ("red", "red", 8018),
]

ENV = {
    **os.environ,
    "AEGIS_MODE": "integrated",
    "AEGIS_FIXTURES": str(ROOT / "data" / "fixtures"),
    "GRC_URL": "http://127.0.0.1:8019",
    "BLUE_URL": "http://127.0.0.1:8011",
    "RED_URL": "http://127.0.0.1:8018",
    "LAB_URL": "http://127.0.0.1:8099",
    "PYTHONPATH": ".",  # each service imports its own `app` package
}


def install_deps() -> None:
    print(">> installing dependencies (first run only, please wait)...")
    subprocess.run([PY, "-m", "pip", "install", "-q", "-e", str(ROOT / "shared")],
                   check=True)
    for _, folder, _ in SERVICES:
        req = ROOT / "services" / folder / "requirements.txt"
        subprocess.run([PY, "-m", "pip", "install", "-q", "-r", str(req)], check=True)
    print(">> dependencies ready.\n")


def wait_healthy(port: int, timeout: float = 25) -> bool:
    import urllib.request
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.4)
    return False


def main() -> None:
    if "--no-install" not in sys.argv:
        install_deps()

    procs = []
    print(">> starting services...\n")
    for name, folder, port in SERVICES:
        cwd = ROOT / "services" / folder
        p = subprocess.Popen(
            [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(port), "--log-level", "warning"],
            cwd=str(cwd), env=ENV)
        procs.append((name, port, p))
        ok = wait_healthy(port)
        print(f"   [{'OK ' if ok else 'WAIT'}] {name:<11} http://127.0.0.1:{port}")

    # serve the visual console (static) on 8080
    console = subprocess.Popen(
        [PY, "-m", "http.server", "8080", "--bind", "127.0.0.1"],
        cwd=str(ROOT / "frontend"), env=ENV)
    procs.append(("console", 8080, console))
    print(f"   [OK ] {'console':<11} http://127.0.0.1:8080")

    print("\n===================================================================")
    print("  AEGIS is running.")
    print("    >>> OPEN THE CONSOLE:  http://127.0.0.1:8080  <<<")
    print("  (API docs if needed: :8019/docs GRC · :8011/docs Blue · :8018/docs Red)")
    print("  Press Ctrl+C here to stop everything.")
    print("===================================================================\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n>> stopping services...")
        for _, _, p in procs:
            p.terminate()
        for _, _, p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        print(">> done.")


if __name__ == "__main__":
    main()
