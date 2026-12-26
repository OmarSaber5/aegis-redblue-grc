"""Spin up the bundled vulnerable lab target as a SUBPROCESS for Red tests.

A subprocess (not a thread) is used deliberately: the lab target's package is
also named `app`, so importing it in-process would collide with the Red `app`.
"""
import subprocess, time, warnings
from pathlib import Path

warnings.filterwarnings("ignore")
import httpx
import pytest

LAB = Path(__file__).resolve().parents[3] / "services" / "lab_target"
LAB_PORT = 8599


@pytest.fixture(scope="session")
def lab_url():
    proc = subprocess.Popen(
        ["python3", "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
         "--port", str(LAB_PORT), "--log-level", "warning"],
        cwd=str(LAB), env={"PYTHONPATH": ".", "PATH": __import__("os").environ["PATH"]})
    url = f"http://127.0.0.1:{LAB_PORT}"
    for _ in range(50):
        try:
            if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.2)
    yield url
    proc.terminate()
    proc.wait(timeout=5)
