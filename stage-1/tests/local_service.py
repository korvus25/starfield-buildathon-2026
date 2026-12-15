"""Own a loopback service and disposable data directory for local acceptance."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


class LocalService:
    def __init__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="stage1-acceptance-")
        self.root = Path(self.directory.name)
        self.log = self.root / "service.log"
        self.process = None
        self.url = None

    def start(self):
        if self.process is not None:
            raise RuntimeError("local service already started")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        with self.log.open("ab") as output:
            self.process = subprocess.Popen(
                [sys.executable, "-B", "-m", "app.main"],
                cwd=Path(__file__).resolve().parents[1],
                env={**os.environ, "DATA_DIR": str(self.root / "data"), "PORT": str(port)},
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                with urllib.request.urlopen(self.url + "/health", timeout=1) as response:
                    if response.status == 200:
                        return self.url
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.025)
        self.stop()
        raise RuntimeError(f"stage-1 service did not become healthy:\n{self.log.read_text()[-8000:]}")

    def stop(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait(timeout=5)
            self.process = None

    def close(self):
        try:
            self.stop()
        finally:
            self.directory.cleanup()
