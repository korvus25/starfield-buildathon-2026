"""Own a loopback service and disposable data directory for local acceptance."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


def healthy(url):
    try:
        with urllib.request.urlopen(url + "/health", timeout=1) as response:
            return response.status == 200
    except OSError:
        # Docker may publish the port before the container has started listening.
        return False


class LocalService:
    def __init__(self, source=None):
        self.source = Path(source) if source is not None else Path(__file__).resolve().parents[1]
        self.directory = tempfile.TemporaryDirectory(prefix=f"{self.source.name}-acceptance-")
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
                cwd=self.source,
                env={**os.environ, "DATA_DIR": str(self.root / "data"), "PORT": str(port)},
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and self.process.poll() is None:
            if healthy(self.url):
                return self.url
            time.sleep(0.025)
        self.stop()
        raise RuntimeError(f"{self.source.name} did not become healthy:\n{self.log.read_text()[-8000:]}")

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


class DockerService:
    """Same container, including its writable layer/volumes, across hard restarts."""

    def __init__(self, image):
        self.image = image
        self.container = None
        self.url = None

    @staticmethod
    def docker(*args):
        return subprocess.run(["docker", *args], check=True, text=True, capture_output=True,
                              timeout=15).stdout.strip()

    def start(self):
        if self.container is None:
            self.container = self.docker(
                "container", "create", "--cpus=2", "--memory=3g", "--env", "PORT=18080",
                "--publish", "127.0.0.1::18080", self.image,
            )
        self.docker("container", "start", self.container)
        endpoint = self.docker("container", "port", self.container, "18080/tcp")
        self.url = "http://" + endpoint
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if healthy(self.url):
                return self.url
            if self.docker("container", "inspect", "--format", "{{.State.Running}}",
                           self.container) != "true":
                break
            time.sleep(0.1)
        result = subprocess.run(["docker", "container", "logs", "--tail", "80", self.container],
                                text=True, capture_output=True, timeout=5)
        raise RuntimeError(f"{self.image} did not become healthy:\n{result.stdout}{result.stderr}")

    def stop(self):
        self.docker("container", "kill", "--signal", "KILL", self.container)

    def close(self):
        if self.container is not None:
            self.docker("container", "rm", "--force", "--volumes", self.container)
            self.container = None


def managed_service():
    image = os.environ.get("STAGE2_TEST_IMAGE")
    return DockerService(image) if image else LocalService()


def managed_stage1():
    image = os.environ.get("STAGE1_TEST_IMAGE")
    source = Path(__file__).resolve().parents[2] / "stage-1"
    return DockerService(image) if image else LocalService(source=source)
