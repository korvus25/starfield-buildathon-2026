"""Build the stage image and compare quarter loss against PLANNER=baseline.

Run from stage-1/ with the challenge virtualenv (it provides httpx):

    ../../../starfield-buildathon-2026/.venv/bin/python bench/run.py

Stops its containers when it finishes. Does not run the official harness.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHALLENGE = os.path.abspath(os.path.join(
    ROOT, "..", "..", "..", "starfield-buildathon-2026", "challenges", "exposure", "test",
))
sys.path.insert(0, CHALLENGE)

from held import quarter_score  # noqa: E402
from world_1 import Http, World, audit, make_quarter  # noqa: E402

IMAGE = "exposure-stage-1-bench"
SEEDS = (1, 2, 3, 4, 5)
DOCKER = os.environ.get(
    "DOCKER", "/Applications/Docker.app/Contents/Resources/bin/docker",
)


def docker(*args, timeout=600):
    completed = subprocess.run(
        [DOCKER, *args], check=False, text=True, capture_output=True, timeout=timeout,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"docker {' '.join(args[:4])} failed:\n{completed.stdout[-2000:]}\n{completed.stderr[-2000:]}"
        )
    return completed.stdout.strip()


def wait_healthy(url: str, container: str) -> None:
    deadline = time.monotonic() + 60
    last = "no response"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/health", timeout=2) as response:
                if response.status == 200:
                    return
                last = str(response.status)
        except Exception as exc:  # noqa: BLE001 - keep polling until the deadline
            last = type(exc).__name__
        time.sleep(0.25)
    logs = subprocess.run(
        [DOCKER, "logs", "--tail", "40", container],
        check=False, text=True, capture_output=True, timeout=10,
    )
    raise RuntimeError(f"{container} did not become healthy ({last})\n{logs.stdout}{logs.stderr}")


def start(name: str, baseline: bool) -> tuple[str, str]:
    env = ["-e", "PORT=8080"]
    if baseline:
        env += ["-e", "PLANNER=baseline"]
    docker(
        "run", "-d", "--name", name, "--cpus", "2", "--memory", "3g",
        *env, "-p", "127.0.0.1::8080", IMAGE,
    )
    try:
        port = docker("port", name, "8080/tcp")
        url = "http://" + port
        wait_healthy(url, name)
    except Exception:
        stop([name])
        raise
    return name, url


def stop(names: list[str]) -> None:
    if names:
        subprocess.run([DOCKER, "rm", "-f", *names], check=False, capture_output=True, timeout=60)


def play(url: str, seed: int) -> int:
    service = Http(url)
    try:
        world = World(make_quarter(seed), service, 1)
        world.play()
        audit(world)
        return world.result.loss
    finally:
        service.close()


def main() -> None:
    os.chdir(ROOT)
    print(docker("build", "-t", IMAGE, "."))
    names = []
    try:
        _ours_name, ours_url = start("exposure-bench-ours", False)
        names.append("exposure-bench-ours")
        _base_name, base_url = start("exposure-bench-baseline", True)
        names.append("exposure-bench-baseline")
        print(f"{'seed':>6} {'ours':>12} {'baseline':>12} {'score':>8}")
        scored = []
        seeds = [int(item) for item in sys.argv[1:]] or list(SEEDS)
        for seed in seeds:
            ours = play(ours_url, seed)
            base = play(base_url, seed)
            score = quarter_score(ours, base)
            scored.append(score)
            print(f"{seed:6d} {ours:12d} {base:12d} {score:8.1f}", flush=True)
        print(f"mean score {sum(scored) / len(scored):.1f}")
    finally:
        stop(names)


if __name__ == "__main__":
    main()
