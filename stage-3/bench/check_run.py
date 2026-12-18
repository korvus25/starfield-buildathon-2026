"""Startup rollback for the loss benchmark. Run from stage-2/."""
from __future__ import annotations

import importlib.util
import os
import sys
import types


def fail(message: str) -> None:
    raise SystemExit(message)


def load_run():
    for name in ("held", "world_2"):
        sys.modules[name] = types.ModuleType(name)
    held = sys.modules["held"]
    world = sys.modules["world_2"]
    held.quarter_score = lambda *args, **kwargs: None
    world.Http = object
    world.World = object
    world.audit = lambda *args, **kwargs: None
    world.make_quarter = lambda *args, **kwargs: None
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run.py")
    spec = importlib.util.spec_from_file_location("exposure_bench_run", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_health_failure_removes_container() -> None:
    run = load_run()
    stopped = []
    calls = []

    def docker(*args, **kwargs):
        calls.append(args)
        if args[0] == "run":
            return "id"
        if args[0] == "port":
            return "127.0.0.1:9"
        raise AssertionError(args)

    def wait_healthy(url, container):
        raise RuntimeError(f"{container} did not become healthy")

    def stop(names):
        stopped.append(list(names))

    run.docker = docker
    run.wait_healthy = wait_healthy
    run.stop = stop
    try:
        run.start("exposure-bench-ours", False)
    except RuntimeError as exc:
        if "did not become healthy" not in str(exc):
            fail(f"start raised the wrong error: {exc}")
    else:
        fail("start returned after a failed health check")
    if stopped != [["exposure-bench-ours"]]:
        fail(f"a failed health check left the container running: {stopped}")
    if not any(item[0] == "run" for item in calls) or not any(item[0] == "port" for item in calls):
        fail(f"health failure was not after a started container: {calls}")


def main() -> None:
    check_health_failure_removes_container()
    print("run checks passed")


if __name__ == "__main__":
    main()
