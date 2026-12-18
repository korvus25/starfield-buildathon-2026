"""Kill and recovery checks for the durable store. Run from stage-1/."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.store import Store  # noqa: E402


def fail(message: str) -> None:
    raise SystemExit(message)


def check_round_trip(directory: str) -> None:
    store = Store(directory)
    state, events = store.load()
    if state is not None or events:
        fail("a new store is not empty")
    store.append({"type": "release", "n": 1})
    store.append({"type": "release", "n": 2})
    state, events = Store(directory).load()
    if state is not None or [item["n"] for item in events] != [1, 2]:
        fail(f"journal did not reload: {state!r} {events!r}")
    store.snapshot({"releases": [1, 2], "note": "kept"})
    store.append({"type": "release", "n": 3})
    state, events = Store(directory).load()
    if state != {"releases": [1, 2], "note": "kept"} or events != [{"type": "release", "n": 3}]:
        fail(f"snapshot did not commit: {state!r} {events!r}")
    with open(os.path.join(directory, "journal-0.log"), "w", encoding="utf-8") as journal:
        journal.write('{"type":"poison"}\n')
    state, events = Store(directory).load()
    if any(item.get("type") == "poison" for item in events) or state["note"] != "kept":
        fail("an old generation was replayed onto the new snapshot")


def check_torn_tail(directory: str) -> None:
    store = Store(directory)
    store.load()
    store.append({"n": 1})
    path = os.path.join(directory, "journal-0.log")
    with open(path, "ab") as journal:
        journal.write(b'{"n":2,"tor')
    reloaded = Store(directory)
    _state, events = reloaded.load()
    if events != [{"n": 1}]:
        fail(f"torn tail was applied: {events!r}")
    with open(path, "rb") as journal:
        raw = journal.read()
    if b'{"n":2,"tor' in raw or not raw.endswith(b"\n"):
        fail(f"torn suffix was left on disk: {raw!r}")
    reloaded.append({"n": 3})
    try:
        _state, events = Store(directory).load()
    except json.JSONDecodeError as exc:
        fail(f"load after the next append raised {exc}")
    if events != [{"n": 1}, {"n": 3}]:
        fail(f"the next append joined the torn tail: {events!r}")


def check_torn_file(directory: str) -> None:
    os.makedirs(directory)
    path = os.path.join(directory, "journal-0.log")
    with open(path, "wb") as journal:
        journal.write(b'{"n":')
    store = Store(directory)
    state, events = store.load()
    if state is not None or events:
        fail(f"a fully torn journal was applied: {state!r} {events!r}")
    store.append({"n": 1})
    _state, events = Store(directory).load()
    if events != [{"n": 1}]:
        fail(f"append after a fully torn journal was lost: {events!r}")


def check_new_journal_fsyncs_directory(directory: str) -> None:
    os.makedirs(directory)
    directory = os.path.abspath(directory)
    dir_id = (os.stat(directory).st_dev, os.stat(directory).st_ino)
    saw_dir = []
    real = os.fsync

    def wrapped(fd):
        st = os.fstat(fd)
        saw_dir.append((st.st_dev, st.st_ino) == dir_id)
        return real(fd)

    os.fsync = wrapped
    try:
        store = Store(directory)
        store.load()
        saw_dir.clear()
        store.append({"n": 1})
        if True not in saw_dir:
            fail("the first event of generation 0 did not fsync data_dir")
        store.snapshot({"kept": True})
        saw_dir.clear()
        store.append({"n": 3})
        if True not in saw_dir:
            fail("the first event of the next generation did not fsync data_dir")
    finally:
        os.fsync = real
    state, events = Store(directory).load()
    if state != {"kept": True} or events != [{"n": 3}]:
        fail(f"journal create check did not recover: {state!r} {events!r}")


def check_dir_fsync_after_reload(directory: str) -> None:
    store = Store(directory)
    store.load()
    store.append({"n": 1})
    directory = os.path.abspath(directory)
    dir_id = (os.stat(directory).st_dev, os.stat(directory).st_ino)
    saw_dir = []
    real = os.fsync

    def wrapped(fd):
        st = os.fstat(fd)
        saw_dir.append((st.st_dev, st.st_ino) == dir_id)
        return real(fd)

    os.fsync = wrapped
    try:
        reloaded = Store(directory)
        reloaded.load()
        if True not in saw_dir:
            fail("load left an existing journal directory unsynced")
        saw_dir.clear()
        reloaded.load()
        if True not in saw_dir:
            fail("a second load skipped the directory fsync")
        reloaded.append({"n": 2})
    finally:
        os.fsync = real
    _state, events = Store(directory).load()
    if [item["n"] for item in events] != [1, 2]:
        fail(f"reload append did not persist: {events!r}")


def check_export(directory: str) -> None:
    store = Store(directory)
    body = {"b": 1, "a": {"z": [1, 2]}}
    exported = store.encode_export(body)
    if store.decode_import(exported) != body:
        fail("export did not round-trip")
    tampered = dict(exported)
    tampered["state"] = {"b": 2, "a": {"z": [1, 2]}}
    try:
        store.decode_import(tampered)
    except ValueError:
        pass
    else:
        fail("a checksum mismatch was accepted")
    for broken in (
        {"format": exported["format"], "checksum": exported["checksum"]},
        {"format": "other", "checksum": exported["checksum"], "state": body},
        ["not", "an", "object"],
        {**exported, "extra": 1},
    ):
        try:
            store.decode_import(broken)
        except ValueError:
            continue
        fail(f"accepted an import we did not produce: {broken!r}")


def check_sigkill(directory: str) -> None:
    marker = os.path.join(directory, "marker")
    child = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "--child", directory, marker],
    )
    seen = ""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and seen == "":
        if os.path.isfile(marker):
            with open(marker, encoding="utf-8") as handle:
                seen = handle.read().strip()
        if seen:
            break
        if child.poll() is not None:
            fail(f"child exited before a durable append: {child.returncode}")
        time.sleep(0.01)
    if seen == "":
        child.kill()
        fail("child never finished an append")
    time.sleep(0.05)
    try:
        os.kill(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)
    _state, events = Store(directory).load()
    numbers = [item["n"] for item in events]
    durable = int(seen)
    if numbers != list(range(len(numbers))) or not numbers or numbers[-1] < durable:
        fail(f"kill lost a fsynced event: marker {durable}, loaded {numbers}")


def child(directory: str, marker: str) -> None:
    store = Store(directory)
    store.load()
    for number in range(2000):
        store.append({"n": number})
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, str(number).encode())
            os.fsync(fd)
        finally:
            os.close(fd)


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3])
        return
    with tempfile.TemporaryDirectory(prefix="store-check-") as root:
        check_round_trip(os.path.join(root, "round"))
        check_torn_tail(os.path.join(root, "torn"))
        check_torn_file(os.path.join(root, "torn-file"))
        check_new_journal_fsyncs_directory(os.path.join(root, "create"))
        check_dir_fsync_after_reload(os.path.join(root, "reload"))
        check_export(os.path.join(root, "export"))
        check_sigkill(os.path.join(root, "kill"))
    print("store checks passed")


if __name__ == "__main__":
    main()
