"""Durable snapshot and journal.

A snapshot and its journal share a generation number. `snapshot.json` holds
`{"generation": g, "state": ...}` and later events live only in `journal-<g>.log`.
The rename of the snapshot is the commit point: a crash before it keeps the old
generation, and a crash after it recovers the new state with an empty journal.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading

FORMAT = "exposure-state-v1"
_SNAPSHOT = "snapshot.json"
_FIELDS = frozenset({"format", "checksum", "state"})


def _canonical(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store:
    """Journal and snapshots under `data_dir`. Events are opaque JSON objects."""

    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self._lock = threading.Lock()
        self._generation = 0
        self._ready = False
        self._journal_dir_synced = False

    def load(self):
        """Return `(state, events)`. `state` is None when no snapshot exists."""
        with self._lock:
            return self._read()

    def append(self, event: dict) -> None:
        """Write one JSON line and fsync it before returning."""
        if not isinstance(event, dict):
            raise TypeError("event must be a dict")
        line = _canonical(event) + b"\n"
        with self._lock:
            self._ensure()
            path = self._journal(self._generation)
            created = not os.path.exists(path)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                _write_all(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            if created or not self._journal_dir_synced:
                _fsync_dir(self.data_dir)
                self._journal_dir_synced = True

    def snapshot(self, state_dict: dict) -> None:
        """Commit `state_dict` as generation g+1, then journal only after it."""
        if not isinstance(state_dict, dict):
            raise TypeError("state must be a dict")
        with self._lock:
            self._ensure()
            generation = self._generation + 1
            payload = _canonical({"generation": generation, "state": state_dict}) + b"\n"
            tmp = os.path.join(self.data_dir, _SNAPSHOT + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            try:
                _write_all(fd, payload)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, os.path.join(self.data_dir, _SNAPSHOT))
            _fsync_dir(self.data_dir)
            self._generation = generation
            self._journal_dir_synced = False
            self._drop_old_journals(generation)

    def encode_export(self, state_dict: dict) -> dict:
        """Envelope with a format marker and a SHA-256 of the canonical state."""
        if not isinstance(state_dict, dict):
            raise TypeError("state must be a dict")
        return {
            "format": FORMAT,
            "checksum": hashlib.sha256(_canonical(state_dict)).hexdigest(),
            "state": state_dict,
        }

    def encode_export_bytes(self, state_dict: dict) -> bytes:
        """Serialize an export once, hashing canonical state bytes as they stream."""
        if not isinstance(state_dict, dict):
            raise TypeError("state must be a dict")
        # The canonical envelope order is checksum, format, state. Hash the
        # canonical state while encoding it so the state tree is traversed once.
        encoder = json.JSONEncoder(
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        state_hash = hashlib.sha256()
        state_chunks = []
        for chunk in encoder.iterencode(state_dict):
            encoded = chunk.encode("utf-8")
            state_hash.update(encoded)
            state_chunks.append(encoded)
        prefix = (
            b'{"checksum":"' + state_hash.hexdigest().encode("ascii")
            + b'","format":"' + FORMAT.encode("ascii") + b'","state":'
        )
        return prefix + b"".join(state_chunks) + b"}"

    def decode_import(self, doc: dict) -> dict:
        """Return the state, or raise ValueError for anything this store did not write."""
        if not isinstance(doc, dict) or set(doc) != _FIELDS:
            raise ValueError("import is not an export envelope")
        if doc.get("format") != FORMAT:
            raise ValueError("import format is not ours")
        state = doc.get("state")
        checksum = doc.get("checksum")
        if not isinstance(state, dict) or not isinstance(checksum, str):
            raise ValueError("import state or checksum has the wrong type")
        expect = hashlib.sha256(_canonical(state)).hexdigest()
        if checksum != expect:
            raise ValueError("import checksum does not match")
        return state

    def _ensure(self) -> None:
        if not self._ready:
            self._read()

    def _read(self):
        path = os.path.join(self.data_dir, _SNAPSHOT)
        if not os.path.isfile(path):
            self._generation = 0
            self._repair_journal(0)
            self._sync_existing_journal_dir(0)
            self._ready = True
            return None, self._events(0)
        with open(path, "rb") as handle:
            raw = handle.read()
        try:
            wrapper = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("snapshot is unreadable") from exc
        if not isinstance(wrapper, dict) or "generation" not in wrapper or "state" not in wrapper:
            raise ValueError("snapshot is not ours")
        generation = wrapper["generation"]
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 0:
            raise ValueError("snapshot generation is not a valid number")
        self._generation = generation
        self._repair_journal(generation)
        self._sync_existing_journal_dir(generation)
        self._ready = True
        return wrapper["state"], self._events(generation)

    def _sync_existing_journal_dir(self, generation: int) -> None:
        """Make a journal that is already visible durable before the next append."""
        if not os.path.isfile(self._journal(generation)):
            self._journal_dir_synced = False
            return
        _fsync_dir(self.data_dir)
        self._journal_dir_synced = True

    def _repair_journal(self, generation: int) -> None:
        """Drop a torn final record and fsync that truncation before any new append."""
        path = self._journal(generation)
        if not os.path.isfile(path):
            return
        with open(path, "rb") as handle:
            raw = handle.read()
        if not raw or raw.endswith(b"\n"):
            return
        head, separator, _tail = raw.rpartition(b"\n")
        keep = head + separator if separator else b""
        fd = os.open(path, os.O_WRONLY)
        try:
            os.ftruncate(fd, len(keep))
            os.fsync(fd)
        finally:
            os.close(fd)

    def _events(self, generation: int) -> list:
        path = self._journal(generation)
        if not os.path.isfile(path):
            return []
        with open(path, "rb") as handle:
            raw = handle.read()
        if not raw:
            return []
        if not raw.endswith(b"\n"):
            head, _sep, _tail = raw.rpartition(b"\n")
            if not head:
                return []
            raw = head
        events = []
        for line in raw.decode("utf-8").split("\n"):
            if line:
                events.append(json.loads(line))
        return events

    def _journal(self, generation: int) -> str:
        return os.path.join(self.data_dir, f"journal-{generation}.log")

    def _drop_old_journals(self, generation: int) -> None:
        keep = f"journal-{generation}.log"
        try:
            names = os.listdir(self.data_dir)
        except OSError:
            return
        for name in names:
            if not name.startswith("journal-") or not name.endswith(".log") or name == keep:
                continue
            try:
                os.remove(os.path.join(self.data_dir, name))
            except OSError:
                pass
