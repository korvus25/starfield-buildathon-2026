"""Process entry for the stage-1 exposure service.

Loads the store, replays the current generation's journal, and serves HTTP.
`PORT` and `DATA_DIR` come from the environment (Dockerfile defaults).
"""
from __future__ import annotations

import os
import sys

# Days are exact integers of any size. The default JSON limit rejects them.
sys.set_int_max_str_digits(0)

from app.domain import State
from app.http_api import Service, serve
from app.store import Store


def build(data_dir: str) -> Service:
    """Restore state from the last snapshot and the journal after it."""
    store = Store(data_dir)
    snapshot, events = store.load()
    state = State() if snapshot is None else State.from_dict(snapshot)
    for event in events:
        state.apply(event)
    service = Service(state, store, since=len(events))
    service.compact()
    return service


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    service = build(data_dir)
    server = serve(service, "0.0.0.0", port)
    server.serve_forever()


if __name__ == "__main__":
    main()
