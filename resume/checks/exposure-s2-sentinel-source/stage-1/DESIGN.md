# Stage 1 design (owner: ATLAS)

Python 3.12, standard library only (no runtime dependencies, so the image builds and runs
with no network at run time). One process, `http.server.ThreadingHTTPServer`, and one global
`threading.RLock` that every request holds for its whole handling. Requests are therefore
linearizable, which makes the concurrency, retry and `stale_time` rules hold by construction.

## Layout and ownership

| Path | Owner | What |
|---|---|---|
| `app/versions.py` | ATLAS | version parsing/ordering, range membership (shared helper) |
| `app/main.py` | FORGE | entry point: `PORT` (default 8080), `DATA_DIR` (default `/data`), load store, serve |
| `app/http_api.py` | FORGE | routing, auth, check order (spec §4), body validation, idempotency (§12), error envelope |
| `app/domain.py` | FORGE | `State`: all entities, `apply(event)`, read helpers, `to_dict()`/`from_dict()` |
| `app/planner.py` | NOVA | `plan(state, day, slots)` (our policy) and `baseline_plan(...)` (spec §14 policy) |
| `app/store.py` | NOVA | durable journal + snapshots, export/import envelope |
| `Dockerfile`, `RUN.md` | NOVA | `python:3.12-slim`, `CMD python -m app.main`, data in `/data` |
| `bench/` | NOVA | plays `world_1` quarters against our planner vs the baseline |
| `tests/` | SENTINEL | black-box conformance tests written from the spec (`BASE_URL` env) |

Edit only files you own. Need a change in someone else's file? Ask the owner in the room.

## Request flow (all under the global lock)

1. `http_api` checks, in this order: token, role permission, path ids, body (and the
   `Idempotency-Key` header), repeated key, `stale_time`, then state preconditions.
2. A request that changes state, or a refusal recorded for idempotency (anything decided
   after the repeated-key check), becomes one **event**: a JSON-serializable dict.
3. `store.append(event)` writes it durably (write + flush + `os.fsync`) **before** the
   response is sent. Then `state.apply(event)` mutates memory. Then respond.
4. Startup: `snapshot, events = store.load()`; `State.from_dict(snapshot)` (or empty), then
   `state.apply(e)` for each event. `apply` must be deterministic and must never recompute a
   plan: a plan event carries its computed upgrades.
5. Every 500 events, `store.snapshot(state.to_dict())`. Snapshot and journal are tied by a
   **generation** number so recovery never replays events onto the wrong base:
   - `snapshot.json` holds `{"generation": g, "state": ...}`; its events go to `journal-<g>.log`.
   - `snapshot(...)`: write `snapshot.json.tmp` with generation `g+1`, fsync, rename over
     `snapshot.json`, fsync the directory (this rename is the commit point), then append to
     `journal-<g+1>.log` from now on and delete older journals (best effort).
   - `load()`: read `snapshot.json` (generation `g`, or empty state with `g = 0` when absent),
     replay only `journal-<g>.log`, ignore every other journal. A torn last line is ignored.
   A crash before the rename keeps the old snapshot and its journal; after it, the new
   snapshot with an empty journal. Reset and import go through the same `snapshot(...)`, so
   pre-reset/pre-import events can never be replayed onto the replacement state.

Event shape (FORGE defines the `type`s; NOVA's store treats events as opaque dicts):

```json
{"type": "release", "day": 0, "package": "libz", "version": "1.2.0",
 "idem": {"caller": "feed", "key": "k1", "method": "POST", "path": "/releases",
          "body": {...}, "status": 201, "response": {...}}}
```

`idem` is the §12 record stored with the same event, so the mutation and its remembered
response are atomic. Refusals after the repeated-key check use `{"type": "refusal", "idem": ...}`.
Callers for key scoping: `"feed"`, `"scanner"`, `"ops"`, `"team:<team_id>"`.
`reset` and `import` replace state and call `store.snapshot(...)` directly.

## State read contract (used by the planner)

`domain.State` exposes plain dicts/lists; the planner reads them and never mutates them.

- `state.highest_day: int`
- `state.deployments: dict[str, dict]` — `{"deployment_id", "team_id", "criticality": int,
  "windows": list[int], "packages": dict[pkg, version_str], "last_scan_day": int | None}`
- `state.releases: dict[pkg, list[str]]` — released versions, sorted ascending by `versions.key`
- `state.advisories: dict[str, dict]` — `{"advisory_id", "package", "ranges", "severity",
  "likelihood", "published_day", "exploited_day"}`
- `state.advisories_by_package: dict[pkg, list[advisory_id]]`
- `state.exposures: dict[tuple[deployment_id, advisory_id], dict]` — open exposures only:
  `{"deployment_id", "advisory_id", "package", "opened_day", "fix_by"}` (the version is the
  deployment's current one)

`planner.plan(state, day, slots) -> list[{"deployment_id", "package", "version"}]` must obey
spec §1 rules 3 and 4. It is called inside the request, under the lock, and must finish well
under 1 s at the §2 data volume.

## Export / import

`GET /_test/export` returns `store.encode_export(state.to_dict())`; `POST /_test/import`
calls `store.decode_import(doc)` (raises `ValueError` on anything we did not produce, e.g.
missing format marker or checksum mismatch), then `State.from_dict(...)`, then
`store.snapshot(...)`. Exported state includes idempotency records and tokens (current and
retired, for `token_taken`).
