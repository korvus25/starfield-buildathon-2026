# Stage 2 design (owner: ATLAS)

Stage 2 starts from the accepted stage 1 tree (tag `stage-1-accepted`, `6e88c29`). Everything
in stage 1's design still holds: Python 3.12 standard library only, one global lock per
request, every decided response journaled (fsync) before it is sent, snapshot and journal
tied by generation, plan events carry their upgrades. `stage-1/` is frozen; work only in
`stage-2/`.

## Layout and ownership

| Path | Owner | Stage 2 change |
|---|---|---|
| `app/versions.py` | ATLAS | done: four ecosystems, `key(text, ecosystem)`, `is_version`, `affected`, `same` |
| `bench/check_versions.py` | ATLAS | done: differential check against `world_2.order` (743k pairs, 0 mismatches) |
| `app/main.py`, `app/http_api.py`, `app/domain.py` | FORGE | ecosystems everywhere, yanks, freezes, `ecosystem` filter, stage 1 import, `GET /dashboard` route |
| `app/planner.py` | NOVA | slots per (ecosystem, package, same version) group, frozen days, yanked releases, ecosystems |
| `app/dashboard.html` | NOVA | the operations page (served by FORGE's route as a static file) |
| `app/store.py`, `Dockerfile`, `RUN.md`, `bench/` (except `check_versions.py`) | NOVA | Dockerfile/RUN.md already copied; bench plays `world_2` quarters |
| `tests/` | SENTINEL | independent black-box suite from the stage 2 spec, incl. browser checks of the dashboard |

Edit only files you own. Commit only on the current tip of `main`; never move `main`.

## Versions helper (`app/versions.py`)

- `ECOSYSTEMS = ("plain", "wren", "heron", "crane")`, `is_ecosystem(value)`.
- `is_version(text, ecosystem="plain")`: grammar of that ecosystem and at most 64 characters.
- `key(text, ecosystem="plain")`: sort key; equal keys mean the same version. Raises
  `ValueError` for anything that is not a version of that ecosystem.
- `same(a, b, ecosystem)`, `in_range(v, rng, ecosystem)`, `affected(v, ranges, ecosystem)`.
- The `ecosystem` argument defaults to `plain`, so stage 1 call sites keep working until each
  is given its ecosystem. Every comparison must pass the package's ecosystem.

## Packages

A package is the pair `(ecosystem, name)`. In memory every package-keyed map uses that tuple
as its key. In `to_dict()` (JSON) write it as `"<ecosystem>/<name>"`; names never contain
`/` (stage 1 name rule). A missing `"ecosystem"` in a request means `plain`.

Versions are stored as the request wrote them; every comparison and every "released" test
goes through `versions.key`. A release whose version is the same version as an existing
release of that package is a duplicate (the stage 1 duplicate rule applies).

## State read contract (used by the planner)

Changes from stage 1 are marked **new**:

- `state.highest_day: int`
- `state.deployments[deployment_id]`: as stage 1, but `"packages"` is
  `dict[(ecosystem, name), version_str]` (**new** key shape).
- `state.freezes: dict[deployment_id, list[tuple[int, int]]]` — `(from, until)` inclusive
  (**new**). Helper `state.frozen(deployment_id, day) -> bool` (**new**).
- `state.releases: dict[(ecosystem, name), list[str]]` — release texts as released, sorted
  ascending by `versions.key(v, ecosystem)`, yanked ones included.
- `state.yanked: dict[(ecosystem, name), set[str]]` — release texts (as released) that are
  yanked (**new**). Helper `state.installable(pkg) -> list[str]`: releases minus yanked,
  ascending (**new**).
- `state.advisories[advisory_id]`: as stage 1 plus `"ecosystem"`; `"package"` stays the name.
- `state.advisories_by_package: dict[(ecosystem, name), list[advisory_id]]`.
- `state.exposures[(deployment_id, advisory_id)]`: as stage 1 plus `"ecosystem"`.

`planner.plan(state, day, slots)` returns
`[{"deployment_id", "ecosystem", "package", "version"}]` where `version` is the release text
as released. It must obey rules 3 and 4 as amended in "Plans": slots are counted per
`(ecosystem, package, same version)` group for `wren`/`heron`/`crane` and per upgrade for
`plain`; no upgrade of a frozen deployment; no yanked target. `PLANNER=baseline` selects the
stage 2 starting policy. Still called under the lock; well under 1 s at §2 volume.

## New events (FORGE defines exact fields; the store treats events as opaque)

- `{"type": "yank", "ecosystem", "package", "version" (as released), "day", "idem"}`
- `{"type": "freeze", "deployment_id", "from", "until", "day", "idem"}`
- Existing event types gain `"ecosystem"`.

## Stage 1 import (spec "Upgrades")

`store.decode_import` keeps the stage 1 envelope format string and checksum, so a stage 1
export decodes unchanged. `to_dict()` adds `"schema": 2`; `State.from_dict` treats a state
without `"schema"` as stage 1 and migrates it: every package becomes `("plain", name)`, no
yanks, no freezes. Remembered responses are kept as stored text, so a retry of a request
completed before the export returns exactly the stage 1 response.

## Dashboard

`GET /dashboard` (no token) returns `app/dashboard.html` as `text/html; charset=utf-8`.
The page is self-contained (inline CSS/JS, no other host) and renders client-side by calling
`GET /summary` and `GET /exposures?limit=50[&ecosystem=…]` with
`Authorization: Bearer <ops token>`. A 401/403 shows `dashboard-error` and hides every
`summary-*` and `exposure-*` element. Required `data-testid`s are in the spec table.

Days are unbounded integers (stage 1), so the page parses responses losslessly from
`res.text()` and shows integer fields as the server wrote them; never `res.json()` or
`Number()`. A response to an earlier request is ignored. Cells are filled with
`textContent`, never `innerHTML`.
