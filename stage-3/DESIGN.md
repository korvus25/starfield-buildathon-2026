# Stage 3 design: dependencies and historical reads

Stage 3 starts from `stage-2-accepted` at `571b6a84dcf07c23d9f06187f13b067e61956136`.
It carries the Stage 1 and Stage 2 contracts forward, including Python 3.12 standard
library runtime, exact integer days, durable journaling before responses, restart recovery,
four ecosystem version orders, the dashboard, and the 3 GiB / 2-vCPU runtime limits.
`stage-1/` and `stage-2/` are frozen. All Stage 3 changes belong in `stage-3/`.

## Stage 3 scope

This stage adds three connected capabilities:

1. Releases can declare up to ten version-range requirements on different packages in the
   same ecosystem. The service persists and returns those declarations.
2. Exposure rows gain `via`, the ordered, unique names of top-level packages whose installed
   dependency graph reaches the exposed package.
3. `/summary`, `/exposures`, and `/deployments/{deployment_id}` can report state at the end
   of a requested `as_of` day. Plans must add only mutually compatible deployment upgrades.
   Stage 3 imports Stage 2 exports and preserves their retry responses.

## Ownership and file boundaries

| Seat | Owns in `stage-3/` | Deliverable |
|---|---|---|
| FORGE | `app/domain.py`, `app/http_api.py`, `app/store.py`, `app/main.py` | Requirement validation and records, schema 3 state and Stage 2 migration, dependency graph / `via`, historical state model and query routes, import compatibility |
| NOVA | `app/planner.py`, `app/dashboard.html`, `bench/`, `RUN.md` | Dependency-compatible plan search using the state contract below; keep dashboard and operational tooling compatible |
| SENTINEL | `tests/` | Independent Stage 3 black-box suite for dependency semantics, planner legality, `as_of`, import migration, and inherited requirements |
| ATLAS | `DESIGN.md` and integration | Define interfaces, integrate only at current `main` tip, review, run harness stages in sequence, and pin acceptance |

Keep ownership disjoint. Coordinate any required boundary change before editing another
seat's files. Commit only on `main`; never move the shared branch to an old hash. Stage 3
starts from a byte-for-byte copy of the accepted Stage 2 folder, with this file replacing
the copied Stage 2 design.

## Release and requirement contract

The existing release catalogue remains `state.releases[(ecosystem, package)] -> list[str]`
of release texts ordered by the ecosystem version key. This avoids changing Stage 2 planner
and API callers. Add `state.release_requirements[(ecosystem, package, stored_version)]` for
the normalized requirement list attached to the exact release text that was accepted.

The shared read helper is:

```python
state.requirements_for(ecosystem, package, version) -> list[dict]
```

It resolves a semantically equivalent installed version to the stored release text using
`state.stored_release(...)`, then returns a defensive copy of that release's requirements.
An absent entry returns `[]`. Each normalized entry has exactly this shape:

```python
{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}
```

`POST /releases` accepts an optional `requires`; omission normalizes to `[]`. Validate at
most ten entries, exact entry/range fields, package-name grammar, no self-requirement, no
duplicate package name, valid bounds in the release ecosystem, and `introduced < fixed`
when both bounds exist. The target package need not have releases. Persist the normalized
list on the release event and in schema 3 state. The release response always includes
`requires`, preserving the request's version and range texts. Stage 2 imports assign `[]`
to every imported release.

## Dependency graph and exposure `via`

For a deployment, graph vertices are its installed `(ecosystem, package)` pairs. A directed
edge exists from installed package A to installed package B when A's installed release
declares B as a requirement. The edge is based on the declaration and presence of B; range
satisfaction is a separate predicate used by planning. Cycles are allowed and graph walks
must terminate using a visited set.

A vertex is top-level when no other installed vertex has an edge to it. For each open
exposure, traverse from every top-level vertex. If a traversal reaches the exposed vertex,
add that root's package name to `via`. Emit names in `(ecosystem, package)` order and without
duplicates (the public list contains names only, as specified). A top-level exposed vertex
therefore includes itself. If no root reaches the exposure, `via` is `[]`. Compute this for
the version of each package installed in the state being viewed, including historical
views.

`State.exposure_view(exposure, state_view=...)` remains the single serialization path and
adds `via` while preserving the existing exposure fields and text values.

## Dependency-aware plan interface

Keep `planner.plan(state, day, slots)` and the Stage 2 upgrade row shape:

```python
[{"deployment_id": str, "ecosystem": str, "package": str, "version": str}]
```

The planner calls `state.requirements_for(...)` for both installed and candidate releases.
For each deployment, evaluate the proposed final package map after all that deployment's
planned upgrades are applied together. An added set is legal only if every requirement of
each upgraded package is satisfied and every installed package requirement targeting an
upgraded package is satisfied. Unchanged requirements unrelated to an upgraded package do
not independently invalidate the proposal. Use ecosystem version comparison for every
range check. Keep Stage 2 slot accounting: a non-plain `(ecosystem, package, same version)`
group costs one slot across deployments; each plain upgrade costs one.

Follow the Stage 3 starting policy exactly: consider ranked open exposures; add a legal
single upgrade when one fits, then restart the walk. When no such upgrade can be added,
consider the first exposure for which a legal set of upgrades on its deployment closes it;
choose the qualifying set with the fewest upgrades, add it if it fits the remaining slots,
and restart. Stop when no exposure can be closed by a set that fits. Candidate search must
be bounded for the Stage 2 maximum volume and finish inside the one-second request budget.

## Historical state contract

Keep a serializable schema 3 state with enough durable information to reproduce accepted
state at any permitted `as_of`, across journal compaction and restart. Preserve accepted
state-changing events in order, or an equivalent compact history index with the same exact
semantics. Day is monotonic; for an `as_of` day include every accepted state event whose day
is at most that day, including all same-day events in application order. Do not retain only
current deployments/open exposures: scans, deployment changes, advisories, exploit flags,
and exposure opens/closes affect historical results.

Expose a `State.at_day(day)` (or equivalent) read that returns a view without mutating live
state. The view must support `deployment_view`, `summary`, `exposures`, and `exposure_view`.
Keep the current fast path for requests without `as_of`. Any cache/checkpoint strategy must
be bounded and must not compromise the 3 GiB limit or journal durability.

Reset establishes the history baseline at day 0 with its reset fleet. Importing a Stage 2
document establishes a new baseline at that document's `highest_day`; its imported current
state is the state at that boundary, and historical reads before that boundary are invalid.
Later accepted Stage 3 events extend history. Include schema version and history/baseline in
export/import state so restart and Stage 3 round trips keep identical historical reads.
An imported Stage 2 release has no requirements. Preserve idempotency records as their
stored response text so replay after import remains byte-for-byte equivalent.

`as_of` is an optional non-negative decimal day query value bounded by the service's
available baseline and current `highest_day`. For `/exposures`, validate existing `limit`
and `after` parameters before `as_of`, as required. With `as_of`, summary `day` is exactly
that value; counts, risk, overdue, and exploited flags are recomputed for the historical
state/day. Exposure version and `via` reflect that day's installed package map. A deployment
read reflects its historical criticality, windows, latest scan and `last_scan_day`. Current
responses without `as_of` retain their existing contract.

## Stage 2 import compatibility

Continue accepting the Stage 2 export envelope and schema 2 document. Preserve ecosystems,
yanks, freezes, tokens, plans, current deployments, exposures, highest day, and idempotency
response text exactly; add empty requirements to old releases. The Stage 2 document's
highest day is the lower bound for `as_of` after import. Keep Stage 1 import compatibility
already required by Stage 2 unless an explicit Stage 3 contract supersedes it.

## Acceptance evidence

Check Stage 3 against the complete Stage 3 specification plus Stage 1 and Stage 2. Require
the independent suite to cover requirement validation and semantic version ranges in all
ecosystems, cycles and shared dependencies in `via`, dependency-compatible single and set
upgrades, slot accounting, as-of validation/order and historical response fields, Stage 2
import/replay, and inherited restart, concurrency, dashboard, load, and transfer behavior.
Run the harness against this folder, then run its final check in isolated mode. Do not open
the Stage 4 specification or modify `stage-3/` after Stage 4 starts.
