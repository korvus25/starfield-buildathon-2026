"""Daily upgrade planner.

`baseline_plan` is the spec §14 starting policy. `plan` is ours unless
`PLANNER=baseline`, which the loss benchmark uses.
"""
from __future__ import annotations

import bisect
import math
import os

from app.versions import key as version_key

HORIZON = 21
TAIL = 0.35


def plan(state, day: int, slots: int) -> list[dict]:
    """Upgrades for `day`. `PLANNER=baseline` selects the starting policy."""
    if os.environ.get("PLANNER") == "baseline":
        return baseline_plan(state, day, slots)
    return _our_plan(state, day, slots)


def baseline_plan(state, day: int, slots: int) -> list[dict]:
    """Spec §14: highest today's weight, then the oldest release that clears that advisory."""
    if slots <= 0:
        return []
    weekday = day % 7
    tables = {}
    ranked = []
    for exposure in state.exposures.values():
        deployment_id = exposure["deployment_id"]
        deployment = state.deployments.get(deployment_id)
        if deployment is None or weekday not in deployment["windows"]:
            continue
        package = exposure["package"]
        current = deployment["packages"].get(package)
        if current is None:
            continue
        advisory = state.advisories.get(exposure["advisory_id"])
        if advisory is None:
            continue
        table = tables.get(package)
        if table is None:
            table = _table(state, package)
            tables[package] = table
        if table is None:
            continue
        target = _oldest_outside(table, version_key(current), advisory["advisory_id"])
        if target is None:
            continue
        weight = _today_weight(
            deployment["criticality"], advisory["severity"],
            advisory.get("exploited_day"), exposure["fix_by"], day,
        )
        ranked.append((
            -weight, deployment_id, exposure["advisory_id"], package, target,
        ))
    ranked.sort()
    upgrades = []
    seen = set()
    for _weight, deployment_id, _advisory_id, package, target in ranked:
        if len(upgrades) >= slots:
            break
        pair = (deployment_id, package)
        if pair in seen:
            continue
        seen.add(pair)
        upgrades.append({
            "deployment_id": deployment_id, "package": package, "version": target,
        })
    return upgrades


def _our_plan(state, day: int, slots: int) -> list[dict]:
    """Pick, per deployment and package, the release that leaves the least upcoming loss.

    Rank pairs by loss avoided through the next window, with a discount after that
    so a severe exposure on a daily window is not ignored. Negative scores still
    fill leftover slots when a legal upgrade would close an exposure.
    """
    if slots <= 0:
        return []
    weekday = day % 7
    open_by_pair = {}
    for exposure in state.exposures.values():
        open_by_pair.setdefault(
            (exposure["deployment_id"], exposure["package"]), {},
        )[exposure["advisory_id"]] = exposure["fix_by"]

    tables = {}
    series = {}
    costs = {}
    chosen = {}
    candidates = []
    for deployment_id, deployment in state.deployments.items():
        if weekday not in deployment["windows"]:
            continue
        gap = _gap(deployment["windows"], weekday)
        criticality = deployment["criticality"]
        for package, current in deployment["packages"].items():
            open_fix = open_by_pair.get((deployment_id, package))
            if not open_fix:
                continue
            table = tables.get(package)
            if table is None:
                table = _table(state, package)
                tables[package] = table
            if table is None:
                continue
            signature = (
                package, current, criticality, gap, tuple(sorted(open_fix.items())),
            )
            hit = chosen.get(signature)
            if hit is None and signature not in chosen:
                hit = _best_version(
                    table, current, open_fix, criticality, gap, day, series, costs,
                )
                chosen[signature] = hit
            if not hit:
                continue
            version, value = hit
            candidates.append((value, deployment_id, package, version))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
    return [
        {"deployment_id": deployment_id, "package": package, "version": version}
        for _value, deployment_id, package, version in candidates[:slots]
    ]


def _table(state, package: str):
    releases = state.releases.get(package) or []
    if not releases:
        return None
    paired = sorted((version_key(version), version) for version in releases)
    keys = [item[0] for item in paired]
    versions = [item[1] for item in paired]
    advisory_ids = list(state.advisories_by_package.get(package) or [])
    advisories = []
    spans = []
    known = set()
    for advisory_id in advisory_ids:
        advisory = state.advisories.get(advisory_id)
        if advisory is None or advisory_id in known:
            continue
        known.add(advisory_id)
        advisories.append(advisory)
        spans.append(_merge(_spans(keys, advisory.get("ranges") or [])))
    by_id = {advisory["advisory_id"]: index for index, advisory in enumerate(advisories)}
    return {
        "keys": keys,
        "versions": versions,
        "advisories": advisories,
        "spans": spans,
        "index": by_id,
    }


def _spans(keys: list, ranges: list) -> list[tuple[int, int]]:
    total = len(keys)
    found = []
    for item in ranges:
        introduced = item.get("introduced")
        fixed = item.get("fixed")
        start = 0 if introduced is None else bisect.bisect_left(keys, version_key(introduced))
        stop = total if fixed is None else bisect.bisect_left(keys, version_key(fixed))
        if start < stop:
            found.append((start, stop))
    return found


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    spans = sorted(spans)
    start, stop = spans[0]
    merged = []
    for left, right in spans[1:]:
        if left <= stop:
            if right > stop:
                stop = right
        else:
            merged.append((start, stop))
            start, stop = left, right
    merged.append((start, stop))
    return merged


def _oldest_outside(table: dict, current, advisory_id: str):
    index = table["index"].get(advisory_id)
    if index is None:
        return None
    position = bisect.bisect_right(table["keys"], current)
    limit = len(table["keys"])
    for start, stop in table["spans"][index]:
        if stop <= position:
            continue
        if start > position:
            return table["versions"][position]
        position = stop
        if position >= limit:
            return None
    if position >= limit:
        return None
    return table["versions"][position]


def _best_version(table, current, open_fix, criticality, gap, day, series, costs):
    keys = table["keys"]
    start = bisect.bisect_right(keys, version_key(current))
    count_versions = len(keys)
    if start >= count_versions:
        return None
    open_ids = [advisory_id for advisory_id in open_fix if advisory_id in table["index"]]
    if not open_ids:
        return None
    total = count_versions
    weight = [0.0] * (total + 1)
    covered = [0] * (total + 1)
    current_cost = 0.0
    for advisory_id in open_ids:
        index = table["index"][advisory_id]
        cost = _cached_cost(
            table["advisories"][index], open_fix[advisory_id], criticality, gap, day,
            series, costs,
        )
        current_cost += cost
        _paint(weight, table["spans"][index], cost)
        _paint(covered, table["spans"][index], 1)
    for index, advisory in enumerate(table["advisories"]):
        advisory_id = advisory["advisory_id"]
        if advisory_id in open_fix:
            continue
        opened = day + _fix_days(advisory["severity"])
        cost = _cached_cost(advisory, opened, criticality, gap, day, series, costs)
        if cost:
            _paint(weight, table["spans"][index], cost)
    running_weight = 0.0
    running_count = 0
    open_count = len(open_ids)
    best_index = None
    best_weight = None
    for position in range(total):
        running_weight += weight[position]
        running_count += covered[position]
        if position < start or running_count >= open_count:
            continue
        if best_weight is None or running_weight < best_weight:
            best_weight = running_weight
            best_index = position
    if best_index is None:
        return None
    return table["versions"][best_index], current_cost - best_weight


def _paint(diff: list, spans: list, amount) -> None:
    for start, stop in spans:
        diff[start] += amount
        diff[stop] -= amount


def _cached_cost(advisory, fix_by, criticality, gap, day, series, costs) -> float:
    advisory_id = advisory["advisory_id"]
    cache_key = (advisory_id, fix_by, criticality, gap)
    cached = costs.get(cache_key)
    if cached is not None:
        return cached
    factors = series.get(advisory_id)
    if factors is None:
        factors = _exploit_series(advisory, day)
        series[advisory_id] = factors
    severity = advisory["severity"]
    total = 0.0
    for offset, factor in enumerate(factors):
        overdue = 5 if day + offset > fix_by else 1
        daily = criticality * severity * factor * overdue
        total += daily if offset < gap else daily * TAIL
    costs[cache_key] = total
    return total


def _exploit_series(advisory, day: int) -> list[float]:
    exploited = advisory.get("exploited_day")
    if exploited is not None:
        return [10.0 if exploited <= day + offset else 1.0 for offset in range(HORIZON)]
    likelihood = advisory.get("likelihood") or 0
    if likelihood <= 0:
        return [1.0] * HORIZON
    published = advisory.get("published_day") or 0
    chance = likelihood / 1000.0

    def cdf(moment: int) -> float:
        age = moment - published
        if age <= 0:
            return 0.0
        # exp(-age/10) is already 0 here, and a larger age overflows float.
        if age >= 8000:
            return 1.0
        return 1.0 - math.exp(-age / 10.0)

    survived = 1.0 - chance * cdf(day)
    if survived <= 1e-12:
        return [1.0] * HORIZON
    series = []
    for offset in range(HORIZON):
        moment = day + offset
        probability = chance * max(0.0, cdf(moment) - cdf(day)) / survived
        if probability > 1.0:
            probability = 1.0
        series.append(1.0 + 9.0 * probability)
    return series


def _today_weight(criticality, severity, exploited_day, fix_by, day) -> int:
    exploited = 10 if exploited_day is not None and exploited_day <= day else 1
    overdue = 5 if day > fix_by else 1
    return criticality * severity * exploited * overdue


def _fix_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _gap(windows, weekday: int) -> int:
    owned = windows if isinstance(windows, set) else set(windows)
    for ahead in range(1, 8):
        if (weekday + ahead) % 7 in owned:
            return ahead
    return 7
