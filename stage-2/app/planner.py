"""Daily upgrade planner.

`baseline_plan` is the stage 2 starting policy. `plan` is ours unless
`PLANNER=baseline`, which the loss benchmark uses.

Slots: each plain upgrade takes one. Upgrades of one wren, heron, or crane
package to the same version take one together. Frozen deployments and yanked
releases are never targets.
"""
from __future__ import annotations

import bisect
import math
import os

from app.versions import key as version_key

HORIZON = 21
TAIL = 0.35
GROUPED = ("wren", "heron", "crane")


def plan(state, day: int, slots: int) -> list[dict]:
    """Upgrades for `day`. `PLANNER=baseline` selects the starting policy."""
    if os.environ.get("PLANNER") == "baseline":
        return baseline_plan(state, day, slots)
    return _our_plan(state, day, slots)


def baseline_plan(state, day: int, slots: int) -> list[dict]:
    """Stage 2 starting policy: heaviest exposure today, then the oldest release that
    closes it without taking more than `slots` slots. The walk continues to the end,
    so a later exposure can join a version an earlier one already spent a slot on.
    """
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
        if state.frozen(deployment_id, day):
            continue
        ecosystem, package = _package_of(exposure)
        current = deployment["packages"].get((ecosystem, package))
        if current is None:
            continue
        advisory = state.advisories.get(exposure["advisory_id"])
        if advisory is None:
            continue
        table = _cached_table(tables, state, ecosystem, package)
        if table is None:
            continue
        closers = _closers(table, version_key(current, ecosystem), exposure["advisory_id"])
        if not closers:
            continue
        weight = _today_weight(
            deployment["criticality"], advisory["severity"],
            advisory.get("exploited_day"), exposure["fix_by"], day,
        )
        ranked.append((
            -weight, deployment_id, exposure["advisory_id"], ecosystem, package, closers,
        ))
    ranked.sort()
    upgrades = []
    seen = set()
    used = set()
    taken = 0
    for _weight, deployment_id, _advisory_id, ecosystem, package, closers in ranked:
        pair = (deployment_id, ecosystem, package)
        if pair in seen:
            continue
        chosen = _oldest_that_fits(
            ecosystem, package, closers, deployment_id, used, taken, slots,
        )
        if chosen is None:
            continue
        group, taken, version = chosen
        used.add(group)
        seen.add(pair)
        upgrades.append(_upgrade(deployment_id, ecosystem, package, version))
    return upgrades


def _oldest_that_fits(ecosystem, package, closers, deployment_id, used, taken, slots):
    """Oldest closer whose group still fits: (group key, slots taken, version)."""
    for version in closers:
        group = _group_key(ecosystem, package, version, deployment_id)
        if group in used or taken < slots:
            new_taken = taken if group in used else taken + 1
            return group, new_taken, version
    return None


def _our_plan(state, day: int, slots: int) -> list[dict]:
    """Spend each slot on the version group that removes the most upcoming loss.

    A plain upgrade is its own group. A wren, heron, or crane group is every
    eligible deployment that can move that package to one shared version.
    Negative closers still fill leftover slots.
    """
    if slots <= 0:
        return []
    weekday = day % 7
    open_by_pair = {}
    for exposure in state.exposures.values():
        ecosystem, package = _package_of(exposure)
        open_by_pair.setdefault(
            (exposure["deployment_id"], ecosystem, package), {},
        )[exposure["advisory_id"]] = exposure["fix_by"]

    tables = {}
    series = {}
    costs = {}
    chosen = {}
    grouped = {}
    solos = []
    for deployment_id, deployment in state.deployments.items():
        if weekday not in deployment["windows"] or state.frozen(deployment_id, day):
            continue
        gap = _gap(deployment["windows"], weekday)
        criticality = deployment["criticality"]
        for (ecosystem, package), current in deployment["packages"].items():
            open_fix = open_by_pair.get((deployment_id, ecosystem, package))
            if not open_fix:
                continue
            table = _cached_table(tables, state, ecosystem, package)
            if table is None:
                continue
            signature = (
                ecosystem, package, current, criticality, gap,
                tuple(sorted(open_fix.items())),
            )
            profile = chosen.get(signature)
            if profile is None and signature not in chosen:
                profile = _eligible(
                    table, current, ecosystem, open_fix, criticality, gap, day, series, costs,
                )
                chosen[signature] = profile
            if not profile:
                continue
            if ecosystem == "plain":
                index = min(profile, key=lambda item: (-profile[item], item))
                solos.append({
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": table["versions"][index],
                    "value": profile[index],
                    "members": [deployment_id],
                })
            else:
                grouped.setdefault((ecosystem, package), []).append({
                    "deployment_id": deployment_id,
                    "values": profile,
                    "versions": table["versions"],
                })

    groups = list(solos)
    for (ecosystem, package), records in grouped.items():
        for group in _partition(records):
            group["ecosystem"] = ecosystem
            group["package"] = package
            groups.append(group)
    groups.sort(key=lambda item: (
        -item["value"], item["ecosystem"], item["package"], item["version"],
    ))
    upgrades = []
    for group in groups[:slots]:
        for deployment_id in group["members"]:
            upgrades.append(_upgrade(
                deployment_id, group["ecosystem"], group["package"], group["version"],
            ))
    upgrades.sort(key=lambda item: (
        item["deployment_id"], item["ecosystem"], item["package"],
    ))
    return upgrades


def _partition(records: list) -> list[dict]:
    """Split records into version groups. Each round takes the version whose
    remaining deployments remove the most loss together, then drops those
    deployments so the next version covers whoever is left.
    """
    totals = {}
    counts = {}
    for record in records:
        for index, value in record["values"].items():
            totals[index] = totals.get(index, 0.0) + value
            counts[index] = counts.get(index, 0) + 1
    left = {id(record): record for record in records}
    groups = []
    while left:
        best_index = None
        best_key = None
        for index, count in counts.items():
            if count <= 0:
                continue
            key = (-totals[index], index)
            if best_key is None or key < best_key:
                best_key = key
                best_index = index
        if best_index is None:
            break
        members = []
        for record in list(left.values()):
            if best_index not in record["values"]:
                continue
            members.append(record["deployment_id"])
            for index, value in record["values"].items():
                totals[index] -= value
                counts[index] -= 1
            del left[id(record)]
        if not members:
            counts[best_index] = 0
            continue
        version = records[0]["versions"][best_index]
        groups.append({
            "version": version,
            "value": sum(
                record["values"][best_index]
                for record in records
                if record["deployment_id"] in members and best_index in record["values"]
            ),
            "members": members,
        })
    return groups


def _package_of(exposure: dict) -> tuple[str, str]:
    return exposure.get("ecosystem") or "plain", exposure["package"]


def _group_key(ecosystem: str, package: str, version: str, deployment_id: str):
    if ecosystem == "plain":
        return ("plain", deployment_id, package)
    return (ecosystem, package, version_key(version, ecosystem))


def _upgrade(deployment_id: str, ecosystem: str, package: str, version: str) -> dict:
    return {
        "deployment_id": deployment_id,
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
    }


def _cached_table(tables: dict, state, ecosystem: str, package: str):
    key = (ecosystem, package)
    if key not in tables:
        tables[key] = _table(state, ecosystem, package)
    return tables[key]


def _table(state, ecosystem: str, package: str):
    releases = list(state.installable((ecosystem, package)) or [])
    if not releases:
        return None
    unique = {}
    for version in releases:
        identity = version_key(version, ecosystem)
        if identity not in unique:
            unique[identity] = version
    paired = sorted(unique.items())
    keys = [item[0] for item in paired]
    versions = [item[1] for item in paired]
    advisory_ids = list(state.advisories_by_package.get((ecosystem, package)) or [])
    advisories = []
    spans = []
    known = set()
    for advisory_id in advisory_ids:
        advisory = state.advisories.get(advisory_id)
        if advisory is None or advisory_id in known:
            continue
        known.add(advisory_id)
        advisories.append(advisory)
        spans.append(_merge(_spans(keys, advisory.get("ranges") or [], ecosystem)))
    by_id = {advisory["advisory_id"]: index for index, advisory in enumerate(advisories)}
    return {
        "keys": keys,
        "versions": versions,
        "advisories": advisories,
        "spans": spans,
        "index": by_id,
    }


def _spans(keys: list, ranges: list, ecosystem: str) -> list[tuple[int, int]]:
    total = len(keys)
    found = []
    for item in ranges:
        introduced = item.get("introduced")
        fixed = item.get("fixed")
        start = 0 if introduced is None else bisect.bisect_left(
            keys, version_key(introduced, ecosystem),
        )
        stop = total if fixed is None else bisect.bisect_left(
            keys, version_key(fixed, ecosystem),
        )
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


def _covered(spans: list[tuple[int, int]], position: int) -> bool:
    for start, stop in spans:
        if start > position:
            return False
        if position < stop:
            return True
    return False


def _closers(table: dict, current, advisory_id: str) -> list[str]:
    index = table["index"].get(advisory_id)
    if index is None:
        return []
    spans = table["spans"][index]
    found = []
    for position, identity in enumerate(table["keys"]):
        if identity <= current or _covered(spans, position):
            continue
        found.append(table["versions"][position])
    return found


def _eligible(table, current, ecosystem, open_fix, criticality, gap, day, series, costs):
    keys = table["keys"]
    start = bisect.bisect_right(keys, version_key(current, ecosystem))
    count_versions = len(keys)
    if start >= count_versions:
        return {}
    open_ids = [advisory_id for advisory_id in open_fix if advisory_id in table["index"]]
    if not open_ids:
        return {}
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
    profile = {}
    for position in range(total):
        running_weight += weight[position]
        running_count += covered[position]
        if position < start or running_count >= open_count:
            continue
        profile[position] = current_cost - running_weight
    return profile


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
