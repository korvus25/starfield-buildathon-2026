"""Play world_1 quarters locally and compare our planner with the baseline.

This does not start Docker. The service benchmark is bench/run.py.
Run from stage-1/ with the challenge virtualenv, which has httpx:

    ../../../starfield-buildathon-2026/.venv/bin/python bench/compare.py
"""
from __future__ import annotations

import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHALLENGE = os.path.abspath(os.path.join(
    ROOT, "..", "..", "..", "starfield-buildathon-2026", "challenges", "exposure", "test",
))
sys.path.insert(0, ROOT)
sys.path.insert(0, CHALLENGE)

from app.planner import baseline_plan, plan  # noqa: E402
from app.versions import affected, key as version_key  # noqa: E402
from world_1 import fix_by, inside, make_quarter, weight  # noqa: E402


def quarter_score(loss: int, start_loss: int) -> float:
    if start_loss <= 0:
        return 0.0
    return round(100 * min(1.0, max(0.0, (start_loss - loss) / start_loss)), 1)


class View:
    """The state object the planner reads. Packages are the last scan, not the plan."""

    def __init__(self):
        self.highest_day = 0
        self.deployments = {}
        self.releases = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}


def illegal(view: View, day: int, slots: int, upgrades: list) -> str | None:
    if len(upgrades) > slots:
        return "too many upgrades"
    seen = set()
    weekday = day % 7
    for upgrade in upgrades:
        deployment_id = upgrade["deployment_id"]
        package = upgrade["package"]
        version = upgrade["version"]
        pair = (deployment_id, package)
        if pair in seen:
            return f"duplicate {pair}"
        seen.add(pair)
        deployment = view.deployments.get(deployment_id)
        if deployment is None or weekday not in deployment["windows"]:
            return f"{deployment_id} outside its windows"
        current = (deployment["packages"] or {}).get(package)
        if current is None:
            return f"{deployment_id} does not run {package}"
        if version not in (view.releases.get(package) or []):
            return f"{version} is not a release"
        if version_key(version) <= version_key(current):
            return f"{version} is not newer than {current}"
    if len(upgrades) >= slots:
        return None
    for item in view.exposures.values():
        pair = (item["deployment_id"], item["package"])
        if pair in seen:
            continue
        deployment = view.deployments.get(item["deployment_id"])
        if deployment is None or weekday not in deployment["windows"]:
            continue
        current = (deployment["packages"] or {}).get(item["package"])
        if current is None:
            continue
        ranges = view.advisories[item["advisory_id"]]["ranges"]
        for version in view.releases.get(item["package"]) or []:
            if version_key(version) > version_key(current) and not affected(version, ranges):
                return (
                    f"day {day}: {len(upgrades)} of {slots} used while {version} "
                    f"would close {item['advisory_id']}"
                )
    return None


def holdings(view: View, packages: dict) -> list[tuple[str, str]]:
    found = []
    for package, version in packages.items():
        for advisory_id in view.advisories_by_package.get(package, ()):
            advisory = view.advisories[advisory_id]
            if inside(version, advisory["ranges"]):
                found.append((advisory_id, package))
    return found


def play(quarter: dict, choose) -> tuple[int, float]:
    view = View()
    reset = quarter["reset"]
    for row in reset["deployments"]:
        view.deployments[row["deployment_id"]] = {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": row["criticality"],
            "windows": list(row["windows"]),
            "packages": {},
            "last_scan_day": None,
        }
    truth = {dep: dict(quarter["initial"].get(dep, {})) for dep in view.deployments}
    reported = {dep: None for dep in view.deployments}
    service_open = {dep: {} for dep in view.deployments}
    began = {}
    loss = 0
    slowest = 0.0

    def sync_exposures(deployment_id: str, day: int) -> None:
        holding = holdings(view, reported[deployment_id] or {})
        held = service_open[deployment_id]
        current = {advisory_id for advisory_id, _package in holding}
        for advisory_id in [advisory_id for advisory_id in held if advisory_id not in current]:
            del held[advisory_id]
        for advisory_id, package in holding:
            if advisory_id not in held:
                severity = view.advisories[advisory_id]["severity"]
                held[advisory_id] = {
                    "package": package, "opened_day": day,
                    "fix_by": fix_by(day, severity),
                }

    def publish_exposures() -> None:
        view.exposures = {}
        for deployment_id, held in service_open.items():
            for advisory_id, row in held.items():
                view.exposures[(deployment_id, advisory_id)] = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "package": row["package"],
                    "opened_day": row["opened_day"],
                    "fix_by": row["fix_by"],
                }
            view.deployments[deployment_id]["packages"] = dict(reported[deployment_id] or {})

    for day, events in enumerate(quarter["days"]):
        view.highest_day = day
        for release in events["releases"]:
            package = release["package"]
            version = release["version"]
            released = view.releases.setdefault(package, [])
            if version not in released:
                released.append(version)
        for package in view.releases:
            view.releases[package].sort(key=version_key)
        for row in events["advisories"]:
            advisory_id = row["advisory_id"]
            package = row["package"]
            view.advisories[advisory_id] = {
                "advisory_id": advisory_id, "package": package, "ranges": row["ranges"],
                "severity": row["severity"], "likelihood": row["likelihood"],
                "published_day": row["day"], "exploited_day": None,
            }
            view.advisories_by_package.setdefault(package, []).append(advisory_id)
            for deployment_id, packages in reported.items():
                if packages and package in packages:
                    sync_exposures(deployment_id, day)
        for advisory_id in events["exploited"]:
            view.advisories[advisory_id]["exploited_day"] = day
        for change in events.get("changes") or []:
            deployment = view.deployments[change["deployment_id"]]
            if "criticality" in change:
                deployment["criticality"] = change["criticality"]
            if "windows" in change:
                deployment["windows"] = list(change["windows"])
        for change in events.get("deploys") or []:
            running = truth[change["deployment_id"]]
            for package, version in change["packages"].items():
                if version is None:
                    running.pop(package, None)
                else:
                    running[package] = version
        for deployment_id, running in truth.items():
            if running != reported[deployment_id]:
                reported[deployment_id] = dict(running)
                view.deployments[deployment_id]["last_scan_day"] = day
                sync_exposures(deployment_id, day)
        publish_exposures()
        started = time.monotonic()
        upgrades = choose(view, day, events["slots"])
        slowest = max(slowest, time.monotonic() - started)
        issue = illegal(view, day, events["slots"], upgrades)
        if issue:
            raise RuntimeError(issue)
        for upgrade in upgrades:
            truth[upgrade["deployment_id"]][upgrade["package"]] = upgrade["version"]
        held = []
        for deployment_id, running in truth.items():
            for advisory_id, _package in holdings(view, running):
                held.append((deployment_id, advisory_id))
        began = {pair: began.get(pair, day) for pair in held}
        for deployment_id, advisory_id in held:
            advisory = view.advisories[advisory_id]
            due = fix_by(began[(deployment_id, advisory_id)], advisory["severity"])
            loss += weight(
                view.deployments[deployment_id]["criticality"], advisory["severity"],
                advisory["exploited_day"], day, due,
            )
    return loss, slowest


def main() -> None:
    seeds = [int(item) for item in sys.argv[1:]] or [1, 2, 3, 4, 5]
    print(f"{'seed':>6} {'ours':>12} {'baseline':>12} {'score':>8} {'slow':>8}")
    scored = []
    for seed in seeds:
        quarter = make_quarter(seed)
        ours, slow_ours = play(quarter, plan)
        base, slow_base = play(quarter, baseline_plan)
        score = quarter_score(ours, base)
        scored.append(score)
        print(f"{seed:6d} {ours:12d} {base:12d} {score:8.1f} {max(slow_ours, slow_base):8.3f}")
    print(f"mean score {sum(scored) / len(scored):.1f}")


if __name__ == "__main__":
    main()
