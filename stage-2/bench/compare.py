"""Play world_2 quarters locally and compare our planner with the baseline.

This does not start Docker. The service benchmark is bench/run.py.
Run from stage-2/ with the challenge virtualenv:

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
from world_1 import fix_by, weight  # noqa: E402
from world_2 import make_quarter  # noqa: E402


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
        self.yanked = {}
        self.freezes = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}

    def frozen(self, deployment_id: str, day: int) -> bool:
        return any(start <= day <= until for start, until in self.freezes.get(deployment_id, ()))

    def installable(self, package: tuple[str, str]) -> list[str]:
        ecosystem = package[0]
        gone = {version_key(version, ecosystem) for version in self.yanked.get(package, ())}
        return [
            version for version in self.releases.get(package, ())
            if version_key(version, ecosystem) not in gone
        ]


def slot_cost(upgrades: list) -> int:
    grouped = set()
    plain = 0
    for upgrade in upgrades:
        if upgrade["ecosystem"] == "plain":
            plain += 1
        else:
            grouped.add((
                upgrade["ecosystem"], upgrade["package"],
                version_key(upgrade["version"], upgrade["ecosystem"]),
            ))
    return plain + len(grouped)


def illegal(view: View, day: int, slots: int, upgrades: list) -> str | None:
    if slot_cost(upgrades) > slots:
        return "too many slots"
    seen = set()
    weekday = day % 7
    for upgrade in upgrades:
        deployment_id = upgrade["deployment_id"]
        ecosystem = upgrade["ecosystem"]
        package = upgrade["package"]
        version = upgrade["version"]
        pair = (deployment_id, ecosystem, package)
        if pair in seen:
            return f"duplicate {pair}"
        seen.add(pair)
        deployment = view.deployments.get(deployment_id)
        if deployment is None or weekday not in deployment["windows"]:
            return f"{deployment_id} outside its windows"
        if view.frozen(deployment_id, day):
            return f"{deployment_id} is frozen"
        current = deployment["packages"].get((ecosystem, package))
        if current is None:
            return f"{deployment_id} does not run {package}"
        released = view.installable((ecosystem, package))
        if not any(version_key(version, ecosystem) == version_key(item, ecosystem) for item in released):
            return f"{version} is not installable"
        if version_key(version, ecosystem) <= version_key(current, ecosystem):
            return f"{version} is not newer than {current}"
    if slot_cost(upgrades) >= slots:
        return None
    for item in view.exposures.values():
        ecosystem = item["ecosystem"]
        pair = (item["deployment_id"], ecosystem, item["package"])
        if pair in seen:
            continue
        deployment = view.deployments.get(item["deployment_id"])
        if deployment is None or weekday not in deployment["windows"]:
            continue
        if view.frozen(item["deployment_id"], day):
            continue
        current = deployment["packages"].get((ecosystem, item["package"]))
        if current is None:
            continue
        ranges = view.advisories[item["advisory_id"]]["ranges"]
        for version in view.installable((ecosystem, item["package"])):
            if version_key(version, ecosystem) > version_key(current, ecosystem) \
                    and not affected(version, ranges, ecosystem):
                return (
                    f"day {day}: {slot_cost(upgrades)} of {slots} used while {version} "
                    f"would close {item['advisory_id']}"
                )
    return None


def split_key(key: str) -> tuple[str, str]:
    ecosystem, package = key.split("/", 1)
    return ecosystem, package


def holdings(view: View, packages: dict) -> list[tuple[str, str, str]]:
    found = []
    for key, version in packages.items():
        ecosystem, name = split_key(key)
        for advisory_id in view.advisories_by_package.get((ecosystem, name), ()):
            advisory = view.advisories[advisory_id]
            if affected(version, advisory["ranges"], ecosystem):
                found.append((advisory_id, ecosystem, name))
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
        current = {advisory_id for advisory_id, _ecosystem, _name in holding}
        for advisory_id in [advisory_id for advisory_id in held if advisory_id not in current]:
            del held[advisory_id]
        for advisory_id, ecosystem, name in holding:
            if advisory_id not in held:
                severity = view.advisories[advisory_id]["severity"]
                held[advisory_id] = {
                    "ecosystem": ecosystem, "package": name, "opened_day": day,
                    "fix_by": fix_by(day, severity),
                }

    def publish_exposures() -> None:
        view.exposures = {}
        for deployment_id, held in service_open.items():
            packages = {}
            for key, version in (reported[deployment_id] or {}).items():
                packages[split_key(key)] = version
            view.deployments[deployment_id]["packages"] = packages
            for advisory_id, row in held.items():
                view.exposures[(deployment_id, advisory_id)] = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "ecosystem": row["ecosystem"],
                    "package": row["package"],
                    "opened_day": row["opened_day"],
                    "fix_by": row["fix_by"],
                }

    for day, events in enumerate(quarter["days"]):
        view.highest_day = day
        for release in events["releases"]:
            ecosystem = release.get("ecosystem", "plain")
            package = (ecosystem, release["package"])
            version = release["version"]
            released = view.releases.setdefault(package, [])
            if not any(
                version_key(version, ecosystem) == version_key(item, ecosystem) for item in released
            ):
                released.append(version)
        for package, versions in view.releases.items():
            versions.sort(key=lambda version: version_key(version, package[0]))
        for row in events["advisories"]:
            advisory_id = row["advisory_id"]
            ecosystem = row.get("ecosystem", "plain")
            name = row["package"]
            view.advisories[advisory_id] = {
                "advisory_id": advisory_id, "ecosystem": ecosystem, "package": name,
                "ranges": row["ranges"], "severity": row["severity"],
                "likelihood": row["likelihood"], "published_day": row["day"],
                "exploited_day": None,
            }
            view.advisories_by_package.setdefault((ecosystem, name), []).append(advisory_id)
            named = f"{ecosystem}/{name}"
            for deployment_id, packages in reported.items():
                if packages and named in packages:
                    sync_exposures(deployment_id, day)
        for advisory_id in events["exploited"]:
            view.advisories[advisory_id]["exploited_day"] = day
        for yank in events.get("yanks") or []:
            package = (yank.get("ecosystem", "plain"), yank["package"])
            view.yanked.setdefault(package, []).append(yank["version"])
        for freeze in events.get("freezes") or []:
            view.freezes.setdefault(freeze["deployment_id"], []).append(
                (freeze["from"], freeze["until"]),
            )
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
            truth[upgrade["deployment_id"]][f"{upgrade['ecosystem']}/{upgrade['package']}"] = (
                upgrade["version"]
            )
        held = []
        for deployment_id, running in truth.items():
            for advisory_id, _ecosystem, _name in holdings(view, running):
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
        print(
            f"{seed:6d} {ours:12d} {base:12d} {score:8.1f} {max(slow_ours, slow_base):8.3f}",
            flush=True,
        )
    print(f"mean score {sum(scored) / len(scored):.1f}")


if __name__ == "__main__":
    main()
