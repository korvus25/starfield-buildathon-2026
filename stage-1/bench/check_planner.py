"""Rule, policy, and volume checks for the planner. Run from stage-1/."""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.planner import baseline_plan, plan  # noqa: E402
from app.versions import affected, key as version_key  # noqa: E402


class State:
    def __init__(self):
        self.highest_day = 0
        self.deployments = {}
        self.releases = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}


def fail(message: str) -> None:
    raise SystemExit(message)


def exposure(deployment, advisory, package, opened, fix_by):
    return {
        "deployment_id": deployment, "advisory_id": advisory, "package": package,
        "opened_day": opened, "fix_by": fix_by,
    }


def advisory(advisory_id, package, ranges, severity, likelihood=100, published=0, exploited=None):
    return {
        "advisory_id": advisory_id, "package": package, "ranges": ranges,
        "severity": severity, "likelihood": likelihood,
        "published_day": published, "exploited_day": exploited,
    }


def problem(state, day, slots, upgrades) -> str | None:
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
        deployment = state.deployments.get(deployment_id)
        if deployment is None or weekday not in deployment["windows"]:
            return f"{deployment_id} is outside its windows"
        current = deployment["packages"].get(package)
        if current is None:
            return f"{deployment_id} does not run {package}"
        if version not in (state.releases.get(package) or []):
            return f"{version} is not released"
        if version_key(version) <= version_key(current):
            return f"{version} is not newer than {current}"
    if len(upgrades) >= slots:
        return None
    for item in state.exposures.values():
        deployment_id = item["deployment_id"]
        package = item["package"]
        if (deployment_id, package) in seen:
            continue
        deployment = state.deployments.get(deployment_id)
        if deployment is None or weekday not in deployment["windows"]:
            continue
        current = deployment["packages"].get(package)
        if current is None:
            continue
        ranges = state.advisories[item["advisory_id"]]["ranges"]
        for version in state.releases.get(package) or []:
            if version_key(version) > version_key(current) and not affected(version, ranges):
                return f"slot left unused while {version} would close {item['advisory_id']}"
    return None


def check_version_choice() -> None:
    state = State()
    state.deployments["d1"] = {
        "deployment_id": "d1", "team_id": "t1", "criticality": 4,
        "windows": [0], "packages": {"libz": "1.0.0"}, "last_scan_day": 0,
    }
    state.deployments["d2"] = {
        "deployment_id": "d2", "team_id": "t1", "criticality": 5,
        "windows": [1], "packages": {"libz": "1.0.0"}, "last_scan_day": 0,
    }
    state.releases["libz"] = ["1.0.0", "1.2.0", "1.3.0"]
    state.advisories["A1"] = advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80)
    state.advisories["A2"] = advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.3.0"}], 50)
    state.advisories_by_package["libz"] = ["A1", "A2"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "libz", 0, 30)
    state.exposures[("d1", "A2")] = exposure("d1", "A2", "libz", 0, 90)
    state.exposures[("d2", "A1")] = exposure("d2", "A1", "libz", 0, 30)
    ours = plan(state, 0, 4)
    base = baseline_plan(state, 0, 4)
    if ours != [{"deployment_id": "d1", "package": "libz", "version": "1.3.0"}]:
        fail(f"our plan should clear both advisories at once: {ours}")
    if base != [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]:
        fail(f"baseline should take the oldest fix of the heavier advisory: {base}")
    if problem(state, 0, 4, ours) or problem(state, 0, 4, base):
        fail("the hand example broke a plan rule")
    os.environ["PLANNER"] = "baseline"
    try:
        selected = plan(state, 0, 4)
    finally:
        os.environ.pop("PLANNER", None)
    if selected != base:
        fail("PLANNER=baseline did not select the starting policy")


def check_does_not_open_a_worse_advisory() -> None:
    state = State()
    state.deployments["d1"] = {
        "deployment_id": "d1", "team_id": "t1", "criticality": 3,
        "windows": [0], "packages": {"libz": "1.0.0"}, "last_scan_day": 0,
    }
    state.releases["libz"] = ["1.0.0", "1.2.0", "1.5.0"]
    state.advisories["A1"] = advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 10)
    state.advisories["A2"] = advisory("A2", "libz", [{"introduced": "1.2.0", "fixed": "1.4.0"}], 100)
    state.advisories_by_package["libz"] = ["A1", "A2"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "libz", 0, 180)
    upgrades = plan(state, 0, 1)
    if upgrades != [{"deployment_id": "d1", "package": "libz", "version": "1.5.0"}]:
        fail(f"planner stepped into a severe advisory: {upgrades}")


def check_rule_four_fills_a_harmful_upgrade() -> None:
    state = State()
    state.deployments["good"] = {
        "deployment_id": "good", "team_id": "t1", "criticality": 5,
        "windows": [0], "packages": {"liba": "1.0.0"}, "last_scan_day": 0,
    }
    state.deployments["bad"] = {
        "deployment_id": "bad", "team_id": "t1", "criticality": 1,
        "windows": [0], "packages": {"libb": "1.0.0"}, "last_scan_day": 0,
    }
    state.releases["liba"] = ["1.0.0", "2.0.0"]
    state.releases["libb"] = ["1.0.0", "1.1.0"]
    state.advisories["GA"] = advisory("GA", "liba", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90)
    state.advisories["BA"] = advisory("BA", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 5)
    state.advisories["BB"] = advisory("BB", "libb", [{"introduced": "1.1.0", "fixed": "9.0.0"}], 100)
    state.advisories_by_package = {"liba": ["GA"], "libb": ["BA", "BB"]}
    state.exposures[("good", "GA")] = exposure("good", "GA", "liba", 0, 7)
    state.exposures[("bad", "BA")] = exposure("bad", "BA", "libb", 0, 180)
    one = plan(state, 0, 1)
    two = plan(state, 0, 2)
    if [item["deployment_id"] for item in one] != ["good"]:
        fail(f"the harmful upgrade outranked the clean one: {one}")
    if sorted(item["deployment_id"] for item in two) != ["bad", "good"]:
        fail(f"rule 4 did not fill the leftover slot: {two}")
    if problem(state, 0, 2, two):
        fail(problem(state, 0, 2, two))


def check_huge_day() -> None:
    state = State()
    state.deployments["d1"] = {
        "deployment_id": "d1", "team_id": "t1", "criticality": 4,
        "windows": [1], "packages": {"pkg": "1.0.0"}, "last_scan_day": 0,
    }
    state.releases["pkg"] = ["1.0.0", "2.0.0"]
    state.advisories["A1"] = advisory(
        "A1", "pkg", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80,
        likelihood=100, published=0,
    )
    state.advisories_by_package["pkg"] = ["A1"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "pkg", 0, 30)
    expected = [{"deployment_id": "d1", "package": "pkg", "version": "2.0.0"}]
    if plan(state, 1, 1) != expected:
        fail(f"day 1 did not take the only upgrade: {plan(state, 1, 1)}")
    number = 10**400
    day = number + (1 - number) % 7
    try:
        upgrades = plan(state, day, 1)
    except OverflowError as exc:
        fail(f"a large valid day overflowed: {exc}")
    if upgrades != expected:
        fail(f"a large day on the same weekday dropped the upgrade: {upgrades}")
    if problem(state, day, 1, upgrades):
        fail(problem(state, day, 1, upgrades))


def check_volume() -> None:
    state = State()
    versions = [f"1.{index}.0" for index in range(2901)]
    fixed = versions[-1]
    state.releases["widget"] = versions
    packages = [f"pkg-{index:02d}" for index in range(29)]
    for package in packages:
        state.releases[package] = ["1.0.0"]
    running = {"widget": "1.0.0", **{package: "1.0.0" for package in packages}}
    for index in range(300):
        deployment_id = f"d-{index:03d}"
        state.deployments[deployment_id] = {
            "deployment_id": deployment_id, "team_id": "t1", "criticality": 5,
            "windows": [0], "packages": dict(running), "last_scan_day": 0,
        }
    ids = []
    for index in range(600):
        advisory_id = f"A-{index:03d}"
        ids.append(advisory_id)
        state.advisories[advisory_id] = advisory(
            advisory_id, "widget",
            [
                {"introduced": None, "fixed": versions[index + 1]},
                {"introduced": "1.0.0", "fixed": fixed},
            ],
            90, likelihood=133,
        )
        for deployment in range(300):
            deployment_id = f"d-{deployment:03d}"
            state.exposures[(deployment_id, advisory_id)] = exposure(
                deployment_id, advisory_id, "widget", 0, 7,
            )
    state.advisories_by_package["widget"] = ids
    started = time.monotonic()
    upgrades = plan(state, 0, 1000)
    elapsed = time.monotonic() - started
    print(f"volume plan: {elapsed:.3f}s, {len(upgrades)} upgrades")
    if elapsed >= 1:
        fail(f"plan took {elapsed:.3f}s at the stage volume")
    wanted = {(f"d-{index:03d}", "widget", fixed) for index in range(300)}
    got = {(item["deployment_id"], item["package"], item["version"]) for item in upgrades}
    if got != wanted:
        fail(f"volume plan was {len(got)} upgrades, expected the newest widget release")
    if problem(state, 0, 1000, upgrades):
        fail(problem(state, 0, 1000, upgrades))


def main() -> None:
    check_version_choice()
    check_does_not_open_a_worse_advisory()
    check_rule_four_fills_a_harmful_upgrade()
    check_huge_day()
    check_volume()
    print("planner checks passed")


if __name__ == "__main__":
    main()
