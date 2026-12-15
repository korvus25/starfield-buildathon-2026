"""Rule, policy, and volume checks for the stage 2 planner. Run from stage-2/."""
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


def fail(message: str) -> None:
    raise SystemExit(message)


def exposure(deployment, advisory, package, opened, fix_by, ecosystem="plain"):
    return {
        "deployment_id": deployment, "advisory_id": advisory, "ecosystem": ecosystem,
        "package": package, "opened_day": opened, "fix_by": fix_by,
    }


def advisory(advisory_id, package, ranges, severity, likelihood=100, published=0,
             exploited=None, ecosystem="plain"):
    return {
        "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
        "ranges": ranges, "severity": severity, "likelihood": likelihood,
        "published_day": published, "exploited_day": exploited,
    }


def deploy(state, deployment_id, packages, windows, criticality=4, ecosystem="plain"):
    state.deployments[deployment_id] = {
        "deployment_id": deployment_id, "team_id": "t1", "criticality": criticality,
        "windows": windows,
        "packages": {(ecosystem, name): version for name, version in packages.items()},
        "last_scan_day": 0,
    }


def slots_taken(upgrades: list) -> int:
    grouped = set()
    plain = 0
    for upgrade in upgrades:
        ecosystem = upgrade["ecosystem"]
        if ecosystem == "plain":
            plain += 1
        else:
            grouped.add((
                ecosystem, upgrade["package"], version_key(upgrade["version"], ecosystem),
            ))
    return plain + len(grouped)


def problem(state, day, slots, upgrades) -> str | None:
    if slots_taken(upgrades) > slots:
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
        deployment = state.deployments.get(deployment_id)
        if deployment is None or weekday not in deployment["windows"]:
            return f"{deployment_id} is outside its windows"
        if state.frozen(deployment_id, day):
            return f"{deployment_id} is frozen"
        current = deployment["packages"].get((ecosystem, package))
        if current is None:
            return f"{deployment_id} does not run {package}"
        released = state.installable((ecosystem, package))
        if not any(version_key(version, ecosystem) == version_key(item, ecosystem) for item in released):
            return f"{version} is not an installable release"
        if version_key(version, ecosystem) <= version_key(current, ecosystem):
            return f"{version} is not newer than {current}"
    if slots_taken(upgrades) >= slots:
        return None
    for item in state.exposures.values():
        ecosystem = item["ecosystem"]
        pair = (item["deployment_id"], ecosystem, item["package"])
        if pair in seen:
            continue
        deployment = state.deployments.get(item["deployment_id"])
        if deployment is None or weekday not in deployment["windows"]:
            continue
        if state.frozen(item["deployment_id"], day):
            continue
        current = deployment["packages"].get((ecosystem, item["package"]))
        if current is None:
            continue
        ranges = state.advisories[item["advisory_id"]]["ranges"]
        for version in state.installable((ecosystem, item["package"])):
            if version_key(version, ecosystem) > version_key(current, ecosystem) \
                    and not affected(version, ranges, ecosystem):
                return f"slot left unused while {version} would close {item['advisory_id']}"
    return None


def check_version_choice() -> None:
    state = State()
    deploy(state, "d1", {"libz": "1.0.0"}, [0], criticality=4)
    deploy(state, "d2", {"libz": "1.0.0"}, [1], criticality=5)
    state.releases[("plain", "libz")] = ["1.0.0", "1.2.0", "1.3.0"]
    state.advisories["A1"] = advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80)
    state.advisories["A2"] = advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.3.0"}], 50)
    state.advisories_by_package[("plain", "libz")] = ["A1", "A2"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "libz", 0, 30)
    state.exposures[("d1", "A2")] = exposure("d1", "A2", "libz", 0, 90)
    state.exposures[("d2", "A1")] = exposure("d2", "A1", "libz", 0, 30)
    ours = plan(state, 0, 4)
    base = baseline_plan(state, 0, 4)
    if ours != [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.3.0"}]:
        fail(f"our plan should clear both advisories at once: {ours}")
    if base != [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]:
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
    deploy(state, "d1", {"libz": "1.0.0"}, [0], criticality=3)
    state.releases[("plain", "libz")] = ["1.0.0", "1.2.0", "1.5.0"]
    state.advisories["A1"] = advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 10)
    state.advisories["A2"] = advisory("A2", "libz", [{"introduced": "1.2.0", "fixed": "1.4.0"}], 100)
    state.advisories_by_package[("plain", "libz")] = ["A1", "A2"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "libz", 0, 180)
    upgrades = plan(state, 0, 1)
    if upgrades != [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.5.0"}]:
        fail(f"planner stepped into a severe advisory: {upgrades}")


def check_rule_four_fills_a_harmful_upgrade() -> None:
    state = State()
    deploy(state, "good", {"liba": "1.0.0"}, [0], criticality=5)
    deploy(state, "bad", {"libb": "1.0.0"}, [0], criticality=1)
    state.releases[("plain", "liba")] = ["1.0.0", "2.0.0"]
    state.releases[("plain", "libb")] = ["1.0.0", "1.1.0"]
    state.advisories["GA"] = advisory("GA", "liba", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90)
    state.advisories["BA"] = advisory("BA", "libb", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 5)
    state.advisories["BB"] = advisory("BB", "libb", [{"introduced": "1.1.0", "fixed": "9.0.0"}], 100)
    state.advisories_by_package = {("plain", "liba"): ["GA"], ("plain", "libb"): ["BA", "BB"]}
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


def check_slot_group() -> None:
    state = State()
    for deployment_id in ("d1", "d2", "d3"):
        deploy(state, deployment_id, {"libz": "1.0"}, [0], ecosystem="heron")
    state.releases[("heron", "libz")] = ["1.0", "2.0", "2.1"]
    state.advisories["A1"] = advisory(
        "A1", "libz", [{"introduced": "1.0", "fixed": "2.0"}], 80, ecosystem="heron",
    )
    state.advisories_by_package[("heron", "libz")] = ["A1"]
    for deployment_id in ("d1", "d2", "d3"):
        state.exposures[(deployment_id, "A1")] = exposure(
            deployment_id, "A1", "libz", 0, 30, ecosystem="heron",
        )
    upgrades = baseline_plan(state, 0, 1)
    got = {item["deployment_id"] for item in upgrades}
    if got != {"d1", "d2", "d3"} or slots_taken(upgrades) != 1:
        fail(f"three heron upgrades to 2.0 should take one slot: {upgrades}")
    if any(item["version"] != "2.0" or item["ecosystem"] != "heron" for item in upgrades):
        fail(f"baseline did not name the released 2.0: {upgrades}")
    ours = plan(state, 0, 1)
    if {item["deployment_id"] for item in ours} != got or slots_taken(ours) != 1:
        fail(f"our plan split one heron version across slots: {ours}")
    if problem(state, 0, 1, upgrades) or problem(state, 0, 1, ours):
        fail("the slot-group example broke a plan rule")


def check_plain_slots_stay_separate() -> None:
    state = State()
    deploy(state, "d1", {"libz": "1.0.0"}, [0], criticality=5)
    deploy(state, "d2", {"libz": "1.0.0"}, [0], criticality=1)
    state.releases[("plain", "libz")] = ["1.0.0", "2.0.0"]
    state.advisories["A1"] = advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 40)
    state.advisories_by_package[("plain", "libz")] = ["A1"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "libz", 0, 7)
    state.exposures[("d2", "A1")] = exposure("d2", "A1", "libz", 0, 7)
    upgrades = baseline_plan(state, 0, 1)
    if slots_taken(upgrades) != 1 or len(upgrades) != 1 or upgrades[0]["deployment_id"] != "d1":
        fail(f"plain upgrades must not share a slot: {upgrades}")


def check_freeze_and_yank() -> None:
    state = State()
    deploy(state, "d1", {"libz": "1.0"}, [0], ecosystem="heron")
    deploy(state, "d2", {"libz": "1.0"}, [0], ecosystem="heron")
    state.freezes["d1"] = [(0, 3)]
    state.releases[("heron", "libz")] = ["1.0", "2.0", "3.0"]
    state.yanked[("heron", "libz")] = ["2.0.0"]
    state.advisories["A1"] = advisory(
        "A1", "libz", [{"introduced": "1.0", "fixed": "2.0"}], 70, ecosystem="heron",
    )
    state.advisories_by_package[("heron", "libz")] = ["A1"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "libz", 0, 14, ecosystem="heron")
    state.exposures[("d2", "A1")] = exposure("d2", "A1", "libz", 0, 14, ecosystem="heron")
    upgrades = plan(state, 0, 2)
    if [item["deployment_id"] for item in upgrades] != ["d2"] or upgrades[0]["version"] != "3.0":
        fail(f"frozen deployment or yanked release was planned: {upgrades}")
    base = baseline_plan(state, 0, 2)
    if [item["deployment_id"] for item in base] != ["d2"] or base[0]["version"] != "3.0":
        fail(f"baseline planned a freeze or a yank: {base}")
    if problem(state, 0, 2, upgrades) or problem(state, 0, 2, base):
        fail("freeze and yank example broke a plan rule")


def check_huge_day() -> None:
    state = State()
    deploy(state, "d1", {"pkg": "1.0.0"}, [1])
    state.releases[("plain", "pkg")] = ["1.0.0", "2.0.0"]
    state.advisories["A1"] = advisory(
        "A1", "pkg", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, likelihood=100,
    )
    state.advisories_by_package[("plain", "pkg")] = ["A1"]
    state.exposures[("d1", "A1")] = exposure("d1", "A1", "pkg", 0, 30)
    expected = [{"deployment_id": "d1", "ecosystem": "plain", "package": "pkg", "version": "2.0.0"}]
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
    state.releases[("heron", "widget")] = versions
    for index in range(29):
        state.releases[("heron", f"pkg-{index:02d}")] = ["1.0.0"]
    running = {"widget": "1.0.0", **{f"pkg-{index:02d}": "1.0.0" for index in range(29)}}
    for index in range(300):
        deploy(state, f"d-{index:03d}", running, [0], criticality=5, ecosystem="heron")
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
            90, likelihood=133, ecosystem="heron",
        )
        for deployment in range(300):
            deployment_id = f"d-{deployment:03d}"
            state.exposures[(deployment_id, advisory_id)] = exposure(
                deployment_id, advisory_id, "widget", 0, 7, ecosystem="heron",
            )
    state.advisories_by_package[("heron", "widget")] = ids
    started = time.monotonic()
    upgrades = plan(state, 0, 1)
    elapsed = time.monotonic() - started
    print(f"volume plan: {elapsed:.3f}s, {len(upgrades)} upgrades, {slots_taken(upgrades)} slots")
    if elapsed >= 1:
        fail(f"plan took {elapsed:.3f}s at the stage volume")
    wanted = {f"d-{index:03d}" for index in range(300)}
    got = {item["deployment_id"] for item in upgrades}
    if got != wanted or slots_taken(upgrades) != 1:
        fail(f"volume plan covered {len(got)} deployments in {slots_taken(upgrades)} slots")
    if any(item["version"] != fixed or item["ecosystem"] != "heron" for item in upgrades):
        fail("volume plan did not move every deployment to the newest widget")
    if problem(state, 0, 1, upgrades):
        fail(problem(state, 0, 1, upgrades))


def main() -> None:
    check_version_choice()
    check_does_not_open_a_worse_advisory()
    check_rule_four_fills_a_harmful_upgrade()
    check_slot_group()
    check_plain_slots_stay_separate()
    check_freeze_and_yank()
    check_huge_day()
    check_volume()
    print("planner checks passed")


if __name__ == "__main__":
    main()
