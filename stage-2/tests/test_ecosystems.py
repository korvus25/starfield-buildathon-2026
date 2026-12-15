"""Independent Stage 2 coverage through the public HTTP contract only."""

import json
import os
import re
import unittest
from copy import deepcopy

from local_service import managed_service, managed_stage1
from test_conformance import RESET, advisory, http, release


def versioned(body, ecosystem):
    return {**body, "ecosystem": ecosystem}


def packages(day, *rows):
    return {
        "day": day,
        "packages": [
            {"ecosystem": ecosystem, "package": package, "version": version}
            for ecosystem, package, version in rows
        ],
    }


def is_heron_final(version, major):
    number = r"(?:0|[1-9][0-9]{0,8})"
    return isinstance(version, str) and len(version) <= 64 and re.fullmatch(
        rf"(?:0!)?{number}(?:\.{number}){{0,4}}", version
    ) is not None and version.removeprefix("0!").split(".") == (
        [str(major)] + ["0"] * version.count(".")
    )


class Stage2Ecosystems(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = os.environ.get("BASE_URL", "").rstrip("/")
        if not cls.base:
            service = managed_service()
            cls.addClassCleanup(service.close)
            cls.base = service.start()

    def setUp(self):
        self.counter = 0
        self.request("/_test/reset", 204, body=RESET)

    def request(self, path, status, *, code=None, base=None, **kwargs):
        if path not in {"/_test/reset", "/_test/import"} and "body" in kwargs and "key" not in kwargs:
            self.counter += 1
            kwargs["key"] = f"s2-{self.counter}"
        result = http(path, base=base or self.base, **kwargs)
        self.assertEqual(result[0], status, (path, result))
        if code is not None:
            self.assertEqual(result[1]["error"]["code"], code, (path, result))
            self.assertIsInstance(result[1]["error"]["message"], str)
        return result[1]

    def publish(self, ecosystem, *versions, package="widget", day=0):
        for version in versions:
            body = versioned(release(version, day, package), ecosystem)
            self.assertEqual(self.request("/releases", 201, caller="feed", body=body),
                             {"release": body})

    def scan(self, deployment, day, *rows):
        return self.request(f"/deployments/{deployment}/scans", 200, caller="scanner",
                            body=packages(day, *rows))["deployment"]

    def test_equivalent_releases_and_inclusive_exclusive_range_bounds(self):
        cases = [
            ("wren", "1.2.3-rc.2+published", "1.2.3-rc.2+observed", "1.2.3-rc.10"),
            ("heron", "0!1.9.0", "1.9", "1.9.post1"),
            ("crane", "2:01.09~rc01-00", "2:1.9~rc1", "2:1.9"),
        ]
        for ecosystem, published, observed, fixed in cases:
            with self.subTest(ecosystem=ecosystem):
                self.publish(ecosystem, published, fixed)
                self.request("/releases", 409, code="already_released", caller="feed",
                             body=versioned(release(observed), ecosystem))
                req = versioned(advisory(ecosystem, ranges=[
                    {"introduced": published, "fixed": fixed},
                ]), ecosystem)
                response = self.request("/advisories", 201, caller="feed", body=req)["advisory"]
                self.assertEqual(response["ranges"], req["ranges"])
                self.assertEqual(response["ecosystem"], ecosystem)
                equal = versioned(advisory(ecosystem + "-equal", ranges=[
                    {"introduced": published, "fixed": observed},
                ]), ecosystem)
                self.request("/advisories", 422, code="validation_failed", caller="feed",
                             body=equal)
                deployment = self.scan("d.2", 0, (ecosystem, "widget", observed))
                self.assertEqual(deployment["packages"], packages(0, (ecosystem, "widget", observed))[
                    "packages"])
                exposed = self.request(f"/exposures?ecosystem={ecosystem}", 200, caller="ops")[
                    "exposures"]
                self.assertEqual([(e["ecosystem"], e["advisory_id"], e["version"]) for e in exposed],
                                 [(ecosystem, ecosystem, observed)])
                self.scan("d.2", 0, (ecosystem, "widget", fixed))
                self.assertEqual(self.request(f"/exposures?ecosystem={ecosystem}", 200, caller="ops")[
                    "exposures"], [])

    def test_version_grammar_and_length_in_each_input_position(self):
        invalid = {
            "plain": ("1.2", "01.2.3", "1.2.3+build", "1.2.1000000000"),
            "wren": ("1.2.3-01", "1.2.3-1234567890", "1.2.3-alpha..1", "1.2.3+bad_key",
                     "1.2.3+" + "a" * 59),
            "heron": ("1.2.3.4.5.6", "01!2", "2.0rc01", "2.0rc1.post2", "2.0.RC1"),
            "crane": ("x1", "01:1", "1.0000000000", "1-0000000000", "1.2-rev-2", "1.2-",
                      "1" + "a" * 64),
        }
        for ecosystem, versions in invalid.items():
            for version in versions:
                with self.subTest(ecosystem=ecosystem, version=version):
                    self.request("/releases", 422, code="validation_failed", caller="feed",
                                 body=versioned(release(version), ecosystem))
                    self.request("/advisories", 422, code="validation_failed", caller="feed",
                                 body=versioned(advisory(ranges=[
                                     {"introduced": None, "fixed": version},
                                 ]), ecosystem))
                    self.request("/deployments/d.2/scans", 422, code="validation_failed",
                                 caller="scanner", body=packages(0, (ecosystem, "widget", version)))
                    self.request("/yanks", 422, code="validation_failed", caller="feed",
                                 body=versioned(release(version), ecosystem))
        self.publish("wren", "1.2.3+" + "a" * 58)  # 64 characters.
        self.publish("wren", "1.2.3-rc+0000000000.001")  # Build identifiers are not numbers.
        self.publish("heron", "999999999!999999999.999999999.999999999.999999999.999999999.dev0")
        self.publish("crane", "1" + "a" * 63)

    def test_invalid_ecosystem_is_not_the_plain_default(self):
        self.publish("plain", "1.2.3")
        for bad in (None, False, [], {}, "", "Wren", "missing"):
            with self.subTest(ecosystem=bad):
                for path, body in (("/releases", release("1.2.3")), ("/advisories", advisory()),
                                   ("/yanks", release("1.2.3"))):
                    self.request(path, 422, code="validation_failed", caller="feed",
                                 body=versioned(body, bad))
                self.request("/deployments/d.2/scans", 422, code="validation_failed",
                             caller="scanner", body=packages(0, (bad, "widget", "1.2.3")))
        for query in ("", "Wren", "missing"):
            self.request(f"/exposures?ecosystem={query}", 422, code="validation_failed", caller="ops")
        self.assertEqual(self.request("/yanks", 200, caller="feed", body=release("1.2.3")),
                         {"yank": versioned(release("1.2.3"), "plain")})

    def test_version_order_chain_in_each_ecosystem(self):
        chains = {
            "plain": ("0.0.0", "1.0.0", "1.2.9", "1.2.10", "1.10.0", "10.0.0"),
            "wren": ("1.0.0-rc", "1.0.0-rc.a", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0"),
            "heron": ("2.dev0", "2a0", "2b0", "2rc0", "2", "2.post0", "2.post1", "1!0"),
            "crane": ("1~~", "1~", "1", "1-1", "1-02", "1A", "1a", "1.", "1+", "1:0"),
        }
        for ecosystem, chain in chains.items():
            for index, (older, newer) in enumerate(zip(chain, chain[1:])):
                with self.subTest(ecosystem=ecosystem, older=older, newer=newer):
                    self.request("/advisories", 201, caller="feed", body=versioned(advisory(
                        f"{ecosystem}-{index}", ranges=[{"introduced": older, "fixed": newer}],
                    ), ecosystem))
                    self.request("/advisories", 422, code="validation_failed", caller="feed",
                                 body=versioned(advisory(f"{ecosystem}-{index}-backwards", ranges=[
                                     {"introduced": newer, "fixed": older},
                                 ]), ecosystem))

    def test_package_identity_sort_and_filtered_page(self):
        self.publish("wren", "1.0.0")
        self.publish("crane", "1.0")
        self.publish("heron", "1.0", package="z")
        self.publish("heron", "1.0", package="a")
        plain = release("1.0.0")
        self.assertEqual(self.request("/releases", 201, caller="feed", body=plain),
                         {"release": versioned(plain, "plain")})
        rows = [("wren", "widget", "1.0.0"), ("heron", "z", "1.0"), ("plain", "widget", "1.0.0"),
                ("crane", "widget", "1.0"), ("heron", "a", "1.0")]
        self.request("/deployments/d.2/scans", 422, code="validation_failed", caller="scanner",
                     body=packages(0, rows[0], rows[0]))
        deployment = self.scan("d.2", 0, *rows)
        self.assertEqual(deployment["packages"], packages(0, *sorted(rows))["packages"])
        self.scan("d:1", 0, rows[0])
        self.scan("d-3", 0, rows[0])
        for ecosystem, aid in (("crane", "A"), ("wren", "B"), ("plain", "C")):
            doc = advisory(aid, ranges=[{"introduced": None, "fixed": None}])
            self.request("/advisories", 201, caller="feed", body=versioned(doc, ecosystem))
        first = self.request("/exposures?ecosystem=wren&limit=1", 200, caller="one")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in first["exposures"]],
                         [("d.2", "B")])
        self.assertIs(first["has_more"], True)
        second = self.request("/exposures?ecosystem=wren&limit=1&after=d.2%2FB", 200, caller="one")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in second["exposures"]],
                         [("d:1", "B")])
        self.assertIs(second["has_more"], False)
        self.request("/exposures?ecosystem=wren&deployment_id=d-3", 404, code="not_found",
                     caller="one")

    def test_grouped_budget_must_include_all_eligible_deployments_when_a_slot_remains(self):
        reset = deepcopy(RESET)
        for deployment in reset["deployments"]:
            deployment["windows"] = list(range(7))
        self.request("/_test/reset", 204, body=reset)
        self.publish("heron", "1.0", "2.0")
        for name in ("d.2", "d:1", "d-3"):
            self.scan(name, 0, ("heron", "widget", "1.0.0"))
        row = versioned(advisory("group", ranges=[{"introduced": None, "fixed": "2.0"}]), "heron")
        self.request("/advisories", 201, caller="feed", body=row)
        plan = self.request("/plans", 201, caller="ops", body={"day": 0, "slots": 2})["plan"]
        keys = {(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan["upgrades"]}
        self.assertEqual(len(plan["upgrades"]), 3)
        self.assertEqual(keys, {(name, "heron", "widget") for name in ("d.2", "d:1", "d-3")})
        self.assertTrue(all(is_heron_final(u["version"], 2) for u in plan["upgrades"]))
        self.assertEqual(self.request("/summary", 200, caller="ops")["open_exposures"], 3)

    def test_budget_distinguishes_ecosystems_and_plain_deployments(self):
        reset = deepcopy(RESET)
        for deployment in reset["deployments"]:
            deployment["windows"] = list(range(7))
        self.request("/_test/reset", 204, body=reset)
        for ecosystem in ("plain", "wren", "crane"):
            self.publish(ecosystem, "1.0.0", "2.0.0")
            self.request("/advisories", 201, caller="feed", body=versioned(advisory(ecosystem, ranges=[
                {"introduced": None, "fixed": "2.0.0"},
            ]), ecosystem))
        for dep in ("d.2", "d:1", "d-3"):
            self.scan(dep, 0, *[(e, "widget", "1.0.0") for e in ("plain", "wren", "crane")])
        for day, slots in enumerate((1, 2, 4, 6)):
            plan = self.request("/plans", 201, caller="ops", body={"day": day, "slots": slots})["plan"]
            used = set()
            placements = set()
            for u in plan["upgrades"]:
                dep, ecosystem, package = (u[k] for k in ("deployment_id", "ecosystem", "package"))
                self.assertIn(dep, {"d.2", "d:1", "d-3"})
                self.assertEqual(package, "widget")
                self.assertIn(ecosystem, {"plain", "wren", "crane"})
                self.assertNotIn((dep, ecosystem), placements)
                placements.add((dep, ecosystem))
                used.add((ecosystem, dep if ecosystem == "plain" else package))
            self.assertEqual(len(used), min(slots, 5))
            if slots == 6:
                self.assertEqual(len(placements), 9)

    def test_distinct_upgrade_targets_of_one_package_take_separate_slots(self):
        reset = deepcopy(RESET)
        for deployment in reset["deployments"]:
            deployment["windows"] = list(range(7))
        self.request("/_test/reset", 204, body=reset)
        self.publish("heron", "1", "2", "3")
        # A affects 1 and 3, so only 2 closes an exposure on d.2.
        self.request("/advisories", 201, caller="feed", body=versioned(advisory("A", ranges=[
            {"introduced": None, "fixed": "2"}, {"introduced": "3", "fixed": None},
        ]), "heron"))
        # B affects 2, so only 3 closes an exposure on d:1.
        self.request("/advisories", 201, caller="feed", body=versioned(advisory("B", ranges=[
            {"introduced": "2", "fixed": "3"},
        ]), "heron"))
        self.scan("d.2", 0, ("heron", "widget", "1"))
        self.scan("d:1", 0, ("heron", "widget", "2"))
        for day, slots in enumerate((1, 2)):
            plan = self.request("/plans", 201, caller="ops", body={"day": day, "slots": slots})["plan"]
            targets = set()
            placements = set()
            for u in plan["upgrades"]:
                dep = u["deployment_id"]
                self.assertIn(dep, {"d.2", "d:1"})
                self.assertNotIn(dep, placements)
                placements.add(dep)
                self.assertEqual((u["ecosystem"], u["package"]), ("heron", "widget"))
                allowed = (2, 3) if dep == "d.2" else (3,)
                matching = {v for v in allowed if is_heron_final(u["version"], v)}
                self.assertEqual(len(matching), 1)
                targets |= matching
            self.assertLessEqual(len(targets), slots)
            if len(targets) < slots:
                # Either omitted deployment would still have an upgrade closing
                # an exposure. Rule 4 does not rank or require a specific target.
                self.assertEqual(placements, {"d.2", "d:1"})

    def test_yank_and_freeze_retry_order_and_plan_legality(self):
        reset = deepcopy(RESET)
        for deployment in reset["deployments"]:
            deployment["windows"] = list(range(7))
        self.request("/_test/reset", 204, body=reset)
        self.publish("heron", "1.0", "2.0", "3.0")
        for name in ("d.2", "d:1", "d-3"):
            self.scan(name, 0, ("heron", "widget", "1.0"))
        row = versioned(advisory("gate", ranges=[{"introduced": None, "fixed": "2.0"}]), "heron")
        self.request("/advisories", 201, caller="feed", body=row)
        yank = versioned(release("2.0.0"), "heron")
        self.request("/yanks", 403, code="forbidden", caller="ops", body=yank)
        self.request("/yanks", 422, code="validation_failed", caller="feed", body=yank, key="")
        accepted = self.request("/yanks", 200, caller="feed", body=yank, key="tail-yank")
        self.assertEqual(accepted, {"yank": {**yank, "version": "2.0"}})
        self.request("/yanks", 409, code="already_yanked", caller="feed", body=yank)
        self.request("/yanks", 409, code="unknown_release", caller="feed",
                     body=versioned(release("7.0"), "heron"))
        freeze = {"deployment_id": "d.2", "from": 1, "until": 2, "day": 0}
        self.request("/freezes", 403, code="forbidden", caller="feed", body=freeze)
        self.request("/freezes", 404, code="not_found", caller="two", body=freeze)
        self.request("/freezes", 404, code="not_found", caller="ops",
                     body={**freeze, "deployment_id": "absent"})
        for invalid in ({"from": -1}, {"until": 0}, {"day": 2}, {"from": True},
                        {"until": 2.0}, {"extra": 0}):
            self.request("/freezes", 422, code="validation_failed", caller="one",
                         body={**freeze, **invalid})
        self.request("/freezes", 422, code="validation_failed", caller="one", body=freeze, key="")
        result = self.request("/freezes", 201, caller="one", body=freeze, key="team-freeze")
        self.assertEqual(result, {"freeze": freeze})
        self.scan("d-3", 0, ("heron", "widget", "2.0.0"))  # Yank does not invalidate a scan.
        for day in range(4):
            plan = self.request("/plans", 201, caller="ops", body={"day": day, "slots": 2})["plan"]
            got = {u["deployment_id"] for u in plan["upgrades"]}
            want = {"d:1"} | ({"d.2"} if day in (0, 3) else set())
            self.assertEqual(got, want)
            self.assertEqual(len(plan["upgrades"]), len(want))
            for upgrade in plan["upgrades"]:
                self.assertEqual((upgrade["ecosystem"], upgrade["package"]), ("heron", "widget"))
                self.assertTrue(is_heron_final(upgrade["version"], 3))
        self.assertEqual(self.request("/yanks", 200, caller="feed", body=yank, key="tail-yank"),
                         accepted)
        self.assertEqual(self.request("/freezes", 201, caller="one", body=freeze,
                                      key="team-freeze"), result)
        self.request("/freezes", 409, code="idempotency_key_reuse", caller="one",
                     body={**freeze, "until": 3}, key="team-freeze")

    def test_stage1_export_migrates_plain_but_replays_exact_legacy_responses(self):
        old = os.environ.get("STAGE1_BASE_URL", "").rstrip("/")
        if not old:
            stage1 = managed_stage1()
            self.addCleanup(stage1.close)
            old = stage1.start()
        self.request("/_test/reset", 204, base=old, body=RESET)
        original = release("1.9.0")
        released = self.request("/releases", 201, base=old, caller="feed", body=original, key="old",
                                parse_json=False)
        self.assertNotIn("ecosystem", json.loads(released)["release"])
        self.request("/releases", 201, base=old, caller="feed", body=release("1.10.0"))
        self.request("/deployments/d.2/scans", 200, base=old, caller="scanner",
                     body={"day": 0, "packages": [{"package": "widget", "version": "1.9.0"}]})
        self.request("/advisories", 201, base=old, caller="feed", body=advisory())
        plan_body = {"day": 7, "slots": 1}
        plan = self.request("/plans", 201, base=old, caller="ops", body=plan_body, key="old-plan",
                            parse_json=False)
        previous = self.request("/summary", 200, base=old, caller="ops")
        saved = self.request("/_test/export", 200, base=old)
        self.request("/_test/import", 204, body=saved)
        self.assertEqual(self.request("/summary", 200, caller="ops"), previous)
        self.assertEqual(self.request("/releases", 201, caller="feed", body=original, key="old",
                                      parse_json=False), released)
        self.assertEqual(self.request("/plans", 201, caller="ops", body=plan_body, key="old-plan",
                                      parse_json=False), plan)
        old_exposures = self.request("/exposures?ecosystem=plain", 200, caller="ops")["exposures"]
        self.assertEqual([(e["ecosystem"], e["version"]) for e in old_exposures], [("plain", "1.9.0")])
        self.assertEqual(self.request("/exposures?ecosystem=wren", 200, caller="ops")["exposures"], [])
        self.request("/releases", 409, code="stale_time", caller="feed", body=release("3.0.0", 6))
        self.publish("wren", "1.9.0", day=7)  # Name and text match the migrated plain release.
        fresh = self.request("/plans", 201, caller="ops", body={"day": 14, "slots": 2})["plan"]
        self.assertEqual(fresh["upgrades"], [
            {"deployment_id": "d.2", "ecosystem": "plain", "package": "widget", "version": "1.10.0"},
        ])
