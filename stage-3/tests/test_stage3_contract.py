"""Independent Stage 3 black-box contract checks."""

import copy
import os
import unittest
import urllib.parse

from local_service import LocalService, managed_service
from test_conformance import RESET, advisory, http, release


def req(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def eco(record, ecosystem="plain"):
    return {**record, "ecosystem": ecosystem}


class Stage3Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = os.environ.get("BASE_URL", "").rstrip("/")
        if not cls.base:
            service = managed_service()
            cls.addClassCleanup(service.close)
            cls.base = service.start()

    def setUp(self):
        self.n = 0
        self.call("/_test/reset", 204, body=copy.deepcopy(RESET))

    def call(self, path, status, *, code=None, **kw):
        if "body" in kw and path not in ("/_test/reset", "/_test/import") and "key" not in kw:
            self.n += 1
            kw["key"] = f"s3-independent-{self.n}"
        result = http(path, base=self.base, **kw)
        self.assertEqual(result[0], status, (path, result))
        if code:
            self.assertEqual(result[1]["error"]["code"], code, (path, result))
        return result[1]

    def scan(self, deployment, day, *rows):
        return self.call(f"/deployments/{deployment}/scans", 200, caller="scanner",
                         body={"day": day, "packages": [
                             {"ecosystem": e, "package": p, "version": v} for e, p, v in rows
                         ]})["deployment"]

    def publish(self, package, version, day=0, requires=(), ecosystem="plain"):
        body = eco({"package": package, "version": version, "day": day}, ecosystem)
        if requires is not None:
            body["requires"] = list(requires)
        return self.call("/releases", 201, caller="feed", body=body)["release"]

    def test_requirements_validation_ranges_and_release_echo(self):
        original = [req("libz", "1.2.0", "2.0.0")]
        accepted = self.publish("app", "2.1.0", requires=original, ecosystem="wren")
        self.assertEqual(accepted["requires"], original)
        self.assertEqual(self.call("/releases", 201, caller="feed",
                                   body=eco({"package": "empty", "version": "1.0.0", "day": 0},
                                            "wren"))["release"]["requires"], [])
        invalid = [
            [req("app", None, None)],                         # self dependency
            [req("libz", None, None), req("libz", "1.0.0", None)],  # duplicate target
            [req("libz", "2.0.0", "1.0.0")],              # empty/reversed range
            [{"package": "libz", "range": {"introduced": None}}],
            [req("Bad_name", None, None)],
            [req("libz", None, None)] * 11,
        ]
        for i, requires in enumerate(invalid):
            with self.subTest(requires=requires):
                self.call("/releases", 422, code="validation_failed", caller="feed",
                          key=f"invalid-requires-{i}",
                          body={"package": "bad", "version": "1.0.0", "day": 0,
                                "requires": requires})
        # Ranges use the declaring release's ecosystem ordering, including prereleases.
        self.call("/releases", 422, code="validation_failed", caller="feed",
                  body=eco({"package": "bad", "version": "1.0.0", "day": 0,
                            "requires": [req("libz", "1.0.0", "1.0.0-rc.1")]}, "wren"))

    def test_via_graph_cycles_shared_roots_and_unreachable_vertex(self):
        # api and worker share libz; libz points back to api, making a reachable cycle.
        self.publish("api", "1.0.0", requires=[req("libz")])
        self.publish("worker", "1.0.0", requires=[req("libz")])
        self.publish("libz", "1.0.0", requires=[req("api")])
        self.publish("orphan", "1.0.0", requires=[req("missing")])
        self.call("/advisories", 201, caller="feed",
                  body=advisory("lib-vuln", package="libz", ranges=[
                      {"introduced": None, "fixed": None}]))
        self.call("/advisories", 201, caller="feed",
                  body=advisory("orphan-vuln", package="orphan", ranges=[
                      {"introduced": None, "fixed": None}]))
        self.scan("d.2", 0, ("plain", "api", "1.0.0"), ("plain", "worker", "1.0.0"),
                  ("plain", "libz", "1.0.0"), ("plain", "orphan", "1.0.0"))
        rows = self.call("/exposures", 200, caller="ops")["exposures"]
        by_id = {r["advisory_id"]: r for r in rows}
        self.assertEqual(by_id["lib-vuln"]["via"], ["api", "worker"])
        self.assertEqual(by_id["orphan-vuln"]["via"], ["orphan"])
        # The installed version's declaration controls the graph; closing libz closes its row.
        self.scan("d.2", 1, ("plain", "api", "1.0.0"), ("plain", "worker", "1.0.0"),
                  ("plain", "libz", "1.0.0"), ("plain", "orphan", "1.0.0"))
        self.assertEqual(self.call("/exposures", 200, caller="ops")["exposures"], rows)

    def test_as_of_exposures_summary_and_deployment_include_end_of_day_state(self):
        self.publish("widget", "1.0.0")
        self.publish("widget", "2.0.0")
        self.call("/advisories", 201, caller="feed",
                  body=advisory("A", ranges=[{"introduced": None, "fixed": "2.0.0"}]))
        self.scan("d.2", 1, ("plain", "widget", "1.0.0"))
        at1 = self.call("/exposures?as_of=1", 200, caller="ops")["exposures"]
        self.assertEqual([(r["version"], r["opened_day"], r["via"]) for r in at1],
                         [("1.0.0", 1, ["widget"])])
        self.call("/advisories/A/exploited", 200, caller="feed", body={"day": 3})
        self.call("/deployments/d.2/changes", 200, caller="ops",
                  body={"day": 4, "criticality": 5, "windows": [2]})
        self.scan("d.2", 5, ("plain", "widget", "2.0.0"))
        self.assertEqual(self.call("/summary?as_of=2", 200, caller="ops"), {
            "day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 900,
        })
        historical = self.call("/exposures?as_of=3&limit=1", 200, caller="ops")["exposures"]
        self.assertEqual([(r["version"], r["exploited"], r["overdue"]) for r in historical],
                         [("1.0.0", True, False)])
        dep = self.call("/deployments/d.2?as_of=4", 200, caller="ops")["deployment"]
        self.assertEqual((dep["criticality"], dep["windows"], dep["last_scan_day"], dep["packages"]),
                         (5, [2], 1, [eco({"package": "widget", "version": "1.0.0"})]))
        self.assertEqual(self.call("/exposures?as_of=5", 200, caller="ops")["exposures"], [])
        for query in ("-1", "1.0", "999", "", "x"):
            suffix = "&" if "?" in query else "?"
            self.call("/summary?as_of=" + urllib.parse.quote(query), 422,
                      code="validation_failed", caller="ops")

    def test_plan_never_breaks_requirements_and_can_apply_compatible_set(self):
        reset = copy.deepcopy(RESET)
        reset["deployments"][0]["windows"] = [0, 1, 2, 3, 4, 5, 6]
        self.call("/_test/reset", 204, body=reset)
        self.publish("libz", "1.0.0")
        self.publish("libz", "2.0.0")
        self.publish("api", "1.0.0", requires=[req("libz", None, "2.0.0")])
        self.publish("api", "2.0.0", requires=[req("libz", "2.0.0", None)])
        self.call("/advisories", 201, caller="feed",
                  body=advisory("lib-vuln", package="libz", ranges=[
                      {"introduced": None, "fixed": "2.0.0"}]))
        self.scan("d.2", 0, ("plain", "api", "1.0.0"), ("plain", "libz", "1.0.0"))
        plan = self.call("/plans", 201, caller="ops", body={"day": 0, "slots": 2})["plan"]
        self.assertEqual({(u["package"], u["version"]) for u in plan["upgrades"]},
                         {("api", "2.0.0"), ("libz", "2.0.0")})
        final = {u["package"]: u["version"] for u in plan["upgrades"]}
        self.assertEqual(final["api"], "2.0.0")
        self.assertEqual(final["libz"], "2.0.0")
        # A one-slot plan cannot pick the library upgrade while leaving api's constraint broken.
        other = self.call("/deployments/d:1/scans", 200, caller="scanner",
                          body={"day": 0, "packages": [
                              {"ecosystem": "plain", "package": "api", "version": "1.0.0"},
                              {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]})
        self.assertEqual(other["deployment"]["last_scan_day"], 0)
        one = self.call("/plans", 201, caller="ops", body={"day": 1, "slots": 1})["plan"]
        for upgrade in one["upgrades"]:
            self.assertFalse(upgrade["deployment_id"] == "d:1" and upgrade["package"] == "libz")

    def test_stage2_import_baseline_and_stage2_replay(self):
        stage2 = LocalService(source=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "stage-2")))
        self.addCleanup(stage2.close)
        old = stage2.start()
        self.assertEqual(http("/_test/reset", base=old, body=copy.deepcopy(RESET))[0], 204)
        previous = http("/releases", base=old, caller="feed", key="legacy-release",
                        body=release("1.0.0"))
        exported = http("/_test/export", base=old)[1]
        self.call("/_test/import", 204, body=exported)
        self.assertEqual(self.call("/releases", 201, caller="feed", key="legacy-release",
                                   body=release("1.0.0")), previous[1])
        self.call("/summary?as_of=0", 200, caller="ops")
        self.call("/summary?as_of=1", 422, code="validation_failed", caller="ops")

