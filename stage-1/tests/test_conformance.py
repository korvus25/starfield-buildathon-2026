"""Independent Stage 1 acceptance tests; HTTP only, no application imports."""

import concurrent.futures
import copy
import json
import os
import unittest
import urllib.error
import urllib.parse
import urllib.request


BASE_URL = os.environ.get("BASE_URL", "").rstrip("/")
TOKENS = {role: f"stage1-test-{role}" for role in ("feed", "scanner", "ops", "one", "two")}
RESET = {
    "teams": [{"team_id": team, "token": TOKENS[team]} for team in ("one", "two")],
    "deployments": [
        {"deployment_id": "d.2", "team_id": "one", "criticality": 2, "windows": [0]},
        {"deployment_id": "d:1", "team_id": "one", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d-3", "team_id": "two", "criticality": 5, "windows": [1]},
    ],
    **{f"{role}_token": TOKENS[role] for role in ("feed", "scanner", "ops")},
}


def http(path, *, body=None, raw=None, caller=None, token=None, key=None, base=None):
    headers = {}
    if caller is not None:
        token = TOKENS[caller]
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request((base or BASE_URL) + path, data=data, headers=headers)
    timeout = 10 if path in ("/_test/reset", "/_test/import") else 1
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        content = response.read()
        return response.status, json.loads(content) if content and path != "/health" else None


def release(version, day=0, package="widget"):
    return {"package": package, "version": version, "day": day}


def advisory(aid="A", day=0, severity=90, ranges=None, package="widget"):
    if ranges is None:
        ranges = [{"introduced": None, "fixed": "1.10.0"}]
    return {
        "advisory_id": aid, "package": package, "day": day, "ranges": ranges,
        "severity": severity, "likelihood": 133,
    }


def scan(day, **packages):
    return {"day": day, "packages": [
        {"package": package, "version": version} for package, version in packages.items()
    ]}


class Stage1Conformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global BASE_URL
        if not BASE_URL:
            from local_service import LocalService

            service = LocalService()
            cls.addClassCleanup(service.close)
            BASE_URL = service.start()

    def setUp(self):
        self.assertEqual(http("/_test/reset", body=RESET), (204, None))
        self.key_counter = 0

    def success(self, path, status, *, caller=None, body=None, key=None, token=None):
        if body is not None and key is None:
            self.key_counter += 1
            key = f"fresh-{self.key_counter}"
        result = http(path, caller=caller, body=body, key=key, token=token)
        self.assertEqual(result[0], status, (path, result))
        return result[1]

    def error(self, path, status, code, **kwargs):
        result = http(path, **kwargs)
        self.assertEqual(result[0], status, (path, result))
        self.assertEqual(set(result[1]), {"error"})
        self.assertEqual(set(result[1]["error"]), {"code", "message"})
        self.assertEqual(result[1]["error"]["code"], code)
        self.assertIsInstance(result[1]["error"]["message"], str)

    def releases(self, *versions, day=0, package="widget"):
        for version in versions:
            self.success("/releases", 201, caller="feed", body=release(version, day, package))

    def post_scan(self, deployment, day, **packages):
        return self.success(f"/deployments/{deployment}/scans", 200, caller="scanner",
                            body=scan(day, **packages))["deployment"]

    def exposures(self, **params):
        suffix = "?" + urllib.parse.urlencode(params) if params else ""
        return self.success("/exposures" + suffix, 200, caller="ops")["exposures"]

    def test_auth_role_path_body_and_key_precedence(self):
        path = "/deployments/missing/scans"
        self.assertEqual(http("/health")[0], 200)
        for auth in ({}, {"token": "not-issued"}):
            self.error(path, 401, "unauthenticated", raw=b"{", **auth)
        self.error(path, 403, "forbidden", caller="feed", raw=b"{")
        self.error(path, 404, "not_found", caller="scanner", raw=b"{")
        self.error("/deployments/d.2/scans", 422, "validation_failed", caller="scanner",
                   raw=b"{")
        self.error("/deployments/d-3", 404, "not_found", caller="one")
        self.error("/exposures?deployment_id=d-3", 404, "not_found", caller="one")
        self.error("/advisories/A", 403, "forbidden", caller="feed")
        self.assertEqual(self.success("/deployments/d.2", 200, caller="one")["deployment"], {
            "deployment_id": "d.2", "team_id": "one", "criticality": 2, "windows": [0],
            "packages": [], "last_scan_day": None,
        })
        for key in (None, "", "x" * 201):
            self.error("/releases", 422, "validation_failed", caller="feed",
                       body=release("1.0.0"), key=key)
        self.success("/releases", 201, caller="feed", body=release("1.0.0"), key="x" * 200)
        self.error("/releases", 422, "validation_failed", caller="feed", key="x" * 200,
                   body={**release("1.0.0"), "extra": 0})

    def test_field_and_nested_validation_does_not_change_state(self):
        for index, value in enumerate(("01.0.0", "1.0.0\n", "1.0.١", "1000000000.0.0",
                                       "1.0.0-beta", "1.0", True)):
            with self.subTest(version=value):
                self.error("/releases", 422, "validation_failed", caller="feed",
                           body=release(value, 99), key=f"version-{index}")
        for changes in ({"day": True}, {"day": 10.0}, {"day": -1},
                        {"package": "Upper"}, {"package": "a" * 65}):
            self.error("/releases", 422, "validation_failed", caller="feed",
                       body={**release("1.0.0", 99), **changes}, key="bad-release")
        for invalid in (
            [], [{"introduced": "1.9.0", "fixed": "1.9.0"}],
            [{"introduced": None, "fixed": None, "extra": 1}],
            [{"fixed": "1.0.0"}], [{"introduced": None, "fixed": None}] * 11,
        ):
            self.error("/advisories", 422, "validation_failed", caller="feed",
                       body=advisory(day=99, ranges=invalid), key="bad-advisory")
        for change in ({"day": 99}, {"day": 99, "windows": [0, 0]},
                       {"day": 99, "windows": [True]}, {"day": 99, "criticality": 0},
                       {"day": 99, "criticality": 6}):
            self.error("/deployments/d.2/changes", 422, "validation_failed", caller="ops",
                       body=change, key="bad-change")
        self.releases("999999999.0.0", package="p" * 64)
        p = {"package": "p" * 64, "version": "999999999.0.0"}
        for items in ([p, p], [{**p, "unexpected": False}], {"widget": "1.0.0"}):
            self.error("/deployments/d.2/scans", 422, "validation_failed", caller="scanner",
                       body={"day": 99, "packages": items}, key="bad-scan")
        for reset_changes in (
            {"teams": RESET["teams"] * 2},
            {"scanner_token": RESET["feed_token"]},
            {"deployments": [{**RESET["deployments"][0], "team_id": "unknown"}]},
        ):
            self.error("/_test/reset", 422, "validation_failed", body={**RESET, **reset_changes})
        self.assertEqual(self.success("/summary", 200, caller="ops"), {
            "day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        })
        self.error("/releases", 409, "already_released", caller="feed",
                   body=release("999999999.0.0", package="p" * 64), key="still-exists")

    def test_exposure_lifecycle_numeric_ranges_and_risk(self):
        self.releases("1.9.0", "1.10.0", "1.11.0", "2.0.0")
        ranges = [
            {"introduced": "1.9.0", "fixed": "1.10.0"},
            {"introduced": "1.11.0", "fixed": None},
        ]
        self.post_scan("d:1", 1, widget="1.9.0")
        body = advisory(day=2, ranges=ranges)
        accepted = self.success("/advisories", 201, caller="feed", body=body)
        self.assertEqual(accepted["advisory"], {
            **{name: value for name, value in body.items() if name != "day"},
            "published_day": 2, "exploited_day": None,
        })
        opened = {
            "deployment_id": "d:1", "advisory_id": "A", "package": "widget", "version": "1.9.0",
            "opened_day": 2, "fix_by": 9, "exploited": False, "overdue": False,
        }
        self.assertEqual(self.exposures(), [opened])
        self.post_scan("d:1", 3, widget="1.11.0")
        change = {"day": 9, "criticality": 5, "windows": [1, 4]}
        changed = self.success("/deployments/d:1/changes", 200, caller="ops", body=change)
        self.assertEqual(changed["deployment"]["packages"], [
            {"package": "widget", "version": "1.11.0"},
        ])
        self.assertEqual(changed["deployment"]["last_scan_day"], 3)
        self.assertEqual(changed["deployment"]["criticality"], 5)
        self.assertEqual(changed["deployment"]["windows"], [1, 4])
        self.assertEqual(self.exposures(), [{**opened, "version": "1.11.0"}])
        self.assertEqual(self.success("/summary", 200, caller="ops"), {
            "day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450,
        })
        flagged = self.success("/advisories/A/exploited", 200, caller="feed", body={"day": 10})
        self.assertEqual(flagged["advisory"]["exploited_day"], 10)
        self.assertEqual(self.success("/advisories/A", 200, caller="ops"), flagged)
        self.error("/advisories/A/exploited", 409, "already_exploited", caller="feed",
                   body={"day": 19}, key="duplicate-exploited")
        self.assertEqual(self.success("/summary", 200, caller="ops"), {
            "day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500,
        })
        self.post_scan("d:1", 10, widget="1.10.0")
        self.assertEqual(self.exposures(), [])
        self.post_scan("d:1", 10, widget="2.0.0")
        self.assertEqual(self.exposures(), [{**opened, "version": "2.0.0", "opened_day": 10,
                                            "fix_by": 17, "exploited": True}])
        self.post_scan("d:1", 11)
        self.assertEqual(self.exposures(), [])

    def test_fix_by_thresholds_and_advisory_before_release(self):
        severities = [(0, 180), (39, 180), (40, 90), (69, 90), (70, 30),
                      (89, 30), (90, 7), (100, 7)]
        for severity, _ in severities:
            self.success("/advisories", 201, caller="feed",
                         body=advisory(f"A{severity}", severity=severity))
        self.error("/advisories", 409, "already_exists", caller="feed",
                   body=advisory("A0", day=100), key="duplicate-advisory")
        self.assertEqual(self.exposures(), [])
        self.releases("1.9.0", day=3)
        self.post_scan("d.2", 4, widget="1.9.0")
        seen = {e["advisory_id"]: (e["opened_day"], e["fix_by"]) for e in self.exposures()}
        self.assertEqual(seen, {f"A{s}": (4, 4 + delta) for s, delta in severities})

    def test_sorted_pagination_and_team_filter(self):
        self.releases("1.9.0")
        self.releases("1.0.0", package="aaa")
        for aid in ("a", "Z", "A"):
            self.success("/advisories", 201, caller="feed", body=advisory(aid))
        for deployment in ("d.2", "d:1", "d-3"):
            result = self.post_scan(deployment, 0, widget="1.9.0", aaa="1.0.0")
            self.assertEqual([p["package"] for p in result["packages"]], ["aaa", "widget"])
        expected = [(d, a) for d in ("d-3", "d.2", "d:1") for a in ("A", "Z", "a")]
        for caller, visible in (("ops", expected), ("one", expected[3:]), ("two", expected[:3])):
            cursor = None
            observed = []
            while True:
                params = {"limit": 2}
                if cursor is not None:
                    params["after"] = cursor
                page = self.success("/exposures?" + urllib.parse.urlencode(params), 200,
                                    caller=caller)
                pairs = [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
                self.assertEqual(pairs, visible[len(observed):len(observed) + 2])
                observed.extend(pairs)
                self.assertIs(page["has_more"], len(observed) < len(visible))
                if not page["has_more"]:
                    break
                cursor = "/".join(pairs[-1])
            self.assertEqual(observed, visible)
        page = self.success("/exposures?after=d.2%2FY&limit=500", 200, caller="one")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]],
                         expected[4:])
        for query in ("limit=0", "limit=501", "limit=1.5", "after=A", "after=d.2%2FA%2Fx"):
            self.error("/exposures?" + query, 422, "validation_failed", caller="ops")

    def test_retries_survive_rotation_and_refusals_do_not_advance_day(self):
        old = release("1.9.0", 1)
        first = http("/releases", body=old, caller="feed", key="original")
        self.assertEqual(first, (201, {"release": old}))
        unknown = scan(2, widget="1.10.0")
        refusal = http("/deployments/d.2/scans", body=unknown, caller="scanner", key="missing")
        self.assertEqual(refusal[0], 409)
        self.assertEqual(refusal[1]["error"]["code"], "unknown_release")
        self.error("/releases", 409, "already_released", caller="feed",
                   body=release("1.9.0", 999), key="duplicate")
        self.assertEqual(self.success("/summary", 200, caller="ops")["day"], 1)
        self.releases("1.10.0", day=3)
        feed2 = "stage1-test-new-feed"
        change = {"role": "feed", "token": feed2, "day": 4}
        response = self.success("/tokens", 200, caller="ops", body=change)
        self.assertNotIn(feed2, json.dumps(response))
        self.error("/releases", 401, "unauthenticated", caller="feed", body=old, key="original")
        reordered = {"day": 1, "version": "1.9.0", "package": "widget"}
        self.assertEqual(http("/releases", body=reordered, token=feed2, key="original"), first)
        self.error("/releases", 409, "idempotency_key_reuse", token=feed2,
                   body=release("1.11.0", 0), key="original")
        self.error("/advisories", 409, "idempotency_key_reuse", token=feed2, body=advisory(),
                   key="original")
        self.error("/releases", 409, "stale_time", token=feed2, body=old, key="fresh-stale")
        self.error("/tokens", 409, "token_taken", caller="ops", key="retired",
                   body={"team_id": "one", "token": TOKENS["feed"], "day": 4})
        self.assertEqual(http("/deployments/d.2/scans", body=unknown, caller="scanner",
                              key="missing"), refusal)
        self.success("/deployments/d.2/scans", 200, caller="scanner", body=scan(4, widget="1.10.0"),
                     key="original")

    def test_plan_is_feasible_fills_slots_and_does_not_deploy(self):
        self.releases("2.0.0", "1.10.0", "1.9.0")
        self.releases("1.0.0", "1.1.0", package="addon")
        self.releases("1.0.0", "2.0.0", package="pinned")
        for deployment in ("d.2", "d:1", "d-3"):
            self.post_scan(deployment, 0, widget="1.9.0", addon="1.0.0", pinned="1.0.0")
        for doc in (
            advisory("A"), advisory("B", package="addon",
                                    ranges=[{"introduced": None, "fixed": "1.1.0"}]),
            advisory("C", package="pinned", ranges=[{"introduced": None, "fixed": None}]),
        ):
            self.success("/advisories", 201, caller="feed", body=doc)
        for slots in (-1, 1001, False, 1.0):
            self.error("/plans", 422, "validation_failed", caller="ops", key="invalid-slots",
                       body={"day": 90, "slots": slots})
        zero = self.success("/plans", 201, caller="ops", body={"day": 0, "slots": 0})["plan"]
        self.assertEqual(zero, {"day": 0, "slots": 0, "upgrades": []})
        self.error("/plans", 409, "already_planned", caller="ops", key="new-plan-key",
                   body={"day": 0, "slots": 1})
        before = self.exposures()
        plan = self.success("/plans", 201, caller="ops", body={"day": 7, "slots": 1000})["plan"]
        self.assertEqual((plan["day"], plan["slots"]), (7, 1000))
        seen = {}
        allowed = {"widget": {"1.10.0", "2.0.0"}, "addon": {"1.1.0"}, "pinned": {"2.0.0"}}
        for item in plan["upgrades"]:
            self.assertEqual(set(item), {"deployment_id", "package", "version"})
            dep, pkg, ver = (item[name] for name in ("deployment_id", "package", "version"))
            self.assertIn(dep, {"d.2", "d:1"})
            self.assertIn(pkg, allowed)
            self.assertIn(ver, allowed[pkg])
            self.assertNotIn((dep, pkg), seen)
            seen[dep, pkg] = ver
        self.assertTrue({(d, p) for d in ("d.2", "d:1") for p in ("widget", "addon")} <= seen.keys())
        self.assertEqual(self.exposures(), before)
        self.assertEqual(self.success("/deployments/d.2", 200, caller="ops")["deployment"][
            "last_scan_day"], 0)
        after = self.post_scan("d.2", 7, widget=seen["d.2", "widget"],
                               addon=seen["d.2", "addon"], pinned="1.0.0")
        self.assertEqual(after["last_scan_day"], 7)
        self.assertEqual([e["advisory_id"] for e in self.exposures(deployment_id="d.2")], ["C"])

    def test_concurrent_retries_and_same_day_publication(self):
        body = release("1.9.0", 2)

        def replay(_):
            return http("/releases", body=body, caller="feed", key="one-release")

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            self.assertEqual(list(pool.map(replay, range(50))), [(201, {"release": body})] * 50)

        def duplicate(i):
            return http("/releases", body=release("1.10.0", 2), caller="feed", key=f"race-{i}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            out = list(pool.map(duplicate, range(16)))
        self.assertEqual([code for code, _ in out].count(201), 1)
        self.assertEqual([doc["error"]["code"] for code, doc in out if code != 201],
                         ["already_released"] * 15)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            both = [
                pool.submit(http, "/advisories", caller="feed", body=advisory(day=2), key="publish"),
                pool.submit(http, "/deployments/d.2/scans", caller="scanner",
                            body=scan(2, widget="1.9.0"), key="scan"),
            ]
            self.assertEqual([f.result()[0] for f in both], [201, 200])
        self.assertEqual([(e["advisory_id"], e["opened_day"]) for e in self.exposures()], [("A", 2)])

    def test_export_import_restores_tokens_retries_days_and_plan(self):
        self.releases("1.9.0", "1.10.0")
        self.post_scan("d.2", 0, widget="1.9.0")
        self.success("/advisories", 201, caller="feed", body=advisory())
        team2 = "stage1-test-team-rotated"
        self.success("/tokens", 200, caller="ops", body={"team_id": "one", "token": team2, "day": 0})
        plan_req = {"day": 7, "slots": 1}
        plan = self.success("/plans", 201, caller="ops", body=plan_req, key="saved-plan")
        failed_req = scan(7, widget="2.0.0")
        failed = http("/deployments/d.2/scans", body=failed_req, caller="scanner", key="saved-error")
        self.assertEqual(failed[0], 409)
        old_summary = self.success("/summary", 200, caller="ops")
        old_exposures = self.exposures()
        saved = self.success("/_test/export", 200)
        for invalid in ({}, {"unrelated": copy.deepcopy(saved)}):
            self.error("/_test/import", 422, "validation_failed", body=invalid)
            self.assertEqual(self.success("/summary", 200, caller="ops"), old_summary)
            self.assertEqual(self.exposures(), old_exposures)
        self.assertEqual(http("/_test/reset", body=RESET), (204, None))
        self.assertEqual(self.exposures(), [])
        self.releases("9.0.0", day=180, package="discarded")
        self.assertEqual(http("/_test/import", body=saved), (204, None))
        self.assertEqual(self.success("/summary", 200, caller="ops"), old_summary)
        self.assertEqual(self.exposures(), old_exposures)
        self.error("/deployments/d.2", 401, "unauthenticated", caller="one")
        self.assertEqual(http("/deployments/d.2", token=team2)[0], 200)
        self.assertEqual(http("/plans", body=plan_req, caller="ops", key="saved-plan"), (201, plan))
        self.assertEqual(http("/deployments/d.2/scans", body=failed_req, caller="scanner",
                              key="saved-error"), failed)
        self.error("/plans", 409, "already_planned", body=plan_req, caller="ops", key="other-key")
        self.error("/releases", 409, "stale_time", caller="feed", body=release("3.0.0", 6),
                   key="stale-after-import")
        self.error("/deployments/d.2/scans", 409, "unknown_release", caller="scanner",
                   body=scan(7, discarded="9.0.0"), key="discarded-release")
        self.error("/tokens", 409, "token_taken", caller="ops", key="reuse-retired",
                   body={"team_id": "two", "token": TOKENS["one"], "day": 7})
