"""Concentrated Stage 2 load case at the inherited data limits."""

import os
import time
import unittest

from local_service import managed_service
from test_conformance import TOKENS, advisory, http, release


class Stage2Load(unittest.TestCase):
    def setUp(self):
        self.base = os.environ.get("BASE_URL", "").rstrip("/")
        if not self.base:
            service = managed_service()
            self.addCleanup(service.close)
            self.base = service.start()

    def test_hot_package_with_180000_exposures_and_one_released_fix(self):
        teams = [{"team_id": f"team-{i}", "token": f"stage1-load-team-{i}"} for i in range(20)]
        deployments = [
            {"deployment_id": f"d-{i:03}", "team_id": teams[i % len(teams)]["team_id"],
             "criticality": 5, "windows": [0]}
            for i in range(300)
        ]
        packages = [f"pkg-{i:02}" for i in range(99)]
        running = [{"ecosystem": "wren", "package": "widget", "version": "1.0.0"}] + [
            {"package": pkg, "version": "1.0.0"} for pkg in packages[:29]
        ]
        # 2,901 releases for widget and 99 support packages, exactly 3,000 releases total.
        versions = [f"1.{i}.0" for i in range(2901)]
        fixed = versions[-1]
        samples = {}

        def request(path, status, *, measure=None, **kwargs):
            before = time.monotonic()
            result = http(path, base=self.base, **kwargs)
            if measure:
                samples[measure] = time.monotonic() - before
                self.assertLess(samples[measure], 1, (measure, result[0]))
            self.assertEqual(result[0], status, (path, result))
            return result[1]

        request("/_test/reset", 204, body={
            "teams": teams, "deployments": deployments,
            **{f"{r}_token": TOKENS[r] for r in ("feed", "scanner", "ops")},
        })
        for i, ver in enumerate(versions):
            request("/releases", 201, caller="feed",
                    body={**release(ver), "ecosystem": "wren"}, key=f"load-main-{i}")
        for pkg in packages:
            request("/releases", 201, caller="feed", body=release("1.0.0", package=pkg),
                    key=f"load-pkg-{pkg}")

        for deployment in deployments:
            dep = deployment["deployment_id"]
            request(f"/deployments/{dep}/scans", 200, caller="scanner",
                    body={"day": 0, "packages": running}, key=f"load-scan-{dep}")
        # Overlap pairs of ranges at 1.0.0 but vary their boundaries to exercise shared indexes.
        for i in range(600):
            ranges = [
                {"introduced": None, "fixed": versions[i + 1]},
                {"introduced": "1.0.0", "fixed": fixed},
            ]
            request("/advisories", 201, caller="feed",
                    body={**advisory(f"A-{i:03}", ranges=ranges), "ecosystem": "wren"},
                    key=f"load-advisory-{i}")

        summary = request("/summary", 200, caller="ops", measure="summary")
        self.assertEqual(summary, {"day": 0, "open_exposures": 180000, "overdue": 0,
                                   "exploited_open": 0, "risk": 81_000_000})
        page = request("/exposures?after=d-000%2FA-099&limit=500&ecosystem=wren", 200, caller="ops",
                       measure="exposure page")
        self.assertEqual([e["advisory_id"] for e in page["exposures"]],
                         [f"A-{i:03}" for i in range(100, 600)])
        self.assertIs(page["has_more"], True)
        # One legal target group; while a slot remains every eligible member must be included.
        plan = request("/plans", 201, caller="ops", measure="plan", body={"day": 0, "slots": 2},
                       key="load-plan")["plan"]
        upgrades = plan["upgrades"]
        self.assertEqual(len(upgrades), 300)
        self.assertEqual({(u["deployment_id"], u["ecosystem"], u["package"]) for u in upgrades},
                         {(d["deployment_id"], "wren", "widget") for d in deployments})
        self.assertTrue(all(u["version"].split("+", 1)[0] == fixed for u in upgrades))
        print("\nConcentrated load latencies: " +
              ", ".join(f"{name}={seconds:.3f}s" for name, seconds in samples.items()), flush=True)
