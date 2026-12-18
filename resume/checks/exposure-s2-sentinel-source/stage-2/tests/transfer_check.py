"""Black-box export and import for a full quarter of acknowledged scans."""

import concurrent.futures
import json
import os
import time
import unittest

from local_service import managed_service
from test_conformance import CLIENT, TOKENS, http, release


class Stage2Transfer(unittest.TestCase):
    def setUp(self):
        self.base = os.environ.get("BASE_URL", "").rstrip("/")
        if not self.base:
            service = managed_service()
            self.addCleanup(service.close)
            self.base = service.start()

    def request(self, path, status, **kwargs):
        result = http(path, base=self.base, **kwargs)
        self.assertEqual(result[0], status, (path, result))
        return result[1]

    def test_round_trip_54000_scans_within_transfer_timeouts(self):
        teams = [{"team_id": f"team-{i}", "token": f"stage1-transfer-team-{i}"} for i in range(20)]
        deployments = [
            {"deployment_id": f"d-{i:03}", "team_id": teams[i % len(teams)]["team_id"],
             "criticality": 3, "windows": [0]}
            for i in range(300)
        ]
        reset = {
            "teams": teams, "deployments": deployments,
            **{f"{role}_token": TOKENS[role] for role in ("feed", "scanner", "ops")},
        }
        ecosystems = ("crane", "heron", "plain", "wren")
        packages = [(ecosystems[i % len(ecosystems)], f"p{i:02}") for i in range(30)]
        versions = ("1.0.0", "2.0.0")

        def scan(day):
            return {"day": day, "packages": [
                {"ecosystem": ecosystem, "package": package, "version": versions[day % 2]}
                for ecosystem, package in packages
            ]}

        def location(day, index):
            deployment_id = deployments[index]["deployment_id"]
            return f"/deployments/{deployment_id}/scans", f"scan-{day}-{deployment_id}"

        self.request("/_test/reset", 204, body=reset)
        for ecosystem, package in packages:
            for version in versions:
                self.request("/releases", 201, caller="feed",
                             body={**release(version, package=package), "ecosystem": ecosystem},
                             key=f"release-{package}-{version}")

        samples = {(0, 0), (89, 149), (179, 299)}
        responses = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for day in range(180):
                raw = json.dumps(scan(day), separators=(",", ":")).encode()

                def report(index):
                    path, key = location(day, index)
                    reply = self.request(path, 200, caller="scanner", raw=raw, key=key)
                    return reply if (day, index) in samples else None

                # All scans for this day must finish before the next day is sent.
                for index, result in enumerate(pool.map(report, range(len(deployments)))):
                    if result is not None:
                        responses[day, index] = result

        before = self.request("/summary", 200, caller="ops")
        self.assertEqual(before["day"], 179)

        started = time.monotonic()
        # A longer client timeout lets the timing assertion report a slow response.
        exported = CLIENT.get(self.base + "/_test/export", timeout=10)
        export_time = time.monotonic() - started
        self.assertEqual(exported.status_code, 200)
        print(f"\nFull-quarter export: {len(exported.content):,} bytes in {export_time:.3f}s",
              flush=True)

        self.request("/_test/reset", 204, body=reset)
        self.assertEqual(self.request("/summary", 200, caller="ops")["day"], 0)
        started = time.monotonic()
        imported = CLIENT.post(self.base + "/_test/import", content=exported.content,
                               headers={"Content-Type": "application/json"}, timeout=20)
        import_time = time.monotonic() - started
        print(f"Full-quarter import: {import_time:.3f}s", flush=True)
        self.assertEqual(imported.status_code, 204)
        self.assertEqual(self.request("/summary", 200, caller="ops"), before)

        for day, index in sorted(samples):
            with self.subTest(day=day, deployment=deployments[index]["deployment_id"]):
                path, key = location(day, index)
                raw = json.dumps(scan(day), sort_keys=True, indent=1).encode()
                self.assertEqual(self.request(path, 200, caller="scanner", raw=raw, key=key),
                                 responses[day, index])
        path, key = location(0, 0)
        changed = self.request(path, 409, caller="scanner", body=scan(1), key=key)
        self.assertEqual(changed["error"]["code"], "idempotency_key_reuse")
        latest = self.request("/deployments/d-000", 200, caller="ops")["deployment"]
        expected = sorted(scan(179)["packages"], key=lambda p: (p["ecosystem"], p["package"]))
        self.assertEqual((latest["last_scan_day"], latest["packages"]), (179, expected))

        with self.subTest(transfer="export"):
            self.assertLess(export_time, 1, "full-quarter export exceeded 1 s")
        with self.subTest(transfer="import"):
            self.assertLess(import_time, 10, "full-quarter import exceeded 10 s")
