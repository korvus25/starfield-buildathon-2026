"""Verify acknowledged state with an abruptly terminated service and retained data."""

import json
import unittest

from local_service import managed_service
from test_conformance import RESET, TOKENS, advisory, http, release, scan


class Stage1Restart(unittest.TestCase):
    def setUp(self):
        self.service = managed_service()
        self.addCleanup(self.service.close)
        self.service.start()

    def request(self, path, status, **kwargs):
        result = http(path, base=self.service.url, **kwargs)
        self.assertEqual(result[0], status, (path, result))
        return result[1]

    def restart(self):
        self.service.stop()
        self.service.start()

    def test_acknowledged_checkpoint_tail_refusal_and_rotation_survive_sigkill(self):
        self.request("/_test/reset", 204, body=RESET)
        original = release("1.9.0")
        for i in range(501):
            doc = original if i == 0 else release(f"2.{i}.0")
            self.assertEqual(self.request("/releases", 201, caller="feed", body=doc,
                                          key=f"release-{i}"), {"release": doc})
        self.request("/deployments/d.2/scans", 200, caller="scanner",
                     body=scan(3, widget="1.9.0"), key="scan")
        self.request("/advisories", 201, caller="feed", body=advisory(day=3), key="advisory")
        refusal = scan(4, widget="3.0.0")
        failed = self.request("/deployments/d.2/scans", 409, caller="scanner",
                              body=refusal, key="refusal")
        self.assertEqual(failed["error"]["code"], "unknown_release")
        new_feed = "stage1-restart-new-feed"
        self.request("/tokens", 200, caller="ops", body={"day": 5, "role": "feed", "token": new_feed},
                     key="rotate")
        planned = {"day": 7, "slots": 1}
        plan = self.request("/plans", 201, caller="ops", body=planned, key="plan")
        summary = self.request("/summary", 200, caller="ops")
        exposures = self.request("/exposures", 200, caller="ops")
        self.restart()
        self.assertEqual(self.request("/summary", 200, caller="ops"), summary)
        self.assertEqual(self.request("/exposures", 200, caller="ops"), exposures)
        self.request("/releases", 401, caller="feed", body=original, key="release-0")
        reordered = json.dumps(original, sort_keys=True, indent=1).encode()
        self.assertEqual(self.request("/releases", 201, token=new_feed,
                                      raw=reordered, key="release-0"), {"release": original})
        self.assertEqual(self.request("/releases", 201, token=new_feed,
                                      body=release("2.500.0"), key="release-500"),
                         {"release": release("2.500.0")})
        self.assertEqual(self.request("/deployments/d.2/scans", 409, caller="scanner",
                                      body=refusal, key="refusal"), failed)
        self.assertEqual(self.request("/plans", 201, caller="ops", body=planned, key="plan"), plan)

    def test_restart_after_state_replacement_does_not_resurrect_retired_state(self):
        self.request("/_test/reset", 204, body=RESET)
        old = release("1.0.0", 8)
        self.request("/releases", 201, caller="feed", body=old, key="same-key")
        saved = self.request("/_test/export", 200)
        self.request("/_test/reset", 204, body=RESET)
        self.restart()
        self.assertEqual(self.request("/summary", 200, caller="ops")["day"], 0)
        newer = release("2.0.0", 2)
        self.request("/releases", 201, caller="feed", body=newer, key="same-key")
        self.request("/_test/import", 204, body=saved)
        self.restart()
        self.assertEqual(self.request("/summary", 200, caller="ops")["day"], 8)
        reordered = json.dumps(old, sort_keys=True, indent=1).encode()
        self.assertEqual(self.request("/releases", 201, caller="feed",
                                      raw=reordered, key="same-key"), {"release": old})
        rejected = self.request("/deployments/d.2/scans", 409, caller="scanner",
                                body=scan(8, widget="2.0.0"), key="displaced-release")
        self.assertEqual(rejected["error"]["code"], "unknown_release")
        self.assertEqual(self.request("/deployments/d.2", 200, token=TOKENS["one"])["deployment"][
            "packages"], [])
