"""Browser acceptance for the service's real operations dashboard."""

import os
import re
import unittest
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from local_service import managed_service
from test_conformance import RESET, TOKENS, advisory, http, release


class Stage2Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = os.environ.get("BASE_URL", "").rstrip("/")
        if not cls.base:
            service = managed_service()
            cls.addClassCleanup(service.close)
            cls.base = service.start()
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        cls.browser = playwright.chromium.launch()
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.counter = 0
        self.request("/_test/reset", 204, body=RESET)
        self.context = self.browser.new_context(service_workers="block")
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.page.set_default_timeout(5000)
        address = urlsplit(self.base)
        self.external_requests = []

        def only_service(route):
            requested = urlsplit(route.request.url)
            if (requested.scheme, requested.netloc) == (address.scheme, address.netloc):
                route.continue_()
            else:
                self.external_requests.append(route.request.url)
                route.abort()

        self.context.route("**/*", only_service)

    def tearDown(self):
        self.assertEqual(self.external_requests, [], "the dashboard requested another host")

    def request(self, path, status, *, caller=None, body=None):
        key = None
        if body is not None and not path.startswith("/_test/"):
            self.counter += 1
            key = f"dashboard-fixture-{self.counter}"
        result = http(path, base=self.base, caller=caller, body=body, key=key)
        self.assertEqual(result[0], status, (path, result))
        return result[1]

    def get(self, name):
        return self.page.get_by_test_id(name)

    def load(self):
        response = self.page.goto(self.base + "/dashboard")
        self.assertEqual(response.status, 200)
        self.assertIn("text/html", response.headers["content-type"])
        expect(self.get("dashboard-token")).to_be_visible()
        expect(self.get("dashboard-open")).to_be_visible()
        expect(self.get("dashboard-error")).to_be_hidden()
        self.assert_no_fleet()

    def assert_no_fleet(self):
        visible = self.page.locator("[data-testid^='summary-']:visible, [data-testid^='exposure-']:visible")
        expect(visible).to_have_count(0)

    def open_as(self, token):
        self.get("dashboard-token").fill(token)
        self.get("dashboard-open").click()

    def assert_summary(self, summary):
        for field in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
            expect(self.get("summary-" + field.replace("_", "-"))).to_have_text(str(summary[field]))

    def assert_rows(self, expected):
        table = self.get("exposures")
        expect(table.locator(":scope > *")).to_have_count(len(expected))
        for index, exposure in enumerate(expected):
            row = f"exposure-{exposure['deployment_id']}/{exposure['advisory_id']}"
            state = "exploited" if exposure["exploited"] else "overdue" if exposure["overdue"] else "open"
            expect(table.locator(":scope > *").nth(index)).to_have_attribute("data-testid", row)
            for name, value in {
                "package": f"{exposure['ecosystem']} {exposure['package']}",
                "version": exposure["version"],
                "due": str(exposure["fix_by"]),
                "state": state,
            }.items():
                expect(self.get(f"{row}-{name}")).to_have_text(value)

    def seed(self, ecosystem, count, day=0):
        version = "1.0.0" if ecosystem == "wren" else "1.0"
        self.request("/releases", 201, caller="feed", body={
            **release(version, day, ecosystem), "ecosystem": ecosystem,
        })
        for i in range(count):
            self.request("/advisories", 201, caller="feed", body={
                **advisory(f"{ecosystem}-{i:02}", day=day, severity=50 if i == 1 else 90,
                           ranges=[{"introduced": None, "fixed": None}], package=ecosystem),
                "ecosystem": ecosystem,
            })
        return {"ecosystem": ecosystem, "package": ecosystem, "version": version}

    def test_dashboard_redacts_invalid_tokens_filters_before_limiting_and_refreshes(self):
        packages = [self.seed("heron", 5), self.seed("wren", 52)]
        self.request("/deployments/d.2/scans", 200, caller="scanner",
                     body={"day": 0, "packages": packages})
        self.request("/advisories/wren-00/exploited", 200, caller="feed", body={"day": 8})
        self.load()
        self.open_as("unknown-dashboard-token")
        expect(self.get("dashboard-error")).to_have_text(re.compile(r"\S"))
        self.assert_no_fleet()

        self.open_as(TOKENS["ops"])
        expect(self.get("dashboard-error")).to_be_hidden()
        self.assert_summary(self.request("/summary", 200, caller="ops"))
        self.assert_rows(self.request("/exposures?limit=50", 200, caller="ops")["exposures"])
        filter_ = self.get("exposures-ecosystem")
        self.assertEqual(sorted(filter_.locator("option").evaluate_all("(xs) => xs.map(x => x.value)")),
                         ["", "crane", "heron", "plain", "wren"])
        filter_.select_option("wren")
        self.assert_rows(self.request("/exposures?limit=50&ecosystem=wren", 200, caller="ops")[
            "exposures"])

        self.request("/deployments/d.2/changes", 200, caller="ops", body={"criticality": 5, "day": 9})
        self.get("dashboard-refresh").click()
        expect(self.get("dashboard-token")).to_have_value(TOKENS["ops"])
        expect(filter_).to_have_value("wren")
        self.assert_summary(self.request("/summary", 200, caller="ops"))
        self.assert_rows(self.request("/exposures?limit=50&ecosystem=wren", 200, caller="ops")[
            "exposures"])

        self.open_as(TOKENS["one"])  # Valid team identity, not authorized for operations.
        expect(self.get("dashboard-error")).to_have_text(re.compile(r"\S"))
        self.assert_no_fleet()

    def test_dashboard_preserves_large_decimal_days_and_due_dates(self):
        # Check both integer rounding and implicit scientific notation in the browser.
        for day in (2**53 + 1, 10**24 + 3):
            with self.subTest(day=day):
                self.request("/_test/reset", 204, body=RESET)
                row = self.seed("heron", 1, day)
                self.request("/deployments/d.2/scans", 200, caller="scanner",
                             body={"day": day, "packages": [row]})
                self.load()
                self.open_as(TOKENS["ops"])
                expect(self.get("summary-day")).to_have_text(str(day))
                expect(self.get("exposure-d.2/heron-00-due")).to_have_text(str(day + 7))

    def test_dashboard_treats_an_angle_bracket_in_a_row_id_as_data(self):
        row = self.seed("heron", 1)
        self.request("/deployments/d.2/scans", 200, caller="scanner",
                     body={"day": 0, "packages": [row]})
        page = self.request("/exposures?limit=50", 200, caller="ops")
        # Stage 1 §3 excludes '<' from deployment IDs. Inject the character at
        # the browser's data boundary without making it part of the HTTP contract.
        page["exposures"][0]["deployment_id"] = "d<2"

        def fixture(route):
            if route.request.headers.get("authorization") == f"Bearer {TOKENS['ops']}":
                route.fulfill(json=page)
            else:
                route.fallback()

        self.page.route(lambda url: url.split("?", 1)[0] == self.base + "/exposures", fixture)
        self.load()
        self.open_as(TOKENS["ops"])
        self.assert_rows(page["exposures"])

    def test_dashboard_ignores_a_stale_success_after_a_newer_auth_error(self):
        row = self.seed("heron", 1)
        self.request("/deployments/d.2/scans", 200, caller="scanner",
                     body={"day": 0, "packages": [row]})
        # Gate delivery of a real, fully buffered response to the client-side renderer.
        # Arming is scoped to the next click; the later invalid request is not delayed.
        self.page.add_init_script("""
            const fetchFromService = window.fetch.bind(window);
            const gate = window.dashboardTestGate = {armed: false, fetching: 0, waiting: []};
            window.fetch = async (...args) => {
                if (!gate.armed) return fetchFromService(...args);
                let deliver;
                let answer;
                gate.fetching++;
                try {
                    answer = await fetchFromService(...args);
                    if (answer.ok) {
                        await answer.clone().arrayBuffer();
                        deliver = new Promise(resolve => gate.waiting.push(resolve));
                    }
                } finally {
                    gate.fetching--;
                }
                await deliver;
                return answer;
            };
        """)
        self.load()
        self.open_as(TOKENS["ops"])
        expect(self.get("exposure-d.2/heron-00")).to_be_visible()
        self.page.evaluate("dashboardTestGate.armed = true")
        self.get("dashboard-refresh").click()
        self.page.wait_for_function("""() =>
            dashboardTestGate.waiting.length > 0 && dashboardTestGate.fetching === 0""")
        self.page.evaluate("dashboardTestGate.armed = false")

        self.open_as("unknown-dashboard-token")
        expect(self.get("dashboard-error")).to_be_visible()
        self.assert_no_fleet()
        self.page.evaluate("""async () => {
            for (const deliver of dashboardTestGate.waiting.splice(0)) deliver();
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        }""")
        expect(self.get("dashboard-error")).to_be_visible()
        self.assert_no_fleet()
