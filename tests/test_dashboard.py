"""Optional browser regression test of the generated, self-contained file."""

import os
import tempfile
import unittest
from pathlib import Path

from netdevops_config_auditor.demo import demonstrate


@unittest.skipUnless(
    os.environ.get("NCA_BROWSER_TEST") == "1",
    "Requires Playwright and Chromium",
)
class Dashboard(unittest.TestCase):
    def test_offline_report(self):
        from playwright.sync_api import sync_playwright

        with tempfile.TemporaryDirectory() as folder, sync_playwright() as runner:
            report = demonstrate(Path(folder))
            browser = runner.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1320, "height": 980}, offline=True)
            page.set_default_timeout(3000)
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
            page.goto(report.as_uri())
            self.assertEqual(page.locator("tbody:visible").count(), 12)
            self.assertEqual(page.locator(".ring").inner_text(), "67%")
            if os.environ.get("NCA_SCREENSHOTS"):
                preview = Path(os.environ["NCA_SCREENSHOTS"])
                preview.mkdir(exist_ok=True)
                (preview / "fleet-demo.html").write_bytes(report.read_bytes())
                page.screenshot(path=preview / "dashboard.png")
                page.set_viewport_size({"width": 390, "height": 844})
                page.screenshot(path=preview / "mobile.png")
                page.set_viewport_size({"width": 1320, "height": 980})
            page.locator('button[data-view="issue"]').click()
            self.assertEqual(page.locator("tbody:visible").count(), 4)
            page.locator("select").select_option("vrp")
            self.assertEqual(page.locator("tbody:visible").count(), 2)
            page.locator("input").fill("WEST")
            self.assertEqual(page.locator("tbody:visible").count(), 1)
            page.locator("tbody:visible button").press("Enter")
            self.assertIn("VRP-TIME-SOURCE", page.locator(".detail:visible").inner_text())
            with page.expect_download() as transfer:
                page.locator("#csv").click()
            csv = transfer.value.path().read_text().splitlines()
            self.assertEqual(len(csv), 2)
            self.assertTrue(csv[1].startswith("edge-west,vrp,drift,high,1,1,1,ongoing"))
            page.locator("input").fill("not-there")
            page.locator("#reset").click()
            page.locator('button[data-view="resolved"]').click()
            self.assertEqual(page.locator("tbody:visible").count(), 1)
            for width in (370, 768, 830, 1280):
                page.set_viewport_size({"width": width, "height": 780})
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
                self.assertTrue(page.locator("nav").evaluate("e => e.scrollWidth <= e.clientWidth"))
            self.assertEqual(errors, [])
            browser.close()
