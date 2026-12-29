"""Exercise the offline tour and check that demos need no external services."""
import os
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright

docs = Path(__file__).resolve().parents[1] / "docs"
tour = next((docs / name for name in ("wirehound.html", "index.html") if (docs / name).exists()), None)
if len(sys.argv) > 1:
    tour = Path(sys.argv[1]).resolve()
shots = os.getenv("WIREHOUND_SHOTS")

with sync_playwright() as driver:
    browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    for width in [320, 390, 768, 820, 1440]:
        page = browser.new_page(viewport={"width": width, "height": 844},
                                has_touch=width <= 768, reduced_motion="reduce")
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("request", lambda req: errors.append(req.url) if req.url.startswith("http") else None)
        page.route("http**", lambda route: route.abort())
        page.set_default_timeout(4000)
        page.goto(tour.as_uri())
        page.locator(".privacy-link").click()
        page.locator("#privacy summary").click()
        assert page.locator("#privacy details p").first.is_visible()
        buttons = page.locator("button[aria-pressed]")
        for item in buttons.all():
            if width <= 768:
                item.tap()
            else:
                item.click()
            assert item.get_attribute("aria-pressed") == "true", item.inner_text()
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), (width, item.inner_text())
            assert item.evaluate("b=>b.scrollWidth<=b.clientWidth+1 && b.scrollHeight<=b.clientHeight+1")
        assert page.locator("#start .router-guide").is_visible()
        assert page.locator("#insights .insight:visible").count() == 1
        assert "VPN" in page.locator("#insights .insight:visible").inner_text()
        days = page.locator("#week-bars button")
        assert days.count() == 7
        assert page.locator("#day-total").inner_text() == "362 MB so far"
        for day in days.all():
            day.click()
            total = int(page.locator("#day-total").inner_text().split()[0])
            parts = page.locator("#breakdown b").all_inner_texts()
            assert sum(int(x.split()[0]) for x in parts) == total
            assert sum(int(x.split()[0]) for x in page.locator("td[id$='-now']").all_inner_texts()) == total
        assert page.locator("#hour-bars button:disabled").count() == 6
        assert sum(int(x.split()[0]) for x in page.locator("td[id$='-prior']").all_inner_texts()) == 260
        page.locator("#hour-bars button").nth(14).click()
        assert "120 MB" in page.locator("#hour-caption").inner_text()
        page.locator("#insights button").first.click()
        assert "TV contacted" in page.locator("#insights .insight:visible").inner_text()
        assert not errors, errors
        if shots:
            for key in ["privacy", "insights", "inside", "week-bars"]:
                page.locator(".day-example" if key == "week-bars" else "#" + key).screenshot(path=f"{shots}/{width}-{key}.png")
            page.evaluate("window.scrollTo(0,0)")
            page.screenshot(path=f"{shots}/{width}-top.png")
        print(width, buttons.count(), "controls passed")
        page.close()
    browser.close()
