"""Test real embedded Settings forms with a synthetic monitor and local CLI roles."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright
from settings_nav import close_settings, expand_settings, settings_panel

ROOT = Path(__file__).resolve().parents[1]
DEMO = os.environ.get("WIREHOUND_DEMO", ROOT / "bin/signaturedemo")
APP = os.environ.get("WIREHOUND_BINARY", ROOT / "bin/wirehound")
SHOTS = Path(os.environ.get("WIREHOUND_SHOTS", ROOT / "logs/settings"))
PANELS = {
    "general": "#preferences", "monitoring": "#monitoring-settings", "alerts": "#alert-options",
    "privacy": "#rules", "storage": "#history-settings", "plugins": "#plugin-options",
    "notifications": "#notification-settings", "updates": "#feed-plans", "advanced": "#advanced-settings",
    "about": "#settings-about",
}


@contextmanager
def signed_in(browser, args, workspace):
    proc = subprocess.Popen(args, cwd=workspace, stdout=subprocess.PIPE, text=True)
    try:
        url = proc.stdout.readline().split()[-1]
        code = proc.stdout.readline().split()[-1]
        origin = urlsplit(url)
        assert origin.scheme == "http" and origin.hostname == "127.0.0.1"
        errors = []
        page = browser.new_page(viewport={"width": 1340, "height": 860})
        page.set_default_timeout(14000)

        def local_only(route):
            request = urlsplit(route.request.url)
            if (request.scheme, request.netloc) == (origin.scheme, origin.netloc):
                route.continue_()
            else:
                errors.append("unexpected external request")
                route.abort()

        page.route("**/*", local_only)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        expect(page.locator("#settings-dialog")).to_have_count(0)
        page.fill("[name=code]", code)
        page.get_by_text("Sign in", exact=True).click()
        page.wait_for_selector("#settings-dialog", state="attached")
        yield page
        assert not errors, errors
        page.close()
    finally:
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=15) == 0


def check_links(page):
    missing = page.locator('#settings a[href^="#"]').evaluate_all("""links => links
      .filter(a=>!document.getElementById(a.hash.slice(1))).map(a=>a.hash)""")
    assert missing == [], missing
    assert page.locator("#settings [id]").evaluate_all(
        "nodes=>nodes.every(n=>document.querySelectorAll('#'+CSS.escape(n.id)).length===1)")


def check_layout(page, width, height):
    page.set_viewport_size({"width": width, "height": height})
    page.locator('.main-nav [href="#settings"]').click()
    dialog = page.locator("#settings-dialog")
    expect(dialog).to_be_visible()
    menu = page.locator(".setting-jumps")
    expect(menu).to_be_visible()
    assert menu.locator("a").count() == len(PANELS)
    expect(page.locator("#settings-search")).to_be_in_viewport()
    assert menu.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
    if width <= 700:
        expect(page.locator(".settings-main")).to_be_hidden()
        assert dialog.bounding_box()["width"] == width
        assert dialog.bounding_box()["height"] == height
        if width == 390:
            dialog.screenshot(path=SHOTS / "settings-menu.png")
    else:
        expect(page.locator("#preferences")).to_be_visible()
        expect(page.locator("#settings-back")).to_be_hidden()
    for key, target in PANELS.items():
        settings_panel(page, key, target)
        expect(page.locator("#settings-heading")).to_have_text(
            menu.locator(f'[data-settings-category="{key}"]').text_content())
        assert page.locator("#settings-back").is_visible() == (width <= 700)
        assert menu.is_visible() == (width > 700)
        expect(page.locator("#settings-close")).to_be_in_viewport()
        clipped = dialog.evaluate("""dialog=>{
          const box=dialog.querySelector('.settings-scroll'), bounds=box.getBoundingClientRect();
          const nodes=[...box.querySelectorAll('button,a,select,input,textarea,summary')];
          return [box.scrollWidth-box.clientWidth,...nodes.filter(n=>{
            const r=n.getBoundingClientRect();
            return r.width>0 && (r.x<bounds.x-1||r.right>bounds.right+1);
          }).map(n=>n.id||n.tagName)];
        }""")
        assert clipped == [0], (width, key, clipped)
        if key == "privacy":
            buttons = page.locator("#ad-open, .manage-setting>summary span, #rule-check")
            assert buttons.count() == 4
            bounds = buttons.evaluate_all("""els=>els.map(n=>{
              const range=document.createRange();range.selectNodeContents(n);
              return [n.offsetWidth,range.getClientRects().length,n.offsetHeight];
            })""")
            assert all(n[0] == bounds[0][0] and n[1] == 1 for n in bounds), (width, bounds)
            if width in [1340, 390, 320]:
                page.mouse.move(1, 1)
                page.screenshot(path=SHOTS / f"settings-{width}.png")
        if key == "updates":
            page.locator("#detection-data").scroll_into_view_if_needed()
            expect(page.locator("#settings-close")).to_be_in_viewport()
    close_settings(page)


def check_search(p, width, height):
    p.set_viewport_size({"width": width, "height": height})
    p.locator('.main-nav [href="#settings"]').click()
    search = p.get_by_role("searchbox", name="Search settings")
    hits = p.locator("#settings-results a")
    menu = p.locator(".setting-jumps")

    def show_menu():
        if width <= 700:
            p.locator("#settings-back").click()
        expect(search).to_have_value("")

    search.fill("  PRIVACY  providers ")
    expect(hits).to_have_count(1)
    expect(hits).to_have_attribute("href", "#ad-open")
    p.keyboard.press("ArrowDown")
    expect(hits).to_be_focused()
    p.keyboard.press("Escape")
    expect(search).to_be_focused()
    expect(search).to_have_value("")
    expect(p.locator("#settings-dialog")).to_be_visible()

    search.fill("watched services")
    p.keyboard.press("Enter")
    expect(p.locator("#watched-services")).to_have_js_property("open", True)
    expect(p.locator("#watched-services > summary")).to_be_focused()
    draft = p.locator("#endpoint-watch input")
    draft.fill("secret.example.invalid")
    show_menu()
    url = p.url
    search.fill("secret.example.invalid")
    expect(hits).to_have_count(0)
    expect(p.locator("#settings-match-count")).to_contain_text("No matching settings")
    assert p.url == url
    menu.get_by_role("button", name="Clear search").click()
    expect(search).to_be_focused()
    expect(menu.locator("[data-settings-category]:visible")).to_have_count(len(PANELS))

    search.fill("storage")
    expect(p.locator('#settings-results a[href="#history-settings"]')).to_be_visible()
    search.fill("backup")
    expect(hits).to_have_attribute("href", "#backup-health")
    hits.click()
    expect(p.locator("#backup-health")).to_be_in_viewport()
    expect(p.locator("#backup-health > h3")).to_be_focused()
    show_menu()
    search.fill("retention")
    p.keyboard.press("Enter")
    expect(p.locator("#daily-plan")).to_be_in_viewport()
    show_menu()
    search.fill("readable")
    expect(hits).to_have_attribute("href", "#ad-fields")
    assert menu.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
    if width in (1340, 390):
        p.locator("#settings-dialog").screenshot(path=SHOTS / f"settings-search-{width}.png")
    p.keyboard.press("ArrowDown")
    expect(hits).to_be_focused()
    p.keyboard.press("Enter")
    expect(p.locator("#ad-fields")).to_be_in_viewport()
    expect(p.locator("#ad-fields")).to_be_focused()
    expect(draft).to_have_value("secret.example.invalid")
    show_menu()
    search.fill("storage")
    close_settings(p)
    expect(p.locator("#settings-search")).to_have_value("")
    assert urlsplit(p.url).fragment == "overview"


def exercise_archive_retry(p):
    """A failed first read must never turn an existing retention plan off."""
    p.wait_for_selector("#ranges")
    info = dict(Days=365, Capacity=3650, BytesPerDay=131072, Dates=[], Warning="",
                FreeBytes=3911211123, ReserveBytes=2732520500,
                Backups=dict(Version=1, Backups=6, Compressed=5, AsOf=1798040743, Bytes=2987000000))
    methods, pending = [], []
    url = urlsplit(p.url)._replace(path="/api/v1/archive", query="", fragment="").geturl()

    def archive(route):
        methods.append(route.request.method)
        if route.request.method != "GET":
            route.fulfill(status=405)
        elif len(methods) == 1:
            route.fulfill(status=503)
        elif len(methods) == 2:
            route.fulfill(json=info)
        else:
            pending.append(route)

    p.route(url, archive)
    settings_panel(p, "storage", "#daily-plan")
    form = p.locator("#daily-plan")
    enabled, days = form.locator("[name=enabled]"), form.locator("[name=days]")
    save = form.get_by_role("button", name="Save", exact=True)
    panel = p.locator("#backup-health")
    refresh = panel.get_by_role("button", name="Refresh storage")
    expect(panel).to_contain_text("Storage unavailable")
    expect(enabled).to_be_disabled()
    expect(save).to_be_disabled()
    refresh.click()
    expect(enabled).to_be_checked()
    expect(enabled).to_be_enabled()
    expect(days).to_have_value("365")
    expect(save).to_be_enabled()
    expect(panel).to_contain_text("365 daily reports")
    expect(panel).to_contain_text("6 database backups · 3 GB")
    expect(panel).to_contain_text("5 compressed")
    expect(panel.locator(".backup-grid small")).to_have_text(["Disk free", "Keep available", "Above reserve"])
    expect(panel.locator(".backup-grid strong")).to_have_text(
        [re.compile(value) for value in ("3[.,]9 GB", "2[.,]7 GB", "1[.,]2 GB")])
    for width, height in [(1340, 860), (390, 844), (320, 568)]:
        p.set_viewport_size({"width": width, "height": height})
        panel.evaluate("el=>el.scrollIntoView({block:'start',behavior:'instant'})")
        expect(panel.locator(".backup-grid")).to_be_in_viewport()
        assert panel.evaluate("""el=>{
          const box=el.closest('.settings-scroll');
          return [box,el,...el.querySelectorAll('.backup-grid, .backup-grid > div, button')].every(
            node=>node.scrollWidth<=node.clientWidth+1);
        }"""), width
        p.locator("#settings-dialog").screenshot(path=SHOTS / f"settings-storage-{width}.png")

    days.fill("400")
    expect(save).to_be_enabled()
    with p.expect_request(url):
        refresh.click()
    for control in (days, enabled, save, refresh):
        expect(control).to_be_disabled()
    # Exercise the submit handler as well as the button's disabled state.
    form.evaluate("el=>el.requestSubmit()")
    pending[0].fulfill(json=info)
    expect(save).to_be_enabled()
    expect(enabled).to_be_checked()
    expect(days).to_have_value("400")
    expect(panel).to_contain_text("365 daily reports")
    close_settings(p)
    assert methods == ["GET", "GET", "GET"], methods


def exercise_monitor(p):
    p.wait_for_selector("#ranges")
    check_links(p)
    dialog = p.locator("#settings-dialog")
    opener = p.locator('.main-nav [href="#settings"]')
    expect(dialog).to_be_hidden()
    p.locator('.main-nav [href="#flows"]').click()
    p.fill("#flow-text", "example.org")
    p.select_option("#flow-dir", "upload")
    opener.focus()
    p.keyboard.press("Enter")
    expect(dialog).to_be_visible()
    expect(p.locator("[data-settings-category=general]")).to_be_focused()
    settings_panel(p, "privacy", "#rules")
    expand_settings(p, "watched-services")
    p.fill("#endpoint-watch input", "example.org")
    settings_panel(p, "monitoring", "#monitoring-settings")
    p.fill("#lan-vpn-pools", "10.30.0.0/24")
    settings_panel(p, "privacy", "#rules")
    expect(p.locator("#endpoint-watch input")).to_have_value("example.org")
    p.locator("#watched-services>summary").click()
    p.locator("#ad-open").click()
    expect(p.locator("#ad-editor")).to_be_visible()
    p.keyboard.press("Escape")
    expect(p.locator("#ad-editor")).to_be_hidden()
    expect(dialog).to_be_visible()
    p.keyboard.press("Escape")
    expect(dialog).to_be_hidden()
    expect(opener).to_be_focused()
    assert urlsplit(p.url).fragment == "flows"
    expect(p.locator("#flow-text")).to_have_value("example.org")
    expect(p.locator("#flow-dir")).to_have_value("upload")
    p.go_forward()
    expect(p.locator("#rules")).to_be_visible()
    settings_panel(p, "monitoring", "#lan-vpn-pools")
    expect(p.locator("#lan-vpn-pools")).to_have_value("10.30.0.0/24")
    p.go_back()
    expect(dialog).to_be_hidden()
    expect(p.locator("#flow-text")).to_have_value("example.org")
    p.locator('.main-nav [href="#overview"]').click()

    settings_panel(p, "privacy", "#rules")
    expect(p.locator("#ad-fields")).to_be_enabled()
    expect(p.locator("#ad-fields")).not_to_be_checked()
    # A pending save temporarily locks this control. Keep it out of search until
    # the real response arrives and the monitor makes the setting available.
    pending = []
    p.route("**/api/v1/endpoint-rules", lambda r: pending.append(r), times=1)
    with p.expect_request("**/api/v1/endpoint-rules"):
        p.locator("#ad-fields").check()
    expect(p.locator("#ad-fields")).to_be_disabled()
    p.fill("#settings-search", "readable")
    expect(p.locator("#settings-results a")).to_have_count(0)
    pending[0].continue_()
    expect(p.locator("#ad-fields")).to_be_enabled()
    expect(p.locator("#settings-results a")).to_have_attribute("href", "#ad-fields")
    p.keyboard.press("Escape")
    expect(dialog).to_be_visible()
    p.select_option("#ad-repeat", "5")
    expect(p.locator("#ad-repeat")).to_be_enabled()
    with p.expect_request("**/rules") as sent:
        p.locator("#rule-check").click()
    assert sent.value.method == "POST"
    assert parse_qs(sent.value.post_data)["mode"] == ["preview"]
    expect(p.locator("#rule-preview")).to_contain_text("Preview")
    assert not p.locator("#custom-rules").evaluate("el=>el.open")
    settings_panel(p, "storage", "#daily-plan")
    expect(p.locator("#daily-plan [name=enabled]")).to_be_enabled()
    p.locator("#daily-plan [name=enabled]").check()
    p.fill("#daily-plan [name=days]", "33")
    settings_panel(p, "general", "#preferences")
    p.select_option("#settings-appearance", "day")
    expect(dialog).to_have_class(re.compile("day"))
    settings_panel(p, "storage", "#daily-plan")
    expect(p.locator("#daily-plan [name=days]")).to_have_value("33")
    settings_panel(p, "general", "#preferences")
    with p.expect_navigation():
        p.select_option("#display-zone", "UTC")
    expect(p.locator("#display-zone")).to_have_value("UTC")
    expect(p.locator("#settings-appearance")).to_have_value("day")
    p.select_option("#settings-appearance", "night")
    settings_panel(p, "privacy", "#rules")
    expect(p.locator("#ad-fields")).to_be_checked()
    expect(p.locator("#ad-repeat")).to_have_value("5")
    close_settings(p)
    assert urlsplit(p.url).fragment == "overview"

    for size in [(1340, 860), (768, 850), (701, 480), (700, 480), (390, 844), (320, 568)]:
        check_layout(p, *size)
    for size in [(1340, 860), (701, 480), (390, 844), (320, 568)]:
        check_search(p, *size)
    p.set_viewport_size({"width": 390, "height": 760})
    for target, category in [("rules", "privacy"), ("activity-learning", "monitoring"),
                             ("host-tools", "advanced"), ("detection-data", "updates"),
                             ("custom-rules", "privacy"), ("alerts", None)]:
        p.evaluate("id=>location.hash=id", target)
        if category:
            expect(p.locator(PANELS[category])).to_be_visible()
            expect(p.locator("#"+target)).to_be_in_viewport()
            expect(p.locator("#settings-back")).to_be_focused()
        else:
            expect(dialog).to_be_hidden()
            expect(p.locator("#alerts")).to_be_visible()
    p.locator('#alerts a[href="#alert-options"]').click()
    expect(p.locator("#alert-options")).to_be_visible()
    p.reload()
    expect(p.locator("#alert-options")).to_be_visible()
    p.locator("#settings-back").click()
    expect(p.locator(".setting-jumps")).to_be_visible()
    p.set_viewport_size({"width": 1100, "height": 800})
    expect(p.locator("#alert-options")).to_be_visible()
    close_settings(p)
    assert urlsplit(p.url).fragment == "alerts"
    delayed_responses(p)


def delayed_responses(p):
    # Hold local responses until after navigation. Never replace the server results.
    pending = []

    def delay_panel(route):
        if route.request.headers.get("x-wirehound-panel") == "investigation" and not pending:
            pending.append(route)
        else:
            route.fallback()

    p.route("**/*", delay_panel)
    with p.expect_request(lambda r: r.headers.get("x-wirehound-panel") == "investigation"):
        p.evaluate("""()=>{
          const now=Date.now();
          location.hash='investigate?'+new URLSearchParams(
            {from:new Date(now-600000).toISOString(),to:new Date(now).toISOString()});
        }""")
    expect(p.locator("#trace-status")).to_contain_text("Reading")
    settings_panel(p, "privacy", "#rules")
    pending[0].continue_()
    expect(p.locator("#trace-status")).to_contain_text(" – ")
    p.unroute("**/*", delay_panel)
    close_settings(p)
    expect(p.locator("#trace-status")).to_be_visible()
    assert urlsplit(p.url).fragment.startswith("investigate?")
    settings_panel(p, "privacy", "#rules")
    p.route("**/api/v1/ad-services", lambda r: pending.append(r), times=1)
    p.locator("#ad-open").click()
    expect(p.locator("#ad-settings > [role=status]")).to_contain_text("Working")
    close_settings(p)
    pending[1].continue_()
    expect(p.locator("#ad-settings > [role=status]")).to_have_text("")
    expect(p.locator("dialog[open]")).to_have_count(0)


def exercise_roles(browser, work):
    cli = [APP, "serve", "--profile", "medium", "--data-dir", "data", "--listen", "127.0.0.1:0"]
    with signed_in(browser, cli, work) as p:
        p.locator('.pending-settings a[href="#settings"]').click()
        expect(p.locator("#preferences")).to_be_visible()
        check_links(p)
        close_settings(p)
    subprocess.run([APP, "import", "--data-dir", "data", "--dataset", "demo", "--local-cidr",
                    "192.168.1.0/24", ROOT / "contracts/flow.ndjson"], cwd=work, check=True,
                   stdout=subprocess.DEVNULL, timeout=15)
    for role in ("view", "inspect", "export", "admin"):
        with signed_in(browser, cli + ["--role", role], work) as p:
            p.locator("#local-nav").wait_for()
            check_links(p)
            settings_panel(p, "general", "#preferences")
            expect(p.locator("#settings-access")).to_have_text(
                "Administrator" if role == "admin" else role.capitalize() + " access")
            for query, available in [("updates", role == "admin"), ("providers", role == "admin"),
                                     ("readable", False), ("backup", False), ("traffic budgets", False)]:
                p.fill("#settings-search", query)
                assert bool(p.locator("#settings-results a").count()) == available, (role, query)
            p.keyboard.press("Escape")
            for selector in ["#updates", "#rules", "#ids-setup", "[data-settings-category=updates]",
                             "[data-settings-category=privacy]"]:
                expect(p.locator(selector)).to_have_count(int(role == "admin"))
            expect(p.locator("#ad-fields,#history-settings,#daily-plan")).to_have_count(0)
            for key in p.locator("[data-settings-category]").evaluate_all(
                    "links=>links.map(a=>a.dataset.settingsCategory)"):
                settings_panel(p, key, PANELS[key])
            close_settings(p)


def main():
    SHOTS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.environ.get("CHROMIUM"))
        with signed_in(browser, [DEMO, "--privacy"], ROOT) as page:
            exercise_monitor(page)
        with signed_in(browser, [DEMO, "--privacy"], ROOT) as page:
            exercise_archive_retry(page)
        exercise_roles(browser, temp)
        browser.close()
    print("PASS Settings, 6 viewport sizes, 10 categories, search, drafts, return, late replies, preview, "
          "archive recovery, storage metrics, empty state, 4 roles and offline-only requests")


if __name__ == "__main__":
    main()
