"""Synthetic Heavy UI test. Refuse requests outside the preview origin."""
import json
import os
from pathlib import Path
import signal
import tempfile
import subprocess
from playwright.sync_api import sync_playwright, expect
from settings_nav import close_settings, settings_panel

root = Path(__file__).resolve().parents[1]
shots = Path(os.getenv("WIREHOUND_SHOTS", root / "logs"))
binary = os.getenv("WIREHOUND_DEMO", root / "bin/signaturedemo")
samples = tempfile.TemporaryDirectory()
proc = subprocess.Popen([binary,"--test-directory",samples.name], cwd=root, stdout=subprocess.PIPE, text=True)
try:
    url = proc.stdout.readline().split()[-1]
    code = proc.stdout.readline().split()[-1]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width":375, "height":850})
        page.set_default_timeout(12000)
        errors = []
        def guard(route):
            if route.request.url.startswith(url):
                route.continue_()
            else:
                errors.append("external request")
                route.abort()
        page.route("**/*", guard)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        page.fill("[name=code]", code)
        page.get_by_text("Sign in",exact=True).click()
        settings_panel(page, "plugins", "#plugins")
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        # Each optional tool should explain its purpose before installation.
        for key, phrase in (("apps", "website names"), ("ndpi", "small samples"),
                            ("athar", "encrypted pages"), ("suricata", "never blocks")):
            expect(page.locator(f'#plugin-guide [data-guide="{key}"]')).to_contain_text(phrase)
            expect(page.locator(f'#module-{key} > p:not(.plugin-state)')).not_to_be_empty()
        expect(page.locator("#plugin-guide")).to_contain_text("Wirehound works without it")
        settings_panel(page, "advanced", "#ids-setup")
        expect(page.locator("#ids-setup")).to_contain_text("leave the Suricata plugin off")
        expect(page.locator('[data-feature="netflow_v9"]')).to_contain_text("router summaries")
        expect(page.locator('[data-feature="policy"]')).to_contain_text("privacy rules")
        for width in (320, 375, 1440):
            page.set_viewport_size({"width":width, "height":850})
            for category, sections in (("plugins", ("#plugin-guide", "#plugins")),
                                       ("advanced", ("#ids-setup", ".capabilities")),
                                       ("updates", ("#feed-plans",))):
                settings_panel(page, category, sections[0])
                for section in sections:
                    expect(page.locator(section)).to_be_visible()
                    assert page.locator(section).evaluate("e=>e.scrollWidth<=e.clientWidth"), (width, section)
        page.set_viewport_size({"width":375, "height":850})
        settings_panel(page, "plugins", "#plugins")
        def change(name, action, state, upload=None):
            card = page.locator(f'[data-plugin="{name}"]')
            if upload: expect(card.locator("input")).not_to_have_js_property("onchange", None)
            if upload:
                card.locator('input').set_input_files(upload)
            else:
                card.locator(f'[data-action="{action}"]').click()
            expect(page.locator('#plugin-confirm')).to_be_visible()
            with page.expect_response(lambda r: r.url.endswith(f'/plugins/{name}/{action}')) as result:
                page.locator('#plugin-apply').click()
            if state is None:
                assert result.value.status == 422
                expect(page.locator('#plugin-feedback')).to_contain_text('Change failed')
            else:
                assert result.value.ok
                expect(card.locator('.plugin-state')).to_have_text(state)
                expect(card).to_be_visible()
        catalog = Path(os.environ["WIREHOUND_PLUGIN_CATALOG"])
        change("apps", "install", "Disabled")
        change("apps", "enable", "Enabled")
        settings_panel(page, "updates", "#feed-plans")
        for frequency in ("weekly", "daily"):
            button = page.locator("#" + frequency)
            expect(button).to_have_text("Enable " + frequency + "…")
            expect(button).to_be_enabled()
            button.click()
            page.locator(".wh-confirm").get_by_text("Cancel",exact=True).click()
            expect(page.locator("#" + frequency + "-result")).to_have_text("Off")
        assert page.locator("#feed-plans").evaluate("e=>e.scrollWidth<=e.clientWidth")
        settings_panel(page, "plugins", "#application-intelligence")
        expect(page.locator("#ai-summary")).to_contain_text("domain rules")
        def file_picker(control):
            choose=page.locator("#ai-choose-"+control)
            with page.expect_file_chooser() as picker:
                choose.click()
            assert picker.value.element.get_attribute("id")=="ai-"+control
            picker.value.set_files([])
            assert choose.evaluate("e=>getComputedStyle(e).alignItems==='center' && e.clientHeight>=34")
        file_picker("import")
        settings_panel(page, "monitoring", "#activity-learning")
        file_picker("upload")
        expect(page.locator("#ai-model")).to_contain_text("Off")
        model = {"Version":1,"Examples":20,"Validation":4,"Leaves":[{"Shape":25,"Category":"Streaming","Support":10,"Checked":4,"Correct":4}]}
        page.locator("#ai-upload").set_input_files({"name":"model.json","mimeType":"application/json","buffer":json.dumps(model).encode()})
        page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
        page.locator("#activity-learning details > summary").click()
        expect(page.locator("#ai-progress")).to_be_visible()
        expect(page.locator("#ai-progress")).to_contain_text("4/4 checks matched")
        assert page.locator(".ai-learn").evaluate("e=>e.scrollWidth<=e.clientWidth")
        with page.expect_download() as activity:
            page.locator("#ai-download").click()
        assert json.loads(activity.value.path().read_text()) == model
        page.locator("#ai-forget").click()
        page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
        expect(page.locator("#ai-model")).to_contain_text("Off")
        settings_panel(page, "plugins", "#application-intelligence")
        page.locator("#ai-Domain").fill("radio.example")
        page.locator("#ai-Service").fill("Radio")
        page.locator("#ai-Category").fill("Music")
        page.locator("#ai-Icon").select_option("music")
        page.get_by_text("Save rule",exact=True).click()
        expect(page.locator("#ai-rules")).to_contain_text("Radio")
        page.locator("#ai-test").click()
        expect(page.locator("#ai-feedback")).to_contain_text("Local rule")
        with page.expect_download() as saved:
            page.locator("#ai-export").click()
        dest=Path(samples.name)/"catalog.json"
        saved.value.save_as(dest)
        page.locator("#ai-online").click()
        page.locator(".wh-confirm").get_by_text("Cancel",exact=True).click()
        page.locator("#ai-rollback").click()
        page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
        expect(page.locator("#ai-rules button")).to_have_count(0)
        page.locator("#ai-import").set_input_files(dest)
        page.locator(".wh-confirm").get_by_text("Continue",exact=True).click()
        expect(page.locator("#ai-rules")).to_contain_text("Radio")
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        page.locator("#application-intelligence").screenshot(path=shots/"intelligence-panel.png")
        change("apps", "disable", "Disabled")
        change("apps", "remove", "Not installed")
        change("athar", "install", None, {"name":"bad.whp", "mimeType":"application/octet-stream", "buffer":b"bad"})
        change("athar", "install", "Disabled", catalog / "athar.whp")
        page.locator('[data-plugin="athar"] [data-action="enable"]').click()
        page.keyboard.press('Escape')
        expect(page.locator('#plugin-confirm')).to_be_hidden()
        expect(page.locator('#plugins')).to_be_visible()
        expect(page.locator('[data-plugin="athar"] .plugin-state')).to_have_text("Disabled")
        change("athar", "enable", "Enabled")
        change("athar", "disable", "Disabled")
        change("athar", "remove", "Not installed")
        page.set_viewport_size({"width":1400, "height":850})
        change("suricata", "install", "Disabled")
        change("suricata", "remove", "Not installed")
        close_settings(page)
        assert not errors, errors
        browser.close()
        print("PASS offline plugin manager, phone and desktop, bad upload, cancel, local catalog and file lifecycle")
finally:
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=15)==0
    samples.cleanup()
