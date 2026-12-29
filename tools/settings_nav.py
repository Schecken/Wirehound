"""Exercise the same Settings navigation as a desktop or phone operator."""
from playwright.sync_api import expect


def settings_panel(page, category, target):
    dialog = page.locator("#settings-dialog")
    if not dialog.is_visible():
        page.locator('.main-nav a[href="#settings"]').click()
    expect(dialog).to_be_visible()
    assert dialog.evaluate("el => el.matches(':modal')")
    item = dialog.locator(f'.setting-jumps [data-settings-category="{category}"]')
    if not item.is_visible():
        dialog.locator("#settings-back").click()
    item.click()
    expect(page.locator(target)).to_be_visible()
    assert dialog.evaluate("el => el.scrollWidth <= el.clientWidth + 1"), category


def close_settings(page):
    page.locator("#settings-close").click()
    expect(page.locator("#settings-dialog")).to_be_hidden()


def expand_settings(page, name):
    section = page.locator(f"#settings details#{name}")
    expect(section).to_be_visible()
    if not section.evaluate("el => el.open"):
        section.locator(":scope > summary").click()
    expect(section).to_have_js_property("open", True)
