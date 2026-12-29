// Pass an authenticated Playwright page on an isolated, managed test router.
// This changes the installed pair three times. The private feed must retain both.
const assert = require('node:assert/strict');

module.exports = async function testManagement(page, from, to, capture = async () => {}) {
    const panel = page.locator('#wh-health');
    const wait = text => panel.getByText(text).first().waitFor({timeout: 150000});
    const click = name => panel.getByRole('button', {name, exact: true}).click({timeout: 30000});
    async function ready(revision) {
        await wait('Managed revision ' + revision);
        await wait('Dashboard responding');
        assert.match(await panel.innerText(), /Boot enabled/);
        if (revision === to) {
            assert.equal(await panel.locator('button:visible').count(), 2);
            assert.equal(await panel.getByRole('button', {name: 'Roll back to ' + from}).count(), 1);
            assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
        }
        await capture(revision);
    }
    async function apply(label, revision) {
        page.once('dialog', async dialog => {
            assert(dialog.message().includes(revision));
            await dialog.accept();
        });
        const reload = page.waitForEvent('domcontentloaded', {timeout: 150000});
        await click(label + revision);
        await reload;
        await ready(revision);
    }
    async function upgrade() {
        await click('Check for updates');
        await wait('Update available');
        await apply('Update to ', to);
    }
    await ready(from);
    await upgrade();
    await click('Check for updates');
    await wait('This revision is current.');
    await apply('Roll back to ', from);
    await upgrade();
};
