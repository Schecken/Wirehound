// Pass an authenticated Playwright page on a disposable guest's fresh Wirehound view.
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');

module.exports = async function testWizard(page, { password = false, volume = '', lowMemory = false, defer = false } = {}) {
    const root = page.locator('#wh-setup');
    const secret = randomBytes(18).toString('hex');
    let leaked = false;
    const checkRequest = req => {
        if ((req.postData() || '').includes(secret)) leaked = true;
    };
    const wait = async title => {
        await root.getByText(title, {exact: true}).first().waitFor({timeout: 30000});
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    };
    const click = name => root.getByRole('button', {name, exact: true}).click();
    const next = () => click('Continue');

    await wait('Welcome to Wirehound');
    if (defer) {
        await click('Set up later');
        await page.waitForURL(/status\/overview/);
        await page.goBack();
        await wait('Welcome to Wirehound');
    }
    await next();
    await wait('Check your router');
    if (lowMemory) assert.match(await root.innerText(), /Memory is limited/);
    await next();
    await wait('Choose a network');
    assert.equal(await page.inputValue('#wh-network'), 'lan');
    await next();
    await wait('Save traffic history');
    if (volume) await page.selectOption('#wh-storage', volume);
    else assert.equal(await page.inputValue('#wh-storage'), '');
    if (volume.startsWith('luks:')) {
        assert.match(await root.innerText(), /6%.*29%.*12%.*75%/);
        assert.match(await root.innerText(), /Unlock and mount/i);
    }
    await next();
    await wait('Secure the dashboard');
    await page.fill('#wh-port', '80');
    await next();
    await wait('Enter a port from 1024 to 65535.');
    await page.fill('#wh-port', '8789');
    page.on('request', checkRequest);
    if (password) {
        await page.selectOption('#wh-access', 'password');
        await page.fill('#wh-password', 'short');
        await next();
        await wait('The passwords do not match.');
        await page.fill('#wh-confirm', 'short');
        await next();
        await wait('Use at least 12 characters and at most 128 bytes.');
        await page.fill('#wh-password', secret);
        await page.fill('#wh-confirm', secret);
    }
    await next();
    await wait('Review and start');
    if (!password) {
        await click('Back');
        assert.equal(await page.inputValue('#wh-port'), '8789');
        await next();
        await wait('Review and start');
    }
    assert(!(await root.innerText()).includes(secret));
    await click('Start monitoring');
    await wait('Monitoring is running');
    page.off('request', checkRequest);
    assert(!leaked);
    await click('Manage Wirehound');
    const access = page.locator('select[id$=".access"]');
    await access.waitFor();
    assert.equal(await access.inputValue(), password ? 'password' : 'loopback');
    await page.getByText('Running', {exact: true}).waitFor();
    if (password) assert.match(await page.getByText('Open dashboard', {exact: true}).getAttribute('href'), /^https:.*:8789\/$/);
    await page.reload();
    await access.waitFor();
    assert.equal(await root.count(), 0);
};
