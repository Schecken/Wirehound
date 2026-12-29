// Exercise the LuCI view against a synthetic service and netifd response.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const view = readFileSync(__dirname + '/wirehound.js', 'utf8');
let healthRefresh, refresh, applyError, network = 'lan';
const options = {};
let verifier;
const uci = {
    load() {},
    get: () => verifier,
    set(config, section, name, value) {
        assert.deepEqual([config, section, name], ['wirehound', 'main', 'verifier']);
        verifier = value;
    }
};
const instance = {
    running: true, command: ['monitor', '--listen', '127.0.0.1:8787'],
    env: { WIREHOUND_HTTPS_LAN: '192.168.8.1/24', WIREHOUND_LAN_MODE: 'http' }
};
let health = { managed: true, current: '1.0.0-r8', previous: '1.0.0-r7', dashboard: 'ready', rollback: 'ready',
    boot: true, storage: '/tmp/wirehound', free: 65536 };
const rpc = { declare: spec => async () => spec.method === 'apply' ? {error: applyError}
    : spec.object === 'wirehound.manage' ? {...health} : spec.object === 'service'
    ? { wirehound: { instances: { main: instance } } }
    : { 'ipv4-address': [{ address: '192.168.8.1' }] } };
class Form {
    section() { return this; }
    option(type, name, label, help) { return options[name] = {help, values: {}, depends() {}, value(k,v) {this.values[k] = v;}, formvalue: () => network}; }
    lookupOption(name) { return [options[name]]; }
    render() { return Promise.resolve({}); }
}
const E = (tag, props, children) => ({ tag, ...props, style: {}, children });
const page = new Function('view','form','rpc','poll','uci','L','E','_',view)(
    {extend: x => x}, {Map: Form}, rpc, {add(fn, seconds) { if (seconds === 30) healthRefresh = fn; else refresh = fn; }}, uci,
    {resolveDefault: x => x,resource: x => x}, E, x => x.includes('%s') ? {format: v => x.replace('%s', v)} : x);
(async () => {
    const result = await page.render([null, ['sda1','luks:history','luks:../bad']]);
    assert.equal(options.volume.values['luks:history'], '/mnt/history · Encrypted LUKS');
    assert.equal(options.volume.values['luks:../bad'], undefined);
    assert.match(options.volume.help, /6%.*29%.*12%.*75%/);
    const [, facts, , actions, hint] = result.children[1].children;
    const [check, upgrade, rollback] = actions.children;
    await healthRefresh();
    assert.match(facts.textContent, /Dashboard responding.*Boot enabled.*64 MiB free/);
    assert.equal(upgrade.style.display, 'none');
    assert.equal(rollback.textContent, 'Roll back to 1.0.0-r7');
    for (const suffix of ['-', '-r']) {
        const pair = {managed: true, current: '1.0.0' + suffix + '9', previous: '1.0.0' + suffix + '8'};
        for (const dashboard of ['ready', 'stopped']) {
            health = {...pair, dashboard, encrypted: true, storage: '', rollback: 'encrypted'};
            await healthRefresh();
            assert.equal(rollback.style.display, 'none');
            assert.equal(rollback.disabled, true);
            assert.match(facts.textContent, /rollback unavailable.*encrypted history.*keep/i);
            assert.equal(check.disabled, false);
            health = {...pair, dashboard, storage: '/mnt/history/wirehound', rollback: 'ready'};
            await healthRefresh();
            assert.equal(rollback.style.display, '');
            assert.equal(rollback.disabled, false);
            assert.equal(rollback.textContent, 'Roll back to ' + pair.previous);
        }
    }
    // Settings can change on the router after a successful plain-storage poll.
    global.window = {confirm: () => true};
    applyError = 'encrypted';
    await rollback.click();
    assert.equal(rollback.disabled, true);
    assert.match(hint.textContent, /encrypted history/);
    for (const reason of ['installer', undefined]) {
        health = {...health, rollback: reason};
        await healthRefresh();
        assert.equal(rollback.style.display, 'none');
        assert.match(facts.textContent, /verified standalone installer/);
    }
    health = {...health, rollback: 'settings'};
    await healthRefresh();
    assert.equal(rollback.style.display, 'none');
    assert.match(facts.textContent, /saved settings/i);
    health = {managed: false, encrypted: true, dashboard: 'stopped', storage: ''};
    await healthRefresh();
    assert.match(facts.textContent, /unlock and mount/);
    assert.doesNotMatch(facts.textContent, /RAM history/);
    health = { managed: true, dashboard: 'updating', result: 'running' };
    await healthRefresh();
    assert.equal(check.disabled, true);
    assert.match(facts.textContent, /Updating packages/);
    assert.doesNotMatch(facts.textContent, /unreachable|disabled|unavailable/i);
    health = { managed: true, dashboard: 'stopped', pending: true };
    await healthRefresh();
    assert.match(facts.textContent, /Free space unavailable/);
    assert.equal(rollback.style.display, 'none');
    assert.equal(check.disabled, true);
    health = { managed: false, dashboard: 'ready' };
    await healthRefresh();
    assert.equal(check.style.display, 'none');
    const [, status, link] = result.children[0].children;
    await refresh();
    assert.equal(link.href, 'http://192.168.8.1:8787/');
    assert.equal(status.textContent, 'Running');
    network = 'guest';
    assert.notEqual(options.access.validate('main', 'http'), true);
    assert.equal(options.access.validate('main', 'loopback'), true);
    assert.notEqual(options.access.validate('main', 'password'), true);
    instance.env.WIREHOUND_LAN_MODE = 'password';
    await refresh();
    assert.equal(link.href, 'https://192.168.8.1:8787/');
    global.window = {crypto: require('node:crypto').webcrypto};
    global.location = {protocol: 'http:'};
    const field = options._password;
    options.access.formvalue = () => 'password';
    field.formvalue = () => 'synthetic lab password';
    await assert.rejects(field.parse('main'), /HTTPS/);
    location.protocol = 'https:';
    field.formvalue = () => 'too short';
    await assert.rejects(field.parse('main'), /12 characters/);
    field.formvalue = () => 'synthetic lab password';
    await field.parse('main');
    assert.match(verifier, /^[0-9a-f]{96}$/);
    const retained = verifier;
    field.formvalue = () => '';
    await field.parse('main');
    assert.equal(verifier, retained);
    instance.env = {};
    await refresh();
    assert.equal(link.style.display, 'none');
    instance.running = false;
    await refresh();
    assert.equal(status.textContent, 'Stopped');
    console.log('PASS LuCI controls, access restrictions, status and dashboard link');
})();
