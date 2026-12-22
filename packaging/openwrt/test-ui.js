// Exercise the LuCI view against a synthetic service and netifd response.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const view = readFileSync(__dirname + '/wirehound.js', 'utf8');
let refresh, network = 'lan';
const options = {};
const instance = {
    running: true, command: ['monitor', '--listen', '127.0.0.1:8787'],
    env: { WIREHOUND_HTTPS_LAN: '192.168.8.1/24', WIREHOUND_LAN_MODE: 'http' }
};
const rpc = { declare: spec => async () => spec.object === 'service'
    ? { wirehound: { instances: { main: instance } } }
    : { 'ipv4-address': [{ address: '192.168.8.1' }] } };
class Form {
    section() { return this; }
    option(type, name) { return options[name] = {value() {}, formvalue: () => network}; }
    lookupOption(name) { return [options[name]]; }
    render() { return Promise.resolve({}); }
}
const E = (tag, props, children) => ({ tag, ...props, style: {}, children });
const page = new Function('view','form','rpc','poll','uci','L','E','_',view)(
    {extend: x => x}, {Map: Form}, rpc, {add: fn => refresh = fn}, {load() {}},
    {resolveDefault: x => x,resource: x => x}, E, x => x);
(async () => {
    const result = await page.render();
    const [, status, link] = result.children[0].children;
    await refresh();
    assert.equal(link.href, 'http://192.168.8.1:8787/');
    assert.equal(status.textContent, 'Running');
    network = 'guest';
    assert.notEqual(options.access.validate('main', 'http'), true);
    assert.equal(options.access.validate('main', 'loopback'), true);
    instance.env = {};
    await refresh();
    assert.equal(link.style.display, 'none');
    instance.running = false;
    await refresh();
    assert.equal(status.textContent, 'Stopped');
    console.log('PASS LuCI controls, access restrictions, status and dashboard link');
})();
