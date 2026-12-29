'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require uci';

var services = rpc.declare({ object: 'service', method: 'list', params: ['name', 'verbose'], expect: { '': {} } });
var systemInfo = rpc.declare({ object: 'system', method: 'info', expect: { '': {} } });
var lan = rpc.declare({ object: 'network.interface.lan', method: 'status', expect: { '': {} } });

var volumes = rpc.declare({ object: 'wirehound.setup', method: 'volumes', expect: { volumes: [] } });
var health = rpc.declare({ object: 'wirehound.manage', method: 'health', expect: { '': {} } });
var checkFeed = rpc.declare({ object: 'wirehound.manage', method: 'check', expect: { '': {} } });
var applyRevision = rpc.declare({
	object: 'wirehound.manage', method: 'apply', params: ['action', 'current', 'target'], expect: { '': {} }
});

function maintenance() {
	var facts = E('p'), hint = E('p', { role: 'status' });
	var snapshot, candidate, busy = false;
	var check = E('button', { type: 'button', 'class': 'btn', click: checkUpdates }, _('Check for updates'));
	var upgrade = E('button', { type: 'button', 'class': 'btn cbi-button-apply', click: function() { apply('upgrade', candidate); } });
	var rollback = E('button', { type: 'button', 'class': 'btn', click: function() { return apply('rollback', snapshot.previous); } });
	var version = E('strong');
	function rollbackProblem(data) {
		if (!data || !data.managed || !data.previous) return '';
		if (data.rollback === 'pending')
			return _('Apply or revert pending Wirehound changes before updating.');
		if (data.rollback === 'settings')
			return _('Rollback unavailable. Check saved settings and the history location.');
		if (data.rollback === 'encrypted')
			return _('Rollback unavailable for encrypted history. Keep this revision or use a verified LUKS-compatible target.');
		if (data.rollback !== 'ready')
			return _('Rollback unavailable with this saved installer. Use a verified standalone installer with rollback protection or upgrade directly to a newer guarded release.');
		return '';
	}
	function controls() {
		var managed = snapshot && snapshot.managed;
		var canRollback = managed && snapshot.previous && !rollbackProblem(snapshot);
		// LuCI themes can override the browser's default [hidden] display rule.
		check.style.display = managed ? '' : 'none';
		upgrade.style.display = managed && candidate ? '' : 'none';
		rollback.style.display = canRollback ? '' : 'none';
		check.disabled = upgrade.disabled = busy || !!(snapshot && (snapshot.result === 'running' || snapshot.pending));
		rollback.disabled = check.disabled || !canRollback;
		if (candidate) upgrade.textContent = _('Update to ') + candidate;
		if (canRollback) rollback.textContent = _('Roll back to ') + snapshot.previous;
	}
	async function refresh() {
		if (busy) return;
		try {
			var data = await health();
			if (busy) return;
			if (!data.dashboard) throw new Error();
			if (snapshot && snapshot.current !== data.current) candidate = null;
			snapshot = data;
			if (data.result === 'running') {
				facts.textContent = _('Updating packages. Health checks will resume automatically.');
				version.textContent = hint.textContent = '';
				candidate = null;
				controls();
				return;
			}
			var items = [
				data.dashboard === 'ready' ? _('Dashboard responding') : data.dashboard === 'stopped' ? _('Dashboard stopped') : _('Dashboard unreachable'),
				data.boot ? _('Boot enabled') : _('Boot disabled'),
				data.encrypted ? (data.storage ? _('Encrypted LUKS') + ' · ' + data.storage : _('Encrypted storage unavailable · unlock and mount the drive')) :
					data.storage === '/tmp/wirehound' ? _('RAM history') : data.storage || _('Storage unavailable'),
				Number.isFinite(data.free) ? Math.floor(data.free / 1024) + _(' MiB free') : _('Free space unavailable')
			];
			if (data.hardware === '1') items.push(_('Hardware offloading can hide traffic'));
			else if (data.offload === '1') items.push(_('Flow offloading can hide traffic'));
			var problem = rollbackProblem(data);
			if (problem) items.push(problem);
			facts.textContent = items.join(' · ');
			version.textContent = data.managed ? _('Managed revision ') + data.current : _('Use the original installation method for updates.');
			if (data.pending && data.rollback !== 'pending') facts.textContent += ' · ' + _('Apply or revert pending Wirehound changes before updating.');
			if (data.result === 'interrupted') facts.textContent += ' · ' + _('Update interrupted. Verify the installed packages over SSH before retrying.');
			if (data.result === 'failed') facts.textContent += ' · ' + _('The last package operation failed. Check the installed revision and dashboard.');
		} catch (err) {
			snapshot = candidate = null;
			facts.textContent = _('Health unavailable');
			version.textContent = '';
		}
		controls();
	}
	async function checkUpdates() {
		busy = true;
		candidate = null;
		controls();
		hint.textContent = _('Checking the signed private feed…');
		try {
			var result = await checkFeed();
			if (!result.target || result.current !== snapshot.current) throw new Error();
			if (result.target !== result.current) candidate = result.target;
			hint.textContent = candidate ? _('Update available. Save changes before updating.') : _('This revision is current.');
		} catch (err) {
			hint.textContent = _('Could not verify an update. Check connectivity, free space and pending settings.');
		} finally {
			busy = false;
			controls();
		}
	}
	async function apply(action, target) {
		if (!target || !snapshot || busy) return;
		if (action === 'rollback' && rollbackProblem(snapshot)) return;
		var prompt = action === 'rollback' ? _('Roll back to %s? Older controls may require SSH for future updates.') : _('Update to %s?');
		if (!window.confirm(prompt.format(target) + ' ' + _('Monitoring will pause. Save edits first and back up persistent history.'))) return;
		busy = true;
		controls();
		hint.textContent = _('Applying packages. Keep the router powered on.');
		try {
			var result = await applyRevision(action, snapshot.current, target);
			if (action === 'rollback' && ['encrypted', 'settings', 'installer', 'pending'].includes(result.error)) {
				snapshot.rollback = result.error;
				hint.textContent = rollbackProblem(snapshot);
				busy = false;
				controls();
				return;
			}
			if (!result.accepted) throw new Error();
			var missed = 0;
			for (var i = 0; i < 90; i++) {
				await new Promise(function(resolve) { setTimeout(resolve, 2000); });
				var state = await L.resolveDefault(health(), {});
				missed = state.current ? 0 : missed + 1;
				if (missed >= 5) break;
				if (state.result === 'failed' || state.result === 'interrupted') throw new Error();
				if (state.current === target && state.result === 'complete') {
					location.reload();
					return;
				}
			}
		} catch (err) {
			hint.textContent = _('Could not confirm the change. Reload and check the installed version before retrying.');
			busy = false;
			candidate = null;
			await refresh();
			return;
		}
		busy = false;
		candidate = null;
		await refresh();
		hint.textContent = _('Reload LuCI to verify the installed version. An older release may no longer offer these controls.');
	}
	controls();
	poll.add(refresh, 30);
	refresh();
	return E('div', { 'class': 'cbi-section', id: 'wh-health', style: 'overflow-wrap:anywhere' }, [
		E('h3', {}, _('Service health and updates')), facts, version,
		E('div', { style: 'display:flex;flex-wrap:wrap;gap:.75em;margin-top:1em' }, [check, upgrade, rollback]), hint
	]);
}

async function makeVerifier(value) {
	if (location.protocol !== 'https:' || !window.crypto.subtle)
		throw new Error(_('Open LuCI over HTTPS to set a password.'));
	var bytes = new TextEncoder().encode(value);
	if (Array.from(value).length < 12 || bytes.length > 128)
		throw new Error(_('Use at least 12 characters and at most 128 bytes.'));
	var salt = window.crypto.getRandomValues(new Uint8Array(16));
	var key = await window.crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveBits']);
	var hash = await window.crypto.subtle.deriveBits({
		name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: 600000
	}, key, 256);
	return Array.from(salt).concat(Array.from(new Uint8Array(hash)))
		.map(function(b) { return b.toString(16).padStart(2, '0'); }).join('');
}

return view.extend({
	load: function() {
		return Promise.all([uci.load('wirehound'), L.resolveDefault(volumes(), [])]);
	},

	render: function(loaded) {
		if (uci.get('wirehound', 'main', 'setup_pending') === '1' && uci.get('wirehound', 'main', 'enabled') === '0') {
			this.handleSave = this.handleSaveApply = this.handleReset = null;
			return L.require('wirehound.setup').then(function(wizard) {
				return wizard.render(makeVerifier);
			});
		}
		var m = new form.Map('wirehound', _('Wirehound'),
			_('Passive traffic monitoring. The default RAM history clears on reboot.'));
		var s = m.section(form.NamedSection, 'main', 'wirehound');
		s.addremove = false;

		var details = E('span', {}, '');
		var memory = E('span', {}, '');
		var status = E('strong', {}, _('Checking service…'));
		var link = E('a', { 'class': 'btn cbi-button-action', 'style': 'display:none', 'target': '_blank', 'rel': 'noopener noreferrer' }, _('Open dashboard'));
		function update() {
			return Promise.all([services('wirehound', true), L.resolveDefault(lan(), {}), L.resolveDefault(systemInfo(), {})]).then(function(data) {
				var svc = data[0].wirehound;
				var live = svc && svc.instances && svc.instances.main;
				var env = live && live.env || {};
				var subnet = env.WIREHOUND_HTTPS_LAN || '';
				var ip = (data[1]['ipv4-address'] || [])[0];
				var cmd = live && live.command || [];
				var listen = cmd[cmd.indexOf('--listen') + 1] || '';
				var device = cmd.indexOf('--interface');
				var mem = data[2].memory;
				memory.textContent = mem && Number.isFinite(mem.available)
					? _('Router memory available') + ': ' + Math.floor(mem.available / 1048576) + ' MiB'
					: _('Router memory unavailable');
				details.textContent = live && live.running && device >= 0 ? cmd[device + 1] : '';
				var port = /^127\.0\.0\.1:([0-9]+)$/.exec(listen);
				status.textContent = live && live.running ? _('Running') : _('Stopped');
				link.style.display = 'none';
				if (live && live.running && port && ip && subnet.split('/')[0] === ip.address && ['http', 'password'].indexOf(env.WIREHOUND_LAN_MODE) >= 0) {
					link.href = (env.WIREHOUND_LAN_MODE === 'password' ? 'https://' : 'http://') + ip.address + ':' + port[1] + '/';
					link.style.display = '';
				}
			}).catch(function() {
				status.textContent = _('Status unavailable');
				details.textContent = memory.textContent = '';
				link.style.display = 'none';
			});
		}

		var o = s.option(form.Flag, 'enabled', _('Monitor now and at boot'));
		o.rmempty = false;
		var choices = (loaded && Array.isArray(loaded[1]) ? loaded[1] : []).filter(function(id) {
			return typeof id === 'string' && /^(luks:)?[a-zA-Z0-9_-]+$/.test(id);
		});
		var currentVolume = uci.get('wirehound', 'main', 'volume');
		o = s.option(form.ListValue, 'volume', _('History location'),
			_('Unlock and mount a LUKS drive first. Encrypted storage added 6% elapsed time with AES acceleration and 29% without it in the Linux VM test. CPU time rose 12% and 75% respectively. Router results vary. Changing location does not copy history. A missing or locked drive prevents startup.'));
		o.value('', _('Router RAM · clears on reboot'));
		choices.forEach(function(id) {
			o.value(id, '/mnt/' + id.replace(/^luks:/, '') + ' · ' + (id.startsWith('luks:') ? _('Encrypted LUKS') : _('Persistent')));
		});
		if (currentVolume && choices.indexOf(currentVolume) < 0)
			o.value(currentVolume, _('Selected drive unavailable · keep selection'));
		o = s.option(form.ListValue, 'network', _('Network'), _('Uses the active Ethernet bridge. Software and hardware flow offloading can hide traffic.'));
		o.value('lan', _('Main LAN'));
		o.value('guest', _('Guest network · local access only'));
		o = s.option(form.ListValue, 'access', _('Dashboard access'), _('HTTP is unencrypted. Anyone on the main LAN can use the dashboard. Never expose it to the internet.'));
		o.value('loopback', _('Router only · SSH tunnel'));
		o.value('password', _('Password · HTTPS'));
		o.value('http', _('Trusted main LAN · HTTP'));
		o.validate = function(section, value) {
			return value !== 'loopback' && m.lookupOption('network', section)[0].formvalue(section) !== 'lan'
				? _('Choose router-only access for guest monitoring.') : true;
		};
		// This virtual field never stores the password in UCI or in LuCI changes.
		o = s.option(form.Value, '_password', _('Dashboard password'),
			_('Use HTTPS for LuCI. Enter at least 12 characters, up to 128 bytes. Leave blank to keep an existing password. The dashboard uses a self-signed certificate.'));
		o.password = true;
		o.depends('access', 'password');
		o.cfgvalue = function() { return ''; };
		o.remove = function() {};
		o.parse = async function(section) {
			if (m.lookupOption('access', section)[0].formvalue(section) !== 'password')
				return;
			var value = this.formvalue(section) || '';
			if (!value && /^[a-f0-9]{96}$/.test(uci.get('wirehound', section, 'verifier') || ''))
				return;
			uci.set('wirehound', section, 'verifier', await makeVerifier(value));
		};
		o = s.option(form.Value, 'port', _('Dashboard port'));
		o.datatype = 'range(1024,65535)';
		o.rmempty = false;
		o.placeholder = '8787';

		return m.render().then(function(formNode) {
			var panel = maintenance();
			poll.add(update, 15);
			update();
			return E('div', {}, [
				E('div', { 'class': 'cbi-section', 'style': 'display:flex;align-items:center;gap:1em;flex-wrap:wrap' }, [
					E('img', { 'src': L.resource('wirehound/hound.svg'), 'alt': '', 'width': '44', 'height': '44' }),
					status, link, details, memory
				]),
				panel, formNode,
				E('p', {}, _('Lite profile · Use the dashboard to check traffic visibility and capture losses.'))
			]);
		});
	}
});
