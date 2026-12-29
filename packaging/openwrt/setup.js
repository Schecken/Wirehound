'use strict';
'require baseclass';
'require rpc';

var inspect = rpc.declare({ object: 'wirehound.setup', method: 'inspect', expect: { '': {} } });
var finish = rpc.declare({
	object: 'wirehound.setup', method: 'finish',
	params: ['network', 'volume', 'access', 'verifier', 'port', 'revision'], expect: { '': {} }
});
var board = rpc.declare({ object: 'system', method: 'board', expect: { '': {} } });
var info = rpc.declare({ object: 'system', method: 'info', expect: { '': {} } });

function text(tag, value, attrs) {
	return E(tag, attrs || {}, [document.createTextNode(String(value))]);
}

function facts(rows) {
	return E('dl', { style: 'display:grid;grid-template-columns:minmax(6em,1fr) minmax(0,2fr);gap:.8em 1em;margin:1.4em 0' },
		rows.reduce(function(nodes, row) {
			return nodes.concat(text('dt', row[0]), text('dd', row[1], { style: 'margin:0;font-weight:600;overflow-wrap:anywhere' }));
		}, []));
}

function field(label, control) {
	return E('div', { style: 'margin:1em 0' }, [
		text('label', label, { 'for': control.id, style: 'display:block;font-weight:600;margin-bottom:.4em' }), control
	]);
}

function choice(id, options, value) {
	var el = E('select', { id: id, 'class': 'cbi-input-select', style: 'width:100%;max-width:100%' },
		options.map(function(o) { return text('option', o[1], { value: o[0] }); }));
	el.value = value;
	return el;
}

function input(id, type) {
	return E('input', { id: id, type: type, autocomplete: type === 'password' ? 'new-password' : 'off',
		style: 'box-sizing:border-box;width:100%;max-width:100%' });
}

function memory(value) {
	return Number.isFinite(value) ? Math.floor(value / 1048576) + ' MiB' : _('Unavailable');
}

function storageName(v) {
	return '/mnt/' + v.replace(/^luks:/, '') + ' · ' + (v.startsWith('luks:') ? _('Encrypted LUKS') : _('Persistent'));
}

return baseclass.extend({
	render: function(makeVerifier) {
		var titles = [_('Welcome to Wirehound'), _('Check your router'), _('Choose a network'),
			_('Save traffic history'), _('Secure the dashboard'), _('Review and start')];
		var root = E('div', { 'class': 'cbi-section', id: 'wh-setup', style: 'max-width:42rem;margin:1.5rem auto;padding:clamp(1rem,4vw,2rem);box-sizing:border-box' });
		var step = 0, busy = false, data, networks = [], volumes = [], mem = {}, device = {};
		var network = 'lan', volume = '', access = 'loopback', port = '8787', verifier = '';
		var secure = location.protocol === 'https:' && window.crypto && window.crypto.subtle;
		var errors = {
			changed: _('Settings changed in another session. Reload this page before continuing.'),
			busy: _('Another setup is running. Wait a moment and retry.'),
			volume: _('The drive is no longer available. Check the mount or choose RAM.'),
			network: _('This interface is no longer available. Check your network settings.'),
			port: _('That port is in use. Go back and choose another port.'),
			start: _('The dashboard did not start. Check the selected network, port and storage before retrying.'),
			save: _('Settings could not be saved. Check free space and try again.')
		};

		function networkName(n) {
			return (n.name === 'lan' ? _('Main LAN') : _('Guest network')) + ' · ' + n.device + ' · ' + n.subnet;
		}
		function button(title, handler, primary) {
			return text('button', title, { type: 'button', 'class': 'btn cbi-button ' + (primary ? 'cbi-button-apply' : 'cbi-button-neutral'), click: handler });
		}
		function show() {
			var heading = text('h2', titles[step], { tabindex: '-1', style: 'margin:1em 0 .5em' });
			var content = E('div');
			var notice = E('p', { role: 'alert', style: 'font-weight:600;overflow-wrap:anywhere' });
			var footer = E('div', { style: 'display:flex;justify-content:space-between;gap:.75em;flex-wrap:wrap;margin-top:1.5em' });
			var back = button(step ? _('Back') : _('Set up later'), function() {
				if (busy) return;
				if (!step) { location.assign(L.url('admin/status/overview')); return; }
				step--;
				show();
			});
			var next = button(step === 5 ? _('Start monitoring') : _('Continue'), advance, true);
			footer.append(back, next);
			root.replaceChildren(
				E('div', { style: 'display:flex;align-items:center;gap:.75em;margin-bottom:1em' }, [
					E('img', { src: L.resource('wirehound/hound.svg'), width: '40', height: '40', alt: '' }),
					text('strong', _('Wirehound setup')), text('span', _('Step %d of 6').format(step + 1), { style: 'margin-left:auto' })
				]),
				E('progress', { max: '6', value: String(step + 1), 'aria-label': _('Setup progress'), style: 'display:block;width:100%;height:.5rem' }),
				heading, content, notice, footer
			);
			var select, password, confirm, number;
			if (step === 0) {
				content.append(text('p', _('See which devices use your connection and where their traffic goes. Wirehound records device addresses, destinations, times and traffic volumes on this router.')),
					text('p', _('You’ll choose a network, storage and dashboard access. Monitoring stays off until you select Start monitoring. Your firewall, DNS and routing settings stay unchanged.')));
			}
			if (step === 1) {
				content.append(facts([
					[_('Router'), device.model || _('Unavailable')],
					[_('Firmware'), (device.release || {}).description || _('Unavailable')],
					[_('Memory'), memory(mem.total)], [_('Available now'), memory(mem.available)]
				]), text('p', _('The Lite profile limits memory use. Software and hardware flow offloading can hide traffic.')));
				if (Number.isFinite(mem.total) && mem.total < 384 * 1048576)
					content.append(text('p', _('Memory is limited. Start with the built-in monitor and leave optional inspection engines off.')));
				if (!networks.length) {
					notice.textContent = _('No supported interface is ready. Configure a private LAN or guest network with an IPv4 prefix from /24 to /30, then reload.');
					next.disabled = true;
				}
			}
			if (step === 2) {
				select = choice('wh-network', networks.map(function(n) { return [n.name, networkName(n)]; }), network);
				content.append(field(_('Network to monitor'), select),
					text('p', _('Wirehound listens on one active interface. Guest monitoring allows router-only dashboard access.')));
			}
			if (step === 3) {
				select = choice('wh-storage', [['', _('Router RAM · clears on reboot')]].concat(
					volumes.map(function(v) { return [v, storageName(v)]; })), volume);
				content.append(field(_('History location'), select));
				var storageInfo = text('p', '');
				select.onchange = function() {
					storageInfo.textContent = select.value.startsWith('luks:')
						? _('Unlock and mount this drive before startup. Wirehound stops if it cannot verify encryption. In a Linux VM, writes and queries took 6% longer with AES acceleration and 29% longer without it. CPU time rose 12% and 75% respectively. Router results vary.')
						: select.value
						? _('History survives reboots on this drive. Keep it attached. Monitoring will stop on restart if it is missing. The database is not encrypted.')
						: _('RAM keeps up to one hour of detail and one day of summaries. Rebooting clears this history.');
				};
				select.onchange();
				content.append(storageInfo, text('p', _('Persistent storage requires a private writable ext4 or F2FS drive under /mnt with at least 768 MiB free. For encryption, unlock a LUKS volume first. Setup never formats or migrates a drive.')));
			}
			if (step === 4) {
				var modes = [['loopback', _('Router only · SSH tunnel')]];
				if (network === 'lan' && secure) modes.push(['password', _('Password · HTTPS')]);
				select = choice('wh-access', modes, access);
				number = input('wh-port', 'number');
				number.value = port;
				password = input('wh-password', 'password');
				confirm = input('wh-confirm', 'password');
				var credentials = E('div', {}, [
					field(_('Dashboard password'), password), field(_('Confirm password'), confirm),
					text('p', _('Use at least 12 characters and at most 128 bytes. The dashboard uses a self-signed certificate.'))
				]);
				var hint = text('p', network === 'guest' ? _('Only an SSH tunnel is available for guest monitoring.') :
					secure ? _('Router-only access requires an SSH tunnel. Choose Password for access from the main LAN.') :
					_('Open LuCI over HTTPS to set a dashboard password. An SSH tunnel works with router-only access.'));
				select.onchange = function() {
					credentials.hidden = select.value !== 'password';
					if (credentials.hidden) password.value = confirm.value = '';
				};
				select.onchange();
				content.append(field(_('Dashboard access'), select), hint, credentials, field(_('Dashboard port'), number));
			}
			if (step === 5) {
				content.append(facts([
					[_('Network'), networkName(networks.find(function(n) { return n.name === network; }))],
					[_('Profile'), _('Lite')], [_('Storage'), volume ? storageName(volume) : _('Router RAM')],
					[_('Access'), access === 'password' ? _('Password · HTTPS') : _('Router only · SSH tunnel')],
					[_('Port'), port]
				]), text('p', _('Monitoring will start now and automatically at boot. You can stop it in Services → Wirehound.')));
			}
			if (step) heading.focus();

			async function advance() {
				if (busy) return;
				busy = next.disabled = back.disabled = true;
				notice.textContent = '';
				try {
					if (step === 0) {
						notice.textContent = _('Checking your router…');
						var results = await Promise.all([inspect(), L.resolveDefault(board(), {}), L.resolveDefault(info(), {})]);
						data = results[0];
						if (!data.revision) throw new Error(errors[data.error] || _('Could not inspect the router.'));
						device = results[1]; mem = results[2].memory || {};
						networks = data.networks || []; volumes = data.volumes || [];
						if (!networks.some(function(n) { return n.name === network; }) && networks.length) network = networks[0].name;
						if (volumes.indexOf(volume) < 0) volume = '';
					}
					if (step === 2) {
						network = select.value;
						if (network === 'guest') access = 'loopback';
					}
					if (step === 3) volume = select.value;
					if (step === 4) {
						if (!/^[1-9][0-9]*$/.test(number.value) || +number.value < 1024 || +number.value > 65535)
							throw new Error(_('Enter a port from 1024 to 65535.'));
						port = number.value;
						access = select.value;
						verifier = '';
						if (access === 'password') {
							if (password.value !== confirm.value) throw new Error(_('The passwords do not match.'));
							verifier = await makeVerifier(password.value);
							password.value = confirm.value = '';
						}
					}
					if (step === 5) {
						notice.textContent = _('Starting the service and checking the dashboard…');
						var result = await finish(network, volume, access, verifier, port, data.revision);
						if (!result.ok) throw new Error(errors[result.error] || _('Setup could not finish. Reload to check the current settings.'));
						verifier = '';
						root.replaceChildren(text('h2', _('Monitoring is running')),
							text('p', access === 'password' ? _('Open the dashboard from Services → Wirehound. Check the certificate fingerprint on the router before signing in.') :
								_('Use an SSH tunnel to router port %s. Read the one-time code privately from /tmp/wirehound-run/access.').format(port)),
							button(_('Manage Wirehound'), function() { location.reload(); }, true));
						return;
					}
					step++;
					show();
				} catch (err) {
					notice.textContent = err.message || _('Check the connection to your router and try again.');
				} finally {
					busy = next.disabled = back.disabled = false;
				}
			}
		}
		show();
		return root;
	}
});
