'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require uci';

var services = rpc.declare({ object: 'service', method: 'list', params: ['name', 'verbose'], expect: { '': {} } });
var lan = rpc.declare({ object: 'network.interface.lan', method: 'status', expect: { '': {} } });

return view.extend({
	load: function() {
		return uci.load('wirehound');
	},

	render: function() {
		var m = new form.Map('wirehound', _('Wirehound'),
			_('Passive traffic monitoring. Traffic history is stored in RAM and disappears on reboot.'));
		var s = m.section(form.NamedSection, 'main', 'wirehound');
		s.addremove = false;

		var status = E('strong', {}, _('Checking service…'));
		var link = E('a', { 'class': 'btn cbi-button-action', 'style': 'display:none', 'target': '_blank', 'rel': 'noopener noreferrer' }, _('Open dashboard'));
		function update() {
			return Promise.all([services('wirehound', true), L.resolveDefault(lan(), {})]).then(function(data) {
				var svc = data[0].wirehound;
				var live = svc && svc.instances && svc.instances.main;
				var env = live && live.env || {};
				var subnet = env.WIREHOUND_HTTPS_LAN || '';
				var ip = (data[1]['ipv4-address'] || [])[0];
				var cmd = live && live.command || [];
				var listen = cmd[cmd.indexOf('--listen') + 1] || '';
				var port = /^127\.0\.0\.1:([0-9]+)$/.exec(listen);
				status.textContent = live && live.running ? _('Running') : _('Stopped');
				link.style.display = 'none';
				if (live && live.running && port && ip && subnet.split('/')[0] === ip.address && env.WIREHOUND_LAN_MODE === 'http') {
					link.href = 'http://' + ip.address + ':' + port[1] + '/';
					link.style.display = '';
				}
			}).catch(function() {
				status.textContent = _('Status unavailable');
				link.style.display = 'none';
			});
		}

		var o = s.option(form.Flag, 'enabled', _('Monitor now and at boot'));
		o.rmempty = false;
		o = s.option(form.ListValue, 'network', _('Network'), _('Uses the active Ethernet bridge. Hardware acceleration can hide traffic.'));
		o.value('lan', _('Main LAN'));
		o.value('guest', _('Guest network · local access only'));
		o = s.option(form.ListValue, 'access', _('Dashboard access'), _('HTTP is unencrypted. Anyone on the main LAN can use the dashboard. Never expose it to the internet.'));
		o.value('loopback', _('Router only · SSH tunnel'));
		o.value('http', _('Trusted main LAN · HTTP'));
		o.validate = function(section, value) {
			return value === 'http' && m.lookupOption('network', section)[0].formvalue(section) !== 'lan'
				? _('Choose router-only access for guest monitoring.') : true;
		};
		o = s.option(form.Value, 'port', _('Dashboard port'));
		o.datatype = 'range(1024,65535)';
		o.rmempty = false;
		o.placeholder = '8787';

		return m.render().then(function(formNode) {
			poll.add(update, 15);
			update();
			return E('div', {}, [
				E('div', { 'class': 'cbi-section', 'style': 'display:flex;align-items:center;gap:1em;flex-wrap:wrap' }, [
					E('img', { 'src': L.resource('wirehound/hound.svg'), 'alt': '', 'width': '44', 'height': '44' }),
					status, link
				]),
				formNode,
				E('p', {}, _('Header monitoring · 96 bytes per frame. Full inspection engines are unavailable in this build.'))
			]);
		});
	}
});
