'use strict';
'require form';
'require poll';
'require rpc';
'require uci';
'require view';
'require tools.widgets as widgets';

const callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: ['name'],
	expect: { '': {} }
});

function getServiceStatus() {
	return L.resolveDefault(callServiceList('ua2f-rs'), {}).then(function(res) {
		try {
			const instances = res['ua2f-rs'].instances || {};
			return Object.values(instances).some(function(inst) {
				return inst && inst.running === true;
			});
		} catch (e) {
			return false;
		}
	});
}

function renderStatus(isRunning) {
	const color = isRunning ? 'green' : 'red';
	const stateText = isRunning ? _('RUNNING') : _('NOT RUNNING');
	return String.format(
		'<em><span style="color:%s"><strong>UA2F-RS %s</strong></span></em>',
		color,
		stateText
	);
}

return view.extend({
	render: function() {
		let m, s, o;

		m = new form.Map(
			'ua2f_rs',
			_('UA2F-RS'),
			_('High-performance Rust User-Agent rewriter with Aya eBPF TC fast-path and Connmark-gated Netfilter Flowtable hardware/software offload.')
		);

		s = m.section(form.TypedSection);
		s.anonymous = true;
		s.render = function() {
			poll.add(function() {
				return L.resolveDefault(getServiceStatus(), false).then(function(running) {
					const el = document.getElementById('ua2f_rs_status');
					if (el)
						el.innerHTML = renderStatus(running);
				});
			});

			return E('div', { class: 'cbi-section', id: 'status_bar' }, [
				E('p', { id: 'ua2f_rs_status' }, _('Collecting data…'))
			]);
		};

		s = m.section(form.NamedSection, 'main', 'ua2f_rs');
		s.tab('general', _('General Settings'));
		s.tab('offload', _('eBPF & Flowtable Offload'));
		s.tab('l3_desync', _('L3/L4 & DPI Desync'));

		// --- General Settings ---
		o = s.taboption('general', form.Flag, 'enabled', _('Enable'));
		o.rmempty = false;

		o = s.taboption(
			'general',
			form.Value,
			'custom_ua',
			_('Custom User-Agent'),
			_('Leave empty to replace every User-Agent character with repeated "F" (recommended zero-fingerprint mode).')
		);
		o.placeholder = 'FFFF...';
		o.rmempty = true;

		o = s.taboption(
			'general',
			form.Value,
			'queues',
			_('Worker Queues'),
			_('Number of parallel NFQUEUE worker threads.')
		);
		o.datatype = 'range(1,16)';
		o.default = '4';
		o.rmempty = false;

		o = s.taboption(
			'general',
			form.Value,
			'queue_start',
			_('Starting NFQUEUE Number')
		);
		o.datatype = 'port';
		o.default = '10010';
		o.rmempty = false;

		o = s.taboption(
			'general',
			form.Flag,
			'verbose',
			_('Verbose Logging'),
			_('Output per-flow classification and rewrite logs to system log.')
		);
		o.default = '0';

		o = s.taboption('general', form.Button, '_check_ua', _('Check User-Agent'));
		o.inputtitle = _('Open UA Test Page');
		o.inputstyle = 'apply';
		o.onclick = function() {
			window.open('http://ua-check.stagoh.com/', '_blank');
		};

		// --- eBPF & Flowtable Offload ---
		o = s.taboption(
			'offload',
			form.Flag,
			'ebpf_enabled',
			_('Enable eBPF TC Fast-Path'),
			_('Rewrite single-packet HTTP GET/HEAD User-Agents directly in kernel TC hook (automatically falls back to NFQUEUE if unsupported).')
		);
		o.default = '1';

		o = s.taboption(
			'offload',
			widgets.DeviceSelect,
			'lan_iface',
			_('LAN Interface'),
			_('Interface where the eBPF TC hook attaches and whose bridge ports enter flowtable offload.')
		);
		o.default = 'br-lan';
		o.nocreate = false;
		o.noaliases = true;

		o = s.taboption('offload', form.ListValue, 'ebpf_dir', _('TC Hook Direction'));
		o.value('ingress', _('Ingress (LAN -> Router, Recommended)'));
		o.value('egress', _('Egress'));
		o.default = 'ingress';
		o.depends('ebpf_enabled', '1');

		o = s.taboption(
			'offload',
			form.Flag,
			'handle_fw',
			_('Auto Configure Firewall Rules'),
			_('Automatically manage nftables NFQUEUE dispatch, eBPF mark sync, and Connmark-gated flowtable rules.')
		);
		o.default = '1';

		o = s.taboption(
			'offload',
			form.Flag,
			'bypass_443',
			_('Bypass HTTPS (Port 443)'),
			_('Skip NFQUEUE inspection for TCP port 443 and allow immediate hardware/software flowtable offload.')
		);
		o.default = '1';
		o.depends('handle_fw', '1');

		o = s.taboption(
			'offload',
			form.Flag,
			'bypass_intranet',
			_('Bypass Private Intranet Traffic'),
			_('Do not rewrite HTTP User-Agent for RFC1918/CGNAT private destination addresses.')
		);
		o.default = '1';
		o.depends('handle_fw', '1');

		o = s.taboption(
			'offload',
			form.ListValue,
			'flow_offload',
			_('Flowtable Offload Mode'),
			_('Delay TCP offload until UA2F-RS classifies the connection as non-HTTP (mark 43) or rewritten HTTP close (mark 45), preventing premature SYN-ACK offload.')
		);
		o.value('auto', _('Auto (Coordinate with fw4 / HW PPE -> SW fallback)'));
		o.value('hardware', _('Hardware Offload (PPE / NPU with SW fallback)'));
		o.value('software', _('Software Flow Offload Only'));
		o.value('none', _('Disabled (NFQUEUE + eBPF Only)'));
		o.default = 'auto';
		o.depends('handle_fw', '1');

		o = s.taboption(
			'offload',
			form.Value,
			'flow_devices',
			_('Custom Flowtable Devices'),
			_('Optional comma/space-separated physical netdevs (e.g. "lan1, lan2, wan"). Leave empty for automatic discovery.')
		);
		o.placeholder = _('Auto-detect');
		o.rmempty = true;
		o.depends('flow_offload', 'auto');
		o.depends('flow_offload', 'hardware');
		o.depends('flow_offload', 'software');

		// --- L3/L4 & DPI Desync ---
		o = s.taboption('l3_desync', form.Value, 'ttl', _('Fixed IP TTL'), _('Set 1-255 to normalize IPv4 TTL / IPv6 Hop Limit (0 = disabled). Disables flowtable offload when active.'));
		o.datatype = 'range(0,255)';
		o.default = '0';

		o = s.taboption('l3_desync', form.Flag, 'ipid_zero', _('Zero IPv4 Identification'), _('Set IPv4 ID field to 0. Disables flowtable offload when active.'));
		o.default = '0';

		o = s.taboption('l3_desync', form.Flag, 'tcp_ts_clear', _('Clear TCP SYN Timestamp'), _('Strip TCP Timestamp option on SYN packets (compatible with hardware offload).'));
		o.default = '0';

		o = s.taboption('l3_desync', form.Value, 'tcp_win', _('TCP SYN Initial Window'), _('Set 1-65535 (e.g. 65535) to normalize SYN initial window (0 = disabled).'));
		o.datatype = 'range(0,65535)';
		o.default = '0';

		o = s.taboption('l3_desync', form.Flag, 'block_quic', _('Block QUIC (UDP/443)'), _('Drop outbound UDP port 443 to force HTTP/TCP fallback.'));
		o.default = '0';

		o = s.taboption('l3_desync', form.Flag, 'desync_reorder', _('Enable Desync Reorder'), _('Split initial TCP payload and send second half first to evade stateful DPI.'));
		o.default = '0';

		o = s.taboption('l3_desync', form.Flag, 'desync_inject', _('Enable Desync Inject'), _('Inject low-TTL fake PSH+ACK packet on SYN-ACK to confuse DPI.'));
		o.default = '0';

		o = s.taboption('l3_desync', form.Value, 'desync_inject_ttl', _('Desync Inject TTL'), _('Set 1-8 for the fake packet TTL (0 = auto).'));
		o.datatype = 'range(0,8)';
		o.default = '3';
		o.depends('desync_inject', '1');

		o = s.taboption('l3_desync', form.Value, 'desync_ports', _('Desync Target Ports'), _('Comma-separated ports (e.g. 80,443). Leave empty for all ports.'));
		o.placeholder = '80,443';
		o.rmempty = true;

		return m.render();
	}
});
