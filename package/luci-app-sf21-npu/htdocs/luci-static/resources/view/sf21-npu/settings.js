'use strict';
'require view';
'require form';
'require rpc';
'require uci';

const callStatus = rpc.declare({
	object: 'luci.sf21-npu',
	method: 'getStatus',
	params: [ 'voltage' ],
	expect: { '': {} }
});

function validateWeights(section_id, value) {
	if (value == null || value === '')
		return true;

	const w = value.trim().split(/\s+/);

	if (w.length == 3 && w.every((x) => /^[0-9]+$/.test(x) && +x >= 1 && +x <= 100))
		return true;

	return _('Expecting three weights 1-100 for the high, normal and low class, e.g. "4 2 1"');
}

/* common names of the DSCP values */
const DSCP = [
	'EF', 'VA', 'CS7', 'CS6', 'CS5', 'CS4', 'CS3', 'CS2', 'CS1', 'CS0', 'LE',
	'AF41', 'AF42', 'AF43', 'AF31', 'AF32', 'AF33', 'AF21', 'AF22', 'AF23', 'AF11', 'AF12', 'AF13'
];

function validateDscp(section_id, value) {
	if (value == null || value === '' || DSCP.indexOf(value) >= 0 || (/^[0-9]{1,2}$/.test(value) && +value <= 63))
		return true;

	return _('Expecting a DSCP name such as EF, or a number 0-63');
}

function validateRate(section_id, value) {
	if (value == null || value === '' || (/^[0-9]+(\.[0-9]+)?$/.test(value) && +value >= 0.1 && +value <= 10000))
		return true;

	return _('Expecting a rate of 0.1-10000 Mbit/s, or nothing for no limit');
}

/* show "any" instead of "none" for empty match fields in the table */
function anyText(section_id) {
	const v = this.cfgvalue(section_id);

	return (v != null && v !== '') ? this.textvalue_orig(section_id) : E('em', {}, _('any'));
}

function matchField(o) {
	o.textvalue_orig = o.textvalue;
	o.textvalue = anyText;
	o.placeholder = _('any');

	return o;
}

/* show "no limit" for an empty rate */
function rateText(section_id) {
	const v = this.cfgvalue(section_id);

	return (v != null && v !== '') ? '%s Mbit/s'.format(v) : E('em', {}, _('no limit'));
}

return view.extend({
	load() {
		return Promise.all([
			callStatus(false),
			uci.load('network')
		]);
	},

	/* "eth4 (wan)" style labels */
	portLabel(port) {
		const names = [];
		let bridge = null;

		uci.sections('network', 'device', (s) => {
			if (s.type == 'bridge' && L.toArray(s.ports).indexOf(port) >= 0)
				bridge = s.name;
		});

		uci.sections('network', 'interface', (s) => {
			if (s.device == port || (bridge && s.device == bridge))
				names.push(s['.name']);
		});

		return names.length ? '%s (%s)'.format(port, names.join(', ')) : port;
	},

	/* what the NPU runs on the configured ports right now */
	renderState(st) {
		const rows = [];
		const f = st.flows || {};

		for (let p of (st.ports || [])) {
			const q = p.tc ? p.tc.qdisc : [];

			if (!q.length && !(p.tc && p.tc.filters))
				continue;

			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, this.portLabel(p.name)),
				E('td', { 'class': 'td left' }, [
					q.length ? q.map((x) => '%s %s'.format(x.kind, x.offloaded ? _('(hardware)') : _('(software)'))).join(' / ') : '',
					(p.tc && p.tc.filters) ? E('br') : '',
					(p.tc && p.tc.filters) ? _('%d of %d filters in hardware').format(p.tc.filters_hw, p.tc.filters) : ''
				])
			]));
		}

		if (f.limited != null)
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, _('Rate limits in the NPU')),
				E('td', { 'class': 'td left' }, f.limits_off
					? _('%d connection directions limited, %d connections forwarded by the CPU for their limits').format(f.limited, f.limits_off)
					: _('%d connection directions limited').format(f.limited))
			]));

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Current state')),
			rows.length ? E('table', { 'class': 'table' }, rows)
			            : E('em', {}, _('No queueing disciplines or filters on the NPU ports.'))
		]);
	},

	renderOffload() {
		const m = new form.Map('firewall', _('NPU settings'),
			_('The NPU (Siflower DPNS network processor) forwards bridged traffic and offloaded connections without the CPU, at the full rate of the ports. Everything on this page also works without it, with the CPU.'));
		let s, o;

		s = m.section(form.TypedSection, 'defaults', _('Connection offloading'),
			_('Routed and NATed connections (IPv4 NAT and IPv6 routing, also over VLANs and PPPoE) go into the NPU through the netfilter flowtable. The first packets of every connection, and traffic to the router itself, are always handled by the CPU. These options are the ones of the firewall settings.'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'flow_offloading', _('Software flow offloading'),
			_('Forwards established connections through a fast path of the kernel, skipping most of the firewall.'));

		o = s.option(form.Flag, 'flow_offloading_hw', _('Hardware flow offloading'),
			_('Puts established connections into the NPU. Needed for the NPU to forward routed traffic, and for the rate limits below to be applied in hardware.'));
		o.depends('flow_offloading', '1');

		return m;
	},

	render([ st ]) {
		let m, s, o;

		m = new form.Map('sf21-npu-qos', _('Hardware QoS and rate limits'),
			_('Prioritization, shaping and rate limits done by the NPU. The settings become standard tc queueing disciplines and filters on the NPU ports, which the NPU driver offloads; what it cannot offload stays in software and still works, with the CPU.'));

		s = m.section(form.NamedSection, 'globals', 'globals', _('General'));
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enable'),
			_('Applies the ports, classes and rate limits below. It replaces the queueing discipline of the configured ports and adds filters to the ingress and egress of all NPU ports.'));
		o.rmempty = false;

		/* ports */
		s = m.section(form.GridSection, 'port', _('Ports'),
			_('Egress shaping and scheduling of a port. Every port has three classes: high, normal and low; unclassified traffic is normal. Shape the WAN port a little below the upload rate of the line to keep the queue in the router, where the classes take effect.'));
		s.addremove = true;
		s.anonymous = false;
		s.nodescriptions = true;
		s.addbtntitle = _('Add port');

		o = s.option(form.ListValue, 'device', _('Port'));
		for (let p of (st.ports || []))
			o.value(p.name, this.portLabel(p.name));
		o.rmempty = false;

		o = s.option(form.Value, 'rate', _('Rate limit (Mbit/s)'),
			_('Egress rate of the port for all traffic, 0 = no limit. The NPU shapes it (tbf).'));
		o.datatype = 'range(0,2500)';
		o.placeholder = '0';
		o.default = '0';

		o = s.option(form.ListValue, 'sched', _('Scheduler'),
			_('Strict priority: a busy higher class starves the lower ones. Weighted: the classes share the rate by their weights when all are busy. None: only the rate limit.'));
		o.value('prio', _('Strict priority'));
		o.value('ets', _('Weighted (ETS)'));
		o.value('none', _('None (rate limit only)'));
		o.default = 'prio';

		o = s.option(form.Value, 'weights', _('Weights (high normal low)'),
			_('Bandwidth shares of the three classes when all of them are busy'));
		o.placeholder = '4 2 1';
		o.default = '4 2 1';
		o.validate = validateWeights;
		o.depends('sched', 'ets');

		/* classes */
		s = m.section(form.GridSection, 'class', _('Classes'),
			_('Packets entering any NPU port that match all given fields get the class, which selects their queue at the egress port, and can get a new DSCP class. Fields left empty match anything. The first matching rule wins. The NPU has 16 rules for all classes; the others stay in software, for traffic the CPU forwards.') + '<br />' +
			_('Setting the DSCP class: the NPU replaces the upper 3 bits of the DSCP (the class selector) and keeps the lower 3 bits and ECN, so it can for example mark the traffic of a game console for the Wi-Fi priority (WMM) or clear the class of traffic from the internet, but not set a full DSCP value such as EF. In hardware, a rule sets the queue and the DSCP class only to the same value: high = 6, normal = 0, low = 1; other combinations are applied by the CPU.'));
		s.addremove = true;
		s.anonymous = false;
		s.sortable = true;
		s.nodescriptions = true;
		s.addbtntitle = _('Add class');

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = o.enabled;
		o.editable = true;

		o = s.option(form.ListValue, 'priority', _('Class'),
			_('The queue of matching packets at the egress port'));
		o.value('high', _('High'));
		o.value('normal', _('Normal'));
		o.value('low', _('Low'));
		o.value('none', _('Unchanged'));
		o.default = 'high';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			if (value == 'none' && !this.section.formvalue(section_id, 'dscp_class'))
				return _('Set a class, a DSCP class or both');

			return true;
		};

		o = s.option(form.ListValue, 'dscp_class', _('Set DSCP class'),
			_('Replaces the upper 3 bits of the DSCP of matching packets'));
		o.value('', _('unchanged'));
		for (let c = 0; c <= 7; c++)
			o.value(String(c), _('%d (CS%d, %d)').format(c, c, c * 8));
		o.textvalue = function(section_id) {
			const v = this.cfgvalue(section_id);

			return (v != null && v !== '') ? 'CS%s'.format(v) : E('em', {}, _('unchanged'));
		};

		o = matchField(s.option(form.ListValue, 'proto', _('Protocol')));
		o.value('', _('any'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.value('icmp', 'ICMP');
		o.value('icmpv6', 'ICMPv6');

		o = matchField(s.option(form.Value, 'src_ip', _('Source address')));
		o.datatype = 'or(ipaddr("nomask"),cidr)';

		o = matchField(s.option(form.Value, 'dest_ip', _('Destination address')));
		o.datatype = 'or(ipaddr("nomask"),cidr)';

		o = matchField(s.option(form.Value, 'src_port', _('Source port')));
		o.datatype = 'port';
		o.depends('proto', 'tcp');
		o.depends('proto', 'udp');

		o = matchField(s.option(form.Value, 'dest_port', _('Destination port')));
		o.datatype = 'port';
		o.depends('proto', 'tcp');
		o.depends('proto', 'udp');

		o = matchField(s.option(form.Value, 'dscp', _('DSCP'),
			_('Matches the full DSCP of the packet as it arrives')));
		for (let name of DSCP)
			o.value(name);
		o.validate = validateDscp;

		/* rate limits */
		s = m.section(form.GridSection, 'limit', _('Rate limits'),
			_('Limits the upload and download rate of a host or a network, for example 192.168.1.50 or 192.168.1.0/24, or of the whole router when the address is empty. All connections that match an entry share its rates: a network gets one limit for all its hosts; add an entry per host to limit every host on its own. The protocol and remote port limit only that kind of traffic, for example TCP port 443.') + '<br />' +
			_('The NPU drops what exceeds a limit on the connections it forwards; it counts about 24 bytes more per packet than the rate, and lets a new connection send one second of its rate at once. The CPU applies the limits to the first packets of every connection and to the traffic the NPU does not forward, such as traffic between two LAN ports.') + '<br />' +
			_('A connection has one limit per direction in hardware: a connection that matches two entries (a host inside a limited network, for example), or whose upload and download limits are paired differently for other connections, is forwarded by the CPU, which applies all limits exactly. Give each host or network one entry with both rates.'));
		s.addremove = true;
		s.anonymous = false;
		s.nodescriptions = true;
		s.addbtntitle = _('Add rate limit');

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = o.enabled;
		o.editable = true;

		o = matchField(s.option(form.Value, 'address', _('Host or network'),
			_('IPv4 or IPv6 address or network on the LAN side. Empty: all traffic, IPv4 and IPv6 sharing the limits (two limits, one per IP version, if a protocol is given).')));
		o.datatype = 'or(ipaddr("nomask"),cidr)';

		o = matchField(s.option(form.ListValue, 'proto', _('Protocol')));
		o.value('', _('any'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');

		o = matchField(s.option(form.Value, 'remote_port', _('Remote port'),
			_('Port of the other end of the connection, e.g. 443 for HTTPS servers')));
		o.datatype = 'port';
		o.depends('proto', 'tcp');
		o.depends('proto', 'udp');

		o = s.option(form.Value, 'upload', _('Upload (Mbit/s)'),
			_('From the host or network to anywhere else; empty: no limit'));
		o.validate = validateRate;
		o.textvalue = rateText;

		o = s.option(form.Value, 'download', _('Download (Mbit/s)'),
			_('From anywhere else to the host or network; empty: no limit'));
		o.validate = function(section_id, value) {
			if (!value && !this.section.formvalue(section_id, 'upload'))
				return _('Set an upload rate, a download rate or both');

			return validateRate(section_id, value);
		};
		o.textvalue = rateText;

		return Promise.all([ this.renderOffload().render(), m.render() ]).then(([ offload, node ]) => {
			node.appendChild(this.renderState(st));

			return E('div', {}, [ offload, node ]);
		});
	}
});
