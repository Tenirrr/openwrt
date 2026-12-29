'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require uci';

const callStatus = rpc.declare({
	object: 'luci.sf21-npu',
	method: 'getStatus',
	params: [ 'voltage' ],
	expect: { '': {} }
});

const VOLTAGE_EVERY = 10;	/* polls; every voltage read takes ~140 ms */

function fmtRate(bps) {
	if (bps == null || bps < 0)
		return '-';

	return (bps >= 1e6) ? '%.1f Mbit/s'.format(bps / 1e6) : '%.0f kbit/s'.format(bps / 1e3);
}

function row(label, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '33%' }, [ label ]),
		E('td', { 'class': 'td left' }, [ value ])
	]);
}

/* "tbf (hardware) / prio (hardware)" */
function qdiscText(tc) {
	if (!tc || !tc.qdisc.length)
		return E('em', {}, _('none'));

	return tc.qdisc.map((q) => '%s %s'.format(q.kind,
		q.offloaded ? _('(hardware)') : _('(software)'))).join(' / ');
}

function filterText(tc) {
	if (!tc || !tc.filters)
		return E('em', {}, _('none'));

	return _('%d of %d in hardware').format(tc.filters_hw, tc.filters);
}

return view.extend({
	prev: null,
	polls: 0,
	voltage: {},

	load() {
		return Promise.all([
			callStatus(true),
			uci.load('firewall'),
			uci.load('network')
		]);
	},

	/* port or bridge device -> logical interface name ("lan", "wan") */
	netName(port) {
		const dev = port.master || port.name;
		const names = [];

		uci.sections('network', 'interface', (s) => {
			if (s.device == dev)
				names.push(s['.name']);
		});

		return names.length ? '%s (%s)'.format(names.join(', '), dev) : (port.master || '-');
	},

	renderOffload(st) {
		const fw = uci.get_first('firewall', 'defaults');
		const sw = fw && fw.flow_offloading == '1';
		const hw = sw && fw.flow_offloading_hw == '1';
		const fdb = st.fdb || {};
		const mr = st.mroutes || {};

		return E('table', { 'class': 'table' }, [
			row(_('NPU driver'), st.driver ? _('loaded') : E('strong', {}, _('not loaded'))),
			row(_('Hardware flow offloading'), hw
				? E('strong', {}, _('enabled'))
				: E('span', {}, [
					E('strong', {}, sw ? _('disabled (software offloading only)') : _('disabled')), ' ',
					E('a', { 'href': L.url('admin/network/firewall') }, _('enable in Firewall settings'))
				])),
			row(_('Bridge FDB entries switched by the NPU'),
				'%d / %d'.format(fdb.offloaded || 0, fdb.total || 0)),
			row(_('Multicast routes forwarded by the NPU'), (mr.total && mr.offloaded == null)
				? _('%d routes, install ip-full to see which are offloaded').format(mr.total)
				: '%d / %d'.format(mr.offloaded || 0, mr.total || 0))
		]);
	},

	renderFlows(st, cpu) {
		const f = st.flows || {};
		const hw = (f.hw4 || 0) + (f.hw6 || 0), sw = (f.sw4 || 0) + (f.sw6 || 0);

		return E('table', { 'class': 'table' }, [
			row(_('Offloaded to the NPU'), '%d (IPv4 %d, IPv6 %d)'.format(hw, f.hw4 || 0, f.hw6 || 0)),
			row(_('Software flowtable'), '%d (IPv4 %d, IPv6 %d)'.format(sw, f.sw4 || 0, f.sw6 || 0)),
			row(_('All tracked connections'), (f.count != null) ? '%d / %d'.format(f.count, f.max) : '-'),
			row(_('CPU load'), (cpu != null) ? '%.1f %%'.format(cpu) : '-')
		]);
	},

	renderSensors(st) {
		const s = st.sensors || {};
		const v = this.voltage;

		return E('table', { 'class': 'table' }, [
			row(_('SoC temperature'), (s.temp != null) ? '%.1f °C'.format(s.temp / 1000) : '-'),
			row(_('Voltage monitor input 1'), (v.in1 != null) ? '%d mV'.format(v.in1) : '-'),
			row(_('Voltage monitor input 2'), (v.in2 != null) ? '%d mV'.format(v.in2) : '-')
		]);
	},

	renderPorts(st, rates) {
		const table = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Port')),
				E('th', { 'class': 'th' }, _('Network')),
				E('th', { 'class': 'th' }, _('Link')),
				E('th', { 'class': 'th' }, _('RX rate')),
				E('th', { 'class': 'th' }, _('TX packets')),
				E('th', { 'class': 'th', 'title': _('Received traffic handled by the CPU instead of the NPU: traffic to the router itself and the first packets of new connections') }, _('RX to the CPU')),
				E('th', { 'class': 'th' }, _('NPU drops')),
				E('th', { 'class': 'th' }, _('Queueing')),
				E('th', { 'class': 'th' }, _('Filters'))
			])
		]);

		for (let p of (st.ports || [])) {
			const r = rates[p.name] || {};
			const n = p.npu || {};

			table.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, E('strong', {}, p.name)),
				E('td', { 'class': 'td' }, this.netName(p)),
				E('td', { 'class': 'td' }, p.up
					? ((p.speed > 0) ? '%d Mbit/s %s'.format(p.speed, p.duplex == 'full' ? _('full duplex') : _('half duplex')) : _('up'))
					: _('no link')),
				E('td', { 'class': 'td' }, fmtRate(r.rx)),
				E('td', { 'class': 'td' }, (r.txpps != null) ? _('%d/s').format(r.txpps) : '-'),
				E('td', { 'class': 'td' }, fmtRate(r.cpu)),
				E('td', { 'class': 'td' }, (p.npu != null)
					? '%d'.format((n.npu_rx_dropped || 0) + (n.npu_rx_rate_limited || 0) + (n.npu_tx_dropped || 0))
					: '-'),
				E('td', { 'class': 'td' }, qdiscText(p.tc)),
				E('td', { 'class': 'td' }, filterText(p.tc))
			]));
		}

		return table;
	},

	/* port rates from the NPU byte counter (all traffic), netdev counters otherwise */
	rates(st) {
		const now = Date.now();
		const rates = {};

		if (this.prev) {
			const dt = (now - this.prev.time) / 1000;
			const prevPorts = {};

			for (let p of (this.prev.st.ports || []))
				prevPorts[p.name] = p;

			for (let p of (st.ports || [])) {
				const o = prevPorts[p.name];

				if (!o || dt <= 0)
					continue;

				const rx = (p.npu && o.npu) ? p.npu.npu_rx_bytes - o.npu.npu_rx_bytes
				                            : p.rx_bytes - o.rx_bytes;

				/* the NPU counts the bytes it receives, but only the packets it sends */
				rates[p.name] = {
					rx: rx * 8 / dt,
					cpu: (p.rx_bytes - o.rx_bytes) * 8 / dt,
					txpps: (p.npu && o.npu) ? (p.npu.npu_tx_packets - o.npu.npu_tx_packets) / dt : null
				};
			}
		}

		this.prev = { time: now, st };

		return rates;
	},

	update(st) {
		const prev = this.prev;
		let cpu = null;

		if (st.sensors && st.sensors.in1 !== undefined)
			this.voltage = { in1: st.sensors.in1, in2: st.sensors.in2 };

		if (prev) {
			const c0 = prev.st.cpu, c1 = st.cpu;

			if (c0 && c1 && c1.total > c0.total)
				cpu = 100 * (1 - (c1.idle - c0.idle) / (c1.total - c0.total));
		}

		const rates = this.rates(st);

		const box = (id, content) => {
			const el = document.getElementById(id);

			if (el)
				dom.content(el, content);
		};

		box('npu-offload', this.renderOffload(st));
		box('npu-flows', this.renderFlows(st, cpu));
		box('npu-sensors', this.renderSensors(st));
		box('npu-ports', this.renderPorts(st, rates));
	},

	render([ st ]) {
		const view = E('div', {}, [
			E('h2', {}, _('NPU offload')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Status of the Siflower DPNS network processor. Offloaded connections and bridged traffic are forwarded by the NPU without the CPU. The RX rate of a port is taken from the NPU counters and includes the offloaded traffic; "RX to the CPU" is the part of it the CPU handles, such as traffic to the router itself.')),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Offload')), E('div', { 'id': 'npu-offload' }) ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Connections')), E('div', { 'id': 'npu-flows' }) ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Ports')), E('div', { 'id': 'npu-ports' }) ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('SoC sensors')), E('div', { 'id': 'npu-sensors' }) ])
		]);

		requestAnimationFrame(() => this.update(st));

		poll.add(() => {
			const voltage = (++this.polls % VOLTAGE_EVERY) == 0;

			return callStatus(voltage).then((s) => this.update(s));
		}, 3);

		return view;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
