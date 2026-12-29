'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require ui';

const callConnections = rpc.declare({
	object: 'luci.sf21-npu',
	method: 'getConnections',
	params: [ 'limit' ],
	expect: { '': {} }
});

const FETCH_LIMIT = 500;	/* connections with the most bytes */
const SHOW_LIMIT = 100;		/* rows in the table */

function fmtRate(bps) {
	if (bps == null || bps < 0)
		return '-';

	if (bps >= 1e6)
		return '%.1f Mbit/s'.format(bps / 1e6);

	return (bps >= 1e3) ? '%.0f kbit/s'.format(bps / 1e3) : '%.0f bit/s'.format(bps);
}

function fmtBytes(n) {
	return '%1024.1mB'.format(n || 0);
}

/* conntrack prints IPv6 addresses in full: 2001:0db8:0000:... -> 2001:db8:: */
function shortV6(addr) {
	const w = String(addr).split(':').map((x) => parseInt(x, 16).toString(16));
	let best = -1, len = 0;

	if (w.length != 8 || w.some((x) => x == 'NaN'))
		return addr;

	for (let i = 0; i < 8; i++) {
		let j = i;

		while (j < 8 && w[j] == '0')
			j++;

		if (j - i > len && j - i > 1) {
			best = i;
			len = j - i;
		}

		i = Math.max(i, j - 1);
	}

	if (best < 0)
		return w.join(':');

	return w.slice(0, best).join(':') + '::' + w.slice(best + len).join(':');
}

function hostPort(v6, addr, port) {
	if (!addr)
		return '-';

	if (v6)
		addr = shortV6(addr);

	if (!port)
		return addr;

	return v6 ? '[%s]:%d'.format(addr, port) : '%s:%d'.format(addr, port);
}

function volume(bytes, packets) {
	return N_(packets || 0, '%s, %d packet', '%s, %d packets').format(fmtBytes(bytes), packets || 0);
}

function connKey(c) {
	return [ c.proto, c.src, c.sport, c.dst, c.dport ].join(' ');
}

return view.extend({
	prev: null,
	filter: '',

	load() {
		return callConnections(FETCH_LIMIT);
	},

	/* bits per second of both directions, from the previous poll */
	rates(res) {
		const now = Date.now();
		const prev = this.prev;
		const byKey = {};

		if (prev) {
			const dt = (now - prev.time) / 1000;

			for (let c of (res.list || [])) {
				const o = prev.list[connKey(c)];

				if (o && dt > 0) {
					c.tx_rate = Math.max(c.tx_bytes - o.tx_bytes, 0) * 8 / dt;
					c.rx_rate = Math.max(c.rx_bytes - o.rx_bytes, 0) * 8 / dt;
				}
			}
		}

		for (let c of (res.list || []))
			byKey[connKey(c)] = c;

		this.prev = { time: now, list: byKey };
	},

	matches(c) {
		const f = this.filter.trim().toLowerCase();

		if (!f)
			return true;

		return [ c.proto, c.src, c.dst, c.nat_src, c.nat_dst,
		         String(c.sport), String(c.dport), String(c.nat_sport), String(c.nat_dport),
		         c.hw ? 'npu' : 'software' ]
			.some((s) => s && s.toLowerCase().indexOf(f) >= 0);
	},

	renderSummary(res, list) {
		const all = res.list || [];
		const hw = all.filter((c) => c.hw).length;
		let tx = 0, rx = 0;

		for (let c of all) {
			tx += c.tx_rate || 0;
			rx += c.rx_rate || 0;
		}

		const items = [
			E('div', {}, _('Offloaded connections: %d (NPU %d, software flowtable %d)').format(res.total || 0, hw, all.length - hw)),
			E('div', {}, _('All of them: upload %s, download %s').format(fmtRate(tx), fmtRate(rx)))
		];

		if ((res.total || 0) > all.length)
			items.push(E('div', {}, _('Only the %d connections with the most bytes are counted here.').format(all.length)));

		if (all.length && !all.some((c) => c.acct))
			items.push(E('div', { 'class': 'alert-message warning' },
				_('Connection accounting is off, so there are no counters. Set net.netfilter.nf_conntrack_acct to 1.')));

		if (list.length > SHOW_LIMIT)
			items.push(E('div', {}, _('The table shows the %d fastest of %d matching connections.').format(SHOW_LIMIT, list.length)));

		return E('div', {}, items);
	},

	renderTable(list) {
		const table = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Protocol')),
				E('th', { 'class': 'th' }, _('Source')),
				E('th', { 'class': 'th' }, _('Destination')),
				E('th', { 'class': 'th', 'title': _('From the source to the destination') }, _('Upload')),
				E('th', { 'class': 'th', 'title': _('From the destination to the source') }, _('Download')),
				E('th', { 'class': 'th' }, _('Forwarded by'))
			])
		]);

		if (!list.length) {
			table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td' }, E('em', {}, _('No offloaded connections')))
			]));

			return table;
		}

		for (let c of list.slice(0, SHOW_LIMIT)) {
			const src = [ hostPort(c.v6, c.src, c.sport) ];
			const dst = [ hostPort(c.v6, c.dst, c.dport) ];

			/* source NAT (masquerading) and destination NAT (port forwards) */
			if (c.nat_src && (c.nat_src != c.src || c.nat_sport != c.sport))
				src.push(E('br'), E('small', {}, _('as %s').format(hostPort(c.v6, c.nat_src, c.nat_sport))));

			if (c.nat_dst && (c.nat_dst != c.dst || c.nat_dport != c.dport))
				dst.push(E('br'), E('small', {}, _('to %s').format(hostPort(c.v6, c.nat_dst, c.nat_dport))));

			table.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, '%s %s'.format(c.v6 ? 'IPv6' : 'IPv4', (c.proto || '').toUpperCase())),
				E('td', { 'class': 'td' }, src),
				E('td', { 'class': 'td' }, dst),
				E('td', { 'class': 'td' }, [ E('strong', {}, fmtRate(c.tx_rate)), E('br'),
					E('small', {}, volume(c.tx_bytes, c.tx_packets)) ]),
				E('td', { 'class': 'td' }, [ E('strong', {}, fmtRate(c.rx_rate)), E('br'),
					E('small', {}, volume(c.rx_bytes, c.rx_packets)) ]),
				E('td', { 'class': 'td' }, c.hw ? _('NPU') : _('CPU (software flowtable)'))
			]));
		}

		return table;
	},

	update(res) {
		this.rates(res);
		this.last = res;
		this.redraw();
	},

	redraw() {
		const res = this.last || {};
		const list = (res.list || []).filter((c) => this.matches(c));

		/* fastest first; before the second poll, most bytes first */
		list.sort((a, b) =>
			((b.tx_rate || 0) + (b.rx_rate || 0)) - ((a.tx_rate || 0) + (a.rx_rate || 0)) ||
			(b.tx_bytes + b.rx_bytes) - (a.tx_bytes + a.rx_bytes));

		dom.content(document.getElementById('npu-conn-summary'), this.renderSummary(res, list));
		dom.content(document.getElementById('npu-conn-table'), this.renderTable(list));
	},

	render(res) {
		const filter = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': _('Filter by address, port, protocol or "npu"'),
			'style': 'width:100%;max-width:30em',
			'input': ui.createHandlerFn(this, (ev) => {
				this.filter = ev.target.value;
				this.redraw();
			})
		});

		const view = E('div', {}, [
			E('h2', {}, _('Offloaded connections')),
			E('div', { 'class': 'cbi-map-descr' }, [
				_('Connections that bypass the normal packet path: forwarded by the NPU, or by the CPU in the software flowtable. The counters come from the connection tracking table. For connections in the NPU the flowtable adds the hardware counters about once a second, so the numbers include the traffic the CPU never sees.'),
				E('br'), E('br'),
				_('The NPU has counters for 512 connections at a time; further connections still work, but their counters only show the packets the CPU handled. Rates are averages since the previous refresh. Upload is the direction from the source of the connection, usually the device in the local network.')
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'style': 'margin-bottom:1em' }, filter),
				E('div', { 'id': 'npu-conn-summary', 'style': 'margin-bottom:1em' }),
				E('div', { 'id': 'npu-conn-table' })
			])
		]);

		requestAnimationFrame(() => this.update(res));

		poll.add(() => callConnections(FETCH_LIMIT).then((r) => this.update(r)), 3);

		return view;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
