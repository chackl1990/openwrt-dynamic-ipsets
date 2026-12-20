'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require fs';
'require poll';
'require validation';

// Country directories available in ipverse/country-ip-blocks.
const countryCodes = 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ CA CD CF CG CH CI CK CL CM CN CO CR CU CV CW CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(' ');
const regions = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['en'], { type: 'region' }) : null;
const countryName = code => regions ? regions.of(code) + ' (' + code + ')' : code;

function validateEntry(section, value) {
	if (!value) return true;
	const parts = value.split(/[-/]/);
	const ip = s => validation.parseIPv4(s) || validation.parseIPv6(s);
	const a = ip(parts[0]);
	if (!a) {
		const host = value.replace(/\.$/, '');
		if (host.length <= 253 && !/^[\d.]+$/.test(host) &&
		    host.split('.').every(s => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(s)))
			return true;
	} else if (parts.length === 1) {
		return true;
	} else if (parts.length === 2) {
		if (value.includes('/'))
			return /^(0|[1-9]\d{0,2})$/.test(parts[1]) && +parts[1] <= (a.length === 4 ? 32 : 128)
				|| 'Invalid prefix length';
		const b = ip(parts[1]);
		if (b && b.length === a.length) {
			const i = a.findIndex((v, i) => v !== b[i]);
			return i < 0 || a[i] < b[i] || 'The range must be in ascending order';
		}
	}
	return 'Enter an IPv4 or IPv6 address, network, range or DNS name';
}

function statusPanel(panel) {
	return fs.read('/var/run/dynamic-ipsets/status.json').then(JSON.parse).then(data => {
		const alerts = [];
		const rows = [E('tr', { class: 'tr table-titles' },
			['Set', 'Active entries', 'State', 'DNS name or country', 'Type', 'Addresses or networks', 'TTL', 'Next attempt', 'Last success', 'Resolver']
				.map(label => E('th', { class: 'th' }, label)))];
		for (const [id, set] of Object.entries(data.sets)) {
			for (const [family, policy] of Object.entries(set.fallback || {})) {
				const open = policy === 'allow';
				alerts.push(E('div', { class: open ? 'alert-message error' : 'alert-message warning',
					role: 'alert', style: open ? 'background:#a31515;color:white;padding:0.75em' : '' },
					[document.createTextNode(id + ' [dyn] IPv' + family + ' — ' +
						(data.watchdog ? 'Watchdog' : 'Source failure') +
						(open ? ' — ALLOW ALL: any source can match this set.' : ' — Block all'))]));
			}
			const sources = set.dns.concat((set.countries || []).map(c => ({
				host: countryName(c.code), country: true, updated: c.updated,
				addresses: c.v4 || c.v6 ? [c.v4 + ' IPv4', c.v6 + ' IPv6'] : [],
				error: c.error, server: 'IPverse'
			})));
			for (const q of sources.length ? sources : [{}]) {
				const state = set.error || (!set.enabled ? 'Disabled' :
					q.error ? q.error + (q.addresses.length ? ' (stale)' : '') :
					q.host && !q.updated ? (q.country ? 'Downloading' : 'Resolving') :
					q.family && !q.addresses.length ? 'No records' : 'Active');
				const cells = [id + ' [dyn]', String(set.count), state, q.host, q.country ? 'Country' : q.family && (q.family === 4 ? 'A' : 'AAAA'),
					q.addresses?.join(', '), q.ttl != null && q.ttl + ' s',
					q.onReload ? 'On config change' : q.remaining != null && q.remaining + ' s', q.updated && new Date(q.updated * 1000).toLocaleString(), q.server];
				rows.push(E('tr', { class: 'tr' }, cells.map(v =>
					E('td', { class: 'td' }, [document.createTextNode(v || '—')]))));
			}
		}
		panel.replaceChildren(...alerts, E('p', {}, 'Router snapshot: ' + new Date(data.timestamp * 1000).toLocaleString()),
			rows.length > 1 ? E('table', { class: 'table' }, rows) : E('p', {}, 'No sets configured.'));
	}).catch(() => { panel.textContent = 'Service status unavailable.'; });
}

return view.extend({
	load() {
		return Promise.all([uci.load('dynamic_ipsets'), uci.load('firewall')]);
	},

	render() {
		const m = new form.Map('dynamic_ipsets', 'Dynamic IP Sets',
			'After Save & Apply, select the matching _v4_dyn or _v6_dyn set under Firewall → Port Forwards → Advanced Settings → Use ipset. Empty and disabled sets match no sources.');
		const sets = m.section(form.GridSection, 'set', 'Source sets',
			'Use 1–21 lowercase letters, digits or underscores, starting with a letter.');
		sets.anonymous = false;
		sets.addremove = true;
		sets.sectiontitle = id => id + ' [dyn]';
		const add = sets.handleAdd, remove = sets.handleRemove;
		sets.handleAdd = function(ev, name) {
			if (!/^[a-z][a-z0-9_]{0,20}$/.test(name) || uci.get('dynamic_ipsets', name))
				return ui.addNotification(null, E('p', {}, 'Invalid or duplicate set name.'));
			const names = [name + '_v4_dyn', name + '_v6_dyn'];
			if (uci.sections('firewall').some(s => names.includes(s.name) || names.some(n => s['.name'] === 'dips_' + n)))
				return ui.addNotification(null, E('p', {}, 'This firewall name is already in use.'));
			return add.call(this, ev, name);
		};
		sets.handleRemove = function(id, ev) {
			const names = [id + '_v4_dyn', id + '_v6_dyn'];
			const ref = uci.sections('firewall').find(s => [].concat(s.ipset || []).some(v =>
				names.includes(v.trim().replace(/^!\s*/, '').split(/[\s,]/)[0])));
			if (ref)
				return ui.addNotification(null, E('p', {}, [document.createTextNode(
					'Remove the firewall reference first: ' + (ref.name || ref['.name']))]));
			return remove.call(this, id, ev);
		};
		let o = sets.option(form.Flag, 'enabled', 'Enabled');
		o.default = '1';
		o.rmempty = false;
		sets.option(form.Value, 'description', 'Description');
		o = sets.option(form.ListValue, 'failure_policy', 'Failure policy',
			'Applies separately to IPv4 and IPv6 after all usable sources for that family are lost to errors. Disabled and intentionally empty sets stay closed.');
		o.value('block', 'Block all (default)');
		o.value('allow', 'Allow all');
		o.default = 'block';
		o.rmempty = false;
		o = sets.option(form.DummyValue, '_risk', 'Security warning');
		o.modalonly = true;
		o.depends('failure_policy', 'allow');
		o.cfgvalue = () => 'Allow all can expose every port forward using this set to the entire Internet during a source or service failure.';
		o = sets.option(form.DynamicList, 'entry', 'Addresses, networks, ranges and DNS names',
			'Examples: 10.1.0.1, 10.0.0.1/24, 10.0.0.1-10.0.1.253, 2001:db8::/64, any.dyndns.example');
		o.validate = validateEntry;
		o.modalonly = true;
		o = sets.option(form.MultiValue, 'country', 'Countries',
			'Allow all IPv4 and IPv6 networks registered in any selected country, in addition to the entries above. IPverse lists update daily. Registration may differ from actual location.');
		o.modalonly = true;
		o.dropdown_size = 10;
		o.placeholder = 'No countries selected';
		for (const code of countryCodes.sort((a, b) => countryName(a).localeCompare(countryName(b), 'en')))
			o.value(code, countryName(code));
		o = sets.option(form.DummyValue, '_countries', 'Countries');
		o.modalonly = false;
		o.cfgvalue = id => L.toArray(uci.get('dynamic_ipsets', id, 'country')).join(', ') || '—';
		o = sets.option(form.DummyValue, '_count', 'Entries');
		o.modalonly = false;
		o.cfgvalue = id => String(L.toArray(uci.get('dynamic_ipsets', id, 'entry')).length);

		const dns = m.section(form.NamedSection, 'global', 'settings', 'DNS settings',
			'The backup receives queries only if the primary does not respond. A and AAAA records refresh independently.');
		function field(key, label, initial, datatype) {
			const f = dns.option(form.Value, key, label);
			f.default = initial;
			f.datatype = datatype;
			f.rmempty = false;
			return f;
		}
		field('primary', 'Primary DNS', '127.0.0.1', 'ipaddr("nomask")');
		field('backup', 'Backup DNS', '1.1.1.1', 'ipaddr("nomask")');
		field('timeout', 'DNS timeout (seconds)', '5', 'and(uinteger,range(1,120))');
		field('retry', 'Retry interval (seconds)', '60', 'and(uinteger,range(1,86400))');
		field('grace', 'Keep stale addresses (seconds)', '3600', 'and(uinteger,range(0,604800))');
		o = dns.option(form.ListValue, 'mode', 'Refresh interval');
		o.value('ttl', 'Automatic (DNS TTL)');
		o.value('custom', 'Custom interval');
		o.default = 'ttl';
		o.rmempty = false;
		field('minutes', 'Interval (whole minutes)', '5', 'and(uinteger,range(1,525600))').depends('mode', 'custom');

		const panel = E('div', { style: 'overflow-x:auto' });
		poll.add(() => statusPanel(panel), 3);
		return Promise.all([m.render(), statusPanel(panel)]).then(([formNode]) =>
			E('div', {}, [formNode, E('h3', {}, 'Live status'), panel]));
	}
});
