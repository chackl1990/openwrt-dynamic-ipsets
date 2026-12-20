import { cursor } from 'uci';
import { unlink } from 'fs';
import { acquire, snapshot, save, transitions } from './status.uc';
import { parseEntry, expire, update } from './model.uc';
import { reconcile, sync } from './firewall.uc';
import { begin, receive } from './dns.uc';
import { localRecords } from './localdns.uc';
import { tick } from './countries.uc';

let countries = {};
const config = 'dynamic_ipsets';
const statusFile = '/var/run/dynamic-ipsets/status.json';
let lock = acquire(statusFile);
if (!lock) die('Another process owns the firewall sets');
let previous = snapshot(statusFile);
let running = true, reload = true, pending = [], cache = {}, groups, targets, options;
signal('SIGTERM', () => { running = false; });
signal('SIGHUP', () => { reload = true; });
signal('SIGPIPE', 'ignore');

function now() {
	let t = clock(true);
	return t[0] + t[1] / 1000000000.0;
}

function configure() {
	let db = cursor('/etc/config', '/var/run/dynamic-ipsets');
	if (!db.load(config) || !db.load('firewall')) die('Cannot read UCI configuration');
	let g = db.get_all(config, 'global') || {};
	function number(k, fallback, min, max) {
		let n = int(g[k]);
		return n >= min && n <= max && match(g[k], /^[0-9]+$/) ? n : fallback;
	}
	options = {
		primary: iptoarr(g.primary) ? g.primary : '127.0.0.1',
		backup: iptoarr(g.backup) ? g.backup : '1.1.1.1',
		timeout: number('timeout', 5, 1, 120), retry: number('retry', 60, 1, 86400),
		grace: number('grace', 3600, 0, 604800),
		minutes: g.mode == 'custom' ? number('minutes', 1, 1, 525600) : 0
	};
	let next = {};
	groups = {};
	db.foreach(config, 'set', s => {
		let key = s['.name'];
		if (!match(key, /^[a-z][a-z0-9_]{0,20}$/)) return;
		let group = groups[key] = { enabled: s.enabled != '0', entries: [], queries: [],
			allow: s.failure_policy === 'allow', grace: options.grace,
			sources: [s.entry, s.country] };
		for (let raw in (type(s.entry) == 'string' ? [s.entry] : s.entry)) {
			let e = parseEntry(raw);
			if (!e) group.error = 'Invalid entry: ' + raw;
			else push(group.entries, e);
		}
		if (!group.enabled || group.error) return;
		for (let e in group.entries) {
			if (!e.host) continue;
			for (let family in [4, 6]) {
				let id = e.host + '/' + family;
				let q = next[id] ??= cache[id] || { host: e.host, family, addresses: [] };
				q.due = 0;
				q.onReload = false;
				push(group.queries, q);
			}
		}
	});
	cache = next;
	if (length(cache)) {
		let records = localRecords(db, cache);
		for (let id, q in cache)
			q.expected = records[q.host]?.[q.family];
	}
	let plan = reconcile(db, groups);
	let selected = {};
	for (let key, group in groups) {
		group.countries = [];
		if (!group.enabled || group.error) continue;
		let codes = db.get(config, key, 'country') || [];
		if (type(codes) == 'string') codes = split(codes, / +/);
		if (length(filter(codes, code => !match(code, /^[A-Z]{2}$/)))) {
			group.error = 'Invalid country code';
			continue;
		}
		for (let code in codes) {
			let c = selected[code] ??= countries[code] || { code, due: 0 };
			if (index(group.countries, c) < 0) push(group.countries, c);
		}
	}
	countries = selected;
	targets = plan.targets;
	if (plan.changed) {
		// A table flush can leave named sets intact. Empty retired sets first
		// and destroy only the definitions that belonged to this service.
		for (let name in plan.removed) sync(name, {}, false);
		if (system(['fw4', 'reload']) != 0)
			warn('fw4 reload failed, check firewall configuration\n');
		else
			for (let name in plan.removed)
				system(['nft', 'destroy', 'set', 'inet', 'fw4', name]);
	}
}

function publish(t) {
	let status = {};
	for (let key, g in groups) {
		let error = g.error, count = 0, fallback = {}, armed = {};
		for (let name in g.names) {
			if (!targets[name].ok) error = 'Cannot update ' + name;
			let target = targets[name];
			count += target.count || 0;
			if (target.fallback) fallback[target.family] = target.fallback;
			if (target.ok && target.count && g.allow) armed[target.family] = true;
		}
		status[key] = {
			enabled: g.enabled, error, count, names: g.names, fallback, armed, sources: g.sources,
			countries: map(g.countries, c => ({
				code: c.code, updated: c.updated, error: c.error,
				v4: c.blocks?.[4].count || 0, v6: c.blocks?.[6].count || 0
			})),
			dns: map(g.queries, q => ({
				host: q.host, family: q.family, addresses: q.addresses, updated: q.updated,
				ttl: q.ttl, server: q.server, error: q.error,
				onReload: q.onReload, remaining: q.onReload ? null : q.due > t ? int(q.due-t+0.999) : 0
			}))
		};
	}
	let current = { heartbeat: int(t), sets: status };
	transitions(previous, current);
	save(statusFile, current);
	previous = current;
}

function start(q, server, t) {
	let p = begin(q, server, options.timeout, t);
	if (p) push(pending, p);
	else if (server != options.backup) start(q, options.backup, t);
	else update(q, { error: 'DNS unreachable' }, t, options);
}

let check = 0, report = 0, download = 0;
while (running) {
	if (reload) {
		reload = false;
		for (let p in pending) p.sock.close();
		pending = [];
		configure();
		check = report = 0;
	}
	let t = now(), wait = 1;
	if (t >= download) {
		tick(countries, t, statusFile);
		download = t + 1;
	}
	for (let id, q in cache) {
		expire(q, t, options.grace);
		if (q.due != null && q.due <= t && length(pending) < 64) {
			q.due = null;
			start(q, options.primary, t);
		}
		if (q.due > t && q.due-t < wait) wait = q.due-t;
	}
	for (let name, target in targets)
		if (target.last != null || t >= check) sync(name, target, t >= check, t);
	if (t >= check) check = t+5;
	if (t >= report) {
		publish(t);
		report = t+1;
		gc();
	}
	for (let p in pending)
		if (p.deadline-t < wait) wait = p.deadline-t;
	receive(pending, wait > 0 ? int(wait*1000+0.999) : 0);
	t = now();
	let active = pending;
	pending = [];
	for (let p in active) {
		if (!p.result && p.deadline > t) {
			push(pending, p);
			continue;
		}
		p.sock.close();
		if (!p.result && p.q.server != options.backup)
			start(p.q, options.backup, t);
		else
			update(p.q, p.result || { error: 'DNS timeout' }, t, options);
	}
}
for (let name in targets) sync(name, {}, false);
transitions(previous, { sets: {} });
unlink(statusFile);
