import { guard, inspect } from './trust.uc';
import { cursor } from 'uci';
import { unlink } from 'fs';
import { emergency } from './firewall.uc';
import { acquire, snapshot, save, transitions } from './status.uc';

const path = '/var/run/dynamic-ipsets/status.json';
const started = clock(true)[0];
let running = true;
signal('SIGTERM', () => { running = false; });
signal('SIGPIPE', 'ignore');

function takeover(stop) {
	let lock = acquire(path);
	if (!lock) return false;
	let old = snapshot(path);
	if (!stop && clock(true)[0] - (old.heartbeat ?? started) < 90) return true;
	let db = cursor('/etc/config', '/var/run/dynamic-ipsets');
	let mutex = guard();
	db.load('dynamic_ipsets');
	let trust = stop ? { bad: {}, data: {} } : inspect(db);
	if (!db.load('firewall')) return false;
	let sets = {};
	db.foreach('firewall', 'ipset', rule => {
		let m = match(rule.name, /^([a-z][a-z0-9_]{0,20})_v([46])_dyn$/);
		if (!m || rule['.name'] != 'dips_' + rule.name || rule.comment != m[1] + ' [dyn]') return;
		let key = m[1], family = int(m[2]);
		let s = trust.data[key];
		let prev = old.sets?.[key];
		let enabled = !trust.bad.global && !trust.bad[key] && s?.['.type'] == 'set' && s.enabled != '0';
		// Never infer consent from an empty set, changed configuration or
		// a family that had no active sources before the worker failed.
		let allow = !stop && enabled && s.failure_policy === 'allow' &&
			prev?.armed?.[family] === true &&
			sprintf('%J', prev.sources) == sprintf('%J', [s.entry, s.country]);
		let state = sets[key] ??= { enabled, dns: [], countries: [], count: 0,
			armed: {}, fallback: {}, sources: prev?.sources, error: 'Service unavailable' };
		if (!emergency(rule.name, family, allow)) {
			state.error = 'Watchdog cannot update ' + rule.name;
			warn(state.error + '\n');
		} else if (allow) {
			state.count++;
			state.armed[family] = true;
			state.fallback[family] = 'allow';
		} else if (enabled) state.fallback[family] = 'block';
	});
	let current = { heartbeat: old.heartbeat ?? started, watchdog: true, blocked: keys(trust.bad), sets: stop ? {} : sets };
	transitions(old, current);
	if (stop) unlink(path);
	else save(path, current);
	return true;
}

if (ARGV[0] == 'stop') {
	for (let i = 0; i < 60 && !takeover(true); i++) sleep(100);
	exit(0);
}

let attempted = null;
while (running) {
	sleep(30000);
	if (!running) break;
	let heartbeat = snapshot(path).heartbeat ?? started;
	if (clock(true)[0] - heartbeat < 90) {
		attempted = null;
		continue;
	}
	if (attempted === heartbeat && takeover(false)) continue;
	warn('Worker heartbeat missing for 90 seconds, requesting procd restart\n');
	// procd respawns only the worker. Give it one poll interval to recover.
	system(['ubus', 'call', 'service', 'signal',
		'{"name":"dynamic-ipsets","instance":"worker","signal":9}']);
	attempted = heartbeat;
}
