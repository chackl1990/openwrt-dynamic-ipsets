import { cursor } from 'uci';
import { mkdir, chmod, stat, readfile, writefile, unlink, stdin } from 'fs';
import { root, run, config, pub, signatures, locked, guard, atomic, sections,
	message, verify, inspect, review, remember, baseline, inputs } from './trust.uc';
import { parseEntry, referenced } from './model.uc';

const pkg = 'dynamic_ipsets';

function check(ok, reason) {
	if (!ok) die(reason);
}

function validate(data) {
	check(type(data) == 'object' && data.global?.['.type'] == 'settings', 'Missing DNS settings');
	for (let key, s in data) {
		let global = key == 'global';
		check(match(key, /^[a-z][a-z0-9_]{0,20}$/) && type(s) == 'object' &&
			s['.type'] == (global ? 'settings' : 'set'), 'Invalid section');
		let fields = global ? ['primary','backup','timeout','retry','grace','mode','minutes','approval'] :
			['enabled','description','failure_policy','entry','country'];
		for (let k, v in s) {
			if (k == '.type') continue;
			check(index(fields, k) >= 0, 'Unknown option');
			let list = type(v) == 'array';
			check(!list || ((k == 'entry' || k == 'country') && length(v)), 'Invalid list');
			for (let x in (list ? v : [v])) {
				check(type(x) == 'string' && length(x) && !match(x, /[[:cntrl:]]/), 'Invalid value');
				if (k == 'entry') check(parseEntry(x), 'Invalid source');
				if (k == 'country') check(match(x, /^[A-Z]{2}( [A-Z]{2})*$/), 'Invalid country');
				if (k == 'enabled') check(match(x, /^[01]$/), 'Invalid enabled flag');
				if (k == 'failure_policy') check(x == 'allow' || x == 'block', 'Invalid policy');
				if (k == 'primary' || k == 'backup') check(iptoarr(x), 'Invalid DNS server');
				if (k == 'mode') check(x == 'ttl' || x == 'custom', 'Invalid mode');
				let limit = { timeout: 120, grace: 604800, retry: 86400, minutes: 525600 }[k];
				if (limit) check(match(x, /^[0-9]+$/) && int(x) <= limit &&
					(k == 'grace' || int(x) > 0), 'Invalid DNS interval');
			}
		}
	}
}

function sign(data, prior, draft) {
	let result = {};
	for (let key, item in data) {
		let text = message(key, item);
		if (prior && !prior.bad[key] && prior.data[key] && message(key, prior.data[key]) === text) {
			result[key] = prior.sigs[key];
			continue;
		}
		check(writefile(run + '/message', text) == length(text) &&
			system(['usign', '-S', '-s', root + '/private', '-m', run + '/message', '-x', run + '/signature']) == 0,
			'Signing failed');
		result[key] = readfile(run + '/signature');
		if (draft) {
			unlink(run + '/message');
			unlink(run + '/signature');
		} else check(verify(key, item, result[key]), 'Key verification failed');
	}
	return sprintf('%J', result);
}

// Serialize through libuci in a private staging directory. Never sign a
// reread of the live configuration after the administrator has reviewed it.
function stage(data) {
	validate(data);
	let dir = run + '/stage';
	mkdir(dir, 0700);
	writefile(dir + '/' + pkg, '');
	let db = cursor(dir, dir + '/delta');
	mkdir(dir + '/delta', 0700);
	check(db.load(pkg), 'Cannot stage configuration');
	for (let key, s in data) {
		check(db.set(pkg, key, s['.type']), 'Cannot create section');
		for (let k, value in s)
			if (k != '.type') check(db.set(pkg, key, k, value), 'Cannot set option');
	}
	check(db.commit(pkg), 'Cannot commit staging file');
	let text = readfile(dir + '/' + pkg);
	let parsed = sections(db);
	validate(parsed);
	unlink(dir + '/' + pkg);
	return { text, parsed };
}

function request() {
	if (ARGV[0] == 'list') return { read: {}, save: { base: '', data: '', confirm: false, draft: false } };
	let req = ARGV[0] == 'call' && ARGV[1] == 'save' ? json(stdin.read('all')) : null;
	mkdir(run, 0700);
	let mutex = guard();
	let db = cursor('/etc/config', run);
	let loaded = db.load(pkg);
	if (ARGV[0] == 'init') {
		if (stat(root)) return { ok: true };
		check(loaded, 'No configuration for migration');
		let data = sections(db);
		validate(data);
		check(mkdir(root, 0700) && system(['usign','-G','-s',root + '/private','-p',pub]) == 0 &&
			chmod(root + '/private', 0600), 'Could not generate key');
		atomic(signatures, sign(data));
		return { ok: true };
	}
	check(ARGV[0] == 'call', 'Invalid request');
	let old = review(db);
	if (ARGV[1] == 'save' && readfile(baseline) !== sprintf('%J', inputs()))
		old = inspect(db);
	let base = sprintf('%J', [old.data, sort(keys(old.bad))]);
	if (ARGV[1] == 'read') return { base };
	check(ARGV[1] == 'save', 'Invalid method');
	check(req.base === base, 'Configuration changed. Reload and review it again.');
	check(!length(old.bad) || req.confirm === true, 'Explicit recovery confirmation required');
	let data = json(req.data), token;
	if (req.draft) {
		token = trim(readfile('/proc/sys/kernel/random/uuid'));
		check(length(token) == 36, 'Cannot create approval');
		data.global.approval = token;
	}
	let next = stage(data);
	check(db.load('firewall'), 'Cannot read firewall');
	db.foreach('firewall', null, rule => {
		if (!rule.ipset) return;
		for (let key in { ...old.sigs, ...old.data })
			if (!next.parsed[key])
				for (let af in [4, 6])
					check(!referenced(rule, key + '_v' + af + '_dyn'), 'Remove the firewall reference first');
	});
	let signed = sign(next.parsed, old, req.draft);
	if (req.draft) {
		remember(token, signed, old);
		return { ok: true, approval: token };
	}
	if (readfile(config) !== next.text) atomic(config, next.text);
	if (readfile(signatures) !== signed) atomic(signatures, signed);
	unlink(locked);
	return { ok: true };
}

try { printf('%J\n', request()); }
catch (e) {
	if (ARGV[0] == 'init') die(e.message);
	printf('%J\n', { error: e.message });
}
