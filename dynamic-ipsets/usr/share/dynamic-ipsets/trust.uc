import { open, readfile, writefile, rename, unlink, stat } from 'fs';

const root = '/etc/dynamic-ipsets';
const run = '/var/run/dynamic-ipsets';
const config = '/etc/config/dynamic_ipsets';
const pub = root + '/public';
const signatures = root + '/signatures.json';
const locked = root + '/blocked.json';

function guard() {
	let file = open(run + '/config.lock', 'we');
	if (!file?.lock('x')) die('Configuration lock unavailable');
	return file;
}

function atomic(path, value) {
	if (writefile(path + '.new', value) != length(value) || !rename(path + '.new', path))
		die('Cannot store ' + path);
}

function object(path) {
	try {
		let value = json(readfile(path));
		if (type(value) == 'object') return value;
	} catch (e) {}
	return {};
}

// Only parsed, effective UCI values are signed. Include section identity,
// option names and list boundaries. Never include resolver or network data.
function sections(db) {
	let data = {};
	db.foreach('dynamic_ipsets', null, s => {
		let key = s['.name'], item = { '.type': s['.type'] };
		for (let k in sort(keys(s)))
			if (substr(k, 0, 1) != '.') item[k] = s[k];
		data[key] = item;
	});
	return data;
}

function message(key, item) {
	return sprintf('%J', ['dynamic-ipsets-v1', key, item]);
}

// Caller holds guard() throughout the snapshot and verification.
function verify(key, item, sig) {
	if (type(sig) != 'string' || length(sig) > 512) return false;
	let text = message(key, item);
	let ok = writefile(run + '/message', text) == length(text) &&
		writefile(run + '/signature', sig) == length(sig) &&
		system(['usign', '-V', '-q', '-p', pub, '-m', run + '/message', '-x', run + '/signature']) == 0;
	unlink(run + '/message');
	unlink(run + '/signature');
	return ok;
}

function review(db) {
	let latched = stat(locked);
	let bad = latched ? object(locked) : {};
	if (latched && !length(bad)) bad.global = true;
	return { data: sections(db), bad, sigs: object(signatures) };
}

// LuCI stages edits in rpcd. Only a complete, signed draft may replace
// the active signatures. Keep one previous bundle for LuCI's timed rollback.
const pending = run + '/pending.json';
const rollback = run + '/rollback.json';
const baseline = run + '/verified.json';

function remember(token, signed, old) {
	let drafts = object(pending);
	while (length(drafts) >= 4) delete drafts[keys(drafts)[0]];
	drafts[token] = { signed, previous: readfile(signatures), blocked: readfile(locked),
		oldtoken: old.data.global?.approval, recover: !!length(old.bad) };
	atomic(pending, sprintf('%J', drafts));
}

function inspect(db) {
	let state = review(db);
	let data = state.data, bad = state.bad, sigs = state.sigs;
	let before = sprintf('%J', bad);
	let token = data.global?.approval;
	let draft = type(token) == 'string' && match(token, /^[a-f0-9-]{36}$/)
		? object(pending)[token] : null;
	let undo = object(rollback);
	let reverting = !draft && undo.previous && !length(bad) && undo.until > clock(true)[0] &&
		undo.current === readfile(signatures) && undo.token === token;
	if (reverting) draft = { signed: undo.previous, previous: undo.current, blocked: null };
	if (draft && draft.previous === readfile(signatures) && draft.blocked === readfile(locked)) {
		let candidate = json(draft.signed);
		let valid = length(candidate) == length(data) && data.global?.['.type'] == 'settings';
		for (let key, item in data)
			if (!valid || !verify(key, item, candidate[key])) { valid = false; break; }
		if (valid) {
			if (!reverting && !draft.recover)
				atomic(rollback, sprintf('%J', { previous: draft.previous, current: draft.signed,
					token: draft.oldtoken, until: clock(true)[0] + 90 }));
			else unlink(rollback);
			atomic(signatures, draft.signed);
			unlink(locked);
			unlink(pending);
			return { data, bad: {}, sigs: candidate, promoted: draft.signed };
		}
	}
	if (data.global?.['.type'] != 'settings') bad.global = true;
	for (let key, item in data)
		if (!bad[key] && !verify(key, item, sigs[key])) bad[key] = true;
	for (let key in sigs)
		if (!data[key]) bad[key] = true;
	let after = sprintf('%J', bad), latched;
	if (after != before) {
		warn('Signature verification failed. Blocked: ' + join(', ', keys(bad)) + '\n');
		try { atomic(locked, after); latched = after; } catch (e) { warn('Cannot persist signature alert\n'); }
	}
	return { data, bad, sigs, latched };
}

// Compare bytes rather than second-resolution mtimes, including replacements
// of identical size. Do not fork a verifier or touch flash on idle polls.
function inputs() {
	return map([config, signatures, pub, locked], path => readfile(path));
}

function changed(previous, current) {
	current ??= inputs();
	for (let i = 0; i < length(current); i++)
		if (current[i] !== previous[i]) return true;
	return false;
}

// Keep the verified parsed data, never reparse unchecked bytes on a cache hit.
// The private RAM copy lets the signing RPC recognize a reviewed baseline.
let cache;
function trusted(db) {
	let raw = inputs();
	if (cache && !changed(cache.raw, raw)) return cache;
	db.load('dynamic_ipsets');
	let state = inspect(db);
	// Only record our own writes in the cache. An outside replacement
	// during verification must be detected on the next comparison.
	if (state.promoted) {
		raw[1] = state.promoted;
		raw[3] = null;
	} else if (state.latched) raw[3] = state.latched;
	try { atomic(baseline, sprintf('%J', raw)); }
	catch (e) { warn('Cannot cache signing baseline\n'); }
	cache = { raw, data: state.data, bad: state.bad };
	return cache;
}

export { root, run, config, pub, signatures, locked, guard, atomic, sections,
	message, verify, inspect, review, remember, trusted, baseline, inputs, changed };
