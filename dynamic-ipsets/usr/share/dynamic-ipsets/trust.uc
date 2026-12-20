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

function inspect(db) {
	let data = sections(db), sigs = object(signatures);
	let latched = stat(locked);
	let bad = latched ? object(locked) : {};
	if (latched && !length(bad)) bad.global = true;
	let before = sprintf('%J', bad);
	if (data.global?.['.type'] != 'settings') bad.global = true;
	for (let key, item in data)
		if (!bad[key] && !verify(key, item, sigs[key])) bad[key] = true;
	for (let key in sigs)
		if (!data[key]) bad[key] = true;
	let after = sprintf('%J', bad);
	if (after != before) {
		warn('Signature verification failed. Blocked: ' + join(', ', keys(bad)) + '\n');
		try { atomic(locked, after); } catch (e) { warn('Cannot persist signature alert\n'); }
	}
	return { data, bad, sigs };
}

// Compare bytes rather than second-resolution mtimes, including replacements
// of identical size. Do not fork a verifier or touch flash on idle polls.
function inputs() {
	return map([config, signatures, pub, locked], path => readfile(path));
}

function changed(previous) {
	let current = inputs();
	for (let i = 0; i < length(current); i++)
		if (current[i] !== previous[i]) return true;
	return false;
}

export { root, run, config, pub, signatures, locked, guard, atomic, sections,
	message, verify, inspect, inputs, changed };
