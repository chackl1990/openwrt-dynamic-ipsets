import { open, readfile, rename, writefile } from 'fs';

// The worker holds this lock for its lifetime. The watchdog may only take
// over when the worker is gone, even if a heartbeat was lost.
function acquire(path) {
	let file = open(path + '.lock', 'we');
	return file?.lock('xn') ? file : null;
}

function snapshot(path) {
	try { return json(readfile(path)) || {}; } catch (e) { return {}; }
}

function save(path, current) {
	current.timestamp = time();
	let data = sprintf('%J', current);
	if (writefile(path + '.new', data) != length(data) || !rename(path + '.new', path))
		warn('Cannot publish Dynamic IP Sets status\n');
}

function transitions(before, after) {
	for (let key in { ...(before.sets || {}), ...after.sets }) {
		for (let family in [4, 6]) {
			let old = before.sets?.[key]?.fallback?.[family];
			let policy = after.sets?.[key]?.fallback?.[family];
			if (old === policy) continue;
			warn(sprintf('%s IPv%d fallback %s\n', key, family,
				policy ? 'activated: ' + policy + ' all' : 'cleared'));
		}
	}
}

export { acquire, snapshot, save, transitions };
