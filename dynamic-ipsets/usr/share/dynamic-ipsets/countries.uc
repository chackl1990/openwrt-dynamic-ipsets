import { readfile, stat, unlink } from 'fs';

const day = 86400;
let active = null;

function refresh(c, blocks, t, error) {
	if (!blocks) {
		c.error = error;
		c.expires ??= t + 3 * day;
		c.due = t + 3600;
		return;
	}
	c.blocks = blocks;
	c.updated = time();
	c.expires = t + 3 * day;
	c.due = t + day;
	c.error = null;
}

function tick(countries, t, path) {
	// One background download at a time, independent of the DNS scheduler.
	if (active && (stat(active.file + '.done') || t >= active.deadline)) {
		let c = active.country, file = active.file;
		if (countries[c.code] === c) {
			let blocks;
			try { blocks = json(readfile(file + '.valid')); } catch (e) { blocks = null; }
			refresh(c, blocks, t, stat(file) ? 'Invalid country data' : 'Download failed');
		}
		unlink(file);
		unlink(file + '.valid');
		unlink(file + '.done');
		active = null;
	}
	for (let code, c in countries) {
		if (c.blocks && t >= c.expires) c.blocks = null;
		if (active || t < c.due) continue;
		let file = path + '.' + join('.', clock(true));
		let url = 'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/' +
			lc(code) + '/aggregated.json';
		let rc = system(['sh', '-c',
			'(ulimit -f 2048 && wget -T 20 -O "$1" "$2" || rm -f "$1"; ' +
			'if test -s "$1"; then ucode "$3" "$4" "$1" > "$1.valid" || rm -f "$1.valid"; fi; ' +
			'touch "$1.done") </dev/null >/dev/null 2>&1 &',
			'country', file, url, sourcepath(0, true) + '/validate-country.uc', code]);
		if (rc) refresh(c, null, t, 'Download failed');
		else active = { country: c, file, deadline: t + 180 };
	}
}

export { tick, refresh };
