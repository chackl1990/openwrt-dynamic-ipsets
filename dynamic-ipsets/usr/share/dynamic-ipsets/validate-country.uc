import { readfile } from 'fs';

// Reject the entire snapshot if either family contains unsafe or malformed data.
function decode(code, raw) {
	let doc;
	try { doc = json(raw); } catch (e) { return null; }
	if (doc?.countryCode !== code || doc?.exportMode !== 'aggregated') return null;
	let result = {}, total = 0;
	for (let family in [4, 6]) {
		let list = doc.prefixes?.['ipv' + family];
		if (type(list) != 'array') return null;
		for (let value in list) {
			if (type(value) != 'string' || length(value) > 43) return null;
			let parts = split(value, '/'), bytes = iptoarr(parts[0]), bits = int(parts[1]);
			if (length(bytes) != (family == 4 ? 4 : 16) ||
			    bits < (family == 4 ? 6 : 12) || bits > length(bytes)*8 ||
			    arrtoip(bytes) + '/' + bits !== value) return null;
			for (let i = length(bytes)-1; i*8+8 > bits; i--)
				if (bytes[i] & (255 >> (bits > i*8 ? bits-i*8 : 0))) return null;
		}
		total += length(list);
		result[family] = { count: length(list), data: join(', ', list) };
	}
	return total ? result : null;
}

let blocks = decode(ARGV[0], readfile(ARGV[1]));
if (!blocks) exit(1);
printf('%J', blocks);
