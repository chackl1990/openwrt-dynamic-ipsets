// Canonicalize everything that can enter an nft batch.
function parseEntry(value) {
	let parts = split(value, /[\/-]/);
	let a = iptoarr(parts[0]);
	if (!a) {
		let host = lc(replace(value, /\.$/, ''));
		if (!length(host) || length(host) > 253 || match(host, /^[0-9.]+$/))
			return null;
		for (let label in split(host, '.'))
			if (!match(label, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/))
				return null;
		return { host };
	}
	let family = length(a) == 4 ? 4 : 6;
	if (length(parts) == 1)
		return { family, value: arrtoip(a) };
	if (length(parts) != 2)
		return null;
	if (index(value, '/') >= 0) {
		let bits = int(parts[1]);
		if (!match(parts[1], /^(0|[1-9][0-9]{0,2})$/) || bits > length(a)*8)
			return null;
		for (let i = 0; i < length(a); i++) {
			let n = bits - i*8;
			if (n < 8)
				a[i] = n <= 0 ? 0 : a[i] & (255 << (8-n));
		}
		return { family, value: arrtoip(a) + '/' + bits };
	}
	let b = iptoarr(parts[1]);
	if (length(b) != length(a))
		return null;
	for (let i = 0; i < length(a); i++) {
		if (a[i] > b[i]) return null;
		if (a[i] < b[i]) return { family, value: arrtoip(a) + '-' + arrtoip(b) };
	}
	return { family, value: arrtoip(a) };
}

function update(q, result, now, options) {
	q.checked = time();
	q.error = result.error;
	if (q.error) {
		q.failed ??= now;
		q.due = now + options.retry;
	} else {
		q.failed = null;
		q.addresses = result.addresses;
		q.ttl = result.ttl;
		q.updated = q.checked;
		q.due = now + (options.minutes ? options.minutes * 60 : q.ttl);
	}
}

function expire(q, now, grace) {
	if (q.failed != null && now - q.failed >= grace)
		q.addresses = [];
}

function referenced(section, name) {
	let refs = section.ipset;
	for (let ref in (type(refs) == 'array' ? refs : [refs]))
		if (ref && split(replace(trim(ref), /^!\s*/, ''), /[ \t,]/)[0] == name)
			return true;
	return false;
}

export { parseEntry, update, expire, referenced };
