import { matchesLocal } from './localdns.uc';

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
	q.onReload = false;
	q.error = result.error;
	if (q.error) {
		q.failed ??= now;
		q.due = now + options.retry;
	} else {
		q.failed = null;
		q.expired = false;
		q.addresses = result.addresses;
		q.ttl = result.ttl;
		q.updated = q.checked;
		q.onReload = !options.minutes && matchesLocal(q, result);
		q.due = q.onReload ? null : now + (options.minutes ? options.minutes * 60 : result.nodata ? options.retry : q.ttl);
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

// A successful empty answer is neutral. Wait for every pending source and
// every retention period before relaxing a family with no usable members.
function failedEmpty(group, family, t) {
	if (!group?.enabled || group.error) return false;
	let failed = false;
	for (let q in group.queries) {
		if (q.family != family) continue;
		if (q.error && q.failed != null && t >= q.failed + group.grace) failed = true;
		else if (q.error || !q.updated) return false;
	}
	for (let c in group.countries) {
		if (c.blocks) continue;
		if (!c.error || c.expires == null || t < c.expires) return false;
		failed = true;
	}
	return failed;
}

export { failedEmpty, parseEntry, update, expire, referenced };
