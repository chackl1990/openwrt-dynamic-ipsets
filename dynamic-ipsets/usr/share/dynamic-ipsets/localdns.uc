function words(value) {
	return type(value) == 'array' ? value : split(trim(value || ''), /\s+/);
}

// A loopback resolver also forwards public requests. Only pin answers
// backed by static records for names actually used by the configured sets.
function localRecords(db, queries) {
	let records = {};
	function add(names, addresses) {
		for (let name in names) {
			let host = lc(replace(name, /\.$/, ''));
			if (!queries[host + '/4'] && !queries[host + '/6']) continue;
			for (let ip in addresses) {
				let bytes = iptoarr(ip);
				if (!bytes) continue;
				let pair = records[host] ??= { '4': [], '6': [] };
				let list = pair[length(bytes) == 4 ? 4 : 6], addr = arrtoip(bytes);
				if (index(list, addr) < 0) push(list, addr);
			}
		}
	}

	if (db.load('dhcp')) {
		db.foreach('dhcp', null, s => {
			let kind = s['.type'];
			if (kind == 'domain' || kind == 'hostrecord')
				add(words(s.name), words(s.ip));
		});
	}
	return records;
}

function matchesLocal(q, result) {
	if (!q.expected || (q.server != '127.0.0.1' && q.server != '::1')) return false;
	if (result.nodata) return !length(q.expected);
	if (result.ttl !== 0 || !length(q.expected)) return false;
	for (let addr in result.addresses)
		if (index(q.expected, addr) < 0) return false;
	for (let addr in q.expected)
		if (index(result.addresses, addr) < 0) return false;
	return true;
}

export { localRecords, matchesLocal };
