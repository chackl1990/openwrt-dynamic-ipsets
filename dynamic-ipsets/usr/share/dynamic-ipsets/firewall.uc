import { popen } from 'fs';
import { referenced, failedEmpty } from './model.uc';

function reconcile(db, groups) {
	let existing = {}, names = {}, refs = [], owned = {}, targets = {};
	db.foreach('firewall', null, s => {
		let sid = s['.name'];
		existing[sid] = s;
		if (s.ipset) push(refs, s);
		if (s['.type'] != 'ipset') return;
		names[s.name] = (names[s.name] || 0) + 1;
		let m = match(s.name, /^([a-z][a-z0-9_]{0,20})_v([46])_dyn$/);
		if (m && sid == 'dips_' + s.name && s.comment == m[1] + ' [dyn]')
			owned[s.name] = sid;
	});

	let changed = false, removed = [];
	for (let key, group in groups) {
		group.names = [];
		for (let family in [4, 6]) {
			let name = key + '_v' + family + '_dyn', sid = 'dips_' + name;
			if ((existing[sid] && !owned[name]) || names[name] > (owned[name] ? 1 : 0)) {
				group.error = 'Firewall name conflict: ' + name;
				continue;
			}
			if (!owned[name]) {
				if (!db.set('firewall', sid, 'ipset') ||
				    !db.set('firewall', sid, 'name', name) ||
				    !db.set('firewall', sid, 'comment', key + ' [dyn]') ||
				    !db.set('firewall', sid, 'family', 'ipv' + family) ||
				    !db.set('firewall', sid, 'match', ['src_net']))
					die('Could not create ' + name);
				changed = true;
			}
			targets[name] = { group, family };
			push(group.names, name);
		}
	}
	for (let name, sid in owned) {
		if (targets[name] || names[name] != 1) continue;
		if (length(filter(refs, s => referenced(s, name)))) {
			// A direct UCI deletion bypassed the LuCI guard. Retain an empty set.
			targets[name] = {};
			warn('Keeping referenced set ' + name + ' empty\n');
		} else {
			push(removed, name);
			if (!db.delete('firewall', sid)) die('Cannot remove ' + name);
			changed = true;
		}
	}
	if (changed && !db.commit('firewall')) die('Firewall commit failed');
	return { changed, targets, removed };
}

function members(target) {
	let g = target.group, values = {};
	if (g && g.enabled && !g.error) {
		for (let e in g.entries)
			if (e.family == target.family) values[e.value] = true;
		for (let q in g.queries)
			if (q.family == target.family)
				for (let addr in q.addresses) values[addr] = true;
	}
	return sort(keys(values));
}

function apply(batch) {
	let p = popen('nft -f -', 'w');
	if (!p) return false;
	let written = p.write(batch);
	return p.close() == 0 && written == length(batch);
}

function sync(name, target, check, t) {
	let values = members(target), data = join(', ', values);
	let set = 'inet fw4 ' + name;
	let count = length(values), parts = data ? [data] : [], versions = [];
	for (let c in target.group?.countries) {
		let block = c.blocks?.[target.family];
		if (!block?.count) continue;
		push(parts, block.data);
		push(versions, c.expires);
		count += block.count;
	}
	let failed = !count && failedEmpty(target.group, target.family, t);
	let policy = failed ? (target.group.allow ? 'allow' : 'block') : null;
	if (policy == 'allow') {
		push(parts, target.family == 4 ? '0.0.0.0/0' : '::/0');
		count = 1;
	}
	let signature = data + '|' + join(',', versions) + '|' + (policy || '');
	if (target.last === signature) {
		if (!check) return;
		// Stop reading as soon as nft prints the first element of a large set.
		let p = popen('nft list set ' + set + ' 2>/dev/null');
		let populated = false;
		while (p) {
			let line = p.read('line');
			if (!line) break;
			if (index(line, 'elements =') >= 0) {
				populated = true;
				break;
			}
		}
		let rc = p?.close();
		if (populated ? count > 0 : rc == 0 && !count) return;
	}
	let flush = 'flush set ' + set + '\n';
	let batch = flush + (count ? 'add element ' + set + ' { ' + join(', ', parts) + ' }\n' : '');
	target.ok = apply(batch);
	target.count = target.ok ? count : 0;
	target.last = target.ok ? signature : null;
	if (target.ok) target.fallback = policy;
	else if (count && apply(flush)) target.fallback = null;
}

function emergency(name, family, allow) {
	let set = 'inet fw4 ' + name;
	let flush = 'flush set ' + set + '\n';
	let prefix = family == 4 ? '0.0.0.0/0' : '::/0';
	if (!allow) return apply(flush);
	if (apply(flush + 'add element ' + set + ' { ' + prefix + ' }\n')) return true;
	apply(flush);
	return false;
}

export { emergency, reconcile, members, sync };
