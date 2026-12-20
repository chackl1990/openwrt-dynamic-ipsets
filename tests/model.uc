import { parseEntry, update, expire, referenced } from '../dynamic-ipsets/usr/share/dynamic-ipsets/model.uc';
import { question, decode } from '../dynamic-ipsets/usr/share/dynamic-ipsets/dns.uc';
import { members } from '../dynamic-ipsets/usr/share/dynamic-ipsets/firewall.uc';

assert(parseEntry('10.0.0.1/24').value == '10.0.0.0/24');
assert(parseEntry('2001:db8:0:1::1/63').value == '2001:db8::/63');
assert(parseEntry('2001:db8::1-2001:db8::f').family == 6);
assert(parseEntry('Any.Dyn-DNS.example.').host == 'any.dyn-dns.example');
for (let s in ['1.2.3.256', '::1/129', '1.2.3.4/33', 'a;b', 'x..org', '-a', '10.0.0.2-10.0.0.1', '::1-1.2.3.4'])
	assert(!parseEntry(s), s);
assert(referenced({ ipset: ['other', '! home_v6_dyn src'] }, 'home_v6_dyn'));
assert(!referenced({ ipset: 'home_v6_dyn2' }, 'home_v6_dyn'));

let q = { host: 'a.test', family: 4, id: 'xy', question: question('a.test', 4) };
let answer = 'xy' + chr(129,128,0,1,0,3,0,0,0,0) + q.question +
	chr(192,12,0,5,0,1,0,0,0,3,0,4,1,98,192,14) +
	chr(1,98,192,14,0,1,0,1,0,0,0,8,0,4,192,0,2,1) +
	chr(1,99,192,14,0,1,0,1,0,0,0,1,0,4,192,0,2,2);
let result = decode(answer, q);
assert(result.ttl == 3 && length(result.addresses) == 1 && result.addresses[0] == '192.0.2.1');
assert(decode('zz' + substr(answer, 2), q).error);
let opts = { minutes: 0, retry: 60 };
update(q, result, 100, opts);
assert(q.due == 103);
update(q, { addresses: result.addresses, ttl: 0 }, 101, opts);
assert(q.due == 101);
opts.minutes = 7;
update(q, result, 110, opts);
assert(q.due == 530);
update(q, { error: 'timeout' }, 530, opts);
update(q, { error: 'timeout' }, 590, opts);
assert(q.due == 650);
expire(q, 4129, 3600);
assert(length(q.addresses) == 1);
expire(q, 4130, 3600);
assert(length(q.addresses) == 0);
update(q, result, 4200, opts);
assert(q.failed == null);
let g = { enabled: true, entries: [parseEntry('192.0.2.1')], queries: [q] };
assert(length(members({ group: g, family: 4 })) == 1);
g.enabled = false;
assert(!length(members({ group: g, family: 4 })));
print('Model and DNS packet tests passed\n');

// A TTL of zero alone never identifies a local record.
let local = { expected: ['2001:db8::1'], server: '::1' };
let zero = { addresses: ['2001:db8::1'], ttl: 0 };
opts.minutes = 0;
update(local, zero, 10, opts);
assert(local.onReload && local.due == null);
update(local, { error: 'timeout' }, 11, opts);
assert(!local.onReload && local.due == 71);
update(local, { addresses: ['2001:db8::2'], ttl: 0 }, 12, opts);
assert(!local.onReload && local.due == 12);
update(local, { addresses: [], nodata: true }, 13, opts);
assert(!local.onReload && local.due == 73);
local.server = '1.1.1.1';
update(local, zero, 14, opts);
assert(!local.onReload && local.due == 14);
local.server = '127.0.0.1';
opts.minutes = 2;
update(local, zero, 15, opts);
assert(!local.onReload && local.due == 135);
print('Local DNS, resolver, failure and custom interval tests passed\n');
