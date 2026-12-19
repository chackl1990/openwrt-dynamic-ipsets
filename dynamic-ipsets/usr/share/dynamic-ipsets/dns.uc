import * as socket from 'socket';
import { open } from 'fs';

// The resolv module discards RR TTLs. Use connected UDP sockets so replies
// must come from the selected resolver and each query has its own source port.
function word(n) {
	return chr(n >> 8, n & 255);
}

function question(host, family) {
	let data = '';
	for (let label in split(host, '.'))
		data += chr(length(label)) + label;
	return data + chr(0) + word(family == 4 ? 1 : 28) + word(1);
}

function decode(packet, q) {
	function read16(i) {
		if (i + 2 > length(packet)) die('Short DNS packet');
		return ord(packet, i)*256 + ord(packet, i+1);
	}

	// Decode compressed owner names, limiting indirection and label lengths.
	function name(offset) {
		let pos = offset, after = null, labels = [];
		for (let depth = 0; depth < 256 && pos < length(packet); depth++) {
			let n = ord(packet, pos++);
			if (!n) return { value: lc(join('.', labels)), end: after ?? pos };
			if (n >= 192) {
				let pointer = read16(pos-1) & 16383;
				if (pointer >= pos-1) break;
				after ??= pos+1;
				pos = pointer;
				continue;
			}
			let label = substr(packet, pos, n);
			if (n > 63 || !match(label, /^[a-zA-Z0-9_-]+$/)) break;
			push(labels, label);
			pos += n;
		}
		die('Invalid DNS name');
	}

	let flags = read16(2);
	if (substr(packet, 0, 2) != q.id || (flags & 0xf800) != 0x8000 ||
	    read16(4) != 1 || substr(packet, 12, length(q.question)) != q.question)
		return { error: 'Invalid DNS response' };
	if (flags & 512) return { error: 'Truncated DNS response' };
	if (flags & 15) return { error: 'DNS RCODE ' + (flags & 15) };

	let records = [], aliases = {}, pos = 12 + length(q.question);
	for (let i = 0; i < read16(6); i++) {
		let owner = name(pos);
		pos = owner.end;
		let kind = read16(pos), cls = read16(pos+2);
		let ttl = read16(pos+4)*65536 + read16(pos+6), size = read16(pos+8);
		pos += 10;
		if (pos+size > length(packet)) die('Short DNS answer');
		if (cls == 1 && kind == 5) {
			let target = name(pos);
			if (target.end != pos+size) die('Invalid CNAME');
			aliases[owner.value] = { target: target.value, ttl };
		}
		if (cls == 1 && kind == (q.family == 4 ? 1 : 28) && size == (q.family == 4 ? 4 : 16)) {
			let bytes = [];
			for (let j = 0; j < size; j++) push(bytes, ord(packet, pos+j));
			push(records, { host: owner.value, value: arrtoip(bytes), ttl });
		}
		pos += size;
	}

	let host = q.host, ttl = 4294967295, addresses = [];
	for (let i = 0; aliases[host]; i++) {
		if (i >= 32) die('CNAME loop');
		let alias = aliases[host];
		if (alias.ttl < ttl) ttl = alias.ttl;
		host = alias.target;
	}
	for (let rr in records) {
		if (rr.host != host) continue;
		if (rr.ttl < ttl) ttl = rr.ttl;
		push(addresses, rr.value);
	}
	return length(addresses) ? { addresses, ttl } : { error: 'No address records' };
}

function begin(q, server, timeout, now) {
	q.server = server;
	q.question = question(q.host, q.family);
	let random = open('/dev/urandom', 'r');
	q.id = random.read(2);
	random.close();
	let header = q.id + word(256) + word(1) + word(0) + word(0) + word(1);
	let edns = chr(0) + word(41) + word(1232) + word(0) + word(0) + word(0);
	let sock = socket.connect(server, 53, { socktype: socket.SOCK_DGRAM });
	if (!sock) return null;
	if (!sock.send(header + q.question + edns)) {
		sock.close();
		return null;
	}
	return { sock, q, deadline: now+timeout };
}

function receive(pending, delay) {
	let events = socket.poll(delay, ...map(pending, p => [p.sock, socket.POLLIN, p]));
	for (let event in events) {
		if (!event[1]) continue;
		let p = event[2], packet = p.sock.recv(4096);
		if (packet) {
			try { p.result = decode(packet, p.q); }
			catch (e) { p.result = { error: 'Malformed DNS response' }; }
		} else {
			p.deadline = 0;
		}
	}
}

export { question, decode, begin, receive };
