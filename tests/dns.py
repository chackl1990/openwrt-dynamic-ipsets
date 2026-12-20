"""Run the daemon against two loopback resolvers and a recording nft stub."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

primary = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
backup = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
primary.bind(('127.0.0.1', 0))
port = primary.getsockname()[1]
backup.bind(('127.0.0.2', port))
requests = []
mode = 'success'


def answer(sock):
    while True:
        data, peer = sock.recvfrom(4096)
        question = data[12:-11]
        kind = question[-3]
        requests.append((sock, kind, mode, time.monotonic()))
        if mode == 'silent' and sock == primary:
            continue
        records = []
        addresses = ['192.0.2.1', '192.0.2.2'] if kind == 1 else ['2001:db8::1']
        if mode.startswith('local'):
            addresses = [mode.split(':')[1]] if kind == 1 else []
        if sock == backup:
            addresses = ['192.0.2.9'] if kind == 1 else ['2001:db8::9']
        for ip in addresses:
            raw = socket.inet_pton(socket.AF_INET if kind == 1 else socket.AF_INET6, ip)
            records.append(struct.pack('!HHHIH', 0xc00c, kind, 1, 0 if mode.startswith('local') else 1, len(raw)) + raw)
        if mode == 'partial':
            records = []
        if mode == 'negative':
            records = []
        hdr = struct.pack('!HHHHH', 0x8180 if records or mode.startswith('local') or (mode == 'partial' and kind == 28) else 0x8183, 1, len(records), 0, 0)
        sock.sendto(data[:2] + hdr + question + b''.join(records), peer)


for server in [primary, backup]:
    threading.Thread(target=answer, args=(server,), daemon=True).start()


def until(condition, seconds=6):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        assert proc.poll() is None
        if condition():
            return
        time.sleep(0.05)
    raise AssertionError((requests, log(), status.read_text()))


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'run').mkdir()
    status = root / 'run/status.json'
    for f in Path('dynamic-ipsets/usr/share/dynamic-ipsets').glob('*.uc'):
        text = f.read_text().replace('/etc/config', tmp).replace('/var/run/dynamic-ipsets', tmp + '/run')
        text = text.replace('/etc/dynamic-ipsets', tmp + '/trust')
        (root / f.name).write_text(text.replace('server, 53,', f'server, {port},'))
    (root / 'firewall').write_text('config defaults\n')
    (root / 'dynamic_ipsets').write_text("""config settings 'global'
 option backup '127.0.0.2'
 option timeout '1'
 option retry '1'
 option grace '2'
config set 'test'
 list entry 'any.dyndns.example'
config set 'open'
 option failure_policy 'allow'
 list entry 'any.dyndns.example'
config set 'mixed'
 option failure_policy 'allow'
 list entry 'any.dyndns.example'
 list entry '10.0.0.1'
""")
    for name, cmd in [('nft', 'if [ "$1" = list ]; then echo "elements ="; else cat >> batch; fi'),
                      ('fw4', 'exit 0')]:
        (root / name).write_text('#!/bin/sh\n' + cmd + '\n')
        (root / name).chmod(0o755)
    (root / 'batch').touch()
    log = (root / 'batch').read_text
    subprocess.run(['ucode', 'sign.uc', 'init'], cwd=root, check=True)
    proc = subprocess.Popen([shutil.which('ucode'), 'main.uc'], cwd=root,
                            env=dict(os.environ, PATH=tmp + ':' + os.environ['PATH']))
    try:
        until(lambda: '192.0.2.1, 192.0.2.2' in log() and '2001:db8::1' in log())
        until(lambda: len(requests) >= 4)
        assert 0.9 <= requests[2][3] - requests[0][3] < 2
        assert '/0' not in log()
        def sets():
            return json.loads(status.read_text())['sets']
        mode = 'partial'
        until(lambda: sets()['open']['dns'][0]['error'])
        assert '/0' not in log()
        until(lambda: sets()['open']['fallback'].get('4') == 'allow')
        assert sets()['test']['fallback'] == {'4': 'block'}
        assert sets()['mixed']['fallback'] == {}
        assert 'open_v4_dyn { 0.0.0.0/0 }' in log() and '::/0' not in log()
        mode = 'success'
        until(lambda: sets()['open']['fallback'] == {} and sets()['open']['count'] == 3)
        assert '/0' not in log().split('flush set inet fw4 open_v4_dyn')[-1]
        mode = 'negative'
        until(lambda: any(q['error'] for q in json.loads(status.read_text())['sets']['test']['dns']))
        assert '192.0.2.1' in log().split('flush set inet fw4 test_v4_dyn')[-1]
        until(lambda: '192.0.2.1' not in log().split('flush set inet fw4 test_v4_dyn')[-1])
        assert all(r[0] == primary for r in requests)
        mode = 'silent'
        until(lambda: '192.0.2.9' in log() and '2001:db8::9' in log())
        # Exact local dnsmasq hostnames are queried once per family per reload.
        def configure_local(ip):
            global mode
            mode = 'local:' + ip
            (root / 'dhcp').write_text(f"""config domain
 list name 'Alias.example'
 list name 'Any.DynDNS.Example'
 option ip '{ip}'
""")
            proc.send_signal(signal.SIGHUP)
            until(lambda: all(q.get('onReload') and q['remaining'] is None
                              for q in sets()['test']['dns'])
                  and sets()['test']['dns'][0]['addresses'] == [ip])
            assert sets()['test']['dns'][1]['addresses'] == []
            before = len(requests)
            time.sleep(1.3)
            assert len(requests) == before
            assert sorted(r[1] for r in requests if r[2] == mode) == [1, 28]

        configure_local('192.168.1.10')
        configure_local('192.168.1.11')
        (root / 'dhcp').write_text('config dnsmasq\n')
        mode = 'success'
        proc.send_signal(signal.SIGHUP)
        until(lambda: sets()['test']['dns'][0]['ttl'] == 1 and
              not sets()['test']['dns'][0]['onReload'])
        before = len(requests)
        until(lambda: len(requests) >= before + 2)
    finally:
        proc.terminate()
        proc.wait(timeout=5)
print('Dual-stack DNS, TTL, negative response, stale expiry backup and local hostname reload passed')
