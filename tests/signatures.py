"""Run the actual signer, worker and usign against isolated UCI files."""
import json
import os
import shutil
import signal
from pathlib import Path
import subprocess
import tempfile
import time

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'run').mkdir()
    for f in Path('dynamic-ipsets/usr/share/dynamic-ipsets').glob('*.uc'):
        text = f.read_text().replace('/etc/config', tmp).replace('/var/run/dynamic-ipsets', tmp + '/run')
        text = text.replace('integrity = now() + 60', 'integrity = now() + 1')
        (root / f.name).write_text(text.replace('/etc/dynamic-ipsets', tmp + '/trust'))
    config = root / 'dynamic_ipsets'
    config.write_text("""config settings 'global'
 option primary '127.0.0.1'
config set 'office'
 option failure_policy 'allow'
 list entry '192.0.2.1'
config set 'other'
 list entry '2001:db8::1'
""")
    (root / 'firewall').write_text('config defaults\n')
    for name, cmd in [('fw4', 'exit 0'), ('nft', 'cat >> batch')]:
        (root / name).write_text('#!/bin/sh\n' + cmd + '\n')
        (root / name).chmod(0o755)
    calls = root / 'calls'
    (root / 'usign').write_text(f'#!/bin/sh\necho "$1" >> calls\nexec {shutil.which("usign")} "$@"\n')
    (root / 'usign').chmod(0o755)
    env = dict(os.environ, PATH=tmp + ':' + os.environ['PATH'])

    def rpc(*args, payload=None):
        out = subprocess.check_output(['ucode', 'sign.uc', *args], cwd=root,
                                      input=json.dumps(payload).encode(), env=env)
        return json.loads(out)

    def review():
        return rpc('call', 'read')['base']

    def save(base, confirm=False, data=None, draft=False):
        if data is None:
            data = json.loads(base)[0]
        return rpc('call', 'save', payload=dict(base=base, data=json.dumps(data), confirm=confirm, draft=draft))

    def wait_for(check):
        for _ in range(160):
            assert worker.poll() is None
            if status.exists():
                snapshot = json.loads(status.read_text())
                if check(snapshot):
                    return snapshot
            time.sleep(.05)
        raise AssertionError(status.read_text())

    assert rpc('init')['ok']
    private = root / 'trust/private'
    signatures = root / 'trust/signatures.json'
    assert private.stat().st_mode & 0o077 == 0
    assert (root / 'trust').stat().st_mode & 0o077 == 0
    old = review()
    data, blocked = json.loads(old)
    assert not blocked
    data['office']['entry'] = ['192.0.2.2']
    assert save(old, data=data)['ok']
    assert 'error' in save(old, confirm=True)
    data['office']['entry'] = ['192.0.2.2; invalid']
    assert 'error' in save(review(), data=data)
    trusted = config.read_text()
    original = signatures.read_text()
    status = root / 'run/status.json'
    calls.write_text("")
    worker = subprocess.Popen(['ucode', 'main.uc'], cwd=root, env=env)
    try:
        wait_for(lambda s: s['sets']['office']['count'] == 1)
        assert calls.read_text().splitlines() == ['-V'] * 3
        for _ in range(3):
            assert not json.loads(review())[1]
            worker.send_signal(signal.SIGHUP)
            time.sleep(.5)
        assert calls.read_text().splitlines() == ['-V'] * 3
        proposed = json.loads(review())[0]
        proposed['office']['entry'] = ['192.0.2.4']
        draft = save(review(), data=proposed, draft=True)
        assert draft.get('approval'), draft
        assert config.read_text() == trusted and signatures.read_text() == original
        assert calls.read_text().splitlines() == ['-V'] * 3 + ['-S'] * 2
        # Simulate the UCI Apply notification followed by a timed rollback.
        def apply_draft(draft, address='192.0.2.4'):
            config.write_text(trusted.replace('192.0.2.2', address).replace(
                "config settings 'global'", "config settings 'global'\n option approval '%s'" % draft['approval']))

        apply_draft(draft)
        worker.send_signal(signal.SIGHUP)
        wait_for(lambda s: '192.0.2.4' in (root / 'batch').read_text() and not s['blocked'])
        assert calls.read_text().count('-V') == 6
        config.write_text(trusted)
        worker.send_signal(signal.SIGHUP)
        wait_for(lambda s: signatures.read_text() == original and not s['blocked'])
        assert calls.read_text().count('-V') == 9
        config.write_text(trusted.replace('192.0.2.2', '192.0.2.3'))
        bad = wait_for(lambda s: 'office' in s['blocked'])
        assert bad['sets']['office']['count'] == 0 and bad['sets']['other']['count'] == 1
        assert '192.0.2.3' not in (root / 'batch').read_text()
        assert 'error' in save(review())
        config.write_text(trusted)
        assert rpc('init')['ok']
        assert 'office' in json.loads(review())[1]
        assert save(review(), True)['ok']
        wait_for(lambda s: not s['blocked'] and s['sets']['office']['count'] == 1)
        config.write_text(trusted.replace('127.0.0.1', '192.0.2.10'))
        bad = wait_for(lambda s: 'global' in s['blocked'])
        assert all(g['count'] == 0 for g in bad['sets'].values())
        config.write_text(trusted)
        assert save(review(), True)['ok']
        swapped = json.loads(original)
        swapped['office'], swapped['other'] = swapped['other'], swapped['office']
        signatures.write_text(json.dumps(swapped))
        wait_for(lambda s: 'office' in s['blocked'] and 'other' in s['blocked'])
        assert set(json.loads(review())[1]) == {'office', 'other'}
        assert save(review(), True)['ok']
        signatures.unlink()
        bad = wait_for(lambda s: 'global' in s['blocked'] and 'other' in s['blocked'])
        assert all(g['count'] == 0 for g in bad['sets'].values())
        assert '/0' not in (root / 'batch').read_text()
        assert 'error' in save(review())
        assert save(review(), True)['ok']
        wait_for(lambda s: not s['blocked'] and s['sets']['office']['count'] == 1)
        # Commit a modified draft with the correct approval ID. It must
        # neither activate the modified entry nor promote its signatures.
        draft = save(review(), data=proposed, draft=True)
        prior = signatures.read_text()
        apply_draft(draft, '192.0.2.99')
        worker.send_signal(signal.SIGHUP)
        wait_for(lambda s: 'global' in s['blocked'] and 'office' in s['blocked'])
        assert signatures.read_text() == prior
        assert '192.0.2.99' not in (root / 'batch').read_text()
        recovery = save(review(), confirm=True, data=proposed, draft=True)
        apply_draft(recovery)
        worker.send_signal(signal.SIGHUP)
        wait_for(lambda s: not s['blocked'] and s['sets']['office']['count'] == 1)
    finally:
        worker.terminate()
        worker.wait(timeout=5)
print('Signature migration, locking, tamper detection, explicit recovery and stale saves passed')
