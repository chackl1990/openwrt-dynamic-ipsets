"""Simulate procd restart failure and recovery with a recording nft stub."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'run').mkdir()
    status = root / 'run/status.json'
    for f in Path('dynamic-ipsets/usr/share/dynamic-ipsets').glob('*.uc'):
        text = f.read_text().replace('/etc/config', tmp).replace('/var/run/dynamic-ipsets', tmp + '/run')
        text = text.replace('sleep(30000)', 'sleep(250)').replace(' < 90)', ' < 2)')
        text = text.replace('/etc/dynamic-ipsets', tmp + '/trust')
        (root / f.name).write_text(text)
    (root / 'firewall').write_text('config defaults\n')
    config = root / 'dynamic_ipsets'
    config.write_text("""config settings 'global'
config set 'office'
 option failure_policy 'allow'
 list entry '192.0.2.1'
config set 'closed'
 list entry '192.0.2.2'
config set 'disabled'
 option failure_policy 'allow'
 option enabled '0'
 list entry '192.0.2.3'
config set 'empty'
 option failure_policy 'allow'
""")
    for name, cmd in [('nft', 'if [ "$1" = list ]; then echo "elements ="; else cat >> batch; fi'),
                      ('ubus', 'echo "$*" >> restart'), ('fw4', 'exit 0')]:
        (root / name).write_text('#!/bin/sh\n' + cmd + '\n')
        (root / name).chmod(0o755)
    env = dict(os.environ, PATH=tmp + ':' + os.environ['PATH'])
    def run(*args):
        return subprocess.Popen(['ucode', *args], cwd=root, env=env)

    def until(check):
        for _ in range(120):
            if status.exists() and check(json.loads(status.read_text())):
                return
            time.sleep(.05)
        raise AssertionError(status.read_text() if status.exists() else 'missing status')

    assert run('sign.uc', 'init').wait() == 0
    worker = run('main.uc')
    watch = run('watchdog.uc')
    try:
        until(lambda s: s['sets']['office']['count'] == 1)
        assert '/0' not in (root / 'batch').read_text()
        worker.kill()
        worker.wait()
        until(lambda s: s.get('watchdog'))
        assert '"instance":"worker"' in (root / 'restart').read_text()
        assert json.loads(status.read_text())['sets']['office']['fallback'] == {'4': 'allow', '6': 'block'}
        lines = [line for line in (root / 'batch').read_text().splitlines() if '/0' in line]
        assert lines and all('office_v4_dyn { 0.0.0.0/0 }' in line for line in lines), lines
        original = config.read_text()
        config.write_text(original.replace(" list entry '192.0.2.1'", ''))
        until(lambda s: 'office' in s.get('blocked', []))
        assert '0.0.0.0/0' not in (root / 'batch').read_text().split('flush set inet fw4 office_v4_dyn')[-1]
        config.write_text(original)
        base = json.loads(subprocess.check_output(['ucode', 'sign.uc', 'call', 'read'], cwd=root))['base']
        payload = dict(base=base, data=json.dumps(json.loads(base)[0]), confirm=True)
        assert json.loads(subprocess.check_output(['ucode', 'sign.uc', 'call', 'save'],
                          input=json.dumps(payload).encode(), cwd=root))['ok']
        worker = run('main.uc')
        until(lambda s: not s.get('watchdog') and s['sets']['office']['count'] == 1)
        assert '192.0.2.1' in (root / 'batch').read_text().split('flush set inet fw4 office_v4_dyn')[-1]
    finally:
        watch.terminate()
        watch.wait(timeout=4)
        worker.terminate()
        worker.wait(timeout=4)
    assert run('watchdog.uc', 'stop').wait(timeout=4) == 0
    assert not status.exists()
print('Watchdog restart, family isolation, configuration change and recovery passed')
