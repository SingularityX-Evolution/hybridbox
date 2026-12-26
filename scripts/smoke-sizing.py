#!/usr/bin/env python3
"""Real Mac VZ sizing acceptance through a private loopback console and control."""
import argparse
import base64
import datetime
import hashlib
import http.cookiejar
import json
from pathlib import Path
import shutil
import threading
import time
import urllib.error
import urllib.request
import uuid

from console import Console, make_server
from dev import Lab, save


def run(state, environment, output):
    if state.exists() or output.resolve().is_relative_to(state.resolve()):
        raise RuntimeError('Use a new short state path and an evidence path outside it')
    lab = Lab(state)
    evidence = {'layer': 'real Mac VZ through the authenticated console bridge', 'checks': []}

    def record(check, **details):
        evidence['checks'].append({'check': check, **details})
        save(output, evidence)
        print(check, flush=True)

    def eventually(get, description, seconds=180):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            value = get()
            if value:
                return value
            time.sleep(1)
        raise RuntimeError('Timed out waiting for ' + description)

    def operation(op, expect='succeeded'):
        def finished():
            value = lab.cli('operations', op['id'])
            if value['state'] in ('failed', 'cancelled', 'succeeded'):
                assert value['state'] == expect, value
                return value
        return eventually(finished, op['action'] + ' to finish')

    def guest(ident, command):
        value = lab.cli('exec', ident, '--timeout', '20s', '--', 'sh', '-ceu', command)
        assert value['state'] == 'completed' and value['exit_code'] == 0, value
        return base64.b64decode(value.get('stdout') or '').decode()

    def check_boot(ident, cpu, ram, initial=None):
        lines = guest(ident, '''
            nproc --all
            awk '/^MemTotal:/ {print $2}' /proc/meminfo
            cat /etc/hybridbox/sandbox-id /proc/sys/kernel/random/boot_id
            findmnt -n -o SOURCE --target "$HOME/sizing-root"
            findmnt -n -o SOURCE --target /workspace/sizing-work
            sha256sum "$HOME/sizing-root" /workspace/sizing-work | cut -d ' ' -f 1
        ''').splitlines()
        vcpu, effective = map(int, lines[:2])
        assert vcpu == cpu and (ram - 320) * 1024 < effective <= ram * 1024, lines
        sandbox, boot, system, work, root_hash, work_hash = lines[2:]
        assert sandbox == ident and system != work, lines
        assert root_hash == hashlib.sha256(b'sizing-system\n').hexdigest()
        assert work_hash == hashlib.sha256(b'sizing-work\n').hexdigest()
        identity = (sandbox, system, work, root_hash, work_hash)
        assert initial is None or identity == initial, lines
        record('guest capacity and persistent identity', vcpu=vcpu, configured_ram_mib=ram,
               effective_ram_kib=effective, sandbox_id=sandbox, boot_id=boot,
               system_device=system, work_device=work, system_sha256=root_hash, work_sha256=work_hash)
        return identity, boot

    server, thread = None, None
    completed = False
    try:
        lab.up(environment)
        console = Console(state)
        server = make_server(console)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        csrf = ''

        def request(path, body=None, want=200):
            headers = {'Origin': server.origin, 'X-CSRF-Token': csrf}
            if body is not None:
                headers['Content-Type'] = 'application/json'
            req = urllib.request.Request(server.origin + path,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers=headers)
            try:
                response = client.open(req, timeout=45)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                value = json.load(response)
                assert response.status == want, (path, response.status, value)
                return value

        csrf = request('/api/session', {'token': console.bootstrap_token})['csrf']
        node = eventually(lambda: next((n for n in request('/api/state')['nodes']
                                       if n['name'] == 'node-a' and n['online'] and n['creation']
                                       and any(c.get('resource_sizing') for c in n['capabilities'])), None),
                          'resource sizing capability and runtime')
        create = {'name': 'sizing-smoke', 'node_id': node['id'], 'vcpu': 1,
                  'memory_mib': 1536, 'request_id': str(uuid.uuid4())}
        assert request('/api/sandboxes', {**create, 'memory_mib': 1537}, 400)['error']['code'] == 'invalid_resources'
        created = request('/api/sandboxes', create, 202)
        assert request('/api/sandboxes', create, 202)['id'] == created['id']
        assert request('/api/sandboxes', {**create, 'vcpu': 2}, 409)['error']['code'] == 'idempotency_conflict'
        ident = created['sandbox_id']
        base = '/api/sandboxes/' + ident
        operation(created)
        record('authenticated custom creation and idempotency', sandbox=ident)

        def sandbox():
            return next(s for s in request('/api/state')['sandboxes'] if s['id'] == ident)

        def resize(cpu, ram, status=202):
            payload = {'vcpu': cpu, 'memory_mib': ram, 'expected_revision': sandbox()['revision'],
                       'request_id': str(uuid.uuid4())}
            return payload, request(base + '/resize', payload, status)

        def lifecycle(action):
            return operation(request(base + '/' + action, {'request_id': str(uuid.uuid4())}, 202))

        guest(ident, '''printf '%s\n' sizing-system > "$HOME/sizing-root"
            printf '%s\n' sizing-work > /workspace/sizing-work; sync''')
        original = sandbox()
        identity, boot = check_boot(ident, 1, 1536)
        _, rejection = resize(2, 2048, 409)
        assert rejection['error']['code'] == 'invalid_state'

        lifecycle('stop')
        payload, enlarged = resize(2, 2048)
        assert request(base + '/resize', payload, 202)['id'] == enlarged['id']
        operation(enlarged)
        lifecycle('start')
        _, enlarged_boot = check_boot(ident, 2, 2048, identity)
        assert boot != enlarged_boot

        lifecycle('stop')
        # Only this test VM's private record directory is made read-only.
        # The runtime's normal atomic write must fail with the original record intact.
        record_dir = state / 'node-a-vz/mac/instances' / ident
        mode = record_dir.stat().st_mode & 0o777
        record_dir.chmod(0o500)
        try:
            _, rejected = resize(1, 1792)
            failed = operation(rejected, 'failed')
            assert 'resize rejected' in failed['error'].lower(), failed
            assert sandbox()['resources']['memory_mib'] == 2048
        finally:
            record_dir.chmod(mode)
        lifecycle('start')
        check_boot(ident, 2, 2048, identity)
        record('runtime record write failure preserved bootable original sizing')

        lifecycle('stop')
        _, reduced = resize(1, 1280)
        operation(reduced)
        lab.data = Lab(state).data
        argv = lab.data['processes']['node-a']['argv']
        lab.stop('node-a')
        lab.start('node-a', argv)
        eventually(lambda: next((n for n in request('/api/state')['nodes']
                                 if n['id'] == node['id'] and n['online'] and
                                 any(c.get('resource_sizing') for c in n['capabilities'])), None), 'node restart')
        lifecycle('start')
        check_boot(ident, 1, 1280, identity)
        latest = sandbox()
        for key in ('id', 'owner', 'project', 'node_id', 'work_disk_id', 'mounts', 'access'):
            assert latest.get(key) == original.get(key), (key, latest.get(key), original.get(key))
        assert latest['resources']['disk_gib'] == 1
        record('downsizing and node restart retained identity and access')
        lifecycle('stop')
        lab.cli('delete', ident, '--yes', '--wait')
        completed = True
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)
        lab.down()
        lab = Lab(state)
        if completed:
            assert not any(lab.alive(name) for name in lab.data['processes'])
            shutil.rmtree(state)  # This invocation required a new state path.
            record('test VM and private state removed')
        evidence['status'] = 'passed' if completed else 'failed'
        evidence['finished_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        save(output, evidence)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--environment', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    run(args.state.resolve(), args.environment.resolve(), args.evidence.resolve())
