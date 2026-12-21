#!/usr/bin/env python3
"""Real two-VM acceptance through public CLI; always stop owned compute on exit."""
import argparse
import base64
import datetime
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request
from dev import Lab, ROOT, DEFAULT, save, disk_guard, free_port

SERVER = '''import http.server,time
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200); self.end_headers()
  if self.path == '/stream':
   try:
    for _ in range(1200): self.wfile.write(b'tick\\n'); self.wfile.flush(); time.sleep(.3)
   except (BrokenPipeError, ConnectionResetError): pass
  else: self.wfile.write(b'hello-from-hybrid-b')
 def log_message(self,*args): pass
http.server.ThreadingHTTPServer(('127.0.0.1',8080), Handler).serve_forever()
'''


def eventually(read_only, timeout=45):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            result = read_only()
            if result:
                return result
        except Exception as error:
            last = error
        time.sleep(1)
    raise RuntimeError('Read-only readiness check timed out: ' + str(last))


def run(args):
    lab = Lab(args.state)
    if lab.data and any(lab.alive(n) for n in lab.data.get('processes', {})):
        raise RuntimeError('Finish the active laboratory run and stop it before starting acceptance')
    evidence = {'layer': 'real_local_mac_two_vms', 'status': 'running', 'events': [],
                'limitations': ['Same physical Mac and loopback relay; not cross-NAT or three-node acceptance',
                                'Shared company JuiceFS and Linux/KVM remain external acceptance items']}

    def event(name, detail):
        evidence['events'].append({'test': name, 'status': 'passed', 'detail': detail,
                                   'at': datetime.datetime.now(datetime.timezone.utc).isoformat()})
        save(args.evidence, evidence)
        print(name, flush=True)

    def catalog():
        return {s['id']: s for s in lab.cli('list')}

    def execute(ident, *argv):
        result = lab.cli('exec', ident, '--', *argv)
        if result['state'] != 'completed' or result['exit_code']:
            raise RuntimeError('Guest command did not complete successfully')
        return base64.b64decode(result.get('stdout') or '').decode()

    def create(name, node, extra=()):
        # A VM can grow to its entire 5 GiB system + 1 GiB work disk; reserve it.
        disk_guard(lab.path, reserve_bytes=6 * 1024**3)
        lab.data.setdefault('create_intents', []).append({'name': name, 'node': node, 'idempotency_key': name + '-create'})
        lab.persist()  # Recovery must know the intent even if the POST reply is lost.
        spec = ['create', name, '--node', node, '--runtime', 'mac-vz', '--environment',
                str(lab.path / 'environment.json'), '--cpu', '2', '--memory', '2048', '--disk', '1',
                '--idempotency-key', name + '-create', *extra]
        operation = lab.cli(*spec)
        ident = operation['sandbox_id']
        if ident not in lab.data['sandboxes']:
            lab.data['sandboxes'].append(ident)
            lab.persist()
        duplicate = lab.cli(*spec)
        assert duplicate['id'] == operation['id'], 'Idempotent creation changed operation ID'
        return ident, operation['id']

    try:
        lab.up(args.environment, args.juicefs)
        eventually(lambda: len([n for n in lab.cli('nodes') if not n.get('revoked') and
                                any(c['runtime'] == 'mac-vz' and c['available'] and c['network_isolation']
                                    for c in n.get('capabilities', []))]) == 2)
        nodes = lab.cli('nodes')
        assert len({n['id'] for n in nodes}) == 2
        event('two-independent-device-identities', [n['id'] for n in nodes])
        if any(s['observed'] not in ('stopped', 'deleted') for s in catalog().values()):
            raise RuntimeError('Existing lab compute must stop before a new two-VM run')
        suffix = str(time.time_ns())[-10:]
        a, op_a = create('smoke-a-' + suffix, 'node-a')
        lab.cli('operations', op_a, '--wait')
        b, op_b = create('smoke-b-' + suffix, 'node-b')
        lab.cli('operations', op_b, '--wait')
        disk_identity = {}
        for ident, node in ((a, 'node-a'), (b, 'node-b')):
            record_path = lab.path / (node + '-vz') / 'mac/instances' / ident / 'record.json'
            record = json.loads(record_path.read_text())
            assert record['Sandbox']['id'] == ident
            disk = lab.path / (node + '-vz') / 'mac/lima/_disks' / record['Disk'] / 'datadisk'
            info = disk.stat()
            disk_identity[str(disk)] = {'inode': info.st_ino, 'bytes': info.st_size, 'sandbox': ident}
        event('create-two-real-vms-idempotently', {'sandboxes': [a, b], 'limits': '2 vCPU / 2048 MiB each'})
        assert lab.cli('list', subject='bob') == [], 'Operator saw another user sandbox'
        event('second-user-resource-isolation', 'Bob cannot list Alice owned compute')
        assert execute(a, 'sh', '-c', 'printf retained-hybrid > /workspace/hybrid-marker; cat /workspace/hybrid-marker') == 'retained-hybrid'
        event('foreground-exec-via-tailcat', 'Pinned guest SSH executed exact argv via authorized tailcat connection')
        before = catalog()[a]['boot_id']
        argv = lab.data['processes']['node-a']['argv']
        lab.stop('node-a')
        lab.start('node-a', argv)
        eventually(lambda: execute(a, 'cat', '/workspace/hybrid-marker') == 'retained-hybrid')
        assert catalog()[a]['boot_id'] == before
        event('agent-restart-preserves-existing-vm', {'boot_id': before})
        argv = lab.data['processes']['control']['argv']
        lab.stop('control')
        lab.start('control', argv)
        eventually(lambda: catalog()[a]['boot_id'] == before)
        event('control-restart-recovers-state', 'Same sandbox and boot identity after SQLite reopen')
        lab.cli('stop', a, '--wait')
        lab.cli('start', a, '--wait')
        assert execute(a, 'cat', '/workspace/hybrid-marker') == 'retained-hybrid'
        assert catalog()[a]['boot_id'] != before
        event('normal-stop-start-retains-workspace', {'old_boot_id': before, 'new_boot_id': catalog()[a]['boot_id']})
        launch = "import subprocess; f=open('/workspace/hybrid-service.log','ab'); subprocess.Popen(['python3','-u','-c'," + repr(SERVER) + "],stdin=subprocess.DEVNULL,stdout=f,stderr=f,start_new_session=True)"
        execute(b, 'python3', '-c', launch)
        service = lab.cli('service', 'add', b, 'fixture-http', '--port', '8080')
        port = free_port()
        lab.start('forward', [ROOT / 'bin/sbx', '--config', lab.path / 'alice.json', 'connect', b,
                              'fixture-http', '--listen', f'127.0.0.1:{port}'])
        def http_read():
            with urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=5) as response:
                return response.read() == b'hello-from-hybrid-b'
        eventually(http_read)
        event('user-service-forward', {'service': service['id']})
        link = lab.cli('link', 'create', a, b, 'fixture-http', '--port', '18080')
        read_link = "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:18080/',timeout=5).read().decode())"
        eventually(lambda: execute(a, 'python3', '-c', read_link).strip() == 'hello-from-hybrid-b')
        event('double-vm-service-link', {'link': link['id']})
        stream = "import socket,pathlib; s=socket.create_connection(('127.0.0.1',18080),5); s.settimeout(20); s.sendall(b'GET /stream HTTP/1.0\\r\\n\\r\\n'); first=s.recv(1024); assert first; pathlib.Path('/workspace/stream-established').write_text('yes'); n=1\nwhile s.recv(1024): n+=1\nprint('existing-stream-closed')"
        child = subprocess.Popen([str(ROOT / 'bin/sbx'), '--config', str(lab.path / 'alice.json'),
                                  'exec', a, '--', 'python3', '-c', stream], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            eventually(lambda: execute(a, 'cat', '/workspace/stream-established') == 'yes', timeout=12)
            revoked_at = time.monotonic()
            lab.cli('link', 'revoke', link['id'])
            output, error = child.communicate(timeout=12)
            assert child.returncode == 0 and 'existing-stream-closed' in output, error
            assert time.monotonic() - revoked_at < 12, 'Revocation exceeded local polling/flow shutdown deadline'
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
        event('link-revocation-closes-existing-stream', 'Established guest-to-guest HTTP stream received EOF')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(8)
            listener.settimeout(2)
            host_port = listener.getsockname()[1]
            with socket.create_connection(listener.getsockname(), timeout=2) as baseline:
                connection, _ = listener.accept()
                connection.close()
            denied = "import socket\ntry:\n s=socket.create_connection(('192.168.5.2'," + str(host_port) + "),3); s.sendall(b'forbidden'); s.close(); raise RuntimeError('bypass available')\nexcept (TimeoutError,ConnectionError,OSError): pass\nprint('egress-denied')"
            assert 'egress-denied' in execute(a, 'python3', '-c', denied)
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                pass
            else:
                connection.close()
                raise RuntimeError('Guest bypass reached the positively verified host listener')
        event('guest-outside-proxy-egress-denied', 'Owned host loopback listener accepts host baseline; guest cannot reach it via Lima host gateway; no packet accepted')
        lab.stop('forward')
        for ident in (b, a):
            lab.cli('delete', ident, '--wait')
            assert catalog()[ident]['observed'] == 'deleted'
        for path, identity in disk_identity.items():
            info = Path(path).stat()
            assert info.st_ino == identity['inode'] and info.st_size == identity['bytes'], 'Original work disk missing or replaced'
        event('delete-compute-keeps-work-disks', disk_identity)
        evidence['status'] = 'passed'
    except Exception as error:
        evidence['status'] = 'failed'
        evidence['error'] = str(error)
        raise
    finally:
        try:
            evidence['cleanup'] = lab.down()
        except Exception as error:
            evidence['cleanup'] = {'status': 'failed', 'error': str(error)}
            evidence['status'] = 'failed'
        save(args.evidence, evidence)
    if evidence['status'] != 'passed':
        raise RuntimeError('Validation or cleanup failed; inspect evidence')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=DEFAULT)
    parser.add_argument('--environment', type=Path)
    parser.add_argument('--juicefs', type=Path)
    parser.add_argument('--evidence', type=Path, default=ROOT / 'artifacts/implementation/unified-local-smoke.json')
    try:
        run(parser.parse_args())
    except Exception as error:
        print('smoke-local:', error, file=sys.stderr)
        sys.exit(1)
