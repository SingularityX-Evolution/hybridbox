#!/usr/bin/env python3
"""Private, restartable two-agent local laboratory. No cloud or global services."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

try:
    import fcntl
except ImportError:
    fcntl = None

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = Path('/private/tmp' if sys.platform == 'darwin' else '/tmp') / (
    'sbx-dev-' + hashlib.sha256(str(ROOT).encode()).hexdigest()[:8])


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(path.suffix + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)


def load(path):
    return json.loads(Path(path).read_text())


@contextmanager
def manifest_lock(state_dir):
    """Cross-process advisory file lock guarding lab.json read-modify-write."""
    if fcntl is None:
        yield
        return
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(directory / 'lab.json.lock', os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def stamp(pid):
    p = subprocess.run(['ps', '-p', str(pid), '-o', 'lstart='], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ''


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def lab_state_dir(root):
    # Keep existing labs on the same allocation lock and resource registry.
    legacy = root / '.sbx'
    if (legacy / 'resource-roots.json').exists() or (legacy / 'console-allocation.lock').exists():
        return legacy
    return root / '.hbx'


def register_root(path):
    registry = lab_state_dir(ROOT) / 'resource-roots.json'
    roots = load(registry) if registry.exists() else []
    value = str(Path(path).resolve())
    if value not in roots:
        save(registry, roots + [value])


def disk_guard(state, reserve_bytes=0):
    free = shutil.disk_usage(ROOT).free
    gib = 1024**3
    required = 20 * gib + reserve_bytes
    if free < required:
        # Round available down and the gap up so a small deficit never says 0.
        available = math.floor(free * 100 / gib) / 100
        gap = math.ceil((required - free) * 100 / gib) / 100
        raise RuntimeError(
            f'磁盘空间不足：当前可用 {available:.2f} GiB，本次预留 {reserve_bytes / gib:.2f} GiB，'
            f'分配后需保留 20 GiB；至少需要 {required / gib:.2f} GiB 可用，'
            f'还需释放至少 {gap:.2f} GiB。清理后可重试，调整 VM 数量配额不会解除磁盘保护。')
    # Count every registered laboratory root, not just this invocation's state.
    paths = [ROOT / p for p in ('.tools', '.cache', 'bin')]
    registry = lab_state_dir(ROOT) / 'resource-roots.json'
    paths += [Path(p) for p in (load(registry) if registry.exists() else [])]
    paths += [Path(state)]
    paths = sorted(set(p.resolve() for p in paths if p.exists()), key=lambda p: len(p.parts))
    unique = []
    for path in paths:
        if not any(path.is_relative_to(parent) for parent in unique):
            unique.append(path)
    paths = unique
    used = sum(int(subprocess.check_output(['du', '-sk', str(p)], text=True).split()[0]) * 1024 for p in paths)
    if used + reserve_bytes > 20 * 1024**3:
        raise RuntimeError(
            f'项目磁盘预算 20 GiB 不足：已占用 {used / gib:.2f} GiB，'
            f'本次预留 {reserve_bytes / gib:.2f} GiB；请先释放项目资源。')
    return {'allocated_bytes': used, 'reserved_next_bytes': reserve_bytes, 'free_bytes': free, 'roots': [str(p) for p in paths]}


class Lab:
    def __init__(self, state):
        self.path = Path(state).resolve()
        self.manifest = self.path / 'lab.json'
        self.data = load(self.manifest) if self.manifest.exists() else None
        if self.data and self.data.get('repository') != str(ROOT):
            raise RuntimeError('Laboratory belongs to a different repository')
        self._loaded_intents = {
            action: [dict(item) for item in (self.data.get(action + '_intents') or []) if isinstance(item, dict)]
            for action in ('create', 'start')
        } if isinstance(self.data, dict) else {'create': [], 'start': []}
        self._loaded_receipts = (
            [dict(row) for row in (self.data.get('volume_receipts') or []) if isinstance(row, dict)]
            if isinstance(self.data, dict) else []
        )

    def persist(self):
        save(self.manifest, self.data)

    def cli(self, *args, subject='alice', stdin=None, json_output=True, timeout=600):
        command = [str(ROOT / 'bin/hbx'), '--config', str(self.path / (subject + '.json'))]
        if json_output:
            command += ['--json']
        command += list(args)
        p = subprocess.run(command, input=stdin, text=True, capture_output=True, timeout=timeout)
        if p.returncode:
            # Never echo enrollment stdin or stored credentials.
            raise RuntimeError(f'hbx {args[0]} failed ({p.returncode}): {p.stderr[-3000:]}')
        return json.loads(p.stdout) if json_output else p.stdout

    def alive(self, name):
        p = self.data.get('processes', {}).get(name, {})
        return bool(p.get('start') and stamp(p['pid']) == p['start'])

    def start(self, name, argv):
        if self.alive(name):
            return
        log = self.path / (name + '.log')
        fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, 'a') as output:
            p = subprocess.Popen([str(a) for a in argv], cwd=ROOT, stdout=output,
                                 stderr=output, stdin=subprocess.DEVNULL, start_new_session=True)
        started = stamp(p.pid)
        if not started:
            raise RuntimeError(f'{name} exited; inspect {log}')
        self.data.setdefault('processes', {})[name] = {'pid': p.pid, 'start': started, 'argv': [str(a) for a in argv]}
        self.persist()

    def stop(self, name):
        if not self.alive(name):
            return
        p = self.data['processes'][name]
        os.kill(p['pid'], signal.SIGTERM)
        deadline = time.monotonic() + 20
        while self.alive(name) and time.monotonic() < deadline:
            time.sleep(.2)
        if self.alive(name):
            raise RuntimeError(f'{name} did not stop normally; process preserved for diagnosis')

    def wait_url(self, url, ca=None):
        context = ssl.create_default_context(cafile=str(ca)) if ca else None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(url, context=context, timeout=2) as response:
                    if response.status == 200:
                        return
            except (OSError, ValueError):
                time.sleep(.2)
        raise RuntimeError('Service did not become ready: ' + url)

    def initialize(self, environment, juicefs):
        if self.data:
            return
        if not environment:
            raise RuntimeError('First start requires --environment with an approved local image recipe')
        if self.path.exists() and any(self.path.iterdir()):
            raise RuntimeError('Refusing to adopt a nonempty unregistered directory')
        self.path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.path, 0o700)
        env = load(environment)
        if env.get('arch') != 'arm64' or sys.platform != 'darwin':
            raise RuntimeError('This local two-VM lab currently targets macOS ARM64; Linux uses the runbook')
        image = Path(env['image']).resolve()
        if not image.is_file() or hashlib.file_digest(image.open('rb'), 'sha256').hexdigest() != env['image_sha256']:
            raise RuntimeError('Environment image missing or digest mismatch')
        env['image'] = str(image)
        env['helper_path'] = str((ROOT / 'bin/sbx-guest-helper-linux-arm64').resolve())
        save(self.path / 'environment.json', env)
        save(self.path / 'environments.json', [env])
        self.data = {'version': 1, 'repository': str(ROOT), 'issuer_port': free_port(),
                     'control_port': free_port(), 'processes': {}, 'sandboxes': [],
                     'juicefs': str(Path(juicefs).resolve()) if juicefs else '',
                     'limits': {'concurrent_vms': 2, 'vcpu_per_vm': 2, 'memory_mib_per_vm': 2048}}
        self.persist()

    def up(self, environment=None, juicefs=None):
        if not (ROOT / 'bin/hbx').exists():
            raise RuntimeError('Run scripts/build.sh first')
        disk_guard(self.path)
        self.initialize(environment, juicefs)
        register_root(self.path)
        hbx = ROOT / 'bin/hbx'
        issuer = f"http://127.0.0.1:{self.data['issuer_port']}"
        origin = f"https://127.0.0.1:{self.data['control_port']}"
        self.start('idp', [hbx, 'dev-idp', 'serve', '--listen', issuer.removeprefix('http://')])
        self.wait_url(issuer + '/.well-known/openid-configuration')
        self.start('control', [hbx, 'control', 'serve', '--state', self.path / 'control',
                              '--listen', origin.removeprefix('https://'), '--issuer', issuer,
                              '--members', 'alice=owner,bob=operator', '--project', 'poc'])
        ca = self.path / 'control/ca.pem'
        deadline = time.monotonic() + 15
        while not ca.exists() and time.monotonic() < deadline:
            time.sleep(.1)
        self.wait_url(origin + '/healthz', ca)
        for subject in ('alice', 'bob'):
            self.cli('login', '--url', origin, '--ca', str(ca), '--issuer', issuer,
                     '--client-id', 'sbx', '--dev', '--subject', subject, subject=subject)
        # Relay config is public but each rewrite belongs to this owned process.
        region = self.path / 'relay.json'
        if not self.alive('relay') and region.exists():
            region.unlink()
        self.start('relay', [ROOT / 'bin/sbx-relay', '--region', region])
        deadline = time.monotonic() + 20
        while not region.exists() and time.monotonic() < deadline:
            time.sleep(.1)
        if not region.exists():
            raise RuntimeError('Relay did not become ready')
        for name in ('node-a', 'node-b'):
            state = self.path / name
            if not (state / 'node.json').exists():
                token = self.cli('node', 'enrollment', 'create', '--project', 'poc')['token']
                self.cli('node', 'join', '--name', name, '--state', str(state), '--token-stdin', stdin=token)
            argv = [hbx, 'agent', '--config', state / 'node.json', '--runtime-state', self.path / (name + '-vz'),
                    '--helper', (ROOT / 'bin/sbx-guest-helper-linux-arm64').resolve(), '--environments', self.path / 'environments.json',
                    '--relay-json', region, '--poll', '1s']
            if self.data.get('juicefs'):
                argv += ['--juicefs', self.data['juicefs']]
            self.start(name, argv)
        self.data['resource_usage'] = disk_guard(self.path)
        self.persist()
        return {'state': str(self.path), 'client': str(self.path / 'alice.json'),
                'issuer': issuer, 'control': origin, 'status': 'started'}

    def down(self):
        if not self.data:
            return {'status': 'not-created'}
        # Stop the console first so shutdown cannot race a new browser mutation.
        if 'console' in self.data.get('processes', {}):
            self.stop('console')
        # Console creates may have extended the ownership manifest since construction.
        if self.manifest.exists():
            self.data = load(self.manifest)
        failures = []
        if self.data.get('sandboxes') or self.data.get('create_intents'):
            try:
                operations = self.cli('operations')
                for intent in self.data.get('create_intents', []):
                    matches = [o for o in operations if o['idempotency_key'] == intent['idempotency_key'] and o['action'] == 'create']
                    for operation in matches:
                        ident = operation['sandbox_id']
                        if ident not in self.data['sandboxes']:
                            self.data['sandboxes'].append(ident)
                self.persist()
                catalog = {v['id']: v for v in self.cli('list')}
                unresolved = [o['id'] for o in operations if o['sandbox_id'] in self.data['sandboxes']
                              and o['state'] in ('pending', 'running', 'unknown')]
                if unresolved:
                    raise RuntimeError('Owned operations still require reconciliation: ' + ', '.join(unresolved))
                for ident in self.data['sandboxes']:
                    item = catalog.get(ident)
                    if not item:
                        raise RuntimeError('Owned sandbox missing from catalog: ' + ident)
                    if item['desired'] == 'deleted' and item['observed'] != 'deleted':
                        raise RuntimeError('Compute deletion is not yet observed: ' + ident)
                    if item['observed'] not in ('stopped', 'deleted'):
                        self.cli('stop', ident, '--wait')
                        actual = {v['id']: v for v in self.cli('list')}.get(ident)
                        if not actual or actual['observed'] not in ('stopped', 'deleted'):
                            raise RuntimeError('Compute stop is not confirmed: ' + ident)
            except Exception as error:
                failures.append(str(error))
        if failures:
            # Leave management processes alive so shutdown can be retried.
            raise RuntimeError('Could not confirm all owned VMs stopped; management preserved: ' + '; '.join(failures))
        for name in ('forward', 'node-b', 'node-a', 'relay', 'control', 'idp'):
            self.stop(name)
        return {'status': 'stopped', 'work_disks': 'retained', 'state': str(self.path)}

    def clean_compute(self):
        """Reclaim only registered, already stopped compute; retain work disks."""
        self.up()
        try:
            operations = self.cli('operations')
            if any(o['sandbox_id'] in self.data['sandboxes'] and o['state'] in ('pending', 'running', 'unknown') for o in operations):
                raise RuntimeError('Reconcile owned operations before deleting compute')
            catalog = {v['id']: v for v in self.cli('list')}
            for ident in self.data['sandboxes']:
                if ident not in catalog or catalog[ident]['observed'] not in ('stopped', 'deleted'):
                    raise RuntimeError('Only registered, observed stopped compute may be cleaned')
            for ident in self.data['sandboxes']:
                if catalog[ident]['observed'] == 'stopped':
                    self.cli('delete', ident, '--yes', '--wait')
            return {'status': 'compute-deleted', 'work_disks': 'retained'}
        finally:
            self.down()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['up', 'down', 'status', 'restart-agent', 'clean-compute'])
    parser.add_argument('--state', type=Path, default=DEFAULT)
    parser.add_argument('--environment', type=Path)
    parser.add_argument('--juicefs', type=Path)
    parser.add_argument('--node', choices=['node-a', 'node-b'], default='node-a')
    args = parser.parse_args()
    lab = Lab(args.state)
    if args.command == 'up':
        result = lab.up(args.environment, args.juicefs)
    elif args.command == 'down':
        result = lab.down()
    elif args.command == 'clean-compute':
        result = lab.clean_compute()
    elif args.command == 'restart-agent':
        argv = lab.data['processes'][args.node]['argv']
        lab.stop(args.node)
        lab.start(args.node, argv)
        result = {'status': 'restarted', 'node': args.node}
    else:
        result = {'state': str(lab.path), 'processes': {n: lab.alive(n) for n in (lab.data or {}).get('processes', {})},
                  'sandboxes': (lab.data or {}).get('sandboxes', [])}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired, KeyError) as error:
        print('dev:', error, file=sys.stderr)
        sys.exit(1)
