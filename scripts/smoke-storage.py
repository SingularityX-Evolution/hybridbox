#!/usr/bin/env python3
"""Real one-VM JuiceFS acceptance through the unified Agent and CLI.

Run only after the other laboratory smoke has stopped, for example:
  python3 scripts/smoke-storage.py --state /private/tmp/sbx-e2e \
    --juicefs .cache/images/juicefs-1.3.1-linux-arm64.tar.gz

Only local SQLite/file fixture initialization bypasses the public CLI: a failed
required mount intentionally prevents normal exec, so the script uses the
registered VM's pinned SSH endpoint as the ordinary sbx user to format its volume.
It does not grant sudo privileges, install binaries directly, or mount manually.
"""
import argparse
import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time

from dev import Lab, ROOT, DEFAULT, save, load, disk_guard


def eventually(read_only, timeout=60):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = read_only()
            if value:
                return value
        except (OSError, RuntimeError, KeyError) as error:
            last = error
        time.sleep(1)
    raise RuntimeError('Read-only acceptance check timed out: ' + str(last))


def archive_digest(path):
    """Check the same official archive that the Agent will independently verify."""
    manifest = load(ROOT / 'images/manifest.json')['juicefs']
    if manifest['version'] != '1.3.1':
        raise RuntimeError('Fixture requires the pinned JuiceFS 1.3.1 recipe')
    with path.open('rb') as source:
        actual = hashlib.file_digest(source, 'sha256').hexdigest()
    if actual != manifest['arm64']['sha256']:
        raise RuntimeError('JuiceFS archive does not match the official ARM64 digest')
    with tarfile.open(path, 'r:gz') as archive:
        members = [m for m in archive.getmembers() if m.name == 'juicefs']
        if len(members) != 1 or not members[0].isfile():
            raise RuntimeError('Official archive executable is missing or ambiguous')
        with archive.extractfile(members[0]) as source:
            return hashlib.file_digest(source, 'sha256').hexdigest()


def runtime_record(lab, ident, node_id):
    if not re.fullmatch(r'sbx-[a-z0-9-]+', ident):
        raise RuntimeError('Invalid registered sandbox ID')
    root = lab.path / 'node-a-vz/mac'
    directory = root / 'instances' / ident
    record = load(directory / 'record.json')
    if (record['Sandbox']['id'] != ident or record['Sandbox']['node_id'] != node_id
            or record['Sandbox']['runtime'] != 'mac-vz' or record['Deleted']
            or Path(record['Dir']).resolve() != directory.resolve()):
        raise RuntimeError('Pinned SSH fixture record ownership mismatch')
    port = record['Port']
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise RuntimeError('Invalid registered SSH port')
    return record, root


def fixture_exec(record, argv):
    """Exact structured argv through the existing, host-key-pinned guest helper."""
    directory = Path(record['Dir'])
    for name in ('user_key', 'known_hosts'):
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise RuntimeError('Fixture requires private regular SSH credentials')
    command = [
        'ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
        '-o', 'ForwardAgent=no', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'ConnectTimeout=10', '-o', 'UserKnownHostsFile=' + str(directory / 'known_hosts'),
        '-i', str(directory / 'user_key'), '-p', str(record['Port']),
        'sbx@127.0.0.1', '/usr/local/bin/sbx-guest-helper',
    ]
    request = {'action': 'exec', 'exec': {'argv': list(argv), 'timeout_seconds': 60}}
    completed = subprocess.run(command, input=json.dumps(request), text=True,
                               capture_output=True, timeout=75)
    if completed.returncode:
        raise RuntimeError('Pinned fixture SSH failed; no credential output recorded')
    reply = json.loads(completed.stdout)
    result = reply.get('result') or {}
    if reply.get('error') or result.get('state') != 'completed' or result.get('exit_code') != 0:
        raise RuntimeError('Unprivileged fixture initialization failed: ' + str(result.get('error', '')))
    return base64.b64decode(result.get('stdout') or '').decode()


def run(args):
    lab = Lab(args.state)
    # Refuse overlap before entering the cleanup-owning region. In particular,
    # never stop another smoke's two VMs because this script was launched early.
    if lab.data and any(lab.alive(name) for name in lab.data.get('processes', {})):
        raise RuntimeError('Laboratory processes are active; finish its current smoke and run dev.py down first')
    archive = args.juicefs or Path((lab.data or {}).get('juicefs') or '')
    if not archive.is_file():
        raise RuntimeError('--juicefs must identify the staged official ARM64 tar.gz')
    archive = archive.resolve()
    expected_binary = archive_digest(archive)
    if lab.data and lab.data.get('juicefs') != str(archive):
        lab.data['juicefs'] = str(archive)
        lab.persist()
    evidence = {
        'layer': 'real_local_mac_agent_cli_storage', 'status': 'running', 'events': [],
        'limitations': [
            'One real Mac VZ Linux guest; SQLite metadata and local file object storage only',
            'No company shared volume, concurrent writers, remote object store or cross-NAT acceptance',
            'Only fixture metadata initialization uses direct pinned SSH as the ordinary sbx user',
        ],
    }

    def event(name, detail):
        evidence['events'].append({
            'test': name, 'status': 'passed', 'detail': detail,
            'at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        })
        save(args.evidence, evidence)
        print(name, flush=True)

    def catalog():
        return {s['id']: s for s in lab.cli('list')}

    def execute(ident, *argv):
        result = lab.cli('exec', ident, '--', *argv)
        if result['state'] != 'completed' or result['exit_code']:
            raise RuntimeError('CLI guest command did not complete successfully')
        return base64.b64decode(result.get('stdout') or '').decode()

    save(args.evidence, evidence)
    try:
        lab.up(args.environment, archive)
        eventually(lambda: any(n['name'] == 'node-a' and not n.get('revoked') and
                               any(c['runtime'] == 'mac-vz' and c['available'] and c['network_isolation']
                                   for c in n.get('capabilities', []))
                               for n in lab.cli('nodes')))
        if any(s['observed'] not in ('stopped', 'deleted') for s in catalog().values()):
            raise RuntimeError('Existing laboratory compute is not stopped; refusing an overlapping storage run')
        suffix = str(time.time_ns())[-12:]
        name, dataset = 'storage-' + suffix, 'fixture-' + suffix
        fixture = '/workspace/sbx-storage-' + suffix
        target = '/data/sbx-storage'
        meta = 'sqlite3://' + fixture + '/meta.db'
        profile = {'id': dataset, 'name': dataset, 'meta_url': meta, 'read_only': False}
        profile_path = lab.path / ('storage-profile-' + suffix + '.json')
        save(profile_path, profile)
        lab.data.setdefault('storage_fixtures', []).append({
            'dataset_id': dataset, 'profile_file': str(profile_path), 'guest_fixture': fixture,
            'target': target, 'status': 'intent',
        })
        lab.persist()
        registered = lab.cli('storage', 'add', '--file', str(profile_path))
        if registered['id'] != dataset:
            raise RuntimeError('Control changed fixture dataset identity')
        event('profile-registered-without-secret-values', {'dataset_id': dataset})
        disk_guard(lab.path, reserve_bytes=6 * 1024**3)
        intent = {'name': name, 'node': 'node-a', 'idempotency_key': name + '-create'}
        lab.data.setdefault('create_intents', []).append(intent)
        lab.persist()  # Must precede POST, including recovery from a lost reply.
        created = lab.cli(
            'create', name, '--no-wait', '--node', 'node-a', '--runtime', 'mac-vz',
            '--environment', str(lab.path / 'environment.json'), '--cpu', '2',
            '--memory', '2048', '--disk', '1', '--mount', dataset + '=' + target,
            '--writable', '--idempotency-key', intent['idempotency_key'],
        )
        ident, operation_id = created['sandbox_id'], created['id']
        lab.data['sandboxes'].append(ident)
        lab.data['storage_fixtures'][-1]['sandbox_id'] = ident
        lab.persist()  # Resource ID is durable before polling or fixture work.
        evidence['sandbox_id'] = ident
        save(args.evidence, evidence)
        operation = eventually(
            lambda: (o if (o := lab.cli('operations', operation_id))['state']
                     in ('succeeded', 'failed', 'unknown', 'cancelled') else None),
            timeout=600,
        )
        if operation['state'] != 'failed':
            raise RuntimeError('Missing required volume did not produce a failed create operation')
        sandbox = catalog()[ident]
        if sandbox['observed'] != 'running' or sandbox['readiness'] == 'ready':
            raise RuntimeError('Failed dataset must leave observed compute running and not ready')
        try:
            execute(ident, 'true')
        except RuntimeError as error:
            if 'not_ready' not in str(error):
                raise
        else:
            raise RuntimeError('CLI exec bypassed required storage readiness')
        event('required-missing-mount-rejects-readiness-and-exec', {
            'operation': operation_id, 'operation_state': operation['state'],
            'observed': sandbox['observed'], 'readiness': sandbox['readiness'],
        })
        record, runtime_root = runtime_record(lab, ident, sandbox['node_id'])
        node_argv = list(lab.data['processes']['node-a']['argv'])
        lab.stop('node-a')  # Prevent retry from creating a root-owned DB mid-format.
        try:
            actual = fixture_exec(record, ['/usr/bin/sha256sum', '/usr/local/bin/juicefs']).split()[0]
            if actual != expected_binary:
                raise RuntimeError('Agent did not install the exact verified JuiceFS executable')
            event('agent-installed-verified-juicefs', {'version': '1.3.1', 'binary_sha256': actual})
            uid = fixture_exec(record, ['/usr/bin/id', '-u']).strip()
            if uid != '1000':
                raise RuntimeError('Fixture setup must run as ordinary guest sbx, not root')
            fixture_exec(record, ['/usr/bin/mkdir', '-m', '0700', fixture])
            fixture_exec(record, ['/usr/bin/mkdir', '-m', '0700', fixture + '/objects'])
            fixture_exec(record, [
                '/usr/local/bin/juicefs', '--no-agent', 'format', '--no-update', '--storage', 'file',
                '--bucket', fixture + '/objects/', meta, 'sbx-' + suffix,
            ])
            # SQL Init creates inode 1 with mode 0777, so no sudo/chmod fixture is
            # needed: https://github.com/juicedata/juicefs/blob/v1.3.1/pkg/meta/sql.go
            event('unprivileged-local-volume-fixture-initialized', {'uid': uid, 'path': fixture})
        finally:
            lab.start('node-a', node_argv)
        lab.cli('stop', ident, '--wait')
        lab.cli('start', ident, '--wait')
        sandbox = eventually(lambda: (s if (s := catalog()[ident])['readiness'] == 'ready' else None))
        before_boot = sandbox['boot_id']
        mounted = execute(ident, 'python3', '-c',
                          "import json; print(json.dumps([l.strip() for l in open('/proc/self/mountinfo') "
                          "if l.split()[4] == " + repr(target) + "]))")
        entries = json.loads(mounted)
        if len(entries) != 1 or ' - fuse.juicefs ' not in entries[0]:
            raise RuntimeError('CLI observation did not find an actual JuiceFS FUSE mount')
        event('agent-mounts-required-fuse-after-normal-start', {'boot_id': before_boot, 'mountinfo': entries[0]})
        payload = ('hybrid-storage-' + suffix + '\n').encode()
        digest = hashlib.sha256(payload).hexdigest()
        write = (
            "import os,hashlib; from pathlib import Path; data=" + repr(payload) + "; "
            "paths=[" + repr(target + '/proof.txt') + "," + repr(fixture + '/workspace-marker') + "]; "
            "\nfor p in paths:\n f=open(p,'wb'); f.write(data); f.flush(); os.fsync(f.fileno()); f.close()\n"
            "os.sync(); print(hashlib.sha256(Path(paths[0]).read_bytes()).hexdigest())"
        )
        if execute(ident, 'python3', '-c', write).strip() != digest:
            raise RuntimeError('FUSE read/write checksum mismatch')
        event('cli-writes-and-reads-real-fuse', {'sha256': digest})
        lab.cli('stop', ident, '--wait')
        if catalog()[ident]['observed'] != 'stopped':
            raise RuntimeError('Normal shutdown was not observed')
        lab.cli('start', ident, '--wait')
        after = eventually(lambda: (s if (s := catalog()[ident])['readiness'] == 'ready' else None))
        if not after['boot_id'] or after['boot_id'] == before_boot:
            raise RuntimeError('Stop/start did not produce a different real guest boot')
        read = (
            "import json,hashlib; from pathlib import Path; "
            "print(json.dumps([hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in "
            + repr([target + '/proof.txt', fixture + '/workspace-marker']) + "]))"
        )
        if json.loads(execute(ident, 'python3', '-c', read)) != [digest, digest]:
            raise RuntimeError('Data or workspace changed across normal stop/start')
        event('agent-restores-fuse-and-workspace-after-reboot', {
            'old_boot_id': before_boot, 'new_boot_id': after['boot_id'], 'sha256': digest,
        })
        disk = runtime_root / 'lima/_disks' / record['Disk'] / 'datadisk'
        if not disk.is_file():
            raise RuntimeError('Owned persistent work disk could not be identified')
        disk_before = disk.stat()
        lab.cli('delete', ident, '--yes', '--wait')
        deleted_record = load(Path(record['Dir']) / 'record.json')
        disk_after = disk.stat()
        if (catalog()[ident]['observed'] != 'deleted' or not deleted_record['Deleted']
                or disk_after.st_ino != disk_before.st_ino or disk_after.st_size != disk_before.st_size):
            raise RuntimeError('Compute deletion did not retain the same registered work disk')
        event('delete-compute-retains-fixture-work-disk', {
            'work_disk_id': sandbox['work_disk_id'], 'path': str(disk), 'bytes': disk_after.st_size,
        })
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
        raise RuntimeError('Storage acceptance or cleanup failed; inspect evidence')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=DEFAULT)
    parser.add_argument('--environment', type=Path)
    parser.add_argument('--juicefs', type=Path, help='Official staged Linux ARM64 v1.3.1 tar.gz')
    parser.add_argument('--evidence', type=Path, default=ROOT / 'artifacts/implementation/unified-storage-smoke.json')
    try:
        run(parser.parse_args())
    except Exception as error:
        print('smoke-storage:', error, file=sys.stderr)
        sys.exit(1)
