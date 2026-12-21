#!/usr/bin/env python3
"""Verify real offline SQLite/identity backup and restored device reconciliation."""
import argparse
import hashlib
from pathlib import Path
import shutil
import sys
import time
from dev import Lab, ROOT, DEFAULT, save

def run(args):
    lab = Lab(args.state)
    if lab.data and any(lab.alive(n) for n in lab.data.get('processes', {})):
        raise RuntimeError('Finish the active laboratory run before backup acceptance')
    evidence = {'layer': 'real_local_control_sqlite_and_mtls', 'status': 'running', 'checks': []}
    original = None
    try:
        lab.up(args.environment, args.juicefs)
        if any(s['observed'] not in ('stopped', 'deleted') for s in lab.cli('list')):
            raise RuntimeError('Backup fixture requires stopped owned compute')
        before = {kind: sorted(v['id'] for v in lab.cli(kind)) for kind in ('nodes', 'list', 'operations')}
        original = list(lab.data['processes']['control']['argv'])
        backup = lab.path / ('backup-' + str(time.time_ns()))
        try:
            lab.cli('control', 'backup', '--state', str(lab.path / 'control'), '--output', str(backup))
        except RuntimeError as error:
            if 'already in use' not in str(error) and 'locked' not in str(error):
                raise
        else:
            raise RuntimeError('Backup did not refuse an active control state')
        evidence['checks'].append('active-state-lock-rejected')
        for name in ('node-a', 'node-b', 'control'):
            lab.stop(name)
        lab.cli('control', 'backup', '--state', str(lab.path / 'control'), '--output', str(backup))
        if not (backup / 'BACKUP_COMPLETE').is_file():
            raise RuntimeError('Backup completion marker missing')
        for p in backup.iterdir():
            if p.stat().st_mode & 0o077:
                raise RuntimeError('Backup file is not private')
        restored = backup.with_name(backup.name + '-restore')
        shutil.copytree(backup, restored)
        for name in ('ca.pem', 'ca-key.pem', 'server.pem', 'server-key.pem', 'grant-key.pem'):
            if hashlib.sha256((restored / name).read_bytes()).digest() != hashlib.sha256((lab.path / 'control' / name).read_bytes()).digest():
                raise RuntimeError('Identity material changed during backup')
        argv = list(original)
        argv[argv.index('--state') + 1] = str(restored)
        lab.start('control', argv)
        origin = f"https://127.0.0.1:{lab.data['control_port']}"
        lab.wait_url(origin + '/healthz', lab.path / 'control/ca.pem')
        after = {kind: sorted(v['id'] for v in lab.cli(kind)) for kind in ('nodes', 'list', 'operations')}
        if before != after:
            raise RuntimeError('Restored catalog differs from backed-up catalog')
        evidence['checks'].append('restored-object-and-operation-identities-match')
        for name in ('node-a', 'node-b'):
            lab.start(name, lab.data['processes'][name]['argv'])
        # Use the enrolled device's actual mTLS API identity, not a new enrollment.
        for name in ('node-a', 'node-b'):
            config = lab.path / name / 'node.json'
            import json, ssl, urllib.request
            cfg = json.loads(config.read_text())
            context = ssl.create_default_context(cafile=cfg['ca_file'])
            context.load_cert_chain(cfg['cert_file'], cfg['key_file'])
            with urllib.request.urlopen(origin + '/v1/nodes/self/commands', context=context, timeout=10) as response:
                desired = json.load(response)
            if not desired.get('grant_public_key'):
                raise RuntimeError('Restored control did not recognize enrolled node')
        evidence['checks'].append('existing-device-certificates-accepted-after-restore')
        evidence['backup'] = str(backup)
        evidence['restored_copy'] = str(restored)
        evidence['status'] = 'passed'
    except Exception as error:
        evidence['status'] = 'failed'
        evidence['error'] = str(error)
        raise
    finally:
        try:
            if original:
                for name in ('node-a', 'node-b', 'control'):
                    lab.stop(name)
                lab.start('control', original)
                lab.wait_url(f"https://127.0.0.1:{lab.data['control_port']}/healthz", lab.path / 'control/ca.pem')
            evidence['cleanup'] = lab.down()
        except Exception as error:
            evidence['cleanup'] = {'status': 'failed', 'error': str(error)}
            evidence['status'] = 'failed'
        save(args.evidence, evidence)
    if evidence['status'] != 'passed':
        raise RuntimeError('Backup or cleanup acceptance failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=DEFAULT)
    parser.add_argument('--environment', type=Path)
    parser.add_argument('--juicefs', type=Path)
    parser.add_argument('--evidence', type=Path, default=ROOT / 'artifacts/implementation/backup-smoke.json')
    try:
        run(parser.parse_args())
    except Exception as error:
        print('smoke-backup:', error, file=sys.stderr)
        sys.exit(1)
