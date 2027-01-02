"""Tests for console BDS volume endpoints, node capability reporting, and sandbox volume wiring."""
import base64
import copy
import datetime
import errno
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

import console
import console_sso
from dev import save
from test_console import FakeLab, HTTPFixture, ServiceFixture


def project_bds_node(node_id='node-one', bds=True, owner_kind='project'):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    node = {
        'id': node_id,
        'last_seen': now,
        'owner_kind': owner_kind,
        'capabilities': [{
            'runtime': 'mac-vz',
            'arch': 'arm64',
            'available': True,
            'network_isolation': True,
            'bds': bds,
        }],
    }
    if owner_kind == 'project':
        node.update({
            'status': {'phase': 'ready', 'checked_at': now},
            'access_verified_at': now,
            'access_lease_epoch': 1,
            'lease_epoch': 1,
        })
    return node


class VolumeFakeLab(FakeLab):
    def __init__(self, path, data):
        super().__init__(path, data)
        self.volumes = []
        self.volume_seq = 0
        self.next_volume_id = None
        self.volume_error = None
        self.persist_fail_on_call = None
        self.persist_count = 0

    def persist(self):
        self.persist_count += 1
        if self.persist_fail_on_call and self.persist_count == self.persist_fail_on_call:
            raise OSError('disk persist failed')
        super().persist()

    def cli(self, *args):
        if args and args[0] == 'volume':
            self.calls.append(args)
            if self.volume_error:
                raise self.volume_error
            sub = args[1]
            if sub == 'ls':
                return copy.deepcopy(self.volumes)
            if sub == 'create':
                name = args[args.index('--name') + 1]
                size_bytes = int(args[args.index('--size-bytes') + 1])
                self.volume_seq += 1
                vid = self.next_volume_id or f'vol-auto{self.volume_seq:03d}'
                self.next_volume_id = None
                created = {
                    'id': vid,
                    'project': 'poc',
                    'name': name,
                    'owner': 'alice',
                    'size_bytes': size_bytes,
                    'state': 'available',
                    'writer_epoch': 0,
                    'sequence': 0,
                    'root': '',
                    'unsealed': False,
                }
                self.volumes.append(created)
                return copy.deepcopy(created)
            if sub == 'delete':
                assert '--yes' in args
                return {'id': args[2], 'state': 'deleted'}
            if sub == 'recover-fence':
                assert '--yes' in args
                epoch = int(args[args.index('--writer-epoch') + 1])
                return {'id': args[2], 'state': 'hibernated', 'writer_epoch': epoch, 'unsealed': False}
            raise AssertionError('Unexpected volume subcommand ' + repr(args))
        return super().cli(*args)


class VolumesHTTPTest(HTTPFixture):
    def setUp(self):
        super().setUp()
        self.lab = VolumeFakeLab(self.state, self.data)
        self.lab.nodes = [project_bds_node('node-one', bds=True, owner_kind='project')]
        self.app.lab = lambda: self.lab
        # Restore real Console methods mocked by HTTPFixture.
        self.app.snapshot = console.Console.snapshot.__get__(self.app, console.Console)
        self.app.create = console.Console.create.__get__(self.app, console.Console)
        self.budget_patch = patch.object(console, 'disk_guard', return_value={})
        self.budget_patch.start()
        self.addCleanup(self.budget_patch.stop)
        self.headers = {'Origin': self.server.origin, 'X-CSRF-Token': self.app.csrf}

    def test_auth_origin_csrf_and_project_boundaries(self):
        for method, path in [
            ('GET', '/api/volumes'),
            ('POST', '/api/volumes'),
            ('DELETE', '/api/volumes/vol-abc'),
            ('POST', '/api/volumes/vol-abc/recover-fence'),
        ]:
            self.assertEqual(self.request(method, path, headers=self.headers)[0], 401)
        self.login()
        for method, path, body in [
            ('POST', '/api/volumes', {'name': 'work', 'size_gib': 4}),
            ('DELETE', '/api/volumes/vol-abc', None),
            ('POST', '/api/volumes/vol-abc/recover-fence', {'writer_epoch': 1, 'confirm': True}),
        ]:
            for bad in [
                {'Origin': 'https://evil.example.test'},
                {'X-CSRF-Token': 'wrong'},
                {'Sec-Fetch-Site': 'cross-site'},
            ]:
                self.assertEqual(self.request(method, path, body, {**self.headers, **bad})[0], 403)
        self.assertEqual(self.request('GET', '/api/volumes', headers={'X-HBX-Project': 'other'})[0], 409)
        self.assertEqual(self.request('GET', '/api/volumes?extra=1')[0], 400)
        self.assertEqual(self.request('DELETE', '/api/volumes/vol-abc', {'x': 1}, self.headers)[0], 400)
        self.assertEqual(self.lab.calls, [])

    def test_list_separates_deletable_attachable_and_recover_eligibility(self):
        self.login()
        future = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).isoformat()
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat()
        self.lab.catalog = [
            {'id': 'sbx-owned', 'name': 'running-box', 'node_id': 'node-one', 'observed': 'running', 'readiness': 'ready', 'volume_id': 'vol-healthy1'},
            {'id': 'sbx-stopped', 'name': 'stopped-box', 'node_id': 'node-one', 'observed': 'stopped', 'readiness': 'notready', 'volume_id': 'vol-stopped2'},
        ]
        self.lab.data['sandboxes'] = ['sbx-owned', 'sbx-stopped']
        self.lab.volumes = [
            # Healthy running writer: attached + unsealed + unexpired lease -> NOT recover_eligible!
            {
                'id': 'vol-healthy1', 'project': 'poc', 'name': 'healthy-vol', 'owner': 'alice',
                'size_bytes': 8 * console.GIB, 'state': 'attached', 'attached_sandbox_id': 'sbx-owned',
                'writer_epoch': 3, 'sequence': 12, 'unsealed': True, 'lease_expires_at': future,
            },
            # Expired unsealed writer: attached + unsealed + expired lease -> recover_eligible!
            {
                'id': 'vol-expired1', 'project': 'poc', 'name': 'stuck-vol', 'owner': 'alice',
                'size_bytes': 8 * console.GIB, 'state': 'attached', 'attached_sandbox_id': 'sbx-gone',
                'writer_epoch': 4, 'sequence': 20, 'unsealed': True, 'lease_expires_at': past,
            },
            # Alice's hibernated volume referenced by her stopped sandbox: not deletable, but attachable!
            {
                'id': 'vol-stopped2', 'project': 'poc', 'name': 'reusable-vol', 'owner': 'alice',
                'size_bytes': 4 * console.GIB, 'state': 'hibernated', 'writer_epoch': 2, 'sequence': 5, 'unsealed': False,
            },
            # Bob's idle available volume: deletable metadata false/true aside, NOT attachable by Alice!
            {
                'id': 'vol-bob1', 'project': 'poc', 'name': 'bob-vol', 'owner': 'bob',
                'size_bytes': 4 * console.GIB, 'state': 'available', 'writer_epoch': 0, 'sequence': 0, 'unsealed': False,
            },
            # Foreign project must be hidden.
            {
                'id': 'vol-other-proj', 'project': 'foreign', 'name': 'hidden', 'owner': 'alice',
                'size_bytes': 4 * console.GIB, 'state': 'available',
            },
        ]
        status, _, listed = self.request('GET', '/api/volumes')
        self.assertEqual(status, 200)
        by_id = {v['id']: v for v in listed}
        self.assertEqual(set(by_id), {'vol-healthy1', 'vol-expired1', 'vol-stopped2', 'vol-bob1'})

        self.assertIs(by_id['vol-healthy1']['lease_active'], True)
        self.assertIs(by_id['vol-healthy1']['recover_eligible'], False)
        self.assertIs(by_id['vol-healthy1']['deletable'], False)
        self.assertIs(by_id['vol-healthy1']['attachable'], False)
        self.assertEqual(by_id['vol-healthy1']['attached_sandbox_name'], 'running-box')

        self.assertIs(by_id['vol-expired1']['lease_expired'], True)
        self.assertIs(by_id['vol-expired1']['recover_eligible'], True)
        self.assertIs(by_id['vol-expired1']['deletable'], False)
        self.assertIs(by_id['vol-expired1']['attachable'], False)

        self.assertIs(by_id['vol-stopped2']['deletable'], False)
        self.assertIs(by_id['vol-stopped2']['attachable'], True)

        self.assertIs(by_id['vol-bob1']['deletable'], True)
        self.assertIs(by_id['vol-bob1']['attachable'], False)

    def test_create_delete_and_recover_fence_routes(self):
        self.login()
        status, _, created = self.request('POST', '/api/volumes', {'name': 'work-data', 'size_gib': 16})
        self.assertEqual(status, 201)
        self.assertEqual(created['id'], 'vol-auto001')
        self.assertEqual(created['size_bytes'], 16 * console.GIB)
        self.assertIn(('volume', 'create', '--name', 'work-data', '--size-bytes', str(16 * console.GIB)), self.lab.calls)

        self.lab.next_volume_id = 'vol-aligned2'
        status, _, created_bytes = self.request('POST', '/api/volumes', {'name': 'raw-vol', 'size_bytes': 4096 * 10})
        self.assertEqual(status, 201)
        self.assertEqual(created_bytes['size_bytes'], 40960)

        status, _, recovered = self.request('POST', '/api/volumes/vol-auto001/recover-fence',
                                            {'writer_epoch': 3, 'confirm': True})
        self.assertEqual(status, 200)
        self.assertEqual(recovered['state'], 'hibernated')
        self.assertIn(('volume', 'recover-fence', 'vol-auto001', '--writer-epoch', '3', '--yes'), self.lab.calls)

        status, _, deleted = self.request('DELETE', '/api/volumes/vol-auto001', headers=self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(deleted['state'], 'deleted')
        self.assertIn(('volume', 'delete', 'vol-auto001', '--yes'), self.lab.calls)

    def test_volume_id_and_payload_injection_rejected(self):
        self.login()
        for bad_id in (
            '-vol-bad', '--yes', 'vol-', 'notvol-123', 'vol-UPPER', 'vol-a/b',
            'vol-a%2fb', 'vol-a%20b', 'vol-a;id', 'vol-..', 'vol-' + 'a' * 60,
        ):
            self.assertEqual(self.request('DELETE', '/api/volumes/' + bad_id, headers=self.headers)[0], 400, bad_id)
            self.assertEqual(self.request('POST', '/api/volumes/' + bad_id + '/recover-fence',
                                          {'writer_epoch': 1, 'confirm': True})[0], 400, bad_id)
        for bad_create in (
            {'name': '-bad', 'size_gib': 4}, {'name': 'bad name', 'size_gib': 4},
            {'name': 'ok', 'size_gib': 0}, {'name': 'ok', 'size_gib': 1025},
            {'name': 'ok', 'size_gib': True}, {'name': 'ok', 'size_bytes': 4097},
            {'name': 'ok', 'size_bytes': 0}, {'name': 'ok', 'size_bytes': console.MAX_VOLUME_BYTES + 4096},
            {'name': 'ok', 'size_gib': 4, 'size_bytes': 4096}, {'name': 'ok'},
        ):
            self.assertEqual(self.request('POST', '/api/volumes', bad_create)[0], 400, bad_create)
        for bad_recover in (
            {'writer_epoch': 1, 'confirm': False}, {'writer_epoch': 1},
            {'writer_epoch': 0, 'confirm': True}, {'writer_epoch': -2, 'confirm': True},
            {'writer_epoch': True, 'confirm': True},
        ):
            self.assertEqual(self.request('POST', '/api/volumes/vol-ok1/recover-fence', bad_recover)[0], 400, bad_recover)
        self.assertEqual(self.lab.calls, [])

    def test_state_exposes_real_node_bds_and_project_eligibility(self):
        self.login()
        self.lab.nodes = [
            project_bds_node('node-one', bds=True, owner_kind='project'),
            project_bds_node('node-two', bds=False, owner_kind='project'),
            project_bds_node('node-personal', bds=True, owner_kind='legacy_member'),
        ]
        status, _, state = self.request('GET', '/api/state')
        self.assertEqual(status, 200)
        by_id = {n['id']: n for n in state['nodes']}
        self.assertIs(by_id['node-one']['bds'], True)
        self.assertIs(by_id['node-one']['bds_supported'], True)
        self.assertIs(by_id['node-one']['bds_eligible'], True)
        self.assertIs(by_id['node-two']['bds'], False)
        self.assertIs(by_id['node-two']['bds_supported'], False)
        self.assertIs(by_id['node-two']['bds_eligible'], False)
        # Personal/legacy node exposes raw bds=True, but bds_eligible=False.
        self.assertIs(by_id['node-personal']['bds'], True)
        self.assertIs(by_id['node-personal']['bds_supported'], True)
        self.assertIs(by_id['node-personal']['bds_eligible'], False)

    def test_auto_bds_definite_reject_reuses_receipt_and_rejects_changed_params(self):
        self.login()
        self.lab.create_error = RuntimeError('control request failed (409 node_capacity): full')
        payload = {
            'name': 'dev-box', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 8, 'request_id': 'req-auto-reuse-1',
        }
        status1, _, resp1 = self.request('POST', '/api/sandboxes', payload)
        self.assertEqual(status1, 409)
        self.assertEqual(resp1['volume_id'], 'vol-auto001')
        self.assertEqual(resp1['error']['volume_id'], 'vol-auto001')
        self.assertFalse(resp1.get('uncertain', False))
        self.assertEqual(len(self.lab.volumes), 1)

        # Retry with IDENTICAL request_id and parameters must reuse vol-auto001 (NOT create vol-auto002!).
        self.lab.create_error = None
        status2, _, op = self.request('POST', '/api/sandboxes', payload)
        self.assertEqual(status2, 202)
        self.assertEqual(op['id'], 'op-new')
        self.assertEqual(len(self.lab.volumes), 1)
        create_calls = [c for c in self.lab.calls if c[0] == 'create']
        self.assertEqual(create_calls[-1][create_calls[-1].index('--volume') + 1], 'vol-auto001')
        self.assertFalse(any(c[:2] == ('volume', 'delete') for c in self.lab.calls))

    def test_auto_bds_receipt_rejects_modified_params_on_same_request_id(self):
        self.login()
        self.lab.create_error = RuntimeError('control request failed (409 node_capacity): full')
        payload = {
            'name': 'dev-box', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 8, 'request_id': 'req-auto-mut-1',
        }
        self.assertEqual(self.request('POST', '/api/sandboxes', payload)[0], 409)
        self.assertEqual(len(self.lab.volumes), 1)

        # Changing disk_gib with the same request_id must fail 409 idempotency_conflict without creating a second volume.
        self.lab.create_error = None
        status, _, resp = self.request('POST', '/api/sandboxes', {**payload, 'disk_gib': 16})
        self.assertEqual(status, 409)
        self.assertEqual(resp['error']['code'], 'idempotency_conflict')
        self.assertEqual(resp['volume_id'], 'vol-auto001')
        self.assertEqual(len(self.lab.volumes), 1)

    def test_auto_bds_timeout_valueerror_oserror_and_result_unknown_always_report_volume_id(self):
        self.login()
        for idx, exc in enumerate([
            subprocess.TimeoutExpired(['hbx', 'create'], 600),
            ValueError('invalid json from cli'),
            OSError('spawn failed'),
        ], start=1):
            with self.subTest(exc=type(exc).__name__):
                self.lab.data['create_intents'] = []
                self.lab.data['volume_receipts'] = []
                self.lab.volumes = []
                self.lab.volume_seq = 0
                self.lab.create_error = exc
                payload = {
                    'name': f'box-{idx}', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
                    'auto_bds_volume': True, 'disk_gib': 4, 'request_id': f'req-err-{idx:04d}',
                }
                status, _, resp = self.request('POST', '/api/sandboxes', payload)
                self.assertEqual(status, 503)
                self.assertEqual(resp['volume_id'], 'vol-auto001')
                self.assertEqual(resp['error']['volume_id'], 'vol-auto001')
                self.assertIs(resp['uncertain'], True)
                self.assertIs(resp['error']['uncertain'], True)
                self.assertEqual(len(self.lab.volumes), 1)

                # Same-key retry must return 409 result_unknown WITH volume_id and uncertain=True!
                status2, _, resp2 = self.request('POST', '/api/sandboxes', payload)
                self.assertEqual(status2, 409)
                self.assertEqual(resp2['error']['code'], 'result_unknown')
                self.assertEqual(resp2['volume_id'], 'vol-auto001')
                self.assertEqual(resp2['error']['volume_id'], 'vol-auto001')
                self.assertIs(resp2['uncertain'], True)

    def test_auto_bds_persist_failure_after_volume_create_still_reports_volume_id(self):
        self.login()
        # Call #1 is pre-persist BEFORE volume create -> aborts with 503 persistence_failed and ZERO volumes created.
        self.lab.persist_fail_on_call = 1
        payload1 = {
            'name': 'box-prepersist', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-prepersist-001',
        }
        status1, _, resp1 = self.request('POST', '/api/sandboxes', payload1)
        self.assertEqual(status1, 503)
        self.assertEqual(resp1['error']['code'], 'persistence_failed')
        self.assertIs(resp1['persistence_failed'], True)
        self.assertNotIn('volume_id', resp1)
        self.assertEqual(len(self.lab.volumes), 0)

        # Call #2 is post-create persist -> volume exists, response returns 503 with volume_id + uncertain=True.
        self.lab.persist_count = 0
        self.lab.persist_fail_on_call = 2
        payload2 = {
            'name': 'box-persist', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-persist-002',
        }
        status2, _, resp2 = self.request('POST', '/api/sandboxes', payload2)
        self.assertEqual(status2, 503)
        self.assertEqual(resp2['volume_id'], 'vol-auto001')
        self.assertIs(resp2['uncertain'], True)
        self.assertIs(resp2['persistence_failed'], True)

    def test_r2_p2_02_invalid_null_zero_overflow_leases_fail_closed(self):
        self.login()
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)).isoformat()
        self.lab.volumes = [
            {'id': 'vol-null1', 'project': 'poc', 'name': 'null-lease', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 2, 'unsealed': True, 'lease_expires_at': None},
            {'id': 'vol-empty1', 'project': 'poc', 'name': 'empty-lease', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 2, 'unsealed': True, 'lease_expires_at': ''},
            {'id': 'vol-bad1', 'project': 'poc', 'name': 'bad-lease', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 2, 'unsealed': True, 'lease_expires_at': 'not-a-timestamp'},
            {'id': 'vol-zero1', 'project': 'poc', 'name': 'go-zero', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 2, 'unsealed': True, 'lease_expires_at': '0001-01-01T00:00:00Z'},
            {'id': 'vol-ovf1', 'project': 'poc', 'name': 'go-zero-tz', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 2, 'unsealed': True, 'lease_expires_at': '0001-01-01T00:00:00+14:00'},
            {'id': 'vol-ep0', 'project': 'poc', 'name': 'zero-epoch', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 0, 'unsealed': True, 'lease_expires_at': past},
            {'id': 'vol-ok1', 'project': 'poc', 'name': 'real-expired', 'size_bytes': 4 * console.GIB,
             'state': 'attached', 'writer_epoch': 3, 'unsealed': True, 'lease_expires_at': past},
        ]
        status, _, listed = self.request('GET', '/api/volumes')
        self.assertEqual(status, 200)
        by_id = {v['id']: v for v in listed}
        for bad_id in ('vol-null1', 'vol-empty1', 'vol-bad1', 'vol-zero1', 'vol-ovf1'):
            self.assertIs(by_id[bad_id]['lease_active'], False, bad_id)
            self.assertIs(by_id[bad_id]['lease_expired'], False, bad_id)
            self.assertIs(by_id[bad_id]['recover_eligible'], False, bad_id)
        self.assertIs(by_id['vol-ep0']['recover_eligible'], False)
        self.assertIs(by_id['vol-ok1']['lease_expired'], True)
        self.assertIs(by_id['vol-ok1']['recover_eligible'], True)

    def test_r2_p2_03_retry_precheck_failure_preserves_volume_id(self):
        self.login()
        self.lab.create_error = RuntimeError('control request failed (409 node_capacity): full')
        payload = {
            'name': 'dev-box', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 8, 'request_id': 'req-precheck-keep-1',
        }
        status1, _, resp1 = self.request('POST', '/api/sandboxes', payload)
        self.assertEqual(status1, 409)
        self.assertEqual(resp1['volume_id'], 'vol-auto001')

        # Node goes offline before same-key retry: pre-check fails 409 node_unavailable, still returning volume_id!
        self.lab.create_error = None
        stale = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)).isoformat()
        self.lab.nodes[0]['last_seen'] = stale
        status2, _, resp2 = self.request('POST', '/api/sandboxes', payload)
        self.assertEqual(status2, 409)
        self.assertEqual(resp2['error']['code'], 'node_unavailable')
        self.assertEqual(resp2['volume_id'], 'vol-auto001')
        self.assertEqual(resp2['error']['volume_id'], 'vol-auto001')
        self.assertEqual(len(self.lab.volumes), 1)


class VolumesServiceTest(ServiceFixture):
    def setUp(self):
        super().setUp()
        self.lab = VolumeFakeLab(self.state, self.data)
        self.lab.nodes = [project_bds_node('node-one', bds=True, owner_kind='project')]
        self.app.lab = lambda: self.lab

    def test_create_with_existing_volume(self):
        op = self.app.create({**self.body(), 'volume_id': 'vol-existing1'})
        self.assertEqual(op['id'], 'op-new')
        create_call = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertEqual(create_call[create_call.index('--volume') + 1], 'vol-existing1')

    def test_create_with_auto_bds_volume(self):
        op2 = self.app.create({
            **self.body(), 'name': 'auto-box', 'request_id': 'request-auto-2',
            'auto_bds_volume': True, 'disk_gib': 16,
        })
        self.assertEqual(op2['id'], 'op-new')
        self.assertIn(('volume', 'create', '--name', 'auto-box-vol', '--size-bytes', str(16 * console.GIB)), self.lab.calls)
        create_call2 = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertEqual(create_call2[create_call2.index('--volume') + 1], 'vol-auto001')
        self.assertEqual(create_call2[create_call2.index('--disk') + 1], '16')

    def test_create_rejects_mutual_exclusion_non_bds_and_personal_node_before_volume_create(self):
        self.assert_api('invalid_volume', self.app.create, {
            **self.body(), 'volume_id': 'vol-a1', 'auto_bds_volume': True
        })
        self.lab.nodes = [project_bds_node('node-one', bds=False, owner_kind='project')]
        self.assert_api('capability_mismatch', self.app.create, {
            **self.body(), 'auto_bds_volume': True, 'disk_gib': 4
        })
        self.lab.nodes = [project_bds_node('node-one', bds=True, owner_kind='legacy_member')]
        self.assert_api('capability_mismatch', self.app.create, {
            **self.body(), 'auto_bds_volume': True, 'disk_gib': 4
        })
        self.assertFalse(any(c[0] == 'volume' for c in self.lab.calls))

    def test_direct_control_request_maps_volume_errors(self):
        (self.state / 'alice.json').write_text(json.dumps({
            'url': 'https://control.example.test', 'token': 'tok', 'ca_file': 'ca.pem', 'project': 'poc',
        }))
        with patch('console.ssl.create_default_context'), patch('console.http.client.HTTPSConnection') as conn_cls:
            resp = conn_cls.return_value.getresponse.return_value
            resp.status = 409
            resp.read.return_value = json.dumps({'code': 'volume_conflict', 'message': 'busy'}).encode()
            with self.assertRaises(console.APIError) as caught:
                self.app.control_request('POST', '/v1/sandboxes', {'volume_id': 'vol-a'})
            self.assertEqual((caught.exception.status, caught.exception.code), (409, 'volume_conflict'))

    def test_sso_userlab_429_timeout_and_scoped_404_error_parsing(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        ulab = console_sso.UserLab(self.state, cfg)

        # Structured JSON stderr with exit 75 and http_status 429 must map to 429 rate_limited.
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): slow down'}})
        with patch('console_sso.subprocess.run', return_value=MagicMock(returncode=75, stdout='', stderr=stderr_429)):
            with self.assertRaises(console.APIError) as caught:
                ulab.cli('create', 'dev', '--no-wait')
            self.assertEqual((caught.exception.status, caught.exception.code), (429, 'rate_limited'))

        # Non-429 exit 75 (e.g. 503) must NOT be misclassified as 429!
        stderr_503 = json.dumps({'error': {'code': 'transient', 'http_status': 503, 'exit_code': 75,
                                           'message': 'control request failed (503 backend_unavailable): down'}})
        with patch('console_sso.subprocess.run', return_value=MagicMock(returncode=75, stdout='', stderr=stderr_503)):
            with self.assertRaises(console.APIError) as caught:
                ulab.cli('create', 'dev', '--no-wait')
            self.assertEqual(caught.exception.status, 503)

        # Non-volume `start` 404 must NOT produce "Volume not found."!
        stderr_404 = json.dumps({'error': {'code': 'not_found', 'http_status': 404, 'exit_code': 4,
                                           'message': 'control request failed (404 not_found): sandbox missing'}})
        with patch('console_sso.subprocess.run', return_value=MagicMock(returncode=4, stdout='', stderr=stderr_404)):
            with self.assertRaises(console.APIError) as caught:
                ulab.cli('start', 'sbx-missing', '--no-wait')
            self.assertEqual(caught.exception.status, 404)
            self.assertNotIn('Volume', caught.exception.message)

        # Volume command 404 DOES produce volume-scoped message.
        with patch('console_sso.subprocess.run', return_value=MagicMock(returncode=4, stdout='', stderr=stderr_404)):
            with self.assertRaises(console.APIError) as caught:
                ulab.cli('volume', 'delete', 'vol-missing', '--yes')
            self.assertEqual(caught.exception.status, 404)
            self.assertIn('Volume', caught.exception.message)

        # Verify UserLab 429 on auto_bds releases compute intent so next new-key create is NOT blocked!
        self.app.lab = lambda: ulab
        vol_json = json.dumps({'id': 'vol-sso429', 'project': 'poc', 'name': 'sbox-vol', 'size_bytes': 4 * console.GIB, 'state': 'available'})
        nodes_json = json.dumps([project_bds_node('node-one', bds=True, owner_kind='project')])
        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume':
                return MagicMock(returncode=0, stdout=vol_json, stderr='')
            if sub == 'create':
                return MagicMock(returncode=75, stdout='', stderr=stderr_429)
            raise AssertionError('unexpected cmd ' + repr(cmd))
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            with self.assertRaises(console.APIError) as caught:
                self.app.create({**self.body(), 'name': 'sbox', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-sso-429'})
            self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.volume_id),
                             (429, 'rate_limited', 'vol-sso429'))
            self.assertEqual(len(json.loads((self.state / 'lab.json').read_text())['create_intents']), 0)
            self.assertEqual(len(json.loads((self.state / 'lab.json').read_text())['volume_receipts']), 1)

        # Verify UserLab subprocess.TimeoutExpired on create still reports volume_id + uncertain=True!
        def fake_run_timeout(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume':
                return MagicMock(returncode=0, stdout=vol_json, stderr='')
            if sub == 'create':
                raise subprocess.TimeoutExpired(cmd, 600)
            raise AssertionError('unexpected cmd ' + repr(cmd))
        with patch('console_sso.subprocess.run', side_effect=fake_run_timeout):
            with self.assertRaises(console.APIError) as caught:
                self.app.create({**self.body(), 'name': 'sbox2', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-sso-timeout'})
            self.assertEqual((caught.exception.status, caught.exception.volume_id, caught.exception.uncertain),
                             (503, 'vol-sso429', True))

    def test_sso_viewer_can_list_but_cannot_mutate_volumes(self):
        viewer = object.__new__(console_sso.UserConsole)
        viewer.user = {'subject': 'bob', 'role': 'viewer', 'project': 'poc'}
        viewer.state = self.state
        viewer.lab = lambda: self.lab
        viewer.project_catalog = lambda lab, catalog=None: []
        self.lab.volumes = [{'id': 'vol-read1', 'project': 'poc', 'name': 'r', 'size_bytes': 4096, 'state': 'available'}]
        listed = viewer.list_volumes()
        self.assertEqual(len(listed), 1)
        self.assert_api('forbidden', viewer.create_volume, {'name': 'w', 'size_gib': 4})
        self.assert_api('forbidden', viewer.delete_volume, 'vol-read1')
        self.assert_api('forbidden', viewer.recover_volume_fence, 'vol-read1', {'writer_epoch': 1, 'confirm': True})

    def test_r2_p1_02_real_userlab_disk_reload_never_creates_second_volume(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        # Construct a fresh UserLab from real disk on every request (production SSO behavior).
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        nodes_json = json.dumps([project_bds_node('node-one', bds=True, owner_kind='project')])
        vol_create_calls = 0

        def fake_run(cmd, **kwargs):
            nonlocal vol_create_calls
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                vol_create_calls += 1
                vol = {'id': f'vol-id{vol_create_calls}', 'project': 'poc', 'name': 'sbox-vol',
                       'size_bytes': 4 * console.GIB, 'state': 'available'}
                return MagicMock(returncode=0, stdout=json.dumps(vol), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'op-ok', 'sandbox_id': 'sbx-ok', 'state': 'pending', 'action': 'create'}), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        real_persist = console_sso.UserLab.persist
        persist_calls = 0

        def fail_second_persist(lab_self):
            nonlocal persist_calls
            persist_calls += 1
            if persist_calls == 2:
                raise OSError('post-create disk full')
            return real_persist(lab_self)

        payload = {**self.body(), 'name': 'diskbox', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r2-p102'}
        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', fail_second_persist):
            with self.assertRaises(console.APIError) as caught:
                self.app.create(payload)
            self.assertEqual((caught.exception.status, caught.exception.volume_id, caught.exception.uncertain),
                             (503, 'vol-id1', True))
            self.assertEqual(vol_create_calls, 1)

        # Second same-key request reconstructs a fresh UserLab reading real lab.json from disk.
        # Must return 409 result_unknown and NEVER invoke volume create a second time!
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            with self.assertRaises(console.APIError) as caught2:
                self.app.create(payload)
            self.assertEqual((caught2.exception.status, caught2.exception.code), (409, 'result_unknown'))
            self.assertEqual(vol_create_calls, 1)

            # Unrelated new-key create must NOT be blocked by the creating_volume receipt.
            op = self.app.create({**self.body(), 'name': 'otherbox', 'request_id': 'req-r2-unrelated'})
            self.assertEqual(op['id'], 'op-ok')
            self.assertEqual(vol_create_calls, 1)

    def test_r2_p1_03_cleanup_persist_failure_returns_503_and_self_heals_for_new_keys(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        nodes_json = json.dumps([project_bds_node('node-one', bds=True, owner_kind='project')])
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        create_should_429 = True

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'vol-id1', 'project': 'poc', 'name': 'b-vol', 'size_bytes': 4 * console.GIB, 'state': 'available'}), stderr='')
            if sub == 'create':
                if create_should_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'op-healed', 'sandbox_id': 'sbx-healed', 'state': 'pending', 'action': 'create'}), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        real_persist = console_sso.UserLab.persist
        persist_calls = 0

        def fail_cleanup_persist(lab_self):
            nonlocal persist_calls
            persist_calls += 1
            # Calls 1 (pre-persist) and 2 (post-create persist) succeed; calls 3 & 4 (cleanup retries) fail!
            if persist_calls >= 3:
                raise OSError('cleanup persist failed')
            return real_persist(lab_self)

        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', fail_cleanup_persist):
            with self.assertRaises(console.APIError) as caught:
                self.app.create({**self.body(), 'name': 'box-429', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r2-p103'})
            self.assertEqual(caught.exception.status, 503)
            self.assertEqual(caught.exception.code, 'persistence_failed')
            self.assertEqual(caught.exception.volume_id, 'vol-id1')
            self.assertIs(caught.exception.persistence_failed, True)

        # Disk recovers; fresh UserLab reloads stale intent from disk -> reconcile self-heals it so unrelated new key succeeds!
        create_should_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create({**self.body(), 'name': 'box-after', 'request_id': 'req-r2-p103-new'})
            self.assertEqual(op['id'], 'op-healed')
            manifest = json.loads((self.state / 'lab.json').read_text())
            stale = [i for i in manifest['create_intents'] if i.get('idempotency_key') == 'req-r2-p103']
            self.assertEqual(stale, [])

    def test_r2_p2_04_concurrent_lock_domains_reconcile_merges_volume_receipts(self):
        # Write initial manifest with 1 intent and 1 receipt.
        lab_a = console.Lab(self.state)
        lab_a.data['create_intents'] = [{'actor': 'alice', 'name': 'box-a', 'node': 'node-one', 'idempotency_key': 'req-a'}]
        lab_a.data['volume_receipts'] = [{
            'project': 'poc', 'actor': 'alice', 'idempotency_key': 'req-r1',
            'fingerprint_hash': 'h1', 'status': 'rejected', 'volume_id': 'vol-r1',
            'updated_at': '2026-01-01T00:00:00+00:00', 'terminal': False,
        }]
        lab_a.persist()

        # Snapshot domain reads stale lab_a BEFORE another process persists a second receipt req-r2.
        stale_lab = console.Lab(self.state)
        other_proc_lab = console.Lab(self.state)
        other_proc_lab.data['volume_receipts'].append({
            'project': 'poc', 'actor': 'alice', 'idempotency_key': 'req-r2',
            'fingerprint_hash': 'h2', 'status': 'creating_volume', 'volume_id': None,
            'updated_at': '2026-01-01T00:01:00+00:00', 'terminal': False,
        })
        self.app.persist_manifest(other_proc_lab)

        # Now stale_lab runs reconcile() (triggering a write to lab.json); req-r2 MUST NOT be clobbered!
        self.app.reconcile(stale_lab, [{'id': 'op-a', 'action': 'create', 'actor': 'alice',
                                        'idempotency_key': 'req-a', 'sandbox_id': 'sbx-a', 'state': 'running'}])
        reloaded = json.loads((self.state / 'lab.json').read_text())
        keys = {r['idempotency_key'] for r in reloaded.get('volume_receipts', [])}
        self.assertEqual(keys, {'req-r1', 'req-r2'})

    def test_r2_p3_01_volume_receipts_compaction_bounds_terminal_entries(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        receipts = [
            {'project': 'poc', 'actor': 'alice', 'idempotency_key': 'req-active', 'status': 'creating_volume',
             'volume_id': None, 'updated_at': now.isoformat(), 'terminal': False},
            {'project': 'poc', 'actor': 'alice', 'idempotency_key': 'req-rejected', 'status': 'rejected',
             'volume_id': 'vol-rej1', 'updated_at': now.isoformat(), 'terminal': False},
        ]
        for i in range(300):
            ts = (now - datetime.timedelta(minutes=300 - i)).isoformat()
            receipts.append({
                'project': 'poc', 'actor': 'alice', 'idempotency_key': f'req-done-{i}',
                'fingerprint': {'name': f'box-{i}'}, 'status': 'succeeded', 'volume_id': f'vol-done{i}',
                'updated_at': ts, 'terminal': True,
            })
        compacted = console.compact_volume_receipts(receipts, now=now)
        active = [r for r in compacted if not r.get('terminal')]
        terminal = [r for r in compacted if r.get('terminal')]
        self.assertEqual(len(active), 2)
        self.assertEqual(len(terminal), console.MAX_TERMINAL_RECEIPTS)
        self.assertTrue(all('fingerprint' not in r and r.get('fingerprint_hash') for r in terminal))

    def test_r2_p3_02_structured_503_with_rate_limited_text_never_becomes_429(self):
        for msg in (
            'control request failed (503 rate_limited): overloaded',
            'control request failed (429 rate_limited): spoofed text',
        ):
            stderr = json.dumps({'error': {'code': 'transient', 'http_status': 503, 'exit_code': 75, 'message': msg}})
            err = console.parse_cli_error(stderr)
            self.assertIsNotNone(err)
            self.assertEqual((err.status, err.code), (503, 'backend_unavailable'))

            cfg = self.state / 'client.json'
            cfg.write_text('{}')
            ulab = console_sso.UserLab(self.state, cfg)
            with patch('console_sso.subprocess.run', return_value=MagicMock(returncode=75, stdout='', stderr=stderr)):
                with self.assertRaises(console.APIError) as caught:
                    ulab.cli('create', 'dev', '--no-wait')
                self.assertEqual((caught.exception.status, caught.exception.code), (503, 'backend_unavailable'))

    def test_r3_p2_01_stale_snapshot_never_resurrects_cleaned_intent_and_start_uses_persist_manifest(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        # Pre-seed historic final op needing sandbox_id appended to manifest sandboxes.
        init = json.loads((self.state / 'lab.json').read_text())
        init['create_intents'] = [{
            'actor': 'alice', 'name': 'hist', 'node': 'node-one',
            'idempotency_key': 'req-hist-001', 'attempt_id': 'aid-hist1',
        }]
        save(self.state / 'lab.json', init)
        hist_op = {
            'id': 'op-hist', 'action': 'create', 'actor': 'alice',
            'idempotency_key': 'req-hist-001', 'sandbox_id': 'sbx-hist',
            'state': 'succeeded', 'created_at': '2026-01-01T00:00:00Z',
        }
        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        stale_lab_b = None
        real_persist = console_sso.UserLab.persist

        def capture_b_after_a_persists(lab_self):
            nonlocal stale_lab_b
            real_persist(lab_self)
            # Capture B's independent UserLab snapshot right after A persists created+pre_operation!
            if stale_lab_b is None and any(i.get('idempotency_key') == 'web-req-r3-p201-a' for i in lab_self.data.get('create_intents', [])):
                stale_lab_b = console_sso.UserLab(self.state, cfg)

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub == 'operations':
                return MagicMock(returncode=0, stdout=json.dumps([hist_op]), stderr='')
            if sub == 'list':
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'vol-p201a', 'project': 'poc', 'name': 'a-vol', 'size_bytes': 4 * console.GIB, 'state': 'available'}), stderr='')
            if sub == 'create':
                key = cmd[cmd.index('--idempotency-key') + 1]
                if key == 'web-req-r3-p201-a':
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'op-new2', 'sandbox_id': 'sbx-new2', 'state': 'pending', 'action': 'create'}), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', capture_b_after_a_persists):
            with self.assertRaises(console.APIError) as caught:
                self.app.create({**self.body(), 'name': 'box-a', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r3-p201-a'})
            self.assertEqual((caught.exception.status, caught.exception.volume_id), (429, 'vol-p201a'))

        self.assertIsNotNone(stale_lab_b)
        self.assertTrue(any(i.get('idempotency_key') == 'web-req-r3-p201-a' for i in stale_lab_b.data['create_intents']))

        # Now B's stale snapshot reconciles the historic op and persists: A's cleaned intent MUST NOT resurrect!
        self.app.reconcile(stale_lab_b, [hist_op])
        disk_after = json.loads((self.state / 'lab.json').read_text())
        self.assertFalse(any(i.get('idempotency_key') == 'web-req-r3-p201-a' for i in disk_after['create_intents']))
        self.assertIn('sbx-hist', disk_after['sandboxes'])

        # Unrelated new key succeeds cleanly (no 409 reconciliation_required).
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create({**self.body(), 'name': 'box-new', 'request_id': 'req-r3-p201-new'})
            self.assertEqual(op['id'], 'op-new2')

        # Verify action(..., 'start', ...) uses persist_manifest with attempt_id (never raw lab.persist).
        self.app.lab = lambda: self.lab
        self.lab.catalog = [{
            'id': 'sbx-stopped', 'name': 'stopped-box', 'node_id': 'node-one',
            'observed': 'stopped', 'desired': 'stopped', 'runtime': 'mac-vz',
        }]
        self.lab.data['sandboxes'] = ['sbx-stopped']
        self.lab.data['create_intents'] = []
        self.lab.data['start_intents'] = []
        with patch.object(self.app, 'persist_manifest', wraps=self.app.persist_manifest) as spy_pm:
            op_start = self.app.action('sbx-stopped', 'start', {'request_id': 'req-start-001'})
            self.assertEqual(op_start['id'], 'op-start')
            self.assertGreaterEqual(spy_pm.call_count, 2)
        start_intent = self.lab.data['start_intents'][0]
        self.assertTrue(start_intent.get('attempt_id'))
        self.assertNotIn('pre_operation', start_intent)
        self.assertEqual(start_intent.get('dispatch_state'), 'acknowledged')
        self.assertEqual(start_intent.get('operation_id'), 'op-start')

    def test_r3_p2_02_lock_reread_failure_fails_closed_without_clobbering_newer_receipt(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        init = json.loads((self.state / 'lab.json').read_text())
        init['create_intents'] = [{
            'actor': 'alice', 'name': 'hist', 'node': 'node-one',
            'idempotency_key': 'web-req-hist-a', 'operation_state': 'succeeded',
        }]
        init['volume_receipts'] = [{
            'project': 'poc', 'actor': 'alice', 'idempotency_key': 'web-req-a00001',
            'fingerprint_hash': 'ha', 'status': 'rejected', 'volume_id': 'vol-id1',
            'updated_at': '2026-01-01T00:00:00+00:00', 'terminal': False,
        }]
        save(self.state / 'lab.json', init)
        # B loads stale snapshot containing only req-a.
        stale_b = console_sso.UserLab(self.state, cfg)

        # Meanwhile req-b creates vol-id2 and is definitively rejected, persisting receipt req-b to disk.
        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        vol_create_calls = 0
        fail_create = True

        def fake_run(cmd, **kwargs):
            nonlocal vol_create_calls
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                vol_create_calls += 1
                return MagicMock(returncode=0, stdout=json.dumps({'id': f'vol-id{vol_create_calls + 1}', 'project': 'poc', 'name': 'b-vol', 'size_bytes': 4 * console.GIB, 'state': 'available'}), stderr='')
            if sub == 'create':
                if fail_create:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'op-reused', 'sandbox_id': 'sbx-reused', 'state': 'pending', 'action': 'create'}), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        req_b_body = {**self.body(), 'name': 'box-b', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-b00002'}
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            with self.assertRaises(console.APIError) as caught:
                self.app.create(req_b_body)
            self.assertEqual((caught.exception.status, caught.exception.volume_id), (429, 'vol-id2'))
        self.assertEqual(vol_create_calls, 1)

        # Inject a single OSError when persist_manifest re-reads lab.json under lock during stale_b reconcile.
        real_load = console.load
        fail_once = [True]

        def flaky_load(path):
            if fail_once[0] and Path(path).name == 'lab.json':
                fail_once[0] = False
                raise OSError('transient read error')
            return real_load(path)

        with patch('console.load', side_effect=flaky_load):
            self.app.reconcile(stale_b, [{'id': 'op-ha', 'action': 'create', 'actor': 'alice',
                                         'idempotency_key': 'web-req-hist-a', 'sandbox_id': 'sbx-ha', 'state': 'succeeded'}])

        # Disk MUST still hold BOTH req-a and req-b (vol-id2), never overwritten!
        disk_receipts = {r['idempotency_key']: r['volume_id'] for r in json.loads((self.state / 'lab.json').read_text())['volume_receipts']}
        self.assertEqual(disk_receipts, {'web-req-a00001': 'vol-id1', 'web-req-b00002': 'vol-id2'})

        # Retrying req-b reuses vol-id2 with ZERO additional volume create calls!
        fail_create = False
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create(req_b_body)
            self.assertEqual(op['id'], 'op-reused')
        self.assertEqual(vol_create_calls, 1)

    def test_r7_p2_01_persist_manifest_merge_disk_rejects_enoent_and_json_null_without_overwriting(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        init = json.loads((self.state / 'lab.json').read_text())
        init['create_intents'] = [{
            'actor': 'alice', 'name': 'hist', 'node': 'node-one',
            'idempotency_key': 'web-req-hist-r7', 'operation_state': 'succeeded',
        }]
        init['volume_receipts'] = [{
            'project': 'poc', 'actor': 'alice', 'idempotency_key': 'web-req-r7-a',
            'attempt_id': 'aid-r7-a', 'fingerprint_hash': 'ha', 'status': 'rejected', 'volume_id': 'vol-id1',
            'updated_at': '2026-01-01T00:00:00+00:00', 'terminal': False,
        }]
        save(self.state / 'lab.json', init)
        stale_b = console_sso.UserLab(self.state, cfg)

        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        vol_create_calls = 0
        fail_create = True

        def fake_run(cmd, **kwargs):
            nonlocal vol_create_calls
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                vol_create_calls += 1
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': f'vol-id{vol_create_calls + 1}', 'project': 'poc', 'name': 'b-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                if fail_create:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-reused-r7', 'sandbox_id': 'sbx-reused-r7', 'state': 'pending', 'action': 'create',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        req_b_body = {**self.body(), 'name': 'box-r7-b', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r7-b002'}
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            with self.assertRaises(console.APIError) as caught:
                self.app.create(req_b_body)
            self.assertEqual((caught.exception.status, caught.exception.volume_id), (429, 'vol-id2'))
        self.assertEqual(vol_create_calls, 1)

        # Case 1: single FileNotFoundError on lock re-read -> ZERO writes, disk retains req-b (vol-id2), retry reuses vol-id2!
        real_load = console.load
        enoent_once = [True]

        def enoent_load(path):
            if enoent_once[0] and Path(path).name == 'lab.json':
                enoent_once[0] = False
                raise FileNotFoundError(errno.ENOENT, 'transient missing', str(path))
            return real_load(path)

        with patch('console.load', side_effect=enoent_load), \
             patch.object(console_sso.UserLab, 'persist', wraps=console_sso.UserLab.persist) as spy_persist:
            self.app.reconcile(stale_b, [{'id': 'op-hr7', 'action': 'create', 'actor': 'alice',
                                         'idempotency_key': 'web-req-hist-r7', 'sandbox_id': 'sbx-hr7', 'state': 'succeeded'}])
            self.assertEqual(spy_persist.call_count, 0)

        disk_receipts = {r['idempotency_key']: r['volume_id'] for r in json.loads((self.state / 'lab.json').read_text())['volume_receipts']}
        self.assertEqual(disk_receipts, {'web-req-r7-a': 'vol-id1', 'web-req-r7-b002': 'vol-id2'})

        fail_create = False
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create(req_b_body)
            self.assertEqual(op['id'], 'op-reused-r7')
        self.assertEqual(vol_create_calls, 1)

        # Case 2: literal JSON null in lab.json -> persist_manifest MUST raise OSError and leave file untouched!
        (self.state / 'lab.json').write_text('null\n')
        with patch.object(console_sso.UserLab, 'persist', wraps=console_sso.UserLab.persist) as spy_persist2:
            with self.assertRaisesRegex(OSError, 'existing lab.json is not a JSON object'):
                self.app.persist_manifest(stale_b)
            self.assertEqual(spy_persist2.call_count, 0)
        self.assertEqual((self.state / 'lab.json').read_text(), 'null\n')

    def test_r3_p2_03_retry_operations_timeout_preserves_persisted_volume_id(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        timeout_ops = False

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub == 'operations':
                if timeout_ops:
                    raise subprocess.TimeoutExpired(cmd, 600)
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'list':
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'vol-id1', 'project': 'poc', 'name': 'o-vol', 'size_bytes': 4 * console.GIB, 'state': 'available'}), stderr='')
            if sub == 'create':
                return MagicMock(returncode=75, stdout='', stderr=stderr_429)
            raise AssertionError('unexpected cmd ' + repr(cmd))

        payload = {**self.body(), 'name': 'box-ops', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r3-p203'}
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            with self.assertRaises(console.APIError) as first:
                self.app.create(payload)
            self.assertEqual((first.exception.status, first.exception.volume_id), (429, 'vol-id1'))

            # Retry when operations query times out MUST return 503 backend_unavailable WITH volume_id='vol-id1'.
            timeout_ops = True
            with self.assertRaises(console.APIError) as second:
                self.app.create(payload)
            self.assertEqual((second.exception.status, second.exception.code, second.exception.volume_id, second.exception.uncertain),
                             (503, 'backend_unavailable', 'vol-id1', True))

    def test_r3_p3_01_pending_202_receipt_stays_non_terminal_until_reconcile_confirms_final(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({'id': 'vol-pend1', 'project': 'poc', 'name': 'p-vol', 'size_bytes': 4 * console.GIB, 'state': 'available'}), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-pend1', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': 'web-req-r3-p301', 'sandbox_id': 'sbx-pend1', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create({**self.body(), 'name': 'box-pend', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r3-p301'})
            self.assertEqual(op['state'], 'pending')

        disk = json.loads((self.state / 'lab.json').read_text())
        receipt = next(r for r in disk['volume_receipts'] if r['idempotency_key'] == 'web-req-r3-p301')
        self.assertEqual(receipt['status'], 'submitted')
        self.assertIs(receipt['terminal'], False)
        intent_row = next(i for i in disk['create_intents'] if i['idempotency_key'] == 'web-req-r3-p301')
        self.assertNotIn('pre_operation', intent_row)

        # Compact alongside 260 newer terminal succeeded receipts -> pending receipt MUST NOT be evicted!
        now = datetime.datetime.now(datetime.timezone.utc)
        batch = [receipt] + [{
            'project': 'poc', 'actor': 'alice', 'idempotency_key': f'req-newer-{i}',
            'fingerprint_hash': f'h{i}', 'status': 'succeeded', 'volume_id': f'vol-n{i}',
            'updated_at': (now + datetime.timedelta(seconds=i + 10)).isoformat(), 'terminal': True,
        } for i in range(260)]
        compacted = console.compact_volume_receipts(batch, now=now + datetime.timedelta(seconds=300))
        self.assertTrue(any(r['idempotency_key'] == 'web-req-r3-p301' for r in compacted))

        # Reconcile observing final succeeded state transitions receipt to status='succeeded', terminal=True.
        lab2 = console_sso.UserLab(self.state, cfg)
        self.app.reconcile(lab2, [{
            'id': 'op-pend1', 'action': 'create', 'actor': 'alice',
            'idempotency_key': 'web-req-r3-p301', 'sandbox_id': 'sbx-pend1', 'state': 'succeeded',
        }])
        disk2 = json.loads((self.state / 'lab.json').read_text())
        receipt2 = next(r for r in disk2['volume_receipts'] if r['idempotency_key'] == 'web-req-r3-p301')
        self.assertEqual(receipt2['status'], 'succeeded')
        self.assertIs(receipt2['terminal'], True)

    def test_r4_p2_02_three_way_monotonic_intent_merge_blocks_succeeded_to_running_regression(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        init = json.loads((self.state / 'lab.json').read_text())
        init['create_intents'] = [{
            'actor': 'alice', 'name': 'mono-box', 'node': 'node-one',
            'idempotency_key': 'web-req-r4-mono', 'attempt_id': 'aid-mono1',
            'operation_state': 'pending', 'dispatch_state': 'acknowledged', 'operation_id': 'op-mono1',
        }]
        save(self.state / 'lab.json', init)

        # Two independent UserLabs load the same pending intent.
        lab_a = console_sso.UserLab(self.state, cfg)
        lab_b = console_sso.UserLab(self.state, cfg)

        # A observes succeeded and persists.
        self.app.reconcile(lab_a, [{
            'id': 'op-mono1', 'action': 'create', 'actor': 'alice',
            'idempotency_key': 'web-req-r4-mono', 'sandbox_id': 'sbx-mono1', 'state': 'succeeded',
        }])
        # B subsequently observes stale running and reconciles.
        self.app.reconcile(lab_b, [{
            'id': 'op-mono1', 'action': 'create', 'actor': 'alice',
            'idempotency_key': 'web-req-r4-mono', 'sandbox_id': 'sbx-mono1', 'state': 'running',
        }])

        disk = json.loads((self.state / 'lab.json').read_text())
        row = next(i for i in disk['create_intents'] if i['idempotency_key'] == 'web-req-r4-mono')
        self.assertEqual(row['operation_state'], 'succeeded')

        # Subsequent new-key create with empty operations succeeds (NOT 409 reconciliation_required).
        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-after-mono', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': 'web-req-r4-mono2', 'sandbox_id': 'sbx-mono2', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create({**self.body(), 'name': 'after-mono', 'request_id': 'req-r4-mono2'})
            self.assertEqual(op['id'], 'op-after-mono')

    def test_r4_p2_03_stale_snapshot_never_resurrects_deleted_creating_volume_receipt(self):
        cfg = self.state / 'client.json'
        cfg.write_text('{}')
        self.app.lab = lambda: console_sso.UserLab(self.state, cfg)
        init = json.loads((self.state / 'lab.json').read_text())
        init['create_intents'] = [{
            'actor': 'alice', 'name': 'hist-v', 'node': 'node-one',
            'idempotency_key': 'web-req-hist-v', 'attempt_id': 'aid-hv1', 'operation_state': 'succeeded',
        }]
        save(self.state / 'lab.json', init)
        nodes_list = [project_bds_node('node-one', bds=True, owner_kind='project')]
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        stale_b = None
        real_persist = console_sso.UserLab.persist
        vol_429 = True

        def capture_b_on_prepersist(lab_self):
            nonlocal stale_b
            real_persist(lab_self)
            if stale_b is None and any(r.get('idempotency_key') == 'web-req-r4-p203' for r in lab_self.data.get('volume_receipts', [])):
                stale_b = console_sso.UserLab(self.state, cfg)

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=json.dumps(nodes_list), stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                if vol_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-r4p203', 'project': 'poc', 'name': 'v-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r4p203', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': 'web-req-r4-p203', 'sandbox_id': 'sbx-r4p203', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        payload = {**self.body(), 'name': 'box-p203', 'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r4-p203'}
        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', capture_b_on_prepersist):
            with self.assertRaises(console.APIError) as caught:
                self.app.create(payload)
            self.assertEqual(caught.exception.status, 429)

        self.assertIsNotNone(stale_b)
        self.assertTrue(any(r.get('idempotency_key') == 'web-req-r4-p203' for r in stale_b.data.get('volume_receipts', [])))

        # B reconciles an unrelated historic op; A's deleted creating_volume receipt MUST NOT resurrect!
        self.app.reconcile(stale_b, [{
            'id': 'op-hv1', 'action': 'create', 'actor': 'alice',
            'idempotency_key': 'web-req-hist-v', 'sandbox_id': 'sbx-hv1', 'state': 'succeeded',
        }])
        disk_after = json.loads((self.state / 'lab.json').read_text())
        self.assertFalse(any(r.get('idempotency_key') == 'web-req-r4-p203' for r in disk_after.get('volume_receipts', [])))
        self.assertIn('sbx-hv1', disk_after['sandboxes'])

        # A retries the same key cleanly -> succeeds (NOT blocked by 409 result_unknown).
        vol_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            op = self.app.create(payload)
            self.assertEqual(op['id'], 'op-r4p203')


def sso_token(subject):
    raw = json.dumps({'sub': subject, 'exp': time.time() + 600}).encode()
    return 'header.' + base64.urlsafe_b64encode(raw).decode().rstrip('=') + '.sig'


class MultiTenantSSOVolumesR3Test(unittest.TestCase):
    """Real multi-tenant HTTP SSOConsole + UserLab tests covering restart durability and explicit reconcile."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        save(self.path / 'lab.json', {'repository': str(console.ROOT), 'sandboxes': [], 'create_intents': []})
        root_patch = patch.object(console, 'ROOT', self.path)
        root_patch.start()
        self.addCleanup(root_patch.stop)
        self.cfg_path = self.path / 'sso.json'
        save(self.cfg_path, dict(
            public_origin='https://dev.example.test:9443', bridge_key='k' * 40,
            control_url='https://127.0.0.1:8444', control_ca_file='/unused-test-ca',
            issuer='https://sso.example.test', client_id='hybrid', multi_tenant=True,
        ))
        self.tokens = {name: sso_token(name) for name in ('alice', 'bob', 'carol', 'dave')}
        self.users = {
            'alice': {'subject': 'alice', 'role': 'operator', 'project': 'proj-mt'},
            'bob': {'subject': 'bob', 'role': 'owner', 'project': 'proj-mt'},
            'carol': {'subject': 'carol', 'role': 'viewer', 'project': 'proj-mt'},
            'dave': {'subject': 'dave', 'role': 'operator', 'project': 'proj-mt'},
        }
        self.app = None
        self.server = None
        self.thread = None
        self.start_manager()
        self.addCleanup(self.stop_manager)

    def start_manager(self):
        with patch('console_sso.ssl.create_default_context', return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
            self.app = console_sso.SSOConsole(self.path, self.cfg_path)
        self.app.verify = Mock(side_effect=lambda tok, project=None: next(
            self.users[name] for name, val in self.tokens.items() if val == tok
        ))
        self.server = console.make_server(self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        self.thread.start()

    def stop_manager(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(2)
            self.thread = None
        if self.app is not None:
            self.app.shutdown()
            self.app = None

    def http_req(self, method, path, user='alice', body=None):
        headers = {
            'X-Sbx-Bridge-Key': 'k' * 40,
            'X-Sbx-Session': user * 8,
            'Authorization': 'Bearer ' + self.tokens[user],
            'X-Sbx-CSRF': user * 8,
            'Origin': self.app.config['public_origin'],
            'X-CSRF-Token': user * 8,
            'X-HBX-Project': 'proj-mt',
        }
        raw = None
        if body is not None:
            raw = json.dumps(body)
            headers['Content-Type'] = 'application/json'
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        try:
            conn.request(method, path, raw, headers)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def remote_bds_node(self):
        node = project_bds_node('node-remote', bds=True, owner_kind='project')
        node['project'] = 'proj-mt'
        node['status']['environments'] = [{
            'id': 'debian-slim-arm64', 'arch': 'arm64',
            'image': 'https://cdn.example.test/debian-slim-arm64.img.zst', 'image_sha256': 'a' * 64,
        }]
        return node

    def test_r3_p1_01_cleanup_failure_survives_manager_restart_and_explicit_reconcile_controls(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        vol_create_calls = 0
        create_429 = True
        remote_ops = []

        def fake_run(cmd, **kwargs):
            nonlocal vol_create_calls
            sub = cmd[4]
            if sub == 'operations':
                return MagicMock(returncode=0, stdout=json.dumps(remote_ops), stderr='')
            if sub == 'list':
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                vol_create_calls += 1
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': f'vol-id{vol_create_calls}', 'project': 'proj-mt', 'name': 'b-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                if create_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-mt-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-mt-ok', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        real_persist = console_sso.UserLab.persist
        persist_calls = 0

        def fail_3_and_4(lab_self):
            nonlocal persist_calls
            persist_calls += 1
            if persist_calls in (3, 4):
                raise OSError('disk persist failed')
            return real_persist(lab_self)

        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', fail_3_and_4):
            status, resp = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'mt-box1', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-mt-restart1',
            })
        self.assertEqual(status, 503)
        self.assertEqual(resp['error']['code'], 'persistence_failed')
        self.assertIs(resp['persistence_failed'], True)
        self.assertEqual(resp['volume_id'], 'vol-id1')
        self.assertEqual(vol_create_calls, 1)

        # Fully stop original SSOConsole + HTTP server and start a brand-new manager on the same state dir!
        self.stop_manager()
        self.start_manager()
        create_429 = False

        # Disk is recovered; unrelated new-key create in same project MUST succeed 202 with volume_create_calls still 1!
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            status2, resp2 = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'mt-box2', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'request_id': 'req-mt-newkey2',
            })
        self.assertEqual(status2, 202)
        self.assertEqual(resp2['id'], 'op-mt-ok')
        self.assertEqual(vol_create_calls, 1)

        # Now test explicit POST /api/operations/reconcile when no rejected-intents.jsonl exists at all.
        proj_dir = self.app.project_state('proj-mt')
        manifest = json.loads((proj_dir / 'lab.json').read_text())
        manifest['create_intents'].append({
            'actor': 'alice', 'name': 'stuck-box', 'node': 'node-remote',
            'idempotency_key': 'web-req-mt-manual1', 'attempt_id': 'aid-man1',
            'pre_operation': True, 'dispatch_state': 'preparing', 'volume_id': 'vol-man1',
        })
        manifest.setdefault('volume_receipts', []).append({
            'project': 'proj-mt', 'actor': 'alice', 'idempotency_key': 'web-req-mt-manual1',
            'attempt_id': 'aid-vol-man1', 'fingerprint_hash': 'hm', 'status': 'created', 'volume_id': 'vol-man1',
            'updated_at': '2026-01-01T00:00:00+00:00', 'terminal': False,
        })
        save(proj_dir / 'lab.json', manifest)
        (proj_dir / 'rejected-intents.jsonl').unlink(missing_ok=True)

        with patch('console_sso.subprocess.run', side_effect=fake_run):
            # Viewer cannot reconcile -> 403.
            st_v, _ = self.http_req('POST', '/api/operations/reconcile', user='carol', body={'request_id': 'req-mt-manual1'})
            self.assertEqual(st_v, 403)
            # Another non-owner operator cannot reconcile alice's request -> 403.
            st_other, _ = self.http_req('POST', '/api/operations/reconcile', user='dave', body={'request_id': 'req-mt-manual1'})
            self.assertEqual(st_other, 403)
            # Project owner CAN reconcile alice's provably unsent preparing intent -> 200 cleared + preserves vol-man1!
            st_own, body_own = self.http_req('POST', '/api/operations/reconcile', user='bob', body={'request_id': 'req-mt-manual1'})
            self.assertEqual(st_own, 200)
            self.assertEqual(body_own, {'status': 'cleared', 'volume_id': 'vol-man1'})
            # Verify cleared intent and rejected receipt on disk.
            after_man = json.loads((proj_dir / 'lab.json').read_text())
            self.assertFalse(any(i.get('idempotency_key') == 'web-req-mt-manual1' for i in after_man['create_intents']))
            rec_man = next(r for r in after_man['volume_receipts'] if r['idempotency_key'] == 'web-req-mt-manual1')
            self.assertEqual(rec_man['status'], 'rejected')
            self.assertEqual(rec_man['volume_id'], 'vol-man1')
            # When control plane reports a matching op, reconcile returns status='matched' with the operation!
            after_man['create_intents'].append({
                'actor': 'alice', 'name': 'matched-box', 'node': 'node-remote',
                'idempotency_key': 'web-req-mt-matched', 'attempt_id': 'aid-mat1',
                'pre_operation': True, 'dispatch_state': 'dispatched',
            })
            save(proj_dir / 'lab.json', after_man)
            remote_ops.append({
                'id': 'op-matched-1', 'action': 'create', 'actor': 'alice',
                'idempotency_key': 'web-req-mt-matched', 'sandbox_id': 'sbx-matched', 'state': 'running',
            })
            st_match, body_match = self.http_req('POST', '/api/operations/reconcile', user='alice', body={'request_id': 'req-mt-matched'})
            self.assertEqual(st_match, 200)
            self.assertEqual(body_match['status'], 'matched')
            self.assertEqual(body_match['operation']['id'], 'op-matched-1')

    def test_r3_p2_04_volume_create_429_cleanup_failure_returns_503_and_recovers_after_restart(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): slow down'}})
        vol_should_429 = True
        vol_create_calls = 0

        def fake_run(cmd, **kwargs):
            nonlocal vol_create_calls
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                vol_create_calls += 1
                if vol_should_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-after-429', 'project': 'proj-mt', 'name': 'v-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-after-vol429', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': 'req-vol-429-1', 'sandbox_id': 'sbx-v1', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        real_persist = console_sso.UserLab.persist
        persist_calls = 0

        def fail_cleanup_2_and_3(lab_self):
            nonlocal persist_calls
            persist_calls += 1
            # Call 1 is pre-persist creating_volume; calls 2 & 3 are cleanup persist retries -> fail!
            if persist_calls in (2, 3):
                raise OSError('disk full on vol cleanup')
            return real_persist(lab_self)

        payload = {
            'name': 'vol-429-box', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-vol-429-1',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', fail_cleanup_2_and_3):
            status, resp = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
        self.assertEqual(status, 503)
        self.assertEqual(resp['error']['code'], 'persistence_failed')
        self.assertIs(resp['persistence_failed'], True)
        self.assertNotIn('volume_id', resp)

        # Restart SSOConsole + HTTP server and restore disk writes -> retrying req-vol-429-1 auto-heals and succeeds 202!
        self.stop_manager()
        self.start_manager()
        vol_should_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            status2, resp2 = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
        self.assertEqual(status2, 202)
        self.assertEqual(resp2['id'], 'op-after-vol429')
        self.assertEqual(vol_create_calls, 2)

    def test_r4_p1_01_attempt_bound_rejection_credentials_and_unpersisted_heal_gate(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        vol_should_429 = True
        vol_create_calls = 0

        def fake_run(cmd, **kwargs):
            nonlocal vol_create_calls
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                vol_create_calls += 1
                if vol_should_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': f'vol-r4p101-{vol_create_calls}', 'project': 'proj-mt', 'name': 'p101-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r4p101', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-r4p101', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        real_persist = console_sso.UserLab.persist
        persist_calls = 0

        def fail_2_and_3(lab_self):
            nonlocal persist_calls
            persist_calls += 1
            if persist_calls in (2, 3):
                raise OSError('disk full on vol cleanup')
            return real_persist(lab_self)

        payload = {
            'name': 'p101-box', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r4-p101-a',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', fail_2_and_3):
            st1, body1 = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
        self.assertEqual(st1, 503)
        self.assertEqual(body1['error']['code'], 'persistence_failed')
        self.assertEqual(vol_create_calls, 1)

        # Restart; inject failure on the heal persist inside reconcile() -> MUST hard-gate 503 with ZERO new volume creates!
        self.stop_manager()
        self.start_manager()
        vol_should_429 = False

        def fail_always(lab_self):
            raise OSError('heal persist failed')

        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(console_sso.UserLab, 'persist', fail_always):
            st_gate, body_gate = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
        self.assertEqual(st_gate, 503)
        self.assertEqual(body_gate['error']['code'], 'persistence_failed')
        self.assertIs(body_gate['persistence_failed'], True)
        self.assertEqual(vol_create_calls, 1)

        # Now disk writes succeed, EXCEPT prune_rejected_log unlink fails so stale attempt_id stays in rejected-intents.jsonl.
        real_unlink = Path.unlink

        def fail_rejected_unlink(path_self, *args, **kwargs):
            if path_self.name == 'rejected-intents.jsonl':
                raise OSError('unlink blocked')
            return real_unlink(path_self, *args, **kwargs)

        with patch('console_sso.subprocess.run', side_effect=fake_run), \
             patch.object(Path, 'unlink', fail_rejected_unlink):
            st_ok, body_ok = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
        self.assertEqual(st_ok, 202)
        self.assertEqual(body_ok['id'], 'op-r4p101')
        self.assertEqual(vol_create_calls, 2)

        # Subsequent reconcile with EMPTY operations MUST NOT delete the new attempt's intent or create a 3rd volume!
        proj_dir = self.app.project_state('proj-mt')
        self.assertTrue((proj_dir / 'rejected-intents.jsonl').is_file())
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            st_retry, body_retry = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
        self.assertEqual(st_retry, 409)
        self.assertEqual(body_retry['error']['code'], 'result_unknown')
        self.assertEqual(vol_create_calls, 2)
        manifest = json.loads((proj_dir / 'lab.json').read_text())
        self.assertTrue(any(i.get('idempotency_key') == 'web-req-r4-p101-a' for i in manifest['create_intents']))

        # Part C: sandbox_create rejection log unlink failure -> same-key retry gets 202 pending ->
        # subsequent empty-operations reconcile MUST NOT remove the new acknowledged intent!
        (proj_dir / 'rejected-intents.jsonl').unlink(missing_ok=True)
        manifest['create_intents'] = []
        save(proj_dir / 'lab.json', manifest)
        sbx_should_429 = True

        def fake_run_sbx(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'create':
                if sbx_should_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r4p101-sbx2', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': 'web-req-r4-p101-sbx', 'sandbox_id': 'sbx-p101-2', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        p_calls_sbx = 0

        def fail_sbx_cleanup(lab_self):
            nonlocal p_calls_sbx
            p_calls_sbx += 1
            if p_calls_sbx in (2, 3):
                raise OSError('sbx cleanup fail')
            return real_persist(lab_self)

        sbx_payload = {
            'name': 'p101-sbx', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'request_id': 'req-r4-p101-sbx',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run_sbx), \
             patch.object(console_sso.UserLab, 'persist', fail_sbx_cleanup):
            st_s1, _ = self.http_req('POST', '/api/sandboxes', user='alice', body=sbx_payload)
        self.assertEqual(st_s1, 503)

        self.stop_manager()
        self.start_manager()
        sbx_should_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run_sbx), \
             patch.object(Path, 'unlink', fail_rejected_unlink):
            st_s2, body_s2 = self.http_req('POST', '/api/sandboxes', user='alice', body=sbx_payload)
        self.assertEqual(st_s2, 202)
        self.assertEqual(body_s2['id'], 'op-r4p101-sbx2')
        self.assertTrue((proj_dir / 'rejected-intents.jsonl').is_file())

        # Empty-operations reconcile must prune only the stale attempt_id and keep the new acknowledged intent!
        cfg = self.path / 'client-dummy-p101.json'
        cfg.write_text('{}')
        helper = console.Console(proj_dir)
        helper.user = {'subject': 'alice', 'role': 'operator', 'project': 'proj-mt'}
        lab_check = console_sso.UserLab(proj_dir, cfg)
        helper.reconcile(lab_check, [])
        manifest_after = json.loads((proj_dir / 'lab.json').read_text())
        kept = [i for i in manifest_after['create_intents'] if i.get('idempotency_key') == 'web-req-r4-p101-sbx']
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].get('operation_id'), 'op-r4p101-sbx2')
        self.assertNotIn('pre_operation', kept[0])

    def test_r4_p1_02_dispatched_timeout_reconcile_stays_unresolved_until_op_appears(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        remote_ops = []
        create_timeout = True

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub == 'operations':
                return MagicMock(returncode=0, stdout=json.dumps(remote_ops), stderr='')
            if sub == 'list':
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-dispatched1', 'project': 'proj-mt', 'name': 'd-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                if create_timeout:
                    raise subprocess.TimeoutExpired(cmd, 600)
                raise AssertionError('create must not be re-invoked when op matches')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        payload = {
            'name': 'disp-box', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r4-p102-1',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            st1, body1 = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
            self.assertEqual(st1, 503)
            self.assertEqual(body1['volume_id'], 'vol-dispatched1')
            self.assertIs(body1['uncertain'], True)

            # operations is temporarily empty -> POST /api/operations/reconcile MUST return 'unresolved' and NOT clear!
            st_rec, body_rec = self.http_req('POST', '/api/operations/reconcile', user='alice', body={'request_id': 'req-r4-p102-1'})
            self.assertEqual(st_rec, 200)
            self.assertEqual(body_rec, {'status': 'unresolved', 'volume_id': 'vol-dispatched1'})

            proj_dir = self.app.project_state('proj-mt')
            disk = json.loads((proj_dir / 'lab.json').read_text())
            self.assertTrue(any(i.get('idempotency_key') == 'web-req-r4-p102-1' for i in disk['create_intents']))
            rec = next(r for r in disk['volume_receipts'] if r['idempotency_key'] == 'web-req-r4-p102-1')
            self.assertEqual(rec['status'], 'created')

            # Original op later surfaces as running -> same-param retry returns original op (NOT 409 idempotency_conflict!).
            remote_ops.append({
                'id': 'op-disp-real', 'action': 'create', 'actor': 'alice',
                'idempotency_key': 'web-req-r4-p102-1', 'sandbox_id': 'sbx-disp1', 'state': 'running',
            })
            create_timeout = False
            st2, body2 = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
            self.assertEqual(st2, 202)
            self.assertEqual(body2['id'], 'op-disp-real')

    def test_r4_p2_01_rejected_log_shared_lock_and_corrupt_utf8_tail_isolation(self):
        proj_dir = self.app.project_state('proj-mt')
        cfg = self.path / 'client-dummy.json'
        cfg.write_text('{}')
        lab = console_sso.UserLab(proj_dir, cfg)
        helper = console.Console(proj_dir)

        # Record two entries under manifest_lock, then interleave concurrent record + prune.
        helper.record_rejected_intent(lab, 'proj-mt', 'alice', 'web-req-old', kind='sandbox_create', attempt_id='aid-old')
        in_prune = threading.Event()
        release_prune = threading.Event()
        real_read_bytes = Path.read_bytes

        def slow_read_bytes(path_self):
            data = real_read_bytes(path_self)
            if path_self.name == 'rejected-intents.jsonl' and not in_prune.is_set():
                in_prune.set()
                release_prune.wait(2)
            return data

        def run_prune():
            with patch.object(Path, 'read_bytes', slow_read_bytes):
                helper.prune_rejected_log(lab, {('proj-mt', 'alice', 'web-req-old', 'sandbox_create', 'aid-old')})

        t_prune = threading.Thread(target=run_prune)
        t_prune.start()
        self.assertTrue(in_prune.wait(2))
        t_append = threading.Thread(
            target=helper.record_rejected_intent,
            args=(lab, 'proj-mt', 'alice', 'web-req-new'),
            kwargs={'kind': 'sandbox_create', 'attempt_id': 'aid-new'},
        )
        t_append.start()
        time.sleep(0.05)
        release_prune.set()
        t_prune.join(3)
        t_append.join(3)

        # Concurrent append waited on manifest_lock and MUST survive on disk after prune removed old line!
        fresh_helper = console.Console(proj_dir)
        loaded_disk = fresh_helper.load_rejected_intents(lab)
        self.assertEqual(loaded_disk, {('proj-mt', 'alice', 'web-req-new', 'sandbox_create', 'aid-new')})
        self.assertEqual((proj_dir / 'rejected-intents.jsonl').stat().st_mode & 0o777, 0o600)

        # Append truncated invalid UTF-8 bytes at tail -> restart -> unrelated new key MUST return 202 (NOT 503!).
        manifest = json.loads((proj_dir / 'lab.json').read_text())
        manifest['create_intents'].append({
            'actor': 'alice', 'name': 'stale-utf8', 'node': 'node-remote',
            'idempotency_key': 'web-req-new', 'attempt_id': 'aid-new',
            'pre_operation': True, 'dispatch_state': 'dispatched',
        })
        save(proj_dir / 'lab.json', manifest)
        with open(proj_dir / 'rejected-intents.jsonl', 'ab') as fh:
            fh.write(b'\xff\xfe{"broken')

        self.stop_manager()
        self.start_manager()
        nodes_json = json.dumps([self.remote_bds_node()])

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-utf8-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': 'web-req-after-utf8', 'sandbox_id': 'sbx-utf8', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        with patch('console_sso.subprocess.run', side_effect=fake_run):
            st, body = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'after-utf8', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'request_id': 'req-after-utf8',
            })
        self.assertEqual(st, 202)
        self.assertEqual(body['id'], 'op-utf8-ok')

    def test_r4_p3_01_volume_create_timeout_reconcile_returns_unresolved_not_cleared(self):
        nodes_json = json.dumps([self.remote_bds_node()])

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                raise subprocess.TimeoutExpired(cmd, 600)
            raise AssertionError('unexpected cmd ' + repr(cmd))

        payload = {
            'name': 'vto-box', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r4-p301-1',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            st1, body1 = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
            self.assertEqual(st1, 503)
            self.assertIs(body1['uncertain'], True)

            # Reconcile MUST return 'unresolved' (NOT 'cleared'), leave disk unchanged, and retry stays 409 result_unknown.
            st_rec, body_rec = self.http_req('POST', '/api/operations/reconcile', user='alice', body={'request_id': 'req-r4-p301-1'})
            self.assertEqual(st_rec, 200)
            self.assertEqual(body_rec, {'status': 'unresolved', 'volume_id': None})

            proj_dir = self.app.project_state('proj-mt')
            disk = json.loads((proj_dir / 'lab.json').read_text())
            rec = next(r for r in disk['volume_receipts'] if r['idempotency_key'] == 'web-req-r4-p301-1')
            self.assertEqual(rec['status'], 'creating_volume')
            self.assertIsNone(rec['volume_id'])

            st2, body2 = self.http_req('POST', '/api/sandboxes', user='alice', body=payload)
            self.assertEqual(st2, 409)
            self.assertEqual(body2['error']['code'], 'result_unknown')

    def test_r5_p2_01_stale_snapshot_never_prunes_newly_written_rejection_credential(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        proj_dir = self.app.project_state('proj-mt')
        cfg = self.path / 'client-r5-p201.json'
        cfg.write_text('{}')

        # Part A: sandbox_create — stale snapshot B reads empty manifest BEFORE A hits 429 + 2 cleanup OSErrors.
        stale_b_sbx = console_sso.UserLab(proj_dir, cfg)
        sbx_should_429 = True

        def fake_run_sbx(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-r5-sbx1', 'project': 'proj-mt', 'name': 's-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                if sbx_should_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r5-sbx-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-r5-ok', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        real_persist = console_sso.UserLab.persist
        p_sbx = 0

        def fail_3_and_4(lab_self):
            nonlocal p_sbx
            p_sbx += 1
            if p_sbx in (3, 4):
                raise OSError('disk persist fail')
            return real_persist(lab_self)

        with patch('console_sso.subprocess.run', side_effect=fake_run_sbx), \
             patch.object(console_sso.UserLab, 'persist', fail_3_and_4):
            st1, body1 = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'r5-sbx-a', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r5-sbx-a',
            })
        self.assertEqual(st1, 503)
        self.assertEqual(body1['volume_id'], 'vol-r5-sbx1')
        self.assertTrue((proj_dir / 'rejected-intents.jsonl').is_file())

        # Independent lock domain B runs reconcile(stale_b_sbx, []) -> MUST NOT prune A's credential!
        helper_b = console.Console(proj_dir)
        helper_b.user = {'subject': 'alice', 'role': 'operator', 'project': 'proj-mt'}
        helper_b.reconcile(stale_b_sbx, [])
        self.assertTrue((proj_dir / 'rejected-intents.jsonl').is_file())
        creds_after_b = console.Console(proj_dir).load_rejected_intents(stale_b_sbx)
        self.assertTrue(any(c[2] == 'web-req-r5-sbx-a' and c[3] == 'sandbox_create' for c in creds_after_b))

        # Restart SSOConsole + HTTP server -> unrelated new-key create MUST succeed 202!
        self.stop_manager()
        self.start_manager()
        sbx_should_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run_sbx):
            st_new, body_new = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'r5-sbx-new', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'request_id': 'req-r5-sbx-new',
            })
        self.assertEqual(st_new, 202)
        self.assertEqual(body_new['id'], 'op-r5-sbx-ok')

        # Part B: volume_create — stale snapshot B reads manifest BEFORE A hits volume create 429 + 2 cleanup OSErrors.
        manifest_clean = json.loads((proj_dir / 'lab.json').read_text())
        manifest_clean['create_intents'] = []
        save(proj_dir / 'lab.json', manifest_clean)
        stale_b_vol = console_sso.UserLab(proj_dir, cfg)
        vol_should_429 = True

        def fake_run_vol(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                if vol_should_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-r5-vok', 'project': 'proj-mt', 'name': 'v-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r5-vol-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-r5-vok', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        p_vol = 0

        def fail_2_and_3(lab_self):
            nonlocal p_vol
            p_vol += 1
            if p_vol in (2, 3):
                raise OSError('vol cleanup fail')
            return real_persist(lab_self)

        vol_payload = {
            'name': 'r5-vol-a', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r5-vol-a',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run_vol), \
             patch.object(console_sso.UserLab, 'persist', fail_2_and_3):
            st_v1, _ = self.http_req('POST', '/api/sandboxes', user='alice', body=vol_payload)
        self.assertEqual(st_v1, 503)
        self.assertTrue((proj_dir / 'rejected-intents.jsonl').is_file())

        # Stale snapshot B runs reconcile -> MUST NOT prune volume_create credential!
        helper_b2 = console.Console(proj_dir)
        helper_b2.user = {'subject': 'alice', 'role': 'operator', 'project': 'proj-mt'}
        helper_b2.reconcile(stale_b_vol, [])
        self.assertTrue((proj_dir / 'rejected-intents.jsonl').is_file())
        creds_vol = console.Console(proj_dir).load_rejected_intents(stale_b_vol)
        self.assertTrue(any(c[2] == 'web-req-r5-vol-a' and c[3] == 'volume_create' for c in creds_vol))

        # Restart SSOConsole + HTTP server -> retrying same key heals and returns 202!
        self.stop_manager()
        self.start_manager()
        vol_should_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run_vol):
            st_v2, body_v2 = self.http_req('POST', '/api/sandboxes', user='alice', body=vol_payload)
        self.assertEqual(st_v2, 202)
        self.assertEqual(body_v2['id'], 'op-r5-vol-ok')

    def test_r5_p2_02_partial_unterminated_write_never_swallows_subsequent_appended_credential(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        proj_dir = self.app.project_state('proj-mt')
        cfg = self.path / 'client-r5-p202.json'
        cfg.write_text('{}')
        log_path = proj_dir / 'rejected-intents.jsonl'

        def fake_run(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r5-p202-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-r5-p202', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        # Case 1: os.write writes 12 bytes without newline then raises OSError -> subsequent append MUST be readable!
        real_os_write = console.os.write
        wrote_partial = [False]

        def partial_then_fail(fd, data):
            if not wrote_partial[0]:
                wrote_partial[0] = True
                real_os_write(fd, bytes(data)[:12])
                raise OSError('disk full mid-write')
            return real_os_write(fd, data)

        lab = console_sso.UserLab(proj_dir, cfg)
        helper = console.Console(proj_dir)
        with patch('console.os.write', side_effect=partial_then_fail):
            helper.record_rejected_intent(lab, 'proj-mt', 'alice', 'web-req-partial', kind='sandbox_create', attempt_id='aid-part1')
        self.assertIsNotNone(helper._last_rejected_log_error)
        self.assertTrue(log_path.is_file())
        self.assertFalse(log_path.read_bytes().endswith(b'\n'))

        # Subsequent normal append after unterminated partial bytes + stale intent on disk.
        manifest = json.loads((proj_dir / 'lab.json').read_text())
        manifest['create_intents'] = [{
            'actor': 'alice', 'name': 'after-part', 'node': 'node-remote',
            'idempotency_key': 'web-req-after-part', 'attempt_id': 'aid-after-part',
            'pre_operation': True, 'dispatch_state': 'dispatched',
        }]
        save(proj_dir / 'lab.json', manifest)
        helper.record_rejected_intent(lab, 'proj-mt', 'alice', 'web-req-after-part', kind='sandbox_create', attempt_id='aid-after-part')
        self.assertIsNone(helper._last_rejected_log_error)

        # Restart fresh SSOConsole -> new key MUST self-heal and return 202 (NOT 409 reconciliation_required!).
        self.stop_manager()
        self.start_manager()
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            st1, body1 = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'new-after-part', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'request_id': 'req-new-after-part',
            })
        self.assertEqual(st1, 202)
        self.assertEqual(body1['id'], 'op-r5-p202-ok')

        # Case 2: pre-existing unterminated invalid UTF-8 bytes b'\xff\xfe{"broken' -> subsequent append -> restart -> 202!
        manifest2 = json.loads((proj_dir / 'lab.json').read_text())
        manifest2['create_intents'] = [{
            'actor': 'alice', 'name': 'after-utf8-head', 'node': 'node-remote',
            'idempotency_key': 'web-req-after-badhead', 'attempt_id': 'aid-badhead',
            'pre_operation': True, 'dispatch_state': 'dispatched',
        }]
        save(proj_dir / 'lab.json', manifest2)
        log_path.write_bytes(b'\xff\xfe{"broken')
        helper2 = console.Console(proj_dir)
        helper2.record_rejected_intent(lab, 'proj-mt', 'alice', 'web-req-after-badhead', kind='sandbox_create', attempt_id='aid-badhead')

        self.stop_manager()
        self.start_manager()
        with patch('console_sso.subprocess.run', side_effect=fake_run):
            st2, body2 = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'new-after-badhead', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'request_id': 'req-new-after-badhead',
            })
        self.assertEqual(st2, 202)
        self.assertEqual(body2['id'], 'op-r5-p202-ok')

    def test_r6_p2_01_prune_never_falls_back_to_empty_dict_on_lstat_eio_or_missing_manifest(self):
        nodes_json = json.dumps([self.remote_bds_node()])
        stderr_429 = json.dumps({'error': {'code': 'transient', 'http_status': 429, 'exit_code': 75,
                                           'message': 'control request failed (429 rate_limited): busy'}})
        proj_dir = self.app.project_state('proj-mt')
        cfg = self.path / 'client-r6-p201.json'
        cfg.write_text('{}')
        log_path = proj_dir / 'rejected-intents.jsonl'
        real_persist = console_sso.UserLab.persist
        real_lstat = console.os.lstat
        real_load = console.load

        # Part 1a: sandbox_create — stale snapshot B hits EIO on os.lstat and on load during prune ->
        # prune_rejected_log MUST return set() and preserve both disk log and in-memory credentials!
        stale_b_sbx = console_sso.UserLab(proj_dir, cfg)
        sbx_429 = True

        def fake_run_sbx(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-r6-sbx1', 'project': 'proj-mt', 'name': 's-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                if sbx_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r6-sbx-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-r6-ok', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        p_sbx = 0

        def fail_3_and_4(lab_self):
            nonlocal p_sbx
            p_sbx += 1
            if p_sbx in (3, 4):
                raise OSError('sbx cleanup fail')
            return real_persist(lab_self)

        with patch('console_sso.subprocess.run', side_effect=fake_run_sbx), \
             patch.object(console_sso.UserLab, 'persist', fail_3_and_4):
            st1, _ = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'r6-sbx-a', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r6-sbx-a',
            })
        self.assertEqual(st1, 503)
        self.assertTrue(log_path.is_file())

        def eio_on_lab_lstat(path, *args, **kwargs):
            if Path(path).name == 'lab.json':
                raise OSError(errno.EIO, 'input/output error')
            return real_lstat(path, *args, **kwargs)

        def eio_on_lab_load(path):
            if Path(path).name == 'lab.json':
                raise OSError(errno.EIO, 'input/output error')
            return real_load(path)

        helper_b = console.Console(proj_dir)
        helper_b.user = {'subject': 'alice', 'role': 'operator', 'project': 'proj-mt'}
        loaded_creds = helper_b.load_rejected_intents(stale_b_sbx)
        helper_b.rejected_intents().update(loaded_creds)

        # Even if os.lstat raises EIO, prune_rejected_log reads lab.json directly and keeps needed credential.
        with patch('console.os.lstat', side_effect=eio_on_lab_lstat):
            pruned_lstat = helper_b.prune_rejected_log(stale_b_sbx, loaded_creds)
        self.assertEqual(pruned_lstat, set())
        self.assertTrue(log_path.is_file())

        # If load(lab.json) raises EIO during reconcile(stale_b_sbx, []), prune returns set() and preserves log + memory!
        with patch('console.load', side_effect=eio_on_lab_load):
            helper_b.reconcile(stale_b_sbx, [])
        self.assertTrue(log_path.is_file())
        self.assertEqual(helper_b.rejected_intents(), loaded_creds)

        # Restart fresh SSOConsole + HTTP server -> unrelated new key MUST succeed 202!
        self.stop_manager()
        self.start_manager()
        sbx_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run_sbx):
            st_new, body_new = self.http_req('POST', '/api/sandboxes', user='alice', body={
                'name': 'r6-sbx-new', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
                'request_id': 'req-r6-sbx-new',
            })
        self.assertEqual(st_new, 202)
        self.assertEqual(body_new['id'], 'op-r6-sbx-ok')

        # Part 1b: volume_create — stale snapshot B hits EIO during prune -> restart -> same-key retry returns 202!
        manifest_clean = json.loads((proj_dir / 'lab.json').read_text())
        manifest_clean['create_intents'] = []
        save(proj_dir / 'lab.json', manifest_clean)
        stale_b_vol = console_sso.UserLab(proj_dir, cfg)
        vol_429 = True

        def fake_run_vol(cmd, **kwargs):
            sub = cmd[4]
            if sub in ('operations', 'list'):
                return MagicMock(returncode=0, stdout='[]', stderr='')
            if sub == 'nodes':
                return MagicMock(returncode=0, stdout=nodes_json, stderr='')
            if sub == 'volume' and cmd[5] == 'create':
                if vol_429:
                    return MagicMock(returncode=75, stdout='', stderr=stderr_429)
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'vol-r6-vok', 'project': 'proj-mt', 'name': 'v-vol',
                    'size_bytes': 4 * console.GIB, 'state': 'available',
                }), stderr='')
            if sub == 'create':
                return MagicMock(returncode=0, stdout=json.dumps({
                    'id': 'op-r6-vol-ok', 'action': 'create', 'actor': 'alice',
                    'idempotency_key': cmd[cmd.index('--idempotency-key') + 1],
                    'sandbox_id': 'sbx-r6-vok', 'state': 'pending',
                }), stderr='')
            raise AssertionError('unexpected cmd ' + repr(cmd))

        p_vol = 0

        def fail_2_and_3(lab_self):
            nonlocal p_vol
            p_vol += 1
            if p_vol in (2, 3):
                raise OSError('vol cleanup fail')
            return real_persist(lab_self)

        vol_payload = {
            'name': 'r6-vol-a', 'node_id': 'node-remote', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-r6-vol-a',
        }
        with patch('console_sso.subprocess.run', side_effect=fake_run_vol), \
             patch.object(console_sso.UserLab, 'persist', fail_2_and_3):
            st_v1, _ = self.http_req('POST', '/api/sandboxes', user='alice', body=vol_payload)
        self.assertEqual(st_v1, 503)
        self.assertTrue(log_path.is_file())

        helper_b2 = console.Console(proj_dir)
        helper_b2.user = {'subject': 'alice', 'role': 'operator', 'project': 'proj-mt'}
        vol_creds = helper_b2.load_rejected_intents(stale_b_vol)
        with patch('console.os.lstat', side_effect=eio_on_lab_lstat), \
             patch('console.load', side_effect=eio_on_lab_load):
            helper_b2.reconcile(stale_b_vol, [])
        self.assertTrue(log_path.is_file())
        self.assertEqual(console.Console(proj_dir).load_rejected_intents(stale_b_vol), vol_creds)

        self.stop_manager()
        self.start_manager()
        vol_429 = False
        with patch('console_sso.subprocess.run', side_effect=fake_run_vol):
            st_v2, body_v2 = self.http_req('POST', '/api/sandboxes', user='alice', body=vol_payload)
        self.assertEqual(st_v2, 202)
        self.assertEqual(body_v2['id'], 'op-r6-vol-ok')

        # Part 2: missing lab.json (FileNotFoundError) MUST abort prune, return set(), and keep rejected-intents.jsonl!
        helper_miss = console.Console(proj_dir)
        helper_miss.record_rejected_intent(stale_b_vol, 'proj-mt', 'alice', 'web-req-missing-m', kind='sandbox_create', attempt_id='aid-miss1')
        self.assertTrue(log_path.is_file())
        saved_manifest_bytes = (proj_dir / 'lab.json').read_bytes()
        try:
            (proj_dir / 'lab.json').unlink()
            pruned_missing = helper_miss.prune_rejected_log(
                stale_b_vol, {('proj-mt', 'alice', 'web-req-missing-m', 'sandbox_create', 'aid-miss1')},
            )
            self.assertEqual(pruned_missing, set())
            self.assertTrue(log_path.is_file())
        finally:
            (proj_dir / 'lab.json').write_bytes(saved_manifest_bytes)


if __name__ == '__main__':
    unittest.main()
