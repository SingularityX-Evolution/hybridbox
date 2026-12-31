"""Tests for console BDS volume endpoints, node capability reporting, and sandbox volume wiring."""
import copy
import datetime
import json
import subprocess
import unittest
from unittest.mock import MagicMock, patch

import console
import console_sso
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
        self.lab.persist_fail_on_call = 1
        payload = {
            'name': 'box-persist', 'node_id': 'node-one', 'egress': {'mode': 'offline'},
            'auto_bds_volume': True, 'disk_gib': 4, 'request_id': 'req-persist-001',
        }
        status, _, resp = self.request('POST', '/api/sandboxes', payload)
        self.assertEqual(status, 503)
        self.assertEqual(resp['volume_id'], 'vol-auto001')
        self.assertIs(resp['uncertain'], True)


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


if __name__ == '__main__':
    unittest.main()
