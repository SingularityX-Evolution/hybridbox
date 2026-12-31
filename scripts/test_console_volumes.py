"""Tests for console BDS volume endpoints, node capability reporting, and sandbox volume wiring."""
import copy
import datetime
import json
import unittest
from unittest.mock import patch

import console
from test_console import FakeLab, HTTPFixture, ServiceFixture


class VolumeFakeLab(FakeLab):
    def __init__(self, path, data):
        super().__init__(path, data)
        self.volumes = []
        self.next_volume_id = 'vol-auto001'
        self.volume_error = None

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
                created = {
                    'id': self.next_volume_id,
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
        self.lab.nodes[0]['capabilities'][0]['bds'] = True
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

    def test_list_create_delete_and_recover_fence_routes(self):
        self.login()
        self.lab.catalog[0]['volume_id'] = 'vol-busy1'
        self.lab.volumes = [
            {
                'id': 'vol-busy1',
                'project': 'poc',
                'name': 'alpha-vol',
                'owner': 'alice',
                'size_bytes': 8 * console.GIB,
                'state': 'attached',
                'attached_sandbox_id': 'sbx-owned',
                'writer_epoch': 3,
                'sequence': 12,
                'unsealed': True,
            },
            {
                'id': 'vol-other-proj',
                'project': 'foreign',
                'name': 'hidden',
                'size_bytes': 4 * console.GIB,
                'state': 'available',
            },
        ]
        status, _, listed = self.request('GET', '/api/volumes')
        self.assertEqual(status, 200)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]['id'], 'vol-busy1')
        self.assertEqual(listed[0]['attached_sandbox_name'], 'existing')
        self.assertTrue(listed[0]['in_use'])
        self.assertEqual(listed[0]['referenced_sandboxes'][0]['id'], 'sbx-owned')

        status, _, created = self.request('POST', '/api/volumes', {'name': 'work-data', 'size_gib': 16})
        self.assertEqual(status, 201)
        self.assertEqual(created['id'], 'vol-auto001')
        self.assertEqual(created['size_bytes'], 16 * console.GIB)
        self.assertIn(('volume', 'create', '--name', 'work-data', '--size-bytes', str(16 * console.GIB)), self.lab.calls)

        self.lab.next_volume_id = 'vol-aligned2'
        status, _, created_bytes = self.request('POST', '/api/volumes', {'name': 'raw-vol', 'size_bytes': 4096 * 10})
        self.assertEqual(status, 201)
        self.assertEqual(created_bytes['size_bytes'], 40960)

        status, _, recovered = self.request('POST', '/api/volumes/vol-busy1/recover-fence',
                                            {'writer_epoch': 3, 'confirm': True})
        self.assertEqual(status, 200)
        self.assertEqual(recovered['state'], 'hibernated')
        self.assertIn(('volume', 'recover-fence', 'vol-busy1', '--writer-epoch', '3', '--yes'), self.lab.calls)

        status, _, deleted = self.request('DELETE', '/api/volumes/vol-auto001', headers=self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(deleted['state'], 'deleted')
        self.assertIn(('volume', 'delete', 'vol-auto001', '--yes'), self.lab.calls)

    def test_volume_id_and_payload_injection_rejected(self):
        self.login()
        for bad_id in (
            '-vol-bad',
            '--yes',
            'vol-',
            'notvol-123',
            'vol-UPPER',
            'vol-a/b',
            'vol-a%2fb',
            'vol-a%20b',
            'vol-a;id',
            'vol-..',
            'vol-' + 'a' * 60,
        ):
            self.assertEqual(self.request('DELETE', '/api/volumes/' + bad_id, headers=self.headers)[0], 400, bad_id)
            self.assertEqual(self.request('POST', '/api/volumes/' + bad_id + '/recover-fence',
                                          {'writer_epoch': 1, 'confirm': True})[0], 400, bad_id)
        for bad_create in (
            {'name': '-bad', 'size_gib': 4},
            {'name': 'bad name', 'size_gib': 4},
            {'name': 'ok', 'size_gib': 0},
            {'name': 'ok', 'size_gib': 1025},
            {'name': 'ok', 'size_gib': True},
            {'name': 'ok', 'size_bytes': 4097},
            {'name': 'ok', 'size_bytes': 0},
            {'name': 'ok', 'size_bytes': console.MAX_VOLUME_BYTES + 4096},
            {'name': 'ok', 'size_gib': 4, 'size_bytes': 4096},
            {'name': 'ok'},
        ):
            self.assertEqual(self.request('POST', '/api/volumes', bad_create)[0], 400, bad_create)
        for bad_recover in (
            {'writer_epoch': 1, 'confirm': False},
            {'writer_epoch': 1},
            {'writer_epoch': 0, 'confirm': True},
            {'writer_epoch': -2, 'confirm': True},
            {'writer_epoch': True, 'confirm': True},
        ):
            self.assertEqual(self.request('POST', '/api/volumes/vol-ok1/recover-fence', bad_recover)[0], 400, bad_recover)
        self.assertEqual(self.lab.calls, [])

    def test_state_exposes_real_node_bds_capability(self):
        self.login()
        self.lab.nodes.append({
            'id': 'node-two',
            'last_seen': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': True, 'network_isolation': True}],
        })
        status, _, state = self.request('GET', '/api/state')
        self.assertEqual(status, 200)
        by_id = {n['id']: n for n in state['nodes']}
        self.assertIs(by_id['node-one']['bds'], True)
        self.assertIs(by_id['node-one']['bds_supported'], True)
        self.assertIs(by_id['node-two']['bds'], False)
        self.assertIs(by_id['node-two']['bds_supported'], False)

    def test_sandbox_create_auto_bds_failure_preserves_and_reports_volume_id(self):
        self.login()
        self.lab.create_error = RuntimeError('control request failed (409 node_capacity): full')
        payload = {
            'name': 'dev-box',
            'node_id': 'node-one',
            'egress': {'mode': 'offline'},
            'auto_bds_volume': True,
            'disk_gib': 8,
            'request_id': 'req-auto-fail-1',
        }
        status, _, resp = self.request('POST', '/api/sandboxes', payload)
        self.assertEqual(status, 409)
        self.assertEqual(resp['volume_id'], 'vol-auto001')
        self.assertEqual(resp['error']['volume_id'], 'vol-auto001')
        self.assertIn('vol-auto001', resp['error']['message'])
        self.assertIn(('volume', 'create', '--name', 'dev-box-vol', '--size-bytes', str(8 * console.GIB)), self.lab.calls)
        self.assertFalse(any(call[:2] == ('volume', 'delete') for call in self.lab.calls))


class VolumesServiceTest(ServiceFixture):
    def setUp(self):
        super().setUp()
        self.lab = VolumeFakeLab(self.state, self.data)
        self.lab.nodes[0]['capabilities'][0]['bds'] = True
        self.app.lab = lambda: self.lab

    def test_create_with_existing_volume(self):
        op = self.app.create({**self.body(), 'volume_id': 'vol-existing1'})
        self.assertEqual(op['id'], 'op-new')
        create_call = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertEqual(create_call[create_call.index('--volume') + 1], 'vol-existing1')

    def test_create_with_auto_bds_volume(self):
        op2 = self.app.create({
            **self.body(),
            'name': 'auto-box',
            'request_id': 'request-auto-2',
            'auto_bds_volume': True,
            'disk_gib': 16,
        })
        self.assertEqual(op2['id'], 'op-new')
        self.assertIn(('volume', 'create', '--name', 'auto-box-vol', '--size-bytes', str(16 * console.GIB)), self.lab.calls)
        create_call2 = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertEqual(create_call2[create_call2.index('--volume') + 1], 'vol-auto001')
        self.assertEqual(create_call2[create_call2.index('--disk') + 1], '16')

    def test_create_rejects_mutual_exclusion_and_non_bds_node(self):
        self.assert_api('invalid_volume', self.app.create, {
            **self.body(), 'volume_id': 'vol-a1', 'auto_bds_volume': True
        })
        self.lab.nodes[0]['capabilities'][0]['bds'] = False
        self.assert_api('capability_mismatch', self.app.create, {
            **self.body(), 'auto_bds_volume': True, 'disk_gib': 4
        })
        self.assertFalse(any(c[0] == 'volume' for c in self.lab.calls))

    def test_create_auto_bds_unknown_failure_keeps_intent_and_reports_volume_id(self):
        self.lab.create_error = RuntimeError('connection dropped')
        with self.assertRaises(console.APIError) as caught:
            self.app.create({**self.body(), 'auto_bds_volume': True, 'disk_gib': 4})
        self.assertEqual(caught.exception.status, 503)
        self.assertEqual(caught.exception.volume_id, 'vol-auto001')
        self.assertEqual(len(self.lab.data['create_intents']), 1)
        self.assertEqual(self.lab.data['create_intents'][0]['volume_id'], 'vol-auto001')
        self.assertFalse(any(c[:2] == ('volume', 'delete') for c in self.lab.calls))

    def test_sso_viewer_can_list_but_cannot_mutate_volumes(self):
        import console_sso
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
