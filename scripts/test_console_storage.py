"""Exercise the HTTP boundary with a fake HTTPS control service."""
from contextlib import redirect_stdout
from io import StringIO
import json
from unittest.mock import Mock, patch

import console
from test_console import FakeLab, HTTPFixture, ServiceFixture


SECRET = {'id': 'dsn', 'name': 'database', 'project': 'poc'}
PROFILE = {'id': 'reports', 'name': 'reports', 'project': 'poc', 'read_only': True,
           'driver': 'layerfs', 'layerfs': {'store_name': 'reports', 'store_dsn_secret_ref': 'dsn'}}
PROFILES = '/api/storage-profiles'
SECRETS = '/api/storage-secrets'
ITEM = PROFILES + '/reports'


class StorageHTTPTest(HTTPFixture):
    def setUp(self):
        super().setUp()
        self.config = {'url': 'https://control.example.test', 'token': 'session-bearer', 'ca_file': 'test-ca'}
        (self.state / 'alice.json').write_text(json.dumps(self.config))
        tls = patch('console.ssl.create_default_context')
        self.context = tls.start()
        self.addCleanup(tls.stop)
        transport = patch('console.http.client.HTTPSConnection')
        self.connection = transport.start().return_value
        self.addCleanup(transport.stop)
        self.headers = {'Origin': self.server.origin, 'X-CSRF-Token': self.app.csrf}

    def upstream(self, status, value):
        response = self.connection.getresponse.return_value
        response.status = status
        response.read.return_value = json.dumps(value).encode()

    def test_auth_origin_and_csrf(self):
        for method, path in [('GET', PROFILES), ('POST', SECRETS), ('DELETE', ITEM)]:
            self.assertEqual(self.request(method, path, headers=self.headers)[0], 401)
        self.login()
        for method, path in [('POST', PROFILES), ('DELETE', ITEM)]:
            for headers in [{'Origin': 'https://other.example.test'}, {'X-CSRF-Token': 'wrong'},
                            {'Sec-Fetch-Site': 'cross-site'}]:
                self.assertEqual(self.request(method, path, headers={**self.headers, **headers})[0], 403)
        self.assertEqual(self.request('DELETE', ITEM)[0], 403)
        self.connection.request.assert_not_called()

    def test_exact_routes_and_empty_delete(self):
        self.login()
        for method, path, body, status, result in [
                ('GET', SECRETS, None, 200, [SECRET]), ('POST', SECRETS, SECRET, 201, SECRET),
                ('GET', PROFILES, None, 200, [PROFILE]), ('POST', PROFILES, PROFILE, 200, PROFILE),
                ('GET', ITEM, None, 200, PROFILE), ('DELETE', ITEM, None, 200, {'id': 'reports', 'state': 'deleted'})]:
            with self.subTest(method=method, path=path):
                self.upstream(status, result)
                actual, _, data = self.request(method, path, body, self.headers)
                self.assertEqual((actual, data), (status, result))
                verb, url, raw, headers = self.connection.request.call_args.args
                self.assertEqual((verb, url), (method, path.replace('/api/', '/v1/')))
                self.assertEqual(json.loads(raw) if raw else None, body)
                self.assertEqual(headers['Authorization'], 'Bearer session-bearer')
                self.assertEqual(headers['X-HBX-Project'], 'poc')
                self.context.assert_called_with(cafile='test-ca')

    def test_project_and_role_boundaries(self):
        self.login()
        self.assertEqual(self.request('POST', SECRETS, dict(SECRET, project='other'))[0], 400)
        self.assertEqual(self.request('POST', PROFILES, dict(PROFILE, project='other'))[0], 400)
        self.assertEqual(self.request('GET', PROFILES, headers={'X-HBX-Project': 'other'})[0], 409)
        self.app.user = {'project': 'team', 'role': 'operator'}
        self.assertEqual(self.request('POST', SECRETS, SECRET)[0], 403)
        self.assertEqual(self.request('DELETE', ITEM, headers=self.headers)[0], 403)
        self.connection.request.assert_not_called()
        self.upstream(200, [SECRET, dict(SECRET, project='team', value='hidden')])
        self.assertEqual(self.request('GET', SECRETS)[2], [dict(SECRET, project='team')])
        self.assertEqual(self.connection.request.call_args.args[3]['X-HBX-Project'], 'team')
        self.upstream(200, PROFILE)
        self.assertEqual(self.request('GET', ITEM)[0], 404)

    def test_ids_methods_and_bodies(self):
        self.login()
        for suffix in ('', '..', '../a', 'a/..', '%2e%2e', 'a%2fb', 'a%00', 'a/b', 'a?b', 'a#b',
                       'a\\b', 'a;', 'A', '-bad', 'a' * 64):
            for verb in ('GET', 'DELETE'):
                self.assertIn(self.request(verb, PROFILES + '/' + suffix, headers=self.headers)[0], (400, 404))
        for path in (SECRETS, SECRETS + '/dsn', PROFILES, '/api/session', '/api/sandboxes'):
            self.assertEqual(self.request('DELETE', path, headers=self.headers)[0], 404)
        self.assertEqual(self.request('DELETE', ITEM, {'value': 'hidden'}, self.headers)[0], 400)
        self.assertEqual(self.request('POST', ITEM, PROFILE)[0], 405)
        self.assertEqual(self.request('POST', SECRETS, SECRET, {'Content-Type': 'text/plain'})[0], 415)
        for length in ('0', '-1'):
            status, _, error = self.request('POST', SECRETS, b'', {'Content-Length': length})
            self.assertEqual((status, error['error']['code']), (400, 'invalid_length'))
        self.assertEqual(self.request('POST', PROFILES, b' ' * (console.MAX_STORAGE_BODY + 1))[0], 413)
        self.assertEqual(self.request('POST', SECRETS, b'{"id":"a","name":"a","name":"b"}')[0], 400)
        self.connection.request.assert_not_called()

    def test_catalog_scoped_and_allowlisted(self):
        self.login()
        path = '/api/storage-plugins'
        self.assertEqual(self.request('GET', path, headers={'X-HBX-Project': 'other'})[0], 409)
        drivers = ['layerfs', 'nervafs', 'juicefs', 'ossfs', 'sshfs']
        for supported in (False, True):
            self.upstream(200, dict(managed_credentials_supported=supported, plugins=[
                dict(driver=d, id=d, config_fields=[], secret_fields=[dict(key='store_dsn', value='hidden')],
                     credentials='hidden', supported_credential_modes=['managed', 'node_local']) for d in drivers]))
            status, _, data = self.request('GET', path)
            self.assertEqual(status, 200)
            self.assertIs(data['managed_credentials_supported'], supported)
            self.assertEqual([p['driver'] for p in data['plugins']], drivers)
            self.assertNotIn('hidden', str(data))
            verb, route, _, headers = self.connection.request.call_args.args
            self.assertEqual((verb, route, headers['X-HBX-Project']), ('GET', '/v1/storage-plugins', 'poc'))

    def test_flat_profiles_secrets_rotation_and_redaction(self):
        self.login()
        meta = dict(driver='layerfs', credential_mode='managed', has_credentials=True,
                    kek_id='k1', field_keys=['store_dsn'], created_at='today', updated_at='today')
        secret = dict(SECRET, **meta)
        profile = dict(PROFILE, **meta, secret_id='dsn', id='reports-123', layerfs={'store_name': 'reports'})
        body = dict(driver='layerfs', name='reports', config={'store_name': 'reports'})
        credentials = dict(store_dsn='x' * 18000)
        headers = {**self.headers, 'Content-Type': 'application/json'}
        for method, path, payload, expected in [
                ('POST', PROFILES, dict(body, credentials=credentials), profile),
                ('POST', PROFILES, dict(body, secret_id='dsn'), profile),
                ('POST', PROFILES, dict(body, secret_refs={'store_dsn': 'dsn'}), PROFILE),
                ('POST', SECRETS, dict(SECRET, driver='layerfs', credentials=credentials), secret),
                ('PUT', SECRETS + '/dsn', dict(credentials=credentials), secret)]:
            self.upstream(200, dict(expected, credentials=credentials, ciphertext='hidden', wrapped_dek='hidden'))
            status, _, result = self.request(method, path, payload, headers)
            self.assertEqual(status, 200)
            self.assertTrue(result == expected)
            verb, route, raw, sent = self.connection.request.call_args.args
            self.assertEqual((verb, route, sent['X-HBX-Project']), (method, path.replace('/api/', '/v1/'), 'poc'))
            self.assertTrue(json.loads(raw) == payload)
            self.assertTrue(console.public_storage(result, path == PROFILES, summary=True).get('kek_id')
                            == expected.get('kek_id'))

    def test_managed_metadata_projection_and_mount_http(self):
        self.login()
        managed = dict(PROFILE, secret_id='credential-id', credential_mode='managed', kek_id='k1',
                       has_credentials=True, field_keys=['store_dsn'], credentials='hidden',
                       ciphertext='hidden', wrapped_dek='hidden')
        self.upstream(200, [managed])
        row, = self.request('GET', PROFILES)[2]
        self.assertEqual(row['layerfs'], {'store_name': 'reports'})
        self.assertNotIn('hidden', str(row))
        self.assertEqual(row['field_keys'], ['store_dsn'])
        self.app.create = console.Console.create.__get__(self.app)
        self.app.lab = lambda: FakeLab(self.state, self.data)
        path = '/api/sandboxes'
        mounts = [dict(dataset='reports', driver='layerfs', required=True, read_only=False, target='/data/reports'),
                  dict(dataset='logs', driver='ossfs', required=False, read_only=True, target='/data/archive')]
        payload = dict(egress={'mode': 'offline'}, name='analysis', node_id='node-one', request_id='request-123',
                       mounts=mounts, security_tier='s2')
        self.assertEqual(self.request('POST', path, payload, {'X-HBX-Project': 'other'})[0], 409)
        self.upstream(202, dict(id='op-new', sandbox_id='sbx-new', state='pending', action='create'))
        with patch.object(console, 'ROOT', self.root), patch.object(console, 'disk_guard', return_value={}):
            self.assertEqual(self.request('POST', path, payload)[0], 202)
        verb, route, raw, headers = self.connection.request.call_args.args
        self.assertEqual((verb, route, headers['X-HBX-Project']), ('POST', '/v1/sandboxes', 'poc'))
        sent = json.loads(raw)
        self.assertEqual((sent['security_tier'], sent['mounts']), ('s2', mounts))

    def test_storage_write_caps_and_rotation_guards(self):
        self.login()
        headers = {**self.headers, 'Content-Type': 'application/json'}
        path = SECRETS + '/dsn'
        for changes in ({'X-CSRF-Token': ''}, {'Origin': ''}):
            self.assertEqual(self.request('PUT', path, {}, {**headers, **changes})[0], 403)
        self.assertEqual(self.request('PUT', path, {}, {**headers, 'X-HBX-Project': 'other'})[0], 409)
        for wrong in (PROFILES, ITEM, SECRETS, '/api/state', '/api/storage-plugins', path + '/extra'):
            self.assertEqual(self.request('PUT', wrong, {}, headers)[0], 404)
        self.assertEqual(self.request('PUT', path, {'credentials': {}, 'extra': True}, headers)[0], 400)
        self.app.user = {'project': 'poc', 'role': 'operator'}
        self.assertEqual(self.request('PUT', path, {}, headers)[0], 403)
        del self.app.user
        self.connection.request.assert_not_called()
        for method, route, payload, row in [
                ('POST', PROFILES, dict(driver='layerfs', name='reports', config={'store_name': 'reports'}), PROFILE),
                ('POST', SECRETS, dict(SECRET, driver='layerfs'), SECRET), ('PUT', path, {}, SECRET)]:
            payload['credentials'] = dict(store_dsn='')
            payload['credentials']['store_dsn'] = 'x' * (65536 - len(json.dumps(payload)))
            self.upstream(200, row)
            self.assertEqual(self.request(method, route, payload, headers)[0], 200)
            self.assertLessEqual(len(self.connection.request.call_args.args[2]), 65536)
            self.assertEqual(self.request(method, route, json.dumps(payload).encode() + b' ', headers)[0], 413)
        self.assertEqual(self.request('POST', '/api/sandboxes', b' ' * 16385)[0], 413)

    def test_credential_errors_are_safe(self):
        self.login()
        for code in ('storage_plugin_coming_soon', 'invalid_credentials', 'kek_not_configured', 'storage_in_use',
                     'credential_fields_changed', 'managed_storage_requires_trusted_node', 'storage_credentials_denied'):
            self.upstream(400, dict(code=code, message='hidden'))
            _, _, data = self.request('POST', PROFILES, PROFILE)
            self.assertEqual(data['error']['code'], code)
            self.assertNotIn('hidden', str(data))
        self.connection.reset_mock()
        for extra in (dict(secret_id='dsn'), dict(secret_refs={}), dict(credential_mode='node_local'),
                      dict(config={'store_dsn': 'hidden'}), dict(credentials={'unknown': 'hidden'})):
            body = dict(driver='layerfs', name='reports', config={'store_name': 'reports'},
                        credentials={'store_dsn': 'hidden'})
            self.assertEqual(self.request('POST', PROFILES, {**body, **extra})[0], 400)
        self.connection.request.assert_not_called()

    def test_expired_local_control_token_does_not_expire_browser_session(self):
        self.login()
        self.upstream(401, {'code': 'unauthorized', 'message': 'private'})
        status, _, result = self.request('GET', PROFILES)
        self.assertEqual((status, result['error']['code']), (503, 'control_auth_expired'))
        self.assertIn('dev.py up', result['error']['message'])
        self.assertNotIn('private', str(result))
        self.assertEqual(self.request('GET', '/api/session')[0], 200)

    def test_projection_tolerates_incomplete_profiles(self):
        for config in (None, [], 'private'):
            self.assertEqual(console.public_storage(dict(PROFILE, layerfs=config), True)['layerfs'], {})
        for row in ({}, {'id': None}, {'id': []}, {'driver': []}):
            self.assertNotIn('meta_url', console.public_storage(dict(row, meta_url='host://private'), True))

    def test_reject_unknown_fields_plaintext_and_confused_drivers(self):
        self.login()
        for field in ('value', 'VALUE', 'secret', 'token', 'meta_url', 'secret_ref', 'extra'):
            for path, value in [(SECRETS, {**SECRET, field: 'private'}),
                                (PROFILES, {**PROFILE, field: 'private'}),
                                (PROFILES, dict(PROFILE, layerfs={**PROFILE['layerfs'], field: 'private'}))]:
                status, _, error = self.request('POST', path, value)
                self.assertEqual(status, 400)
                self.assertNotIn('private', str(error))
        for profile in (dict(PROFILE, driver='juicefs'), dict(PROFILE, ossfs={}),
                        dict(PROFILE, read_only=1), dict(PROFILE, layerfs={}),
                        dict(PROFILE, layerfs=dict(PROFILE['layerfs'], branch={'secret': 'x'})),
                        dict(PROFILE, layerfs=dict(PROFILE['layerfs'], access_key_secret_ref='key')),
                        dict(PROFILE, layerfs=dict(PROFILE['layerfs'], endpoint='https://user:private@objects.test')),
                        dict(PROFILE, layerfs=dict(PROFILE['layerfs'], endpoint='https://objects.test/?token=private')),
                        dict(PROFILE, layerfs=dict(PROFILE['layerfs'], store_dsn_secret_ref='postgres://private'))):
            self.assertEqual(self.request('POST', PROFILES, profile)[0], 400)
        self.connection.request.assert_not_called()

    def test_typed_payloads_and_host_key_policy(self):
        self.login()
        ssh = dict(host='storage.test', user='reader', remote_path='/reports',
                   private_key_secret_ref='key', known_hosts_secret_ref='hosts')
        for driver, config in [('sshfs', ssh), ('juicefs', dict(volume_name='vol', meta_url_secret_ref='meta')),
                               ('ossfs', dict(bucket='reports', endpoint='https://objects.test',
                                              access_key_id_secret_ref='id', secret_access_key_secret_ref='key',
                                              use_path_style=True))]:
            payload = {'driver': driver, 'id': 'reports', 'name': 'reports', driver: config}
            expected = dict(payload, project='poc', read_only=True)
            self.upstream(201, expected)
            self.assertEqual(self.request('POST', PROFILES, payload)[2], expected)
            self.assertEqual(json.loads(self.connection.request.call_args.args[2]), expected)
        self.connection.reset_mock()
        for changes in ({'strict_host_key_checking': 'no'}, {'port': 0}, {'port': 65536}, {'port': True},
                        {'known_hosts_secret_ref': ''}, {'host_key_fingerprint': 'a' * 32}):
            body = dict(driver='sshfs', id='ssh', name='ssh', sshfs={**ssh, **changes})
            self.assertEqual(self.request('POST', PROFILES, body)[0], 400)
        self.connection.request.assert_not_called()

    def test_error_projection_and_catalog_redaction(self):
        self.login()
        for verb, path, body, status, code in [('POST', PROFILES, PROFILE, 400, 'invalid_secret_ref'),
                                              ('POST', SECRETS, SECRET, 409, 'immutable_secret'),
                                              ('POST', PROFILES, PROFILE, 409, 'immutable_profile'),
                                              ('DELETE', ITEM, None, 409, 'profile_in_use'),
                                              ('GET', ITEM, None, 503, 'database_unavailable')]:
            self.upstream(status, {'code': code, 'message': 'https://private.test/trace session-bearer'})
            actual, _, data = self.request(verb, path, body, self.headers)
            self.assertEqual((actual, data['error']['code']), (status, code))
            self.assertNotIn('private', str(data))
            self.assertNotIn('session-bearer', str(data))
        self.upstream(500, {'code': 'private', 'message': 'private'})
        self.assertNotIn('private', str(self.request('GET', ITEM)[2]))
        self.upstream(302, {'message': 'private'})
        self.assertEqual(self.request('GET', ITEM)[0], 502)
        self.upstream(200, [dict(PROFILE, value='private', layerfs={'endpoint': 'https://private@host',
                                                                    'secret': 'private'}),
                            dict(SECRET, meta_url='redis://private'), dict(SECRET, meta_url='host://dsn')])
        result = self.request('GET', PROFILES)[2]
        self.assertNotIn('private', str(result))
        self.assertEqual(result[-1]['meta_url'], 'host://dsn')
        self.connection.getresponse.side_effect = console.http.client.RemoteDisconnected('private')
        status, _, data = self.request('GET', ITEM)
        self.assertEqual(status, 503)
        self.assertNotIn('private', str(data))


class MountedCreateTest(ServiceFixture):
    def assert_control_failure(self, status, code, expected, retained):
        config = {'url': 'https://control.example.test', 'token': 'session-bearer', 'ca_file': 'test-ca'}
        (self.state / 'alice.json').write_text(json.dumps(config))
        body = dict(self.body(), mounts=[dict(profile_id='data', target='/data/data')])
        with patch('console.ssl.create_default_context'), patch('console.http.client.HTTPSConnection') as connect:
            response = connect.return_value.getresponse.return_value
            response.status = status
            response.read.return_value = json.dumps({'code': code, 'message': 'private'}).encode()
            if not status:
                connect.return_value.getresponse.side_effect = TimeoutError('private')
            with self.assertRaises(console.APIError) as raised:
                self.app.create(body)
        error = raised.exception
        self.assertEqual((error.status, error.code), expected)
        self.assertNotIn('private', error.message)
        self.assertEqual(len(self.lab.saved[0]['create_intents']), 1)
        self.assertEqual(len(self.lab.data['create_intents']), int(retained))
        self.assertEqual(self.lab.saved[-1]['create_intents'], self.lab.data['create_intents'])
        self.assertEqual(bool(self.app.inventory(self.lab, [])['unresolved']), retained)

    def test_local_auth_expiry_releases_intent(self):
        self.assert_control_failure(401, 'invalid_token', (503, 'control_auth_expired'), False)

    def test_sso_auth_expiry_remains_unauthorized_and_releases_intent(self):
        self.app.user = dict(project='poc', subject='alice', role='owner')
        self.assert_control_failure(401, 'unauthorized', (401, 'unauthorized'), False)

    def test_deterministic_rejections_keep_codes_and_release_intents(self):
        for status, code in [(400, 'invalid_mount'), (403, 'forbidden'), (404, 'not_found'),
                             (409, 'quota_exceeded'), (429, 'rate_limited'), (503, 'kek_not_configured')]:
            with self.subTest(status=status):
                self.assert_control_failure(status, code, (status, code), False)

    def test_uncertain_outcomes_retain_persisted_intent(self):
        for status, code in [(500, 'internal'), (502, 'unknown'), (503, 'database_unavailable'), (None, 'timeout')]:
            with self.subTest(status=status):
                expected = {502: 'control_error', None: 'backend_unavailable'}.get(status, code)
                self.assert_control_failure(status, code, (status or 503, expected), True)
                self.lab.data['create_intents'].clear()
                self.lab.saved.clear()

    def test_independent_mount_policy_and_idempotency(self):
        mounts = [dict(profile_id='data', target='/data/data'),
                  dict(profile_id='work', target='/data/output', required=False, read_only=False)]
        op = dict(id='op-new', sandbox_id='sbx-new', state='pending', action='create', idempotency_key='web-request-123')
        self.app.control_request = Mock(return_value=(202, op))
        self.assertEqual(self.app.create(dict(self.body(), mounts=mounts)), op)
        method, path, payload, key = self.app.control_request.call_args.args
        self.assertEqual((method, path, key), ('POST', '/v1/sandboxes', 'web-request-123'))
        self.assertEqual(payload['network_policy']['egress_mode'], 'disabled')
        self.assertEqual(payload['mounts'], [dict(dataset='data', target='/data/data', required=True, read_only=True),
                                             dict(dataset='work', target='/data/output', required=False, read_only=False)])
        self.assertEqual(self.lab.saved[0]['create_intents'][0]['mounts'], payload['mounts'])
        self.lab.operations = [op]
        self.assert_api('idempotency_conflict', self.app.create, self.body())
        self.assertEqual(self.app.create(dict(self.body(), mounts=mounts)), op)
        self.app.control_request.assert_called_once()

    def test_marketplace_mounts_and_tier_fence(self):
        mounts = [dict(dataset='docs', driver='layerfs', target='/data/docs', required=False, read_only=False),
                  dict(dataset='logs', driver='ossfs', target='/data/archive', required=True, read_only=True)]
        op = dict(id='op-new', sandbox_id='sbx-new', state='pending', action='create', idempotency_key='web-request-123')
        self.app.control_request = Mock(return_value=(202, op))
        body = dict(self.body(), mounts=mounts)
        self.assert_api('storage_plugin_coming_soon', self.app.create, dict(body, mounts=[dict(mounts[0], driver='nervafs')]))
        self.assert_api('invalid_security_tier', self.app.create, dict(body, security_tier='other'))
        self.assertEqual(self.app.create(body), op)
        sent = self.app.control_request.call_args.args[2]
        self.assertEqual((sent['mounts'], sent['security_tier']), (mounts, 's1'))
        self.lab.operations = [op]
        self.assert_api('idempotency_conflict', self.app.create, dict(body, security_tier='s0'))

    def test_malformed_mounts_do_not_allocate(self):
        row = dict(profile_id='data', target='/data/data')
        for rows in (None, {}, [row, row], [dict(row, required=0)], [dict(row, profile_id='../bad')],
                     [dict(row, read_only='true')], [dict(row, target='/data/a/b')], [dict(row, target='/workspace')]):
            self.assert_api('invalid_mount', self.app.create, dict(self.body(), mounts=rows))
        self.assert_api('invalid_request', self.app.create, dict(self.body(), mounts=[dict(row, secret='hidden')]))
        self.assertEqual(self.lab.calls, [])

    def test_relay_and_rejected_mount_leave_no_intent(self):
        self.app.control_request = Mock(side_effect=console.APIError(400, 'invalid_mount', 'Unavailable'))
        body = dict(self.body(), mounts=[dict(profile_id='data', target='/data/input')],
                    egress=dict(mode='relay', node_id='exit', profile_id='egp-test'))
        self.assert_api('invalid_mount', self.app.create, body)
        self.assertEqual(self.app.control_request.call_args.args[2]['network_policy'],
                         dict(egress_mode='relay', egress_profile_id='egp-test', proxy_public_web=True,
                              egress_node_id='exit', allow_public_internet=False))
        self.assertEqual(self.lab.data['create_intents'], [])

    def test_malformed_probe_fails_closed(self):
        for raw in ('private', None, '[]', 'null', '{}', '{"mounts":{}}', '{"mounts":[null]}',
                    '{"mounts":[{"target":[],"options":1}]}'):
            self.app.guest_exec = Mock(return_value=dict(state='completed', exit_code=0, stdout=raw))
            result = self.app.mounts('sbx-owned')
            self.assertEqual((result['state'], result['mounts'], result['healthy']), ('unknown', [], False))
            self.assertNotIn('private', str(result))

    def test_embedded_probe_reports_last_mount_and_both_read_only_flags(self):
        self.lab.catalog[0]['boot_id'] = 'boot'
        for vfs, superblock, expected in [('rw', 'rw', False), ('rw,nosuid', 'nodev,ro', True), ('ro,nodev', 'rw', True)]:
            with self.subTest(vfs=vfs, superblock=superblock):
                info = ('1 0 8:0 / /workspace ro - ext4 bottom ro\n'
                        f'2 1 8:1 / /workspace {vfs} - fuse.sshfs top {superblock}\n')

                def guest(_, argv):
                    output = StringIO()
                    with patch('builtins.open', side_effect=[StringIO(info), StringIO('boot')]), \
                            patch('sys.argv', ['-c', argv[-1]]), patch('os.access', return_value=True), \
                            patch('os.statvfs', return_value=Mock(f_blocks=2, f_frsize=8, f_bavail=1)), \
                            redirect_stdout(output):
                        exec(argv[-2], {})
                    return dict(state='completed', exit_code=0, stdout=output.getvalue())

                self.app.guest_exec = guest
                row, = self.app.mounts('sbx-owned')['mounts']
                self.assertEqual((row['filesystem'], row['read_only']), ('fuse.sshfs', expected))

    def test_probe_limits_results_to_declared_targets_and_drops_sources(self):
        self.lab.catalog[0]['mounts'] = [dict(dataset='reports', target='/data/input', required=True)]
        data = [dict(target=target, filesystem=fs, source='private', options='ro', accessible=True)
                for target, fs in [('/workspace', 'ext4'), ('/data/input', 'fuse.sshfs'), ('/data/extra', 'fuse.other')]]
        self.app.guest_exec = Mock(return_value=dict(state='completed', exit_code=0,
                                                    stdout=json.dumps(dict(boot_id=None, mounts=data))))
        result = self.app.mounts('sbx-owned')
        self.assertTrue(result['healthy'])
        self.assertEqual(len(result['mounts']), 2)
        self.assertEqual(result['mounts'][1]['filesystem'], 'fuse.sshfs')
        self.assertTrue(result['mounts'][1]['read_only'])
        self.assertNotIn('private', str(result))
        command = self.app.guest_exec.call_args.args[1]
        self.assertEqual(set(json.loads(command[-1])), {'/workspace', '/data/input'})
        compile(command[-2], 'mount-probe', 'exec')
        self.app.guest_exec.return_value = dict(state='failed', exit_code=1, stderr='private')
        self.assertNotIn('private', str(self.app.mounts('sbx-owned')))
