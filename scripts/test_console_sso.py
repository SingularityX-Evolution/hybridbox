"""Enterprise bridge contracts with isolated fake control identity, no cloud or VM calls."""
import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, MagicMock, patch
import urllib.error

import console
import console_sso
from dev import save


def token(subject, expires=None):
    raw = json.dumps({'sub': subject, 'exp': expires or time.time() + 600}).encode()
    return 'header.' + base64.urlsafe_b64encode(raw).decode().rstrip('=') + '.test-signature'


class SSOTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        # Keep dev.Lab's repository identity, but isolate the allocation lock.
        save(self.path / 'lab.json', {'repository': str(console.ROOT), 'sandboxes': ['sbx-owned'], 'create_intents': []})
        root_patch = patch.object(console, 'ROOT', self.path)
        root_patch.start()
        self.addCleanup(root_patch.stop)
        save(self.path / 'environment.json', {'id': 'debian-slim-arm64', 'arch': 'arm64'})
        cfg = dict(public_origin='https://dev.example.test:9443', bridge_key='k' * 40,
                   control_url='https://127.0.0.1:8444', control_ca_file='/unused-test-ca',
                   issuer='https://sso.example.test', client_id='hybrid', project='enterprise')
        save(self.path / 'sso.json', cfg)
        with patch('console_sso.ssl.create_default_context', return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
            self.app = console_sso.SSOConsole(self.path, self.path / 'sso.json')
        self.addCleanup(self.app.shutdown)
        self.tokens = {name: token(name) for name in ('alice', 'bob')}
        self.users = {name: dict(subject=name, role='operator', project='enterprise') for name in self.tokens}
        self.app.verify = Mock(side_effect=lambda tok: next(self.users[name] for name, val in self.tokens.items() if val == tok))
        self.server = console.make_server(self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def headers(self, user='alice'):
        return {'X-Sbx-Bridge-Key': 'k' * 40, 'X-Sbx-Session': user * 8,
                'Authorization': 'Bearer ' + self.tokens[user], 'X-Sbx-CSRF': user * 8,
                'Origin': self.app.config['public_origin'], 'X-CSRF-Token': user * 8}

    def request(self, path='/api/session', method='GET', user='alice', headers=None, body=None):
        actual = self.headers(user)
        actual.update(headers or {})
        if body is not None:
            body = json.dumps(body)
            actual['Content-Type'] = 'application/json'
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            connection.request(method, path, body, actual)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_app_public_site_config(self):
        self.assertIsNone(self.app.public_site_url)
        cfg = dict(self.app.config, public_origin='https://app.example.test')
        for site, expected in [('', 'https://hybridbox.singularity-x.ai/'),
                               ('https://www.example.test', 'https://www.example.test/')]:
            save(self.path / 'sso.json', dict(cfg, public_site_url=site))
            with patch('console_sso.ssl.create_default_context', return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
                app = console_sso.SSOConsole(self.path, self.path / 'sso.json')
            self.addCleanup(app.shutdown)
            self.assertEqual(app.public_site_url, expected)
        for site in (False, 0, [], {}, None, 'https://app.example.test/', 'http://site.test', 'https://user@site.test'):
            save(self.path / 'sso.json', dict(cfg, public_site_url=site))
            with self.assertRaisesRegex(ValueError, 'public_site_url'):
                console_sso.SSOConsole(self.path, self.path / 'sso.json')

    def test_long_session_config_and_fresh_bridge_generation(self):
        directory = self.path.resolve() / 'runtime'
        cfg = dict(self.app.config, session_runtime_dir=str(directory), session_ttl_seconds=604800)
        save(self.path / 'sso.json', cfg)

        def start():
            with patch('console_sso.ssl.create_default_context', return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
                app = console_sso.SSOConsole(self.path, self.path / 'sso.json')
            self.addCleanup(app.shutdown)
            app.verify = Mock(return_value=self.users['alice'])
            return app

        app = start()
        self.assertEqual(app.ttl, 604800)
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        headers = self.headers()
        first = app.authenticate(headers)
        self.assertLess(first.expires, time.time() + 601)
        self.assertEqual(first.config_path.parent.parent, directory)
        app.close_request(headers)
        self.assertFalse(first.config_path.exists())
        new = dict(headers, Authorization='Bearer ' + token('alice', time.time() + 3600))
        with self.assertRaises(console.APIError):
            app.authenticate(new)
        new['X-Sbx-Session'] = 'b' * 43
        second = app.authenticate(new)
        self.assertGreater(second.expires, first.expires)
        self.assertEqual(second.csrf, first.csrf)
        app.shutdown()
        self.assertFalse(second.config_path.exists())
        restarted = start()
        self.assertEqual(restarted.authenticate(new).user, first.user)
        for ttl in (59, 2592001, True):
            save(self.path / 'sso.json', dict(cfg, session_ttl_seconds=ttl))
            with self.assertRaisesRegex(ValueError, 'lifetime'):
                start()
        link = self.path.resolve() / 'link'
        link.symlink_to(directory)
        save(self.path / 'sso.json', dict(cfg, session_runtime_dir=str(link)))
        with self.assertRaisesRegex(ValueError, 'runtime directory'):
            start()

    def test_bridge_capacity_allows_full_generation_overlap(self):
        headers = self.headers()
        limit = console_sso.MAX_BRIDGE_SESSIONS
        self.assertGreaterEqual(limit, 2 * 256)
        # Keep the previous generation alive while all 256 browser sessions rotate.
        with patch.object(console_sso, 'UserConsole') as console_class:
            console_class.return_value.expires = time.time() + 600
            for index in range(limit):
                headers['X-Sbx-Session'] = f'{index:043d}'
                self.app.authenticate(headers)
            self.assertEqual(len(self.app.sessions), limit)
            headers['X-Sbx-Session'] = f'{limit:043d}'
            with self.assertRaises(console_sso.APIError) as raised:
                self.app.authenticate(headers)
            self.assertEqual((raised.exception.status, raised.exception.code), (503, 'session_limit'))
            self.app.close(f'{0:043d}')
            self.app.authenticate(headers)
            self.assertEqual(len(self.app.sessions), limit)

    def test_storage_requests_bind_to_the_verified_workspace_and_session(self):
        self.users['alice']['role'] = 'owner'
        self.app.verify.side_effect = lambda tok, project: next(
            self.users[name] for name, val in self.tokens.items() if val == tok)
        scope = {'X-HBX-Project': 'enterprise'}
        with patch('console.ssl.create_default_context'), patch('console.http.client.HTTPSConnection') as connect:
            client = connect.return_value
            response = client.getresponse.return_value
            response.status, response.read.return_value = 200, b'[]'
            for user in self.tokens:
                self.assertEqual(self.request('/api/storage-secrets', user=user, headers=scope), (200, []))
                headers = client.request.call_args.args[3]
                self.assertEqual(headers['Authorization'], 'Bearer ' + self.tokens[user])
                self.assertEqual(headers['X-HBX-Project'], 'enterprise')
                self.assertNotIn('X-Sbx-Bridge-Key', headers)
            path = '/api/storage-profiles/reports'
            self.assertEqual(self.request(path, 'DELETE', 'bob', scope)[0], 403)
            self.assertEqual(self.request(path, 'DELETE', 'alice', dict(scope, **{'X-CSRF-Token': 'wrong'}))[0], 403)
            self.assertEqual(client.request.call_count, 2)
            response.read.return_value = b'{"id":"reports","state":"deleted"}'
            self.assertEqual(self.request(path, 'DELETE', 'alice', scope)[0], 200)
            self.assertEqual(client.request.call_args.args[0:2], ('DELETE', '/v1/storage-profiles/reports'))

    def test_two_users_get_distinct_cli_configs_and_no_demo_fallback(self):
        for name in self.tokens:
            status, value = self.request(user=name)
            self.assertEqual(status, 200, value)
            self.assertEqual(value['user']['subject'], name)
        configs = [c.client_config(c.lab()) for c in self.app.sessions.values()]
        self.assertEqual(len(set(configs)), 2)
        for name, c in zip(self.tokens, self.app.sessions.values()):
            config = json.loads(c.config_path.read_text())
            self.assertEqual(config['token'], self.tokens[name])
            self.assertEqual(c.config_path.stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(c.config_path.name, 'alice.json')
            with patch('console_sso.subprocess.run', return_value=Mock(returncode=0, stdout='[]')) as run:
                c.lab().cli('list')
            self.assertIn(str(c.config_path), run.call_args.args[0])
        self.assertEqual(self.app.verify.call_count, 2)

    def use_control_identity(self):
        del self.app.verify

        def identity(request, timeout):
            auth = request.get_header('Authorization')
            name = next(n for n, value in self.tokens.items() if auth == 'Bearer ' + value)
            response = MagicMock()
            response.__enter__.return_value.read.return_value = json.dumps(self.users[name]).encode()
            return response

        self.app.opener.open = identity

    def test_parallel_personal_projects_isolate_cli_state_and_limits(self):
        self.use_control_identity()
        self.app.config['multi_tenant'] = True
        for name in self.users:
            self.users[name].update(role='owner', project='prj-' + name)
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(lambda name: self.request(user=name), self.users))
        for name, (status, value) in zip(self.users, responses):
            self.assertEqual(status, 200, value)
            session = self.app.sessions[name * 8]
            cfg = json.loads(session.config_path.read_text())
            self.assertEqual((cfg['project'], cfg['token']), ('prj-' + name, self.tokens[name]))
            self.assertEqual(value['user'], self.users[name])
        alice, bob = (self.app.sessions[name * 8] for name in self.users)
        self.assertNotEqual(alice.config_path.parent, bob.config_path.parent)
        self.assertNotEqual(alice.lab().manifest, bob.lab().manifest)
        alice.admin_limits({'max_vms': 7})
        self.assertEqual(bob.limits()['max_vms'], 2)
        self.assertEqual(self.request(headers={'X-HBX-Project': 'prj-bob'})[0], 403)
        self.assertTrue(bob.config_path.exists())
        self.assertFalse(alice.config_path.exists())

    def test_same_browser_switches_projects_without_sharing_files_or_renewing(self):
        self.use_control_identity()
        self.app.config['multi_tenant'] = True
        user = self.users['alice']
        user['role'] = 'owner'
        opener = self.app.opener.open
        projects = []

        def identity(req, timeout):
            project = req.get_header('X-hbx-project')
            projects.append(project)
            user['project'] = project
            return opener(req, timeout)

        self.app.opener.open = identity

        def switch(project):
            status, value = self.request(headers={'X-HBX-Project': project})
            self.assertEqual(status, 200, value)
            self.assertEqual(value['user']['project'], project)
            c = self.app.sessions['alice' * 8]
            self.assertEqual(json.loads(c.config_path.read_text())['project'], project)
            return c

        first = switch('team-a')
        first.admin_limits({'max_vms': 7})
        first.terminals.shutdown = Mock()
        second = switch('team-b')
        first.terminals.shutdown.assert_called_once()
        self.assertTrue(first.closed)
        self.assertFalse(first.config_path.exists())
        self.assertNotEqual(first.config_path, second.config_path)
        self.assertNotEqual(first.state, second.state)
        self.assertEqual(second.limits()['max_vms'], 2)
        second.admin_limits({'max_vms': 4})
        again = switch('team-a')
        self.assertEqual(again.limits()['max_vms'], 7)
        self.assertEqual(again.expires, first.expires)
        self.assertFalse(second.config_path.exists())
        self.assertEqual(projects, ['team-a', 'team-b', 'team-a'])
        self.app.close('alice' * 8)
        self.assertFalse(again.config_path.exists())
        self.assertEqual(self.request(headers={'X-HBX-Project': 'team-b'})[0], 401)

    def test_slow_verification_cannot_replace_new_workspace_credentials(self):
        self.app.config['multi_tenant'] = True
        entered, resume = threading.Event(), threading.Event()

        def verify(token, project):
            if project == 'team-a' and suspend.is_set():
                entered.set()
                if not resume.wait(5):
                    raise AssertionError('verification was never resumed')
            return dict(subject='alice', role='owner', project=project)

        suspend = threading.Event()
        self.app.verify.side_effect = verify
        a, b = ({'X-HBX-Project': project} for project in ('team-a', 'team-b'))
        self.assertEqual(self.request(headers=a)[0], 200)
        old = self.app.sessions['alice' * 8]
        suspend.set()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(self.request, '/api/admin/limits', 'POST',
                                  headers=a, body={'max_vms': 9})
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(self.request(headers=b)[0], 200)
                current = self.app.sessions['alice' * 8]
                self.assertTrue(old.closed)
                self.assertFalse(old.config_path.exists())
                original = current.config_path.read_bytes()
            finally:
                resume.set()
            status, value = pending.result(timeout=3)
        self.assertEqual(status, 409, value)
        self.assertEqual(value['error']['code'], 'workspace_changed')
        self.assertIs(self.app.sessions['alice' * 8], current)
        self.assertFalse(current.closed)
        self.assertEqual(current.config_path.read_bytes(), original)
        self.assertFalse((old.state / 'console-limits.json').exists())
        self.assertEqual(self.request(headers=b)[0], 200)
        self.assertIs(self.app.sessions['alice' * 8], current)

    def test_revoked_project_does_not_tombstone_browser(self):
        self.use_control_identity()
        self.app.config['multi_tenant'] = True
        self.users['alice']['project'] = 'team-a'
        self.assertEqual(self.request(headers={'X-HBX-Project': 'team-a'})[0], 200)
        error = urllib.error.HTTPError('https://control', 403, 'denied', {}, None)
        with patch.object(self.app.opener, 'open', side_effect=error):
            self.assertEqual(self.request(headers={'X-HBX-Project': 'team-a'})[0], 403)
        self.users['alice']['project'] = 'team-b'
        self.assertEqual(self.request(headers={'X-HBX-Project': 'team-b'})[0], 200)
        self.app.sessions['alice' * 8].shutdown()
        self.assertEqual(self.request(headers={'X-HBX-Project': 'team-a'})[0], 401)

    def test_project_change_never_overrides_session_credentials(self):
        self.use_control_identity()
        self.app.config['multi_tenant'] = True
        for i, change in enumerate(({'Authorization': 'Bearer ' + self.tokens['bob']},
                                    {'X-Sbx-CSRF': 'z' * 40}, {'subject': 'bob'})):
            session = {'X-Sbx-Session': 'session-' + str(i) * 24}
            self.users['alice'].update(project='team-a', subject='alice')
            self.assertEqual(self.request(headers={**session, 'X-HBX-Project': 'team-a'})[0], 200)
            self.users['alice'].update(project='team-b', subject=change.get('subject', 'alice'))
            status, _ = self.request(headers={**session, 'X-HBX-Project': 'team-b', **change})
            self.assertEqual(status, 401)
            self.assertNotIn(session['X-Sbx-Session'], self.app.sessions)

    def test_project_validation_and_single_project_pin(self):
        self.use_control_identity()
        self.users['alice']['project'] = 'prj-alice'
        with self.assertRaises(console.APIError):
            self.app.verify(self.tokens['alice'])
        self.app.config['project'] = '*'
        for valid in ('prj-alice', '9.A_bc-' + 'x' * 57):
            self.users['alice']['project'] = valid
            self.assertEqual(self.app.verify(self.tokens['alice'])['project'], valid)
        for bad in ('', None, '*', '../other', 'a/b', 'a b', 'a\n', 'a' * 65, 1):
            self.users['alice']['project'] = bad
            with self.assertRaises(console.APIError) as caught:
                self.app.verify(self.tokens['alice'])
            self.assertEqual(caught.exception.status, 403)

    def test_forged_key_never_checks_control_or_creates_session(self):
        self.assertEqual(self.request(headers={'X-Sbx-Bridge-Key': 'forged'})[0], 401)
        self.app.verify.assert_not_called()
        self.assertFalse(self.app.sessions)

    def test_invalid_token_closes_existing_terminal_and_credentials(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        c.terminals.shutdown = Mock()
        self.app.verify.side_effect = console.APIError(401, 'invalid_token', 'invalid')
        self.assertEqual(self.request()[0], 401)
        c.terminals.shutdown.assert_called_once()
        self.assertFalse(c.config_path.exists())

    def test_transient_control_failure_keeps_existing_session(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        self.app.verify.side_effect = console.APIError(503, 'identity_unavailable', 'temporary')
        self.assertEqual(self.request()[0], 503)
        self.assertIs(self.app.sessions['alice' * 8], c)
        self.assertTrue(c.config_path.exists())

    def test_control_http_503_is_not_invalid_login(self):
        self.app.opener.open = Mock(side_effect=urllib.error.HTTPError('https://control', 503, 'temporary', {}, None))
        with self.assertRaises(console.APIError) as caught:
            console_sso.SSOConsole.verify(self.app, self.tokens['alice'])
        self.assertEqual(caught.exception.status, 503)

    def test_subject_change_cannot_reuse_existing_session(self):
        self.request()
        self.app.verify.side_effect = None
        self.app.verify.return_value = self.users['bob']
        self.assertEqual(self.request()[0], 401)
        self.assertFalse(self.app.sessions)

    def test_terminal_id_is_not_visible_to_other_session(self):
        self.request()
        self.request(user='bob')
        first = self.app.sessions['alice' * 8]
        ident = 'term-' + 'a' * 32
        first.terminals.sessions[ident] = Mock()
        status, _ = self.request('/api/terminals/' + ident + '/events?cursor=0', user='bob')
        self.assertEqual(status, 404)
        first.terminals.sessions[ident].poll.assert_not_called()
        first.terminals.sessions.clear()

    def test_logout_closes_and_tombstones_session_against_inflight_requests(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        c.terminals.shutdown = Mock()
        status, _ = self.request('/internal/session/close', 'POST', headers={'Origin': '', 'Authorization': ''})
        self.assertEqual(status, 200)
        c.terminals.shutdown.assert_called_once()
        self.assertFalse(c.config_path.exists())
        self.assertEqual(self.request()[0], 401)

    def test_csrf_and_origin_reject_mutation_before_backend(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        c.create = Mock()
        self.assertEqual(self.request('/api/sandboxes', 'POST', headers={'X-CSRF-Token': 'wrong'}, body={})[0], 403)
        self.assertEqual(self.request('/api/sandboxes', 'POST', headers={'Origin': 'https://evil.test'}, body={})[0], 403)
        c.create.assert_not_called()

    def test_bootstrap_is_disabled(self):
        self.assertEqual(self.request('/api/session', 'POST', body={'token': 'demo'})[0], 405)
        self.assertFalse(self.app.sessions)

    def test_egress_sso(self):
        with patch('console_sso.subprocess.run') as run:
            run.return_value = Mock(returncode=0, stdout='[]')
            self.assertEqual(self.request('/api/egress/nodes')[0], 200)
            run.return_value.stdout = '{"id":"egp-test"}'
            path = '/api/egress/profiles'
            self.assertIn(self.request(path, 'POST', body={'url': 'https://proxy.example:443/'})[0], (200, 201))
            for url, msg, status, code in [
                ('http://u:secret@proxy.example:80', 'control request failed (400 invalid_proxy):', 400, 'invalid_proxy'),
                ('https://127.0.0.1:443', 'invalid private upstream configuration', 400, 'invalid_proxy'),
                ('https://proxy.example:443', 'control request failed (503 egress_kek_unavailable):', 503, 'egress_kek_unavailable'),
                ('https://proxy.example:443', 'timeout', 503, 'backend_unavailable'),
            ]:
                run.return_value = Mock(returncode=1, stderr=msg + ' secret')
                result, value = self.request(path, 'POST', body={'url': url})
                self.assertEqual((result, value['error']['code']), (status, code))
                self.assertNotIn('secret', str(value))
            self.users['bob']['role'] = 'viewer'
            run.reset_mock()
            self.assertEqual(self.request(path, 'POST', user='bob', body={'url': 'https://proxy.example:443'})[0], 403)
            run.assert_not_called()
            c = self.app.sessions['alice' * 8]
            with patch.object(console.Console, 'create', return_value={}) as create:
                body = {'egress': {'mode': 'offline'}}
                c.create(body)
                create.assert_called_once_with(body)

    def test_user_cli_cannot_override_identity(self):
        self.request()
        with self.assertRaises(TypeError):
            self.app.sessions['alice' * 8].lab().cli('list', subject='alice')

    def test_expired_session_is_not_renewed(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        c.expires = time.time() - 1
        self.assertEqual(self.request()[0], 401)
        self.assertFalse(c.config_path.exists())

    def test_real_verifier_rejects_control_failure_and_wrong_project(self):
        verifier = console_sso.SSOConsole.verify
        self.app.opener.open = Mock(side_effect=urllib.error.HTTPError('url', 401, 'invalid', {}, None))
        with self.assertRaises(console.APIError) as error:
            verifier(self.app, self.tokens['alice'])
        self.assertEqual(error.exception.status, 401)
        self.app.opener.open = MagicMock()
        self.app.opener.open.return_value.__enter__.return_value.read.return_value = json.dumps({**self.users['alice'], 'project': 'other'}).encode()
        with self.assertRaises(console.APIError) as error:
            verifier(self.app, self.tokens['alice'])
        self.assertEqual(error.exception.status, 403)

    def test_viewer_cannot_record_create_intents_or_execute(self):
        self.users['alice']['role'] = 'viewer'
        self.request()
        c = self.app.sessions['alice' * 8]
        for method, args in ((c.create, ({},)), (c.guest_exec, ('sbx-owned', ['id'])), (c.terminal, ('sbx-owned', {}))):
            with self.assertRaises(console.APIError) as error:
                method(*args)
            self.assertEqual(error.exception.status, 403)
        self.assertEqual(json.loads((self.path / 'lab.json').read_text())['create_intents'], [])

    def test_ownership_uses_current_users_control_catalog(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = c.lab()
        lab.cli = Mock(return_value=[])
        with self.assertRaises(console.APIError) as error:
            c.owned(lab, 'sbx-owned')
        self.assertEqual(error.exception.status, 404)
        lab.cli = Mock(return_value=[{'id': 'sbx-owned', 'owner': 'alice'}])
        self.assertEqual(c.owned(lab, 'sbx-owned')['id'], 'sbx-owned')

    def test_owner_sees_entire_control_catalog_without_lab_manifest_gate(self):
        from test_console import FakeLab
        self.users['alice']['role'] = 'owner'
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': []})
        lab.catalog = [{'id': 'sbx-owned', 'owner': 'alice', 'observed': 'running', 'readiness': 'ready'},
                       {'id': 'sbx-bob', 'owner': 'bob', 'observed': 'running', 'readiness': 'ready'}]
        c.lab = lambda: lab
        c.inventory = Mock(return_value={'scope': 'project', 'status': 'known'})
        snapshot = c.snapshot()
        self.assertEqual(lab.calls, [('catalog',)])
        self.assertEqual([s['id'] for s in snapshot['sandboxes']], ['sbx-owned', 'sbx-bob'])
        self.assertTrue(snapshot['limits']['can_manage'])
        self.assertNotIn('state_path', snapshot)
        self.assertEqual(c.owned(lab, 'sbx-bob')['owner'], 'bob')
        c.validate_terminal(lab.catalog[1])
        self.assertEqual(c.action('sbx-bob', 'stop', {'request_id': 'stop-other-123'})['id'], 'op-stop')
        c.terminals.create = Mock(return_value={'session_id': 'term-verified'})
        self.assertEqual(c.terminal('sbx-bob', {'cols': 80, 'rows': 24})['session_id'], 'term-verified')
        self.assertEqual(c.terminals.create.call_args.args[0]['id'], 'sbx-bob')

    def test_creator_status_is_scoped_even_for_a_project_owner(self):
        from test_console import FakeLab
        self.users['alice']['role'] = 'owner'
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': []})
        c.lab = lambda: lab
        c.inventory = Mock(return_value={})
        base = dict(role='egress-only', owner='alice', project='enterprise', capabilities=[])
        lab.nodes = [dict(base, id='mine'), dict(base, id='other', owner='bob'),
                     dict(base, id='revoked', revoked=True), dict(base, id='relay', owner_kind='project'),
                     dict(base, id='compute', role='compute'), dict(base, id='foreign', project='other')]
        catalog = lab.cli('catalog')
        lab.cli = Mock(return_value=catalog)
        self.assertIsNone(c.snapshot()['creator_egress'])
        catalog['online_creator_ids'] = [n['id'] for n in lab.nodes] + ['mine']
        snapshot = c.snapshot()
        self.assertEqual(snapshot['creator_egress'], {'online_count': 1, 'online_ids': ['mine']})
        self.assertNotIn('other', [n['id'] for n in snapshot['nodes']])
        catalog['online_creator_ids'] = []
        self.assertEqual(c.snapshot()['creator_egress'], {'online_count': 0, 'online_ids': []})

    def test_operator_catalog_and_operations_do_not_leak_other_user_resources(self):
        from test_console import FakeLab
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': []})
        lab.catalog = [{'id': 'sbx-alice', 'owner': 'alice'}, {'id': 'sbx-bob', 'owner': 'bob'}]
        lab.operations = [{'sandbox_id': 'sbx-bob', 'action': 'stop', 'created_at': '2026-10-25'}]
        c.lab = lambda: lab
        c.inventory = Mock()
        snapshot = c.snapshot()
        self.assertEqual([s['id'] for s in snapshot['sandboxes']], ['sbx-alice'])
        self.assertEqual(snapshot['operations'], [])
        self.assertNotIn('inventory', snapshot)
        self.assertFalse(snapshot['limits']['can_manage'])
        c.inventory.assert_not_called()
        with self.assertRaises(console.APIError) as error:
            c.owned(lab, 'sbx-bob')
        self.assertEqual(error.exception.status, 404)

    def test_shared_catalog_uses_computed_access_and_preserves_operations(self):
        from test_console import FakeLab
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': []})
        lab.catalog = [
            {'id': 'sbx-shared', 'owner': 'bob', 'access': {'view': True, 'use': True, 'manage': False, 'share': False}},
            {'id': 'sbx-hidden', 'owner': 'bob', 'access': {'view': False}},
        ]
        lab.operations = [{'sandbox_id': 'sbx-shared', 'action': 'stop', 'created_at': '2026-11-18'}]
        c.lab = lambda: lab
        snapshot = c.snapshot()
        self.assertEqual([s['id'] for s in snapshot['sandboxes']], ['sbx-shared'])
        self.assertEqual(snapshot['operations'], lab.operations)
        self.assertEqual(c.owned(lab, 'sbx-shared')['owner'], 'bob')

    def test_shared_view_and_use_cannot_record_lifecycle_intent(self):
        from test_console import FakeLab
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': [], 'start_intents': []})
        c.lab = lambda: lab
        for permission in ('view', 'use'):
            lab.catalog = [{'id': 'sbx-shared', 'owner': 'bob', 'observed': 'stopped',
                            'access': {'view': True, 'use': permission == 'use', 'manage': False, 'share': False}}]
            with self.assertRaises(console.APIError) as error:
                c.action('sbx-shared', 'start', {'request_id': 'start-shared-123'})
            self.assertEqual(error.exception.status, 403)
            self.assertEqual(lab.data['start_intents'], [])
        lab.catalog[0]['access']['use'] = False
        with patch('console.subprocess.run') as run:
            with self.assertRaises(console.APIError) as error:
                c.guest_exec('sbx-shared', ['id'])
            self.assertEqual(error.exception.status, 403)
            run.assert_not_called()

    def test_shared_manage_can_stop_but_downgrade_invalidates_terminal(self):
        from test_console import FakeLab
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': []})
        shared = {'id': 'sbx-shared', 'owner': 'bob', 'observed': 'running', 'readiness': 'ready',
                  'access': {'view': True, 'use': True, 'manage': True, 'share': False}}
        lab.catalog = [shared]
        c.lab = lambda: lab
        self.assertEqual(c.action('sbx-shared', 'stop', {'request_id': 'stop-shared-123'})['id'], 'op-stop')
        c.validate_terminal(shared)
        shared['access']['use'] = False
        with self.assertRaises(console.APIError) as error:
            c.validate_terminal(shared)
        self.assertEqual(error.exception.status, 403)

    def test_sharing_routes_reject_shared_managers_and_missing_csrf(self):
        from test_console import FakeLab
        self.request()
        c = self.app.sessions['alice' * 8]
        lab = FakeLab(self.path, {'sandboxes': [], 'create_intents': []})
        lab.catalog = [{'id': 'sbx-shared', 'owner': 'bob', 'access': {'view': True, 'use': True, 'manage': True, 'share': False}}]
        c.lab = lambda: lab
        for method, suffix, body in [('GET', '', None), ('POST', '', {'subject': 'bob', 'permission': 'use'}), ('POST', '/revoke', {'subject': 'bob'})]:
            status, value = self.request('/api/sandboxes/sbx-shared/shares' + suffix, method, body=body)
            self.assertEqual(status, 403, value)
        status, _ = self.request('/api/sandboxes/sbx-shared/shares', 'POST', headers={'X-CSRF-Token': 'bad'}, body={'subject': 'bob', 'permission': 'view'})
        self.assertEqual(status, 403)
        self.assertFalse(any(call[0] == 'share' for call in lab.calls))

    def test_admin_quota_requires_owner_and_csrf(self):
        for role in ('operator', 'viewer'):
            self.users['alice']['role'] = role
            # A changed role intentionally invalidates the old session; test fresh identity.
            self.app.close('alice' * 8)
            self.app.closed_ids.clear()
            self.assertEqual(self.request('/api/admin/limits')[0], 403)
            self.assertEqual(self.request('/api/admin/limits', 'POST', body={'max_vms': None})[0], 403)
        self.users['bob']['role'] = 'owner'
        self.assertEqual(self.request('/api/admin/limits', user='bob')[1]['limits']['max_vms'], 2)
        self.assertEqual(self.request('/api/admin/limits', 'POST', user='bob',
                                      headers={'X-CSRF-Token': 'wrong'}, body={'max_vms': None})[0], 403)
        self.assertFalse((self.path / 'console-limits.json').exists())
        status, value = self.request('/api/admin/limits', 'POST', user='bob', body={'max_vms': None})
        self.assertEqual(status, 200, value)
        self.assertIsNone(value['limits']['max_vms'])
        self.assertTrue(value['limits']['can_manage'])
        self.assertEqual((self.path / 'console-limits.json').stat().st_mode & 0o777, 0o600)
        # A new console instance reloads the persisted limit rather than a session default.
        restarted = console.Console(self.path)
        try:
            self.assertIsNone(restarted.limits()['max_vms'])
        finally:
            restarted.shutdown()

    def test_admin_quota_rejects_malformed_and_unbounded_finite_values(self):
        self.users['alice']['role'] = 'owner'
        for body in ({}, {'max_vms': True}, {'max_vms': 0}, {'max_vms': -1},
                     {'max_vms': 1.5}, {'max_vms': '3'}, {'max_vms': 10001}, {'max_vms': None, 'role': 'owner'}):
            self.assertEqual(self.request('/api/admin/limits', 'POST', body=body)[0], 400, body)
        self.assertEqual(self.request('/api/admin/limits', 'POST', body={'max_vms': 8})[1]['limits']['max_vms'], 8)
        c = self.app.sessions['alice' * 8]
        c.lab = Mock(side_effect=AssertionError('quota updates must not touch instances'))
        self.assertEqual(self.request('/api/admin/limits', 'POST', body={'max_vms': 1})[0], 200)
        c.lab.assert_not_called()

    def test_terminal_revalidation_checks_current_identity(self):
        self.request()
        c = self.app.sessions['alice' * 8]
        self.app.verify.side_effect = console.APIError(401, 'invalid', 'invalid')
        with self.assertRaises(console.APIError):
            c.validate_terminal({'id': 'sbx-owned'})


if __name__ == '__main__':
    unittest.main()
