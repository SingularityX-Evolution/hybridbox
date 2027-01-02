"""Console HTTP/security and ownership regressions. No real lab, CLI, or VM."""
import base64
import copy
import datetime
import http.client
import json
import re
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import console


class VersionProjection(unittest.TestCase):
    def test_only_public_summary(self):
        for old in ('dev', 'wp1a-v2', 'v1.0.0-dirty', 'v1.2', 'v1.2.03', None):
            self.assertEqual(console.node_versions({'status': {'agent_version': old}})['running_version'], 'unknown')
        info = {'running_version': 'v1.2.0', 'recommended_version': 'v1.3.0', 'state': 'security',
                'digest_prefix': 'ad00' * 3, 'drain_deadline': '2027-05-01T01:02:03Z'}
        self.assertEqual(console.node_versions({'version_summary': info | {'key': 'secret', 'effective_update_mode': 'off'}}), info)
        safe = console.public_node({'version_summary': info, 'status': {'agent_version': '/private/file',
                                                                       'effective_update_mode': 'auto-minor'},
                                    'component_status': {'token': 'secret'}})
        self.assertEqual(safe, {'status': {'agent_version': 'unknown'}, 'version_summary': info})
        self.assertNotIn('drain_deadline', console.node_versions({'version_summary': {'drain_deadline': 'tomorrow'}}))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / 'lab'
        self.state.mkdir()
        self.data = {'repository': str(console.ROOT), 'sandboxes': ['sbx-owned'], 'create_intents': []}
        (self.state / 'lab.json').write_text(json.dumps(self.data))
        (self.state / 'environment.json').write_text(json.dumps({'id': 'debian-slim-arm64', 'arch': 'arm64'}))
        for name, ident in [('node-a', 'node-one'), ('node-b', 'node-two')]:
            (self.state / name).mkdir()
            (self.state / name / 'node.json').write_text(json.dumps({'node_id': ident}))
        self.app = console.Console(self.state)


class HTTPFixture(Fixture):
    def setUp(self):
        super().setUp()
        self.app.snapshot = Mock(return_value={'nodes': [], 'sandboxes': []})
        self.app.create = Mock(return_value={'id': 'op-create'})
        self.app.action = Mock(return_value={'id': 'op-action'})
        self.app.execute = Mock(return_value={'state': 'completed', 'exit_code': 7, 'stdout': '', 'stderr': 'failed'})
        self.app.mounts = Mock(return_value={'state': 'completed', 'mounts': []})
        self.server = console.make_server(self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.cookie = ''

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.assertFalse(self.thread.is_alive())

    def request(self, method='GET', path='/api/state', body=None, headers=None):
        headers = dict(headers or {})
        if method == 'POST':
            headers.setdefault('Origin', self.server.origin)
            headers.setdefault('Content-Type', 'application/json')
            headers.setdefault('X-CSRF-Token', self.app.csrf)
        if self.cookie:
            headers.setdefault('Cookie', self.cookie)
        raw = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            connection.request(method, path, body=raw, headers=headers)
            response = connection.getresponse()
            data = response.read()
            result = json.loads(data) if 'application/json' in response.getheader('Content-Type', '') else data
            return response.status, dict(response.getheaders()), result
        finally:
            connection.close()

    def login(self):
        status, headers, body = self.request('POST', '/api/session', {'token': self.app.bootstrap_token}, {'X-CSRF-Token': ''})
        self.assertEqual(status, 200, body)
        self.cookie = headers['Set-Cookie'].split(';')[0]
        return headers, body

class HTTPTest(HTTPFixture):
    def test_sharing_local_routes_use_scoped_cli_and_return_control_results(self):
        self.login()
        lab = FakeLab(self.state, self.data)
        lab.catalog[0]['access'] = {'view': True, 'use': True, 'manage': True, 'share': True}
        original_cli = lab.cli
        calls = []
        members = [{'subject': 'bob', 'role': 'operator'}]
        grants = []

        def cli(*args):
            calls.append(args)
            if args == ('members',):
                return members
            if args[:3] == ('share', 'list', 'sbx-owned'):
                return {'shares': list(grants)}
            if args == ('share', 'set', 'sbx-owned', '--member', 'bob', '--permission', 'use'):
                grants[:] = [{'subject': 'bob', 'permission': 'use'}]
                return {'shares': list(grants)}
            if args == ('share', 'revoke', 'sbx-owned', '--member', 'bob'):
                grants.clear()
                return {'shares': []}
            return original_cli(*args)

        lab.cli = cli
        self.app.lab = lambda: lab
        self.assertEqual(self.request(path='/api/members')[2], members)
        self.assertEqual(self.request(path='/api/sandboxes/sbx-owned/shares')[2], {'shares': []})
        status, _, value = self.request('POST', '/api/sandboxes/sbx-owned/shares', {'subject': 'bob', 'permission': 'use'})
        self.assertEqual(status, 200, value)
        self.assertEqual(value, {'shares': [{'subject': 'bob', 'permission': 'use'}]})
        self.assertEqual(self.request(path='/api/sandboxes/sbx-owned/shares')[2], value)
        status, _, value = self.request('POST', '/api/sandboxes/sbx-owned/shares/revoke', {'subject': 'bob'})
        self.assertEqual(status, 200, value)
        self.assertEqual(value, {'shares': []})
        self.assertEqual(sum(call[:2] == ('share', 'set') for call in calls), 1)
        self.assertEqual(sum(call[:2] == ('share', 'revoke') for call in calls), 1)

    def test_sharing_local_routes_require_csrf_scope_and_valid_permission(self):
        self.assertEqual(self.request(path='/api/members')[0], 401)
        self.login()
        lab = FakeLab(self.state, self.data)
        lab.catalog[0]['access'] = {'view': True, 'share': True}
        self.app.lab = lambda: lab
        path = '/api/sandboxes/sbx-owned/shares'
        body = {'subject': 'bob', 'permission': 'use'}
        self.assertEqual(self.request('POST', path, body, {'X-CSRF-Token': 'bad'})[0], 403)
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-foreign/shares', body)[0], 403)
        self.assertEqual(self.request('POST', path, {'subject': 'bob', 'permission': 'admin'})[0], 400)
        self.assertEqual(self.request('POST', path, {**body, 'token': 'forged'})[0], 400)
        self.assertEqual(self.request(path=path + '/revoke')[0], 405)
        lab.catalog[0]['access']['share'] = False
        self.assertEqual(self.request('POST', path, body)[0], 403)
        self.assertFalse(any(call[0] == 'share' for call in lab.calls))

    def test_console_route_and_assets_are_public_but_api_remains_private(self):
        for path, kind in [('/console/', 'text/html'), ('/console/?view=nodes', 'text/html'),
                           ('/console/app.js', 'text/javascript'), ('/console/vendor/xterm/xterm.css', 'text/css')]:
            status, headers, _ = self.request(path=path)
            self.assertEqual(status, 200, path)
            self.assertIn(kind, headers['Content-Type'])
        self.assertEqual(self.request(path='/api/state')[0], 401)
        for path in ('/console/../console_sso.py', '/console/vendor/../../lab.json', '/lab.json'):
            self.assertEqual(self.request(path=path)[0], 404)

    def test_enterprise_root_and_console_resolve_different_documents(self):
        self.assertEqual(console.static_asset('/', True), console.LANDING / 'index.html')
        self.assertEqual(console.static_asset('/', False), console.STATIC / 'index.html')
        self.assertEqual(console.static_asset('/console/', True), console.STATIC / 'index.html')
        self.assertEqual(console.static_asset('/app.js', True), console.LANDING / 'app.js')
        self.assertEqual(console.static_asset('/console/app.js', True), console.STATIC / 'app.js')
        self.assertIsNone(console.static_asset('/console/../../config.json', True))

    def test_login_and_shared_brand_have_exact_allowlisted_paths_in_all_modes(self):
        for enterprise in (False, True):
            for path, file in (('/login', 'index.html'), ('/login/', 'index.html'),
                               ('/login/app.js', 'app.js'), ('/login/styles.css', 'styles.css')):
                self.assertEqual(console.static_asset(path, enterprise), console.LOGIN / file)
            self.assertEqual(console.static_asset('/brand.css', enterprise), console.LANDING / 'brand.css')
            for path in ('/login/index.html', '/login/config.json', '/login/../config.json',
                         '/login/%2e%2e/config.json', '/login/vendor/private', '/brand.css/secret'):
                self.assertIsNone(console.static_asset(path, enterprise))

    def test_app_site_and_page_indexing(self):
        self.server.sso = SimpleNamespace(public_site_url='https://www.example.test/')
        for path in ('/?code=private', '/index.html', '/index.html?code=private'):
            with self.subTest(path=path):
                status, headers, body = self.request(path=path)
                self.assertEqual((status, headers['Location'], body), (301, 'https://www.example.test/', b''))
        status, headers, body = self.request(path='/robots.txt')
        self.assertEqual((status, headers['Content-Type'], body),
                         (200, 'text/plain; charset=utf-8', b'User-agent: *\nDisallow: /\n'))
        for path in ('/login', '/login/', '/console/', '/console/index.html?tab=files'):
            status, headers, _ = self.request(path=path)
            self.assertEqual((status, headers['X-Robots-Tag']), (200, 'noindex, nofollow'))

    def test_landing_assets_match_dist(self):
        unserved = {'index.html', 'brand.css', 'install.sh', 'install.ps1'}
        entries = [item for item in console.LANDING.iterdir() if item.name != '.DS_Store']
        self.assertEqual([item.name for item in entries if not item.is_file()], [], 'dist must stay flat')
        self.assertEqual(sorted(console.LANDING_ASSETS), sorted({item.name for item in entries} - unserved))
        self.assertEqual(unserved - {item.name for item in entries}, set())
        self.assertEqual(len(console.LANDING_ASSETS), len(set(console.LANDING_ASSETS)))
        for name in console.LANDING_ASSETS:
            self.assertIn(Path(name).suffix, console.CONTENT_TYPES, name)

    def test_landing_page_is_public_in_enterprise_mode_only_by_exact_name(self):
        # The enterprise bridge needs only these to answer public requests.
        self.server.sso = SimpleNamespace(authenticate=Mock(side_effect=console.APIError(401, 'session_required', 'login')))
        types = {'html': 'text/html; charset=utf-8', 'js': 'text/javascript; charset=utf-8',
                 'css': 'text/css; charset=utf-8', 'svg': 'image/svg+xml', 'woff2': 'font/woff2',
                 'webp': 'image/webp', 'avif': 'image/avif', 'png': 'image/png', 'txt': 'text/plain; charset=utf-8'}
        for path, name in [('/', 'index.html'), ('/?lang=zh', 'index.html'), ('/brand.css', 'brand.css')] + [
                ('/' + name, name) for name in console.LANDING_ASSETS]:
            with self.subTest(path=path):
                status, headers, body = self.request(path=path)
                self.assertEqual(status, 200)
                self.assertEqual(headers['Content-Type'], types[name.rsplit('.', 1)[1]])
                self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
                self.assertEqual(headers['Cache-Control'], 'no-store')
                self.assertIn("script-src 'self';", headers['Content-Security-Policy'])
                self.assertEqual(body, (console.LANDING / name).read_bytes())
        self.server.sso.authenticate.assert_not_called()
        for name in console.LANDING_ASSETS:
            for path in ('/' + name + '/', '/' + name + '/secret', '/../' + name, '/%2e%2e/' + name,
                         '/./' + name, '//' + name, '/dist/' + name, '/' + name + '.map', '/' + name.upper()):
                with self.subTest(path=path):
                    self.assertIsNone(console.static_asset(path, True))
        for path in ('/install.sh', '/install.ps1', '/preview.html', '/hybridbox-site.zip', '/README.md',
                     '/.gitignore', '/../../scripts/console.py', '/%2e%2e/%2e%2e/scripts/console.py'):
            with self.subTest(path=path):
                self.assertEqual(self.request(path=path)[0], 404)

    def test_every_asset_linked_by_the_pages_is_served_in_all_modes(self):
        # A linked file missing from the allowlist is a 404 only in production.
        for page in (console.STATIC / 'index.html', console.LOGIN / 'index.html'):
            assets = re.findall(r'<(?:script|link)\b[^>]*\b(?:src|href)="(/[^"]+)"', page.read_text())
            self.assertGreaterEqual(len(assets), 3, page)
            for path in assets:
                enterprise = console.static_asset(path, True)
                self.assertIsNotNone(enterprise, path)
                self.assertTrue(enterprise.is_file(), path)
                if path != '/favicon.svg':  # Landing asset, absent from the local demo root.
                    self.assertEqual(console.static_asset(path, False), enterprise)

    def test_shared_console_assets_have_exact_paths_and_types(self):
        for name in ('prefs.js', 'theme.css', 'i18n.js', 'work.js', 'favicon.svg'):
            for enterprise in (False, True):
                self.assertEqual(console.static_asset('/console/' + name, enterprise), console.STATIC / name)
            self.assertEqual(console.static_asset('/' + name, False), console.STATIC / name)
        for path in ('/prefs.js', '/theme.css', '/i18n.js', '/work.js', '/console/app.test.cjs',
                     '/console/prefs.js/', '/console/tests/browser.cjs'):
            self.assertIsNone(console.static_asset(path, True), path)

    def test_read_requires_session(self):
        status, _, body = self.request()
        self.assertEqual(status, 401)
        self.assertEqual(body['error']['code'], 'session_required')
        self.app.snapshot.assert_not_called()

    def test_mutation_requires_session(self):
        status, _, _ = self.request('POST', '/api/sandboxes', {})
        self.assertEqual(status, 401)
        self.app.create.assert_not_called()

    def test_bootstrap_sets_private_strict_cookie_and_session_works(self):
        headers, body = self.login()
        self.assertIn('HttpOnly', headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', headers['Set-Cookie'])
        self.assertEqual(body, {'csrf': self.app.csrf, 'preview_enabled': False})
        self.assertEqual(self.request()[0], 200)
        self.assertEqual(self.request(path='/api/session')[2], {'csrf': self.app.csrf, 'preview_enabled': False})

    def test_bootstrap_is_single_use(self):
        self.login()
        self.assertEqual(self.request('POST', '/api/session', {'token': self.app.bootstrap_token})[0], 401)

    def test_wrong_bootstrap_does_not_consume_valid_token(self):
        self.assertEqual(self.request('POST', '/api/session', {'token': 'wrong'})[0], 401)
        self.login()

    def test_host_rebinding_is_rejected_before_backend(self):
        self.login()
        for host in ('evil.example', 'localhost:' + str(self.server.server_port), '127.0.0.1:9999'):
            with self.subTest(host=host):
                status, _, body = self.request(headers={'Host': host})
                self.assertEqual(status, 403)
                self.assertEqual(body['error']['code'], 'host_denied')
        self.app.snapshot.assert_not_called()

    def test_cross_origin_bootstrap_is_rejected(self):
        status, _, body = self.request('POST', '/api/session', {'token': self.app.bootstrap_token}, {'Origin': 'https://evil.example'})
        self.assertEqual(status, 403)
        self.assertEqual(body['error']['code'], 'origin_denied')
        self.assertFalse(self.app.bootstrap_used)

    def test_post_requires_exact_origin_even_with_cookie_and_csrf(self):
        self.login()
        for origin in ('', 'null', 'https://evil.example'):
            with self.subTest(origin=origin):
                self.assertEqual(self.request('POST', '/api/sandboxes', {}, {'Origin': origin})[0], 403)
        self.app.create.assert_not_called()

    def test_cross_site_fetch_is_rejected_on_get(self):
        self.login()
        self.assertEqual(self.request(headers={'Sec-Fetch-Site': 'cross-site'})[0], 403)
        self.app.snapshot.assert_not_called()

    def test_mutation_requires_matching_csrf(self):
        self.login()
        for token in ('', 'wrong'):
            with self.subTest(token=token):
                status, _, body = self.request('POST', '/api/sandboxes', {}, {'X-CSRF-Token': token})
                self.assertEqual(status, 403)
                self.assertEqual(body['error']['code'], 'csrf_denied')
        self.app.create.assert_not_called()

    def test_expired_session_is_rejected(self):
        self.login()
        self.app.created -= 8 * 3600 + 1
        self.assertEqual(self.request()[0], 401)

    def test_non_json_and_chunked_body_are_rejected(self):
        self.login()
        for headers in ({'Content-Type': 'text/plain'}, {'Transfer-Encoding': 'chunked'}):
            with self.subTest(headers=headers):
                self.assertEqual(self.request('POST', '/api/sandboxes', b'{}', headers)[0], 415)
        self.app.create.assert_not_called()

    def test_body_size_is_bounded(self):
        self.login()
        self.assertEqual(self.request('POST', '/api/sandboxes', b' ' * (console.MAX_BODY + 1))[0], 413)
        self.app.create.assert_not_called()

    def test_invalid_json_and_non_object_are_rejected(self):
        self.login()
        for raw in (b'{', b'[]', b'null'):
            with self.subTest(raw=raw):
                self.assertEqual(self.request('POST', '/api/sandboxes', raw)[0], 400)
        self.app.create.assert_not_called()

    def test_unknown_and_query_routes_are_rejected(self):
        self.login()
        self.assertEqual(self.request(path='/api/unknown')[0], 404)
        self.assertEqual(self.request(path='/api/state?token=x')[0], 400)
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/delete', {})[0], 404)

    def test_responses_have_security_headers(self):
        _, headers, _ = self.request()
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        self.assertEqual(headers['Referrer-Policy'], 'no-referrer')
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertNotIn('Access-Control-Allow-Origin', headers)

    def test_authorized_routes_dispatch_once(self):
        self.login()
        self.assertEqual(self.request('POST', '/api/sandboxes', {'name': 'demo'})[0], 202)
        self.app.create.assert_called_once_with({'name': 'demo'})
        for action in ('start', 'stop'):
            self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/' + action, {'request_id': action})[0], 202)
        self.assertEqual(self.app.action.call_count, 2)
        status, _, result = self.request('POST', '/api/sandboxes/sbx-owned/exec', {'command': 'exit 7'})
        self.assertEqual(status, 200)
        self.assertEqual(result['exit_code'], 7)
        self.app.execute.assert_called_once_with('sbx-owned', {'command': 'exit 7'})
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/mounts', {})[0], 200)
        self.app.mounts.assert_called_once_with('sbx-owned')

    def test_backend_error_does_not_disclose_exception_or_retry(self):
        self.login()
        self.app.execute.side_effect = RuntimeError('secret=value /private/credential.json')
        status, _, body = self.request('POST', '/api/sandboxes/sbx-owned/exec', {'command': 'false'})
        self.assertEqual(status, 503)
        self.assertNotIn('secret', json.dumps(body))
        self.assertNotIn('/private', json.dumps(body))
        self.app.execute.assert_called_once()


class FakeLab:
    def __init__(self, path, data):
        self.path, self.data = path, copy.deepcopy(data)
        self.saved = []
        self.calls = []
        self.catalog = [{'id': 'sbx-owned', 'name': 'existing', 'node_id': 'node-one',
                         'observed': 'running', 'readiness': 'ready'}]
        self.operations = []
        self.nodes = [{'id': 'node-one', 'last_seen': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                       'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': True, 'network_isolation': True}]}]
        self.profiles = []
        self.create_error = None

    def persist(self):
        self.saved.append(copy.deepcopy(self.data))
        (self.path / 'lab.json').write_text(json.dumps(self.data))

    def cli(self, *args):
        self.calls.append(args)
        if args[0] == 'catalog':
            return copy.deepcopy({'nodes': self.nodes, 'sandboxes': self.catalog,
                                  'operations': self.operations, 'storage': self.profiles})
        if args[0] == 'list':
            return copy.deepcopy(self.catalog)
        if args[0] == 'nodes':
            return copy.deepcopy(self.nodes)
        if args[0] == 'operations':
            return copy.deepcopy(self.operations)
        if args[0] == 'create':
            assert '--no-wait' in args
            assert self.saved and self.saved[-1]['create_intents'], 'intent not persisted before CLI'
            if self.create_error:
                raise self.create_error
            return {'id': 'op-new', 'sandbox_id': 'sbx-new', 'action': 'create', 'state': 'pending',
                    'idempotency_key': args[args.index('--idempotency-key') + 1]}
        if args[0] in ('stop', 'start'):
            assert '--no-wait' in args
            return {'id': 'op-' + args[0], 'sandbox_id': args[1], 'state': 'pending'}
        if args[:2] == ('storage', 'list'):
            return []
        raise AssertionError('Unexpected CLI call ' + repr(args))


class ServiceFixture(Fixture):
    def setUp(self):
        super().setUp()
        self.lab = FakeLab(self.state, self.data)
        self.app.lab = lambda: self.lab
        self.root_patch = patch.object(console, 'ROOT', self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        budget_patch = patch.object(console, 'disk_guard', return_value={})
        self.budget = budget_patch.start()
        self.addCleanup(budget_patch.stop)

    def body(self):
        return {'egress': {'mode': 'offline'}, 'name': 'created', 'node_id': 'node-one', 'request_id': 'request-123'}

    def assert_api(self, code, function, *args):
        with self.assertRaises(console.APIError) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, code)

class ServiceTest(ServiceFixture):
    def test_local_allocation_lock_uses_new_directory_and_preserves_old_labs(self):
        with self.app.allocation_lock():
            self.assertTrue((self.root / '.hbx/console-allocation.lock').is_file())
        self.assertFalse((self.root / '.sbx').exists())
        (self.root / '.sbx').mkdir()
        (self.root / '.sbx/resource-roots.json').write_text('[]')
        with self.app.allocation_lock():
            self.assertTrue((self.root / '.sbx/console-allocation.lock').is_file())

    def test_snapshot_requires_slim_or_a_single_remote_choice(self):
        path = self.state / 'environment.json'
        self.assertEqual(self.app.snapshot()['environment'], {'id': 'debian-slim-arm64', 'arch': 'arm64'})
        path.write_text(json.dumps({'id': 'ubuntu-24-04-arm64', 'arch': 'arm64'}))
        snapshot = self.app.snapshot()
        self.assertIsNone(snapshot['nodes'][0]['creation'])
        self.assertEqual(snapshot['environment'], {'id': '', 'arch': ''})
        path.unlink()
        self.assertEqual(self.app.snapshot()['environment'], {'id': '', 'arch': ''})
        path.write_text('invalid')
        with self.assertRaises(ValueError):
            self.app.snapshot()

    def test_snapshot_keeps_existing_nodes_visible_while_new_node_awaits_capabilities(self):
        self.lab.nodes.append({'id': 'node-pending', 'name': 'new-mac',
                               'owner_kind': 'project', 'capabilities': None})

        result = self.app.snapshot()

        self.assertEqual([node['id'] for node in result['nodes']], ['node-one', 'node-pending'])
        self.assertEqual(result['nodes'][0]['creation'],
                         {'runtime': 'mac-vz', 'arch': 'arm64', 'environment_id': 'debian-slim-arm64'})
        self.assertFalse(result['nodes'][1]['online'])
        self.assertIsNone(result['nodes'][1]['creation'])
        self.assertEqual([sandbox['id'] for sandbox in result['sandboxes']], ['sbx-owned'])

    def test_snapshot_reads_one_catalog_and_preserves_scope_and_redaction(self):
        self.lab.catalog[0]['environment'] = {'id': 'dev', 'arch': 'arm64', 'image': '/private/image'}
        self.lab.catalog.append({'id': 'sbx-foreign', 'owner': 'bob'})
        self.lab.nodes[0].update(address='private-address', peer_key='private-key')
        self.lab.profiles = [{'id': 'data-one', 'secret_ref': 'private-reference'}]
        result = self.app.snapshot()
        self.assertEqual(self.lab.calls, [('catalog',)])
        self.assertEqual([s['id'] for s in result['sandboxes']], ['sbx-owned'])
        self.assertEqual(result['sandboxes'][0]['environment'], {'id': 'dev', 'arch': 'arm64'})
        self.assertNotIn('address', result['nodes'][0])
        self.assertNotIn('peer_key', result['nodes'][0])
        self.assertNotIn('secret_ref', result['storage'][0])

    def test_snapshot_listening_ports_only_when_running_ready_with_use_access(self):
        ports = [{'port': 3000, 'address': '127.0.0.1', 'process': 'node'},
                 {'port': 5173, 'address': '0.0.0.0', 'process': 'vite'}]
        self.lab.catalog[0].update(observed='running', readiness='ready',
                                   access={'view': True, 'use': True}, listening_ports=ports)
        self.lab.data['sandboxes'].extend(['sbx-stopped', 'sbx-viewonly', 'sbx-revoked'])
        self.lab.catalog.extend([
            {'id': 'sbx-stopped', 'observed': 'stopped', 'readiness': 'notready',
             'access': {'view': True, 'use': True}, 'listening_ports': ports},
            {'id': 'sbx-viewonly', 'observed': 'running', 'readiness': 'ready',
             'access': {'view': True, 'use': False}, 'listening_ports': ports},
            {'id': 'sbx-revoked', 'observed': 'running', 'readiness': 'ready', 'access_revoked': True,
             'access': {'view': True, 'use': True}, 'listening_ports': ports},
        ])
        by_id = {s['id']: s['listening_ports'] for s in self.app.snapshot()['sandboxes']}
        self.assertEqual(by_id['sbx-owned'], ports)
        self.assertEqual(by_id['sbx-stopped'], [])
        self.assertEqual(by_id['sbx-viewonly'], [])
        self.assertEqual(by_id['sbx-revoked'], [])

    def test_snapshot_reconciles_completed_creation_before_filtering_catalog(self):
        self.lab.data['create_intents'] = [{'idempotency_key': 'request-new'}]
        self.lab.operations = [{'id': 'op-new', 'idempotency_key': 'request-new', 'action': 'create',
                                'state': 'succeeded', 'sandbox_id': 'sbx-new', 'created_at': '2026-10-25'}]
        self.lab.catalog.append({'id': 'sbx-new', 'observed': 'running'})
        result = self.app.snapshot()
        self.assertEqual(self.lab.calls, [('catalog',)])
        self.assertEqual([s['id'] for s in result['sandboxes']], ['sbx-owned', 'sbx-new'])
        self.assertEqual(result['operations'][0]['id'], 'op-new')
        self.assertEqual(self.lab.saved[-1]['create_intents'][0]['operation_state'], 'succeeded')

    def test_other_user_completed_creation_does_not_reserve_forever(self):
        self.lab.data['create_intents'] = [{'idempotency_key': 'other-a'}, {'idempotency_key': 'other-b'}]
        self.app.reconcile(self.lab, [dict(idempotency_key=key, action='create', state='succeeded', sandbox_id='sbx-' + key)
                                      for key in ('other-a', 'other-b')])
        self.lab.catalog = []
        self.app.capacity(self.lab, [], new_disk=False)
        self.assertEqual(self.lab.data['create_intents'][0]['operation_state'], 'succeeded')

    def test_other_user_unknown_start_reserves_capacity(self):
        self.lab.data['start_intents'] = [{'idempotency_key': 'other-start'}]
        self.assert_api('reconciliation_required', self.app.capacity, self.lab, [], False)
        self.budget.assert_not_called()

    def test_start_journal_is_durable_before_request_and_released_by_verified_result(self):
        self.lab.catalog[0]['observed'] = 'stopped'
        original = self.lab.cli
        def cli(*args):
            if args[0] == 'start':
                self.assertEqual(self.lab.saved[-1]['start_intents'][0]['idempotency_key'], 'web-request-123')
            return original(*args)
        self.lab.cli = cli
        self.app.action('sbx-owned', 'start', {'request_id': 'request-123'})
        self.app.reconcile(self.lab, [dict(action='start', state='succeeded', sandbox_id='sbx-owned', idempotency_key='web-request-123')])
        self.assertEqual(self.lab.data['start_intents'][0]['operation_state'], 'succeeded')

    def test_foreign_vm_cannot_be_mutated_or_executed(self):
        self.assert_api('foreign_resource', self.app.action, 'sbx-foreign', 'stop', {'request_id': 'request-123'})
        self.assert_api('foreign_resource', self.app.execute, 'sbx-foreign', {'command': 'uname'})
        self.assert_api('foreign_resource', self.app.mounts, 'sbx-foreign')
        self.assertEqual(self.lab.calls, [])

    def test_egress_choice_and_profile_isolation(self):
        body = self.body()
        del body['egress']
        self.assert_api('egress_choice_required', self.app.create, body)
        self.assert_api('egress_choice_required', self.app.create, dict(body, egress={'mode': 'host'}))
        original = self.lab.cli
        sentinel = 'https://user:synthetic@proxy.example:443'

        def cli(*args, **kwargs):
            if args[0] == 'egress':
                self.assertEqual(args, ('egress', 'profile', '--stdin'))
                self.assertEqual(kwargs['stdin'], sentinel)
                return {'id': 'egp-example'}
            return original(*args)
        self.lab.cli = cli
        self.assert_api('invalid_proxy', self.app.egress_profile, {'url': sentinel + '/subscription'})
        profile = self.app.egress_profile({'url': sentinel})
        self.app.create(dict(body, egress={'mode': 'relay', 'node_id': 'relay', 'profile_id': profile['id']}))
        self.assertNotIn('synthetic', repr((self.lab.saved, self.lab.calls)))
        args = next(a for a in self.lab.calls if a[0] == 'create')
        self.assertEqual(args[args.index('--egress-profile') + 1], 'egp-example')

    def test_create_fixes_cpu_memory_disk_and_persists_intent_first(self):
        result = self.app.create(self.body())
        args = next(args for args in self.lab.calls if args[0] == 'create')
        self.assertEqual(args[args.index('--cpu') + 1], '2')
        self.assertEqual(args[args.index('--memory') + 1], '2048')
        self.assertEqual(args[args.index('--disk') + 1], '1')
        self.assertEqual(args[args.index('--runtime') + 1], 'mac-vz')
        self.assertEqual(self.lab.saved[0]['create_intents'][0]['idempotency_key'], 'web-request-123')
        self.assertIn(result['sandbox_id'], self.lab.saved[-1]['sandboxes'])
        self.budget.assert_called_once_with(self.state, reserve_bytes=6 * console.GIB)

    def test_resource_override_is_rejected(self):
        self.assert_api('invalid_request', self.app.create, {**self.body(), 'cpu': 64})
        self.assertFalse(any(call[0] == 'create' for call in self.lab.calls))

    def test_create_refuses_unverified_isolation(self):
        self.lab.nodes[0]['capabilities'][0]['network_isolation'] = False
        self.assert_api('node_unavailable', self.app.create, self.body())
        self.assertFalse(any(call[0] == 'create' for call in self.lab.calls))

    def test_create_refuses_foreign_node(self):
        self.lab.nodes[0]['id'] = 'node-foreign'
        self.assert_api('foreign_node', self.app.create, {**self.body(), 'node_id': 'node-foreign'})

    def test_lost_create_response_preserves_intent_and_never_resubmits(self):
        self.lab.create_error = RuntimeError('response lost')
        with self.assertRaisesRegex(RuntimeError, 'response lost'):
            self.app.create(self.body())
        self.assertEqual(len(json.loads((self.state / 'lab.json').read_text())['create_intents']), 1)
        self.assert_api('result_unknown', self.app.create, self.body())
        self.assertEqual(sum(call[0] == 'create' for call in self.lab.calls), 1)

    def test_lost_create_response_reconciles_with_control_operation(self):
        self.lab.data['create_intents'] = [{'name': 'created', 'node': 'node-one', 'idempotency_key': 'web-request-123'}]
        operation = {'id': 'op-new', 'action': 'create', 'sandbox_id': 'sbx-new', 'state': 'running', 'idempotency_key': 'web-request-123'}
        self.lab.operations = [operation]
        self.assertEqual(self.app.create(self.body()), operation)
        self.assertIn('sbx-new', self.lab.data['sandboxes'])
        self.assertFalse(any(call[0] == 'create' for call in self.lab.calls))

    def test_same_idempotency_key_cannot_change_create_arguments(self):
        self.lab.data['create_intents'] = [{'name': 'different', 'node': 'node-one', 'idempotency_key': 'web-request-123'}]
        self.lab.operations = [{'id': 'op-new', 'action': 'create', 'sandbox_id': 'sbx-new', 'state': 'running', 'idempotency_key': 'web-request-123'}]
        self.assert_api('idempotency_conflict', self.app.create, self.body())

    def test_two_live_vms_block_new_allocation(self):
        self.lab.catalog.append({'id': 'sbx-another', 'name': 'another', 'observed': 'running'})
        self.assert_api('vm_limit', self.app.create, self.body())
        self.assertFalse(any(call[0] == 'create' for call in self.lab.calls))

    def test_unknown_create_intent_consumes_capacity(self):
        self.lab.data['create_intents'] = [{'name': 'unknown', 'idempotency_key': 'unresolved-request'}]
        self.assert_api('reconciliation_required', self.app.create, self.body())

    def test_unknown_pending_start_consumes_capacity(self):
        self.lab.operations = [{'sandbox_id': 'sbx-stopped', 'action': 'start', 'state': 'unknown'}]
        self.assert_api('reconciliation_required', self.app.create, self.body())

    def runtime_home(self, entries, records=None):
        home = self.state / 'node-a' / 'lima'
        home.mkdir(exist_ok=True)
        for name, ident in (records or {}).items():
            path = home.parent / 'instances' / ident
            path.mkdir(parents=True, exist_ok=True)
            (path / 'record.json').write_text(json.dumps({'Name': name, 'Sandbox': {'id': ident}}))
        runner = patch.object(console.subprocess, 'run', return_value=SimpleNamespace(
            returncode=0, stdout='\n'.join(json.dumps(entry) for entry in entries)))
        runner.start()
        self.addCleanup(runner.stop)
        return home

    def test_runtime_catalog_and_pending_start_count_same_instance_once(self):
        self.lab.catalog[0]['observed'] = 'stopped'
        self.lab.operations = [{'sandbox_id': 'sbx-owned', 'action': 'start', 'state': 'running', 'idempotency_key': 'key-one'}]
        self.runtime_home([{'name': 'runtime-one', 'status': 'Running'}], {'runtime-one': 'sbx-owned'})
        inventory = self.app.inventory(self.lab, self.lab.operations)
        self.assertEqual(inventory['allocated'], 1)
        self.assertEqual(inventory['pending'], 1)
        self.assertEqual(inventory['actual_running'], 1)
        self.app.capacity(self.lab, self.lab.operations, False)
        self.budget.assert_called_once()

    def test_retired_lab_vms_are_readonly_capacity_and_stopped_vms_do_not_count(self):
        self.runtime_home([{'name': 'old-running', 'status': 'Running'}, {'name': 'old-stopped', 'status': 'Stopped'}],
                          {'old-running': 'sbx-legacy'})
        inventory = self.app.inventory(self.lab, [])
        self.assertEqual(inventory['allocated'], 2)
        self.assertEqual(inventory['untracked_running'], 1)
        self.assertEqual(inventory['sources'][0]['stopped'], 1)
        self.assertFalse(inventory['sources'][0]['instances'][0]['managed'])
        self.assertNotIn(str(self.state), json.dumps(inventory))
        self.assert_api('foreign_resource', self.app.owned, self.lab, 'sbx-legacy')

    def test_inventory_error_is_reported_without_conflating_unknown_and_running(self):
        home = self.runtime_home([{'name': 'broken', 'status': 'Broken'}])
        inventory = self.app.inventory(self.lab, [])
        self.assertEqual(inventory['status'], 'unknown')
        self.assertEqual(inventory['actual_running'], 0)
        self.assertEqual(inventory['untracked_running'], 0)
        self.assertEqual(inventory['allocated'], 2)
        record = home.parent / 'instances' / 'sbx-corrupt' / 'record.json'
        record.parent.mkdir(parents=True)
        record.write_text('[]')
        self.assertEqual(self.app.inventory(self.lab, [])['status'], 'unknown')

    def test_registered_nested_roots_do_not_double_count_one_lima_home(self):
        self.lab.catalog = []
        home = self.runtime_home([{'name': 'old', 'status': 'Running'}])
        (self.root / '.sbx').mkdir()
        (self.root / '.sbx/resource-roots.json').write_text(json.dumps([str(self.state), str(home.parent)]))
        inventory = self.app.inventory(self.lab, [])
        self.assertEqual(inventory['allocated'], 1)
        self.assertEqual(len(inventory['sources']), 1)

    def test_reconciled_journal_reservation_deduplicates_operation_and_catalog(self):
        self.lab.data['start_intents'] = [{'sandbox_id': 'sbx-owned', 'idempotency_key': 'other-start', 'operation_state': 'running'}]
        self.assertEqual(self.app.inventory(self.lab, [])['allocated'], 1)

    def test_unlimited_does_not_bypass_unknown_intents_inventory_or_disk_guard(self):
        (self.state / 'console-limits.json').write_text('{"max_vms":null}')
        self.lab.catalog.append({'id': 'sbx-other', 'observed': 'running'})
        self.app.capacity(self.lab, [], False)
        self.budget.assert_called_once()
        self.lab.data['create_intents'] = [{'idempotency_key': 'lost-request'}]
        self.assert_api('reconciliation_required', self.app.capacity, self.lab, [], False)
        self.lab.data['create_intents'] = []
        self.budget.side_effect = RuntimeError('disk full')
        self.assert_api('disk_budget', self.app.capacity, self.lab, [], False)
        self.runtime_home([{'name': 'incomplete', 'status': 'Broken'}])
        self.assert_api('inventory_unknown', self.app.capacity, self.lab, [], False)

    def test_invalid_saved_quota_fails_closed(self):
        (self.state / 'console-limits.json').write_text('{"max_vms":false}')
        self.assert_api('limits_invalid', self.app.capacity, self.lab, [], False)

    def test_host_inventory_failure_blocks_allocation(self):
        (self.state / 'node-a' / 'lima').mkdir()
        with patch.object(console.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout='')):
            self.assert_api('inventory_unknown', self.app.create, self.body())

    def test_disk_budget_failure_blocks_allocation(self):
        self.budget.side_effect = RuntimeError('less than 20 GiB free')
        self.assert_api('disk_budget', self.app.create, self.body())
        self.assertFalse(any(call[0] == 'create' for call in self.lab.calls))

    def test_disk_error_names_action_and_does_not_leave_intent(self):
        self.budget.side_effect = RuntimeError('当前可用 24.25 GiB；本次预留 6.00 GiB')
        with self.assertRaises(console.APIError) as caught:
            self.app.create(self.body())
        self.assertIn('创建实例失败：当前可用', caught.exception.message)
        self.assertFalse(self.lab.data.get('create_intents'))
        self.lab.catalog[0]['observed'] = 'stopped'
        with self.assertRaises(console.APIError) as caught:
            self.app.action('sbx-owned', 'start', {'request_id': 'request-123'})
        self.assertIn('启动实例失败：当前可用', caught.exception.message)
        self.assertFalse(self.lab.data.get('start_intents'))
        self.assertFalse(any(call[0] in ('start', 'create') for call in self.lab.calls))

    def test_unknown_lifecycle_operation_blocks_another_mutation(self):
        self.lab.operations = [{'sandbox_id': 'sbx-owned', 'action': 'start', 'state': 'unknown'}]
        self.assert_api('operation_pending', self.app.action, 'sbx-owned', 'stop', {'request_id': 'request-123'})
        self.assertFalse(any(call[0] == 'stop' for call in self.lab.calls))

    def test_start_checks_capacity_before_cli(self):
        self.lab.catalog[0]['observed'] = 'stopped'
        result = self.app.action('sbx-owned', 'start', {'request_id': 'request-123'})
        self.assertEqual(result['state'], 'pending')
        self.budget.assert_called_once_with(self.state, reserve_bytes=console.GIB)
        self.assertIn(('start', 'sbx-owned', '--no-wait', '--idempotency-key', 'web-request-123'), self.lab.calls)

    def test_stop_uses_normal_shutdown_without_force(self):
        self.app.action('sbx-owned', 'stop', {'request_id': 'request-123'})
        self.assertIn(('stop', 'sbx-owned', '--no-wait', '--idempotency-key', 'web-request-123'), self.lab.calls)
        self.budget.assert_not_called()

    def test_already_running_vm_cannot_be_started_again(self):
        self.assert_api('invalid_state', self.app.action, 'sbx-owned', 'start', {'request_id': 'request-123'})
        self.assertFalse(any(call[0] == 'start' for call in self.lab.calls))

    def test_third_exec_is_rejected_before_starting_process(self):
        self.app.exec_slots.acquire()
        self.app.exec_slots.acquire()
        try:
            with patch.object(console.subprocess, 'run') as run:
                self.assert_api('exec_busy', self.app.execute, 'sbx-owned', {'command': 'uname'})
            run.assert_not_called()
        finally:
            self.app.exec_slots.release()
            self.app.exec_slots.release()

    def test_exec_display_output_is_bounded_and_marked_truncated(self):
        output = {'state': 'completed', 'exit_code': 0,
                  'stdout': base64.b64encode(b'x' * 70000).decode(), 'stderr': ''}
        with patch.object(console.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=json.dumps(output))):
            result = self.app.execute('sbx-owned', {'command': 'emit-output'})
        self.assertEqual(len(result['stdout']), 65536)
        self.assertTrue(result['truncated'])

    def test_exec_timeout_is_unknown_and_not_retried(self):
        with patch.object(console.subprocess, 'run', side_effect=subprocess.TimeoutExpired('hbx', 75)) as run:
            result = self.app.execute('sbx-owned', {'command': 'echo side-effect'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(result['exit_code'], -1)
        run.assert_called_once()

    def test_exec_nonzero_result_is_preserved_and_output_decoded(self):
        output = {'state': 'completed', 'exit_code': 7, 'stdout': base64.b64encode(b'out').decode(), 'stderr': base64.b64encode(b'failed').decode()}
        with patch.object(console.subprocess, 'run', return_value=SimpleNamespace(returncode=7, stdout=json.dumps(output))) as run:
            result = self.app.execute('sbx-owned', {'command': 'printf out; exit 7'})
        self.assertEqual(result['exit_code'], 7)
        self.assertEqual(result['stdout'], 'out')
        self.assertEqual(result['stderr'], 'failed')
        args = run.call_args.args[0]
        self.assertEqual(args[0], str(console.ROOT / 'bin/hbx'))
        self.assertEqual(args[-3:], ['sh', '-lc', 'printf out; exit 7'])
        self.assertNotIn('shell', run.call_args.kwargs)
        run.assert_called_once()

    def test_exec_lost_response_is_unknown_and_not_retried(self):
        with patch.object(console.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout='')) as run:
            result = self.app.execute('sbx-owned', {'command': 'write-something'})
        self.assertEqual(result['state'], 'unknown')
        run.assert_called_once()

    def test_exec_requires_ready_vm(self):
        self.lab.catalog[0]['readiness'] = 'not_ready'
        with patch.object(console.subprocess, 'run') as run:
            self.assert_api('not_ready', self.app.execute, 'sbx-owned', {'command': 'uname'})
        run.assert_not_called()

    def test_mounts_reports_required_unmounted_dataset(self):
        self.lab.catalog[0]['mounts'] = [{'target': '/data/demo', 'dataset': 'demo', 'required': True}]
        self.app.guest_exec = Mock(return_value={'state': 'completed', 'exit_code': 0, 'stdout': json.dumps({'boot_id': None, 'mounts': [
            {'target': '/workspace', 'filesystem': 'ext4', 'source': '/dev/vdb', 'options': 'rw', 'accessible': True}]})})
        result = self.app.mounts('sbx-owned')
        row = next(row for row in result['mounts'] if row['target'] == '/data/demo')
        self.assertFalse(row['mounted'])
        self.assertTrue(row['required'])
        self.assertEqual(row['dataset'], 'demo')

    def test_mounts_unknown_never_claims_success(self):
        self.app.guest_exec = Mock(return_value={'state': 'unknown', 'exit_code': -1, 'error': 'transport lost'})
        result = self.app.mounts('sbx-owned')
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(result['mounts'], [])


class NewHTTPTest(HTTPFixture):
    def setUp(self):
        super().setUp()
        self.app.files = Mock(return_value={'path': '/workspace', 'entries': []})
        self.app.terminal = Mock(return_value={'session_id': 'term-' + 'a' * 32, 'cursor': 0})
        self.app.terminals.poll = Mock(return_value={'events': [], 'cursor': 0, 'closed': False})
        self.app.terminals.input = Mock(return_value={'accepted': True})

    def test_terminal_and_files_require_authentication(self):
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/terminal', {})[0], 401)
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/files', {'path': '/workspace'})[0], 401)
        self.assertEqual(self.request(path='/api/terminals/term-' + 'a' * 32 + '/events?cursor=0')[0], 401)
        self.app.terminal.assert_not_called()
        self.app.files.assert_not_called()

    def test_terminal_and_files_dispatch_and_validate_cursor(self):
        self.login()
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/terminal', {'cols': 100, 'rows': 30})[0], 201)
        self.app.terminal.assert_called_once_with('sbx-owned', {'cols': 100, 'rows': 30})
        self.assertEqual(self.request('POST', '/api/sandboxes/sbx-owned/files', {'path': '/workspace'})[0], 200)
        route = '/api/terminals/term-' + 'a' * 32
        self.assertEqual(self.request(path=route + '/events?cursor=0')[0], 200)
        for query in ('', '?cursor=-1', '?cursor=x', '?cursor=0&cursor=1', '?cursor=0&token=x'):
            self.assertEqual(self.request(path=route + '/events' + query)[0], 400)
        self.assertEqual(self.request('POST', route + '/input', {'data': 'YWJj'}, {'X-CSRF-Token': ''})[0], 403)
        self.app.terminals.input.assert_not_called()
        self.assertEqual(self.request('POST', route + '/input', {'data': 'YWJj'})[0], 200)


class FileServiceTest(ServiceFixture):
    def test_host_paths_and_traversal_are_rejected_before_execution(self):
        self.app.guest_exec = Mock()
        for path in ('/etc/passwd', '/workspace/../etc/passwd', '/workspace-other', '/data/../root', '/workspace/\x00'):
            self.assert_api('path_denied', self.app.files, 'sbx-owned', {'path': path})
        self.app.guest_exec.assert_not_called()

    def test_guest_file_arguments_are_structured_and_not_host_shell(self):
        self.app.guest_exec = Mock(return_value={'state': 'completed', 'exit_code': 0, 'stdout': '{"path":"/workspace","entries":[]}'})
        path = '/workspace/$(touch escaped)'
        self.app.files('sbx-owned', {'path': path})
        args = self.app.guest_exec.call_args.args[1]
        self.assertEqual(args[-2:], [path, 'list'])
        self.assertEqual(args[:2], ['python3', '-c'])

    def test_incomplete_file_output_is_not_parsed_as_success(self):
        self.app.guest_exec = Mock(return_value={'state': 'completed', 'exit_code': 0, 'stdout': '{', 'truncated': True})
        self.assert_api('files_unavailable', self.app.files, 'sbx-owned', {'path': '/workspace'})

    def test_changed_boot_invalidates_terminal(self):
        original = {**self.lab.catalog[0], 'boot_id': 'old'}
        self.lab.catalog[0]['boot_id'] = 'new'
        self.assert_api('terminal_invalidated', self.app.validate_terminal, original)

    def test_mounts_require_workspace_and_actual_guest_boot(self):
        self.lab.catalog[0]['boot_id'] = 'boot-one'
        self.app.guest_exec = Mock(return_value={'state': 'completed', 'exit_code': 0,
                                               'stdout': json.dumps({'boot_id': 'boot-one', 'mounts': []})})
        result = self.app.mounts('sbx-owned')
        self.assertFalse(result['healthy'])
        self.assertFalse(result['mounts'][0]['mounted'])
        self.app.guest_exec.return_value['stdout'] = json.dumps({'boot_id': 'boot-two', 'mounts': []})
        self.assertEqual(self.app.mounts('sbx-owned')['state'], 'unknown')

    def test_mounts_recheck_generation_after_probe(self):
        self.lab.catalog[0].update(boot_id='boot-one', generation=1)
        def probe(*_):
            self.lab.catalog[0]['generation'] = 2
            return {'state': 'completed', 'exit_code': 0, 'stdout': json.dumps({'boot_id': 'boot-one', 'mounts': []})}
        self.app.guest_exec = probe
        result = self.app.mounts('sbx-owned')
        self.assertEqual(result['state'], 'unknown')
        self.assertFalse(result['healthy'])


class GuestFilesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        (self.root / 'data').mkdir()

    def run_guest(self, path, action='list'):
        # Test the exact guest program against isolated test roots, never host user data.
        script = console.FILES_SCRIPT.replace("roots=('/workspace','/data')", 'roots=' + repr((str(self.workspace), str(self.root / 'data'))))
        result = subprocess.run(['python3', '-c', script, str(path), action], capture_output=True, text=True, check=True)
        self.assertLess(len(result.stdout), 65536)
        return json.loads(result.stdout)

    def test_list_read_binary_and_special_files(self):
        import os
        (self.workspace / 'hello.txt').write_text('hello 世界')
        (self.workspace / 'binary').write_bytes(b'a\x00b')
        os.mkfifo(self.workspace / 'fifo')
        result = self.run_guest(self.workspace)
        self.assertEqual({x['name']: x['type'] for x in result['entries']}, {'hello.txt': 'file', 'binary': 'file', 'fifo': 'special'})
        self.assertEqual(self.run_guest(self.workspace / 'hello.txt', 'read')['text'], 'hello 世界')
        self.assertTrue(self.run_guest(self.workspace / 'binary', 'read')['binary'])
        self.assertIn('error', self.run_guest(self.workspace / 'fifo', 'read'))

    def test_symlink_and_parent_traversal_do_not_escape(self):
        (self.root / 'outside').write_text('not allowed')
        (self.workspace / 'link').symlink_to(self.root / 'outside')
        (self.workspace / 'inside').write_text('inside')
        (self.workspace / 'internal-link').symlink_to(self.workspace / 'inside')
        for path in (self.workspace / 'link', self.workspace / 'internal-link', self.workspace / '..' / 'outside'):
            self.assertIn('error', self.run_guest(path, 'read'))

    def test_huge_directory_and_text_are_bounded(self):
        for i in range(210):
            (self.workspace / (str(i) + '文' * 60)).write_text('')
        result = self.run_guest(self.workspace)
        self.assertTrue(result['truncated'])
        (self.workspace / 'large').write_text('\x01' * 20000)
        result = self.run_guest(self.workspace / 'large', 'read')
        self.assertTrue(result['truncated'])
        self.assertEqual(len(result['text']), 8192)


class TerminalTest(unittest.TestCase):
    def setUp(self):
        from console_terminal import Terminals
        self.expired = False
        self.validate = Mock()
        self.manager = Terminals(self.validate, lambda: self.expired)
        self.addCleanup(self.manager.shutdown)
        self.sandbox = {'id': 'sbx-test', 'generation': 1}
        self.script = '''import sys,json
print(json.dumps({'type':'ready'}),flush=True)
for line in sys.stdin:
 m=json.loads(line)
 if m['type']=='input': print(json.dumps({'type':'output','data':m['data']}),flush=True)
 if m['type']=='resize': print(json.dumps({'type':'exit','state':'completed','exit_code':0}),flush=True); break
'''

    def create(self):
        import sys
        return self.manager.create(self.sandbox, [sys.executable, '-u', '-c', self.script])['session_id']

    def wait_type(self, ident, kind):
        import time
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            result = self.manager.poll(ident, 0)
            if any(e['type'] == kind for e in result['events']):
                return result
            time.sleep(.01)
        self.fail('terminal event did not arrive')

    def test_real_subprocess_stream_resize_and_completed_exit(self):
        ident = self.create()
        self.wait_type(ident, 'ready')
        self.manager.input(ident, {'data': base64.b64encode(b'hello\x03').decode()})
        result = self.wait_type(ident, 'output')
        self.assertEqual(base64.b64decode(result['events'][-1]['data']), b'hello\x03')
        self.manager.resize(ident, {'cols': 120, 'rows': 40})
        result = self.wait_type(ident, 'exit')
        self.assertEqual(result['events'][-1]['state'], 'completed')
        self.assertTrue(result['closed'])
        self.assertEqual(self.manager.poll(ident, result['cursor'])['events'], [])

    def sweep_at(self, now):
        # Run the real expiry sweep once with a controlled clock, after stopping
        # its background loop; the CLI fixture remains a real subprocess.
        self.manager.stopping.set()
        self.manager.thread.join(timeout=3)
        self.assertFalse(self.manager.thread.is_alive())
        with patch.object(self.manager.stopping, 'wait', side_effect=[False, True]), \
                patch('console_terminal.time.monotonic', return_value=now):
            self.manager.sweep()

    def test_active_terminal_survives_former_absolute_five_minute_limit(self):
        import time
        ident = self.create()
        self.wait_type(ident, 'ready')
        session = self.manager.sessions[ident]
        now = time.monotonic()
        session.created = now - 900
        session.touched = session.last_activity = now
        original_pid = session.process.pid
        self.sweep_at(now)
        self.assertFalse(session.closed)
        self.assertIsNone(session.process.poll())
        self.assertEqual(session.process.pid, original_pid)

    def test_browser_polling_does_not_keep_silent_terminal_alive(self):
        import time
        ident = self.create()
        self.wait_type(ident, 'ready')
        session = self.manager.sessions[ident]
        now = time.monotonic()
        session.created = now - 1
        session.last_activity = now - 300
        self.manager.poll(ident, 0)
        self.sweep_at(now)
        self.assertTrue(session.closed)
        self.assertIsNotNone(session.process.poll())
        self.assertIn('闲置', session.poll(0)['events'][-1]['error'])

    def test_only_terminal_bytes_refresh_idle_activity(self):
        self.script = "import sys,json\nprint(json.dumps({'type':'ready'}),flush=True)\nfor line in sys.stdin: json.loads(line)\n"
        ident = self.create()
        self.wait_type(ident, 'ready')
        session = self.manager.sessions[ident]
        session.last_activity = 1
        with patch('console_terminal.time.monotonic', return_value=100):
            self.manager.poll(ident, 0)
            self.manager.resize(ident, {'cols': 120, 'rows': 40})
            session.append({'type': 'ready'})
            session.append({'type': 'output', 'data': ''})
            self.assertEqual(session.last_activity, 1)
            self.manager.input(ident, {'data': 'eA=='})
            self.assertEqual(session.last_activity, 100)
            session.last_activity = 1
            session.append({'type': 'output', 'data': 'eA=='})
            self.assertEqual(session.last_activity, 100)

    def test_abandoned_browser_still_closes_active_terminal(self):
        import time
        ident = self.create()
        self.wait_type(ident, 'ready')
        session = self.manager.sessions[ident]
        now = time.monotonic()
        session.touched = now - 46
        session.last_activity = now
        self.sweep_at(now)
        self.assertTrue(session.closed)
        self.assertIsNotNone(session.process.poll())

    def test_old_node_shows_upgrade_action_without_exposing_arbitrary_errors(self):
        for error, expected in [
            ('terminal node does not support authorization renewal; upgrade the node agent and reconnect',
             '节点尚不支持终端授权续签，请升级节点后重新连接。'),
            ('private backend error detail', '连接已断开，前台程序结果未知；不会自动重跑。'),
        ]:
            with self.subTest(error=error):
                event = {'type': 'exit', 'state': 'unknown', 'exit_code': -1, 'error': error}
                self.script = 'import json\nprint(json.dumps(' + repr(event) + '),flush=True)\n'
                ident = self.create()
                result = self.wait_type(ident, 'exit')
                self.assertEqual(result['events'][-1]['error'], expected)

    def test_session_limit_close_reaps_and_frees_capacity(self):
        from console_terminal import TerminalError
        one, two = self.create(), self.create()
        with self.assertRaises(TerminalError) as caught:
            self.create()
        self.assertEqual(caught.exception.code, 'terminal_limit')
        self.manager.close(one)
        self.assertIsNotNone(self.manager.sessions[one].process.poll())
        self.create()

    def test_slow_successful_terminal_validation_starts_fresh_check_window(self):
        ident = self.create()
        self.wait_type(ident, 'ready')
        session = self.manager.sessions[ident]
        session.last_check = 97
        with patch('console_terminal.time.monotonic', return_value=100) as clock:
            self.validate.side_effect = lambda sandbox: setattr(clock, 'return_value', 103)
            self.manager.get(ident)
            self.manager.get(ident)
        self.validate.assert_called_once_with(self.sandbox)
        self.assertEqual(session.last_check, 103)

    def test_concurrent_terminal_checks_share_one_validation(self):
        import time
        ident = self.create()
        self.wait_type(ident, 'ready')
        self.manager.sessions[ident].last_check = 0
        entered, release, second_started = threading.Event(), threading.Event(), threading.Event()
        errors = []
        def validate(sandbox):
            entered.set()
            if not release.wait(2):
                raise RuntimeError('test release timed out')
        self.validate.side_effect = validate
        def check(started=None):
            if started:
                started.set()
            try:
                self.manager.get(ident)
            except Exception as error:
                errors.append(error)
        first = threading.Thread(target=check)
        second = threading.Thread(target=check, args=(second_started,))
        first.start()
        self.assertTrue(entered.wait(1))
        second.start()
        self.assertTrue(second_started.wait(1))
        # Both requests have entered get while the first validation is in flight.
        time.sleep(.05)
        release.set()
        first.join(2)
        second.join(2)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(errors, [])
        self.validate.assert_called_once_with(self.sandbox)

    def test_invalid_input_resize_expiry_and_generation_close(self):
        from console_terminal import TerminalError
        ident = self.create()
        for data in ('!', 'YQ==' * 600, None):
            with self.assertRaises(TerminalError):
                self.manager.input(ident, {'data': data})
        with self.assertRaises(TerminalError):
            self.manager.resize(ident, {'cols': True, 'rows': 30})
        self.manager.sessions[ident].last_check -= 3
        self.validate.side_effect = RuntimeError('revoked')
        with self.assertRaises(TerminalError) as caught:
            self.manager.poll(ident, 0)
        self.assertEqual(caught.exception.code, 'terminal_invalidated')
        self.assertTrue(self.manager.sessions[ident].closed)
        self.expired = True
        with self.assertRaises(TerminalError):
            self.create()

    def test_output_overflow_closes_instead_of_silently_losing_bytes(self):
        from console_terminal import TerminalError
        ident = self.create()
        session = self.manager.sessions[ident]
        session.MAX_BUFFER = 100
        session.append({'type': 'output', 'data': 'YQ==' * 100})
        with self.assertRaises(TerminalError) as caught:
            self.manager.poll(ident, 0)
        self.assertEqual(caught.exception.code, 'terminal_output_lost')
        self.assertTrue(session.closed)

    def test_closed_session_retention_is_bounded_and_not_extended_by_poll(self):
        for _ in range(10):
            ident = self.create()
            self.manager.close(ident)
        self.assertLessEqual(len(self.manager.sessions), 8)
        session = self.manager.sessions[ident]
        ended = session.ended_at
        self.manager.poll(ident, 0)
        self.assertEqual(session.ended_at, ended)

    def test_shutdown_reaps_running_cli(self):
        ident = self.create()
        self.manager.shutdown()
        self.assertIsNotNone(self.manager.sessions[ident].process.poll())
        self.assertFalse(self.manager.thread.is_alive())


if __name__ == '__main__':
    unittest.main()
