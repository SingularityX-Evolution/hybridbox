"""Linux console allocation uses approved target-node recipes, never host files."""
import copy
import datetime
import json
from pathlib import Path

import console
from console_sso import UserConsole
from test_console import ServiceFixture


class LinuxConsoleTest(ServiceFixture):
    def setUp(self):
        super().setUp()
        app = object.__new__(UserConsole)
        app.__dict__.update(self.app.__dict__)
        self.app = app
        self.app.user = {'subject': 'alice', 'project': 'enterprise', 'role': 'operator'}
        self.node = {'id': 'node-linux', 'name': 'linux-host', 'project': 'enterprise',
                     'owner': 'alice', 'access_verified_at': '0001-01-01T00:00:00Z',
                     'last_seen': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     'capabilities': [{'runtime': 'linux-firecracker', 'arch': 'amd64',
                                       'available': True, 'network_isolation': True}]}
        self.lab.nodes = [self.node]
        self.recipe = {'id': 'debian-slim-amd64', 'arch': 'amd64',
                       'image': '/var/lib/hybridbox/images/debian-slim/rootfs.ext4', 'image_sha256': 'ab' * 32,
                       'kernel': '/var/lib/hybridbox/images/debian-slim/vmlinux', 'kernel_sha256': 'cd' * 32,
                       'helper_path': '/opt/hybridbox/current/sbx-guest-helper'}
        self.entry = {'project': 'enterprise', 'owner': 'alice',
                      'runtime': 'linux-firecracker', 'environment': self.recipe}
        self.approvals = self.state / 'node-environments.json'
        self.approve()
        self.lab.catalog[0].update(owner='alice', node_id='node-linux', runtime='linux-firecracker')

    def approve(self):
        console.save(self.approvals, {'node-linux': self.entry})

    def body(self):
        return {'egress': {'mode': 'offline'}, 'name': 'linux-work', 'node_id': 'node-linux', 'request_id': 'linux-request-123'}

    def assert_no_allocation(self):
        self.assertFalse([c for c in self.lab.calls if c[0] in ('create', 'start')])
        self.assertFalse(self.lab.data.get('create_intents'))
        self.assertFalse(self.lab.data.get('start_intents'))

    def test_create_uses_approved_linux_runtime_and_node_local_recipe_on_both_architectures(self):
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch):
                self.lab.calls.clear(); self.lab.data['create_intents'] = []
                self.node['capabilities'][0]['arch'] = arch
                self.recipe.update(arch=arch, id='debian-slim-' + arch)
                self.approve()
                result = self.app.create(self.body())
                command = next(c for c in self.lab.calls if c[0] == 'create')
                self.assertEqual(command[command.index('--runtime') + 1], 'linux-firecracker')
                path = Path(command[command.index('--environment') + 1])
                self.assertEqual(json.loads(path.read_text()), self.recipe)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(self.lab.saved[-1]['create_intents'][0]['node'], 'node-linux')
                self.assertIn(result['sandbox_id'], self.lab.data['sandboxes'])
        self.budget.assert_not_called()

    def test_snapshot_exposes_safe_creation_choice_without_private_paths(self):
        node = self.app.snapshot()['nodes'][0]
        self.assertEqual(node.get('creation'), {'runtime': 'linux-firecracker', 'arch': 'amd64',
                                              'environment_id': 'debian-slim-amd64'})
        self.assertNotIn('/var/lib', json.dumps(node))
        self.assertFalse((self.state / 'remote-environments').exists())
        self.approvals.unlink()
        self.assertIsNone(self.app.snapshot()['nodes'][0].get('creation'))

    def test_legacy_node_requires_matching_user_and_project_even_for_owner_role(self):
        self.app.user['role'] = 'owner'
        for field, value in (('owner', 'bob'), ('project', 'other'), ('owner_kind', 'unknown')):
            original = copy.deepcopy(self.node)
            self.node[field] = value
            self.assert_api('foreign_node', self.app.create, self.body())
            self.assert_no_allocation()
            self.node.clear(); self.node.update(original)

    def test_approval_is_required_and_bound_to_node_owner_project_and_runtime(self):
        original = copy.deepcopy(self.entry)
        for field, value in (('owner', 'bob'), ('project', 'other'), ('runtime', 'mac-vz')):
            self.entry = {**original, field: value}; self.approve()
            self.assert_api('environment_unavailable', self.app.create, self.body())
            self.assert_no_allocation()
        console.save(self.approvals, {'node-other': original})
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.approvals.unlink()
        self.assert_api('environment_unavailable', self.app.create, self.body())

    def test_unsafe_or_incompatible_recipe_never_allocates(self):
        original = copy.deepcopy(self.recipe)
        for field, value in (('arch', 'arm64'), ('image_sha256', ''), ('kernel_sha256', ''),
                             ('image', 'relative.ext4'), ('kernel', ''),
                             ('helper_path', '/opt/../private/helper'), ('id', '../env'), ('id', 'ubuntu-2404-amd64')):
            self.entry['environment'] = {**original, field: value}; self.approve()
            self.assert_api('environment_unavailable', self.app.create, self.body())
            self.assert_no_allocation()

    def test_recipe_approval_must_be_private_regular_json_object(self):
        self.approvals.chmod(0o644)
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.approvals.unlink()
        target = self.state / 'other.json'; console.save(target, {'node-linux': self.entry})
        self.approvals.symlink_to(target)
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.approvals.unlink(); console.save(self.approvals, [])
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.assert_no_allocation()

    def test_offline_revoked_unsupported_or_ambiguous_runtime_never_allocates(self):
        original = copy.deepcopy(self.node)
        for change in ({'last_seen': '2000-01-01T00:00:00Z'}, {'revoked': True},
                       {'capabilities': [{**original['capabilities'][0], 'network_isolation': False}]},
                       {'capabilities': [{**original['capabilities'][0], 'arch': 'mips'}]},
                       {'capabilities': original['capabilities'] + [
                           {'runtime': 'mac-vz', 'arch': 'arm64', 'available': True, 'network_isolation': True}]}):
            self.node.clear(); self.node.update(copy.deepcopy(original)); self.node.update(change)
            self.assert_api('node_unavailable', self.app.create, self.body())
            self.assert_no_allocation()

    def test_linux_start_checks_ownership_and_runtime_without_gateway_disk_guard(self):
        self.lab.catalog[0]['observed'] = 'stopped'
        self.app.action('sbx-owned', 'start', {'request_id': 'start-linux-123'})
        self.assertTrue(any(c[0] == 'start' for c in self.lab.calls))
        self.assertEqual(self.lab.saved[-1]['start_intents'][0]['sandbox_id'], 'sbx-owned')
        self.budget.assert_not_called()

    def test_linux_quota_and_unknown_allocations_remain_enforced(self):
        self.lab.catalog.append({'id': 'sbx-second', 'name': 'second', 'observed': 'running'})
        self.assert_api('vm_limit', self.app.create, self.body())
        self.lab.catalog.pop()
        self.lab.operations = [{'sandbox_id': 'sbx-pending', 'node_id': 'node-linux',
                                'action': 'create', 'state': 'unknown'}]
        self.assert_api('reconciliation_required', self.app.create, self.body())
        self.assert_no_allocation()

    def test_project_node_cannot_use_legacy_approval_to_bypass_its_ready_and_lease_checks(self):
        self.node['owner_kind'] = 'project'
        self.assert_api('node_unavailable', self.app.create, self.body())
        self.assert_no_allocation()

    def test_state_keeps_managed_capabilities_but_requires_current_access_for_creation(self):
        for runtime, arch in [('linux-firecracker', 'amd64'), ('linux-firecracker', 'arm64'), ('mac-vz', 'arm64')]:
            with self.subTest(runtime=runtime, arch=arch):
                recipe = {**self.recipe, 'arch': arch, 'id': 'debian-slim-' + arch, 'image': 'https://images.example/rootfs.ext4',
                          'kernel': 'https://images.example/vmlinux', 'helper_path': ''}
                caps = [{'runtime': runtime, 'arch': arch, 'available': True, 'network_isolation': True}]
                if runtime == 'linux-firecracker':
                    caps.insert(0, {'runtime': 'mac-vz', 'arch': arch, 'available': False})
                self.node.update(owner_kind='project', owner='enterprise', capabilities=caps,
                                 status={'phase': 'ready', 'environments': [recipe]},
                                 access_verified_at=self.node['last_seen'], lease_epoch=2, access_lease_epoch=0)
                for epoch in (0, 1, 2):
                    self.node['access_lease_epoch'] = epoch
                    view = self.app.snapshot()['nodes'][0]
                    self.assertEqual(view['capabilities'], caps)
                    if epoch < 2:
                        self.assertIsNone(view['creation'])
                        self.assert_api('node_unavailable', self.app.create, self.body())
                        self.assert_no_allocation()
                    else:
                        self.assertEqual(view['creation'], {'runtime': runtime, 'arch': arch, 'environment_id': recipe['id']})
                self.node['access_verified_at'] = '0001-01-01T00:00:00Z'
                self.assertIsNone(self.app.snapshot()['nodes'][0]['creation'])

    def test_slim_default_and_optional_tools(self):
        old = {**self.recipe, 'id': 'ubuntu-2404-amd64', 'image': 'https://images.example/rootfs.ext4',
               'kernel': 'https://images.example/vmlinux'}
        old.pop('helper_path')
        slim = {**old, 'id': 'debian-slim-amd64', 'image': old['image'] + '.zst', 'kernel': old['kernel'] + '.zst'}
        self.node.update(owner_kind='project', owner='enterprise', access_lease_epoch=2,
                         access_verified_at=self.node['last_seen'], lease={'epoch': 2},
                         status={'phase': 'ready', 'environments': [old]})
        self.assertIsNone(self.app.snapshot()['nodes'][0]['creation'])
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.assert_no_allocation()
        self.node['status']['environments'] = [old, slim]
        (self.state / 'environment.json').unlink()
        view = self.app.snapshot()
        self.assertEqual(view['nodes'][0]['creation']['environment_id'], slim['id'])
        self.assertEqual(view['environment'], {'id': slim['id'], 'arch': 'amd64'})
        self.assert_api('invalid_request', self.app.create, {**self.body(), 'toolchains': 1})
        self.app.create({**self.body(), 'toolchains': True})
        command = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertIn('--toolchains', command)
        self.assertEqual(json.loads(Path(command[command.index('--environment') + 1]).read_text()), slim)
        self.assertTrue(self.lab.saved[-1]['create_intents'][0]['toolchains'])

    def test_toolchains_direct_control_payload(self):
        calls = []

        def request(method, path, payload, key):
            calls.append((method, path, payload, key))
            return 202, {'id': 'op-create', 'sandbox_id': 'box-test', 'state': 'pending'}

        self.app.control_request = request
        self.app.create({**self.body(), 'toolchains': True, 'security_tier': 's1'})
        self.assertEqual(calls[0][1], '/v1/sandboxes')
        self.assertIs(calls[0][2]['toolchains'], True)
        self.assert_api('idempotency_conflict', self.app.create, {**self.body(), 'security_tier': 's1'})

    def test_shared_linux_node_uses_advertised_https_kernel_and_image(self):
        recipe = {**self.recipe, 'image': 'https://images.example/rootfs.ext4',
                  'kernel': 'https://images.example/vmlinux'}
        recipe.pop('helper_path')
        self.node.update(owner_kind='project', owner='enterprise', access_lease_epoch=2,
                         access_verified_at=self.node['last_seen'], lease={'epoch': 2},
                         status={'phase': 'ready', 'environments': [recipe]})
        self.approvals.unlink()
        self.app.create(self.body())
        command = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertEqual(command[command.index('--runtime') + 1], 'linux-firecracker')
        self.assertEqual(json.loads(Path(command[command.index('--environment') + 1]).read_text()), recipe)

    def test_shared_linux_node_rejects_node_local_kernel_even_with_legacy_approval(self):
        recipe = {**self.recipe, 'image': 'https://images.example/rootfs.ext4'}
        recipe.pop('helper_path')
        self.node.update(owner_kind='project', access_lease_epoch=2,
                         access_verified_at=self.node['last_seen'], lease={'epoch': 2},
                         status={'phase': 'ready', 'environments': [recipe]})
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.assert_no_allocation()

    def test_custom_linux_sizing_forwards_exact_values_and_requires_node_support(self):
        body = {**self.body(), 'vcpu': 4, 'memory_mib': 3072}
        self.assert_api('resource_sizing_unavailable', self.app.create, body)
        self.assert_no_allocation()
        self.node['capabilities'][0]['resource_sizing'] = True
        self.assert_api('invalid_resources', self.app.create, {**body, 'vcpu': 3})
        self.assert_api('invalid_resources', self.app.create, {**body, 'memory_mib': True})
        self.assert_no_allocation()
        self.app.create(body)
        command = next(c for c in self.lab.calls if c[0] == 'create')
        self.assertEqual(command[command.index('--cpu') + 1], '4')
        self.assertEqual(command[command.index('--memory') + 1], '3072')
        self.assertEqual(command[command.index('--disk') + 1], '1')
