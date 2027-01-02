"""Remote-node console regressions. Fake control/CLI, temporary files, no VM."""
import copy
import datetime
import json
from pathlib import Path

import console
from console_sso import UserConsole
from test_console import ServiceFixture


class RemoteNodeConsoleTest(ServiceFixture):
    def setUp(self):
        super().setUp()
        self.local_app = self.app
        # Exercise the actual enterprise role/ownership wrappers without an IdP,
        # secrets, network listener or a real UserLab subprocess.
        self.app = object.__new__(UserConsole)
        self.app.__dict__.update(self.local_app.__dict__)
        self.app.user = {'subject': 'admin', 'project': 'enterprise', 'role': 'owner'}
        self.lab.catalog[0].update(owner='admin', node_id='node-one')
        self.recipe = {'id': 'debian-slim-arm64', 'arch': 'arm64',
                       'image': 'https://sandbox.example/downloads/debian-slim-arm64.img',
                       'image_sha256': 'ab' * 32}
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.remote = {'id': 'node-remote', 'name': 'second-mac',
                       'project': 'enterprise', 'owner_kind': 'project',
                       'owner': 'another-admin', 'last_seen': now,
                       'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': True,
                                         'network_isolation': True}],
                       'status': {'phase': 'ready', 'environments': [self.recipe]},
                       'access_verified_at': now, 'access_lease_epoch': 2,
                       'lease': {'epoch': 2}}
        self.lab.nodes.append(self.remote)

    def body(self):
        return {'egress': {'mode': 'offline'}, 'name': 'remote-work', 'node_id': 'node-remote',
                'request_id': 'remote-request-123'}

    def calls(self, action):
        return [call for call in self.lab.calls if call[0] == action]

    def remote_vm(self, observed='stopped', owner='admin'):
        self.lab.catalog[0].update(node_id='node-remote', observed=observed, owner=owner)

    def assert_no_allocation(self):
        self.assertFalse(self.calls('create'))
        self.assertFalse(self.calls('start'))
        self.assertFalse(self.lab.data.get('create_intents'))
        self.assertFalse(self.lab.data.get('start_intents'))

    def test_remote_create_uses_node_source_recipe_and_never_gateway_disk_guard(self):
        self.budget.side_effect = AssertionError('gateway disk guard used for remote node')
        result = self.app.create(self.body())
        command = self.calls('create')[0]
        environment = Path(command[command.index('--environment') + 1])
        self.assertEqual(environment, self.state / 'remote-environments/node-remote.json')
        self.assertEqual(json.loads(environment.read_text()), self.recipe)
        self.assertEqual(environment.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(environment, self.state / 'environment.json')
        self.assertEqual(command[command.index('--node') + 1], 'node-remote')
        self.assertEqual(command[command.index('--cpu') + 1], '2')
        self.assertEqual(command[command.index('--memory') + 1], '2048')
        self.assertEqual(command[command.index('--disk') + 1], '1')
        self.assertEqual(self.lab.saved[0]['create_intents'][0]['node'], 'node-remote')
        self.assertIn(result['sandbox_id'], self.lab.data['sandboxes'])
        self.budget.assert_not_called()

    def test_existing_local_node_keeps_its_original_environment_and_disk_guard(self):
        self.app.create({**self.body(), 'node_id': 'node-one'})
        command = self.calls('create')[0]
        self.assertEqual(command[command.index('--environment') + 1], str(self.state / 'environment.json'))
        self.budget.assert_called_once_with(self.state, reserve_bytes=6 * console.GIB)

    def test_existing_local_start_retains_its_one_gib_allocation_guard(self):
        self.lab.catalog[0]['observed'] = 'stopped'
        self.app.action('sbx-owned', 'start', {'request_id': 'local-start-123'})
        self.budget.assert_called_once_with(self.state, reserve_bytes=console.GIB)
        self.assertEqual(len(self.calls('start')), 1)

    def test_remote_scope_requires_enterprise_identity_and_same_project_shared_node(self):
        self.assert_api('foreign_node', self.local_app.remote_target, self.lab, self.remote)
        for changes in ({'owner_kind': 'legacy_member'}, {'owner_kind': ''},
                        {'project': 'other-project'}):
            with self.subTest(changes=changes):
                node = {**self.remote, **changes}
                self.assert_api('foreign_node', self.app.remote_target, self.lab, node)
        self.assertTrue(self.app.remote_target(self.lab, self.remote))
        self.assertFalse(self.app.remote_target(self.lab, self.lab.nodes[0]))

    def test_operator_can_use_a_shared_node_but_viewer_cannot_allocate(self):
        self.app.user['role'] = 'viewer'
        self.assert_api('forbidden', self.app.create, self.body())
        self.assertEqual(self.lab.calls, [])
        self.app.user['role'] = 'operator'
        self.app.create(self.body())
        self.assertEqual(len(self.calls('create')), 1)

    def test_shared_instance_name_does_not_block_own_creation(self):
        self.app.user['role'] = 'operator'
        self.lab.catalog[0].update(name='research', owner='bob', observed='stopped',
                                   access={'view': True, 'use': True, 'manage': False})
        result = self.app.create({**self.body(), 'name': 'research'})
        self.assertEqual(result['sandbox_id'], 'sbx-new')
        self.assertEqual(len(self.calls('create')), 1)

    def test_own_instance_name_still_blocks_creation(self):
        self.app.user['role'] = 'operator'
        self.lab.catalog[0].update(name='research', owner='admin', observed='stopped',
                                   access={'view': True, 'use': True, 'manage': True})
        self.assert_api('name_exists', self.app.create, {**self.body(), 'name': 'research'})
        self.assert_no_allocation()

    def test_local_demo_duplicate_name_behavior_is_preserved(self):
        self.lab.catalog[0].update(name='research', observed='stopped')
        self.assert_api('name_exists', self.local_app.create,
                        {'egress': {'mode': 'offline'}, 'name': 'research', 'node_id': 'node-one', 'request_id': 'local-name-123'})
        self.assert_no_allocation()

    def test_create_rejects_unready_or_unverified_node_before_intent(self):
        original = copy.deepcopy(self.remote)
        for change in (
                {'status': {'phase': 'preparing', 'environments': [self.recipe]}},
                {'access_verified_at': ''}, {'access_lease_epoch': 0},
                {'lease': {'epoch': 3}}, {'revoked': True},
                {'last_seen': '2000-01-01T00:00:00Z'},
                {'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': True, 'network_isolation': False}]},
                {'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': False, 'network_isolation': True}]},
        ):
            with self.subTest(change=change):
                self.remote.clear(); self.remote.update(copy.deepcopy(original)); self.remote.update(change)
                self.assert_api('node_unavailable', self.app.create, self.body())
                self.assert_no_allocation()
        self.budget.assert_not_called()

    def test_source_recipe_requires_one_arm64_https_hashed_environment(self):
        for recipes in ([], [self.recipe, self.recipe], [{**self.recipe, 'id': 'ubuntu-24-04-arm64'}],
                        [{**self.recipe, 'arch': 'amd64'}],
                        [{**self.recipe, 'image': '/Users/owner/private/image.img'}],
                        [{**self.recipe, 'image': 'file:///private/image.img'}],
                        [{**self.recipe, 'image': 'http://images.example/debian-slim-arm64.img.zst'}],
                        [{**self.recipe, 'image': 'https://user:secret@images.example/debian-slim-arm64.img.zst'}],
                        [{**self.recipe, 'image_sha256': ''}],
                        [{**self.recipe, 'helper_path': '/private/host/helper'}]):
            with self.subTest(recipes=recipes):
                self.remote['status']['environments'] = recipes
                self.assert_api('environment_unavailable', self.app.create, self.body())
                self.assert_no_allocation()
        self.assertFalse((self.state / 'remote-environments').exists())
        self.budget.assert_not_called()

    def test_remote_recipe_directory_cannot_be_a_symlink(self):
        other = self.root / 'unrelated'; other.mkdir()
        (self.state / 'remote-environments').symlink_to(other, target_is_directory=True)
        self.assert_api('environment_unavailable', self.app.create, self.body())
        self.assertEqual(list(other.iterdir()), [])
        self.assert_no_allocation()

    def test_remote_create_lost_reply_preserves_intent_and_does_not_retry(self):
        self.lab.create_error = RuntimeError('lost remote reply')
        with self.assertRaisesRegex(RuntimeError, 'lost remote reply'):
            self.app.create(self.body())
        self.assertEqual(len(self.lab.saved[0]['create_intents']), 1)
        self.assert_api('result_unknown', self.app.create, self.body())
        self.assertEqual(len(self.calls('create')), 1)
        self.budget.assert_not_called()

    def test_remote_create_replay_returns_original_operation_without_allocating(self):
        self.lab.data['create_intents'] = [{'name': 'remote-work', 'node': 'node-remote',
                                          'actor': 'admin', 'idempotency_key': 'web-remote-request-123'}]
        original = {'id': 'op-original', 'sandbox_id': 'sbx-created', 'node_id': 'node-remote',
                    'action': 'create', 'state': 'succeeded', 'actor': 'admin', 'idempotency_key': 'web-remote-request-123'}
        self.lab.operations = [original]
        self.remote['last_seen'] = '2000-01-01T00:00:00Z'
        self.assertEqual(self.app.create(self.body()), original)
        self.assertFalse(self.calls('create'))
        self.assert_api('idempotency_conflict', self.app.create, {**self.body(), 'node_id': 'node-one'})
        self.budget.assert_not_called()

    def test_remote_start_checks_target_and_persists_before_cli_without_local_disk_guard(self):
        self.remote_vm(); self.budget.side_effect = AssertionError('local disk guard')
        original = self.lab.cli
        def cli(*args):
            if args[0] == 'start':
                self.assertEqual(self.lab.saved[-1]['start_intents'][0]['idempotency_key'],
                                 'web-remote-start-123')
            return original(*args)
        self.lab.cli = cli
        self.app.action('sbx-owned', 'start', {'request_id': 'remote-start-123'})
        self.assertEqual(len(self.calls('start')), 1)
        self.budget.assert_not_called()

    def test_review_foreign_actor_key(self):
        self.app.user['role'] = 'operator'
        self.lab.catalog[0].update(owner='bob', observed='stopped',
                                   access={'view': True, 'use': True, 'manage': True})
        self.lab.operations = [{'id': 'op-bob', 'actor': 'bob', 'sandbox_id': 'sbx-owned',
                               'action': 'start', 'state': 'succeeded',
                               'idempotency_key': 'web-shared-key-123'}]
        result = self.app.action('sbx-owned', 'start', {'request_id': 'shared-key-123'})
        self.assertNotEqual(result.get('id'), 'op-bob',
                            "start returned another member's old operation")
        self.assertEqual(len(self.calls('start')), 1)
        self.assertEqual(self.lab.data['start_intents'][0]['actor'], 'admin')

    def test_reconcile_requires_actor_action_and_sandbox(self):
        key = 'web-shared-key-123'
        intent = {'actor': 'admin', 'sandbox_id': 'sbx-owned', 'idempotency_key': key}
        self.lab.data['start_intents'] = [intent]
        op = dict(intent, action='start', state='succeeded')
        for other in [dict(op, actor='bob'), dict(op, action='create'),
                      dict(op, sandbox_id='sbx-other'), dict(op, actor=None)]:
            self.app.reconcile(self.lab, [other])
            self.assertNotIn('operation_state', intent)
            self.assertEqual(intent['sandbox_id'], 'sbx-owned')
            self.assertEqual(self.app.inventory(self.lab, [other])['unresolved'], 1)
        self.app.reconcile(self.lab, [op])
        self.assertEqual(intent['operation_state'], 'succeeded')

    def test_foreign_create_does_not_consume_my_key(self):
        self.lab.operations = [{'id': 'op-bob', 'actor': 'bob', 'sandbox_id': 'sbx-bob',
                                'action': 'create', 'state': 'succeeded',
                                'idempotency_key': 'web-remote-request-123'}]
        result = self.app.create(self.body())
        self.assertNotEqual(result.get('id'), 'op-bob')
        self.assertEqual(len(self.calls('create')), 1)
        self.assertEqual(self.lab.data['create_intents'][0]['actor'], 'admin')

    def test_shared_manager_can_start_existing_vm_on_legacy_node_without_create_authority(self):
        self.app.user['role'] = 'operator'
        self.remote.update(owner_kind='legacy_member', owner='bob')
        self.remote_vm(owner='bob')
        self.lab.catalog[0].update(project='enterprise', access={
            'view': True, 'use': True, 'manage': True, 'share': False, 'delete': False})
        self.app.action('sbx-owned', 'start', {'request_id': 'shared-start-123'})
        self.assertEqual(len(self.calls('start')), 1)
        self.assert_api('foreign_node', self.app.create, self.body())

    def test_remote_start_rechecks_runtime_isolation_access_and_lease(self):
        self.remote_vm(); original = copy.deepcopy(self.remote)
        for change in (
                {'status': {'phase': 'preparing'}}, {'access_verified_at': ''},
                {'access_lease_epoch': 0}, {'lease': {'epoch': 3}}, {'revoked': True},
                {'last_seen': '2000-01-01T00:00:00Z'},
                {'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': False, 'network_isolation': True}]},
                {'capabilities': [{'runtime': 'mac-vz', 'arch': 'arm64', 'available': True, 'network_isolation': False}]},
        ):
            with self.subTest(change=change):
                self.remote.clear(); self.remote.update(copy.deepcopy(original)); self.remote.update(change)
                self.assert_api('node_unavailable', self.app.action, 'sbx-owned', 'start', {'request_id': 'remote-start-123'})
                self.assert_no_allocation()
        self.budget.assert_not_called()

    def test_remote_start_cannot_mutate_another_users_vm(self):
        self.app.user['role'] = 'operator'; self.remote_vm(owner='bob')
        self.assert_api('not_found', self.app.action, 'sbx-owned', 'start', {'request_id': 'remote-start-123'})
        self.assert_no_allocation()
        self.app.user['role'] = 'owner'
        self.app.action('sbx-owned', 'start', {'request_id': 'remote-start-123'})
        self.assertEqual(len(self.calls('start')), 1)

    def test_remote_start_lost_reply_requires_reconciliation_and_never_replays(self):
        self.remote_vm(); original = self.lab.cli
        def cli(*args):
            value = original(*args)
            if args[0] == 'start':
                raise RuntimeError('start response lost')
            return value
        self.lab.cli = cli
        with self.assertRaisesRegex(RuntimeError, 'start response lost'):
            self.app.action('sbx-owned', 'start', {'request_id': 'remote-start-123'})
        self.assert_api('result_unknown', self.app.action, 'sbx-owned', 'start', {'request_id': 'remote-start-123'})
        self.assertEqual(len(self.calls('start')), 1)

    def test_remote_start_replay_returns_original_result_without_starting_again(self):
        self.remote_vm()
        original = {'id': 'op-original-start', 'sandbox_id': 'sbx-owned',
                    'node_id': 'node-remote', 'action': 'start', 'state': 'succeeded',
                    'actor': 'admin', 'idempotency_key': 'web-remote-start-123'}
        self.lab.operations = [original]
        self.lab.data['start_intents'] = [{'sandbox_id': 'sbx-owned',
                                         'actor': 'admin', 'idempotency_key': 'web-remote-start-123'}]
        self.remote['last_seen'] = '2000-01-01T00:00:00Z'
        self.assertEqual(self.app.action('sbx-owned', 'start', {'request_id': 'remote-start-123'}), original)
        self.assertFalse(self.calls('start'))
        self.assertEqual(self.lab.data['start_intents'][0]['operation_state'], 'succeeded')
        self.budget.assert_not_called()

    def test_remote_capacity_preserves_pending_counts_and_unknown_result_guard(self):
        self.lab.catalog[0]['observed'] = 'stopped'
        self.lab.operations = [{'id': 'op-other', 'sandbox_id': 'sbx-other', 'node_id': 'node-remote',
                                'action': 'create', 'state': 'unknown', 'idempotency_key': 'other-request'}]
        self.assert_api('reconciliation_required', self.app.create, self.body())
        self.lab.operations[0]['state'] = 'running'
        self.lab.operations.append({'id': 'op-another', 'sandbox_id': 'sbx-another', 'node_id': 'node-remote',
                                   'action': 'start', 'state': 'pending', 'idempotency_key': 'another-request'})
        self.assert_api('vm_limit', self.app.create, self.body())
        self.assert_no_allocation()
        self.budget.assert_not_called()

    def test_completed_other_user_intents_do_not_block_remote_allocations_forever(self):
        for state in ('succeeded', 'failed', 'cancelled'):
            with self.subTest(state=state):
                self.lab.data['create_intents'] = [{'idempotency_key': 'other-create', 'operation_state': state}]
                self.lab.data['start_intents'] = [{'idempotency_key': 'other-start', 'operation_state': state}]
                self.app.remote_capacity(self.lab, [], self.remote)
        self.budget.assert_not_called()

    def test_unconfirmed_other_user_intents_still_block_remote_allocations(self):
        self.lab.data['start_intents'] = [{'idempotency_key': 'other-start'}]
        self.assert_api('reconciliation_required', self.app.remote_capacity, self.lab, [], self.remote)
        self.budget.assert_not_called()

    def test_legacy_owned_mac_node_with_advertised_https_recipe_is_ready(self):
        self.remote.pop('owner_kind', None)
        self.remote['owner'] = 'admin'
        snapshot = self.app.snapshot()
        remote = next(n for n in snapshot['nodes'] if n['id'] == 'node-remote')
        self.assertEqual(remote['creation'], {
            'runtime': 'mac-vz', 'arch': 'arm64', 'environment_id': 'debian-slim-arm64',
        })
        result = self.app.create(self.body())
        self.assertEqual(result['sandbox_id'], 'sbx-new')
        # Unready phase on legacy-owned node still blocks creation.
        self.remote['status']['phase'] = 'preparing'
        remote = next(n for n in self.app.snapshot()['nodes'] if n['id'] == 'node-remote')
        self.assertIsNone(remote['creation'])
        # Foreign owner still cannot use legacy-owned node even with advertised recipes.
        self.remote['status']['phase'] = 'ready'
        self.remote['owner'] = 'bob'
        remote = next(n for n in self.app.snapshot()['nodes'] if n['id'] == 'node-remote')
        self.assertIsNone(remote['creation'])

    def test_legacy_linux_node_keeps_local_approval_even_when_status_environments_nonempty(self):
        linux_recipe = {
            'id': 'debian-slim-amd64', 'arch': 'amd64',
            'image': '/var/lib/hybridbox/images/debian-slim/rootfs.ext4', 'image_sha256': '11' * 32,
            'kernel': '/var/lib/hybridbox/images/debian-slim/vmlinux', 'kernel_sha256': '22' * 32,
            'helper_path': '/opt/hybridbox/current/sbx-guest-helper',
        }
        console.save(self.state / 'node-environments.json', {
            'node-linux-legacy': {
                'project': 'enterprise', 'owner': 'admin',
                'runtime': 'linux-firecracker', 'environment': linux_recipe,
            },
        })
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        linux_node = {
            'id': 'node-linux-legacy', 'name': 'linux-legacy',
            'project': 'enterprise', 'owner': 'admin',
            'last_seen': now, 'access_verified_at': '0001-01-01T00:00:00Z',
            'capabilities': [{'runtime': 'linux-firecracker', 'arch': 'amd64',
                              'available': True, 'network_isolation': True}],
            'status': {
                'phase': 'ready',
                'environments': [{
                    'id': 'advertised-https', 'arch': 'amd64',
                    'image': 'https://images.example/rootfs.ext4', 'image_sha256': 'aa' * 32,
                    'kernel': 'https://images.example/vmlinux', 'kernel_sha256': 'bb' * 32,
                }],
            },
        }
        self.lab.nodes.append(linux_node)
        snapshot = self.app.snapshot()
        listed = next(n for n in snapshot['nodes'] if n['id'] == 'node-linux-legacy')
        self.assertEqual(listed['creation'], {
            'runtime': 'linux-firecracker', 'arch': 'amd64', 'environment_id': 'debian-slim-amd64',
        })
        result = self.app.create({'egress': {'mode': 'offline'}, 'name': 'linux-vm', 'node_id': 'node-linux-legacy', 'request_id': 'linux-legacy-123'})
        self.assertEqual(result['sandbox_id'], 'sbx-new')
        command = self.calls('create')[0]
        env_path = Path(command[command.index('--environment') + 1])
        self.assertEqual(json.loads(env_path.read_text()), linux_recipe)

    def test_legacy_linux_node_with_scrubbed_status_environments_keeps_valid_creation_choice(self):
        linux_recipe = {
            'id': 'debian-slim-amd64', 'arch': 'amd64',
            'image': '/var/lib/hybridbox/images/debian-slim/rootfs.ext4', 'image_sha256': '33' * 32,
            'kernel': '/var/lib/hybridbox/images/debian-slim/vmlinux', 'kernel_sha256': '44' * 32,
            'helper_path': '/opt/hybridbox/current/sbx-guest-helper',
        }
        console.save(self.state / 'node-environments.json', {
            'node-linux-scrubbed': {
                'project': 'enterprise', 'owner': 'admin',
                'runtime': 'linux-firecracker', 'environment': linux_recipe,
            },
        })
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        linux_node = {
            'id': 'node-linux-scrubbed', 'name': 'linux-scrubbed',
            'project': 'enterprise', 'owner': 'admin',
            'last_seen': now, 'access_verified_at': '0001-01-01T00:00:00Z',
            'capabilities': [{'runtime': 'linux-firecracker', 'arch': 'amd64',
                              'available': True, 'network_isolation': True}],
            # Mirrors internal/control/onboarding.go publicNode() scrubbing local paths to "".
            'status': {
                'phase': 'preparing',
                'environments': [{
                    'id': 'local-scrubbed', 'arch': 'amd64',
                    'image': '', 'image_sha256': 'aa' * 32,
                    'kernel': '', 'kernel_sha256': 'bb' * 32,
                }],
            },
        }
        self.lab.nodes.append(linux_node)
        listed = next(n for n in self.app.snapshot()['nodes'] if n['id'] == 'node-linux-scrubbed')
        self.assertEqual(listed['creation'], {
            'runtime': 'linux-firecracker', 'arch': 'amd64', 'environment_id': 'debian-slim-amd64',
        })
        self.app.create({'egress': {'mode': 'offline'}, 'name': 'linux-vm-2', 'node_id': 'node-linux-scrubbed', 'request_id': 'linux-scrubbed-123'})
        command = self.calls('create')[0]
        env_path = Path(command[command.index('--environment') + 1])
        self.assertEqual(json.loads(env_path.read_text()), linux_recipe)
