"""Recovery tests for the launcher that owns real resources; no processes or VMs."""
import tempfile
import unittest
from pathlib import Path
from dev import Lab, ROOT


class CleanupTest(unittest.TestCase):
    def make_lab(self, directory, operations, catalog, sandboxes=None, intents=None):
        lab = Lab(Path(directory) / 'lab')
        lab.data = {'repository': str(ROOT), 'processes': {}, 'sandboxes': sandboxes or [],
                    'create_intents': intents or []}
        calls = []
        def cli(*args):
            calls.append(args)
            if args[0] == 'operations':
                return operations
            if args[0] == 'list':
                return list(catalog.values())
            if args[0] == 'stop':
                catalog[args[1]]['observed'] = 'stopped'
                return {'state': 'succeeded'}
            self.fail('Unexpected CLI call: ' + str(args))
        lab.cli = cli
        lab.stop = lambda name: calls.append(('process-stop', name))
        return lab, calls

    def test_recovers_resource_after_lost_create_response(self):
        with tempfile.TemporaryDirectory() as directory:
            operations = [{'id': 'op-1', 'idempotency_key': 'intent-123', 'action': 'create',
                           'sandbox_id': 'sbx-owned', 'state': 'succeeded'}]
            catalog = {'sbx-owned': {'id': 'sbx-owned', 'desired': 'running', 'observed': 'running'}}
            lab, calls = self.make_lab(directory, operations, catalog, intents=[{'idempotency_key': 'intent-123'}])
            self.assertEqual(lab.down()['status'], 'stopped')
            self.assertEqual(lab.data['sandboxes'], ['sbx-owned'])
            self.assertLess(calls.index(('stop', 'sbx-owned', '--wait')), calls.index(('process-stop', 'node-a')))

    def test_console_stops_before_vm_shutdown_but_control_remains_on_uncertainty(self):
        with tempfile.TemporaryDirectory() as directory:
            operations = [{'id': 'op-1', 'sandbox_id': 'sbx-owned', 'state': 'unknown'}]
            catalog = {'sbx-owned': {'id': 'sbx-owned', 'desired': 'running', 'observed': 'running'}}
            lab, calls = self.make_lab(directory, operations, catalog, ['sbx-owned'])
            lab.data['processes']['console'] = {'pid': 123}
            with self.assertRaisesRegex(RuntimeError, 'reconciliation'):
                lab.down()
            self.assertEqual(calls[0], ('process-stop', 'console'))
            self.assertNotIn(('process-stop', 'control'), calls)

    def test_observed_stop_does_not_hide_pending_start(self):
        with tempfile.TemporaryDirectory() as directory:
            operations = [{'id': 'op-1', 'sandbox_id': 'sbx-owned', 'state': 'unknown'}]
            catalog = {'sbx-owned': {'id': 'sbx-owned', 'desired': 'running', 'observed': 'stopped'}}
            lab, calls = self.make_lab(directory, operations, catalog, ['sbx-owned'])
            with self.assertRaisesRegex(RuntimeError, 'reconciliation'):
                lab.down()
            self.assertFalse(any(v[0] == 'process-stop' for v in calls))

    def test_missing_or_deleting_resource_keeps_management_alive(self):
        for catalog in ({}, {'sbx-owned': {'id': 'sbx-owned', 'desired': 'deleted', 'observed': 'deleting'}}):
            with tempfile.TemporaryDirectory() as directory:
                lab, calls = self.make_lab(directory, [], catalog, ['sbx-owned'])
                with self.assertRaises(RuntimeError):
                    lab.down()
                self.assertFalse(any(v[0] == 'process-stop' for v in calls))


class BudgetGuardTest(unittest.TestCase):
    GIB = 1024 ** 3

    def run_guard(self, amounts, reserve_gib=6, free_gib=50):
        """Use empty temporary roots and mocked allocation; never query the lab."""
        import json
        from types import SimpleNamespace
        from unittest.mock import patch
        import dev

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            names = ('.tools', '.cache', 'bin', 'state-a', 'state-b')
            for name in names:
                (root / name).mkdir()
            nested = root / 'state-a' / 'nested'
            nested.mkdir()
            registry = root / '.sbx'
            registry.mkdir()
            (registry / 'resource-roots.json').write_text(json.dumps([
                str(root / 'state-a'), str(root / 'state-b'),
                str(nested), str(root / 'state-a'),
            ]))
            seen = []

            def allocation(command, **kwargs):
                self.assertEqual(command[:2], ['du', '-sk'])
                path = Path(command[2])
                name = str(path.relative_to(root))
                self.assertIn(name, names, 'Nested registered root counted twice')
                seen.append(name)
                return f'{amounts.get(name, 0) * self.GIB // 1024}\t{path}\n'

            with patch.object(dev, 'ROOT', root), \
                    patch.object(dev.shutil, 'disk_usage', return_value=SimpleNamespace(free=free_gib * self.GIB)), \
                    patch.object(dev.subprocess, 'check_output', side_effect=allocation):
                result = dev.disk_guard(root / 'state-a', reserve_bytes=reserve_gib * self.GIB)
            return result, seen

    def test_counts_other_registered_roots_once_and_reserves_next_vm(self):
        amounts = {'.tools': 2, '.cache': 3, 'bin': 1, 'state-a': 4, 'state-b': 3}
        result, seen = self.run_guard(amounts)
        self.assertCountEqual(seen, amounts)
        self.assertEqual(result['allocated_bytes'], 13 * self.GIB)
        self.assertEqual(result['reserved_next_bytes'], 6 * self.GIB)

    def test_project_cap_includes_next_vm_reservation(self):
        result, _ = self.run_guard({'.tools': 14})
        self.assertEqual(result['allocated_bytes'] + result['reserved_next_bytes'], 20 * self.GIB)
        with self.assertRaisesRegex(RuntimeError, '项目磁盘预算 20 GiB'):
            self.run_guard({'.tools': 14, 'state-b': 1})

    def test_free_space_floor_applies_after_reservation(self):
        result, _ = self.run_guard({}, free_gib=26)
        self.assertEqual(result['free_bytes'] - result['reserved_next_bytes'], 20 * self.GIB)
        with self.assertRaisesRegex(RuntimeError, '需保留 20 GiB'):
            self.run_guard({}, free_gib=25)

    def test_free_space_error_explains_reservation_and_shortfall(self):
        for reserve, required, shortfall in [(6, '26.00', '1.75'), (1, '21.00', '0.01')]:
            free = 24.25 if reserve == 6 else 21 - 1 / self.GIB
            with self.assertRaises(RuntimeError) as caught:
                self.run_guard({}, reserve_gib=reserve, free_gib=free)
            message = str(caught.exception)
            self.assertIn(f'本次预留 {reserve:.2f} GiB', message)
            self.assertIn(f'至少需要 {required} GiB 可用', message)
            self.assertIn(f'还需释放至少 {shortfall} GiB', message)
            self.assertIn('当前可用', message)


if __name__ == '__main__':
    unittest.main()
