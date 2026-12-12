"""In-memory tests only; no systemd, live data, credentials, or fence bypass in production."""
import ast
import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import target_systemd as target
import systemd_real
from window_supervisor import Supervisor, WindowError


class Manager:
    def __init__(self):
        self.units = {u: {'active': 'inactive', 'mask': 'none'} for u in target.TARGETS}
        self.identities = {u: True for u in target.TARGETS}
        self.events = []
        self.child = False
        self.empty_proof = True
        self.lease = True
        self.on_wait = None

    def identity(self, unit): return self.identities[unit]
    def state(self, unit): return dict(self.units[unit])
    def stop(self, unit): self.events.append(('stop', unit)); self.units[unit]['active'] = 'inactive'
    def start(self, unit): self.events.append(('start', unit)); self.units[unit]['active'] = 'active'
    def mask_runtime(self, unit): self.events.append(('mask', unit)); self.units[unit]['mask'] = 'runtime'
    def unmask_runtime(self, unit): self.events.append(('unmask', unit)); self.units[unit]['mask'] = 'none'
    def lease_held(self): return self.lease
    def launch_child(self, action): self.events.append(('launch', action)); self.child = True
    def wait_child(self, check):
        check()
        if self.on_wait: self.on_wait()
        check()
        self.child = False
        return 0
    def kill_child_tree(self): self.events.append(('kill',)); self.child = False
    def child_empty(self): return not self.child and self.empty_proof


class Tests(unittest.TestCase):
    def setUp(self):
        self.manager = Manager()
        self.patcher = patch.object(target, '_require_qualified_scope')
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR'))
        self.addCleanup(self.temp.cleanup)
        os.chmod(self.temp.name, 0o700)

    def backend(self): return target.TargetSystemd(self.manager)
    def supervisor(self): return Supervisor(self.temp.name, self.backend())

    def test_gate_refuses_before_manager_or_supervisor_writes(self):
        self.patcher.stop()
        with self.assertRaisesRegex(WindowError, 'writer_admission_scope_unqualified'):
            Supervisor(self.temp.name, target.TargetSystemd(self.manager))
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])
        self.assertEqual(self.manager.events, [])

    def test_direct_system_manager_mutation_is_also_disabled(self):
        self.patcher.stop()
        with patch.object(systemd_real.subprocess,'run') as run:
            for operation in (lambda:systemd_real.Systemctl().action('stop',target.TARGETS[0]),
                              lambda:systemd_real.Systemctl().reload()):
                with self.assertRaisesRegex(WindowError,'writer_admission_scope_unqualified'):
                    operation()
            run.assert_not_called()

    def test_unknown_identity_refuses_before_supervisor_writes(self):
        self.manager.identities[target.TARGETS[-1]] = False
        with self.assertRaisesRegex(WindowError, 'unknown_unit_identity'):
            self.supervisor()
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])
        self.assertEqual(self.manager.events, [])

    def test_unknown_state_preflight_has_no_manager_writes(self):
        self.manager.units[target.TARGETS[-1]]['active'] = 'failed'
        with self.assertRaisesRegex(WindowError, 'unknown_unit_state'):
            self.supervisor().run('synthetic')
        self.assertEqual(self.manager.events, [])
        self.assertFalse((Path(self.temp.name) / 'baseline.json').exists())

    def test_running_but_previously_masked_is_rejected_before_stopping(self):
        unit=target.TARGETS[0]
        self.manager.units[unit]={'active':'active','mask':'runtime'}
        with self.assertRaisesRegex(WindowError,'active_masked_baseline_unsupported'):
            self.supervisor().run('synthetic')
        self.assertEqual(self.manager.events,[])
        self.assertFalse((Path(self.temp.name)/'baseline.json').exists())

    def test_existing_backup_child_is_not_adopted_or_stopped(self):
        self.manager.child=True
        with self.assertRaisesRegex(WindowError,'backup_child_not_empty'):
            self.supervisor().run('synthetic')
        self.assertEqual(self.manager.events,[])
        self.assertTrue(self.manager.child)
        self.assertFalse((Path(self.temp.name)/'baseline.json').exists())

    def test_preexisting_masks_refuse_before_mutation(self):
        for kind in ('runtime', 'persistent'):
            self.manager.units[target.TARGETS[1]]['mask'] = kind
            with self.assertRaisesRegex(WindowError, 'preexisting_mask_unsupported'):
                self.supervisor().run('synthetic')
            self.assertEqual(self.manager.events, [])

    def test_mixed_active_restores_in_order(self):
        m = self.manager
        m.units[target.TARGETS[0]]['active'] = 'active'
        m.units[target.TARGETS[3]]['active'] = 'active'
        baseline = copy.deepcopy(m.units)
        self.assertEqual(self.supervisor().run('synthetic'), 0)
        self.assertEqual(m.units, baseline)
        kill = m.events.index(('kill',))
        self.assertTrue(all(i > kill for i, e in enumerate(m.events) if e[0] in ('unmask', 'start')))
        self.assertEqual(next(e[1] for e in m.events if e[0] == 'stop'), target.TARGETS[3])
        self.assertEqual(m.events[-1], ('start', target.TARGETS[3]))
        self.assertFalse((Path(self.temp.name) / 'baseline.json').exists())

    def test_recover_after_controller_loss_kills_active_child_first(self):
        sup = self.supervisor()
        baseline = sup._snapshot()
        sup._persist(baseline)
        for u in target.TARGETS: self.manager.units[u]['mask'] = 'runtime'
        self.manager.child = True
        sup.recover()
        self.assertEqual(self.manager.events[0], ('kill',))
        self.assertEqual(self.manager.units, baseline['units'])
        self.assertFalse((Path(self.temp.name) / 'baseline.json').exists())

    def test_unproven_child_blocks_unmask_and_retains_baseline(self):
        sup = self.supervisor(); baseline = sup._snapshot(); sup._persist(baseline)
        for u in target.TARGETS: self.manager.units[u]['mask'] = 'runtime'
        self.manager.child = True; self.manager.empty_proof = False
        with self.assertRaisesRegex(WindowError, 'child_tree_not_empty'): sup.recover()
        self.assertEqual(self.manager.events, [('kill',)])
        self.assertTrue((Path(self.temp.name) / 'baseline.json').exists())
        self.manager.empty_proof = True
        sup.recover()
        self.assertEqual(self.manager.units, baseline['units'])

    def test_masked_identity_unknown_refuses_cleanup(self):
        sup = self.supervisor(); baseline = sup._snapshot(); sup._persist(baseline)
        for u in target.TARGETS: self.manager.units[u]['mask'] = 'runtime'
        self.manager.identities[target.TARGETS[1]] = False
        with self.assertRaisesRegex(WindowError, 'unknown_unit_identity'): sup.recover()
        self.assertEqual(self.manager.events, [('kill',)])
        self.assertTrue((Path(self.temp.name) / 'baseline.json').exists())

    def test_foreign_persistent_mask_is_not_removed(self):
        b = self.backend(); u = target.TARGETS[0]
        self.manager.units[u]['mask'] = 'persistent'
        with self.assertRaisesRegex(WindowError, 'mask_interference'): b.restore_mask(u, 'none')
        self.assertEqual(self.manager.events, [])

    def test_identity_change_and_lease_loss_refuse(self):
        b = self.backend()
        self.manager.identities[target.TARGETS[-1]] = None
        with self.assertRaisesRegex(WindowError, 'unknown_unit_identity'): b.check_lease()
        self.assertEqual(self.manager.events, [])
        self.manager.identities[target.TARGETS[-1]] = True
        self.manager.lease = False
        with self.assertRaisesRegex(WindowError, 'lease_lost'): b.launch_child('x')
        self.assertEqual(self.manager.events, [])

    def test_r3_guard_unchanged(self):
        src = (Path(__file__).parent / 'offline_cold.py').read_text()
        tree = ast.parse(src)
        guard = next(x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == '_qualified_authority_fence')
        expected = ast.parse("def _qualified_authority_fence():\n    raise RuntimeError('qualified_cold_authority_fence_unavailable')\n").body[0]
        self.assertEqual(ast.dump(guard), ast.dump(expected))


if __name__ == '__main__': unittest.main()