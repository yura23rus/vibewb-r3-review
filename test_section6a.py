"""Local tests of 6A mechanisms, without a production manager."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import systemd_real as real
from window_supervisor import Supervisor, WindowError, atomic_write_new


class Section6ATests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=tempfile.gettempdir())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def manager(self, values):
        manager = object.__new__(real.VerifiedManager)
        manager.ctl = Mock()
        manager.ctl.show.side_effect = lambda unit, key: (
            values[key]() if callable(values[key]) else values[key]
        )
        manager.ctl.show_many.side_effect = lambda units, keys: {
            unit: {key: manager.ctl.show(unit, key) if key in values else '' for key in keys}
            for unit in units
        }
        manager._child_identity = Mock()
        return manager

    def test_failed_child_is_empty_and_reset(self):
        m = self.manager({'ActiveState': 'failed', 'MainPID': '0', 'ControlGroup': ''})
        self.assertTrue(m.child_empty())
        m.kill_child_tree()
        self.assertEqual([x.args[0] for x in m.ctl.action.call_args_list], ['stop', 'reset_failed'])

    def test_failed_child_with_pid_is_not_reset(self):
        m = self.manager({'ActiveState': 'failed', 'MainPID': '15'})
        m.kill_child_tree()
        m.ctl.action.assert_called_once_with('stop', real.CHILD)

    def test_wait_stale_then_deactivating_and_success(self):
        inv = iter(['old', 'new', 'new'])
        active = iter(['inactive', 'deactivating', 'inactive'])
        m = self.manager(
            {
                'InvocationID': lambda: next(inv),
                'ActiveState': lambda: next(active),
                'Result': 'success',
                'ExecMainStatus': '0',
                'ExecMainCode': '1',
            }
        )
        m._prev_invocation = 'old'
        with patch.object(real.time, 'sleep'):
            self.assertEqual(m.wait_child(lambda: None), 0)

    def test_wait_failed(self):
        m = self.manager({'InvocationID': 'new', 'ActiveState': 'failed'})
        m._prev_invocation = 'old'
        self.assertEqual(m.wait_child(lambda: None), 1)

    def test_wait_timeout_and_start_timeout(self):
        m = self.manager({'InvocationID': 'old', 'ActiveState': 'inactive'})
        m._prev_invocation = 'old'
        with self.assertRaisesRegex(WindowError, 'child_timeout'):
            m.wait_child(lambda: None, timeout=0)
        with self.assertRaisesRegex(WindowError, 'child_start_timeout'):
            m.wait_child(lambda: None, start_timeout=0)

    def test_atomic_failure_does_not_publish(self):
        target = self.root / 'baseline.json'
        with patch('window_supervisor.os.fsync', side_effect=OSError('failure')):
            with self.assertRaises(OSError):
                atomic_write_new(self.root, target, b'{}', lambda: None)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_published_hardlink_repaired(self):
        class Backend:
            targets = ('x.service',)

        s = Supervisor(self.root, Backend())
        baseline = {'version': 1, 'units': {'x.service': {'active': 'inactive', 'mask': 'none'}}}
        s._persist(baseline)
        os.link(s.state, self.root / ('.baseline.json.' + 'a' * 32 + '.tmp'))
        self.assertEqual(s._read(), baseline)
        self.assertEqual(s.state.stat().st_nlink, 1)

    def test_foreign_hardlink_not_removed(self):
        class Backend:
            targets = ('x.service',)

        s = Supervisor(self.root, Backend())
        s._persist({'version': 1, 'units': {'x.service': {'active': 'inactive', 'mask': 'none'}}})
        os.link(s.state, self.root / 'foreign')
        with self.assertRaisesRegex(WindowError, 'unsafe_baseline'):
            s._read()
        self.assertTrue((self.root / 'foreign').exists())

    def test_systemctl_timeout_is_wrapped(self):
        with patch.object(real.subprocess, 'run', side_effect=subprocess.TimeoutExpired('systemctl', 30)):
            with self.assertRaisesRegex(WindowError, 'systemctl_timeout:show'):
                real.Systemctl().show(real.CHILD, 'ActiveState')

    def test_batch_is_one_invocation_and_validates_ids(self):
        ctl = real.Systemctl()
        a, b = real.TARGETS[:2]
        with patch.object(
            ctl, '_invoke', return_value=f'Id={a}\nLoadState=loaded\n\nId={b}\nLoadState=masked'
        ) as invoke:
            self.assertEqual(ctl.show_many([a, b], ['LoadState'])[b]['LoadState'], 'masked')
            invoke.assert_called_once()
        with patch.object(ctl, '_invoke', return_value=f'Id={a}\nLoadState=loaded'):
            with self.assertRaisesRegex(WindowError, 'invalid_systemctl_output'):
                ctl.show_many([a, b], ['LoadState'])

    def test_changed_invocation_cannot_confirm_success(self):
        invocations = iter(['first', 'second'])
        states = iter(['active', 'inactive'])
        m = self.manager(
            {
                'InvocationID': lambda: next(invocations),
                'ActiveState': lambda: next(states),
                'Result': 'success',
                'ExecMainStatus': '0',
                'ExecMainCode': '1',
            }
        )
        m._prev_invocation = 'old'
        with (
            patch.object(real.time, 'sleep'),
            self.assertRaisesRegex(WindowError, 'child_invocation_changed'),
        ):
            m.wait_child(lambda: None)

    def test_missing_cgroup_needs_second_confirmation(self):
        for last in ('', '/fixture'):
            groups = iter(['/fixture', last])
            m = self.manager(
                {'ActiveState': 'failed', 'MainPID': '0', 'ControlGroup': lambda: next(groups)}
            )
            with patch.object(Path, 'read_text', side_effect=FileNotFoundError):
                if last:
                    with self.assertRaisesRegex(WindowError, 'child_cgroup_unconfirmed'):
                        m.child_empty()
                else:
                    self.assertTrue(m.child_empty())

    def test_missing_pin_and_dropin_alias(self):
        m = object.__new__(real.VerifiedManager)
        fragment = self.root / real.CHILD
        drop = self.root / 'drop in.conf'
        alias = self.root / 'alias.conf'
        fragment.write_text('fixture')
        drop.write_text('drop')
        alias.symlink_to(drop)
        m.pins = {
            real.CHILD: dict(
                fragment=str(fragment), sha256=m._hash(fragment), dropins={str(drop): m._hash(drop)}
            )
        }
        props = dict(LoadState='loaded', FragmentPath=str(fragment), DropInPaths=str(alias))
        self.assertTrue(m.identity(real.CHILD, props))
        drop.unlink()
        self.assertFalse(m.identity(real.CHILD, props))

    def test_no_replace_ledger(self):
        target = self.root / 'baseline.json'
        target.write_bytes(b'original')
        with self.assertRaises(FileExistsError):
            atomic_write_new(self.root, target, b'new', lambda: None)
        self.assertEqual(target.read_bytes(), b'original')
        self.assertEqual(list(self.root.iterdir()), [target])

    def test_unqualified_route_mutations_refuse(self):
        m = object.__new__(real.VerifiedManager)
        for call in (m.mask_runtime, m.reconcile_mask, m.unmask_runtime):
            with self.assertRaisesRegex(WindowError, 'writer_admission_scope_unqualified'):
                call(real.TARGETS[0])
        with self.assertRaisesRegex(WindowError, 'writer_admission_scope_unqualified'):
            real.target_systemd.TargetSystemd.for_recovery(m)
        self.assertFalse(m.lease_held())

    def test_mask_without_pinned_witness_is_preserved(self):
        from test_section6a_recovery import provision

        unit = real.TARGETS[0]
        ledger = self.root / 'ledger'
        ledger.mkdir(mode=0o700)
        shared = self.root / 'runtime'
        shared.mkdir()
        runtime = shared / unit
        source = self.root / unit
        source.write_text('fixture')
        ctl = Mock()
        ctl.mask_path.return_value = runtime
        pin = dict(
            fragment=str(source),
            sha256=real.VerifiedManager._hash(source),
            dropins={},
            route=provision(ledger, runtime, source),
        )
        pins = dict.fromkeys((*real.TARGETS, real.CHILD), pin)
        m = real.VerifiedManager(ctl, pins, ledger)
        m._record(unit)
        props = dict(LoadState='masked', FragmentPath=str(runtime), ActiveState='inactive', DropInPaths='')
        ctl.show_many.return_value = {unit: props}
        slot = ledger / unit
        slot.unlink()
        slot.symlink_to('/dev/null')
        before = slot.lstat()
        self.assertFalse(m.identity(unit, props))
        with patch.object(real.target_systemd, '_require_qualified_scope'):
            with self.assertRaisesRegex(WindowError, 'mask_ownership_lost'):
                m.reconcile_mask(unit)
        self.assertTrue(os.path.samestat(before, slot.lstat()))
        self.assertTrue(m._record_path(unit).exists())
        ctl.action.assert_not_called()
        ctl.reload.assert_not_called()


if __name__ == '__main__':
    unittest.main()