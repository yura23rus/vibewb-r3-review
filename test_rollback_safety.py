"""Identity and recovery invariants on private files, without D-Bus calls."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import systemd_real as real
import target_systemd as target
import test_section6a_recovery as fixture
from window_supervisor import WindowError


class RecoverySafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='section6a-recovery-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        ledger = self.root / 'ledger'
        ledger.mkdir(mode=0o700)
        shared = self.root / 'shared'
        shared.mkdir()
        self.unit = target.TARGETS[0]
        self.runtime = shared / self.unit
        source = self.root / self.unit
        source.write_text('fixture')
        self.ctl = Mock()
        self.ctl.mask_path.return_value = self.runtime
        pin = dict(
            fragment=str(source),
            sha256=real.VerifiedManager._hash(source),
            dropins={},
            route=fixture.provision(ledger, self.runtime, source),
        )
        pins = dict.fromkeys((*target.TARGETS, real.CHILD), pin)
        self.manager = real.VerifiedManager(self.ctl, pins, ledger)
        self.props = dict(
            LoadState='loaded', FragmentPath=str(self.runtime), ActiveState='inactive', DropInPaths=''
        )
        self.ctl.show_many.return_value = {self.unit: self.props}

    def test_foreign_manager_fragment_with_own_link_is_not_stopped(self):
        self.props['FragmentPath'] = str(self.root / 'foreign')
        with self.assertRaisesRegex(WindowError, 'unknown_unit_identity'):
            self.manager.stop(self.unit)
        self.ctl.action.assert_not_called()

    def test_masked_foreign_manager_fragment_is_not_unmasked(self):
        self.manager._record(self.unit)
        self.props.update(LoadState='masked', FragmentPath=str(self.root / 'foreign'))
        with patch.object(target, '_require_qualified_scope'):
            with self.assertRaisesRegex(WindowError, 'unexpected_recovery_state'):
                self.manager.reconcile_mask(self.unit)
        self.assertTrue(self.manager._record_path(self.unit).is_file())
        self.ctl.action.assert_not_called()
        self.ctl.reload.assert_not_called()

    def test_preexisting_runtime_mask_is_untouched(self):
        other = self.root / 'external' / self.unit
        other.parent.mkdir()
        other.symlink_to('/dev/null')
        self.ctl.mask_path.return_value = other
        self.props.update(LoadState='masked', FragmentPath=str(other))
        before = other.lstat()
        with patch.object(target, '_require_qualified_scope'):
            self.manager.reconcile_mask(self.unit)
            with self.assertRaisesRegex(WindowError, 'unknown_unit_identity'):
                self.manager.unmask_runtime(self.unit)
        self.assertTrue(os.path.samestat(before, other.lstat()))
        self.ctl.action.assert_not_called()
        self.ctl.reload.assert_not_called()

    def test_unknown_manager_state_does_not_stop(self):
        self.ctl.show_many.side_effect = WindowError('unknown_unit_state')
        with self.assertRaisesRegex(WindowError, 'unknown_unit_state'):
            self.manager.stop(self.unit)
        self.ctl.action.assert_not_called()

    def test_unconfirmed_child_cgroup_is_not_empty(self):
        values = dict(ActiveState='inactive', MainPID='0', ControlGroup='/fixture')
        self.ctl.show.side_effect = lambda unit, key: values[key]
        with (
            patch.object(self.manager, '_child_identity'),
            patch.object(Path, 'read_text', side_effect=FileNotFoundError),
        ):
            with self.assertRaisesRegex(WindowError, 'child_cgroup_unconfirmed'):
                self.manager.child_empty()

    def test_worker_rejects_nonfixture_root_before_any_manager_action(self):
        with patch.object(fixture, 'systemctl') as ctl:
            with self.assertRaisesRegex(RuntimeError, 'unsafe fixture directory'):
                fixture.worker(self.root / 'ledger', 'run', 'none')
            ctl.assert_not_called()

    def test_worker_rejects_unmapped_unit_names_before_any_manager_action(self):
        (self.root / 'config.json').write_text(
            json.dumps({'token': 'a' * 32, 'mapping': {self.unit: self.unit}})
        )
        with patch.object(fixture, 'systemctl') as ctl:
            with self.assertRaisesRegex(RuntimeError, 'invalid fixture mapping'):
                fixture.worker(self.root, 'run', 'none')
            ctl.assert_not_called()


if __name__ == '__main__':
    unittest.main()