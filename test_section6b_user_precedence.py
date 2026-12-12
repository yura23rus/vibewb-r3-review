"""Disposable mapped user unit; no system-manager requests or real services."""

import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import systemd_real as real
import target_systemd as target
from test_section6a_recovery import UserCtl, provision, systemctl


class PriorityCtl(UserCtl):
    def check_layout(self, unit, source):
        if source != Path.home() / '.local/share/systemd/user' / self.mapping[unit]:
            raise RuntimeError('invalid test fragment')


class RealUserPrecedence(unittest.TestCase):
    def test_runtime_mask_below_and_above_fragment(self):
        unit = target.TARGETS[0]
        name = 's6-priority-' + uuid.uuid4().hex + '.service'
        high = Path.home() / '.config/systemd/user' / name
        low = Path.home() / '.local/share/systemd/user' / name
        ctl = PriorityCtl({unit: name})
        runtime = ctl.mask_path(unit)
        self.assertTrue(high.parent.is_dir() and runtime.parent.is_dir())
        self.assertFalse(any(os.path.lexists(p) for p in (high, low, runtime)))
        self.assertEqual(ctl.show(unit, 'LoadState'), 'not-found')
        missing = []
        p = low.parent
        while not p.exists():
            missing.append(p)
            p = p.parent
        for folder in reversed(missing):
            folder.mkdir()
            self.addCleanup(folder.rmdir)
        body = '[Service]\nType=oneshot\nExecStart=/usr/bin/true\n'
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ledger = Path(tmp.name)
        owned = {}
        try:
            with low.open('x') as out:
                out.write(body)
            owned[low] = low.lstat()
            route = provision(ledger, runtime, low)
            owned[runtime] = runtime.lstat()
            pin = dict(fragment=str(low), sha256=real.VerifiedManager._hash(low), dropins={}, route=route)
            manager = real.VerifiedManager(ctl, dict.fromkeys((*target.TARGETS, real.CHILD), pin), ledger)
            systemctl('daemon-reload')
            with patch.object(target, '_require_qualified_scope'):
                self.assertEqual(manager.state(unit), {'active': 'inactive', 'mask': 'none'})
                manager.mask_runtime(unit)
                self.assertEqual(ctl.show(unit, 'LoadState'), 'masked')
                self.assertEqual(ctl.show(unit, 'FragmentPath'), str(runtime))
                manager.reconcile_mask(unit)
                self.assertEqual(ctl.show(unit, 'LoadState'), 'loaded')
                self.assertEqual(runtime.resolve(strict=True), low)
                with high.open('x') as out:
                    out.write(body)
                owned[high] = high.lstat()
                systemctl('daemon-reload')
                self.assertEqual(ctl.show(unit, 'FragmentPath'), str(high))
                with self.assertRaisesRegex(real.WindowError, 'unknown_unit_identity'):
                    manager.mask_runtime(unit)
                self.assertFalse(manager._record_path(unit).exists())
                self.assertEqual(runtime.resolve(strict=True), low)
        finally:
            for path, identity in reversed(owned.items()):
                if not os.path.samestat(identity, path.lstat()):
                    raise RuntimeError('fixture ownership lost')
                path.unlink()
            systemctl('daemon-reload')
            self.assertEqual(ctl.show(unit, 'LoadState'), 'not-found')
            self.assertFalse(any(os.path.lexists(p) for p in (high, low, runtime)))


if __name__ == '__main__':
    unittest.main()