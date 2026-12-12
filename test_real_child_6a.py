"""One unique, disposable user-systemd failure fixture; never system units."""
import hashlib
import os
import tempfile
import unittest
import uuid
from pathlib import Path

import systemd_real as real
import target_systemd as target
from test_real_backend_fixture import FixtureCtl


class RealChildFailure(unittest.TestCase):
    def test_exit_one_is_failed_and_drained(self):
        name = 'example-6a-child-' + uuid.uuid4().hex + '.service'
        mapping = {u: name if u == real.CHILD else 'example-6a-unused-' + uuid.uuid4().hex + ('.timer' if u.endswith('.timer') else '.service') for u in (*target.TARGETS, real.CHILD)}
        ctl = FixtureCtl(mapping)
        link = ctl.mask_path(real.CHILD)
        with tempfile.TemporaryDirectory(prefix='example-6a-', dir=tempfile.gettempdir()) as tmp:
            root = Path(tmp)
            ledger = root / 'ledger'; ledger.mkdir(mode=0o700)
            src = root / name
            src.write_text('[Unit]\nDescription=Disposable 6A failure test\n[Service]\nType=oneshot\nKillMode=control-group\nDelegate=no\nExecStart=/usr/bin/false\n')
            digest = hashlib.sha256(src.read_bytes()).hexdigest()
            pins = {u: {'fragment': str(src), 'sha256': digest, 'dropins': {}} for u in mapping}
            if os.path.lexists(link) or ctl.show(real.CHILD, 'LoadState') != 'not-found':
                self.fail('unique_fixture_collision')
            os.symlink(str(src), link)
            try:
                ctl.reload()
                manager = real.VerifiedManager(ctl, pins, ledger)
                self.assertTrue(manager.identity(real.CHILD))
                manager.launch_child('capture')
                self.assertEqual(manager.wait_child(lambda: None, timeout=15, start_timeout=10), 1)
                self.assertEqual(ctl.show(real.CHILD, 'ActiveState'), 'failed')
                self.assertTrue(manager.child_empty())
                manager.kill_child_tree()
                self.assertEqual(ctl.show(real.CHILD, 'ActiveState'), 'inactive')
                self.assertTrue(manager.child_empty())
            finally:
                if not link.is_symlink() or os.readlink(link) != str(src):
                    raise RuntimeError('fixture_ownership_lost')
                if Path(ctl.show(real.CHILD, 'FragmentPath')).resolve(strict=True) != src:
                    raise RuntimeError('fixture_identity_lost')
                ctl.action('stop', real.CHILD)
                if ctl.show(real.CHILD, 'ActiveState') == 'failed':
                    ctl.action('reset_failed', real.CHILD)
                link.unlink()
                ctl.reload()
                if os.path.lexists(link) or ctl.show(real.CHILD, 'LoadState') != 'not-found':
                    raise RuntimeError('fixture_cleanup_failed')


if __name__ == '__main__':
    unittest.main()