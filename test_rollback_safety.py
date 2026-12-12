"""Addressed J-01/J-02 principles for new synthetic rollback backend only."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import rollback_lab


class NewBackendSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='rollback-safety-',dir=os.environ['TMPDIR'])
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.manager=self.root/'manager';self.manager.mkdir()
        self.cfg={'writer':'fixture.service','timer':'fixture.timer','child':'child.service'}
        self.b=rollback_lab.Backend(self.root,self.cfg,'')
        self.b.unitdir=self.manager
        for unit in (*self.b.targets,self.b.child):
            (self.root/unit).write_text('own\n')
            os.symlink(str(self.root/unit),self.manager/unit)
        self.foreign=self.root/'foreign';self.foreign.write_text('foreign\n')

    def test_foreign_manager_fragment_with_own_link_is_not_stopped(self):
        def prop(unit,name,**kwargs):
            return 'loaded' if name=='LoadState' else str(self.foreign)
        before=os.readlink(self.manager/self.b.writer)
        with patch.object(rollback_lab,'prop',side_effect=prop),patch.object(rollback_lab,'ctl') as ctl:
            with self.assertRaisesRegex(RuntimeError,'manager_fragment_identity_mismatch'):
                self.b.stop(self.b.writer)
            ctl.assert_not_called()
        self.assertEqual(os.readlink(self.manager/self.b.writer),before)
        self.assertEqual(self.foreign.read_text(),'foreign\n')

    def test_masked_foreign_manager_fragment_is_not_unmasked(self):
        link=self.manager/self.b.writer;link.unlink();os.symlink('/dev/null',link)
        def prop(unit,name,**kwargs):return 'masked' if name=='LoadState' else str(self.foreign)
        with patch.object(rollback_lab,'prop',side_effect=prop),patch.object(rollback_lab,'ctl') as ctl:
            with self.assertRaisesRegex(RuntimeError,'manager_mask_identity_mismatch'):
                self.b.restore_mask(self.b.writer,'none')
            ctl.assert_not_called()
        self.assertEqual(os.readlink(link),'/dev/null')

    def test_unknown_manager_state_does_not_stop(self):
        with patch.object(rollback_lab,'prop',side_effect=RuntimeError('unknown_manager_state')),patch.object(rollback_lab,'ctl') as ctl:
            with self.assertRaisesRegex(RuntimeError,'unknown_manager_state'):
                self.b.stop(self.b.writer)
            ctl.assert_not_called()

    def test_unconfirmed_child_cgroup_is_not_empty(self):
        def prop(unit,name,**kwargs):
            return {'ActiveState':'inactive','MainPID':'0','ControlGroup':'/nonexistent/synthetic'}[name]
        with patch.object(rollback_lab,'prop',side_effect=prop):
            with self.assertRaisesRegex(RuntimeError,'child_cgroup_unconfirmed'):
                self.b.child_tree_empty()

    def test_worker_rejects_nonfixture_root_before_any_manager_action(self):
        with patch.object(rollback_lab,'ctl') as ctl:
            with self.assertRaisesRegex(RuntimeError,'invalid_fixture_root'):
                rollback_lab.worker(str(self.root),'run','none')
            ctl.assert_not_called()

    def test_worker_rejects_production_unit_names_before_any_manager_action(self):
        import json
        with tempfile.TemporaryDirectory(prefix='rollback-lab-',dir=os.environ['TMPDIR']) as d:
            Path(d,'config.json').write_text(json.dumps({'writer':'example-web.service','timer':'example-erase.timer','child':'example-erase.service'}))
            with patch.object(rollback_lab,'ctl') as ctl:
                with self.assertRaisesRegex(RuntimeError,'invalid_fixture_unit'):
                    rollback_lab.worker(d,'run','none')
                ctl.assert_not_called()


if __name__=='__main__':unittest.main()
