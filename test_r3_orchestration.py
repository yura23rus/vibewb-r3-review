"""Synthetic unit checks for the R3 locked orchestration, not a production fence.

The production guard remains unchanged; only this isolated test uses mocks.
No systemd units, live databases, or credential paths are accessed.
"""
import contextlib
import ast
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import offline_cold as cold
import release
import held_locks
from app.services import account_copy_postgres as pg
from app.services import cabinet_journal_client, cabinet_journal_gate
import sqlalchemy
import sqlalchemy.orm

HERE=Path(__file__).resolve().parent


class Engine:
    def __init__(self):self.disposed=False
    def dispose(self):self.disposed=True


class Session:
    def __init__(self,engine):pass
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def execute(self,*args):pass


class OrchestrationTests(unittest.TestCase):
    def test_production_fence_guard_is_unchanged_from_r1(self):
        def guard(path):
            tree=ast.parse(path.read_text())
            return next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_qualified_authority_fence')
        previous=HERE.parent/'vibewb-production-cold-r1'/'offline_cold.py'
        self.assertEqual(ast.dump(guard(previous)),ast.dump(guard(HERE/'offline_cold.py')))

    def test_cabinet_snapshot_accepts_tuple_and_native_dict_rows(self):
        class FakeDB:
            def __init__(self,row):self.row=row;self.calls=0
            def execute(self,sql,params):
                self.calls+=1
                return types.SimpleNamespace(fetchone=lambda:self.row if self.calls==1 else None)
        event={'owner':1,'cabinet':2}
        for row in ((True,),{'clean':True}):
            with self.subTest(row=row):cold._cabinet_snapshot(FakeDB(row),[event])
        for row in ((False,),{'clean':False},None):
            with self.subTest(row=row),self.assertRaisesRegex(RuntimeError,'snapshot_needs_cabinet_replay'):
                cold._cabinet_snapshot(FakeDB(row),[event])

    def test_existing_guard_rejects_before_any_binding(self):
        with patch.object(release,'offline_bound',side_effect=AssertionError('unexpected binding')) as bound:
            with self.assertRaisesRegex(RuntimeError,'qualified_cold_authority_fence_unavailable'):
                cold.run('capture')
            bound.assert_not_called()

    def scenario(self, *, change_before_recovery=False):
        events=[]; held={'value':False}; reads={'count':0}
        group='a'*32;generation='b'*32
        history=types.SimpleNamespace(events=())
        settings=types.SimpleNamespace(database_url='synthetic-url',account_erasure_dataset_id='synthetic')
        engines=[]
        def make_engine(*args,**kwargs):
            en=Engine();engines.append(en);return en
        class Journal:
            dataset='synthetic';epoch='epoch'
            def __init__(self,*args):pass
            def read(self):
                reads['count']+=1
                events.append('journal')
                if change_before_recovery and reads['count']>=4:return ([], 'changed')
                return ([], 'head')
        class Registry:
            prospective=types.SimpleNamespace(db_identity=('db','role','a46c98fb0521'))
            def capture_locked(self,g,generation_arg,*,capture_revision):
                assert held['value'];events.append('capture')
                self.assert_quiet()
                return dict(group_id=g,generation=generation_arg,descriptor_sha256='c'*64,ready_to_open=False)
            def recover_locked(self,g,out):
                assert held['value'];events.append('recover')
                assert g==group and out.is_dir()
                self.assert_quiet()
                (out/'prepared').mkdir();(out/'prepared'/'database.pgdump').write_bytes(b'synthetic')
                return dict(group_id=g,prepared=True,ready_to_open=False)
        reg=Registry()
        class Boundary:
            epoch='epoch';registry=reg
            def __init__(self):self.settings=settings
            def history(self):events.append('history');return history
            def _baseline(self,db):events.append('baseline')
        boundary=Boundary()
        fake_release=types.ModuleType('release');fake_release.__file__=str(HERE/'release.py');fake_release.REV=cold.REV
        fake_release.offline_bound=lambda:boundary
        @contextlib.contextmanager
        def locks(settings_arg,engine):
            assert settings_arg is settings
            events.append('locks_enter');held['value']=True
            try:yield
            finally:events.append('locks_exit');held['value']=False
        @contextlib.contextmanager
        def private(root):
            assert held['value'];events.append('private_readback')
            @contextlib.contextmanager
            def connect(name):
                assert held['value'] and name=='cabinetcheck';yield object()
            yield None,{},connect
        with tempfile.TemporaryDirectory(prefix='r3-unit-',dir=os.environ['TMPDIR']) as d:
            root=Path(d);(root/'closed-restores').mkdir(mode=0o700);(root/'work').mkdir(mode=0o700)
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.dict(sys.modules,{'release':fake_release}))
                stack.enter_context(patch.dict(os.environ,{'VIBE_JOURNAL_ROLE':'read','CREDENTIALS_DIRECTORY':d}))
                stack.enter_context(patch.object(cold,'RUNTIME',HERE));stack.enter_context(patch.object(cold,'STATE',root))
                stack.enter_context(patch.object(cold,'_qualified_authority_fence',side_effect=lambda:events.append('fence')))
                stack.enter_context(patch.object(cold,'identity',return_value=None))
                stack.enter_context(patch.object(cold,'_cabinet_snapshot',side_effect=lambda db,records:events.append('cabinet_checked')))
                stack.enter_context(patch.object(held_locks,'hold_known_ids',side_effect=locks))
                stack.enter_context(patch.object(cabinet_journal_client,'CabinetJournal',Journal))
                stack.enter_context(patch.object(cabinet_journal_gate,'require_replayed',side_effect=lambda *a:events.append('journal_verified')))
                stack.enter_context(patch.object(sqlalchemy,'create_engine',side_effect=make_engine))
                stack.enter_context(patch.object(sqlalchemy.orm,'Session',Session))
                stack.enter_context(patch.object(pg,'_private',side_effect=private))
                stack.enter_context(patch.object(pg,'_run',side_effect=lambda *a:events.append('pg_run')))
                fake_ids=iter((types.SimpleNamespace(hex=group),types.SimpleNamespace(hex=generation)))
                stack.enter_context(patch('uuid.uuid4',side_effect=lambda:next(fake_ids)))
                output=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                if change_before_recovery:
                    with self.assertRaisesRegex(RuntimeError,'authority_changed'):cold.run('capture')
                    self.assertIn('capture',events);self.assertNotIn('recover',events)
                else:
                    result=cold.run('capture')
                    self.assertEqual(result['group_id'],group);self.assertFalse(result['ready_to_open'])
                    self.assertTrue(result['recovery']['prepared'])
                    self.assertLess(events.index('locks_enter'),events.index('capture'))
                    self.assertLess(events.index('capture'),events.index('recover'))
                    self.assertLess(events.index('recover'),events.index('cabinet_checked'))
                    self.assertLess(events.index('cabinet_checked'),events.index('locks_exit'))
                receipt=json.loads(output.getvalue())
                self.assertEqual(receipt['state'],'registered_pending_readback')
                self.assertEqual(receipt['group_id'],group)
                self.assertEqual(receipt['generation'],generation)
                self.assertFalse(receipt['ready_to_open'])
                self.assertTrue(all(e.disposed for e in engines))
        return events

    def test_registered_capture_and_restore_are_one_held_scope(self):self.scenario()
    def test_journal_drift_before_restore_is_not_success(self):self.scenario(change_before_recovery=True)


if __name__=='__main__':unittest.main()
