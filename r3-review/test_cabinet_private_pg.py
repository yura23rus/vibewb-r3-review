#!/opt/vibewb-production-r1/venv/bin/python
"""Exercise cabinet readback using real temporary Unix-only PostgreSQL."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,'/opt/vibewb-production-r1')
import psycopg
from psycopg.rows import dict_row
from psycopg import sql
from app.services.feedback_pg_archive import OWNED
import offline_cold

BIN=Path('/usr/lib/postgresql/16/bin')


def command(args,cwd,env):
    p=subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,text=True,timeout=60)
    if p.returncode:raise RuntimeError('command_failed:'+Path(args[0]).name+':'+p.stderr[-3000:])


class RealPrivatePG(unittest.TestCase):
    def test_source_and_private_row_factories_and_positive_erasure(self):
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix='r3-pg-',dir=os.environ['TMPDIR']) as d:
            root=Path(d);data=root/'pg';env=dict(PATH='/usr/bin:/bin',HOME=d,LANG='C.UTF-8')
            command([BIN/'initdb','--no-sync','-A','trust','--no-locale','-E','UTF8','-U','sandbox','-D',data],root,env)
            (data/'sock').mkdir(mode=0o700)
            command([BIN/'pg_ctl','-D',data,'-l',root/'postgres.log','-w','-o','-p 56414 -k /proc/self/cwd/sock -c listen_addresses= -c unix_socket_permissions=0700 -c dynamic_shared_memory_type=mmap -c shared_buffers=16MB','start'],data,env)
            try:
                kwargs=dict(host=str(data/'sock'),port=56414,dbname='postgres',user='sandbox')
                with psycopg.connect(**kwargs,autocommit=True) as db:
                    db.execute('CREATE TABLE public.cabinets(id bigint)')
                    db.execute('CREATE TABLE public.experiments(cabinet_id bigint)')
                    db.execute('CREATE SCHEMA feedback')
                    db.execute('CREATE TABLE feedback.erased_feedback_scopes(owner bigint,cabinet bigint)')
                    for table in OWNED:db.execute(sql.SQL('CREATE TABLE feedback.{}(cabinet bigint)').format(sql.Identifier(table)))
                    db.execute('INSERT INTO feedback.erased_feedback_scopes VALUES (7,9)')
                event={'owner':7,'cabinet':9}
                with psycopg.connect(**kwargs) as db:offline_cold._cabinet_snapshot(db,[event])
                with psycopg.connect(**kwargs,row_factory=dict_row) as db:offline_cold._cabinet_snapshot(db,[event])
                with psycopg.connect(**kwargs,autocommit=True) as db:db.execute('INSERT INTO feedback.config VALUES (9)')
                with psycopg.connect(**kwargs,row_factory=dict_row) as db:
                    with self.assertRaisesRegex(RuntimeError,'snapshot_has_deleted_feedback'):
                        offline_cold._cabinet_snapshot(db,[event])
            finally:command([BIN/'pg_ctl','-D',data,'-m','fast','-w','stop'],data,env)


if __name__=='__main__':unittest.main()
