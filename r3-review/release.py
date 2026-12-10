"""Entrypoints for the isolated vibewb.ru installation."""
import asyncio
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import sys

RUNTIME = Path('/opt/vibewb-production-r1')
STATE = Path('/var/lib/vibewb-production')
REV = 'a46c98fb0521'
AUTH = Path(os.environ.get('CREDENTIALS_DIRECTORY','/nonexistent'))
sys.path.insert(0,str(RUNTIME))

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def doc(name):
    return json.loads((AUTH/name).read_bytes())

def fail_capture(*args, **kwargs):
    raise ValueError('capture_requires_offline_producer')

@contextmanager
def read_fence(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'invalid_lock')
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def bound(quiet=fail_capture):
    return _bound(quiet, fail_capture)

def offline_bound():
    import offline_cold
    require(Path(offline_cold.__file__).resolve()==RUNTIME/'offline_cold.py','invalid_offline_module')
    state={}
    def producer(settings, output, *, required_revision=None):
        from app.services.cabinet_journal_client import CabinetJournal
        require(os.environ.get('VIBE_JOURNAL_ROLE')=='read','journal_not_read_only')
        journal=CabinetJournal(AUTH/'source','vibewb_journal_read',AUTH/'journal')
        return offline_cold.capture_pair(state['boundary'],journal,settings,output,required_revision=required_revision)
    boundary=_bound(offline_cold.assert_cold,producer)
    state['boundary']=boundary
    return boundary

def _bound(quiet, capture_pair):
    from app.config import Settings
    from app.services.account_copy_mixed_binding import NativePair
    from app.services.account_copy_mixed_feedback import NativeFeedback
    from app.services.prospective_erasure import Boundary
    from sqlalchemy.engine import make_url
    require(os.getuid()==pwd.getpwnam('vibewb-prod').pw_uid and Path(__file__).resolve().parent==RUNTIME,'invalid_runtime')
    cfg=doc('app-db')
    journal=doc('source')
    approval=doc('approval')
    u=make_url(cfg['database_url'])
    require((u.drivername,u.host,u.port,u.database,u.username)==('postgresql+psycopg','127.0.0.1',5432,'vibewb_production','vibewb_prod_app') and not u.query,'incorrect_database')
    env={k.lower():v for k,v in {**doc('login'),**doc('providers')}.items()}
    payment_settings = {'yookassa_enabled': False}
    if os.environ.get('VIBE_PAYMENT_CONFIG') == 'web':
        payment_settings = {k.lower(): v for k, v in doc('payments').items()}
        require('yookassa_enabled' in payment_settings and
                all(k.startswith('yookassa_') and k in Settings.model_fields for k in payment_settings),
                'invalid_payment_configuration')
    s=Settings(_env_file=None,**env,app_env='production',session_secret=(AUTH/'session').read_text(),
        database_url=cfg['database_url'],storage_root=STATE/'storage',customer_feedback_backend='postgresql',
        account_copy_manifest=STATE/'coord/inventory.json',account_erasure_dataset_id=journal['dataset'],
        account_erasure_ledger_root=STATE/'ledger',account_erasure_work_root=STATE/'work',
        production_live_writes_enabled=True,pilot_live_writes_enabled=False,staging_live_writes_enabled=False,
        **payment_settings)
    require(s.telegram_auth_enabled and s.telegram_auth_new_users_enabled and s.telegram_auth_transport=='support_polling' and s.telegram_auth_namespace=='wbabprod' and s.telegram_auth_site_origin=='https://vibewb.ru' and s.auth_mode=='session','invalid_production_settings')
    if s.yookassa_enabled:
        from app.services.payments import readiness
        require(s.yookassa_site_origin == s.telegram_auth_site_origin and readiness(s) is None,
                'payment_configuration_not_ready')
    require(approval['epoch_id']==journal['epoch'] and approval['dataset_id']==journal['dataset'],'journal_namespace_mismatch')
    s._feedback_pg_pin=tuple(cfg['pin'])
    digest=hashlib.sha256(json.dumps(approval,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return Boundary(s,root=STATE/'mixed',approval=approval,expected_sha256=digest,
        pair=NativePair(s,capture_pair),feedback=NativeFeedback(s),assert_quiet=quiet,clean_runtime_revision=REV)

def verify(b,*,recovery=False):
    from app.services.cabinet_journal_client import CabinetJournal
    from app.services.cabinet_journal_gate import require_replayed
    from app.services.customer_feedback_pg import build_feedback_store
    from app.services.account_erasure_jobs import read_jobs
    from sqlalchemy import create_engine,text
    from sqlalchemy.orm import Session
    journal=CabinetJournal(AUTH/'source','vibewb_journal_'+os.environ['VIBE_JOURNAL_ROLE'],AUTH/'journal')
    en=create_engine(b.settings.database_url,hide_parameters=True)
    try:
        build_feedback_store(b.settings,en).verify_startup()
        with read_fence(STATE/'ledger/worker.lock'),read_fence(STATE/'coord/inventory.json.lock'),Session(en) as db:
            db.execute(text('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'))
            b._baseline(db)
            if not recovery:
                sources=b.registry.preflight_locked()
                history=b.history()
                require(not history.admission_pending and all(j['phase']=='complete' for j in read_jobs(b.settings,reconcile_completed=False)) and all(x.descriptor['applied']==len(history.events) for x in sources.values()),'erasure_pending')
                b.verify_capture_database(history)
            require_replayed(journal,db,b.settings)
    finally:
        en.dispose()
    return journal

def web_app():
    from app.main import create_app
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    b=bound()
    journal=verify(b)
    api=create_app(b.settings,prospective_erasure=b)
    api.state.engine._cabinet_journal=journal
    api.add_middleware(TrustedHostMiddleware,allowed_hosts=['vibewb.ru','127.0.0.1'])
    return api

def initialize():
    from sqlalchemy import create_engine,text
    from sqlalchemy.orm import Session
    from app.services.customer_feedback_pg import build_feedback_store
    def quiet():
        with en.connect() as conn:
            require(conn.scalar(text('select (select count(*) from local_users)+(select count(*) from cabinets)+(select count(*) from experiments)'))==0,'production_already_used')
    b=bound(quiet)
    en=create_engine(b.settings.database_url,hide_parameters=True)
    try:
        build_feedback_store(b.settings,en).verify_startup()
        with Session(en) as db:
            b.initialize(db)
    finally:
        en.dispose()

def main(args):
    if args==['init']:
        initialize()
        return 0
    b=bound()
    verify(b,recovery=args==['erase'])
    if args==['check']:
        return 0
    if args==['feedback']:
        from app.customer_feedback_worker import run
        asyncio.run(run(loop=True,settings=b.settings))
    elif args==['supervise']:
        from app import staging_process_supervisor as supervisor
        def child(i):
            require(type(i) is int and i>0,'invalid_experiment')
            return [sys.executable,'-I','-B',str(RUNTIME/'release.py'),'child',str(i)]
        supervisor.child_command=child
        supervisor.run_loop(b.settings)
    elif len(args)==2 and args[0]=='child' and args[1].isascii() and args[1].isdigit() and int(args[1])>0:
        from app.staging_live_pilot_worker import _loop,StagingRestoreBlocked,RESTORE_BLOCKED_EXIT_CODE
        try:
            _loop(b.settings,experiment_id=int(args[1]))
        except StagingRestoreBlocked:
            return RESTORE_BLOCKED_EXIT_CODE
    elif args==['analytics']:
        from analytics_tick import main as tick
        tick()
    elif args==['erase']:
        from app.services.account_erasure_jobs import _run_once
        from app.db import build_engine,build_session_factory
        en=build_engine(b.settings.database_url,pool_size=1,settings=b.settings)
        try:
            result=_run_once(b.settings,build_session_factory(en),mixed=b.registry,max_groups=1)
            require(result.get('archive_cleanup')!='blocked','erasure_worker_blocked')
        finally:
            en.dispose()
    else:
        raise ValueError('unknown_operation')
    return 0

if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
