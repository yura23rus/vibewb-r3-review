#!/opt/vibewb-production-r1/venv/bin/python
"""Offline production candidate. Deliberately disabled pending a real authority fence.

Never install or run against production without an independently reviewed, durable
writer AND journal-admission fence. Head comparisons are not such a fence.
No configuration can supply executable code or replace the fence.
"""
import fcntl
import json
import os
import pwd
import re
import stat
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

RUNTIME = Path('/opt/vibewb-production-r1')
STATE = Path('/var/lib/vibewb-production')
REV = 'a46c98fb0521'
PG_DUMP = '/usr/lib/postgresql/16/bin/pg_dump'


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def identity(settings):
    from sqlalchemy.engine import make_url
    u = make_url(settings.database_url)
    need(os.getuid() == os.geteuid() == pwd.getpwnam('vibewb-prod').pw_uid, 'invalid_uid')
    need((u.drivername, u.host, u.port, u.database, u.username) ==
         ('postgresql+psycopg', '127.0.0.1', 5432, 'vibewb_production', 'vibewb_prod_app') and not u.query,
         'invalid_database_scope')
    need(Path(settings.storage_root) == STATE/'storage' and
         Path(settings.account_erasure_ledger_root) == STATE/'ledger' and
         Path(settings.account_erasure_work_root) == STATE/'work' and
         Path(settings.account_copy_manifest) == STATE/'coord/inventory.json' and
         settings.app_env == 'production' and settings.customer_feedback_backend == 'postgresql', 'invalid_settings_scope')
    return u


def _cabinet_snapshot(db, records):
    from app.services.feedback_pg_archive import OWNED
    for ev in records:
        row=db.execute('SELECT NOT EXISTS(SELECT FROM cabinets WHERE id=%s) AND NOT EXISTS(SELECT FROM experiments WHERE cabinet_id=%s) AND EXISTS(SELECT FROM feedback.erased_feedback_scopes WHERE owner=%s AND cabinet=%s) AS clean',
                       (ev['cabinet'], ev['cabinet'], ev['owner'], ev['cabinet'])).fetchone()
        # Source psycopg connections use tuples; native private PG uses dict_row.
        clean=row.get('clean') if isinstance(row,dict) else row[0] if row is not None else None
        need(clean is True,'snapshot_needs_cabinet_replay')
        for table in OWNED:
            # OWNED is a native fixed tuple, never input from a user or database.
            need(not db.execute('SELECT 1 FROM feedback.' + table + ' WHERE cabinet=%s LIMIT 1', (ev['cabinet'],)).fetchone(), 'snapshot_has_deleted_feedback')


def _hold_members(settings, dest, refs, cleanup):
    media = dest/'media'
    media.mkdir(mode=0o700)
    members = {}
    policy = cleanup.legacy_media_policy(settings)
    paths = set()
    for section in ('originals', 'generated', 'exports'):
        paths.update(cleanup._walk(settings.storage_root/section))
    need(refs <= {str(Path(raw).relative_to(settings.storage_root)) for raw in paths}, 'uncovered_media_reference')
    for raw in sorted(paths):
        src = Path(raw)
        rel = str(src.relative_to(settings.storage_root))
        if src.name == '.snapshot.lock' and src.parent.parent == settings.storage_root/'originals' and src.parent.name.isdecimal() and src.stat().st_size == 0:
            continue
        data = cleanup._read(src)[0]
        checksum = cleanup._sha(data)
        if policy and policy['files'].get(rel) == checksum:
            meta = dict(kind='legacy_owner_file', storage_path=rel, sha256=checksum, waiver_id=policy['waiver_id'])
        elif rel in refs.snapshot_manifests:
            meta = dict(kind='snapshot_manifest', storage_path=rel, sha256=checksum)
        else:
            cleanup._classified_payload(data, rel)
            need(rel in refs, 'unclassified_current_media')
            meta = dict(kind='media', storage_path=rel, sha256=checksum)
        out = media/rel
        out.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        cleanup._new_file(out, data)
        need(cleanup._current_hash(out) == checksum, 'media_changed')
        members[rel] = meta
    for rel in members:
        cleanup._media_action({'members': members}, rel, cleanup._read(media/rel)[0], (set(), refs), policy)
    return members


def capture_pair(boundary, journal, settings, output, *, required_revision=None):
    """Native pair producer; caller must hold a qualified cold authority lease.

    This is not a standalone public operation. The disabled entrypoint below is
    the sole intended caller, through NativePair and the registry.
    """
    _qualified_authority_fence()  # Direct invocation is disabled too.
    import psycopg
    import psycopg.rows
    from app.services import account_copy_cleanup as cleanup
    u = identity(settings)
    need(boundary.settings is settings and required_revision == REV, 'binding_or_revision_mismatch')
    need(journal.role == 'vibewb_journal_read' and journal.dataset == settings.account_erasure_dataset_id and journal.epoch == boundary.epoch, 'journal_scope_mismatch')
    records, head = journal.read()
    history = boundary.history()
    refs, pins = cleanup.FileRefs(), {}
    def pin(name, value):
        rel = cleanup._storage(name, str(settings.storage_root))
        if value:
            need(pins.setdefault(rel, value) == value, 'conflicting_file_version')
    with psycopg.connect(host=u.host, port=u.port, user=u.username, password=u.password,
                         dbname=u.database, sslmode='require', connect_timeout=10) as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        db.execute('SET LOCAL row_security=off')
        need(db.execute('SELECT current_database(), current_user').fetchone() == ('vibewb_production', 'vibewb_prod_app'), 'database_identity')
        instance_pin=db.execute("SELECT system_identifier::text, (SELECT oid FROM pg_database WHERE datname=current_database()) FROM pg_control_system()").fetchone()
        need(tuple(instance_pin)==tuple(settings._feedback_pg_pin),'database_instance_mismatch')
        snapshot = db.execute('SELECT pg_export_snapshot()').fetchone()[0]
        from app.services.prospective_erasure import BASELINE, SYSTEM, validate_baseline
        baseline=db.execute('SELECT after_data FROM public.audit_events WHERE action=%s AND actor=%s',(BASELINE,SYSTEM)).fetchall()
        need(len(baseline)==1,'prospective_database_baseline_unproved')
        validate_baseline(baseline[0][0],boundary.epoch,boundary.approval_digest)
        need(baseline[0][0]['applied']==[event.job_id for event in history.events],'prospective_capture_erasure_head_mismatch')
        _cabinet_snapshot(db, records)
        revision = db.execute('SELECT version_num FROM alembic_version').fetchone()[0]
        need(revision == required_revision, 'unexpected_revision')
        for table in ('variants', 'variant_versions', 'creative_drafts', 'generation_requests', 'audit_events'):
            with db.cursor(row_factory=psycopg.rows.dict_row) as cur:
                cur.execute('SELECT * FROM public.' + table + (" WHERE action='experiment.deleted'" if table == 'audit_events' else ''))
                for row in cur:
                    obj = dict(row)
                    for key in ('metadata_json', 'usage_json', 'before_data', 'after_data'):
                        if key in obj:
                            obj[key] = json.dumps(obj[key])
                    refs.update(cleanup._file_refs(table, obj, str(settings.storage_root)))
                    meta = (row.get('metadata_json') if table == 'creative_drafts' else row.get('usage_json') if table == 'generation_requests' else {}) or {}
                    for attachment in meta.get('attached_references', []):
                        pin(attachment['path'], attachment['sha256'])
                    if row.get('file_path'):
                        pin(row['file_path'], row.get('sha256'))
                    meta = row.get('metadata_json') or (row.get('usage_json') or {}).get('intent', {})
                    if meta.get('reference_relative_path'):
                        pin(meta['reference_relative_path'], meta.get('reference_sha256'))
        with ExitStack() as locks:
            for rel in sorted(refs.snapshot_manifests):
                path = settings.storage_root/rel
                need(path.parent.resolve() == path.parent, 'unsafe_manifest_parent')
                if re.fullmatch(r'originals/cycles/[0-9]+/imports/owner-(?:[1-9][0-9]*|token)/cabinet-[1-9][0-9]*/[0-9a-f]{32}/originals/[1-9][0-9]*/manifest\.json', str(rel)) and not os.path.lexists(path.parent/'.snapshot.lock'):
                    continue
                fd = os.open(path.parent/'.snapshot.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                locks.callback(os.close, fd)
                need(stat.S_ISREG(os.fstat(fd).st_mode), 'invalid_snapshot_lock')
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            members = _hold_members(settings, output, refs, cleanup)
        for rel, entry in members.items():
            if entry['kind'] == 'media':
                need(pins.get(rel) == entry['sha256'], 'media_version_not_proved')
            elif entry['kind'] == 'snapshot_manifest':
                payload = cleanup._snapshot_payload((output/'media'/rel).read_bytes(), rel, {'members': members})
                need(pins.get(payload) == members[payload]['sha256'], 'unbound_original')
        env = dict(PATH='/usr/bin:/bin', PGHOST=u.host, PGPORT=str(u.port), PGUSER=u.username,
                   PGDATABASE=u.database, PGPASSWORD=u.password or '', PGSSLMODE='require',
                   PGCONNECT_TIMEOUT='10', PGOPTIONS='-c default_transaction_read_only=on')
        proc = subprocess.run([PG_DUMP, '--no-password', '--format=custom', '--snapshot='+snapshot,
                               '--lock-wait-timeout=5s', '--file='+str(output/'database.pgdump')],
                              env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=1800)
        need(proc.returncode == 0 and not proc.stderr, 'snapshot_dump_failed')
    need(journal.read() == (records, head) and boundary.history() == history, 'authority_changed')
    return revision, members


def _qualified_authority_fence():
    # No independently qualified production fence is installed or identified.
    # Intentionally unconditional: do not replace with process checks or a flag.
    raise RuntimeError('qualified_cold_authority_fence_unavailable')


def assert_cold():
    """Fail closed until the authority/writer lease has been qualified."""
    _qualified_authority_fence()


def run(action, group=None):
    """Hold native locks across capture, registration and closed readback.

    The independent cold authority fence remains mandatory and fail-closed.
    This function is not qualified for live use until that guard is implemented
    and reviewed; native per-ID locks alone do not close new writer admission.
    """
    _qualified_authority_fence()
    import tempfile
    import uuid
    import release
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from app.services.cabinet_journal_client import CabinetJournal
    from app.services.cabinet_journal_gate import require_replayed
    from app.services import account_copy_postgres as pg
    import held_locks
    need(Path(release.__file__).resolve() == RUNTIME/'release.py' and release.REV == REV, 'invalid_release')
    need(Path(held_locks.__file__).resolve() == RUNTIME/'held_locks.py', 'invalid_lock_module')
    need(os.environ.get('VIBE_JOURNAL_ROLE') == 'read', 'journal_not_read_only')
    auth = Path(os.environ.get('CREDENTIALS_DIRECTORY', '/nonexistent'))
    journal = CabinetJournal(auth/'source', 'vibewb_journal_read', auth/'journal')
    state = {}
    def quiet():
        _qualified_authority_fence()
        b = state['boundary']
        need(b.history() == state['history'] and journal.read() == state['journal'], 'authority_changed')
        engine = create_engine(b.settings.database_url, hide_parameters=True)
        try:
            with Session(engine) as db:
                db.execute(text('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'))
                b._baseline(db)
                require_replayed(journal, db, b.settings)
        finally:
            engine.dispose()
    b = release.offline_bound()
    state['boundary'] = b
    identity(b.settings)
    need(journal.dataset == b.settings.account_erasure_dataset_id and journal.epoch == b.epoch, 'journal_scope_mismatch')
    # Native capture/recovery wrappers acquire these locks themselves. Holding
    # them across both steps therefore requires their *_locked entrypoints.
    b.registry.assert_quiet = quiet
    engine=create_engine(b.settings.database_url,hide_parameters=True)
    try:
        with held_locks.hold_known_ids(b.settings,engine):
            state['history'],state['journal']=b.history(),journal.read()
            quiet()
            if action == 'capture' and group is None:
                capture=b.registry.capture_locked(uuid.uuid4().hex,uuid.uuid4().hex,
                    capture_revision=b.registry.prospective.db_identity[2])
                need(capture.get('ready_to_open') is False,'capture_not_closed')
                group=capture['group_id']
                # Persist the native handle in the service log before readback;
                # a later failure must not make a registered group invisible.
                print(json.dumps({'state':'registered_pending_readback','group_id':group,
                    'generation':capture['generation'],'descriptor_sha256':capture['descriptor_sha256'],
                    'ready_to_open':False}),flush=True)
            elif action == 'restore' and isinstance(group,str) and re.fullmatch('[0-9a-f]{32}',group):
                capture=None
            else:
                raise RuntimeError('invalid_operation')
            # A caller supplies no output path. Never remove an existing result.
            parent=STATE/'closed-restores'
            need(parent.is_dir() and not any(p.is_symlink() for p in (parent,*parent.parents)), 'restore_parent_invalid')
            st=parent.stat()
            need(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'restore_parent_invalid')
            output=parent/group
            output.mkdir(mode=0o700)
            quiet()
            result=b.registry.recover_locked(group,output)
            need(result.get('prepared') is True and result.get('ready_to_open') is False, 'invalid_recovery_result')
            # Native recovery's own private restore validates hashes/schema; also
            # prove all cabinet intents on the actual prepared dump, never source
            # only. Nothing here authorizes opening or retention after the lease.
            with tempfile.TemporaryDirectory(prefix='p-', dir=STATE/'work') as scratch:
                with pg._private(Path(scratch)) as (_, env, connect):
                    pg._run([pg.BIN/'createdb', 'cabinetcheck'], env)
                    pg._run([pg.BIN/'pg_restore', '--exit-on-error', '--no-owner', '--no-acl', '-d', 'cabinetcheck', Path(output)/'prepared/database.pgdump'], env)
                    with connect('cabinetcheck') as db:
                        _cabinet_snapshot(db, state['journal'][0])
            quiet()
            return dict(group_id=group,capture=capture,recovery=result,ready_to_open=False)
    finally:
        engine.dispose()


def main():
    try:
        args=sys.argv[1:]
        need(args==['capture'] or (len(args)==2 and args[0]=='restore' and re.fullmatch('[0-9a-f]{32}',args[1])), 'operation_not_qualified')
        result=run(args[0],args[1] if len(args)==2 else None)
        print(json.dumps({'state':'closed','action':args[0],'group_id':result.get('group_id'),'ready_to_open':False}))
    except Exception:
        # Never render exception text, URLs, credentials, data or subprocess stderr.
        print(json.dumps({'state': 'blocked', 'reason': 'operation_not_qualified'}))
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
