"""Candidate per-ID lock set. Not an admission fence or production entrypoint.

Caller must have established and retained a separately verified closed writer
boundary before constructing this lock set. This module does not stop or mask
services, exclude new IDs, protect the cabinet journal, or supervise a crash.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import text
from app.services.account_deletion import account_operation
from app.services.cabinet_deletion import cabinet_operation
from app.services.rotation import _rotation_lock
from app.services.single_stage_generation import _experiment_lock
from app.services.media_write_admission import media_write_admission
from app.services.account_erasure_jobs import _worker
from app.services.account_copy_groups import inventory_fence


@dataclass(frozen=True)
class Ids:
    users: tuple[int, ...]
    cabinets: tuple[int, ...]
    experiments: tuple[int, ...]
    nm_ids: tuple[int, ...]


def _ids(engine):
    with engine.connect() as conn:
        def one(sql):
            values=tuple(conn.execute(text(sql)).scalars())
            if any(type(x) is not int or x<=0 for x in values):
                raise ValueError('invalid_native_id')
            return values
        return Ids(one('SELECT id FROM public.local_users ORDER BY id'),
                   one('SELECT id FROM public.cabinets ORDER BY id'),
                   one('SELECT id FROM public.experiments ORDER BY id'),
                   one('SELECT DISTINCT nm_id FROM public.experiments WHERE nm_id IS NOT NULL ORDER BY nm_id'))


@contextmanager
def hold_known_ids(settings, engine):
    """Hold existing native locks; caller must exclude new writes independently.

    Locks are held in this process across the caller's entire `with` body.
    Any acquisition or post-acquisition ID mismatch fails without yielding.
    The inventory and worker locks are non-reentrant: use the native
    capture_locked/recover_locked APIs within this context, not wrappers
    which re-acquire these locks.
    """
    storage=Path(settings.storage_root)
    with ExitStack() as stack:
        stack.enter_context(_worker(settings))
        stack.enter_context(inventory_fence(settings.account_copy_manifest))
        before=_ids(engine)
        for uid in before.users:
            stack.enter_context(account_operation(storage,uid,exclusive=True))
        for cid in before.cabinets:
            stack.enter_context(cabinet_operation(storage,cid,exclusive=True))
        for nm in before.nm_ids:
            stack.enter_context(_rotation_lock(nm,storage/'.rotation-locks'))
        for eid in before.experiments:
            stack.enter_context(_experiment_lock(storage,eid))
        for nm in before.nm_ids:
            stack.enter_context(media_write_admission(nm,storage/'.media-admission-locks',blocking=False))
        after=_ids(engine)
        if after!=before:
            raise RuntimeError('native_id_set_changed_during_lock_acquisition')
        yield before
