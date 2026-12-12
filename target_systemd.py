"""Unqualified target-systemd backend candidate; no enabled production CLI.

A concrete transport exists in systemd_real, but target completeness, admission
scope, masked-unit identity and backup-child cgroup are not production qualified.
The constructor deliberately refuses before Supervisor can create its lock file.
Tests patch that refusal ONLY against synthetic managers and mapped disposable
user-systemd units. R3's _qualified_authority_fence is neither invoked nor changed.

Manager contract below is intentionally stronger than systemctl show. In
particular it must independently authenticate the original unit identity even
while masked, and prove a child cgroup is empty after controller death. An
ordinary masked FragmentPath=/dev/null is NOT such proof. No such adapter or
production evidence is supplied; this is not a continuous writer fence.
"""

from window_supervisor import WindowError

TARGETS = (
    'example-web.service',
    'example-feedback.service',
    'example-rotation.service',
    'example-analytics.timer',
    'example-analytics.service',
    'example-erase.timer',
    'example-erase.service',
)


def _require_qualified_scope():
    # No flag, environment variable, CLI argument, or manager claim can enable it.
    raise WindowError('writer_admission_scope_unqualified')


class TargetSystemd:
    """Supervisor backend with fixed names and a deliberately closed gate.

    manager.identity(unit) returns exactly True only after independent proof of
    the expected manager-loaded identity (including drops-ins and aliases), or
    for a mask, durable original identity AND owned mask provenance. Unknown,
    read errors, missing units and foreign replacements must not return True.
    Foreign pre-existing masks are rejected: identity must prove an owned mask.
    manager.state returns {'active': active|inactive, 'mask':
    none|runtime|persistent}; transitions/failed/ambiguous state must fail.
    manager operations must be synchronous and idempotent and reject races.
    manager.child_empty must prove the *entire* independently discoverable child
    cgroup empty, not merely an exited PID or absent local process handle.
    These are requirements, not claims about any real systemd implementation.
    """

    targets = TARGETS

    def __init__(self, manager):
        _require_qualified_scope()
        self.manager = manager
        self._verify_all()

    @classmethod
    def for_recovery(cls, manager):
        # A slot can legitimately be absent until replay. Defer full validation
        # to the locked recovery path, after independently draining the child.
        _require_qualified_scope()
        backend = cls.__new__(cls)
        backend.manager = manager
        return backend

    def verify_recovery(self, baseline):
        verify = getattr(self.manager, 'verify_recovery', None)
        if verify is None:
            self._verify_all()
        else:
            verify(baseline)

    def _verify_all(self):
        batch = getattr(self.manager, 'verify_all', None)
        if batch is not None:
            batch(self.targets)
            return
        for unit in self.targets:
            if self.manager.identity(unit) is not True:
                raise WindowError('unknown_unit_identity: ' + unit)

    def _unit(self, unit):
        if unit not in self.targets:
            raise WindowError('unknown_unit')
        if self.manager.identity(unit) is not True:
            raise WindowError('unknown_unit_identity: ' + unit)

    def inspect(self, unit):
        self._unit(unit)
        state = self.manager.state(unit)
        if (
            type(state) is not dict
            or set(state) != {'active', 'mask'}
            or state['active'] not in ('active', 'inactive')
            or state['mask'] not in ('none', 'runtime', 'persistent')
        ):
            raise WindowError('unknown_unit_state: ' + unit)
        # A unit can be running while already masked. Restoring that state
        # would require temporarily removing a mask we did not create.
        if state['active'] == 'active' and state['mask'] != 'none':
            raise WindowError('active_masked_baseline_unsupported: ' + unit)
        return dict(state)

    def inspect_many(self):
        batch = getattr(self.manager, 'state_many', None)
        if batch is None:
            return {u: self.inspect(u) for u in self.targets}
        states = batch(self.targets)
        if type(states) is not dict or set(states) != set(self.targets):
            raise WindowError('unknown_unit_state')
        for unit, state in states.items():
            if (
                type(state) is not dict
                or set(state) != {'active', 'mask'}
                or state['active'] not in ('active', 'inactive')
                or state['mask'] not in ('none', 'runtime', 'persistent')
                or state['active'] == 'active'
                and state['mask'] != 'none'
            ):
                raise WindowError('unknown_unit_state: ' + unit)
        return states

    def stop(self, unit):
        state = self.inspect(unit)
        if state['active'] == 'active':
            self._unit(unit)
            self.manager.stop(unit)
        if self.inspect(unit)['active'] != 'inactive':
            raise WindowError('stop_failed: ' + unit)

    def mask(self, unit):
        state = self.inspect(unit)
        if state['active'] != 'inactive':
            raise WindowError('mask_active: ' + unit)
        if state['mask'] == 'none':
            self._unit(unit)
            self.manager.mask_runtime(unit)
        if self.inspect(unit)['mask'] not in ('runtime', 'persistent'):
            raise WindowError('mask_failed: ' + unit)

    def restore_mask(self, unit, mask):
        if unit not in self.targets:
            raise WindowError('unknown_unit')
        if mask not in ('none', 'runtime', 'persistent'):
            raise WindowError('invalid_baseline_mask')
        reconcile = getattr(self.manager, 'reconcile_mask', None)
        if reconcile is not None and mask == 'none':
            reconcile(unit)
        state = self.inspect(unit)
        if state['mask'] == mask:
            return
        # Only the temporary runtime mask we created may be removed; a foreign
        # persistent mask or a change between baseline and recovery is not ours.
        if state['mask'] == 'runtime' and mask == 'none':
            self._unit(unit)
            self.manager.unmask_runtime(unit)
        else:
            raise WindowError('mask_interference: ' + unit)
        if self.inspect(unit)['mask'] != mask:
            raise WindowError('restore_mask_failed: ' + unit)

    def restore_active(self, unit, active):
        if active not in ('active', 'inactive'):
            raise WindowError('invalid_baseline_active')
        state = self.inspect(unit)
        if state['active'] == active:
            return
        if active == 'active' and state['mask'] != 'none':
            raise WindowError('cannot_start_masked: ' + unit)
        self._unit(unit)
        (self.manager.start if active == 'active' else self.manager.stop)(unit)
        if self.inspect(unit)['active'] != active:
            raise WindowError('restore_active_failed: ' + unit)

    def check_lease(self):
        self._verify_all()
        self._require_lease()

    def check_window(self):
        states = self.inspect_many()
        if any(s != {'active': 'inactive', 'mask': 'runtime'} for s in states.values()):
            raise WindowError('window_lost')
        self._require_lease()

    def _require_lease(self):
        if self.manager.lease_held() is not True:
            raise WindowError('lease_lost')

    def preflight_start(self):
        # A new run must never adopt or stop another already-active backup.
        states = self.inspect_many()
        if any(state['mask'] != 'none' for state in states.values()):
            raise WindowError('preexisting_mask_unsupported')
        if self.manager.child_empty() is not True:
            raise WindowError('backup_child_not_empty')
        self._require_lease()

    def launch_child(self, action):
        self.check_lease()
        self.manager.launch_child(action)

    def wait_child(self, check):
        # Manager must repeatedly call check, stop child on loss, and wait for it.
        return self.manager.wait_child(check)

    def kill_child_tree(self):
        # Child ownership is checked independently by the manager. Do not
        # leave our backup running merely because a writer identity was lost.
        self.manager.kill_child_tree()

    def child_tree_empty(self):
        return self.manager.child_empty() is True


if __name__ == '__main__':
    raise SystemExit('disabled: unqualified target backend; no production operations')