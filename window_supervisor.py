#!/usr/bin/env python3
"""Unqualified cold-window orchestration core. No production backend exists.

This is NOT an authority fence. Only controlled synthetic backends may use it.
The script entry point always refuses to operate.
"""

import fcntl
import json
import os
import stat
import secrets
from contextlib import contextmanager
from pathlib import Path


class WindowError(RuntimeError):
    pass


def atomic_write_new(directory, target, payload, syncdir):
    tmp = directory / ('.' + target.name + '.' + secrets.token_hex(16) + '.tmp')
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            with os.fdopen(fd, 'wb', closefd=False) as f:
                f.write(payload)
                f.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        os.link(tmp, target, follow_symlinks=False)
        syncdir()
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        syncdir()


def repair_published_link(directory, target, fd, syncdir):
    # Only remove the exact helper-created name pointing to this same inode.
    st = os.fstat(fd)
    if st.st_nlink != 2:
        return
    prefix = '.' + target.name + '.'
    matches = []
    for path in directory.iterdir():
        if path.name.startswith(prefix) and path.name.endswith('.tmp'):
            suffix = path.name[len(prefix) : -4]
            if len(suffix) == 32 and all(c in '0123456789abcdef' for c in suffix):
                s = path.lstat()
                if stat.S_ISREG(s.st_mode) and (s.st_dev, s.st_ino) == (st.st_dev, st.st_ino):
                    matches.append(path)
    if len(matches) == 1:
        matches[0].unlink()
        syncdir()


class Supervisor:
    """The backend contract and limitations are in SECTION6-MATRIX.ru.md.

    Directory must be private and stable. The fixed target tuple is compiled into
    the *backend*, not taken from CLI input. Its completeness is not established.
    """

    def __init__(self, directory, backend):
        self.directory = Path(directory)
        self.backend = backend
        info = self.directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise WindowError('unsafe_state_directory')
        self.targets = tuple(backend.targets)
        if (
            not self.targets
            or len(set(self.targets)) != len(self.targets)
            or any(
                not isinstance(x, str) or '/' in x or not x.endswith(('.service', '.timer'))
                for x in self.targets
            )
        ):
            raise WindowError('invalid_target_set')
        self.state = self.directory / 'baseline.json'

    @contextmanager
    def _locked(self):
        fd = os.open(
            self.directory / 'supervisor.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
        )
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
            ):
                raise WindowError('unsafe_lock')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def _syncdir(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _validate(self, data):
        if (
            type(data) is not dict
            or set(data) != {'version', 'units'}
            or data['version'] != 1
            or type(data['units']) is not dict
            or set(data['units']) != set(self.targets)
        ):
            raise WindowError('invalid_baseline')
        for value in data['units'].values():
            if (
                type(value) is not dict
                or set(value) != {'active', 'mask'}
                or value['active'] not in ('active', 'inactive')
                or value['mask'] not in ('none', 'runtime', 'persistent')
            ):
                raise WindowError('invalid_baseline')
        return data

    def _persist(self, data):
        payload = json.dumps(self._validate(data), sort_keys=True, separators=(',', ':')).encode()
        atomic_write_new(self.directory, self.state, payload, self._syncdir)

    def _read(self):
        fd = os.open(self.state, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600:
                repair_published_link(self.directory, self.state, fd, self._syncdir)
                st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
                or st.st_size > 65536
            ):
                raise WindowError('unsafe_baseline')
            with os.fdopen(fd, 'rb', closefd=False) as f:
                return self._validate(json.load(f))
        finally:
            os.close(fd)

    def _snapshot(self):
        batch = getattr(self.backend, 'inspect_many', None)
        units = batch() if batch else {u: self.backend.inspect(u) for u in self.targets}
        return {'version': 1, 'units': units}

    def _restore(self, baseline):
        # Never unmask/start anything until the complete capture subtree is dead.
        self.backend.kill_child_tree()
        if not self.backend.child_tree_empty():
            raise WindowError('child_tree_not_empty')
        verify = getattr(self.backend, 'verify_recovery', None)
        if verify is not None:
            verify(baseline['units'])
        elif hasattr(self.backend, '_verify_all'):
            self.backend._verify_all()
        # Backend must make each operation idempotent and detect interference.
        for u in self.targets:
            self.backend.restore_mask(u, baseline['units'][u]['mask'])
        for u in sorted(self.targets, key=lambda x: x.endswith('.timer')):
            self.backend.restore_active(u, baseline['units'][u]['active'])
        if self._snapshot() != baseline:
            raise WindowError('baseline_restore_failed')
        os.unlink(self.state)
        self._syncdir()

    def recover(self):
        """Separate recovery invocation; absence/corruption is not success."""
        with self._locked():
            baseline = self._read()
            self._restore(baseline)

    def run(self, action):
        """Run backend child; restore after completion or ordinary exceptions.

        Backend must itself monitor child liveness/lease loss while wait_child
        runs. Controller death requires independent recover() after cgroup drain.
        """
        with self._locked():
            if os.path.lexists(self.state):
                raise WindowError('unrecovered_baseline_exists')
            preflight = getattr(self.backend, 'preflight_start', None)
            if preflight is not None:
                preflight()
            baseline = self._validate(self._snapshot())
            self._persist(baseline)
            try:
                # Timers first to avoid enqueuing new work while stopping.
                for u in sorted(self.targets, key=lambda x: not x.endswith('.timer')):
                    self.backend.stop(u)
                for u in self.targets:
                    self.backend.mask(u)
                self.assert_window()
                self.backend.launch_child(action)
                result = self.backend.wait_child(self.assert_window)
                if result != 0:
                    raise WindowError('child_failed')
                self.assert_window()
            finally:
                self._restore(baseline)
            return result

    def assert_window(self):
        """Point-in-time check only, never a proof of continuous exclusion."""
        if hasattr(self.backend, 'check_window'):
            self.backend.check_window()
            return
        batch = getattr(self.backend, 'inspect_many', None)
        states = batch() if batch is not None else {u: self.backend.inspect(u) for u in self.targets}
        for u in self.targets:
            state = states[u]
            if state['active'] != 'inactive' or state['mask'] not in ('runtime', 'persistent'):
                raise WindowError('window_lost')
        self.backend.check_lease()


if __name__ == '__main__':
    raise SystemExit('disabled: no qualified production backend or authority fence')