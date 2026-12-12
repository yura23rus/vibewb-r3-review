#!/usr/bin/env python3
"""Disposable mapped user-manager recovery; no system units or real data.

The scope and lease are synthetic only in isolated fixture workers. State,
child handling, mask provenance, replay and supervision use the real classes.
"""

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import systemd_real as real
import target_systemd as target
from window_supervisor import Supervisor

HERE = Path(__file__).resolve().parent
SCRIPT = Path(__file__).resolve()
SCRATCH = Path(tempfile.gettempdir())
ENABLED = os.environ.get('SECTION6_USER_TESTS') == '1'


def systemctl(*args):
    p = subprocess.run(['/usr/bin/systemctl', '--user', *args], text=True, capture_output=True, timeout=30)
    if p.returncode:
        raise RuntimeError('user systemctl failed: ' + repr(args) + ': ' + p.stderr)
    return p.stdout.strip()


class UserCtl(real.Systemctl):
    """Only translate the fixed logical names to this fixture's random names."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.shows = 0

    def _invoke(self, args):
        if args[0] == 'show':
            self.shows += 1
        return systemctl(*(self.mapping.get(x, x) for x in args))

    def mask_path(self, unit):
        self._allow(unit)
        return Path('/run/user') / str(os.getuid()) / 'systemd/user' / self.mapping[unit]

    def _child_bus(self, dbus):
        address = f'unix:path=/run/user/{os.getuid()}/bus'
        return dbus.bus.BusConnection(address), self.mapping[real.CHILD]

    def check_layout(self, unit, source):
        if source.name != self.mapping[unit] or source.parent.parent != SCRATCH:
            raise RuntimeError('invalid_fixture_source')


def provision(ledger, runtime, source):
    # Provision once, never as part of replay. Refuse existing names.
    name = runtime.name
    slot = ledger / name
    original = ledger / ('.source-' + name)
    mask = ledger / ('.mask-' + name)
    original.symlink_to(source)
    mask.symlink_to('/dev/null')
    os.link(original, slot, follow_symlinks=False)
    runtime.symlink_to(slot)
    return {
        key: [path.lstat().st_dev, path.lstat().st_ino]
        for key, path in [('directory', ledger), ('runtime', runtime), ('source', original), ('mask', mask)]
    }


def crash(point):
    print('FAULT:' + point, flush=True)
    os.kill(os.getpid(), signal.SIGKILL)


class Hooks:
    """Delegating observer; never simulates backend state or manager operations."""

    def __init__(self, backend, fault):
        self.backend, self.fault = backend, fault
        self.targets = backend.targets
        self.stops = self.masks = self.restores = 0

    def __getattr__(self, name):
        return getattr(self.backend, name)

    def stop(self, unit):
        if self.stops == 0 and self.fault == 'after-baseline':
            crash(self.fault)
        self.backend.stop(unit)
        self.stops += 1
        if self.stops == 2 and self.fault == 'after-timer-stop':
            crash(self.fault)
        if self.stops == 3 and self.fault == 'after-writer-stop':
            crash(self.fault)

    def mask(self, unit):
        self.backend.mask(unit)
        self.masks += 1
        if self.masks == 1 and self.fault == 'after-first-mask':
            crash(self.fault)
        if self.masks == len(self.targets) and self.fault == 'after-all-masks':
            crash(self.fault)

    def check_window(self):
        ctl = self.backend.manager.ctl
        before = ctl.shows
        self.backend.check_window()
        if ctl.shows - before != 1:
            raise AssertionError('window must use a single batch')

    def launch_child(self, action):
        self.backend.launch_child(action)
        if self.fault in ('after-child-start', 'during-copy'):
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                partial = self.backend.manager.root.parent / 'partial.bin'
                copying = partial.exists() and partial.stat().st_size > 0
                if self.fault != 'during-copy' or copying:
                    if self.backend.manager.ctl.show(real.CHILD, 'ActiveState') == 'active':
                        crash(self.fault)
                time.sleep(0.05)
            raise RuntimeError('child never became active')

    def restore_mask(self, unit, mask):
        if not self.backend.child_tree_empty():
            raise AssertionError('restore_mask before child cgroup drained')
        self.backend.restore_mask(unit, mask)
        self.restores += 1
        if self.restores == 1 and self.fault == 'during-recovery':
            crash(self.fault)

    def restore_active(self, unit, active):
        self.backend.restore_active(unit, active)
        if self.fault == 'during-restart' and active == 'active':
            crash(self.fault)


def load_config(root):
    root = Path(root)
    st = root.lstat()
    if (
        root.parent.resolve() != SCRATCH.resolve()
        or root.is_symlink()
        or not root.name.startswith('section6a-recovery-')
        or not stat.S_ISDIR(st.st_mode)
        or st.st_uid != os.geteuid()
        or stat.S_IMODE(st.st_mode) != 0o700
    ):
        raise RuntimeError('unsafe fixture directory')
    config = root / 'config.json'
    if not stat.S_ISREG(config.lstat().st_mode):
        raise RuntimeError('unsafe fixture configuration')
    cfg = json.loads(config.read_text())
    token = cfg['token']
    if len(token) != 32 or any(c not in '0123456789abcdef' for c in token):
        raise RuntimeError('invalid fixture token')
    names = (*target.TARGETS, real.CHILD)
    mapping = {
        u: 's6-test-' + token + '-' + str(i) + ('.timer' if u.endswith('.timer') else '.service')
        for i, u in enumerate(names)
    }
    if cfg['mapping'] != mapping:
        raise RuntimeError('invalid fixture mapping')
    pins = {
        u: {'fragment': str(root / mapping[u]), 'sha256': cfg['hashes'][u], 'dropins': {}} for u in names
    }
    for unit in target.TARGETS:
        pins[unit]['route'] = cfg['routes'][unit]
    return cfg, mapping, pins


def worker(root, mode, fault):
    root = Path(root)
    _, mapping, pins = load_config(root)
    ctl = UserCtl(mapping)
    manager = real.VerifiedManager(ctl, pins, root / 'ledger')
    # Deliberately patch only the otherwise closed fixture gate and synthetic lease.
    with (
        patch.object(target, '_require_qualified_scope'),
        patch.object(manager, 'lease_held', return_value=True),
    ):
        backend = (
            target.TargetSystemd.for_recovery(manager)
            if mode == 'recover'
            else target.TargetSystemd(manager)
        )
        hooks = Hooks(backend, fault)
        sup = Supervisor(root / 'state', hooks)
        record, attach, detach = manager._record, manager._attach, manager._detach

        def observe_record(unit):
            record(unit)
            if unit == target.TARGETS[0] and fault == 'wal-after-record':
                crash(fault)

        def observe_attach(unit, position):
            attach(unit, position)
            point = 'wal-after-mask' if position == 'mask' else 'wal-after-link'
            if unit == target.TARGETS[0] and fault == point:
                crash(point)

        def observe_detach(unit, position):
            detach(unit, position)
            point = 'wal-after-unmask' if position == 'mask' else 'wal-after-detach'
            if unit == target.TARGETS[0] and fault == point:
                crash(point)

        link = os.link

        def observe_publication(src, dst, **kwargs):
            link(src, dst, **kwargs)
            if (fault == 'baseline-published' and Path(dst) == sup.state) or (
                fault == 'wal-published' and Path(dst) == manager._record_path(target.TARGETS[0])
            ):
                crash(fault)

        with (
            patch.object(os, 'link', observe_publication),
            patch.object(manager, '_record', observe_record),
            patch.object(manager, '_attach', observe_attach),
            patch.object(manager, '_detach', observe_detach),
        ):
            if mode == 'run':
                sup.run('capture')
            elif mode == 'recover':
                sup.recover()
                (root / 'recovered').touch()
            else:
                raise ValueError('bad mode')


@unittest.skipUnless(ENABLED, 'explicit SECTION6_USER_TESTS=1 opt-in required')
class RecoveryE2E(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='section6a-recovery-', dir=SCRATCH))
        os.chmod(self.root, 0o700)
        self.created = []
        if not all(c.isascii() and (c.isalnum() or c in '/_.-') for c in str(self.root) + str(SCRIPT)):
            shutil.rmtree(self.root)
            self.fail('fixture paths must be simple absolute paths')
        self.addCleanup(self.cleanup_fixture)
        for name in ('state', 'ledger'):
            (self.root / name).mkdir(mode=0o700)
        token = uuid.uuid4().hex
        names = (*target.TARGETS, real.CHILD)
        self.mapping = {
            u: 's6-test-' + token + '-' + str(i) + ('.timer' if u.endswith('.timer') else '.service')
            for i, u in enumerate(names)
        }
        self.controller = 's6-test-' + token + '-controller.service'
        self.recovery = 's6-test-' + token + '-recovery.service'
        self.unitdir = Path('/run/user') / str(os.getuid()) / 'systemd/user'
        self.sources = {u: self.root / m for u, m in self.mapping.items()}
        self.extra_sources = {u: self.root / u for u in (self.controller, self.recovery)}
        allnames = list(self.mapping.values()) + [self.controller, self.recovery]
        for name in allnames:
            if (
                os.path.lexists(self.unitdir / name)
                or self.prop(name, 'LoadState') != 'not-found'
                or self.prop(name, 'ActiveState') != 'inactive'
            ):
                raise RuntimeError('unit collision: ' + name)
        for u in names:
            if u.endswith('.timer'):
                partner = u.removesuffix('.timer') + '.service'
                text = '[Timer]\nOnActiveSec=1h\nUnit=' + self.mapping[partner] + '\n'
            elif u == real.CHILD and self._testMethodName == 'test_incremental_backup':
                (self.root / 'src.bin').write_bytes(b'SYNTHETIC' * 1000000)
                text = (
                    '[Service]\nType=simple\nKillMode=control-group\nDelegate=no\n'
                    f'ExecStart=/usr/bin/python3 -B {HERE}/fixture_backup.py '
                    f'{self.root}/src.bin {self.root}/partial.bin\n'
                )
            elif u == real.CHILD:
                # Presence of this file selects a real failing child invocation.
                text = (
                    '[Service]\nType=simple\nKillMode=control-group\nDelegate=no\n'
                    'ExecStart=/usr/bin/python3 -c "import pathlib,time,sys; '
                    "sys.exit(1) if pathlib.Path('"
                    + str(self.root / 'exit1')
                    + "').exists() else (sys.exit(0) if pathlib.Path('"
                    + str(self.root / 'exit0')
                    + '\').exists() else time.sleep(3600))"\n'
                )
            else:
                text = '[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n'
            self.sources[u].write_text(text)
        hashes = {u: hashlib.sha256(self.sources[u].read_bytes()).hexdigest() for u in names}
        routes = {}
        # OnFailure is attached only to the fixture controller, not the manager.
        cmd = (
            '/usr/bin/env -u TMPDIR TEMP='
            + str(SCRATCH)
            + ' /usr/bin/python3 -B '
            + str(SCRIPT)
            + ' worker '
            + str(self.root)
        )
        self.extra_sources[self.recovery].write_text(
            '[Service]\nType=oneshot\nExecStart=' + cmd + ' recover none\n'
        )
        self.extra_sources[self.controller].write_text(
            '[Unit]\nOnFailure='
            + self.recovery
            + '\n[Service]\nType=oneshot\nExecStart='
            + cmd
            + ' run after-child-start\n'
        )
        for unit in target.TARGETS:
            name = self.mapping[unit]
            routes[unit] = provision(self.root / 'ledger', self.unitdir / name, self.sources[unit])
            self.created.append((name, self.root / 'ledger' / name))
        (self.root / 'config.json').write_text(
            json.dumps({'token': token, 'mapping': self.mapping, 'hashes': hashes, 'routes': routes})
        )
        self.initial_links = {p.name: p.lstat().st_ino for p in (self.root / 'ledger').iterdir()}
        for name, src in [
            (self.mapping[real.CHILD], self.sources[real.CHILD]),
            *self.extra_sources.items(),
        ]:
            os.symlink(str(src), self.unitdir / name)
            self.created.append((name, src))
        systemctl('daemon-reload')
        for u in (target.TARGETS[0], target.TARGETS[2], target.TARGETS[3]):
            systemctl('start', self.mapping[u])
        self.baseline = self.snapshot()
        self.assertEqual({s['active'] for s in self.baseline.values()}, {'active', 'inactive'})
        self.assertTrue(all(s['mask'] == 'none' for s in self.baseline.values()))

    def prop(self, unit, key):
        return systemctl('show', unit, '--value', '--property=' + key)

    def snapshot(self):
        result = {}
        for u, name in self.mapping.items():
            if u == real.CHILD:
                continue
            load = self.prop(name, 'LoadState')
            self.assertIn(load, ('loaded', 'masked'))
            result[u] = {
                'active': self.prop(name, 'ActiveState'),
                'mask': 'runtime' if load == 'masked' else 'none',
            }
        return result

    def run_worker(self, mode, fault='none', expected=0):
        p = subprocess.run(
            [sys.executable, '-B', str(SCRIPT), 'worker', str(self.root), mode, fault],
            capture_output=True,
            text=True,
            timeout=180,
            start_new_session=True,
        )
        self.assertEqual(p.returncode, expected, (mode, fault, p.stdout, p.stderr))
        if expected == -signal.SIGKILL:
            self.assertIn('FAULT:' + fault, p.stdout)
        return p

    def assert_restored(self):
        self.assertEqual(self.snapshot(), self.baseline)
        child = self.mapping[real.CHILD]
        self.assertEqual(self.prop(child, 'ActiveState'), 'inactive')
        self.assertEqual(self.prop(child, 'MainPID'), '0')
        group = self.prop(child, 'ControlGroup')
        if group:
            events = Path('/sys/fs/cgroup') / group.lstrip('/') / 'cgroup.events'
            self.assertEqual(
                dict(line.split() for line in events.read_text().splitlines())['populated'], '0'
            )
        self.assertFalse((self.root / 'state/baseline.json').exists())
        self.assertEqual(
            {p.name: p.lstat().st_ino for p in (self.root / 'ledger').iterdir()}, self.initial_links
        )
        self.assertEqual({p.name for p in (self.root / 'state').iterdir()}, {'supervisor.lock'})
        for name, src in self.created:
            self.assertTrue((self.unitdir / name).is_symlink())
            self.assertEqual(os.readlink(self.unitdir / name), str(src))

    def test_incremental_backup(self):
        self.run_worker('run', 'during-copy', -signal.SIGKILL)
        partial = self.root / 'partial.bin'
        self.assertGreater(partial.stat().st_size, 0)
        self.assertEqual(self.prop(self.mapping[real.CHILD], 'ActiveState'), 'active')
        self.run_worker('recover')
        data = partial.read_bytes()
        original = (self.root / 'src.bin').read_bytes()
        self.assertLess(len(data), len(original))
        self.assertEqual(data, original[: len(data)])
        self.assert_restored()
        self.assertEqual(partial.read_bytes(), data)

    def test_publication_recovery(self):
        for point in ('baseline-published', 'wal-published'):
            self.run_worker('run', point, -signal.SIGKILL)
            path = (
                self.root / 'state/baseline.json'
                if point == 'baseline-published'
                else self.root / 'ledger' / ('mask-' + target.TARGETS[0] + '.json')
            )
            self.assertEqual(path.lstat().st_nlink, 2)
            self.run_worker('recover')
            self.assert_restored()

    def test_six_controller_crashes(self):
        for point in (
            'after-baseline',
            'after-timer-stop',
            'after-writer-stop',
            'after-first-mask',
            'after-all-masks',
            'after-child-start',
        ):
            self.run_worker('run', point, -signal.SIGKILL)
            self.assertTrue((self.root / 'state/baseline.json').is_file(), point)
            self.run_worker('recover')
            self.assert_restored()

    def test_recovery_crashes(self):
        for point in ('during-recovery', 'during-restart'):
            self.run_worker('run', 'after-child-start', -signal.SIGKILL)
            self.run_worker('recover', point, -signal.SIGKILL)
            self.assertTrue((self.root / 'state/baseline.json').is_file(), point)
            self.run_worker('recover')
            self.assert_restored()

    def test_wal_crashes(self):
        for point in (
            'wal-after-record',
            'wal-after-detach',
            'wal-after-mask',
            'wal-after-unmask',
            'wal-after-link',
        ):
            if point in ('wal-after-unmask', 'wal-after-link'):
                (self.root / 'exit0').touch()
            self.run_worker('run', point, -signal.SIGKILL)
            (self.root / 'exit0').unlink(missing_ok=True)
            self.assertTrue(
                (self.root / 'ledger' / ('mask-' + target.TARGETS[0] + '.json')).is_file(), point
            )
            if point in ('wal-after-unmask', 'wal-after-detach'):
                systemctl('daemon-reload')
                self.assertEqual(self.prop(self.mapping[target.TARGETS[0]], 'LoadState'), 'not-found')
            self.run_worker('recover')
            self.assert_restored()

    def test_preflight_guards(self):
        _, mapping, pins = load_config(self.root)
        ctl = UserCtl(mapping)
        ledger = self.root / 'ledger'
        manager = real.VerifiedManager(ctl, pins, ledger)
        unit = target.TARGETS[0]
        wrong = {**pins, unit: {**pins[unit], 'sha256': '0' * 64}}
        with patch.object(target, '_require_qualified_scope'):
            with self.assertRaisesRegex(real.WindowError, 'unknown_unit_identity'):
                target.TargetSystemd(real.VerifiedManager(ctl, wrong, ledger))
            backend = target.TargetSystemd(manager)
            pending = manager._record_path(unit)
            pending.symlink_to(self.root / 'missing')
            try:
                with self.assertRaisesRegex(real.WindowError, 'unresolved_mask_record'):
                    backend.preflight_start()
            finally:
                pending.unlink()
            with self.assertRaisesRegex(real.WindowError, 'lease_lost'):
                backend.preflight_start()
        self.assertEqual(self.snapshot(), self.baseline)
        self.assertFalse((self.root / 'state/baseline.json').exists())

    def test_child_exit0(self):
        (self.root / 'exit0').touch()
        self.run_worker('run')
        self.assert_restored()

    def test_child_exit1(self):
        (self.root / 'exit1').touch()
        p = subprocess.run(
            [sys.executable, '-B', str(SCRIPT), 'worker', str(self.root), 'run', 'none'],
            capture_output=True,
            text=True,
            timeout=180,
            start_new_session=True,
        )
        self.assertNotEqual(p.returncode, 0, (p.stdout, p.stderr))
        self.assertTrue(p.stderr.rstrip().endswith('WindowError: child_failed'), p.stderr)
        self.assert_restored()

    def test_onfailure(self):
        systemctl('start', '--no-block', self.controller)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            result = self.prop(self.recovery, 'Result')
            active = self.prop(self.recovery, 'ActiveState')
            if active == 'failed':
                self.fail('OnFailure worker failed')
            if (self.root / 'recovered').exists() and active == 'inactive':
                self.assertEqual(result, 'success')
                break
            time.sleep(0.2)
        else:
            self.fail('OnFailure recovery did not finish')
        self.assertEqual(self.prop(self.controller, 'Result'), 'signal')
        self.assert_restored()

    def cleanup_fixture(self):
        # Only unlink static fixture routes; never remove a shared mask.
        errors = []
        for name, src in reversed(self.created):
            try:
                link = self.unitdir / name
                if os.path.lexists(link) and not link.is_symlink():
                    raise RuntimeError('foreign link: ' + name)
                dest = os.readlink(link) if link.is_symlink() else None
                if dest != str(src):
                    raise RuntimeError('refusing cleanup of unproven mask or foreign link: ' + name)
                if self.prop(name, 'ActiveState') not in ('inactive', 'failed'):
                    systemctl('stop', name)
                if self.prop(name, 'ActiveState') == 'failed':
                    systemctl('reset-failed', name)
                link.unlink()
            except Exception as exc:
                errors.append(repr(exc))
        if self.created:
            try:
                systemctl('daemon-reload')
                for name, _ in self.created:
                    if (
                        os.path.lexists(self.unitdir / name)
                        or self.prop(name, 'LoadState') != 'not-found'
                        or self.prop(name, 'ActiveState') != 'inactive'
                    ):
                        raise RuntimeError('unit cleanup not confirmed: ' + name)
            except Exception as exc:
                errors.append(repr(exc))
        if errors:
            raise RuntimeError('fixture preserved at ' + str(self.root) + ': ' + '; '.join(errors))
        shutil.rmtree(self.root)


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == 'worker':
        worker(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        unittest.main()