"""Concrete systemd transport; NOT an approved production authority fence.

The target backend's scope gate remains closed. Systemd operations here are
restricted to its compiled units and one fixed child. The fixture injects a
user-systemd name mapper, never the system manager. Pins must originate in a
separately authenticated owner inventory; a pin is not evidence of completeness.
"""

import hashlib
import importlib
import json
import os
import shlex
import stat
import subprocess
import time
from pathlib import Path

import target_systemd
from target_systemd import TARGETS
from window_supervisor import WindowError, atomic_write_new, repair_published_link

CHILD = 'example-cold-capture.service'


class Systemctl:
    """Fixed system-manager command transport; no shell or arbitrary unit names."""

    def _invoke(self, args):
        try:
            proc = subprocess.run(
                ['/usr/bin/systemctl', '--system', *args], capture_output=True, text=True, timeout=30
            )
        except subprocess.TimeoutExpired as exc:
            raise WindowError('systemctl_timeout:' + args[0]) from exc
        if proc.returncode:
            raise WindowError('systemctl_failed:' + args[0])
        return proc.stdout.strip()

    def _allow(self, unit):
        if unit not in (*TARGETS, CHILD):
            raise WindowError('unknown_unit')

    def show(self, unit, key):
        self._allow(unit)
        if key not in (
            'LoadState',
            'ActiveState',
            'FragmentPath',
            'DropInPaths',
            'MainPID',
            'ControlGroup',
            'KillMode',
            'Delegate',
            'Result',
            'ExecMainStatus',
            'ExecMainCode',
            'InvocationID',
        ):
            raise WindowError('unknown_property')
        return self._invoke(['show', unit, '--value', '--property=' + key])

    def show_many(self, units, properties):
        units = tuple(units)
        properties = tuple(properties)
        allowed = {
            'LoadState',
            'ActiveState',
            'FragmentPath',
            'DropInPaths',
            'MainPID',
            'ControlGroup',
            'KillMode',
            'Delegate',
            'Result',
            'ExecMainStatus',
            'ExecMainCode',
            'InvocationID',
        }
        if not units or len(set(units)) != len(units) or not properties or not set(properties) <= allowed:
            raise WindowError('invalid_show_many')
        for unit in units:
            self._allow(unit)
        raw = self._invoke(
            ['show', *units, '--all', '--property=Id', *[f'--property={x}' for x in properties]]
        )
        blocks = raw.split('\n\n')
        byid = {}
        for block in blocks:
            values = {}
            for line in block.splitlines():
                if '=' not in line:
                    raise WindowError('invalid_systemctl_output')
                key, value = line.split('=', 1)
                if key in values:
                    raise WindowError('invalid_systemctl_output')
                values[key] = value
            identity = values.pop('Id', None)
            if not identity or identity in byid or set(values) != set(properties):
                raise WindowError('invalid_systemctl_output')
            byid[identity] = values
        mapping = getattr(self, 'mapping', {})
        expected = [mapping.get(unit, unit) for unit in units]
        if len(byid) != len(units) or set(byid) != set(expected):
            raise WindowError('invalid_systemctl_output')
        return {unit: byid[name] for unit, name in zip(units, expected)}

    def _child_bus(self, dbus):
        return dbus.SystemBus(private=True), CHILD

    def _retain_child(self):
        target_systemd._require_qualified_scope()
        # A completed service may be garbage-collected before the next poll.
        # RefUnit is scoped to this private connection and released on death.
        if getattr(self, '_reference', None) is not None:
            raise WindowError('child_already_referenced')
        try:
            dbus = importlib.import_module('dbus')
        except ImportError as exc:
            raise WindowError('child_reference_unavailable') from exc
        bus = None
        try:
            bus, name = self._child_bus(dbus)
            manager = bus.get_object(
                'org.freedesktop.systemd1', '/org/freedesktop/systemd1', introspect=False
            )
            manager.RefUnit(
                name, dbus_interface='org.freedesktop.systemd1.Manager', signature='s', timeout=10
            )
        except dbus.DBusException as exc:
            if bus is not None:
                bus.close()
            raise WindowError('child_reference_failed') from exc
        self._reference = bus

    def action(self, op, unit):
        # Direct manager use must not bypass the unqualified target-scope gate.
        target_systemd._require_qualified_scope()
        self._allow(unit)
        actions = {
            'stop': ['stop'],
            'start': ['start'],
            'start_child': ['start', '--no-block'],
            'reset_failed': ['reset-failed'],
        }
        if op not in actions:
            raise WindowError('unknown_action')
        if op == 'start_child':
            if unit != CHILD:
                raise WindowError('unknown_child')
            self._retain_child()
        try:
            self._invoke(actions[op] + [unit])
        finally:
            reference = getattr(self, '_reference', None)
            if op == 'stop' and unit == CHILD and reference is not None:
                reference.close()
                self._reference = None

    def reload(self):
        target_systemd._require_qualified_scope()
        self._invoke(['daemon-reload'])

    def check_layout(self, unit, source):
        self._allow(unit)
        if source not in (
            Path('/usr/local/lib/systemd/system') / unit,
            Path('/usr/lib/systemd/system') / unit,
        ):
            raise WindowError('unqualified_fragment_location:' + unit)
        try:
            (Path('/etc/systemd/system') / unit).lstat()
        except FileNotFoundError:
            return
        else:
            raise WindowError('higher_priority_fragment:' + unit)

    def mask_path(self, unit):
        self._allow(unit)
        return Path('/run/systemd/system') / unit


class VerifiedManager:
    """Systemd backend with pinned units and durable provenance of our masks.

    Unit pins are {name: {'fragment': absolute path, 'sha256': digest,
    'dropins': {absolute path: digest}}. This validates identity, not admission
    inventory. Existing masks without our durable provenance are unqualified.
    Targets additionally require a separately provisioned 'route' pin. The
    ledger is a stable, private namespace exclusively writable by the controller,
    never a systemd search directory. The shared runtime name is read-only here.
    Directory mode alone does not establish writer exclusivity; scope stays shut.
    """

    def __init__(self, ctl, pins, state):
        self.ctl = ctl
        self.pins = pins
        self.root = Path(state)
        st = self.root.lstat()
        if (
            self.root.resolve(strict=True) != self.root
            or not stat.S_ISDIR(st.st_mode)
            or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o700
        ):
            raise WindowError('unsafe_mask_ledger')
        if set(pins) != set((*TARGETS, CHILD)):
            raise WindowError('incomplete_unit_pins')
        for pin in pins.values():
            if (
                type(pin) is not dict
                or set(pin) - {'route'} != {'fragment', 'sha256', 'dropins'}
                or not Path(pin['fragment']).is_absolute()
                or type(pin['dropins']) is not dict
            ):
                raise WindowError('invalid_unit_pin')

    @staticmethod
    def _hash(path):
        p = Path(path)
        if not p.is_absolute() or not p.is_file():
            raise WindowError('unit_pin_unavailable')
        with p.open('rb') as f:
            return hashlib.file_digest(f, 'sha256').hexdigest()

    def _pin_ok(self, unit):
        pin = self.pins[unit]
        try:
            if self._hash(pin['fragment']) != pin['sha256']:
                return False
            return all(self._hash(p) == h for p, h in pin['dropins'].items())
        except (WindowError, OSError):
            return False

    def _record_path(self, unit):
        return self.root / ('mask-' + unit + '.json')

    def _read_record(self, unit, *, repair=False):
        path = self._record_path(unit)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if (
                repair
                and stat.S_ISREG(st.st_mode)
                and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o600
            ):
                repair_published_link(self.root, path, fd, self._fsync)
                st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
                or st.st_size > 65536
            ):
                raise WindowError('unsafe_mask_record')
            with os.fdopen(fd, 'r', closefd=False) as f:
                value = json.load(f)
        finally:
            os.close(fd)
        if type(value) is not dict or value != self._record_data(unit):
            raise WindowError('invalid_mask_record:' + unit)
        return value

    def _record_data(self, unit):
        pin = self.pins[unit]
        return dict(
            version=2,
            unit=unit,
            original_link=pin['fragment'],
            sha256=pin['sha256'],
            dropins=pin['dropins'],
            route=pin['route'],
        )

    def _paths(self, unit):
        if unit not in TARGETS:
            raise WindowError('unknown_unit')
        name = self.ctl.mask_path(unit).name
        return self.root / name, self.root / ('.source-' + name), self.root / ('.mask-' + name)

    def _position(self, unit):
        # The two permanent witnesses prevent inode reuse across controller death.
        slot, original, mask = self._paths(unit)
        route = self.ctl.mask_path(unit)
        pin = self.pins[unit]
        source = Path(pin['fragment'])
        self.ctl.check_layout(unit, source)
        directory = self.root.lstat()
        if (
            not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != os.geteuid()
            or stat.S_IMODE(directory.st_mode) != 0o700
            or route.parent == self.root
            or source.resolve(strict=True) != source
            or source.name != route.name
        ):
            raise WindowError('unsafe_route_layout:' + unit)
        identities = {'directory': [directory.st_dev, directory.st_ino]}
        for key, path, dest in [
            ('runtime', route, slot),
            ('source', original, source),
            ('mask', mask, '/dev/null'),
        ]:
            st = path.lstat()
            if not stat.S_ISLNK(st.st_mode) or st.st_uid != os.geteuid() or os.readlink(path) != str(dest):
                raise WindowError('route_ownership_lost:' + unit)
            identities[key] = [st.st_dev, st.st_ino]
        if identities != pin.get('route') or route.lstat().st_nlink != 1:
            raise WindowError('route_pin_changed:' + unit)
        try:
            current = slot.lstat()
        except FileNotFoundError:
            position = 'absent'
        else:
            position = next(
                (k for k in ('mask', 'source') if identities[k] == [current.st_dev, current.st_ino]), None
            )
        if (
            not position
            or mask.lstat().st_nlink != 1 + (position == 'mask')
            or original.lstat().st_nlink != 1 + (position == 'source')
        ):
            raise WindowError('mask_ownership_lost:' + unit)
        return position

    def _fsync(self):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _record(self, unit):
        if unit not in TARGETS:
            raise WindowError('unknown_unit')
        data = json.dumps(self._record_data(unit), sort_keys=True).encode()
        if len(data) > 65536:
            raise WindowError('oversized_mask_record')
        atomic_write_new(self.root, self._record_path(unit), data, self._fsync)

    def identity(self, unit, properties=None):
        if unit not in self.pins or not self._pin_ok(unit):
            return False
        props = (
            properties
            if properties is not None
            else self.ctl.show_many([unit], ['LoadState', 'FragmentPath', 'DropInPaths'])[unit]
        )
        fragment = props['FragmentPath']
        try:
            if unit in TARGETS:
                if fragment != str(self.ctl.mask_path(unit)):
                    return False
                position = self._position(unit)
                if props['LoadState'] == 'masked':
                    if position != 'mask':
                        return False
                    self._read_record(unit)
                    return True
                if position != 'source':
                    return False
            pin = self.pins[unit]
            if (
                props['LoadState'] != 'loaded'
                or not fragment
                or Path(fragment).resolve(strict=True) != Path(pin['fragment']).resolve(strict=True)
            ):
                return False
            drops = shlex.split(props['DropInPaths'])
            return {Path(p).resolve(strict=True) for p in drops} == {
                Path(p).resolve(strict=True) for p in pin['dropins']
            }
        except (OSError, RuntimeError, ValueError):
            return False

    def verify_all(self, units):
        props = self.ctl.show_many(units, ['LoadState', 'FragmentPath', 'DropInPaths'])
        for unit in units:
            if self.identity(unit, props[unit]) is not True:
                raise WindowError('unknown_unit_identity: ' + unit)

    def _require(self, unit):
        if self.identity(unit) is not True:
            raise WindowError('unknown_unit_identity:' + unit)

    def state_many(self, units):
        props = self.ctl.show_many(units, ['LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths'])
        result = {}
        for unit in units:
            data = props[unit]
            if not self.identity(unit, data):
                raise WindowError('unknown_unit_identity:' + unit)
            if data['ActiveState'] not in ('active', 'inactive'):
                raise WindowError('unknown_unit_state:' + unit)
            if data['LoadState'] == 'loaded' and os.path.lexists(self._record_path(unit)):
                raise WindowError('unresolved_mask_record:' + unit)
            result[unit] = dict(
                active=data['ActiveState'], mask='runtime' if data['LoadState'] == 'masked' else 'none'
            )
        return result

    def state(self, unit):
        return self.state_many([unit])[unit]

    def stop(self, unit):
        self._require(unit)
        self.ctl.action('stop', unit)

    def start(self, unit):
        self._require(unit)
        self.ctl.action('start', unit)

    def _detach(self, unit, expected):
        # Only the slot in the private ledger can change. Never unlink the
        # runtime entry, follow it for a write, or invoke systemctl unmask.
        target_systemd._require_qualified_scope()
        if self._position(unit) != expected:
            raise WindowError('unexpected_slot:' + unit)
        slot, _, _ = self._paths(unit)
        slot.unlink()
        self._fsync()

    def _attach(self, unit, position):
        target_systemd._require_qualified_scope()
        slot, original, mask = self._paths(unit)
        if self._position(unit) != 'absent':
            raise WindowError('slot_busy:' + unit)
        os.link(mask if position == 'mask' else original, slot, follow_symlinks=False)
        self._fsync()

    def mask_runtime(self, unit):
        target_systemd._require_qualified_scope()
        if self.state(unit) != {'active': 'inactive', 'mask': 'none'}:
            raise WindowError('unexpected_mask_baseline:' + unit)
        self._record(unit)
        self._detach(unit, 'source')
        self._attach(unit, 'mask')
        self.ctl.reload()
        if self.state(unit) != {'active': 'inactive', 'mask': 'runtime'}:
            raise WindowError('runtime_mask_not_effective:' + unit)

    def _pending(self, unit, props):
        if not self._pin_ok(unit):
            raise WindowError('mask_pin_changed:' + unit)
        position = self._position(unit)
        self._read_record(unit, repair=True)
        # Manager state may precede the last filesystem transition by one
        # reload. Only the pinned route (or its documented gap) is eligible.
        if props['ActiveState'] != 'inactive' or (props['LoadState'], props['FragmentPath']) not in {
            ('loaded', str(self.ctl.mask_path(unit))),
            ('masked', str(self.ctl.mask_path(unit))),
            ('not-found', ''),
        }:
            raise WindowError('unexpected_recovery_state:' + unit)
        if position == 'source' and props['LoadState'] == 'loaded' and not self.identity(unit, props):
            raise WindowError('unknown_unit_identity:' + unit)
        return position

    def verify_recovery(self, baseline):
        props = self.ctl.show_many(TARGETS, ['LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths'])
        for unit in TARGETS:
            if baseline[unit]['mask'] != 'none':
                raise WindowError('foreign_baseline_mask:' + unit)
            if os.path.lexists(self._record_path(unit)):
                self._pending(unit, props[unit])
            elif (
                props[unit]['LoadState'] != 'loaded'
                or props[unit]['ActiveState'] not in ('active', 'inactive')
                or not self.identity(unit, props[unit])
            ):
                raise WindowError('unknown_unit_identity:' + unit)

    def reconcile_mask(self, unit):
        target_systemd._require_qualified_scope()
        if unit not in TARGETS:
            raise WindowError('unknown_unit')
        if not os.path.lexists(self._record_path(unit)):
            return
        props = self.ctl.show_many([unit], ['LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths'])[
            unit
        ]
        position = self._pending(unit, props)
        if position == 'mask':
            self._detach(unit, 'mask')
        if position != 'source':
            self._attach(unit, 'source')
        self.ctl.reload()
        self._require(unit)
        if self._position(unit) != 'source':
            raise WindowError('mask_reconcile_identity_unknown:' + unit)
        self._record_path(unit).unlink()
        self._fsync()

    def unmask_runtime(self, unit):
        self.reconcile_mask(unit)
        if self.state(unit)['mask'] != 'none':
            raise WindowError('unresolved_mask:' + unit)

    def lease_held(self) -> bool:
        # Never turn unit polling or a caller-provided bool into authority proof.
        return False

    def _child_identity(self):
        self._require(CHILD)
        if self.ctl.show(CHILD, 'KillMode') != 'control-group' or self.ctl.show(CHILD, 'Delegate') != 'no':
            raise WindowError('child_cgroup_unqualified')

    def launch_child(self, action):
        if action != 'capture':
            raise WindowError('unsupported_child_action')
        self._child_identity()
        self._prev_invocation = self.ctl.show(CHILD, 'InvocationID')
        self.ctl.action('start_child', CHILD)

    def kill_child_tree(self):
        self._child_identity()
        self.ctl.action('stop', CHILD)
        if (
            self.ctl.show(CHILD, 'ActiveState') == 'failed'
            and self.ctl.show(CHILD, 'MainPID') == '0'
            and self.child_empty()
        ):
            self.ctl.action('reset_failed', CHILD)

    def child_empty(self):
        self._child_identity()
        if (
            self.ctl.show(CHILD, 'ActiveState') not in ('inactive', 'failed')
            or self.ctl.show(CHILD, 'MainPID') != '0'
        ):
            return False
        group = self.ctl.show(CHILD, 'ControlGroup')
        if not group:
            return True
        events = Path('/sys/fs/cgroup') / group.lstrip('/') / 'cgroup.events'
        try:
            text = events.read_text()
        except FileNotFoundError:
            if not self.ctl.show(CHILD, 'ControlGroup'):
                return True
            raise WindowError('child_cgroup_unconfirmed')
        try:
            values = dict(line.split() for line in text.splitlines() if line.strip())
        except ValueError:
            raise WindowError('child_cgroup_unconfirmed')
        return values.get('populated') == '0'

    def wait_child(self, check, timeout=300.0, start_timeout=15.0):
        start = time.monotonic()
        invocation = None
        while True:
            check()
            if time.monotonic() - start >= timeout:
                raise WindowError('child_timeout')
            props = self.ctl.show_many(
                [CHILD], ['InvocationID', 'ActiveState', 'Result', 'ExecMainStatus', 'ExecMainCode']
            )[CHILD]
            elapsed = time.monotonic() - start
            if elapsed >= timeout:
                raise WindowError('child_timeout')
            current = props['InvocationID']
            if invocation is None:
                if elapsed >= start_timeout:
                    raise WindowError('child_start_timeout')
                if current and current != self._prev_invocation:
                    invocation = current
            if invocation is not None:
                if current != invocation:
                    raise WindowError('child_invocation_changed')
                active = props['ActiveState']
                if active == 'inactive':
                    normal = props['ExecMainCode'] == str(os.CLD_EXITED) and props['ExecMainStatus'] == '0'
                    return 0 if normal and props['Result'] == 'success' else 1
                if active not in ('active', 'activating', 'deactivating'):
                    return 1
            remaining = timeout if invocation else min(timeout, start_timeout)
            time.sleep(min(0.2, remaining - elapsed))