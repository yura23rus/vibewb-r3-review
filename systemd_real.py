"""Concrete systemd transport; NOT an approved production authority fence.

The target backend's scope gate remains closed. Systemd operations here are
restricted to its compiled units and one fixed child. The fixture injects a
user-systemd name mapper, never the system manager. Pins must originate in a
separately authenticated owner inventory; a pin is not evidence of completeness.
"""
import hashlib
import json
import os
import stat
import subprocess
import time
from pathlib import Path

import target_systemd
from target_systemd import TARGETS
from window_supervisor import WindowError

CHILD='example-cold-capture.service'


class Systemctl:
    """Fixed system-manager command transport; no shell or arbitrary unit names."""
    def _invoke(self, args):
        proc=subprocess.run(['/usr/bin/systemctl','--system',*args],capture_output=True,text=True,timeout=30)
        if proc.returncode:raise WindowError('systemctl_failed:'+args[0])
        return proc.stdout.strip()
    def _allow(self,unit):
        if unit not in (*TARGETS,CHILD):raise WindowError('unknown_unit')
    def show(self,unit,key):
        self._allow(unit)
        if key not in ('LoadState','ActiveState','FragmentPath','DropInPaths','MainPID','ControlGroup','KillMode','Delegate','Result','ExecMainStatus'):
            raise WindowError('unknown_property')
        return self._invoke(['show',unit,'--value','--property='+key])
    def action(self,op,unit):
        # Direct manager use must not bypass the unqualified target-scope gate.
        target_systemd._require_qualified_scope()
        self._allow(unit)
        actions={'stop':['stop'], 'start':['start'], 'start_child':['start','--no-block'], 'mask':['mask','--runtime'],
                 'force_mask':['mask','--runtime','--force'], 'unmask':['unmask','--runtime']}
        if op not in actions:raise WindowError('unknown_action')
        self._invoke(actions[op]+[unit])
    def reload(self):
        target_systemd._require_qualified_scope()
        self._invoke(['daemon-reload'])
    def mask_path(self,unit):self._allow(unit);return Path('/run/systemd/system')/unit


class VerifiedManager:
    """Systemd backend with pinned units and durable provenance of our masks.

    Unit pins are {name: {'fragment': absolute path, 'sha256': digest,
    'dropins': {absolute path: digest}}. This validates identity, not admission
    inventory. Existing masks without our durable provenance are unqualified.
    Caller must provide a private state directory for the mask ledger.
    """
    def __init__(self,ctl,pins,state):
        self.ctl=ctl;self.pins=pins;self.root=Path(state)
        st=self.root.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:
            raise WindowError('unsafe_mask_ledger')
        if set(pins)!=set((*TARGETS,CHILD)):raise WindowError('incomplete_unit_pins')
        for pin in pins.values():
            if (type(pin) is not dict or set(pin)!={'fragment','sha256','dropins'} or
                not Path(pin['fragment']).is_absolute() or type(pin['dropins']) is not dict):
                raise WindowError('invalid_unit_pin')
    @staticmethod
    def _hash(path):
        p=Path(path)
        if not p.is_absolute() or not p.is_file():raise WindowError('unit_pin_unavailable')
        with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
    def _pin_ok(self,unit):
        pin=self.pins[unit]
        if self._hash(pin['fragment'])!=pin['sha256']:return False
        return all(self._hash(p)==h for p,h in pin['dropins'].items())
    def _record_path(self,unit):return self.root/('mask-'+unit+'.json')
    def _read_record(self,unit):
        path=self._record_path(unit)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_size>65536:
                raise WindowError('unsafe_mask_record')
            with os.fdopen(fd,'r',closefd=False) as f:value=json.load(f)
        finally:os.close(fd)
        if (type(value) is not dict or set(value)!={'unit','fragment','sha256','original_link'} or
            value['unit']!=unit or value['fragment']!=self.pins[unit]['fragment'] or
            value['sha256']!=self.pins[unit]['sha256'] or
            value['original_link'] is not None and type(value['original_link']) is not str):
            raise WindowError('invalid_mask_record')
        if value['original_link'] is not None:
            path=self.ctl.mask_path(unit)
            original=(path.parent/value['original_link']).resolve(strict=True)
            if original!=Path(self.pins[unit]['fragment']).resolve(strict=True):
                raise WindowError('invalid_original_link')
        return value
    def _fsync(self):
        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:os.close(fd)
    def _record(self,unit,link):
        pin=self.pins[unit];value=dict(unit=unit,fragment=pin['fragment'],sha256=pin['sha256'],original_link=link)
        fd=os.open(self._record_path(unit),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            with os.fdopen(fd,'w',closefd=False) as f:json.dump(value,f,sort_keys=True);f.flush();os.fsync(fd)
        finally:os.close(fd)
        self._fsync()
    def identity(self,unit):
        if unit not in self.pins:return False
        if not self._pin_ok(unit):return False
        load=self.ctl.show(unit,'LoadState');fragment=self.ctl.show(unit,'FragmentPath')
        if load=='loaded':
            if not fragment or Path(fragment).resolve(strict=True)!=Path(self.pins[unit]['fragment']).resolve(strict=True):return False
            drops=self.ctl.show(unit,'DropInPaths').split()
            return set(drops)==set(self.pins[unit]['dropins'])
        if load=='masked':
            try:record=self._read_record(unit)
            except FileNotFoundError:return False
            path=self.ctl.mask_path(unit)
            return Path(fragment)==path and path.is_symlink() and os.readlink(path)=='/dev/null' and record['unit']==unit
        return False
    def _require(self,unit):
        if self.identity(unit) is not True:raise WindowError('unknown_unit_identity:'+unit)
    def state(self,unit):
        self._require(unit);active=self.ctl.show(unit,'ActiveState');load=self.ctl.show(unit,'LoadState')
        if active not in ('active','inactive'):raise WindowError('unknown_unit_state:'+unit)
        if load=='loaded' and os.path.lexists(self._record_path(unit)):raise WindowError('unresolved_mask_record:'+unit)
        return dict(active=active,mask='runtime' if load=='masked' else 'none')
    def stop(self,unit):self._require(unit);self.ctl.action('stop',unit)
    def start(self,unit):self._require(unit);self.ctl.action('start',unit)
    def mask_runtime(self,unit):
        self._require(unit);path=self.ctl.mask_path(unit)
        original=None
        if os.path.lexists(path):
            if not path.is_symlink() or path.resolve(strict=True)!=Path(self.pins[unit]['fragment']).resolve(strict=True):
                raise WindowError('foreign_runtime_unit:'+unit)
            original=os.readlink(path)
        self._record(unit,original)
        self.ctl.action('force_mask' if original is not None else 'mask',unit)
        if self.ctl.show(unit,'LoadState')!='masked':
            # Runtime masks cannot override higher-priority persistent units.
            # Remove only the just-created, proven mask; keep the original unit.
            self._undo_own_mask(unit)
            raise WindowError('runtime_mask_not_effective:'+unit)
        self._require(unit)
    def _undo_own_mask(self,unit):
        record=self._read_record(unit);path=self.ctl.mask_path(unit)
        if not path.is_symlink() or os.readlink(path)!='/dev/null':raise WindowError('mask_ownership_lost:'+unit)
        load=self.ctl.show(unit,'LoadState')
        if load=='masked':self._require(unit)
        elif load=='loaded':self._require(unit)
        else:raise WindowError('manager_mask_identity_unknown:'+unit)
        self.ctl.action('unmask',unit)
        if record['original_link'] is not None:
            os.symlink(record['original_link'],path)
            self.ctl.reload()
        self._record_path(unit).unlink();self._fsync()
        self._require(unit)
    def unmask_runtime(self,unit):self._require(unit);self._undo_own_mask(unit)
    def lease_held(self) -> bool:
        # Never turn unit polling or a caller-provided bool into authority proof.
        return False
    def _child_identity(self):
        self._require(CHILD)
        if self.ctl.show(CHILD,'KillMode')!='control-group' or self.ctl.show(CHILD,'Delegate')!='no':
            raise WindowError('child_cgroup_unqualified')
    def launch_child(self,action):
        if action!='capture':raise WindowError('unsupported_child_action')
        self._child_identity();self.ctl.action('start_child',CHILD)
    def kill_child_tree(self):self._child_identity();self.ctl.action('stop',CHILD)
    def child_empty(self):
        self._child_identity()
        if self.ctl.show(CHILD,'ActiveState')!='inactive' or self.ctl.show(CHILD,'MainPID')!='0':return False
        group=self.ctl.show(CHILD,'ControlGroup')
        if not group:return True
        events=Path('/sys/fs/cgroup')/group.lstrip('/')/'cgroup.events'
        if not events.is_file():raise WindowError('child_cgroup_unconfirmed')
        values=dict(line.split() for line in events.read_text().splitlines())
        return values.get('populated')=='0'
    def wait_child(self,check):
        while True:
            check();active=self.ctl.show(CHILD,'ActiveState')
            if active=='inactive':
                return 0 if self.ctl.show(CHILD,'Result')=='success' and self.ctl.show(CHILD,'ExecMainStatus')=='0' else 1
            if active not in ('active','activating'):return 1
            time.sleep(.2)
