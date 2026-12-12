#!/usr/bin/env python3
"""Disposable rollback fault-injection using real per-user systemd units.

This exercises an isolated fixture only; it is not a production supervisor or
proof of writer/journal completeness. Unique random names are never supplied
by users. The controller is killed at multiple phases, then a different process
uses the durable baseline and systemd to drain the child and restore targets.
"""
import json
import os
import re
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from contextlib import contextmanager

from window_supervisor import Supervisor

HERE=Path(__file__).resolve().parent


def ctl(*args):
    p=subprocess.run(['systemctl','--user',*args],capture_output=True,text=True,timeout=20)
    if p.returncode:raise RuntimeError('systemctl_failed:'+args[0]+':'+p.stderr.strip())
    return p.stdout.strip()


def prop(u,p,*,empty=False):
    value=ctl('show',u,'--value','--property='+p)
    if not value and not empty:raise RuntimeError('unknown_'+p)
    return value


class Backend:
    def __init__(self,root,cfg,fault):
        self.root=Path(root);self.cfg=cfg;self.fault=fault
        self.writer=cfg['writer'];self.timer=cfg['timer'];self.child=cfg['child']
        self.targets=(self.writer,self.timer)
        self.unitdir=Path('/run/user')/str(os.getuid())/'systemd/user'
        self.sources={u:self.root/u for u in (*self.targets,self.child)}
        self.stops=0;self.masks=0;self.restores=0
    def die(self,point):
        if self.fault==point:
            print('fault='+point,flush=True)
            os.kill(os.getpid(),signal.SIGKILL)
    def link(self,u):
        p=self.unitdir/u
        if not p.is_symlink():raise RuntimeError('fixture_link_missing')
        dest=os.readlink(p)
        if dest not in (str(self.sources[u]),'/dev/null'):raise RuntimeError('fixture_link_foreign')
        load=prop(u,'LoadState');fragment=prop(u,'FragmentPath')
        if dest=='/dev/null':
            if load!='masked' or Path(fragment)!=p:raise RuntimeError('manager_mask_identity_mismatch')
        elif load!='loaded' or Path(fragment).resolve(strict=True)!=self.sources[u].resolve(strict=True):
            raise RuntimeError('manager_fragment_identity_mismatch')
        return dest
    def inspect(self,u):
        dest=self.link(u)
        return dict(active=prop(u,'ActiveState'),mask='runtime' if dest=='/dev/null' else 'none')
    def stop(self,u):
        self.die('after-baseline')
        self.link(u);ctl('stop',u);self.stops+=1
        self.die('after-timer-stop' if u==self.timer else 'after-writer-stop')
    def mask(self,u):
        if self.link(u)!='/dev/null':ctl('mask','--runtime','--force',u)
        print('masked_fragment='+repr((prop(u,'LoadState'),prop(u,'FragmentPath',empty=True))),flush=True)
        self.masks+=1
        self.die('after-first-mask' if self.masks==1 else 'after-all-masks')
    def restore_mask(self,u,initial):
        if initial!='none':raise RuntimeError('unsupported_initial_mask')
        if self.link(u)=='/dev/null':
            ctl('unmask','--runtime',u)
            ctl('link','--runtime',str(self.sources[u]));ctl('daemon-reload')
        self.restores+=1;self.die('during-recovery' if self.restores==1 else '')
    def restore_active(self,u,initial):
        self.link(u)
        current=prop(u,'ActiveState')
        if initial=='active' and current=='inactive':ctl('start',u)
        elif initial=='inactive' and current=='active':ctl('stop',u)
        elif initial!=current:raise RuntimeError('unrestorable_state:'+u+':'+current)
        self.die('during-restart')
    def launch_child(self,action):
        if action!='fixture':raise RuntimeError('invalid_fixture_action')
        self.link(self.child);ctl('start',self.child);self.die('after-child-start')
    def wait_child(self,check):check();ctl('stop',self.child);return 0
    def kill_child_tree(self):self.link(self.child);ctl('stop',self.child)
    def child_tree_empty(self):
        if prop(self.child,'ActiveState')!='inactive' or prop(self.child,'MainPID')!='0':return False
        group=prop(self.child,'ControlGroup',empty=True)
        if not group:return True
        p=Path('/sys/fs/cgroup')/group.lstrip('/')/'cgroup.procs'
        if not p.exists():raise RuntimeError('child_cgroup_unconfirmed')
        return not p.read_text().strip()
    def check_lease(self):
        # This is only test-unit masking, not a global production writer fence.
        for u in self.targets:
            if self.link(u)!='/dev/null':raise RuntimeError('test_mask_lost')


def worker(root,mode,fault):
    root=Path(root)
    expected=Path(os.environ['TMPDIR']).resolve(strict=True)
    info=root.lstat()
    if (root.parent.resolve(strict=True)!=expected or root.is_symlink() or
        not re.fullmatch(r'rollback-lab-[a-zA-Z0-9_]{8}',root.name) or
        not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700):
        raise RuntimeError('invalid_fixture_root')
    config=root/'config.json'
    if config.is_symlink():raise RuntimeError('unsafe_fixture_config')
    cfg=json.loads(config.read_text())
    if type(cfg) is not dict or set(cfg)!={'writer','timer','child'}:raise RuntimeError('invalid_fixture_config')
    match=re.fullmatch(r'vibewb-rb-([0-9a-f]{32})\.service',cfg['writer'])
    if not match:raise RuntimeError('invalid_fixture_unit')
    prefix='vibewb-rb-'+match.group(1)
    if cfg['timer']!=prefix+'.timer' or cfg['child']!=prefix+'-child.service':raise RuntimeError('invalid_fixture_unit')
    backend=Backend(root,cfg,fault);state=root/'state'
    s=Supervisor(state,backend)
    if mode=='run':s.run('fixture')
    elif mode=='recover':s.recover()
    else:raise RuntimeError('invalid_mode')


@contextmanager
def fixture_directory():
    path=Path(tempfile.mkdtemp(prefix='rollback-lab-',dir=os.environ['TMPDIR']))
    try:
        yield str(path)
    except BaseException:
        print(json.dumps({'stage':'fixture_preserved_after_failure','path':str(path)}),flush=True)
        raise
    else:
        shutil.rmtree(path)


def main():
    if len(sys.argv)==5 and sys.argv[1]=='worker':
        return worker(sys.argv[2],sys.argv[3],sys.argv[4])
    if len(sys.argv)!=1:raise SystemExit(2)
    os.umask(0o077)
    with fixture_directory() as d:
        root=Path(d);state=root/'state';state.mkdir(mode=0o700)
        token=uuid.uuid4().hex;prefix='vibewb-rb-'+token
        cfg=dict(writer=prefix+'.service',timer=prefix+'.timer',child=prefix+'-child.service')
        (root/'config.json').write_text(json.dumps(cfg))
        backend=Backend(root,cfg,'');created=[]
        controller=prefix+'-supervisor.service';recovery=prefix+'-recovery.service'
        backend.sources.update({controller:root/controller,recovery:root/recovery})
        units=(*backend.targets,backend.child,recovery,controller)
        for u in units:
            if prop(u,'LoadState')!='not-found' or prop(u,'ActiveState')!='inactive' or os.path.lexists(backend.unitdir/u):raise RuntimeError('unit_collision')
        try:
            (root/backend.writer).write_text('[Unit]\nDescription=Disposable rollback writer\n[Service]\nExecStart=/usr/bin/sleep infinity\n')
            (root/backend.timer).write_text('[Unit]\nDescription=Disposable rollback timer\n[Timer]\nOnActiveSec=1h\nUnit='+backend.writer+'\n')
            (root/backend.child).write_text('[Unit]\nDescription=Disposable rollback child\n[Service]\nExecStart=/usr/bin/sleep infinity\nKillMode=control-group\n')
            temp_env='Environment=TMPDIR='+os.environ['TMPDIR']+'\n'
            (root/recovery).write_text('[Unit]\nDescription=Disposable rollback recovery\n[Service]\nType=oneshot\n'+temp_env+'ExecStart=/usr/bin/python3 -B '+str(HERE/'rollback_lab.py')+' worker '+d+' recover none\n')
            (root/controller).write_text('[Unit]\nDescription=Disposable rollback supervisor\nOnFailure='+recovery+'\n[Service]\nType=oneshot\n'+temp_env+'ExecStart=/usr/bin/python3 -B '+str(HERE/'rollback_lab.py')+' worker '+d+' run after-child-start\nKillMode=control-group\n')
            for u in units:
                os.symlink(str(root/u),backend.unitdir/u);created.append(u)
            ctl('daemon-reload');ctl('start',backend.writer);ctl('start',backend.timer)
            before={u:backend.inspect(u) for u in backend.targets}
            assert all(x=={'active':'active','mask':'none'} for x in before.values())
            phases=('after-baseline','after-timer-stop','after-writer-stop','after-first-mask','after-all-masks','after-child-start')
            for phase in phases:
                started=time.monotonic()
                p=subprocess.run([sys.executable,'-B',str(HERE/'rollback_lab.py'),'worker',d,'run',phase],capture_output=True,text=True,timeout=90)
                if p.returncode!=-signal.SIGKILL:raise AssertionError((phase,p.returncode,p.stdout,p.stderr))
                r=subprocess.run([sys.executable,'-B',str(HERE/'rollback_lab.py'),'worker',d,'recover','none'],capture_output=True,text=True,timeout=90)
                if r.returncode:raise RuntimeError('recovery_failed:'+phase+':'+r.stderr[-2000:])
                assert {u:backend.inspect(u) for u in backend.targets}==before
                assert backend.child_tree_empty() and not (state/'baseline.json').exists()
                print(json.dumps({'phase':phase,'controller_exit':'SIGKILL','recovered_in_separate_process':True,'exact_baseline':True,'child_cgroup_drained':True,'seconds':round(time.monotonic()-started,4),'controller_events':p.stdout.splitlines()}),flush=True)
            # Crash during two different recovery phases; resume from the
            # same durable record rather than replacing it.
            for fault in ('during-recovery','during-restart'):
                started=time.monotonic()
                p=subprocess.run([sys.executable,'-B',str(HERE/'rollback_lab.py'),'worker',d,'run','after-child-start'],capture_output=True,text=True,timeout=90)
                assert p.returncode==-signal.SIGKILL
                r=subprocess.run([sys.executable,'-B',str(HERE/'rollback_lab.py'),'worker',d,'recover',fault],capture_output=True,text=True,timeout=90)
                assert r.returncode==-signal.SIGKILL and (state/'baseline.json').exists()
                r=subprocess.run([sys.executable,'-B',str(HERE/'rollback_lab.py'),'worker',d,'recover','none'],capture_output=True,text=True,timeout=90)
                if r.returncode:raise RuntimeError('retry_recovery_failed:'+r.stderr[-2000:])
                assert {u:backend.inspect(u) for u in backend.targets}==before
                assert backend.child_tree_empty() and not (state/'baseline.json').exists()
                print(json.dumps({'phase':fault,'repeat_recovery':True,'exact_baseline':True,'child_cgroup_drained':True,'seconds':round(time.monotonic()-started,4)}),flush=True)
            # A real user-systemd OnFailure unit independently performs the
            # recovery when the controller process dies, without the caller
            # invoking the recovery command.
            started=time.monotonic();ctl('start','--no-block',controller)
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                recovery_started=prop(recovery,'ExecMainStartTimestampMonotonic') not in ('','0')
                if recovery_started and prop(recovery,'Result')=='success' and not (state/'baseline.json').exists() and {u:backend.inspect(u) for u in backend.targets}==before:
                    break
                time.sleep(.1)
            else:raise RuntimeError('onfailure_recovery_timeout')
            assert prop(controller,'Result')=='signal' and backend.child_tree_empty()
            print(json.dumps({'phase':'systemd_onfailure','automatic_recovery':True,'exact_baseline':True,'child_cgroup_drained':True,'seconds':round(time.monotonic()-started,4)}),flush=True)
        finally:
            for u in reversed(created):
                link=backend.unitdir/u
                if not link.is_symlink():raise RuntimeError('owned_link_missing_during_cleanup')
                target=backend.link(u)
                ctl('stop',u)
                if prop(u,'ActiveState')=='failed':ctl('reset-failed',u)
                if target=='/dev/null':ctl('unmask','--runtime',u)
                else:link.unlink()
            if created:ctl('daemon-reload')
            for u in created:
                if prop(u,'LoadState')!='not-found' or prop(u,'ActiveState')!='inactive' or os.path.lexists(backend.unitdir/u):raise RuntimeError('fixture_cleanup_failed')
            print(json.dumps({'stage':'cleanup','owned_units_confirmed_absent':True}),flush=True)


if __name__=='__main__':main()
