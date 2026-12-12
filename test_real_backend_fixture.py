#!/usr/bin/env python3
"""Exercise the concrete manager on mapped, disposable user-systemd units.

This is NOT R3 E2E and does not qualify the production journal fence. The
closed production scope gate is patched only inside this synthetic fixture;
lease_held is synthetic. All seven logical target names map to unique owned
units in the user manager, and the child performs a real incremental local copy.
"""
import hashlib,json,multiprocessing,os,signal,subprocess,tempfile,time,uuid
from pathlib import Path
from unittest.mock import patch

import systemd_real as real
import target_systemd as target
from window_supervisor import Supervisor

HERE=Path(__file__).resolve().parent


class FixtureCtl(real.Systemctl):
 def __init__(self,mapping):self.mapping=mapping
 def _invoke(self,args):
  mapped=[self.mapping.get(x,x) for x in args]
  p=subprocess.run(['/usr/bin/systemctl','--user',*mapped],capture_output=True,text=True,timeout=30)
  if p.returncode:raise RuntimeError('fixture_systemctl:'+str(mapped[0])+':'+p.stderr.strip())
  return p.stdout.strip()
 def action(self,op,unit):
  with patch.object(target,'_require_qualified_scope'):return super().action(op,unit)
 def reload(self):
  with patch.object(target,'_require_qualified_scope'):return super().reload()
 def mask_path(self,unit):return Path('/run/user')/str(os.getuid())/'systemd/user'/self.mapping[unit]


class FixtureManager(real.VerifiedManager):
 def __init__(self,*args):super().__init__(*args);self.events=[]
 def lease_held(self)->bool:return True # Fixture only; not production admission proof.
 def kill_child_tree(self):super().kill_child_tree();self.events.append('stop_child')
 def child_empty(self):
  result=super().child_empty();self.events.append('child_empty:'+str(result));return result
 def unmask_runtime(self,unit):self.events.append('unmask');super().unmask_runtime(unit)
 def start(self,unit):self.events.append('start');super().start(unit)


def run_supervisor(sup):
 try:sup.run('capture')
 except BaseException as exc:
  print('controller_error='+type(exc).__name__+':'+str(exc),flush=True);raise


def main():
 os.umask(0o077)
 root=Path(tempfile.mkdtemp(prefix='vibewb-realbackend-',dir=os.environ['TMPDIR']))
 maskroot=root/'mask-ledger';maskroot.mkdir(mode=0o700)
 windowroot=root/'window';windowroot.mkdir(mode=0o700)
 token=uuid.uuid4().hex;prefix='vibewb-realbackend-'+token
 names=(*target.TARGETS,real.CHILD)
 mapping={u:prefix+'-'+str(i)+('.timer' if u.endswith('.timer') else '.service') for i,u in enumerate(names)}
 ctl=FixtureCtl(mapping);sources={};created=[]
 temp=root/'src.bin';partial=root/'partial.bin';temp.write_bytes(b'VIBE-SYNTHETIC\n'*600000)
 pins={};manager=None
 try:
  for u in names:
   m=mapping[u];link=ctl.mask_path(u)
   if os.path.lexists(link) or ctl.show(u,'LoadState')!='not-found' or ctl.show(u,'ActiveState')!='inactive':raise RuntimeError('unit_collision')
   src=root/m
   if u.endswith('.timer'):
    companion='example-analytics.service' if 'analytics' in u else 'example-erase.service'
    text='[Unit]\nDescription=Disposable timer\n[Timer]\nOnActiveSec=1h\nUnit='+mapping[companion]+'\n'
   elif u==real.CHILD:
    text='[Unit]\nDescription=Disposable synthetic backup\n[Service]\nType=simple\nKillMode=control-group\nDelegate=no\nExecStart=/usr/bin/python3 -B '+str(HERE/'fixture_backup.py')+' '+str(temp)+' '+str(partial)+'\n'
   else:text='[Unit]\nDescription=Disposable target copy\n[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n'
   src.write_text(text);sources[u]=src
   os.symlink(str(src),link);created.append(u)
  ctl.reload()
  for u in names:
   pins[u]=dict(fragment=str(sources[u]),sha256=hashlib.sha256(sources[u].read_bytes()).hexdigest(),dropins={})
  manager=FixtureManager(ctl,pins,maskroot)
  manager.events=[]
  # A loaded unit whose pin does not match must fail before any stop/mask.
  wrong={u:dict(pin) for u,pin in pins.items()}
  wrong[target.TARGETS[0]]['sha256']='0'*64
  bad=FixtureManager(ctl,wrong,maskroot);bad.events=[]
  with patch.object(target,'_require_qualified_scope'):
   try:target.TargetSystemd(bad)
   except Exception as exc:
    if 'unknown_unit_identity' not in str(exc):raise
   else:raise RuntimeError('foreign_pin_accepted')
  if bad.events:raise RuntimeError('unqualified_identity_mutated_units')
  # A pre-existing masked unit has no owned ledger entry; do not unmask it.
  unknown='example-feedback.service';ctl.action('force_mask',unknown)
  if ctl.show(unknown,'LoadState')!='masked':raise RuntimeError('fixture_mask_failed')
  with patch.object(target,'_require_qualified_scope'):
   try:target.TargetSystemd(manager)
   except Exception as exc:
    if 'unknown_unit_identity' not in str(exc):raise
   else:raise RuntimeError('unknown_mask_accepted')
  if os.readlink(ctl.mask_path(unknown))!='/dev/null':raise RuntimeError('unknown_mask_changed')
  # The fixture itself created this specific mask, not the backend.
  ctl.action('unmask',unknown);os.symlink(str(sources[unknown]),ctl.mask_path(unknown));ctl.reload()
  if not manager.identity(unknown):raise RuntimeError('fixture_identity_not_restored')
  print(json.dumps({'stage':'real_backend_negative','foreign_unit_pin_blocked':True,'unknown_mask_blocked_without_unmask':True}),flush=True)
  # The unchanged scope guard is bypassed only in this isolated mapped fixture.
  with patch.object(target,'_require_qualified_scope'):
   backend=target.TargetSystemd(manager)
  dangling=maskroot/('mask-'+target.TARGETS[0]+'.json');os.symlink('/nonexistent/fixture',dangling)
  try:
   try:backend.inspect(target.TARGETS[0])
   except Exception as exc:
    if 'unresolved_mask_record' not in str(exc):raise
   else:raise RuntimeError('dangling_mask_record_accepted')
  finally:dangling.unlink()
  print(json.dumps({'stage':'real_backend_negative','dangling_mask_record_blocked':True}),flush=True)
  for u in ('example-web.service','example-rotation.service','example-analytics.timer'):
   manager.start(u)
  baseline={u:backend.inspect(u) for u in target.TARGETS}
  assert {x['active'] for x in baseline.values()}=={'active','inactive'}
  sup=Supervisor(windowroot,backend)
  proc=multiprocessing.get_context('fork').Process(target=run_supervisor,args=(sup,));proc.start()
  deadline=time.monotonic()+120
  while time.monotonic()<deadline:
   if not proc.is_alive():raise RuntimeError('controller_exited_early:'+str(proc.exitcode))
   if partial.exists() and 0<partial.stat().st_size<temp.stat().st_size and ctl.show(real.CHILD,'ActiveState')=='active':break
   time.sleep(.1)
  else:raise RuntimeError('active_backup_not_observed')
  size_before=partial.stat().st_size
  if proc.pid is None:raise RuntimeError('controller_pid_unknown')
  os.kill(proc.pid,signal.SIGKILL);proc.join(10)
  if proc.exitcode!=-signal.SIGKILL:raise RuntimeError('controller_not_killed')
  if ctl.show(real.CHILD,'ActiveState')!='active':raise RuntimeError('backup_not_active_at_recovery')
  manager.events=[];sup.recover()
  if 'child_empty:True' not in manager.events:raise RuntimeError('missing_child_drain_evidence')
  drained=manager.events.index('child_empty:True')
  if any(i<drained for i,x in enumerate(manager.events) if x in ('unmask','start')):raise RuntimeError('reopened_before_drain')
  size_after=partial.stat().st_size;time.sleep(.4)
  if partial.stat().st_size!=size_after or not manager.child_empty():raise RuntimeError('backup_not_drained')
  if partial.read_bytes()!=temp.read_bytes()[:size_after]:raise RuntimeError('partial_backup_corrupt')
  if {u:backend.inspect(u) for u in target.TARGETS}!=baseline:raise RuntimeError('baseline_mismatch')
  if list(maskroot.iterdir()) or (windowroot/'baseline.json').exists():raise RuntimeError('recovery_records_remain')
  print(json.dumps({'stage':'real_backend_rollback','seven_mapped_units':True,'initial_mixed_active_inactive':True,'initial_units':baseline,'final_units':{u:backend.inspect(u) for u in target.TARGETS},'recovery_order':manager.events,'backup_was_writing':True,'backup_bytes_before_kill':size_before,'backup_bytes_after_drain':size_after,'source_bytes':temp.stat().st_size,'controller':'SIGKILL','backup_stopped_before_reopen':True,'original_states_restored':True,'scope_gate':'patched_only_for_fixture','lease':'fixture_only'}),flush=True)
 finally:
  # Only independently identified links belonging to this fixture may be acted on.
  for u in reversed(created):
   p=ctl.mask_path(u)
   if not p.is_symlink():raise RuntimeError('fixture_link_missing_cleanup:'+u)
   dest=os.readlink(p)
   if dest=='/dev/null':
    if manager is None:raise RuntimeError('fixture_manager_unavailable')
    if not manager.identity(u):raise RuntimeError('fixture_mask_unverified_cleanup')
    manager.unmask_runtime(u);dest=os.readlink(p)
   if dest!=str(sources[u]):raise RuntimeError('fixture_link_foreign_cleanup')
   if ctl.show(u,'LoadState')!='loaded' or Path(ctl.show(u,'FragmentPath')).resolve(strict=True)!=sources[u]:raise RuntimeError('fixture_manager_identity_unknown')
   ctl.action('stop',u)
   p.unlink()
  if created:ctl.reload()
  for u in created:
   if ctl.show(u,'LoadState')!='not-found' or ctl.show(u,'ActiveState')!='inactive' or os.path.lexists(ctl.mask_path(u)):raise RuntimeError('fixture_cleanup_failed')
  print(json.dumps({'stage':'fixture_cleanup','all_units_absent':True}),flush=True)
  import shutil;shutil.rmtree(root)


if __name__=='__main__':main()
