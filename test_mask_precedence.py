#!/usr/bin/env python3
"""Probe precedence of runtime mask over a persistent disposable user unit."""
import hashlib,json,os,subprocess,tempfile,uuid
from pathlib import Path
from unittest.mock import patch
import systemd_real as real
import target_systemd as target


def ctl(*args):
 p=subprocess.run(['systemctl','--user',*args],capture_output=True,text=True,timeout=20)
 if p.returncode:raise RuntimeError('systemctl_'+args[0]+':'+p.stderr.strip())
 return p.stdout.strip()
def prop(u,p):return ctl('show',u,'--value','--property='+p)

def main():
 os.umask(0o077)
 root=Path(tempfile.mkdtemp(prefix='vibewb-precedence-',dir=os.environ['TMPDIR']))
 u='vibewb-precedence-'+uuid.uuid4().hex+'.service'
 config=Path.home()/'.config/systemd/user';runtime=Path('/run/user')/str(os.getuid())/'systemd/user'
 persistent=config/u;mask=runtime/u;src=root/u;owned=False;clean=False
 try:
  if not config.is_dir() or not runtime.is_dir():raise RuntimeError('manager_directories_missing')
  if os.path.lexists(persistent) or os.path.lexists(mask) or prop(u,'LoadState')!='not-found' or prop(u,'ActiveState')!='inactive':raise RuntimeError('unit_collision')
  src.write_text('[Unit]\nDescription=Disposable precedence fixture\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n')
  os.symlink(str(src),persistent);owned=True;ctl('daemon-reload')
  initial={'load':prop(u,'LoadState'),'fragment':prop(u,'FragmentPath')}
  if initial['load']!='loaded' or Path(initial['fragment']).resolve(strict=True)!=src:raise RuntimeError('initial_identity_mismatch')
  ctl('mask','--runtime',u)
  if not mask.is_symlink() or os.readlink(mask)!='/dev/null':raise RuntimeError('runtime_mask_not_owned')
  actual={'load':prop(u,'LoadState'),'fragment':prop(u,'FragmentPath'),'unit_file_state':prop(u,'UnitFileState')}
  print(json.dumps({'stage':'runtime_mask_precedence','persistent_fragment':str(persistent),'runtime_mask':str(mask),'effective_mask':actual['load']=='masked','load':actual['load'],'fragment':actual['fragment'],'unit_file_state':actual['unit_file_state']}),flush=True)
  if actual['load']=='masked':raise RuntimeError('fixture_did_not_reproduce_precedence')
  ctl('unmask','--runtime',u)
  records=root/'records';records.mkdir(mode=0o700)
  class MappedCtl(real.Systemctl):
   def _invoke(self,args):return ctl(*[u if x in (*target.TARGETS,real.CHILD) else x for x in args])
   def mask_path(self,unit):return mask
   def action(self,op,unit):
    with patch.object(target,'_require_qualified_scope'):return super().action(op,unit)
   def reload(self):
    with patch.object(target,'_require_qualified_scope'):return super().reload()
  pin=dict(fragment=str(src),sha256=hashlib.sha256(src.read_bytes()).hexdigest(),dropins={})
  manager=real.VerifiedManager(MappedCtl(),{name:pin for name in (*target.TARGETS,real.CHILD)},records)
  try:manager.mask_runtime(target.TARGETS[0])
  except Exception as exc:
   if str(exc)!='runtime_mask_not_effective:'+target.TARGETS[0]:raise
  else:raise RuntimeError('ineffective_mask_not_rejected')
  if os.path.lexists(mask) or list(records.iterdir()) or manager.state(target.TARGETS[0])!={'active':'inactive','mask':'none'}:raise RuntimeError('ineffective_mask_cleanup_failed')
  records.rmdir()
  print(json.dumps({'stage':'real_backend_ineffective_mask','refused':True,'owned_mask_removed':True,'persistent_unit_unchanged':True}),flush=True)
 finally:
  if owned:
   if not persistent.is_symlink() or os.readlink(persistent)!=str(src):raise RuntimeError('persistent_link_ownership_lost')
   if os.path.lexists(mask):
    if not mask.is_symlink() or os.readlink(mask)!='/dev/null':raise RuntimeError('runtime_mask_ownership_lost')
    load=prop(u,'LoadState');fragment=prop(u,'FragmentPath')
    if not ((load=='masked' and Path(fragment)==mask) or (load=='loaded' and Path(fragment).resolve(strict=True)==src)):raise RuntimeError('manager_identity_unknown')
    ctl('unmask','--runtime',u)
   if prop(u,'ActiveState')!='inactive' or prop(u,'LoadState')!='loaded' or Path(prop(u,'FragmentPath')).resolve(strict=True)!=src:raise RuntimeError('post_unmask_identity_unknown')
   persistent.unlink();ctl('daemon-reload')
   if prop(u,'LoadState')!='not-found' or prop(u,'ActiveState')!='inactive' or os.path.lexists(mask):raise RuntimeError('cleanup_unconfirmed')
  src.unlink(missing_ok=True);root.rmdir();clean=True
  print(json.dumps({'stage':'cleanup','owned_fixture_absent':True}),flush=True)

if __name__=='__main__':main()
