import runpy,unittest,hashlib,json,base64
from pathlib import Path
mod=runpy.run_path(str(Path(__file__).resolve().parents[1]/'packaging/configure-guard-linux.py'))
policy=mod['local_policy'];verify=mod['verify_manifest']
class GuardPolicy(unittest.TestCase):
 def test_no_inventory_or_implicit_window(self):
  for profile in ('inventory','managed','restricted'):
   with self.assertRaises((ValueError,TypeError)):policy({'profile':profile},'pin',None,None)
 def test_repin_cannot_elevate(self):
  cfg=dict(profile='managed',allowPatch=True,allowPatchAll=False,allowReboot=False)
  old=policy(cfg,'old',100,200)
  updated=policy(dict(cfg,allowPatchAll=True,allowReboot=True),'new',0,1440,old=old)
  self.assertEqual(updated,dict(old,manifestSHA256='new'))
  with self.assertRaises(ValueError):policy(dict(cfg,allowPatch=False),'new',100,200,old=old)
 def test_restricted_requires_key(self):
  cfg=dict(profile='restricted',allowPatch=True)
  with self.assertRaises(ValueError):policy(cfg,'pin',0,1440)
  key=base64.b64encode(bytes(32)).decode()
  self.assertEqual(policy(cfg,'pin',0,1440,key)['approvalKey'],key)
 def test_exact_manifest_and_binary(self):
  raw=json.dumps(dict(schema='patchplan-release-v1',profile='home',target='linux-amd64',version='3.0.0',files={'patchplan-agent-linux-amd64':'digest'})).encode()
  approval=dict(Version='3.0.0',ManifestSHA256=hashlib.sha256(raw).hexdigest())
  self.assertEqual(verify(raw,approval,'digest','amd64'),approval['ManifestSHA256'])
  for r,a,h,t in [(raw+b' ',approval,'digest','amd64'),(raw,approval,'changed','amd64'),(raw,approval,'digest','arm64')]:
   with self.assertRaises(ValueError):verify(r,a,h,t)
 def test_callers_use_only_modes_that_guard_has(self):
  # An unknown mode is a denial (exit 1). Unit tests replace Guard, so only this shows a stale caller.
  import re
  root=Path(__file__).resolve().parents[1]
  switch=(root/'guard/main.go').read_text().split('switch os.Args[2]{',1)[1].split('\n return denied',1)[0]
  modes={m for row in re.findall(r'^ case ([^:]+):',switch,re.M) for m in re.findall(r'"([a-z]+)"',row)}
  self.assertEqual(modes,{'integrity','managed','restricted','status','admit'})
  used=set()
  for f in (root/'agents/go').glob('*.go'):
   if not f.name.endswith('_test.go'):
    text=f.read_text();used|=set(re.findall(r'guardC(?:all|ode)\("([a-z]+)"',text))
    self.assertEqual(re.findall(r'guardC(?:all|ode)\((?!"|op\b)[^)]*',text),[],f.name+': the mode must be a literal')
  for f in [*(root/'agents/windows').glob('*.ps1'),*(root/'packaging').glob('*.ps1')]:
   text=f.read_text();used|=set(re.findall(r"patchplan-guard\.exe['\"]?\)?\"? @?\(?\$\w+(?:\.channel)?[ ,]+'?([a-z]+)'?",text))
   used|=set(re.findall(r"\$Channel \+ ' ([a-z]+)'",text))
  used|=set(re.findall(r"check_guard\('([a-z]+)'",(root/'packaging/configure-guard-linux.py').read_text()))
  self.assertTrue({'status','admit','integrity'}<=used,used);self.assertLessEqual(used,modes)
if __name__=='__main__':unittest.main()
