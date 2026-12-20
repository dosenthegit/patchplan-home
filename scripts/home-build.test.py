from pathlib import Path
import tempfile,hashlib,runpy,zipfile,json,subprocess
root=Path(__file__).resolve().parents[1]
release=json.loads((root/'package.json').read_text())['agentVersion']
build=runpy.run_path(str(root/'packaging/build.py'))['package']
def sha(b):return hashlib.sha256(b).hexdigest()
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp)
 for target in ['linux-amd64','linux-arm64','windows-amd64']:
  (d/('guard-'+target)).write_bytes(('fixture '+target).encode())
  (d/('patchplan-windows-inventory.exe' if target.startswith('windows') else 'patchplan-agent-'+target)).write_bytes(('test '+target).encode())
 build(root,d,d/'a')
 build(root,d,d/'b')
 lines=(d/'a/SHA256SUMS').read_text().splitlines()
 assert len(lines)==3
 for line in lines:
  pin,name=line.split()
  assert sha((d/'a'/name).read_bytes())==sha((d/'b'/name).read_bytes())==pin
  with zipfile.ZipFile(d/'a'/name) as z:
   assert z.testzip() is None
   m=json.loads(z.read('manifest.json'))
   assert sha(z.read('manifest.json'))==json.loads(z.read('approval.json'))['ManifestSHA256']
   assert m['profile']=='home' and m['target'] in name
   for f,h in m['files'].items():assert sha(z.read(f))==h
   if 'linux' in name:
    for f in ['setup.sh','install.sh','patchplan-home-agent-go.openrc']:
     subprocess.run(['bash','-n'],input=z.read(f),check=True)
    assert b'/usr/local/lib/patchplan-home-agent-go/' in z.read('patchplan-home-agent-go.service')
   else:
    assert sha(z.read('patchplan-windows-inventory.exe')).encode() in z.read('Runner.ps1')
    runner=z.read('Runner.ps1')
    assert b'[Console]::InputEncoding = [Text.Encoding]::UTF8' not in runner
    assert b'$start.StandardInputEncoding = $utf8' in runner and b'[Console]::InputEncoding = $utf8' in runner
    installer=z.read('Install-Runner.ps1')
    assert b'PatchplanHomeAgent' in installer
    assert b'DeferStart=$true;TlsPolicy=$TlsPolicy' in z.read('Setup.ps1')
    assert b'-TlsPolicy $TlsPolicy -CertPath $certPath -UseDotNet' in installer
    assert b'$TlsPolicy=$script:PatchplanSuccessfulTls' in installer
    assert b"tlsPolicy=$TlsPolicy;tlsTransport='dotnet'" in installer
    assert b"$settings.tlsTransport -ceq 'dotnet'" in z.read('Runner.ps1')
    assert b'DisableKeepAlive=$true' in z.read('Transport.ps1')
    # K-26: the signed Windows package contains the shared strict stdin helper and both callers.
    transport=z.read('Transport.ps1')
    assert b'function Start-HomeUtf8InputProcess' in transport and b'function Send-HomeUtf8ProcessInput' in transport
    assert b'Start-HomeUtf8InputProcess $start' in runner and b'Send-HomeUtf8ProcessInput $process $json' in runner
    assert b'Start-HomeUtf8InputProcess $start' in transport and b'Send-HomeUtf8ProcessInput $process' in transport
   print('Verified fixture',name)

 assert len((d/'a/INSTALL-SHA256SUMS').read_text().splitlines())==2
 for line in (d/'a/INSTALL-SHA256SUMS').read_text().splitlines():
  pin,name=line.split()
  assert sha((d/'a'/name).read_bytes())==sha((d/'b'/name).read_bytes())==pin
  content=(d/'a'/name).read_text()
  assert '@@' not in content
  for line2 in lines:
   h,n=line2.split()
   if ('linux-install' in name and '-linux-' in n) or ('windows-install' in name and '-windows-' in n):assert h in content
  if name.endswith('.py'):compile(content,name,'exec')
  else:
   helper=(root/'agents/windows/Transport.ps1').read_text().split('# END HOME TLS')[0]
   assert helper in content and 'Invoke-WebRequest @tlsOptions' in content
   assert 'Expand-Archive' not in content
   assert content.index('Invoke-HomeTls -Download -Send') < content.index('$pkg=Expand-PatchplanZip') < content.index('Test-PatchplanRelease -Directory $pkg') < content.index('Setup.ps1" @opts')
   assert "$ReleasePublicKey=''" in content and 'function Test-PatchplanEd25519' in content
   assert 'SkipCertificateCheck' not in content
   assert content.index('Get-FileHash -LiteralPath $zip') < content.index('$downloadTls=$script:PatchplanSuccessfulTls') < content.index('TlsPolicy=$downloadTls')
  print('Verified launcher',name)
 # A server-only release must not change agent ZIPs or launcher pins.
 import shutil
 src=d/'server-only'
 shutil.copytree(root/'agents',src/'agents')
 shutil.copytree(root/'packaging',src/'packaging')
 (src/'guard').mkdir(); shutil.copy2(root/'guard/main.go',src/'guard/main.go')
 info=json.loads((root/'package.json').read_text())
 info['version']='9.0.0'
 (src/'package.json').write_text(json.dumps(info))
 build(src,d,d/'server-bump')
 for item in (d/'a').iterdir():assert item.read_bytes()==(d/'server-bump'/item.name).read_bytes()
 print('PASS: independent server release leaves every package and launcher unchanged')

 # 3.3.0 (P0-A): unsigned development builds carry no signature and no launcher key.
 V=runpy.run_path(str(root/'packaging/release_verify.py'))
 assert (d/'a/RELEASE-STATUS').read_text()=='UNSIGNED-DEVELOPMENT\n' and not (d/'a/RELEASE-INDEX.sig').exists()
 for line in lines:
  with zipfile.ZipFile(d/'a'/line.split()[1]) as z:
   assert 'release.sig' not in z.namelist() and json.loads(z.read('release.json'))['keyId']=='0000000000000000'
 assert "RELEASE_PUBLIC_KEY = ''" in (d/f'a/patchplan-home-{release}-linux-install.py').read_text()

 # Signed build with a throwaway fixture key (Node signer in place of tools/release-sign).
 import os,shutil as sh
 node=sh.which('node')
 assert node,'BLOCKED: node is needed for the fixture signer'
 keydir=Path(tempfile.mkdtemp())
 tool=keydir/'release-sign'
 tool.write_text('#!/bin/sh\nexec "%s" "%s" "$@"\n'%(node,root/'scripts/test-release-signer.mjs'));tool.chmod(0o700)
 kid,pub=subprocess.run([str(tool),'keygen',str(keydir/'k.pem')],capture_output=True,text=True,check=True).stdout.split()
 env={'PATCHPLAN_RELEASE_KEY':str(keydir/'k.pem'),'PATCHPLAN_RELEASE_PUBKEY':pub,'PATCHPLAN_RELEASE_SIGN_TOOL':str(tool)}
 old={k:os.environ.get(k) for k in env}
 os.environ.update(env)
 try:
  build(root,d,d/'s1');build(root,d,d/'s2')
  # A key inside the source tree is refused; a mismatching pinned public key is refused.
  inside=root/'.test-key.pem'
  sh.copy(keydir/'k.pem',inside)
  os.environ['PATCHPLAN_RELEASE_KEY']=str(inside)
  try:
   build(root,d,d/'s3');raise AssertionError('key inside source tree accepted')
  except ValueError as e:assert 'outside the source tree' in str(e)
  finally:inside.unlink()
  os.environ['PATCHPLAN_RELEASE_KEY']=str(keydir/'k.pem');os.environ['PATCHPLAN_RELEASE_PUBKEY']='A'*43+'='
  try:
   build(root,d,d/'s4');raise AssertionError('wrong pinned key accepted')
  except ValueError:pass
 finally:
  for k,v in old.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  sh.rmtree(keydir)
 public=V['parse_public_key'](pub)
 for item in (d/'s1').iterdir():assert item.read_bytes()==(d/'s2'/item.name).read_bytes(),item.name
 assert (d/'s1/RELEASE-STATUS').read_text()=='SIGNED\n'
 index,entries=V['verify_index']((d/'s1/RELEASE-INDEX.json').read_bytes(),(d/'s1/RELEASE-INDEX.sig').read_bytes(),public)
 assert sorted(entries)==sorted(x.name for x in (d/'s1').iterdir() if x.suffix in ('.zip','.py','.ps1'))
 for name,e in entries.items():assert sha((d/'s1'/name).read_bytes())==e['sha256']
 for target in ['linux-amd64','linux-arm64','windows-amd64']:
  stage=Path(tempfile.mkdtemp(dir=os.path.expanduser('~')))
  try:
   V['extract_zip'](str(d/'s1'/f'patchplan-home-{release}-{target}.zip'),str(stage/'x'))
   m=V['verify_release_dir'](str(stage/'x'),public,target,'install')
   assert m['keyId']==kid and m['version']==release
  finally:sh.rmtree(stage)
 launcher=(d/f's1/patchplan-home-{release}-linux-install.py').read_text()
 assert f"RELEASE_PUBLIC_KEY = '{pub}'" in launcher and kid in (d/'s1/RELEASE-TRUST.txt').read_text()
 assert f"$ReleasePublicKey='{pub}'" in (d/f's1/patchplan-home-{release}-windows-install.ps1').read_text()
 print('PASS: signed build is reproducible, every ZIP verifies, signed index covers every distributed file, unsafe keys refused')
