"""Package an immutable snapshot. No signing material, runtime settings or host state.

3.3.0 (P0-A): every package ZIP carries release.json, a canonical manifest of all other files,
and release.sig, its Ed25519 signature. Signing happens only when the release builder provides
PATCHPLAN_RELEASE_KEY (PKCS#8 PEM path outside the source tree), PATCHPLAN_RELEASE_PUBKEY (the
expected base64 public key, pinned independently) and PATCHPLAN_RELEASE_SIGN_TOOL (a built
tools/release-sign binary). Without them the build is UNSIGNED-DEVELOPMENT: no release.sig is
written, launchers carry no trusted key and refuse to install, and nothing verifies it.
"""
from pathlib import Path
import json,hashlib,zipfile,re,sys,os,subprocess,base64,runpy
def sha(data):return hashlib.sha256(data).hexdigest()
def encode(obj):return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
UNSIGNED_KEY_ID='0000000000000000'
def signer(root):
    """Return (public_b64, key_id, sign) for a signed build, or None for UNSIGNED-DEVELOPMENT."""
    names=('PATCHPLAN_RELEASE_KEY','PATCHPLAN_RELEASE_PUBKEY','PATCHPLAN_RELEASE_SIGN_TOOL')
    values=[os.environ.get(n,'') for n in names]
    if not any(values):return None
    if not all(values):raise ValueError('Signed build needs '+', '.join(names))
    key,expected,tool=values
    verifier=runpy.run_path(str(root/'packaging/release_verify.py'))
    public=verifier['parse_public_key'](expected)
    key_path=Path(key).resolve(strict=True)
    if key_path==root.resolve() or root.resolve() in key_path.parents:raise ValueError('Private release key must be outside the source tree')
    shown=subprocess.run([tool,'pubkey',str(key_path)],capture_output=True,text=True,check=True,timeout=30).stdout.split()
    if shown!=[verifier['key_id'](public),expected]:raise ValueError('Release key does not match the pinned public key')
    def sign(raw):
        result=subprocess.run([tool,'sign',str(key_path)],input=raw,capture_output=True,check=True,timeout=30).stdout
        signature=verifier['parse_signature'](result)
        # Independent check with the bootstrap verifier before anything is written.
        if not verifier['ed25519_verify'](public,raw,signature):raise ValueError('Release signature self-check failed')
        return base64.b64encode(signature)+b'\n'
    return expected,verifier['key_id'](public),sign
def release_document(target,version,agent,guard,api,files,key_id):
    platform,arch=target.split('-')
    listing=[dict(name=n,size=len(b),sha256=sha(b)) for n,b in sorted(files.items())]
    return encode(dict(schema='patchplan-home-release-v2',product='patchplan-home',edition='home',platform=platform,arch=arch,
                       target=target,version=version,components=dict(agent=agent,guard=guard,api=api),files=listing,keyId=key_id))
def package(root,binaries,out):
    signing=signer(root)
    key_id=signing[1] if signing else UNSIGNED_KEY_ID
    info=json.loads((root/'package.json').read_bytes())
    version=info['agentVersion'] # monotonic package release, independent of server
    components=info['components']
    if components['api']!=1 or any(not re.fullmatch(r'\d+\.\d+\.\d+',components[k]) for k in ('linux','windows','guard')):raise ValueError('Invalid Home components')
    linux=(root/'agents/go/main.go').read_text()
    windows=(root/'agents/windows/Runner.ps1').read_text()
    guard=(root/'guard/main.go').read_text()
    # 3.3.0 (H-09): both agents ask the installed Guard for its version; Guard binds its own.
    if 'var version = "'+components['linux']+'"' not in linux or 'const guardVersion = "'+components['guard']+'"' not in guard or "$agentVersion = '"+components['windows']+"'" not in windows or '$Payload.guardVersion=' in windows:raise ValueError('Component binding mismatch')
    if info['name']!='patchplan-home' or not re.fullmatch(r'\d+\.\d+\.\d+',version):raise ValueError('Wrong Home version')
    out.mkdir()
    index={}
    for target in ['linux-amd64','linux-arm64','windows-amd64']:
        win=target.startswith('windows')
        folder=root/'agents'/target.split('-')[0]
        names=['Install-Runner.ps1','Inventory.ps1','Runner.ps1','Transport.ps1'] if win else ['install.sh','enroll.py']
        files={n:(folder/n).read_bytes() for n in names}
        extras=['Configure-Guard.ps1','Uninstall-Runner.ps1','Setup.ps1','Upgrade-Windows.ps1','Windows-Deployment.ps1','Maint-Windows.ps1','ReleaseVerify.ps1'] if win else ['configure-guard-linux.py','uninstall-linux.py','setup.sh','check-runtime.py','preflight-linux.py','upgrade-linux.py','recover-linux.py','maint-linux.py','release_verify.py','trust-linux.py','patchplan-home-maint']
        files.update({n:(root/'packaging'/n).read_bytes() for n in extras})
        files['patchplan-guard.exe' if win else 'patchplan-guard']=(binaries/('guard-'+target)).read_bytes()
        if win:
            name='patchplan-windows-inventory.exe'
            files[name]=(binaries/name).read_bytes()
            marker=b"$script:inventoryHash = ''"
            if files['Runner.ps1'].count(marker)!=1 or ("$agentVersion = '"+components['windows']+"'").encode() not in files['Runner.ps1']:raise ValueError('Windows binding mismatch')
            files['Runner.ps1']=files['Runner.ps1'].replace(marker,b"$script:inventoryHash = '"+sha(files[name]).encode()+b"'")
        else:
            name='patchplan-agent-'+target
            files[name]=(binaries/name).read_bytes()
            for ext in ['timer','service','openrc']:
                n='patchplan-home-agent-go.'+ext
                files[n]=(root/'agents/go'/n.replace('patchplan-home-agent-go','patchplan-agent-go')).read_bytes()
        if not all(files.values()):raise ValueError('Empty build input')
        files['manifest.json']=encode(dict(schema='patchplan-release-v1',profile='home',version=version,agentVersion=components['windows' if win else 'linux'],guardVersion=components['guard'],agentApi=components['api'],target=target,files={n:sha(b) for n,b in files.items()}))
        files['approval.json']=encode(dict(Version=version,ManifestSHA256=sha(files['manifest.json'])))
        release=release_document(target,version,components['windows' if win else 'linux'],components['guard'],components['api'],files,key_id)
        files['release.json']=release
        if signing:files['release.sig']=signing[2](release)
        name=f'patchplan-home-{version}-{target}.zip'
        with zipfile.ZipFile(out/name,'x') as z:
            for n,data in sorted(files.items()):
                entry=zipfile.ZipInfo(n)
                entry.external_attr=0o100600<<16
                # N-16: stored, not deflated - the bytes do not depend on the zlib version of the build image.
                z.writestr(entry,data,compress_type=zipfile.ZIP_STORED)
        index[name]=sha((out/name).read_bytes())
    (out/'SHA256SUMS').write_text(''.join(f'{v}  {k}\n' for k,v in index.items()))
    if not (root/"packaging/install-online-linux.py").is_file():raise ValueError("Missing Home installer")
    installers={}
    public=signing[0] if signing else ''
    for osname, ext in [('linux','py'),('windows','ps1')]:
        template=(root/'packaging'/f'install-online-{osname}.{ext}').read_text()
        template=template.replace('@@VERSION@@',version).replace('@@RELEASE_PUBLIC_KEY@@',public)
        if osname=='linux':
            pins={target:index[f'patchplan-home-{version}-{target}.zip'] for target in ('linux-amd64','linux-arm64')}
            template=template.replace('@@LINUX_PINS@@',json.dumps(pins,sort_keys=True))
            # The launcher embeds the bootstrap verifier and verifies before executing package code.
            template=template.replace('@@RELEASE_VERIFY_B64@@',base64.b64encode((root/'packaging/release_verify.py').read_bytes()).decode())
        else:
            transport=(root/'agents/windows/Transport.ps1').read_text()
            if transport.count('# END HOME TLS')!=1:raise ValueError('Missing TLS helper')
            template=template.replace('@@HOME_TLS@@',transport.split('# END HOME TLS')[0])
            template=template.replace('@@WINDOWS_PIN@@',index[f'patchplan-home-{version}-windows-amd64.zip'])
            # The launcher embeds the PowerShell verifier and verifies before executing package code.
            verifier=(root/'packaging/ReleaseVerify.ps1').read_text()
            if '@@' in verifier:raise ValueError('Verifier cannot be embedded')
            template=template.replace('@@RELEASE_VERIFY_PS@@',verifier)
        if '@@' in template:raise ValueError('Unresolved installer template')
        name=f'patchplan-home-{version}-{osname}-install.{ext}'
        data=template.encode()
        (out/name).write_bytes(data)
        installers[name]=sha(data)
    (out/'INSTALL-SHA256SUMS').write_text(''.join(f'{v}  {k}\n' for k,v in installers.items()))
    # Signed index of everything the server distributes, and the human trust sheet that the
    # release owner publishes through an independent channel (not through the Home server).
    listing=[dict(name=n,size=(out/n).stat().st_size,sha256=h) for n,h in sorted({**index,**installers}.items())]
    release_index=encode(dict(schema='patchplan-home-release-index-v1',product='patchplan-home',edition='home',version=version,keyId=key_id,files=listing))
    (out/'RELEASE-INDEX.json').write_bytes(release_index)
    status='SIGNED' if signing else 'UNSIGNED-DEVELOPMENT'
    if signing:(out/'RELEASE-INDEX.sig').write_bytes(signing[2](release_index))
    (out/'RELEASE-STATUS').write_text(status+'\n')
    sheet=[f'Patchplan Home {version} release trust sheet ({status})',
           'Publish this sheet through a channel the Home server does not control. Compare it before running any launcher.','',
           f'Release key ID: {key_id}',f'Release public key (Ed25519, base64): {public or "NONE - unsigned development build, not installable"}','']
    sheet+=[f'Launcher SHA256 {h}  {n}' for n,h in installers.items()]
    sheet+=[f'Package SHA256  {h}  {n}' for n,h in index.items()]
    (out/'RELEASE-TRUST.txt').write_text('\n'.join(sheet)+'\n')
if __name__=='__main__':package(*map(Path,sys.argv[1:]))
