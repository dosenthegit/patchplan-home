import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {join} from 'node:path';
// Build the single-line command from the same reviewed TLS helper used by the agent.
const tlsSource=readFileSync(new URL('./agents/windows/Transport.ps1',import.meta.url),'utf8').split('# END HOME TLS');
if(tlsSource.length!==2)throw Error('Missing Windows TLS helper');
const tlsHelper=tlsSource[0].trim().replace(/\r?\n\s*/g,'; ').replaceAll('{; ','{ ').replaceAll('; else ',' else ').replaceAll('; elseif ',' elseif ');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const https=origin=>typeof origin==='string' && /^https:\/\/(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d+)?$/i.test(origin);
// K-06: the shared, versioned definition of a complete Home release.
const contents=JSON.parse(readFileSync(new URL('./packaging/release-contents.json',import.meta.url),'utf8'));
if(contents.schema!=='patchplan-home-release-contents-v1'||contents.product!=='patchplan-home'||contents.edition!=='home')throw Error('Invalid Home release contents definition');
const targets=contents.targets;
// Canonical JSON (sorted keys, no spaces): the signer only signs this form, so any other byte
// sequence - including duplicate or case-variant keys that JSON.parse would silently merge - is refused.
const canonical=value=>Array.isArray(value)?'['+value.map(canonical).join(',')+']':
 value&&typeof value==='object'?'{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}':JSON.stringify(value);
export function catalog(directory,version){
 if(!/^\d+\.\d+\.\d+$/.test(version))throw Error('Invalid Home build version');
 const names=targets.map(t=>contents.package.replace('{version}',version).replace('{target}',t));
 const files=new Map(), launchers=new Map();
 function load(index,names,map){
  const pins=readFileSync(join(directory,index),'utf8').trim().split('\n');
  if(pins.length!==names.length)throw Error('Incomplete Home build');
  for(const [i,name] of names.entries()){
   const bytes=readFileSync(join(directory,name));
   const hash=digest(bytes);
   if(pins[i]!==hash+'  '+name)throw Error('Home package integrity failure');
   map.set(name,{bytes,name,hash});
  }
 }
 load('SHA256SUMS',names,files);
 const [linux,windows]=contents.launchers.map(n=>n.replace('{version}',version));
 if(!linux.endsWith('-linux-install.py')||!windows.endsWith('-windows-install.ps1'))throw Error('Invalid Home release contents definition');
 load('INSTALL-SHA256SUMS',[linux,windows],launchers);
 // 3.3.0 (P0-A): the server distributes the signed release index but cannot verify or vouch for
 // it: hosts verify it with their local trust store, and administrators compare the launcher
 // hash with the independently published trust sheet. The server only checks consistency.
 const status=readFileSync(join(directory,'RELEASE-STATUS'),'utf8').trim();
 if(status!=='SIGNED'&&status!=='UNSIGNED-DEVELOPMENT')throw Error('Invalid Home release status');
 const indexBytes=readFileSync(join(directory,'RELEASE-INDEX.json'));
 const indexText=indexBytes.toString('ascii');
 const index=JSON.parse(indexText);
 if(!/^[\x20-\x7e]+$/.test(indexText)||canonical(index)!==indexText||Object.keys(index).sort().join()!=='edition,files,keyId,product,schema,version'||
    !Array.isArray(index.files)||new Set(index.files.map(f=>String(f?.name).toLowerCase())).size!==index.files.length)throw Error('Home release index integrity failure');
 const listed=[...files.values(),...launchers.values()].sort((a,b)=>a.name<b.name?-1:1).map(f=>({name:f.name,sha256:f.hash,size:f.bytes.length}));
 if(index.schema!=='patchplan-home-release-index-v1'||index.product!=='patchplan-home'||index.edition!=='home'||index.version!==version||
    !/^[a-f0-9]{16}$/.test(index.keyId)||(status==='SIGNED')===(index.keyId==='0000000000000000')||
    JSON.stringify(index.files)!==JSON.stringify(listed))throw Error('Home release index integrity failure');
 let indexSig=null;
 if(status==='SIGNED'){
  indexSig={bytes:readFileSync(join(directory,'RELEASE-INDEX.sig')),name:'RELEASE-INDEX.sig'};
  if(!/^[A-Za-z0-9+/]{86}==\n?$/.test(indexSig.bytes.toString('ascii')))throw Error('Home release index signature malformed');
 }
 const index_file={bytes:indexBytes,name:'RELEASE-INDEX.json'};
 function send(res,file,type){
  res.writeHead(200,{'Content-Type':type,'Content-Disposition':'attachment; filename="'+file.name+'"','Content-Length':file.bytes.length,'X-Content-Type-Options':'nosniff','Cache-Control':'private, no-store'}).end(file.bytes);
 }
 function deny(res){res.writeHead(403,{'Cache-Control':'no-store'}).end();return true}
 const serve=(req,res,path,principal,origin,authorizePackage)=>{
  if(path.startsWith('/install/')){
   if(req.method!=='GET'||!https(origin)||req.headers['sec-fetch-site']==='cross-site'||req.headers.origin)return deny(res);
   if(path==='/install/release-index.json'){send(res,index_file,'application/json');return true}
   if(path==='/install/release-index.sig'){if(!indexSig)return deny(res);send(res,indexSig,'text/plain');return true}
   if(path.startsWith('/install/launcher/')){
    const file=launchers.get(path.slice('/install/launcher/'.length));
    if(!file)return deny(res);
    send(res,file,'application/octet-stream');return true;
   }
   const match=/^\/install\/package\/(linux|windows-update|winget)\/([^/]+)$/.exec(path);
   const file=match&&files.get(match[2]);
   if(!file||!(match[1]==='linux'? file.name.endsWith('-linux-amd64.zip')||file.name.endsWith('-linux-arm64.zip'):file.name.endsWith('-windows-amd64.zip'))
    ||!authorizePackage?.(req.headers.authorization,match[1]))return deny(res);
   send(res,file,'application/zip');return true;
  }
  if(!path.startsWith('/api/home-packages/'))return false;
  const file=files.get(path.slice('/api/home-packages/'.length));
  if(!file||principal?.role!=='admin'||req.method!=='GET'||!https(origin)||req.headers['sec-fetch-site']==='cross-site')return deny(res);
  send(res,file,'application/zip');return true;
 };
 serve.commands=origin=>{
  if(!https(origin))throw Error('Invalid installer origin');
  const linuxHash=launchers.get(linux).hash,winHash=launchers.get(windows).hash;
  // All arguments are fixed, validated build metadata. No credential or policy in the command.
  const linuxCmd=`sudo bash -c 'set -euo pipefail; export PATH=/usr/sbin:/usr/bin:/sbin:/bin; umask 077; d=$(mktemp -d /root/patchplan-home.XXXXXX); trap "rm -rf -- \\"$d\\"" EXIT; curl -q --proto =https --tlsv1.2 --fail --silent --show-error --max-time 120 --max-filesize 1048576 "$1/install/launcher/$2" -o "$d/installer.py"; printf "%s  %s\\n" "$3" "$d/installer.py" | sha256sum -c -; python3 -I "$d/installer.py" "$1"' _ '${origin}' '${linux}' '${linuxHash}'`;
  const winCmd=channel=>`& { $ErrorActionPreference='Stop'; ${tlsHelper}; if (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Run elevated 64-bit PowerShell'}; $d=Join-Path $env:ProgramFiles ('PatchplanHomeLauncher-'+[guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $d | Out-Null; try { & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'; if ($LASTEXITCODE) {throw 'Cannot secure staging'}; $p=Join-Path $d 'install.ps1'; Invoke-HomeTls -Download -Send { param($tlsOptions); Invoke-WebRequest @tlsOptions -DisableKeepAlive -UseBasicParsing -Uri '${origin}/install/launcher/${windows}' -MaximumRedirection 0 -TimeoutSec 60 -OutFile $p }; Write-Host "Launcher TLS policy: $script:PatchplanSuccessfulTls"; if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne '${winHash}') {throw 'Installer hash mismatch'}; & $p -Server '${origin}' -Channel '${channel}' } finally {Remove-Item -LiteralPath $d -Recurse -Force} }`;
  return {linux:linuxCmd,'windows-update':winCmd('windows-update'),winget:winCmd('winget')};
 };
 serve.trust={status,keyId:index.keyId,launchers:{linux:launchers.get(linux).hash,windows:launchers.get(windows).hash}};
 return serve;
}
