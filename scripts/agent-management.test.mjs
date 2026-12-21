import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('../public/app.js',import.meta.url),'utf8');
const functions=source.slice(source.indexOf('const agentChannels='),source.indexOf("dialog.addEventListener('submit'"));
function fixture(role='admin',signed=true){
  let shown;
  const context=vm.createContext({
    esc:v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),
    btn:(label,action)=>'<button data-action="'+action+'">'+label+'</button>',
    tag:v=>String(v),fmt:v=>String(v||'unknown'),demo:false,contactError:'',
    dialog:{querySelector:()=>({})},
    showDialog:(title,desc,body)=>{shown={title,desc,body}},
    channelName:{linux:'Linux','windows-update':'Windows Update',winget:'WinGet'},
    channelContact:r=>({status:r?.uninstalled_at?'Uninstalled':r?'Reporting':'Missing agent',lastSeen:r?.last_seen}),
    agentContacts:new Map([['h',[{channel:'windows-update',agent_version:'3.2.0',permissions:{agentProfile:'inventory'}}]]]),
    securityInfo:{role,agentVersion:'3.2.2',agentOrigin:'https://example.invalid',
      ...(role==='admin'?{releaseTrust:{status:signed?'SIGNED':'UNSIGNED-DEVELOPMENT',keyId:'synthetic',launchers:{linux:'test',windows:'test'}},
      installCommands:{linux:'linux launcher','windows-update':'update launcher',winget:'winget launcher'}}:{})}
  });
  vm.runInContext(functions,context);
  return {run:expr=>{vm.runInContext(expr,context);return shown;}};
}
test('channel-specific enrollment, separate package and local maintenance views',()=>{
  const {run}=fixture();
  const install=run("agentInstallationGuide('winget')").body;
  assert.match(install,/winget launcher/);
  assert.doesNotMatch(install,/linux launcher|update launcher|\/api\/home-packages/);
  const local=run("agentMaintenanceGuide('windows-update')").body;
  assert.match(local,/-Operation Menu -Channel windows-update/);
  assert.match(local,/both installed Windows channels/);
  assert.doesNotMatch(local,/launcher|\/api\/schedule\/runner/);
  const download=run('agentDownloadsGuide()').body;
  assert.match(download,/patchplan-home-3\.2\.2-linux-arm64\.zip/);
  assert.match(download,/patchplan-home-3\.2\.2-windows-amd64\.zip/);
  assert.doesNotMatch(download,/winget launcher/);
});
test('per-host channel and role separation; unsigned images do not offer installer or ZIP',()=>{
  const host="{id:'h',name:'<test>',os:'Windows'}";
  const {run}=fixture();
  const management=run('agentManage('+host+')').body;
  assert.match(management,/agent-enroll:h:windows-update/);
  assert.match(management,/agent-enroll:h:winget/);
  assert.match(management,/agent-revoke:h:windows-update/);
  assert.doesNotMatch(management,/agent-revoke:h:winget/);
  assert.match(management,/Reported runtime: 3\.2\.0 · Signed package offered: 3\.2\.2/);
  const viewer=fixture('viewer').run('agentManage('+host+')').body;
  assert.doesNotMatch(viewer,/agent-enroll|agent-revoke/);
  const unsigned=fixture('admin',false);
  assert.doesNotMatch(unsigned.run("agentInstallationGuide('linux')").body,/linux launcher/);
  assert.doesNotMatch(unsigned.run('agentDownloadsGuide()').body,/\/api\/home-packages/);
});

test('interactive menu guidance identifies supported Windows consoles and excludes ISE',()=>{
  const {run}=fixture();
  for (const channel of ['windows-update','winget']) {
    const local=run("agentMaintenanceGuide('"+channel+"')").body;
    assert.match(local,/powershell\.exe/);
    assert.match(local,/pwsh\.exe/);
    assert.match(local,/Windows PowerShell ISE is not supported by the interactive menu/);
  }
  assert.doesNotMatch(run("agentMaintenanceGuide('linux')").body,/Windows PowerShell ISE/);
});
