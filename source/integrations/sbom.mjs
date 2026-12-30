import {randomUUID} from 'node:crypto';

const prop=(key,value)=>({name:'patchplan:'+key,value:String(value)});
const iso=t=>Number.isSafeInteger(t)&&t>0&&t<8640000000000000?new Date(t).toISOString():'unknown';

const slug=value=>typeof value==='string'&&/^[a-z0-9][a-z0-9_.-]{0,63}$/i.test(value)?value:'';
const encode=value=>encodeURIComponent(value).replaceAll('%3A',':').replace(/[!'()*]/g,x=>'%'+x.charCodeAt(0).toString(16).toUpperCase());

// Keep the original display name and version; normalize only the PURL.
export function packageUrl(linux,c){
  const distro=slug(linux?.distro).toLowerCase();
  const type=new Map([['apt-get','deb'],['apk','apk'],['dnf','rpm'],['dnf5','rpm'],['zypper','rpm']]).get(linux?.manager);
  if(!type||!distro||!c.version||!c.name)return;
  let name=c.name,version=c.version,arch=slug(c.arch),epoch='';
  if(type==='deb'&&name.includes(':')){
    const parts=name.split(':');
    if(parts.length!==2||!slug(parts[1])||(arch&&arch!==parts[1]))return;
    [name,arch]=parts;
  }
  if(type==='rpm'){
    if(!arch||!name.endsWith('.'+arch))return;
    name=name.slice(0,-arch.length-1);
    const match=/^(\d+):(.+)$/.exec(version);
    if(match){epoch=match[1];version=match[2]}
  }
  if(!/^[a-z0-9_][a-z0-9._+~-]*$/i.test(name)||/[\s/]/.test(version))return;
  const qualifiers=[];
  if(arch)qualifiers.push('arch='+encode(arch));
  if(slug(linux.version))qualifiers.push('distro='+encode(distro+'-'+linux.version));
  if(epoch)qualifiers.push('epoch='+epoch);
  return 'pkg:'+type+'/'+distro+'/'+encode(name)+'@'+encode(version)+(qualifiers.length?'?'+qualifiers.join('&'):'');
}

export function sbom(rows,now=Date.now()){
  const components=[], properties=[];
  for(const row of rows){
    if(!Array.isArray(row.components))continue;
    const {id,received,applicationsReceived}=row;
    const host=[prop('host',id)];
    if(row.name)host.push(prop('hostname',row.name));
    const status=row.inventoryStatus||'missing';
    const coverage={host:id,channel:row.channel,status,received:iso(received)};
    if(row.channel==='windows-update'){
      coverage.applications=row.applicationStatus||'missing';
      coverage.applicationsReceived=iso(applicationsReceived);
    }
    // Preserve missing hosts and empty inventories even when no component exists.
    properties.push(prop('coverage',JSON.stringify(coverage)));
    const evidence=(source,apps)=>[...host,prop('source',source),
      prop('status',apps?coverage.applications:status),prop('received',apps?coverage.applicationsReceived:coverage.received)];
    if(row.linux){
      const {os,distro,version,kernel,arch}=row.linux;
      const machine=arch?[prop('arch',arch)]:[];
      if(os||distro)components.push({type:'operating-system',name:os||distro,...(version?{version}:{}),
        properties:[...evidence('linux-os',false),...machine,...(distro?[prop('distribution',distro)]:[])]});
      if(kernel)components.push({type:'operating-system',name:'Linux kernel',version:kernel,
        properties:[...evidence('running-kernel',false),...machine]});
    }
    if(row.windows){
      const {edition,build,name}=row.windows;
      components.push({type:'operating-system',name:name||'Windows',publisher:'Microsoft',
        ...(build?{version:build}:{}),properties:[...evidence('windows-os',true),prop('edition',edition),prop('build',build)]});
    }
    for(const c of row.components){
      const purl=c.kind==='linux'?packageUrl(row.linux,c):undefined;
      const properties=evidence(c.kind,c.kind==='machine');
      if(c.arch)properties.push(prop('arch',c.arch));
      if(c.maintainer)properties.push(prop('maintainer',c.maintainer));
      components.push({type:'application',name:c.name,...(c.version?{version:c.version}:{}),
        ...(purl?{purl}:{}),...(c.vendor?{supplier:{name:c.vendor}}:{}),
        ...(c.publisher?{publisher:c.publisher}:{}),properties});
    }
  }
  return {bomFormat:'CycloneDX',specVersion:'1.6',serialNumber:'urn:uuid:'+randomUUID(),version:1,
    metadata:{timestamp:iso(now),properties},components};
}
