#!/usr/bin/env python3
"""Upgrade 3.4.0 -> 3.4.1 (schema 3), mixed agents, refusal of the older server, restore and return, on one volume, with the
Compose files of each version, in containers with the production restrictions. Images are substitutes (see TEST-REPORT)."""
import re,base64,hashlib,hmac,http.client,json,os,shutil,ssl,struct,subprocess,sys,time,urllib.parse,uuid
from pathlib import Path
REPO=Path('/home/claude/work/patchplan-home');W=Path('/tmp/e2e/work6');PORT=8443;ORIGIN=f'https://localhost:{PORT}';PW='e2e-Password-1234567890'
def sh(*a,ok=True,**k):
    r=subprocess.run([str(x) for x in a],capture_output=True,text=True,**k)
    if ok and r.returncode: raise SystemExit(f'{a}\n{r.stdout}{r.stderr}')
    return r
n=0
def need(c,t):
    global n
    if not c: raise SystemExit('FAIL '+t)
    n+=1;print('ok  ',t,flush=True)
def overlay(ver,*files):
    d=W/ver; return ['docker','compose','--project-directory',str(W/'deploy'),'-p','pph-e2e','--env-file',str(W/'deploy/.env')]+[x for f in ('compose.yaml','compose.home-https.yaml','compose.secrets.yaml','compose.policy.yaml',*files) for x in ('-f',str(d/f))]
def req(m,p,b=None,cookie=None,form=False,auth=None):
    c=http.client.HTTPSConnection('localhost',PORT,context=ssl.create_default_context(cafile=W/'deploy/tls/fullchain.pem'),timeout=60)
    h={} if auth else {'Origin':ORIGIN}
    h['Content-Type']='application/x-www-form-urlencoded' if form else 'application/json'
    if cookie:h['Cookie']=cookie
    if auth:h['Authorization']='Bearer '+auth
    c.request(m,p,None if b is None else urllib.parse.urlencode(b) if form else json.dumps(b),h);r=c.getresponse();return r.status,r.getheader('Set-Cookie'),r.read().decode()
def up(ver,*files,wait=True):
    global CUR;CUR=overlay(ver,*files);sh(*CUR,'config','--quiet');sh(*CUR,'up','-d','--no-build','--force-recreate','workspace')
    for _ in range(120):
        s=sh('docker','inspect','--format','{{.State.Status}} {{.RestartCount}}',cid(),ok=False).stdout.split()
        if s and (s[0]!='running' or s[1]!='0') and not wait: return False
        try:
            if req('GET','/login')[0]==200:return True
        except OSError:pass
        time.sleep(.5)
    raise SystemExit('no answer\n'+logs())
def cid(): return sh(*CUR,'ps','-aq','workspace').stdout.strip()
def logs(): r=sh(*CUR,'logs','--no-color','workspace',ok=False);return r.stdout+r.stderr
def login(code=None): return req('POST','/login',{'username':'admin','password':PW,'next':'/',**({'code':code} if code else {})},form=True)
def cookie(code=None):
    s,c,b=login(code);need(s==303,'sign-in accepted'+(' with a code' if code else ' with the password'));return c.split(';')[0]
def totp(sec,ahead=0):
    k=base64.b32decode(sec.strip());m=hmac.new(k,struct.pack('>Q',int(time.time())//30+ahead),hashlib.sha1).digest();o=m[19]&15;return '%06d'%((struct.unpack('>I',m[o:o+4])[0]&0x7fffffff)%10**6)
def api(m,p,c,b=None):
    s,_,t=req(m,p,b,c);return s,json.loads(t) if t else None
def files(): return sorted(x for x in sh('docker','exec',cid(),'sh','-c','ls /data/backups 2>/dev/null || true').stdout.split())

def agent(path,tok,b): s,_,t=req('POST','/api/runner/'+path,b,auth=tok);return s,json.loads(t) if t else None
INV={'system':{},'updateState':'ok','repoState':'ok','repos':[],'updates':[{'id':'curl','name':'curl','current':'1','candidate':'2','source':'lab'}],'total':1,'packageComparison':True,'installedPackages':{'state':'ok','total':1,'rows':[{'name':'curl','installed':'1'}]}}
def poll(tok,new=False,extra={}):
    b={'agentVersion':'3.4.1' if new else '3.3.0','guardVersion':'3.3.0','agentApi':1,'reserveJob':True,'packageExceptions':True,'inventoryAttemptProtocol':True,**({'jobAttemptsV1':True,'jobVersionsV1':True,'jobIntentV1':True} if new else {}),**extra}
    s,r=agent('poll',tok,b);assert s==200,(s,r)
    if r.get('inventoryDue') and not r['job']:
        assert agent('poll',tok,{'inventoryStart':r['inventoryAttempt']})[1]['inventoryStartAccepted'];s,r=agent('poll',tok,{**b,'inventoryAttempt':r['inventoryAttempt'],'inventory':INV});assert s==200,r
    return r['job']
def claim(tok,j): return agent('poll',tok,{'claim':{'id':j['id'],'reservation':j['reservation']}})[1]['accepted']
SAFE={'state':'action','code':'PACKAGE_MANAGER_BUSY','message':'busy','installed':'','packageOutput':'','reboot':False}
def order(c,host):
    row=next(h for h in api('GET','/api/schedule/patches/hosts?channel=linux&package=curl',c)[1]['hosts'] if h['host']==host)
    s,r=api('POST','/api/schedule/patches',c,dict(channel='linux',package='curl',when='now',selected=[dict(host=host,version='2',**({'candidate':row['candidateId']} if 'candidateId' in row else {}))],requestId=str(uuid.uuid4()),parallel=1));assert s==200,r;return r['id']
def row(c,host,plan):
    runs={r['plan_id']:r['id'] for r in api('GET','/api/schedule?host='+host,c)[1]['runs']};return api('GET',f"/api/schedule/result?id={runs[plan]}&host={host}",c)[1]['rows'][0]
IMG={'3.4.0':'pph34:sub','3.4.1':'pph346:sub'}
vol=lambda x,img='pph346:sub':sh('docker','run','--rm','-v','pph-e2e_home-data:/d','--entrypoint','sh',img,'-c',x).stdout
schema=lambda f='patchplan-home.sqlite':vol(f"cd /tmp && node --input-type=module -e \"import {{DatabaseSync}} from 'node:sqlite';const d=new DatabaseSync('file:/d/{f}?immutable=1',{{readOnly:true}});console.log(d.prepare('PRAGMA user_version').get().user_version,d.prepare('PRAGMA integrity_check').get().integrity_check)\"").strip()
def q(f,sql):
    js="import {DatabaseSync} from 'node:sqlite';const d=new DatabaseSync('file:/d/%s?immutable=1',{readOnly:true});console.log(JSON.stringify(d.prepare('%s').all()))"%(f,sql)
    return sh('docker','run','--rm','-v','pph-e2e_home-data:/d','-w','/tmp','--entrypoint','node','pph346:sub','--input-type=module','-e',js).stdout.strip()
def main():
    global CUR
    subprocess.run(['docker','compose','-p','pph-e2e','down','-v'],capture_output=True);shutil.rmtree(W,ignore_errors=True);d=W/'deploy';(d/'tls').mkdir(parents=True);(d/'secrets').mkdir()
    for ver,ref,image in (('3.4.0','v3.4.0','pph34:sub'),('3.4.1','HEAD','pph346:sub')):
        (W/ver).mkdir()
        for f in sh('git','-C',REPO,'ls-tree','--name-only',ref).stdout.split():
            if f.startswith('compose'):
                t=sh('git','-C',REPO,'show',f'{ref}:{f}').stdout
                if f=='compose.yaml':
                    assert f'image: patchplan-home:{ver}' in t;t=t.replace('    build: .\n','').replace(f'image: patchplan-home:{ver}','image: '+image)
                (W/ver/f).write_text(t)
    sh('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',d/'tls/privkey.pem','-out',d/'tls/fullchain.pem')
    (d/'secrets/home-password').write_text(PW);(d/'server-policy.json').write_text(json.dumps({'interval':4}))
    (d/'.env').write_text(f'PATCHPLAN_TIMEZONE=Europe/Stockholm\nPATCHPLAN_ORIGIN={ORIGIN}\nPATCHPLAN_PORT={PORT}\nPATCHPLAN_BACKEND_TRANSPORT=tls\nPATCHPLAN_TLS_DIR={d}/tls\nPATCHPLAN_HOME_PASSWORD_SECRET={d}/secrets/home-password\nPATCHPLAN_SERVER_POLICY={d}/server-policy.json\nPATCHPLAN_HOME_TOTP_SECRET={d}/secrets/home-totp\n')
    for f in [*(d/'tls').iterdir(),*(d/'secrets').iterdir()]: os.chown(f,1000,1000);f.chmod(0o600)
    os.chmod(W,0o755)
    print('--- 3.4.0');up('3.4.0');c=cookie();hosts={n:str(uuid.uuid4()) for n in ('running','waiting','unknown','busy','new')}
    s,w=api('GET','/api/workspace',c);s,_=api('PUT','/api/workspace',c,{'revision':w['revision'],'data':{'hosts':[dict(id=h,name=n,site='S',env='E',group='g',os='Linux') for n,h in hosts.items()],'runs':[],'history':[],'guide':[],'threshold':48}});need(s==200,'3.4.0: five hosts')
    tok={}
    for n,h in hosts.items():
        s,r=api('POST','/api/schedule/runner',c,{'host':h,'channel':'linux'});tok[n]=agent('enroll',r['token'],{'channel':'linux'})[1]['token'];poll(tok[n])
    plan={n:order(c,hosts[n]) for n in hosts if n!='new'};api('GET','/api/schedule',c);job={n:poll(tok[n]) for n in ('running','unknown','busy')}
    need(all(claim(tok[n],j) for n,j in job.items()),'3.4.0: three jobs are claimed');agent('report',tok['unknown'],{'id':job['unknown']['id'],'state':'unknown','code':'OUTCOME_UNKNOWN','message':'x'});agent('report',tok['busy'],{'id':job['busy']['id'],**SAFE})
    need([row(c,hosts[n],plan[n])['state'] for n in plan]==['running','waiting','unknown','action'],'3.4.0: running, waiting, unknown, and busy ended as Action required')
    print('--- C-02: an agent of 3.4.1 with the server 3.4.0');p2=order(c,hosts['new']);api('GET','/api/schedule',c);j=poll(tok['new'],True)
    need('attempt' not in j and claim(tok['new'],j),'the job has no attempt and is claimed as before');s,r=agent('report',tok['new'],{'id':j['id'],**SAFE});need(s==200 and row(c,hosts['new'],p2)['state']=='action','its busy report ends the job as before')
    s,r=api('POST','/api/schedule/plans',c,dict(name='daily',action='linux',packages='curl',scope='selected',targets=list(hosts.values()),wall=time.strftime('%Y-%m-%dT12:00',time.localtime(time.time()+172800)),repeat='daily',window=60,parallel=5));need(s==200,'3.4.0: a daily schedule')
    s,_=api('POST','/api/schedule/operations',c,{'backup':True});need(s==200,'3.4.0: a backup');sh(*CUR,'stop');need(schema()=='1 ok','schema 1')
    print('--- D-01: 3.4.1 on the same volume');up('3.4.1');need('copy before migration written' in logs(),'the log names the copy');c=cookie()
    need([row(c,hosts[n],plan[n])['state'] for n in plan]==['running','waiting','unknown','action'],'the four jobs have the states they had');need(row(c,hosts['busy'],plan['busy']).get('attempts') is None,'the old busy job is not revived')
    need(poll(tok['running']) is None and poll(tok['unknown']) is None,'running and unknown still block their hosts');s,r=agent('report',tok['running'],{'id':job['running']['id'],'state':'installed','message':'done','installed':'curl 1 to 2'})
    need(r=={'ok':True} and row(c,hosts['running'],plan['running'])['state']=='installed','the job from before the upgrade reports its result')
    j=poll(tok['waiting']);need(j and 'attempt' not in j and claim(tok['waiting'],j),'C-01: an agent of 3.3.0 gets the waiting job in the old form');agent('report',tok['waiting'],{'id':j['id'],**SAFE});need(row(c,hosts['waiting'],plan['waiting'])['state']=='action','C-01: its busy result ends the job')
    P=api('GET','/api/schedule',c)[1]['plans'];need({p['intent'] for p in P if p['action']=='linux'}=={'exact'},'N04: every schedule from 3.4.0 with named packages is exact, none became latest')
    print('--- N05: latest allowed version with both agents');rows=lambda h:next(x for x in api('GET','/api/schedule/patches/hosts?channel=linux&package=curl',c)[1]['hosts'] if x['host']==h)
    time.sleep(66);poll(tok['waiting']);poll(tok['new'],True);need(rows(hosts['waiting'])['latestId']=='' and 'older than 3.4.1' in rows(hosts['waiting'])['latestReason'],'the page offers no order for the latest version to a host with 3.3.0')
    s,r=api('POST','/api/schedule/plans',c,dict(name='latest',action='linux',packages='curl',intent='latest',scope='selected',targets=[hosts['waiting'],hosts['new']],wall=time.strftime('%Y-%m-%dT%H:%M',time.localtime(time.time()+65)),repeat='once',window=60,parallel=5));need(s==200,'a schedule for the latest allowed version');lp=r['id'];time.sleep(68);api('GET','/api/schedule',c)
    need(poll(tok['waiting']) is None and row(c,hosts['waiting'],lp)['report']['code']=='INTENT_UNSUPPORTED','an agent of 3.3.0 never gets it, and the result says why')
    j=poll(tok['new'],True);need(j and j['intent']=='latest' and 'versions' not in j and j['sources']=={'curl':'curl\tlab\t'} and claim(tok['new'],j),'an agent of 3.4.1 gets the terms and no version');agent('report',tok['new'],{'id':j['id'],'reservation':j['reservation'],'state':'action','code':'SOURCE_CHANGED','message':'x'})
    print('--- a retry with the real clock');time.sleep(66);poll(tok['new'],True);p3=order(c,hosts['new']);api('GET','/api/schedule',c);j=poll(tok['new'],True);need(j['attempt']==1 and claim(tok['new'],j),'an agent of 3.4.1 gets attempt 1')
    T={**SAFE,'id':j['id'],'reservation':j['reservation'],'retryDisposition':'SAFE_PRE_MUTATION_BUSY','mutationStarted':False};need(agent('report',tok['new'],T)[1]=={'ok':True},'busy');t=time.time();v=row(c,hosts['new'],p3);need(v['state']=='waiting' and v['wait']['reason']=='busy','the job waits')
    sh(*CUR,'restart','workspace')
    for _ in range(100):
        try:
            if req('GET','/login')[0]==200:break
        except OSError:pass
        time.sleep(.3)
    c=cookie();need(agent('report',tok['new'],T)[1]=={'ok':True} and row(c,hosts['new'],p3)['attempts']['next']==v['attempts']['next'],'after a restart of the container the same report changes nothing');k=None
    while not k: time.sleep(3);k=poll(tok['new'],True)
    print(f'     offered again after {time.time()-t:.0f} s');need(time.time()-t>=64 and k['attempt']==2 and k['id']!=j['id'] and claim(tok['new'],k),'attempt 2 with a new ID')
    print('--- D-03: backup while an attempt runs, restore with the command of the README');s,_=api('POST','/api/schedule/operations',c,{'backup':True});snap=files()[-1]
    sh(*CUR,'exec','-T','workspace','node','backup.mjs',snap,'--tokens=keep');sh(*CUR,'stop','workspace');vol('cd /d; mkdir pre; mv patchplan-home.sqlite* pre/; mv restored.sqlite patchplan-home.sqlite')
    up('3.4.1');c=cookie();need(row(c,hosts['new'],p3)['state']=='unknown','the running attempt is unknown after the restore');s,r=agent('report',tok['new'],{'id':k['id'],'reservation':k['reservation'],'state':'installed','message':'x','installed':'y'});need(r.get('late') and poll(tok['new'],True) is None,'its late result releases nothing')
    old=[f for f in files() if f!=snap and f.startswith('patchplan-')][0];r=sh(*CUR,'exec','-T','workspace','node','backup.mjs',old,'--tokens=keep',ok=False);need(r.returncode!=0 and 'another database schema' in r.stderr,'a snapshot of 3.4.0 is refused by 3.4.1 with the reason')
    s,_=api('POST','/api/schedule/runner',c,{'host':hosts['busy'],'channel':'linux','revoke':True});need(s==200,'a token is revoked in 3.4.1')
    print('--- D-04: 3.4.0 on schema 3');sh(*CUR,'stop');need(schema()=='3 ok','schema 3');dig=lambda:vol('sha256sum /d/patchplan-home.sqlite');a=dig();need(up('3.4.0',wait=False) is False and 'PPH_DATABASE_NEWER' in logs() and dig()==a,'3.4.0 refuses to start and changes nothing');sh(*CUR,'down')
    copy=vol('ls /d/backups | grep before-schema-2').split();need(len(copy)==1 and schema('backups/'+copy[0])=='1 ok','one verified copy with schema 1')
    need('waiting' in q('backups/'+copy[0],'SELECT DISTINCT state FROM schedule_result'),'the copy itself still has the waiting job that 3.4.1 has already sent out')
    print('--- back to 3.4.0 with the commands of docs/MAINTENANCE.md')
    script=re.findall(r"--entrypoint sh workspace -c '\n(.+?)'\n",(REPO/'docs/MAINTENANCE.md').read_text(),re.S);assert len(script)==1
    CUR=overlay('3.4.0');sh(*CUR,'stop','workspace');r=sh(*CUR,'run','--rm','-T','--no-deps','--entrypoint','sh','workspace','-c',script[0]);print('     ',(r.stdout+r.stderr).strip().splitlines()[-1][:200]);need(schema()=='1 ok','schema 1 is in place')
    print('--- back to 3.4.0 with that copy');(d/'server-policy.json').write_text(json.dumps({'interval':4,'busyRetries':0}));need(up('3.4.0',wait=False) is False and 'Invalid server policy keys' in logs(),'with busyRetries in the policy file 3.4.0 does not start, as documented')
    (d/'server-policy.json').write_text(json.dumps({'interval':4}));up('3.4.0');c=cookie();got=[row(c,hosts[n],plan[n])['state'] for n in plan];need(got==['unknown','cancelled','unknown','action'],'what ran is unknown, what waited is cancelled: '+' '.join(got))
    P=api('GET','/api/schedule',c)[1]['plans'];need(P and all(p['cancelled'] for p in P),f'all {len(P)} schedules are off')
    need(agent('poll',tok['busy'],{'agentVersion':'3.3.0','agentApi':1,'reserveJob':True})[0]==401,'the token that was revoked in 3.4.1 stays revoked');need(all(poll(tok[n]) is None for n in ('waiting','new','unknown','running')) and all(poll(tok[n]) is None for n in ('waiting','new')),'the other agents are known and nobody gets an old job');need(agent('report',tok['new'],{'id':k['id'],**SAFE})[0]==404,'an attempt that 3.4.0 does not know gets 404')
    sh(*CUR,'stop');(d/'server-policy.json').write_text(json.dumps({'interval':4,'busyRetries':0}));up('3.4.1');c=cookie();need(api('GET','/api/schedule/operations',c)[1]['policy']['busyRetries']==0,'forward again, retries switched off in the policy file')
    sh(*CUR,'down','-v');print(f'PASS: {n} checks')
main()
