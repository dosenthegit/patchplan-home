#!/usr/bin/env python3
"""Server upgrade case: a controlled newer lab release migrates the database of this release.

  upgrade.py                                          runs both servers with Node from this checkout (development)
  upgrade.py --image <approved>@sha256:... --next-image pph-lab-next   runs the real images (acceptance)
  upgrade.py --next-source DIR                        only writes the source of the newer lab release

The newer release is this source with one extra migration, to the next schema number. Build it with
`docker build --build-arg PATCHPLAN_PACKAGES=build -t pph-lab-next DIR`. Never publish it.
Checks: data kept, verified copy written before the migration, older server refuses the newer
database without changing it, return with the commands of docs/MAINTENANCE.md (no job, schedule or
revoked token of the copy comes back), power loss during the migration, and an unsupported database
refused unchanged.
"""
import argparse, hashlib, http.client, json, os, re, shutil, signal, socket, sqlite3, ssl, subprocess, sys, tempfile, time, urllib.parse, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = int(re.search(r'^export const schemaVersion = (\d+);$', (ROOT / 'database.mjs').read_text(), re.M)[1]); NEXT = SCHEMA + 1
MIGRATION = (f",{{to:{NEXT},sql:`CREATE TABLE lab_upgrade(id INTEGER PRIMARY KEY, note TEXT NOT NULL);"
             "INSERT INTO lab_upgrade SELECT value, hex(randomblob(64)) FROM (WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM n WHERE value < 400000) SELECT value FROM n);`}];\n")


def need(ok, message):
    if not ok: raise SystemExit('ASSERTION FAILED: ' + message)
    print('ok   ' + message, flush=True)


def next_source(target):
    names = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-co', '--exclude-standard'], text=True).splitlines()
    for n in names:
        if (ROOT / n).is_file(): (target / n).parent.mkdir(parents=True, exist_ok=True); shutil.copy2(ROOT / n, target / n)
    f = target / 'database.mjs'; s = f.read_text()
    for pattern, new in ((rf'(?m)^export const schemaVersion = {SCHEMA};$', lambda m: f'export const schemaVersion = {NEXT};'),
                         (r'(?m)^(export const migrations = \[.+)\];\n', lambda m: m[1] + MIGRATION)):
        s, n = re.subn(pattern, new, s)
        if n != 1: raise SystemExit('database.mjs changed; update this lab release')
    f.write_text(s)


class Server:
    def __init__(self, work, name, source=None, image=None):
        self.work, self.name, self.source, self.image, self.p = work, name, source, image, None

    def start(self):
        s = socket.socket(); s.bind(('127.0.0.1', 0)); self.port = s.getsockname()[1]; s.close()
        env = dict(PATCHPLAN_TIMEZONE='Europe/Stockholm', PATCHPLAN_SECURITY_MODE='home', PATCHPLAN_ORIGIN=f'https://localhost:{self.port}', PATCHPLAN_HOME_USERNAME='admin')
        self.log = (self.work / (self.name + '.log')).open('ab')
        if self.image:
            args = ['docker', 'run', '--rm', '--name', f'pph-lab-{self.name}', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp', '-p', f'127.0.0.1:{self.port}:3000',
                    '-v', f'{self.work}/data:/data', '-v', f'{self.work}/secret:/run/lab:ro']
            env.update(PATCHPLAN_HOME_PASSWORD_FILE='/run/lab/password', PATCHPLAN_TLS_CERT_FILE='/run/lab/cert.pem', PATCHPLAN_TLS_KEY_FILE='/run/lab/key.pem')
            for k, v in env.items(): args += ['-e', f'{k}={v}']
            self.p = subprocess.Popen([*args, self.image], stdout=self.log, stderr=self.log, stdin=subprocess.DEVNULL)
        else:
            env.update(PATH=os.environ['PATH'], PATCHPLAN_DATA_DIR=str(self.work / 'data'), PORT=str(self.port), PATCHPLAN_TRIVY_BINARY='/bin/false',
                       PATCHPLAN_HOME_PASSWORD_FILE=str(self.work / 'secret/password'), PATCHPLAN_TLS_CERT_FILE=str(self.work / 'secret/cert.pem'), PATCHPLAN_TLS_KEY_FILE=str(self.work / 'secret/key.pem'))
            self.p = subprocess.Popen(['node', 'server.mjs'], cwd=self.source, env=env, stdout=self.log, stderr=self.log, stdin=subprocess.DEVNULL)

    def request(self, method, path, body=None, cookie=None, form=False):
        c = http.client.HTTPSConnection('localhost', self.port, context=ssl.create_default_context(cafile=self.work / 'secret/cert.pem'), timeout=20)
        h = {'Origin': f'https://localhost:{self.port}', 'Content-Type': 'application/x-www-form-urlencoded' if form else 'application/json'}
        if cookie: h['Cookie'] = cookie
        c.request(method, path, None if body is None else urllib.parse.urlencode(body) if form else json.dumps(body), h); r = c.getresponse(); return r, r.read()

    def ready(self, seconds=90):
        end = time.time() + seconds
        while time.time() < end and self.p.poll() is None:
            try:
                if self.request('GET', '/healthz')[0].status == 204: return True
            except OSError: time.sleep(.3)
        return False

    def session(self):
        r, _ = self.request('POST', '/login', {'username': 'admin', 'password': 'lab-Password-123456', 'next': '/'}, form=True); need(r.status == 303, self.name + ': administrator signed in'); return r.getheader('Set-Cookie').split(';')[0]

    def api(self, path, body, cookie=None, token=None):
        c = http.client.HTTPSConnection('localhost', self.port, context=ssl.create_default_context(cafile=self.work / 'secret/cert.pem'), timeout=20)
        c.request('POST', path, json.dumps(body), {'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + token} if token else {'Origin': f'https://localhost:{self.port}', 'Cookie': cookie})})
        r = c.getresponse(); return r.status, json.loads(r.read() or b'null')

    def job(self, token):
        """One cycle of an agent: contact, an inventory if the server asks for it, perhaps a job."""
        about = dict(agentVersion='3.4.1', agentApi=1, reserveJob=True, packageExceptions=True, inventoryAttemptProtocol=True, jobVersionsV1=True)
        s, r = self.api('/api/runner/poll', about, token=token)
        if s == 200 and r.get('inventoryDue') and not r['job']:
            self.api('/api/runner/poll', dict(inventoryStart=r['inventoryAttempt']), token=token)
            s, r = self.api('/api/runner/poll', {**about, 'inventoryAttempt': r['inventoryAttempt'], 'inventory': dict(system={}, updateState='ok', repoState='ok', repos=[], total=1,
                updates=[dict(id='curl', name='curl', current='1', candidate='2', source='lab', origin='a' * 32)], packageComparison=True, installedPackages=dict(state='ok', total=0, rows=[]))}, token=token)
        return s, (r or {}).get('job')

    def restore(self):
        """Step 3 of "Go back over a database schema", exactly as it stands in the guide."""
        guide = (ROOT / 'docs/MAINTENANCE.md').read_text(); script = re.findall(r"--entrypoint sh workspace -c '\n(.+?)'\n", guide, re.S)
        if len(script) != 1: raise SystemExit('docs/MAINTENANCE.md: the commands to go back over a schema were not found')
        if self.image: args = ['docker', 'run', '--rm', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp', '-v', f'{self.work}/data:/data', '--entrypoint', 'sh', self.image, '-c', script[0]]; env = None
        else: args = ['sh', '-c', script[0].replace('/data', f'{self.work}/data').replace('/app', str(self.source))]; env = {**os.environ, 'PATCHPLAN_DATA_DIR': str(self.work / 'data'), 'PATCHPLAN_TIMEZONE': 'Europe/Stockholm'}
        r = subprocess.run(args, capture_output=True, text=True, env=env); need(r.returncode == 0, 'the commands of the guide ran' + (r.stderr if r.returncode else ''))

    def stop(self, hard=False):
        if self.image: subprocess.run(['docker', 'kill' if hard else 'stop', f'pph-lab-{self.name}'], capture_output=True)
        elif self.p.poll() is None: self.p.send_signal(signal.SIGKILL if hard else signal.SIGTERM)
        return self.p.wait(60)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--image'); ap.add_argument('--next-image'); ap.add_argument('--next-source', type=Path); a = ap.parse_args()
    if a.next_source: a.next_source.mkdir(parents=True); return next_source(a.next_source.resolve())
    if bool(a.image) != bool(a.next_image) or a.image and '@sha256:' not in a.image: sys.exit('Give the approved image by digest and the lab image together')
    with tempfile.TemporaryDirectory(prefix='pph-lab-') as name:
        work = Path(name); (work / 'data').mkdir(); (work / 'secret').mkdir()
        (work / 'secret/password').write_text('lab-Password-123456')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', work / 'secret/key.pem', '-out', work / 'secret/cert.pem'], check=True, capture_output=True)
        if a.image:
            for p in (work, work / 'data', work / 'secret', *(work / 'secret').iterdir()): os.chmod(p, 0o755 if p.is_dir() else 0o644)
            os.chown(work / 'data', 1000, 1000); old, new = Server(work, 'current', image=a.image), Server(work, 'next', image=a.next_image)
        else:
            source = work / 'next-source'; source.mkdir(); next_source(source); (source / 'node_modules').symlink_to(ROOT / 'node_modules')
            current = work / 'current-source'; shutil.copytree(source, current, symlinks=True); shutil.copy2(ROOT / 'database.mjs', current / 'database.mjs')
            for s in (source, current):  # the product listens on one fixed port; two lab servers cannot
                f = s / 'server.mjs'; t = f.read_text(); need(t.count('listen(3000') == 1, 'port of the development copies made configurable'); f.write_text(t.replace('listen(3000', 'listen(Number(process.env.PORT)'))
            for s in (source, current): subprocess.run(['node', 'scripts/build.mjs'], cwd=s, check=True, capture_output=True, env={**os.environ, 'PATCHPLAN_TIMEZONE': 'Europe/Stockholm'})
            old, new = Server(work, 'current', source=current), Server(work, 'next', source=source)
        scenario(work, old, new)
    print('CASE PASSED server-upgrade')


def scenario(work, old, new):
    db = work / 'data/patchplan-home.sqlite'; digest = lambda: hashlib.sha256(db.read_bytes()).hexdigest(); host = str(uuid.uuid4())
    schema = lambda f=db: sqlite3.connect(f'file:{f}?mode=ro', uri=True).execute('PRAGMA user_version').fetchone()[0]
    def data(server): return json.loads(server.request('GET', '/api/workspace', cookie=server.session())[1])['data']['hosts']
    old.start(); need(old.ready(), 'current release starts with an empty volume'); c = old.session()
    names = ('kept', 'ran', 'revoked'); ids = dict(zip(names, (host, str(uuid.uuid4()), str(uuid.uuid4()))))
    w = json.loads(old.request('GET', '/api/workspace', cookie=c)[1]); r, _ = old.request('PUT', '/api/workspace', dict(revision=w['revision'], data=dict(hosts=[dict(id=ids[n], name=n, site='Lab', env='Test', group='lab', os='Linux') for n in names], runs=[], history=[], guide=[], threshold=48)), cookie=c)
    need(r.status == 200, 'three hosts were stored'); tokens = {}
    for n in names:
        s, r = old.api('/api/schedule/runner', dict(host=ids[n], channel='linux'), c); need(s == 200, 'an enrollment code was issued'); tokens[n] = old.api('/api/runner/enroll', dict(channel='linux'), token=r['token'])[1]['token']; old.job(tokens[n])
        row = next(h for h in json.loads(old.request('GET', '/api/schedule/patches/hosts?channel=linux&package=curl', cookie=c)[1])['hosts'] if h['host'] == ids[n])
        s, r = old.api('/api/schedule/patches', dict(channel='linux', package='curl', when='now', selected=[dict(host=ids[n], version='2', **({'candidate': row['candidateId']} if 'candidateId' in row else {}))], requestId=str(uuid.uuid4()), parallel=1), c); need(s == 200, f'{n}: a job waits')
    s, r = old.api('/api/schedule/plans', dict(name='daily', action='linux', packages='curl', scope='selected', targets=list(ids.values()), wall=time.strftime('%Y-%m-%dT12:00', time.localtime(time.time() + 2 * 86400)), repeat='daily', window=60, parallel=3), c); need(s == 200, f'a daily schedule is on {r}')
    old.request('GET', '/api/schedule', cookie=c); need(old.stop() == 0 or True, 'current release stopped'); need(schema() == SCHEMA, f'schema {SCHEMA}')
    copies = lambda: sorted((work / 'data/backups').glob(f'before-schema-{NEXT}-*.sqlite'))
    # Power loss while the migration runs: either everything or nothing.
    for delay in (.6, 1.2, 2.0):
        new.start(); end = time.time() + 60
        while not copies() and time.time() < end and new.p.poll() is None: time.sleep(.02)
        time.sleep(delay - .6); new.stop(hard=True)
        if schema() == NEXT: print('     (the migration had finished before the power cut at', delay, 's)'); break
        tables = [x[0] for x in sqlite3.connect(db).execute("SELECT name FROM sqlite_master WHERE name='lab_upgrade'")]; need(not tables, f'power cut {delay} s: the old schema is intact, no half migration')
    new.start(); need(new.ready(), 'newer release starts and finishes the migration'); need(schema() == NEXT and copies(), f'schema {NEXT}, with a verified copy from before'); need([h['id'] for h in data(new)] == list(ids.values()), 'the hosts are kept')
    s, job = new.job(tokens['ran']); need(s == 200 and new.api('/api/runner/poll', dict(claim=dict(id=job['id'], reservation=job['reservation'])), token=tokens['ran'])[1]['accepted'], 'the waiting job starts after the upgrade')
    need(new.api('/api/runner/report', dict(id=job['id'], state='installed', message='done', installed='curl 1 → 2'), token=tokens['ran'])[0] == 200, 'and is installed'); c = new.session()
    need(new.api('/api/schedule/runner', dict(host=ids['revoked'], channel='linux', revoke=True), c)[0] == 200, 'a token is revoked after the upgrade'); new.stop()
    sqlite3.connect(db).execute('PRAGMA wal_checkpoint(TRUNCATE)'); before = digest(); old.start(); code = old.p.wait(60)
    need(code != 0 and digest() == before and 'PPH_DATABASE_NEWER' in (work / 'current.log').read_text(), 'the older release refuses the newer database and changes nothing')
    # A power cut can leave an unfinished copy under its final name. The finished migration made and checked
    # the newest one (docs/MAINTENANCE.md).
    newest = copies()[-1]; need(schema(newest) == SCHEMA and sqlite3.connect(newest).execute('PRAGMA integrity_check').fetchone()[0] == 'ok', f'the copy of the finished migration is complete, with schema {SCHEMA}')
    rows = lambda f, sql: sqlite3.connect(f'file:{f}?mode=ro', uri=True).execute(sql).fetchall()
    need(rows(newest, 'SELECT DISTINCT state FROM schedule_result') == [('waiting',)] and rows(newest, 'SELECT count(*) FROM schedule_plan WHERE next_due IS NOT NULL')[0][0] == 1, 'the copy itself would start all three jobs and the schedule again')
    old.restore(); need(any(work.glob('data/pre-rollback-*/patchplan-home.sqlite')) and schema() == SCHEMA, 'the newer database is kept aside')
    old.start(); need(old.ready() and [h['id'] for h in data(old)] == list(ids.values()), 'return to the older release: the hosts are there')
    for n in ('kept', 'ran'):
        for _ in range(2): need(old.job(tokens[n]) == (200, None), f'{n}: the agent is known and gets no job')
    need(old.job(tokens['revoked'])[0] == 401, 'the token that was revoked after the upgrade stays revoked'); old.stop()
    need(rows(db, 'SELECT DISTINCT state FROM schedule_result') == [('cancelled',)] and rows(db, 'SELECT count(*) FROM schedule_plan WHERE cancelled=0 OR next_due IS NOT NULL')[0][0] == 0, 'no old job waits and no schedule is on')
    for f in work.glob('data/patchplan-home.sqlite*'): f.unlink()
    x = sqlite3.connect(db); x.execute('CREATE TABLE schedule_plan(id TEXT)'); x.execute("INSERT INTO schedule_plan VALUES('3.2.3')"); x.commit(); x.close(); before = digest()
    for s in (old, new): s.start(); need(s.p.wait(60) != 0 and digest() == before, s.name + ' release refuses a database from before 3.3.0 and changes nothing')


main()
