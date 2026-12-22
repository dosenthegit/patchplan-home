"""One disposable guest, one lab server and the switchboard between them (shared by all platforms)."""
import hashlib, http.client, io, json, os, pty, re, select, socket, ssl, subprocess, sys, time, urllib.parse, uuid, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from driver import driver, fail, strict_ssh

PARTIAL = 4  # exit status of a case that ran but could not check its whole criterion: never a PASS


def need(ok, message):
    if not ok:
        raise SystemExit('ASSERTION FAILED: ' + message)
    print('ok   ' + message, flush=True)


class Lab:
    def __init__(self, config, platform):
        doc = json.loads(Path(config).read_text()); self.platform = platform
        self.c = {**{k: v for k, v in doc.items() if k != 'platforms'}, **doc['platforms'][platform]}
        self.root = Path(self.c['state']); self.state = self.root / platform; self.state.mkdir(parents=True, exist_ok=True)
        # Formal acceptance: scripts/native-acceptance.py names the signed set and the candidate.
        self.formal = os.environ.get('PATCHPLAN_TEST_FORMAL') == '1'
        self.reuse = bool(os.environ.get('LAB_REUSE'))
        if self.formal and self.reuse: fail('LAB_REUSE is for development only')
        if self.formal and Path(os.environ['PATCHPLAN_TEST_PACKAGES']).resolve() != Path(self.c['packages']).resolve(): fail('lab.json names other packages than the acceptance run')
        self.index = (Path(self.c['packages']) / 'RELEASE-INDEX.json').read_bytes()
        if self.formal and hashlib.sha256(self.index).hexdigest() != os.environ['PATCHPLAN_TEST_INDEX']: fail('the release index changed')
        self.slow = float(self.c.get('slowness', 1)); self.cookie = None; self.host = None; self.gaps = []
        self.driver = driver(self.c['vm']); self.marked = self.isolated = False
        if not Path(self.c['known_hosts']).is_file(): fail('known_hosts with the host key of this guest is required')
        self.c['ssh'] = strict_ssh(self.c['ssh'], self.c['known_hosts'])

    def gap(self, reason):
        """The criterion could not be checked completely. The case goes on, but can no longer pass."""
        print('GAP  ' + reason, flush=True); self.gaps.append(reason)

    # --- guest and hypervisor
    def sh(self, cmd, ok=True, timeout=600, stdin=None):
        self.marker()
        r = subprocess.run([*self.c['ssh'], cmd], capture_output=True, text=True, timeout=timeout * self.slow, input=stdin)
        if ok and r.returncode:
            raise SystemExit(f'GUEST COMMAND FAILED ({r.returncode}): {cmd}\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}')
        return r if not ok else r.stdout.strip()

    def put(self, data, path, chmod=True):
        self.marker()
        subprocess.run([*self.c['ssh'], f'umask 077; cat > {path}'], input=data, check=True)

    def vm(self, op): self.marked = False; getattr(self.driver, op)()

    MARKER = '/etc/patchplan-lab'
    def guest_identity(self): return self.sh(f'cat {self.MARKER}; cat /sys/class/dmi/id/product_uuid', ok=False).stdout
    def reaches(self, host, port): return self.sh(f"python3 -c \"import socket;socket.create_connection(('{host}',{port}),8)\"", ok=False).returncode == 0

    def marker(self):
        """Before the first command after a start: the guest behind the SSH address must say itself that it
        is this lab's disposable machine, and be the machine that the hypervisor driver acts on. Once per
        run it must also be cut off from the addresses in must_not_reach."""
        if self.marked: return
        self.marked = True; seen = self.guest_identity().split()
        if seen != [self.c['lab'], *seen[1:]] or len(seen) != 2 or seen[1].lower() != self.driver.uuid:
            self.marked = False; fail(f'the guest at the SSH address is not {self.c["vm"]["name"]}: it needs {self.MARKER} with the lab name and the configured machine UUID')
        if self.isolated: return
        u = urllib.parse.urlsplit(self.c['server'])
        if not self.c['must_not_reach']: fail('must_not_reach needs at least one address of your own network')
        if not self.reaches(u.hostname, u.port or 443): self.marked = False; fail('the guest cannot reach the lab server, so its isolation cannot be tested either')
        for address in self.c['must_not_reach']:
            host, port = re.fullmatch(r'([A-Za-z0-9.-]+):(\d{1,5})', address).groups()
            if self.reaches(host, int(port)): self.marked = False; fail('the lab network is not isolated: the guest reaches ' + address)
        self.isolated = True; print('ok   guest identity, and no way to ' + ', '.join(self.c['must_not_reach']), flush=True)

    BOOT = 'cat /proc/sys/kernel/random/boot_id'

    def wait_up(self, old_boot=None):
        end = time.time() + 300 * self.slow
        while time.time() < end:
            try:
                r = subprocess.run([*self.c['ssh'], self.BOOT], capture_output=True, text=True, timeout=30)
                if r.returncode == 0 and r.stdout.strip() != old_boot:
                    self.marked = False  # whoever answers after a start must identify itself again
                    return r.stdout.strip()
            except subprocess.TimeoutExpired: pass
            time.sleep(3)
        raise SystemExit('Guest did not come up')

    def boot(self): return self.sh(self.BOOT)

    def tty(self, cmd, answers, timeout=900):
        """Run an interactive command on a real terminal; answers = [(prompt regex, reply)]."""
        self.marker()
        argv = [self.c['ssh'][0], '-tt', *self.c['ssh'][1:], cmd]
        pid, fd = pty.fork()
        if pid == 0: os.execvp(argv[0], argv)
        out, end, queue = '', time.time() + timeout * self.slow, list(answers); seen = 0
        while time.time() < end:
            if select.select([fd], [], [], 1)[0]:
                try: d = os.read(fd, 65536)
                except OSError: break
                if not d: break
                out += d.decode(errors='replace')
            if queue and (m := re.search(queue[0][0], out[seen:])):
                seen += m.end(); os.write(fd, (queue.pop(0)[1] + '\n').encode())
        _, st = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(st), re.sub(r'home-[a-f0-9]{64}', 'home-[redacted]', out)

    # --- network role
    def upstream(self, name, **stub):
        if stub:
            (self.root / 'stub.json').write_text(json.dumps(stub)); (self.root / 'stub.log').write_text('')
        (self.root / 'upstream').write_text(name)

    def stub_log(self): return [json.loads(x) for x in (self.root / 'stub.log').read_text().splitlines()]

    def meet(self):
        """Run agent cycles until one has talked to the stub: a cycle that was already running when the
        network role changed belongs to the earlier server."""
        for _ in range(6):
            self.cycle()
            if any(not x['inventory'] for x in self.stub_log()): return  # an inventory alone ends an earlier cycle
            time.sleep(5)
        print('note: the agent did not contact the server')

    # --- real server
    def http(self, method, path, body=None, form=False):
        u = urllib.parse.urlsplit(self.c['server']); ch, cp = self.c['real'].rsplit(':', 1)
        ctx = ssl.create_default_context(cafile=self.c['ca'])
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=60)
        conn._create_connection = lambda a, *k, **kw: socket.create_connection((ch, int(cp)), 60)
        h = {'Origin': self.c['server'], 'Content-Type': 'application/x-www-form-urlencoded' if form else 'application/json'}
        if self.cookie: h['Cookie'] = self.cookie
        if path.startswith('/install/'): h = {}  # as a host asks: the server refuses a browser origin here
        conn.request(method, path, None if body is None else urllib.parse.urlencode(body) if form else json.dumps(body), h)
        r = conn.getresponse(); raw = r.read()
        return r, raw

    def api(self, method, path, body=None):
        if not self.cookie:
            r, _ = self.http('POST', '/login', {'username': 'admin', 'password': Path(self.c['password_file']).read_text().strip(), 'next': '/'}, form=True)
            need(r.status == 303, 'administrator signed in to the real server'); self.cookie = r.getheader('Set-Cookie').split(';')[0]
        r, raw = self.http(method, path, body)
        if r.status != 200: raise SystemExit(f'SERVER {method} {path}: HTTP {r.status} {raw[:400]!r}')
        return json.loads(raw)

    def tested_server(self):
        """The server hands out exactly the release set under test and, in formal runs, is the candidate image."""
        r, raw = self.http('GET', '/install/release-index.json')
        need(r.status == 200 and raw == self.index, 'the server distributes the release index under test: ' + hashlib.sha256(self.index).hexdigest())
        if self.formal:
            image = subprocess.run(self.c['server_image'], capture_output=True, text=True, timeout=60, check=True).stdout.strip()
            need(image.endswith('@' + os.environ['PATCHPLAN_TEST_MANIFEST']), 'the lab server runs the candidate image ' + image)

    def packaged(self, target, *names):
        """{file: SHA-256} inside the package under test, whose own hash the release index lists."""
        f = next(Path(self.c['packages']).glob(f'*-{target}.zip')); raw = f.read_bytes()
        listed = {x['name']: x['sha256'] for x in json.loads(self.index)['files']}
        need(listed[f.name] == hashlib.sha256(raw).hexdigest(), 'package under test: ' + f.name)
        with zipfile.ZipFile(f) as z: return {n: hashlib.sha256(z.read(n)).hexdigest() for n in names}

    # --- hostile packages
    TRAP = ''  # code that leaves a trace on the guest when a doctored script is executed
    def doctored(self, member, prefix):
        """The newer signed release as a valid archive in which one file differs from the signed manifest."""
        out = io.BytesIO()
        with zipfile.ZipFile(self.c['next_package']) as z, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as w:
            need(member in z.namelist(), f'{member} is part of the package')
            for i in z.infolist(): w.writestr(i, (prefix.encode() if i.filename == member else b'') + z.read(i))
        return out.getvalue()

    def bad_packages(self, script):
        raw = Path(self.c['next_package']).read_bytes(); flipped = bytearray(raw); flipped[len(raw) // 2] ^= 1
        return (('one flipped byte', bytes(flipped)), ('truncated package', raw[:len(raw) // 2]), ('changed program in a valid archive', self.doctored(script, self.TRAP)),
                ('changed manifest under the old signature', self.doctored('release.json', ' ')), ('package signed by another key', Path(self.c['foreign_package']).read_bytes()))

    def bad_downloads(self, channel, script):
        """What a compromised server can put behind the download button: (label, stub files)."""
        good = Path(self.c['next_package']); index, sig = good.parent / 'RELEASE-INDEX.json', good.parent / 'RELEASE-INDEX.sig'; path = f'/install/package/{channel}/{good.name}'
        swapped = self.root / 'swapped.zip'; swapped.write_bytes(self.doctored(script, self.TRAP)); doc = json.loads(index.read_bytes())
        next(f for f in doc['files'] if f['name'] == good.name).update(size=swapped.stat().st_size, sha256=hashlib.sha256(swapped.read_bytes()).hexdigest())
        changed = self.root / 'changed-index.json'; changed.write_text(json.dumps(doc, sort_keys=True, separators=(',', ':')))
        files = lambda i, p: {'/install/release-index.json': str(i), '/install/release-index.sig': str(sig), path: str(p)}
        return (('download: package differs from the signed index', files(index, swapped)), ('download: index changed to fit the package', files(changed, swapped)))

    def new_host(self, channel, system):
        w = self.api('GET', '/api/workspace'); data = w['data'] or dict(hosts=[], runs=[], history=[], guide=[], threshold=48)
        self.host = str(uuid.uuid4()); name = 'lab-' + self.host[:8]
        data['hosts'].append(dict(id=self.host, name=name, site='Lab', env='Test', group=name, os=system))
        self.api('PUT', '/api/workspace', dict(revision=w['revision'], data=data))
        (self.state / 'host').write_text(self.host)
        return self.api('POST', '/api/schedule/runner', dict(host=self.host, channel=channel))['token']

    def agent(self):
        return next((r for r in self.api('GET', '/api/schedule/agents')['runners'] if r['host'] == self.host), None)

    def inventory(self, channel, rescan=False):
        if rescan: self.api('POST', '/api/schedule/inventory/rescan', dict(host=self.host, channel=channel))
        for _ in range(6):
            self.cycle()
            d = self.api('GET', '/api/schedule/inventory?host=' + self.host); s = next((x for x in d['snapshots'] if x['channel'] == channel), None)
            ch = next((x for x in d['channels'] if x['id'] == channel), {})
            if s and s.get('received') and not ch.get('scanRequested'): return s
            time.sleep(3)
        raise SystemExit('No inventory received: ' + json.dumps(ch))

    def plan(self, action, packages=(), **extra):
        # Rights are validated by the server too; the local boundary is tested with the stub.
        wall = time.strftime('%Y-%m-%dT%H:%M', time.localtime(time.time() + 70))
        body = dict(name='lab ' + action, action=action, packages='\n'.join(packages), all=not packages, wall=wall, repeat='once', window=60, parallel=1,
                    scope='selected', targets=[self.host], confirmReboot=action == 'reboot', **extra)
        pid = self.api('POST', '/api/schedule/plans', body)['id']; time.sleep(max(0, 75 - time.time() % 1)); return pid

    def exclude(self, channel, package):
        self.api('POST', '/api/schedule/exceptions', dict(channel=channel, package=package, group='lab-' + self.host[:8], reason='lab acceptance', expires=int(time.time() * 1000) + 86400_000))

    def result(self):
        """Newest run of this host with its result row, as the administrator sees it."""
        runs = self.api('GET', '/api/schedule?host=' + self.host)['runs']
        if not runs: return None
        rows = self.api('GET', f'/api/schedule/result?id={runs[0]["id"]}&host={self.host}')['rows']
        return rows[0] if rows else None

    def wait_result(self, *states, tries=60):
        for _ in range(tries):
            j = self.result()
            if j and j.get('state') in states: return j
            self.cycle(); time.sleep(3)
        raise SystemExit('Server never reached %s: %s' % (states, json.dumps(self.result())[:1500]))


def main(cases, make):
    import argparse
    ap = argparse.ArgumentParser(); ap.add_argument('--lab', required=True); ap.add_argument('--platform', required=True)
    ap.add_argument('--list', action='store_true'); ap.add_argument('test', nargs='?'); a = ap.parse_args()
    if a.list: print('\n'.join(cases)); sys.exit(0)
    if a.test not in cases: sys.exit(3)
    lab = make(a.lab, a.platform); print('CASE', a.test, '| platform', a.platform, '| machine', lab.c['vm']['name'], flush=True)
    cases[a.test](lab)
    if lab.gaps:
        print('CASE PARTIAL', a.test, '- not a PASS. Unchecked: ' + '; '.join(lab.gaps)); sys.exit(PARTIAL)
    print('CASE PASSED', a.test)
