"""The integration image in real containers, started from the real compose files.

python3 -I scripts/integration/runtime.test.py IMAGE SERVER-IMAGE RESULTS.json [IMAGE-OF-AN-EARLIER-BUILD]

Synthetic data, disposable keys, local destinations with real TLS. The networks are internal: no
container has a way out, and names are never looked up outside. Only the test of the published port
needs an ordinary bridge; there the way out is removed before anything is configured to use it.
Most parts drive the real export code directly; the last one runs the real server image.
The last argument also tests that a waiting delivery survives the change to IMAGE. Needs Docker with
Compose, and OpenSSL. RESULTS.json has no times or random values, so that two images can be compared.
"""
import contextlib
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PEER = ROOT / 'scripts/integration/peer.test.mjs'
IMAGE, SERVER, RESULTS = sys.argv[1], sys.argv[2], Path(sys.argv[3])
EARLIER = sys.argv[4] if len(sys.argv) > 4 else None
NAME = 'pph-int-' + secrets.token_hex(4)
SUBNET = f'172.{secrets.choice(range(20, 31))}.{secrets.choice(range(1, 250))}'
SERVICE, CLIENT, OTHER, RECEIVER, NOBODY, GATEWAY = (f'{SUBNET}.{n}' for n in (10, 20, 21, 30, 99, 1))
NET = NAME + '_delivery'
# The server's own network: the workspace container and the HTTPS proxy in front of it.
INSIDE = f'172.31.{secrets.choice(range(1, 250))}'
WORKSPACE, PROXY = INSIDE + '.10', INSIDE + '.20'
ORIGIN = 'https://patchplan.example.test'
PASSWORD = secrets.token_urlsafe(24)
# Docker passes names that it does not know on to this address: documentation only, never reachable.
DNS = '192.0.2.53'
TOKEN, KEY = secrets.token_urlsafe(48), secrets.token_urlsafe(48)
PATHS = ['/v1/health', '/v1/inventory', '/v1/sbom', '/v1/findings', '/v1/checkmk', '/metrics']
SANDBOX = ['--pull', 'never', '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--user', '1000:1000']
R = {}
logs = []


def docker(*args, ok=True, **kw):
    run = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=180, **kw)
    if ok and run.returncode:
        raise AssertionError(f'docker {" ".join(args)[:300]}: {run.stderr[-2000:]}')
    return run


def until(check, seconds, what):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.3)
    raise AssertionError('Not seen in time: ' + what)


def passed(name, value=True):
    R[name] = value
    print('PASS:', name, flush=True)


def need(condition, detail):
    if not condition:
        raise AssertionError(detail)


def lines(container):
    run = docker('logs', container)
    return [json.loads(x) if x.startswith('{') else {'text': x} for x in (run.stdout + run.stderr).splitlines()]


CLOSED = {'route': False, 'connect': 'ENETUNREACH', 'name': 'unknown'}


def outside(container):
    """Tried from the network namespace of a running container."""
    return json.loads(docker('run', '--rm', '--pull', 'never', '--network', 'container:' + container, '--read-only', '--cap-drop', 'ALL', '--user', '1000:1000',
                             '-v', f'{PEER}:/peer.mjs:ro', IMAGE, 'node', '/peer.mjs', 'outside').stdout)


class Site:
    def __init__(self, work):
        self.work, self.config = work, work / 'integration-config'
        self.keys, self.certs = self.config / 'keys', work / 'certs'
        for d in (self.keys, self.certs):
            d.mkdir(parents=True)
        for name in ('compose.yaml', 'compose.integrations.yaml'):
            shutil.copy(ROOT / name, work / name)
        self.certificates()
        self.image, self.producer, self.internal = IMAGE, None, True

    def certificates(self):
        def ssl_(*a):
            subprocess.run(['openssl', *a], check=True, capture_output=True, cwd=self.certs)
        for ca in ('ca', 'destination', 'stranger'):
            ssl_('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=Test ' + ca, '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', ca + '.key', '-out', ca + '.pem')
        for name, ca, host in (('server', 'ca', 'integrations.example.test'), ('client', 'ca', 'client.example.test'), ('second', 'ca', 'second.example.test'),
                               ('intruder', 'stranger', 'client.example.test'), ('receiver', 'destination', 'events.example.test'),
                               ('foreign', 'stranger', 'events.example.test'), ('othername', 'destination', 'other.example.test')):
            (self.certs / 'ext').write_text(f'subjectAltName=DNS:{host}\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n')
            ssl_('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + host, '-keyout', name + '.key', '-out', 'csr')
            ssl_('x509', '-req', '-in', 'csr', '-CA', ca + '.pem', '-CAkey', ca + '.key', '-CAcreateserial', '-days', '2', '-extfile', 'ext', '-out', name + '.pem')
        for source, target in (('server.key', 'server.key'), ('server.pem', 'server.pem'), ('ca.pem', 'clients.pem'), ('destination.pem', 'destination.pem')):
            shutil.copy(self.certs / source, self.keys / target)
        (self.keys / 'hmac').write_text(KEY + '\n')
        for f in [*self.keys.iterdir(), *self.certs.iterdir()]:
            f.chmod(0o644)  # the services run as another user; the directory above is private
        der = subprocess.run(['openssl', 'x509', '-in', str(self.certs / 'client.pem'), '-outform', 'DER'], check=True, capture_output=True).stdout
        self.fingerprint = ':'.join(re.findall('..', hashlib.sha256(der).hexdigest().upper()))

    def compose(self, *args, override=True):
        files = ['-f', 'compose.yaml', '-f', 'compose.integrations.yaml']
        if override:  # only the image, a fixed test address and the test's own subnet
            (self.work / 'test.yaml').write_text(json.dumps({
                'services': {'integrations': {'image': self.image, 'pull_policy': 'never', 'dns': [DNS], 'networks': {'delivery': {'ipv4_address': SERVICE}}},
                             'workspace': {'image': SERVER, 'pull_policy': 'never', 'dns': [DNS], 'networks': {'default': {'ipv4_address': WORKSPACE}}}},
                'networks': {'delivery': {'internal': self.internal, 'driver_opts': {'com.docker.network.bridge.enable_ip_masquerade': 'false'},
                                          'ipam': {'config': [{'subnet': SUBNET + '.0/24', 'gateway': GATEWAY}]}},
                             'default': {'internal': True, 'ipam': {'config': [{'subnet': INSIDE + '.0/24', 'gateway': INSIDE + '.1'}]}}}}))
            files += ['-f', 'test.yaml']
        env = {**os.environ, 'PATCHPLAN_TIMEZONE': 'Europe/Stockholm', 'PATCHPLAN_ORIGIN': ORIGIN, 'PATCHPLAN_TRUSTED_PROXIES': PROXY, 'PATCHPLAN_HOME_PASSWORD': PASSWORD}
        return docker('compose', '-p', NAME, *files, *args, cwd=self.work, env=env).stdout

    def reader(self, **change):
        return {'ip': CLIENT, 'fingerprint': self.fingerprint, 'hash': hashlib.sha256(TOKEN.encode()).hexdigest(),
                'expires': '2099-01-01T00:00:00Z', 'paths': PATHS + ['/v1/none'], **change}

    def policy(self, **p):
        with (self.config / 'policy.json').open('w') as f:  # the same inode: it is a bind mount
            json.dump(p, f)
        (self.config / 'policy.json').chmod(0o644)

    def up(self):
        self.keep_log()
        self.compose('up', '-d', '--no-build', '--force-recreate', 'integrations')
        self.id = self.compose('ps', '-q', 'integrations').strip()
        if not self.internal:
            need(outside(self.id) == {'route': True, 'connect': 'not tried', 'name': 'not tried'}, 'the check must notice a way out')
            docker('run', '--rm', '--pull', 'never', '--network', 'container:' + self.id, '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--user', '0', self.image, 'ip', 'route', 'del', 'default')
        need(outside(self.id) == CLOSED, 'the service has a way out of the test network')

    def network(self, internal):
        """Another kind of network needs new containers; the volumes stay."""
        self.keep_log()
        self.id = None
        docker('rm', '-f', NAME + '-receiver', ok=False)
        self.compose('down')
        self.internal = internal
        self.compose('create', '--no-build', 'integrations')

    def keep_log(self):
        if getattr(self, 'id', None):
            run = docker('logs', self.id, ok=False)
            logs.append(run.stdout + run.stderr)

    def start_producer(self, enabled='true'):
        self.stop_producer()
        self.producer = subprocess.Popen(['docker', 'run', '--rm', '-i', '--init', '--name', NAME + '-producer', *SANDBOX, '-e', 'PATCHPLAN_INTEGRATIONS=' + enabled,
                                          '-v', f'{ROOT}:/src:ro', '-v', f'{NAME}_integration-export:/exports', '-v', f'{NAME}_integration-feedback:/feedback:ro',
                                          '-v', f'{self.config}/policy.json:/policy.json:ro', self.image, 'node', '/src/scripts/integration/peer.test.mjs', 'producer'],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        return json.loads(self.producer.stdout.readline())['info']

    def stop_producer(self):
        if self.producer:
            docker('kill', NAME + '-producer', ok=False)
            self.producer.wait(30)
            self.producer = None

    def tell(self, command, error=None):
        self.producer.stdin.write(command + '\n')
        self.producer.stdin.flush()
        answer = json.loads(self.producer.stdout.readline())
        need(answer.get('error') == error, answer)
        return answer['info']

    def start_receiver(self, failures=0):
        docker('rm', '-f', NAME + '-receiver', ok=False)
        docker('run', '-d', '--pull', 'never', '--dns', DNS, '--init', '--name', NAME + '-receiver', '--network', NET, '--ip', RECEIVER, '--network-alias', 'events.example.test', '--read-only', '--cap-drop', 'ALL',
               '-v', f'{self.certs}:/certs:ro', '-v', f'{PEER}:/peer.mjs:ro', self.image, 'node', '/peer.mjs', 'receiver', str(failures))
        until(lambda: any(x.get('ready') for x in lines(NAME + '-receiver')), 20, 'receiver')
        need(outside(NAME + '-receiver') == CLOSED, 'the receiver has a way out of the test network')

    def received(self):
        return [x for x in lines(NAME + '-receiver') if 'body' in x or 'frame' in x]

    def ask(self, requests, ip=CLIENT, mode='client', arguments=None):
        arguments = arguments or [SERVICE if mode in ('connections', 'stalled') else json.dumps({'host': SERVICE, 'requests': requests})]
        return json.loads(docker('run', '--rm', '--pull', 'never', '--dns', DNS, '--network', NET, '--ip', ip, '--read-only', '--cap-drop', 'ALL', '-v', f'{self.certs}:/certs:ro', '-v', f'{PEER}:/peer.mjs:ro',
                                 self.image, 'node', '/peer.mjs', mode, *arguments).stdout)

    def get(self, path='/v1/health', **kw):
        return {'path': path, 'cert': 'client', 'token': TOKEN, **kw}

    def feedback(self):
        run = docker('exec', self.id, 'cat', '/feedback/status', ok=False)
        return json.loads(run.stdout) if run.returncode == 0 and run.stdout else {}

    def stored(self, change=''):
        return json.loads(docker('run', '--rm', *SANDBOX, '-v', f'{NAME}_integration-state:/state', '-v', f'{PEER}:/peer.mjs:ro', self.image, 'node', '/peer.mjs', 'stored', change).stdout)

    def events(self, kind):
        return [x for x in lines(self.id) if x.get('event') == kind]

    def push(self, path='/ok', port=9443, **kw):
        return {'type': 'webhook', 'url': f'https://events.example.test:{port}{path}', 'ip': RECEIVER, 'privateCA': True, **kw}

    def begin(self, **policy):
        """New policy, new service container, delivery released by the administrator."""
        self.policy(**policy)
        self.up()
        if self.producer is None:
            self.start_producer()
        else:
            self.tell('suspend')
        info = self.tell('resume')
        need(info['state'] == 'Enabled', info)


def sandbox(s):
    base = json.loads(s.compose('config', '--format', 'json', override=False))
    service, workspace = base['services']['integrations'], base['services']['workspace']
    need(service['user'] == '1000:1000' and service['read_only'] and service['init'] and service['cap_drop'] == ['ALL'] and service['security_opt'] == ['no-new-privileges:true'], service)
    need(service.get('privileged') is None and not service.get('cap_add') and not service.get('devices') and not service.get('environment'), service)
    need(service['build'] == {'context': str(s.work / 'integrations'), 'dockerfile': 'Dockerfile'}, service['build'])
    need(service['pids_limit'] == 48 and int(service['mem_limit']) == 256 << 20 and float(service['cpus']) == 0.5, service)
    need(service['ports'] == [{'mode': 'ingress', 'host_ip': '127.0.0.1', 'target': 8443, 'published': '8443', 'protocol': 'tcp'}], service['ports'])
    need(service.get('dns') is None and base['networks']['delivery'].get('internal') is None, 'the isolation belongs to the test, not to the product')
    need(list(service['networks']) == ['delivery'] and 'delivery' not in workspace.get('networks', {}), 'networks')
    mounts = {m['target']: bool(m.get('read_only')) for m in service['volumes']}
    need(mounts == {'/exports': True, '/feedback': False, '/state': False, '/policy.json': True, '/keys': True}, mounts)
    side = {m['target']: bool(m.get('read_only')) for m in workspace['volumes']}
    need(side == {'/data': False, '/exports': False, '/feedback': True, '/policy.json': True}, side)
    env = {**os.environ, 'PATCHPLAN_TIMEZONE': 'Europe/Stockholm', 'PATCHPLAN_ORIGIN': ORIGIN}
    plain = json.loads(docker('compose', '-p', NAME, '-f', 'compose.yaml', 'config', '--format', 'json', cwd=s.work, env=env).stdout)
    need(list(plain['services']) == ['workspace'] and 'PATCHPLAN_INTEGRATIONS' not in plain['services']['workspace']['environment'], 'integration must be opt-in')
    passed('compose: opt-in, unchanged limits, mounts, port and networks', {'mounts': mounts, 'workspace': side})

    d = json.loads(docker('inspect', s.id).stdout)[0]
    h = d['HostConfig']
    need(d['Config']['User'] == '1000:1000' and h['ReadonlyRootfs'] and h['Init'] and not h['Privileged'] and h['CapDrop'] == ['ALL'] and not h['CapAdd'], h)
    need(h['SecurityOpt'] == ['no-new-privileges:true'] and h['Memory'] == 256 << 20 and h['NanoCpus'] == 500000000 and h['PidsLimit'] == 48, h)
    need(h['PortBindings'] == {'8443/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '8443'}]} and list(d['NetworkSettings']['Networks']) == [NET], 'port or network')
    need({m['Destination']: m['RW'] for m in d['Mounts']} == {k: not v for k, v in mounts.items()}, d['Mounts'])
    need(h['PidMode'] in ('', 'private') and h['IpcMode'] in ('private', 'shareable') and not h['Devices'], h)
    script = '''id -u; id -g; grep -E '^(CapEff|CapPrm|CapBnd|NoNewPrivs)' /proc/self/status | tr -d '\\t '
for p in /app/x /exports/x /policy.json /keys/x /etc/x /tmp/x /x /state/x /feedback/x; do if (: >> $p) 2>/dev/null; then echo "$p yes"; else echo "$p no"; fi; done
rm -f /state/x /feedback/x; for p in /data /src /certs /var/run/docker.sock; do [ ! -e $p ] || echo "$p present"; done; ls -A /app'''
    out = docker('exec', s.id, 'sh', '-c', script).stdout.split('\n')[:-1]
    need(out == ['1000', '1000', 'CapPrm:0000000000000000', 'CapEff:0000000000000000', 'CapBnd:0000000000000000', 'NoNewPrivs:1',
                 '/app/x no', '/exports/x no', '/policy.json no', '/keys/x no', '/etc/x no', '/tmp/x no', '/x no', '/state/x yes', '/feedback/x yes', 'sbom.mjs', 'service.mjs'], out)
    passed('container: UID 1000, no capabilities, read-only except /state and /feedback', out)


def reader(s):
    ok = s.ask([s.get(p) for p in PATHS] + [s.get(tls='TLSv1.2')])
    need([a.get('status') for a in ok] == [200] * 7, ok)
    kinds = ['application/json'] * 4 + ['text/plain; charset=utf-8'] * 2
    need([a['type'] for a in ok[:6]] == kinds and all(a['cache'] == 'no-store' and a['connection'] == 'close' for a in ok), ok)
    health, inventory, bom, findings = (json.loads(a['body']) for a in ok[:4])
    need([r['id'] for r in health] == ['host-a', 'host-b'] and all(set(r) <= {'id', 'channel', 'contact', 'scan', 'job', 'offers', 'overdue', 'packages', 'received', 'scanReceived', 'scanStatus'} for r in health), health)
    need([[c['name'] for c in r['components']] for r in inventory] == [['example'], ['KB1']] and inventory[0]['linux']['distro'] == 'alpine', inventory)
    need(bom['bomFormat'] == 'CycloneDX' and bom['specVersion'] == '1.6' and [c['purl'] for c in bom['components'] if 'purl' in c] == ['pkg:apk/alpine/example@1.2-r3?arch=x86_64&distro=alpine-3.25'], bom)
    need(findings[0]['id'] == 'host-a' and findings[0]['findings'] == [{'id': 'CVE-2000-1', 'package': 'example', 'severity': 'HIGH'}] and len(findings) == 1, findings)
    need(ok[4]['body'] == '0 "Patchplan host-a linux" overdue=0 Reporting Current\n1 "Patchplan host-b windows-update" overdue=1 Reporting Current\n', ok[4])
    metric = 'patchplan_{0}{{host_id="host-{1}",channel="{2}"}} {3}\n'
    need(ok[5]['body'] == ''.join(metric.format(*x) for x in (('reporting', 'a', 'linux', 1), ('overdue', 'a', 'linux', 0), ('reporting', 'b', 'windows-update', 1), ('overdue', 'b', 'windows-update', 1))), ok[5])
    need('PRIVATE' not in json.dumps(ok) and 'host-c' not in json.dumps(ok) and 'host-d' not in json.dumps(ok), 'private data')
    passed('reader: six documents, exact content, allowed hosts and team only', {'types': kinds, 'checkmk': ok[4]['body'], 'metrics': ok[5]['body'],
           'components': [(c['type'], c['name'], c.get('version')) for c in bom['components']], 'health': sorted(health[0])})

    bad = {'wrong token': s.get(token='x' * 48), 'no token': s.get(token=None), 'short token': s.get(token='x'), 'other certificate of the same CA': s.get(cert='second'),
           'POST': s.get(method='POST'), 'HEAD': s.get(method='HEAD'), 'query': s.get('/v1/health?x=1'), 'path outside the policy': s.get('/v1/other'), 'path prefix': s.get('/v1/health/')}
    answers = s.ask(list(bad.values()))
    need(all(a.get('status') == 403 and a['body'] == '' and a['cache'] == 'no-store' for a in answers), dict(zip(bad, answers)))
    tls_errors = s.ask([s.get(cert=None), s.get(cert='intruder')])
    need(all('error' in a for a in tls_errors), tls_errors)
    need([a.get('status') for a in s.ask([s.get('/v1/none')])] == [404], 'allowed path without a document')
    need([a.get('status') for a in s.ask([s.get()], ip=OTHER)] == [403], 'other source address')
    passed('reader: refusals', {**{k: 403 for k in bad}, 'no certificate': 'TLS', 'certificate of another CA': 'TLS', 'other address': 403, 'undefined document': 404})
    f = until(lambda: (lambda x: x if x.get('apiReads') == 7 and x.get('apiDenied') == 10 else None)(s.feedback()), 10, 'counters')
    passed('reader: counters', {'apiReads': f['apiReads'], 'apiDenied': f['apiDenied']})
    held = s.ask(None, mode='connections')
    need(held == {'open': 4, 'refused': 4}, held)
    passed('reader: at most four connections', held)
    # The client can speak every version, as the receiver for old versions proves.
    old, service = f'{RECEIVER}:9446', f'{SERVICE}:8443'
    seen = s.ask(None, mode='versions', arguments=[old, service])
    refused = lambda x: x.startswith('ERR_SSL_') and 'PROTOCOL' in x
    need(seen[old]['TLSv1'] == 'TLSv1' and seen[old]['TLSv1.1'] == 'TLSv1.1' and refused(seen[old]['TLSv1.2']) and refused(seen[old]['TLSv1.3']), seen)
    need(refused(seen[service]['TLSv1']) and refused(seen[service]['TLSv1.1']) and seen[service]['TLSv1.2'] == 'TLSv1.2' and seen[service]['TLSv1.3'] == 'TLSv1.3', seen)
    passed('reader: TLS 1.0 and 1.1 are refused, 1.2 and 1.3 accepted', seen[service])
    stalled = s.ask(None, mode='stalled')
    need(4500 < stalled['handshake']['ms'] < 8000 and all(9000 < stalled[k]['ms'] < 14000 for k in ('silent', 'partial')), stalled)
    need(all(' 200 ' not in x['answer'] and 'host-' not in x['answer'] for x in stalled.values()), stalled)
    need(s.ask([s.get()])[0].get('status') == 200, 'service after stalled clients')
    passed('reader: a stalled handshake ends after 5 seconds, a silent or half request after 10; the service goes on')


def rate(s):
    time.sleep(60 - time.time() % 60 + 0.5)
    answers = [a.get('status') for a in s.ask([s.get('/metrics')] * 65)]
    need(answers == [200] * 60 + [403] * 5 and time.time() % 60 < 55, answers)
    time.sleep(60 - time.time() % 60 + 0.5)
    need(s.ask([s.get()])[0].get('status') == 200, 'next minute')
    passed('reader: 60 requests a minute', {'accepted': 60, 'refused': 5, 'next minute': 200})


def host_request(s, expect=None):
    context = ssl.create_default_context(cafile=str(s.certs / 'ca.pem'))
    context.load_cert_chain(s.certs / 'client.pem', s.certs / 'client.key')
    context.check_hostname = False  # the name is checked by the Checkmk client below
    c = http.client.HTTPSConnection('127.0.0.1', 8443, timeout=8, context=context)
    c.request('GET', '/v1/checkmk', headers={'Authorization': 'Bearer ' + TOKEN})
    r = c.getresponse()
    return r.status, r.read().decode()


def checkmk(s):
    """The unchanged Checkmk script; only its fixed directory and the name lookup are redirected."""
    monitor = s.work / 'monitor'
    monitor.mkdir()
    for source, target in (('ca.pem', 'ca.pem'), ('client.pem', 'client.pem'), ('client.key', 'client.key')):
        shutil.copy(s.certs / source, monitor / target)
    (monitor / 'token').write_text(TOKEN)
    (monitor / 'client.json').write_text('{"hostname": "integrations.example.test"}')
    code = ('import runpy,socket,sys,pathlib\nreal=socket.getaddrinfo\n'
            'socket.getaddrinfo=lambda h,*a,**k: real("127.0.0.1" if h=="integrations.example.test" else h,*a,**k)\n'
            'keep=pathlib.Path\npathlib.Path=lambda *a: keep(sys.argv[1]) if a==("/etc/patchplan-monitor",) else keep(*a)\n'
            'runpy.run_path(sys.argv[2],run_name="__main__")')
    run = lambda: subprocess.run([sys.executable, '-I', '-c', code, str(monitor), str(ROOT / 'integrations/checkmk-local.py')], capture_output=True, text=True, timeout=30).stdout
    return run


def webhook_ok(s, x):
    body, h = json.loads(x['body']), x['headers']
    signature = hmac.new(KEY.encode(), f'{h["x-patchplan-time"]}.{h["x-patchplan-id"]}.{x["body"]}'.encode(), hashlib.sha256).hexdigest()
    need(h['x-patchplan-signature'] == signature and abs(int(h['x-patchplan-time']) - x['at'] / 1000) < 5, h)
    need(x['method'] == 'POST' and h['content-type'] == 'application/json' and h['host'] == 'events.example.test:9443', h)
    event = json.loads(body['full_message']) if 'full_message' in body else body
    need(event['id'] == h['x-patchplan-id'] == body.get('_event_id', event['id']), body)
    return event


def combined(s):
    s.policy(hosts=['host-a', 'host-b', 'host-c'], team='ok', inventory=True, findings=True, reader=s.reader(), push=s.push())
    s.compose('create', '--no-build', 'integrations')
    s.start_receiver()
    info = s.start_producer('false')
    need(info == {'state': 'Disabled'} and s.tell('resume', error='Disabled') == {'state': 'Disabled'}, info)
    info = s.start_producer()
    need(info['state'] == 'Suspended', info)
    s.up()
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 20, 'suspended service')
    need(not s.received(), 'delivery before release')
    s.tell('test', error='Invalid integration action')
    passed('disabled by default; suspended after start: nothing is read or delivered')
    sandbox(s)
    s.up()  # the counters start again
    info = s.tell('resume')
    need(info['state'] == 'Enabled' and info['push'] and info['channels'] == 2, info)
    until(lambda: len(s.received()) == 2, 15, 'two events')
    reader(s)
    events = [webhook_ok(s, x) for x in s.received()]
    need(sorted(e['row']['id'] for e in events) == ['host-a', 'host-b'] and {e['type'] for e in events} == {'health.changed'}, events)
    need('PRIVATE' not in json.dumps(s.received()) and all('components' not in e['row'] and 'findings' not in e['row'] for e in events), events)
    need([e['row'].get('findingCount') for e in sorted(events, key=lambda e: e['row']['id'])] == [1, None], events)
    s.tell('test')
    until(lambda: len(s.received()) == 3, 10, 'test event')
    test = webhook_ok(s, s.received()[2])
    need(test['type'] == 'test' and 'row' not in test, test)
    info = until(lambda: (lambda i: i if i.get('sent') == 3 else None)(s.tell('info')), 10, 'feedback')
    need(info['connected'] and info['queued'] == 0 and info['failed'] == 0 and info['dropped'] == 0 and info['apiReads'] == 8, info)
    mode = docker('exec', s.id, 'stat', '-c', '%a %u', '/feedback/status', '/state/delivery.sqlite').stdout.split('\n')[:2]
    need(mode == ['600 1000', '600 1000'] and docker('exec', s.id, 'ls', '-A', '/feedback').stdout == 'status\n', mode)
    passed('webhook: HMAC, time, event ID, content, test event; feedback reaches the server', {'events': 3, 'row': sorted(events[0]['row']), 'modes': mode})
    rate(s)  # more than two minutes: the feed was written at least eight times
    need(len(s.received()) == 3, 'an unchanged state was delivered again')
    s.tell('contact Overdue')
    until(lambda: len(s.received()) == 4, 20, 'changed state')
    need(webhook_ok(s, s.received()[3])['row']['contact'] == 'Overdue', 'changed state')
    docker('restart', s.id)
    until(lambda: s.feedback().get('at', 0) / 1000 > time.time() - 2, 20, 'restarted service')
    time.sleep(3)
    need(len(s.received()) == 4, 'a restart delivered old events again')
    passed('queue: no repetition for an unchanged state or after a restart; a change is sent once')
    s.policy(hosts=['host-a'], reader=s.reader(), push=s.push())
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 10, 'policy change')
    until(lambda: s.tell('info')['state'] == 'Export failed', 20, 'export stops')
    passed('policy change: reader closed, export stopped until the administrator releases it')
    s.tell('contact Reporting')
    s.up()
    s.tell('resume')
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 15, 'released policy')
    need([r['id'] for r in json.loads(s.ask([s.get()])[0]['body'])] == ['host-a'], 'new policy')
    s.start_producer()
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 10, 'server restart')
    passed('server restart: suspended again')
    s.tell('resume')
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 10, 'released again')
    s.stop_producer()
    began = time.monotonic()
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 40, 'expired feed')
    need(time.monotonic() - began < 33, 'feed lived too long')
    passed('feed: refused at most 30 seconds after the last export')


def listening(s):
    return ':20FB ' in docker('exec', s.id, 'sh', '-c', 'cat /proc/net/tcp*').stdout.upper()


def published(s):
    """The published port exists only on an ordinary bridge network."""
    s.network(internal=False)
    s.begin(hosts=['host-a'], reader=s.reader())
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 15, 'service')
    need(host_request(s)[0] == 403, 'request through the published port has another source address')
    passed('published port: another source address is refused; no way out of the network')
    reader_only(s)
    s.network(internal=True)


def reader_only(s):
    soon = datetime.now(timezone.utc) + timedelta(seconds=45)
    s.begin(hosts=['host-a', 'host-b'], reader=s.reader(ip=GATEWAY, expires=soon.strftime('%Y-%m-%dT%H:%M:%SZ')))
    until(lambda: s.feedback().get('at'), 15, 'service')
    need(listening(s), 'reader port')
    client = checkmk(s)
    out = client()
    need(out == '0 "Patchplan API" - OK\n0 "Patchplan host-a linux" overdue=0 Reporting Current\n1 "Patchplan host-b windows-update" overdue=1 Reporting Current\n', out)
    s.tell('test', error='Invalid integration action')
    need(datetime.now(timezone.utc) < soon, 'too slow for the expiry test')
    time.sleep(max(0, (soon - datetime.now(timezone.utc)).total_seconds()) + 1)
    need(client() == '3 "Patchplan API" - No valid data received\n' and host_request(s)[0] == 403 and s.tell('info')['state'] == 'Enabled', 'expired access')
    passed('reader only: Checkmk script through the published port; refused after the expiry', out)
    s.begin(hosts=['unknown-host'], inventory=True, findings=True, reader=s.reader())
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 15, 'empty feed')
    empty = s.ask([s.get(p) for p in PATHS])
    need([a['body'] for a in empty if a['body'][:1] != '{'] == ['[]', '[]', '[]', '', ''] and json.loads(empty[2]['body'])['components'] == [], empty)
    passed('reader: empty data is valid')


def push_only(s):
    s.start_receiver()
    s.begin(hosts=['host-a'], names=True, push=s.push(type='gelf'))
    x = until(lambda: s.received(), 15, 'GELF')[0]
    event = webhook_ok(s, x)
    body = json.loads(x['body'])
    need(body['version'] == '1.1' and body['host'] == 'patchplan' and body['short_message'] == 'health.changed' and event['row']['name'] == 'PRIVATE-NAME-host-a', body)
    need(not listening(s), 'no reader port without a reader')
    passed('push only: GELF with HMAC; name only after opt-in; no open port', sorted(body))
    s.start_receiver()
    s.begin(hosts=['host-a'], push=s.push(port=6514, type='syslog'))
    frame = until(lambda: s.received(), 15, 'syslog')[0]['frame']
    m = re.fullmatch(r'(\d+) (<134>1 (\S+) patchplan patchplan - event - (\{.*\}))', frame)
    need(m and int(m[1]) == len(m[2].encode()) and json.loads(m[4])['row']['id'] == 'host-a' and 'PRIVATE' not in frame, frame)
    datetime.fromisoformat(m[3].replace('Z', '+00:00'))
    until(lambda: s.feedback().get('sent') == 1, 10, 'syslog counted')
    passed('push only: TLS syslog, RFC 5424 with length framing')


def failing_destinations(s):
    cases = {'certificate of another CA': s.push(port=9444), 'certificate for another name': s.push(port=9445), 'private CA not allowed': s.push(privateCA=False),
             'DNS answer differs from the approved address': s.push(ip=NOBODY), 'refused by the receiver': s.push('/refuse'), 'no answer': s.push('/hang'),
             'unknown name': s.push() | {'url': 'https://missing.example.test:9443/ok'},
             'only TLS 1.1': s.push(port=9446), 'syslog, only TLS 1.1': s.push(port=6515, type='syslog'),
             'no TLS answer': s.push(port=9447), 'syslog, no TLS answer': s.push(port=9447, type='syslog')}
    for name, push in cases.items():
        s.start_receiver()
        s.begin(hosts=['host-a'], push=push)
        failure = until(lambda: s.events('delivery-failed'), 30, name)[0]
        arrived = s.received()
        need(failure['attempt'] == 1 and not s.events('delivered') and len(arrived) == (name in ('refused by the receiver', 'no answer')), (name, arrived))
        if name == 'no answer':
            need(8000 < failure['at'] - arrived[0]['at'] < 12000, failure)
        if 'TLS answer' in name:
            silent = [x for x in lines(NAME + '-receiver') if x.get('silent')]
            need(len(silent) == 1 and 8000 < failure['at'] - silent[0]['at'] < 12000, (failure, silent))
        if 'TLS 1.1' in name:
            need([x for x in lines(NAME + '-receiver') if x.get('refused')], 'no TLS attempt at the receiver')
        until(lambda: s.feedback().get('queued') == 1 and s.feedback().get('sent') == 0, 10, 'kept event')
    passed('push: failures are not delivered and stay in the queue', list(cases))
    s.start_receiver()
    s.begin(hosts=['host-a'], push=s.push('/refuse'))
    first = until(lambda: s.received(), 15, 'first attempt')[0]['headers']['x-patchplan-id']
    s.tell('suspend')
    until(lambda: s.stored()['events'] == [], 10, 'suspended queue')
    time.sleep(12)
    need(len(s.received()) == 1, 'attempt while suspended')
    s.tell('resume')
    second = until(lambda: len(s.received()) == 2 and s.received()[1], 15, 'after release')['headers']['x-patchplan-id']
    need(second != first, 'a new release must not send old events')
    passed('suspend: queue emptied, no attempt; a new release starts with new events')
    s.tell('hosts host-b')
    until(lambda: s.feedback().get('queued') == 0, 20, 'revoked host')
    need(s.stored()['events'] == [], 'revoked host')
    s.tell('hosts host-a,host-b,host-c,host-d')
    passed('revoked host: its waiting events are removed')


def refused_policies(s):
    good = s.push()
    cases = {'http': {'url': 'http://events.example.test/'}, 'credentials in the URL': {'url': 'https://u:p@events.example.test/'}, 'query': {'url': 'https://events.example.test/?t=1'},
             'address as name': {'url': 'https://127.0.0.1/'}, 'loopback': {'ip': '127.0.0.1'}, 'link-local': {'ip': '169.254.169.254'}, 'multicast': {'ip': '224.0.0.1'},
             'IPv6': {'ip': '::1'}, 'type': {'type': 'other'}}

    def start(policy, keys):
        s.policy(**policy)
        run = docker('run', '--rm', '--init', *SANDBOX, '-v', f'{s.config}/policy.json:/policy.json:ro', '-v', f'{keys}:/keys:ro', s.image, ok=False)
        return run.returncode, run.stderr
    for name, change in cases.items():
        code, err = start({'hosts': ['host-a'], 'push': good | change}, s.keys)
        need(code == 1 and 'Invalid destination' in err, (name, code, err))
    short = s.work / 'short'
    short.mkdir()
    (short / 'hmac').write_text('short')
    for name, policy, message in (('short HMAC key', {'push': good}, 'Short key'), ('nothing configured', {}, 'No integration configured')):
        code, err = start({'hosts': ['host-a'], **policy}, short)
        need(code == 1 and message in err, (name, code, err))
    passed('unsafe or incomplete configuration: the service does not start', [*cases, 'short HMAC key', 'nothing configured'])


def dead_letter(s):
    s.start_receiver(failures=6)
    s.begin(hosts=['host-a'], push=s.push('/later'))
    for attempt in range(1, 7):
        failure = until(lambda: (lambda x: x[0] if x else None)([e for e in s.events('delivery-failed') if e['attempt'] == attempt]), 30, f'attempt {attempt}')
        docker('stop', s.id)
        state = s.stored('due')
        e = state['events']
        need(len(e) == 1 and e[0]['tries'] == attempt and state['mode'] == '600' and state['owner'] == 1000, state)
        need(abs(e[0]['due'] - failure['at'] - 10000 * 2 ** (attempt - 1)) < 1500, (attempt, e, failure))
        docker('start', s.id)
    until(lambda: s.feedback().get('failed') == 1 and s.feedback().get('queued') == 0, 15, 'dead letter')
    time.sleep(3)
    need(len(s.received()) == 6, 'attempt after the sixth')
    s.tell('retry')
    until(lambda: len(s.received()) == 7 and s.events('delivered'), 15, 'manual retry')
    ids = {x['headers']['x-patchplan-id'] for x in s.received()}
    need(len(ids) == 1 and [x['status'] for x in s.received()] == [500] * 6 + [204], ids)
    need(s.stored()['events'] == [], 'delivered event remains')
    passed('queue: six attempts with doubled waiting time over restarts, then kept; manual retry sends the same event', {'attempts': 6, 'wait': [10 * 2 ** n for n in range(6)]})


def upgrade(s):
    if not EARLIER:
        return
    s.start_receiver(failures=1)
    s.image = EARLIER
    s.begin(hosts=['host-a'], push=s.push('/later'))
    until(lambda: s.events('delivery-failed'), 15, 'first attempt by the earlier image')
    s.image = IMAGE
    s.up()
    need(json.loads(docker('inspect', s.id).stdout)[0]['Image'] == json.loads(docker('image', 'inspect', IMAGE).stdout)[0]['Id'], 'image')
    until(lambda: s.events('delivered'), 25, 'delivery by the new image')
    ids = {x['headers']['x-patchplan-id'] for x in s.received()}
    need(len(ids) == 1 and len(s.received()) == 2, s.received())
    passed('upgrade: an event that waited in the earlier container is delivered by the new one, once')


class Server:
    """An administrator and two agents of the real server, through the HTTPS proxy in front of it."""

    def __init__(self):
        self.cookie, self.process = None, None

    def connect(self):
        self.close()
        self.process = subprocess.Popen(['docker', 'run', '--rm', '-i', '--pull', 'never', '--init', '--name', NAME + '-proxy', '--dns', DNS, '--network', NAME + '_default', '--ip', PROXY,
                                         '--read-only', '--cap-drop', 'ALL', '--user', '1000:1000', '-v', f'{PEER}:/peer.mjs:ro', IMAGE, 'node', '/peer.mjs', 'proxy', WORKSPACE, ORIGIN],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        need(json.loads(self.process.stdout.readline()) == {'ready': True}, 'proxy')

    def close(self):
        if self.process:
            docker('rm', '-f', NAME + '-proxy', ok=False)
            self.process.wait(30)
            self.process = None

    def send(self, method, path, body=None, **headers):
        headers = {k.replace('_', '-'): v for k, v in headers.items() if v}
        self.process.stdin.write(json.dumps({'method': method, 'path': path, 'headers': headers, 'body': body}) + '\n')
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def api(self, method, path, body=None, status=200, **headers):
        headers = {'origin': ORIGIN if body is not None else None, 'content_type': 'application/json' if body is not None else None, 'cookie': self.cookie, **headers}
        answer = self.send(method, path, None if body is None else json.dumps(body), **headers)
        need(answer.get('status') == status, (method, path, answer))
        return json.loads(answer['body']) if answer['body'][:1] in ('{', '[') else answer['body']

    def agent(self, path, token, body, status=200):
        return self.api('POST', '/api/runner/' + path, body, status, origin=None, cookie=None, authorization='Bearer ' + token)

    def login(self):
        self.cookie = None
        until(lambda: self.send('GET', '/').get('status') == 303, 90, 'server')
        answer = self.send('POST', '/login', 'username=admin&next=/&password=' + PASSWORD, origin=ORIGIN, content_type='application/x-www-form-urlencoded')
        need(answer['status'] == 303 and answer.get('cookie'), 'sign-in')
        self.cookie = answer['cookie']

    def operate(self, action=None, status=200, **headers):
        answer = self.api('POST' if action else 'GET', '/api/schedule/operations', {'integrationAction': action} if action else None, status, **headers)
        return answer['integrations'] if status == 200 else answer


def report(version, offers):
    """What a Linux agent sends."""
    now = int(time.time() * 1000)
    return {'agentVersion': json.loads((ROOT / 'package.json').read_text())['agentVersion'], 'inventory': {
        'platform': 'linux', 'system': {'hostname': 'PRIVATE-HOSTNAME', 'os': 'Alpine Linux', 'distro': 'alpine', 'version': '3.25.1', 'kernel': '6.18.1', 'arch': 'x86_64', 'manager': 'apk',
                                        'cpu': 'Test', 'cores': 1, 'ram': 1 << 30, 'diskName': '/', 'diskTotal': 1 << 34, 'diskFree': 1 << 33, 'ips': ['192.0.2.77'], 'boot': now - 3600000},
        'installedPackages': {'state': 'ok', 'rows': [{'name': 'example', 'installed': version, 'arch': 'x86_64'}]},
        'updates': [{'id': f'update-{n}', 'name': f'update-{n}', 'current': '1.0-r0', 'candidate': '1.0-r1', 'source': '', 'category': '', 'security': False, 'reboot': False} for n in range(offers)],
        'total': offers, 'repos': [], 'repoState': 'ok', 'updateState': 'ok', 'notes': []}}


def end_to_end(s):
    """The real server process and the integration container, started together from the compose files."""
    one, two, other = (str(uuid.uuid4()) for _ in range(3))
    s.stop_producer()
    s.network(internal=True)
    s.compose('down', '-v')
    s.policy(hosts=[one, two, other], team='ok', inventory=True, reader=s.reader(), push=s.push())
    s.compose('create', '--no-build', 'integrations', 'workspace')
    s.start_receiver()
    s.compose('up', '-d', '--no-build', 'workspace', 'integrations')
    s.id = s.compose('ps', '-q', 'integrations').strip()
    workspace = s.compose('ps', '-q', 'workspace').strip()
    s.workspace = workspace
    d = json.loads(docker('inspect', workspace).stdout)[0]
    need(d['Image'] == json.loads(docker('image', 'inspect', SERVER).stdout)[0]['Id'] and d['Config']['Cmd'] == ['node', 'scripts/image-integrity.mjs'], 'the server is not the image of the build')
    need(list(d['NetworkSettings']['Networks']) == [NAME + '_default'], 'the server must not share the delivery network')
    need(outside(workspace) == CLOSED and outside(s.id) == CLOSED, 'a container has a way out of the test networks')
    need(docker('exec', workspace, 'sh', '-c', 'ls /keys /state 2>/dev/null; if (: >> /feedback/x) 2>/dev/null; then echo writable; fi', ok=False).stdout == '', 'the server sees keys, the queue or can write feedback')
    need(docker('exec', s.id, 'sh', '-c', 'ls /data 2>/dev/null', ok=False).stdout == '', 'the integration sees server data')

    server = s.server = Server()
    server.connect()
    server.login()
    need(server.operate()['state'] == 'Suspended', 'the server must start suspended')
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 20, 'suspended service')
    current = server.api('GET', '/api/workspace')
    hosts = [{'id': i, 'name': n, 'site': 'Lab', 'env': 'Test', 'group': 'lab', 'team': t, 'os': 'Linux'} for i, n, t in ((one, 'PRIVATE-ONE', 'ok'), (two, 'PRIVATE-TWO', 'ok'), (other, 'PRIVATE-OTHER', 'else'))]
    server.api('PUT', '/api/workspace', {'revision': current['revision'], 'data': {'hosts': hosts, 'runs': [], 'history': [], 'guide': [], 'threshold': 48}})
    tokens = {}
    for host in (one, two, other):
        code = server.api('POST', '/api/schedule/runner', {'host': host, 'channel': 'linux'})['token']
        tokens[host] = server.agent('enroll', code, {'channel': 'linux'})['token']
        server.agent('poll', tokens[host], report('1.2-r3', 1))
    # Neither a stranger nor another site can release the export.
    server.operate('resume', status=401, cookie=None)
    server.operate('resume', status=403, origin='https://other.example.test')
    need(server.operate()['state'] == 'Suspended' and not s.received(), 'export without a decision of the administrator')
    passed('end to end: real server and integration start suspended, separated and without a way out')

    info = server.operate('resume')
    need(info['state'] == 'Enabled' and info['push'] and info['channels'] == 2, info)
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 15, 'released export')
    health, inventory = (json.loads(a['body']) for a in s.ask([s.get(), s.get('/v1/inventory')]))
    need({r['id'] for r in health} == {one, two} and all(r['contact'] == 'Reporting' and r['channel'] == 'linux' for r in health), health)
    need({r['id']: [(c['name'], c['version']) for c in r['components']] for r in inventory} == {one: [('example', '1.2-r3')], two: [('example', '1.2-r3')]} and inventory[0]['linux']['distro'] == 'alpine', inventory)
    latest = lambda: {e['row']['id']: e['row'] for e in (webhook_ok(s, x) for x in s.received()) if 'row' in e}
    until(lambda: set(latest()) == {one, two}, 20, 'events of both hosts')
    need('PRIVATE' not in json.dumps([health, inventory, s.received()]) and other not in json.dumps([health, inventory, s.received()]), 'private data')
    need(until(lambda: (lambda i: i if i.get('connected') and i.get('sent', 0) >= 2 else None)(server.operate()), 20, 'feedback in the server')['failed'] == 0, 'feedback')
    passed('end to end: agent report -> server -> export -> reader and signed webhook -> feedback in the server', {'health': sorted(k for k in health[0] if not k.startswith('scan') and k != 'jobTime')})

    before = latest()[one]['offers']
    server.agent('poll', tokens[one], report('1.2-r4', 3))
    until(lambda: latest()[one]['offers'] == before + 2, 40, 'changed state')
    until(lambda: [c['version'] for r in json.loads(s.ask([s.get('/v1/inventory')])[0].get('body') or '[]') if r['id'] == one for c in r['components']] == ['1.2-r4'], 20, 'changed inventory')
    server.operate('test')
    until(lambda: any(json.loads(x['body'])['type'] == 'test' for x in s.received()), 15, 'test event')
    passed('end to end: a new agent report and a test from the server are delivered')

    docker('restart', workspace)
    server.login()
    need(server.operate()['state'] == 'Suspended', 'the export must be suspended after a restart')
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 10, 'restarted server')
    server.operate('resume')
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 15, 'released again')
    need({r['id'] for r in json.loads(s.ask([s.get()])[0]['body'])} == {one, two}, 'kept data')
    server.operate('suspend')
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 5, 'suspended by the server')
    audit = [e for e in server.api('GET', '/api/security/audit')['events'] if 'integrations' in json.dumps(e)]
    need(len(audit) >= 4, audit)
    passed('end to end: suspended after a restart and on request; data kept; decisions in the audit log')
    server.operate('resume')
    until(lambda: s.ask([s.get()])[0].get('status') == 200, 15, 'released')
    docker('kill', workspace)
    began = time.monotonic()
    until(lambda: s.ask([s.get()])[0].get('status') == 403, 40, 'expired export')
    need(time.monotonic() - began < 33, 'export lived too long')
    text = docker('logs', workspace)
    need(not any(x in text.stdout + text.stderr for x in (TOKEN, KEY, PASSWORD, *tokens.values())), 'secret in the server log')
    passed('end to end: nothing is read 30 seconds after the server stopped; no secret in its log')
    server.close()


def image_content(s):
    out = docker('run', '--rm', *SANDBOX, IMAGE, 'sh', '-c', 'cd /app && sha256sum *; find / -xdev ! -path "/usr/local/lib/node_modules/npm/*" \\( -name "*.key" -o -name "*.pem" -o -name "*.pfx" -o -name "delivery.sqlite" \\) 2>/dev/null; ls -A /state /feedback /exports').stdout.split('\n')
    need(out[:2] == [hashlib.sha256((ROOT / 'integrations' / n).read_bytes()).hexdigest() + '  ' + n for n in ('sbom.mjs', 'service.mjs')], out)
    extra = [x for x in out[2:] if x and x not in ('/state:', '/feedback:', '/exports:') and not re.fullmatch(r'/etc/ssl/(certs/ca-certificates\.crt|cert\.pem)|/etc/ssl1\.1/cert\.pem', x)]
    need(not extra, extra)
    c = json.loads(docker('image', 'inspect', IMAGE).stdout)[0]['Config']
    need(c['User'] == 'node' and c['Cmd'] == ['node', 'service.mjs'] and c['WorkingDir'] == '/app' and not c.get('Volumes') and not c.get('ExposedPorts'), c)
    need({x.split('=')[0] for x in c['Env']} <= {'PATH', 'NODE_VERSION', 'YARN_VERSION'}, c['Env'])
    passed('image: only the two service files, no keys or data, unchanged user and command')
    limits = json.loads(docker('run', '--rm', *SANDBOX, '--tmpfs', '/state:uid=1000', '-v', f'{PEER}:/peer.mjs:ro', IMAGE, 'node', '/peer.mjs', 'limits').stdout)
    passed('queue: limits for number, size, total and age', limits)


def main():
    with tempfile.TemporaryDirectory(prefix='pph-int-') as tmp:
        s = Site(Path(tmp))
        try:
            image_content(s)
            for part in (combined, published, push_only, failing_destinations, dead_letter, upgrade, refused_policies, end_to_end):
                part(s)
            s.keep_log()
            text = '\n'.join(logs)
            need(text and not any(x in text for x in ('PRIVATE', TOKEN, KEY, 'host-', 'example.test', SUBNET)), 'private data in a log')
            need('Integration worker failure' not in text and 'Error' not in text, text[-2000:])
            passed('logs: no host, address, token, key or payload')
        except BaseException:
            for c in (getattr(s, 'id', None), getattr(s, 'workspace', None), NAME + '-receiver', NAME + '-producer'):
                if c:
                    run = docker('logs', '--tail', '30', c, ok=False)
                    print(f'--- {c}\n{run.stdout}{run.stderr}', file=sys.stderr)
            raise
        finally:
            s.stop_producer()
            if getattr(s, 'server', None):
                s.server.close()
            docker('rm', '-f', NAME + '-receiver', ok=False)
            with contextlib.suppress(AssertionError):
                s.compose('down', '-v', '--remove-orphans')
    RESULTS.write_text(json.dumps(R, indent=1, sort_keys=True) + '\n')
    print(f'PASS: {len(R)} groups for {IMAGE}')


main()
