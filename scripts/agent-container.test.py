#!/usr/bin/env python3
"""The real Linux agent on a real system in a container: systemd, apt, Guard, TLS, server and signed packages.

  agent-container.test.py --output DIR [--cases a,b]                    this source, lab-signed packages
  agent-container.test.py --output DIR --image REF --packages DIR ...   the candidate image and its signed packages

Uses the cases of lab/linux/cases.py unchanged. Only the machine differs: a container that is thrown away
before every case, on a network without a way out. That is no virtual machine: starting a kernel, losing
power and a full disk cannot be shown here and are not in the list below. Results are named "container.*"
and are never results of the extended catalogue. The base is the Debian image that Dockerfile pins.
Needs root, Docker, Go, Node.js and OpenSSL.
"""
import argparse, contextlib, datetime, hashlib, json, os, platform, re, runpy, secrets, shutil, signal, socket, subprocess, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
NAME, HOST, NET, LAB = 'pph-lab-container', 'patchplan-lab.example', 'pph-lab-net', 'pph-lab-ci'
# Not here: inventory and patch-* (need updates of the distribution), kernel-update, reboot, power-loss,
# upgrade-interrupted, full-disk (need a machine) and long-running-install (90 minutes).
CASES = ('install-clean', 'local-policy', 'patch-exact', 'busy-queue', 'last-look', 'interrupted-job', 'agent-crash', 'claim-abandoned', 'outcome-unknown', 'offline-repair', 'online-uninstall',
         'offline-uninstall', 'signed-upgrade', 'rollback', 'revoked-token', 'tampered-package', 'compromised-server')
now = lambda: datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def run(*a, **k): return subprocess.run([str(x) for x in a], check=True, **k)
def out(*a, **k): return run(*a, capture_output=True, text=True, **k).stdout.strip()


def base_image():
    """The pinned Debian base of the Go build stage; no second pin to maintain."""
    return re.search(r'^FROM (golang:[0-9.]+-bookworm@sha256:[0-9a-f]{64}) ', (ROOT / 'Dockerfile').read_text(), re.M)[1]


def certificates(work):
    ca, leaf = work / 'ca', work / 'server'
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=pph-lab-ci', '-keyout', f'{ca}.key', '-out', f'{ca}.pem', '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash', capture_output=True)
    run('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + HOST, '-keyout', f'{leaf}.key', '-out', f'{leaf}.csr', capture_output=True)
    (work / 'ext').write_text(f'subjectAltName=DNS:{HOST}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n')
    run('openssl', 'x509', '-req', '-in', f'{leaf}.csr', '-CA', f'{ca}.pem', '-CAkey', f'{ca}.key', '-CAcreateserial', '-days', '2', '-out', f'{leaf}.pem', '-extfile', work / 'ext', capture_output=True)


def guest_image(work, base):
    d = work / 'guest'; d.mkdir()
    shutil.copy(work / 'ca.pem', d / 'lab.crt')
    (d / 'Dockerfile').write_text(f'''FROM {base}
RUN export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus procps python3 curl ca-certificates tzdata unattended-upgrades
# Its service waits for a shutdown all the time, as on most Debian and Ubuntu hosts. That is no activity (3.4.1).
COPY lab.crt /usr/local/share/ca-certificates/
RUN update-ca-certificates && echo {LAB} > /etc/patchplan-lab && systemctl mask apt-daily.timer apt-daily-upgrade.timer
# No repository but the one that a case makes: the machine has no way out.
RUN rm -rf /var/lib/apt/lists/* /etc/apt/sources.list /etc/apt/sources.list.d/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
''')
    run('docker', 'build', '-q', '-t', NAME, d, stdout=subprocess.DEVNULL)


def wrapper(work):
    """lab/common.py talks to its guest through an ssh command. This one enters the container instead."""
    f = work / 'enter'
    f.write_text(f'#!/bin/bash\nt=()\nwhile [ $# -gt 1 ]; do case $1 in -tt) t=(-t); shift ;; -o) shift 2 ;; *) echo "unexpected $1" >&2; exit 2 ;; esac; done\n'
                 f'exec docker exec -i "${{t[@]}}" {NAME} sh -c "umask 022; $1"\n'); f.chmod(0o700); return f


@contextlib.contextmanager
def guest(start):
    """The first guest and its network. Both are removed again, also when a start fails."""
    try: run('sh', '-c', start); yield
    finally: subprocess.run(['docker', 'rm', '-f', NAME], capture_output=True); subprocess.run(['docker', 'network', 'rm', NET], capture_output=True)


def ready(running, probe, log, seconds=120, **k):
    """Returns when the product's own healthcheck.mjs got 204 from /healthz over the pinned certificate, and never otherwise."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not running(): sys.exit('the test server is not ready: it stopped while it started\n' + log())
        with contextlib.suppress(subprocess.TimeoutExpired):
            if subprocess.run(probe, capture_output=True, timeout=10, **k).returncode == 0: return
        time.sleep(1)
    sys.exit(f'the test server is not ready: no answer from /healthz within {seconds} s\n' + log())


@contextlib.contextmanager
def server(work, image, packages, port):
    env = dict(PATCHPLAN_TIMEZONE='Europe/Stockholm', PATCHPLAN_SECURITY_MODE='home', PATCHPLAN_HOME_ALLOW_HTTP='false', PATCHPLAN_BACKEND_TRANSPORT='tls', PATCHPLAN_ORIGIN=f'https://{HOST}:3443', PATCHPLAN_HOME_USERNAME='admin')
    if image:
        for d, files in (('tls', ('server.pem', 'server.key')), ('secret', ('password',))):
            (work / d).mkdir()
            for f in files: shutil.copy(work / f, work / d)
            run('chown', '-R', '1000:1000', work / d)
        env.update(PATCHPLAN_TLS_CERT_FILE='/run/tls/server.pem', PATCHPLAN_TLS_KEY_FILE='/run/tls/server.key', PATCHPLAN_HOME_PASSWORD_FILE='/run/secret/password')
        # The only place that the server can write to, besides /tmp. It is new and private for this run and goes with "work".
        data = work / 'data'; data.mkdir(mode=0o750); run('chown', '1000:1000', data); name = NAME + '-server'
        try:
            run('docker', 'run', '-d', '--name', name, '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=32m', '-p', f'127.0.0.1:{port}:3000',
                '--mount', f'type=bind,source={data},target=/data', '-v', f'{work}/tls:/run/tls:ro', '-v', f'{work}/secret:/run/secret:ro', *(x for k, v in env.items() for x in ('-e', f'{k}={v}')), image, stdout=subprocess.DEVNULL)
            ready(lambda: out('docker', 'inspect', '--format', '{{.State.Running}}', name) == 'true', ['docker', 'exec', name, 'node', 'healthcheck.mjs'], lambda: 'its last lines are above'); yield
        finally: subprocess.run(['docker', 'logs', '--tail', '20', NAME + '-server']); subprocess.run(['docker', 'rm', '-f', '-v', NAME + '-server'], capture_output=True)
        return
    app = work / 'app'; app.mkdir()
    archive = subprocess.Popen(['git', '-C', str(ROOT), 'archive', 'HEAD'], stdout=subprocess.PIPE); run('tar', '-x', '-C', app, stdin=archive.stdout)
    (app / 'node_modules').symlink_to(ROOT / 'node_modules'); run('node', 'scripts/build.mjs', cwd=app, env={**os.environ, 'PATCHPLAN_TIMEZONE': 'Europe/Stockholm'}, stdout=subprocess.DEVNULL)
    link = Path('/app/home-packages')  # the one fixed path of the product
    if os.path.lexists(link): sys.exit(f'{link} exists; this test needs a disposable machine')
    link.parent.mkdir(exist_ok=True); link.symlink_to(packages)
    f = app / 'server.mjs'; text = f.read_text(); assert text.count('listen(3000') == 1; f.write_text(text.replace('listen(3000', f'listen({port}'))
    env.update(PATH=os.environ['PATH'], PATCHPLAN_DATA_DIR=str(work / 'data'), PATCHPLAN_TLS_CERT_FILE=str(work / 'server.pem'), PATCHPLAN_TLS_KEY_FILE=str(work / 'server.key'), PATCHPLAN_HOME_PASSWORD_FILE=str(work / 'password'), PATCHPLAN_TRIVY_BINARY='/bin/false')
    (work / 'data').mkdir()
    with (work / 'server.log').open('wb') as log:
        p = subprocess.Popen(['node', 'server.mjs'], cwd=app, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
        try: ready(lambda: p.poll() is None, ['node', 'healthcheck.mjs'], lambda: (work / 'server.log').read_text(errors='replace')[-3000:], cwd=app, env={**env, 'PATCHPLAN_PROBE_PORT': str(port)}); yield
        finally: p.terminate(); p.wait(30); link.unlink()


def cases_module(system, arch):
    m = runpy.run_path(str(ROOT / 'lab/linux/cases.py'), run_name='cases'); need = m['need']
    # The machine must report this system, as in the lab; here on the architecture of this runner.
    required = m['Linux'].facts.__globals__['REQUIRED']; required[system] = dict(required[system], arch=arch)

    class Container(m['Linux']):
        """The same guest class. Only how the machine names itself differs: a container has no firmware."""
        def guest_identity(self): return self.sh(f'cat {self.MARKER}; cat /etc/pph-lab-uuid', ok=False).stdout

    def changed(before, after): return {n: after.get(n) for n in {*before, *after} if before.get(n) != after.get(n)}
    def patch_exact(L):
        """One ordered package of the real package manager, and nothing else. Exclusion and rights hold."""
        L.install('full'); L.pm.slow(1)
        # A second local package, made like lab-slow: the bulk job has one package to install and one to leave alone.
        L.sh("""set -e; cd /opt/labrepo; for v in 1.0 2.0; do mkdir -p b/DEBIAN; printf 'Package: lab-other\\nVersion: %s\\nArchitecture: all\\nMaintainer: Lab <lab@invalid>\\nDescription: lab\\n' $v > b/DEBIAN/control
dpkg-deb --root-owner-group -b b lab-other_$v.deb >/dev/null; done; rm -r b; dpkg -i lab-other_1.0.deb >/dev/null; rm lab-other_1.0.deb
printf '%s\\nFilename: ./lab-other_2.0.deb\\nSize: %s\\nSHA256: %s\\n\\n' "$(dpkg-deb -f lab-other_2.0.deb)" "$(stat -c %s lab-other_2.0.deb)" "$(sha256sum lab-other_2.0.deb | cut -d' ' -f1)" >> Packages""")
        L.scan(); before = L.pm.packages(); need(L.pm.updates() == {'lab-slow': '2.0', 'lab-other': '2.0'}, 'exactly two updates are due')
        L.exclude('linux', 'lab-slow'); L.plan('linux'); j = L.wait_result('installed', 'verified', 'failed', 'action', 'unknown'); after = L.pm.packages()
        need(j['state'] in ('installed', 'verified') and changed(before, after) == {'lab-other': '2.0'}, 'the bulk job installs the other package and leaves the excluded one alone')
        L.install('managed'); L.pm.slow(1); L.scan(); before = L.pm.packages(); L.plan('linux', ['lab-slow']); j = L.wait_result('installed', 'verified', 'failed', 'action', 'unknown'); after = L.pm.packages()
        need(j['state'] in ('installed', 'verified'), 'the server records the installation'); need(changed(before, after) == {'lab-slow': '2.0'}, 'exactly the ordered package and version changed')
        need(L.pm.audit() == '', 'package database is consistent')
    def busy_queue(L):
        """3.4.1: five orders in a row while another program really uses apt and dpkg. The jobs wait, in order; none is lost or run twice."""
        L.install('managed'); L.pm.slow(150); names = [f'lab-q{i}' for i in range(1, 6)]
        L.sh("""set -e; cd /opt/labrepo; for n in %s; do for v in 1.0 2.0; do mkdir -p b/DEBIAN; printf 'Package: %%s\\nVersion: %%s\\nArchitecture: all\\nMaintainer: Lab <lab@invalid>\\nDescription: lab\\n' $n $v > b/DEBIAN/control
dpkg-deb --root-owner-group -b b ${n}_$v.deb >/dev/null; done; rm -r b; dpkg -i ${n}_1.0.deb >/dev/null; rm ${n}_1.0.deb
printf '%%s\\nFilename: ./%%s_2.0.deb\\nSize: %%s\\nSHA256: %%s\\n\\n' "$(dpkg-deb -f ${n}_2.0.deb)" $n "$(stat -c %%s ${n}_2.0.deb)" "$(sha256sum ${n}_2.0.deb | cut -d' ' -f1)" >> Packages; done""" % ' '.join(names))
        L.scan(); before = L.pm.packages(); need(set(L.pm.updates()) == {'lab-slow', *names}, 'six updates are due'); admitted = lambda: L.sh("find /var/lib /etc -path '*guard*' -name 'u-*' | wc -l"); start = admitted()
        # Not Patchplan: an administrator's own apt in a unit of its own. Its maintainer script takes 150 seconds.
        L.sh('rm -f /var/lib/lab-slow.*; systemd-run --quiet --collect --unit=external-apt --setenv=DEBIAN_FRONTEND=noninteractive apt-get -y --only-upgrade install lab-slow')
        for _ in range(60):
            if L.sh('test -s /var/lib/lab-slow.pid', ok=False).returncode == 0: break
            time.sleep(1)
        need(L.slow_running(), 'another package operation runs on the host')
        plans = [L.api('POST', '/api/schedule/patches', dict(channel='linux', package=n, when='now', selected=[dict(host=L.host, version='2.0')], requestId=str(uuid.uuid4()), parallel=1))['id'] for n in names]
        def rows():
            runs = {r['plan_id']: r['id'] for r in L.api('GET', '/api/schedule?host=' + L.host)['runs']}
            return [L.api('GET', f'/api/schedule/result?id={runs[p]}&host={L.host}')['rows'][0] for p in plans]
        L.cycle(); first, *rest = rows()
        need(first['state'] == 'waiting' and first['attempts']['count'] == 1 and first['attempts']['history'][0]['outcome'] == 'busy' and first['wait']['reason'] == 'busy', 'the first job waits after one attempt that started nothing')
        need(all(r['state'] == 'waiting' and r['wait']['reason'] == 'queue' and 'attempts' not in r for r in rest) and [r['wait']['position'] for r in rest] == [2, 3, 4, 5], 'the other four keep their places')
        need(L.slow_running() and L.pm.version('lab-slow') == '2.0' and L.pm.packages() == {**before, 'lab-slow': '2.0'}, 'the other operation still runs, and no ordered package changed')
        need(admitted() == start and not L.exists(f"{m['AG']}/hold.json") and not L.exists(f"{m['AG']}/pending.json"), 'no authorization was used up, no hold and no journal are left')
        end = time.time() + 1500
        while time.time() < end and any(r['state'] in ('waiting', 'running') for r in rows()):
            L.cycle(); time.sleep(5)
            if sum(r['state'] == 'running' for r in rows()) > 1: raise SystemExit('two jobs at a time')
        done = rows(); need([r['state'] for r in done] == ['installed'] * 5, 'all five orders were carried out: ' + ' '.join(r['state'] for r in done))
        need(L.slow_done() and L.sh('grep -c start /var/lib/lab-slow.runs') == '1', 'the other operation was neither stopped nor repeated')
        for n, r in zip(names, done): print('     ', n, '; '.join(f"attempt {x['n']} {time.strftime('%H:%M:%S', time.localtime(x['claimed'] / 1000))} {x['outcome']}" for x in r['attempts']['history']))
        claims = [r['attempts']['history'][-1]['claimed'] for r in done]
        need(claims == sorted(claims) and min(b - a for a, b in zip(claims, claims[1:])) >= 60000, 'in the order of the orders, never two admissions in one minute')
        h = done[0]['attempts']['history']; need(len(h) >= 2 and [x['outcome'] for x in h] == ['busy'] * (len(h) - 1) + ['installed'] and all(len(r['attempts']['history']) == 1 for r in done[1:]), f'the history shows {len(h) - 1} attempts that waited and the one that installed')
        need(changed(before, L.pm.packages()) == {'lab-slow': '2.0', **dict.fromkeys(names, '2.0')}, 'exactly the ordered packages changed')
        need(all(L.sh(f"grep -c ' upgrade {n}:all 1.0 2.0' /var/log/dpkg.log") == '1' for n in names), 'dpkg upgraded each of them once')
        need(int(admitted()) - int(start) == 5, 'Guard admitted five jobs with five IDs'); need(L.pm.audit() == '', 'package database is consistent')
    def last_look(L):
        """3.4.1: what changes on the host while apt reads its indexes counts, up to the moment before the installation and not after it."""
        L.install('managed'); L.pm.slow(100); L.scan(); before = L.pm.packages(); config, policy = '/etc/patchplan-home-agent/runner.json', '/etc/patchplan-home-guard/linux.json'
        L.sh("""echo 'APT::Update::Pre-Invoke {"/opt/labhook";};' > /etc/apt/apt.conf.d/99labhook""")
        def during(script): L.sh('rm -f /opt/labhook.ran; cat > /opt/labhook; chmod 755 /opt/labhook', stdin='#!/bin/sh\n[ "$(id -u)" = 0 ] || exit 0\necho x >> /opt/labhook.ran\n' + script + '\n')
        def minute(): time.sleep(61 - time.time() % 60)  # Guard admits one job per minute
        def edit(path, change): return f"python3 -I -c 'import json; p=\"{path}\"; d=json.load(open(p)); d.update({change}); open(p, \"w\").write(json.dumps(d))'"
        def refused(what, code, script, restore=None, **k):
            minute(); during(script)
            if restore: L.sh(f'cp -a {restore} /root/kept')
            try: L.denied(what, code, packages=['lab-slow'], **k)
            finally:
                if restore: L.sh(f'cp -a /root/kept {restore}')
            need(L.exists('/opt/labhook.ran') and L.pm.packages() == before and not L.slow_running(), 'the preparation had begun, and no package changed')
            need(not L.exists(f"{m['AG']}/hold.json") and not L.exists(f"{m['AG']}/pending.json"), 'nothing is left behind')
        end = int(61 - time.time() % 60 + time.time()) + 45  # the agent ends a refresh that takes 90 seconds
        refused('the start window closes during the preparation', 'START_WINDOW_EXPIRED', f'while [ "$(date +%s)" -lt {end + 1} ]; do sleep 1; done', deadline=end * 1000)
        refused('the right is withdrawn during the preparation', 'PATCH_NOT_ALLOWED', edit(config, 'allowPatch=False,allowPatchAll=False'), config)
        refused("Guard's hours end during the preparation", 'OUTSIDE_MAINTENANCE_WINDOW', edit(policy, 'startUTC=0,endUTC=1'), policy)
        refused('another version than the job is for', 'CANDIDATE_CHANGED', ':', versions={'lab-slow': '1.5'})
        # The real server: version 2.0 is ordered, and the repository offers 3.0 when the job starts.
        minute(); L.upstream('real'); L.scan(); L.api('POST', '/api/schedule/patches', dict(channel='linux', package='lab-slow', when='now', selected=[dict(host=L.host, version='2.0')], requestId=str(uuid.uuid4()), parallel=1))
        during("sed -i 's/^Version: 2.0/Version: 3.0/' /opt/labrepo/Packages"); j = L.wait_result('installed', 'verified', 'failed', 'action', 'unknown')
        need(j['state'] == 'action' and L.pm.packages() == before and L.pm.updates() == {'lab-slow': '3.0'}, 'the version came after the order: Action required, nothing installed')
        during(':'); L.sh("sed -i 's/^Version: 3.0/Version: 2.0/' /opt/labrepo/Packages")  # later scans must not change it again
        # The window closes while the package manager works: it finishes, and its result is reported.
        minute(); end = int(time.time()) + 90; L.offer(packages=['lab-slow'], versions={'lab-slow': '2.0'}, deadline=end * 1000); L.meet(); r = [x['body'] for x in L.stub_log() if x['kind'] == 'report']
        need(r and r[-1]['state'] == 'installed' and int(L.sh('cat /var/lib/lab-slow.done')) > end, 'an installation that started in time ends after the window and is installed')
        need(L.sh('grep -c start /var/lib/lab-slow.runs') == '1' and changed(before, L.pm.packages()) == {'lab-slow': '2.0'} and L.pm.audit() == '', 'once, and nothing else changed'); L.upstream('real')
    return Container, {**m['CASES'], 'patch-exact': patch_exact, 'busy-queue': busy_queue, 'last-look': last_look}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--output', type=Path, required=True); ap.add_argument('--cases', default=','.join(CASES)); ap.add_argument('--image'); ap.add_argument('--packages', type=Path)
    ap.add_argument('--base', help='development only: another base image'); ap.add_argument('--platform', default='debian-12', help='development only'); a = ap.parse_args()
    if bool(a.image) != bool(a.packages): sys.exit('--image and --packages belong together')
    os.environ['GIT_OPTIONAL_LOCKS'] = '0'  # root only reads the checkout of the runner; a rewritten index would lock its owner out
    os.environ['TZ'] = 'Europe/Stockholm'; time.tzset()  # start times are sent in the time zone of the server below, whatever that of this machine is
    names = a.cases.split(','); assert names and set(names) <= set(CASES), 'unknown case'
    if os.geteuid(): sys.exit('Run as root on a disposable machine')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit('stopped'))  # so that everything below is removed again
    arch = {'x86_64': 'linux-amd64', 'aarch64': 'linux-arm64'}[platform.machine()]; a.output.mkdir(parents=True, exist_ok=True); results = []
    with tempfile.TemporaryDirectory(prefix='pph-container-') as tmp:
        work = Path(tmp); certificates(work); (work / 'password').write_text(secrets.token_urlsafe(24)); (work / 'password').chmod(0o600)
        run(sys.executable, '-I', ROOT / 'lab/releases.py', '--work', work / 'releases', *([] if a.packages else ['--base']), stdout=subprocess.DEVNULL)
        rel = json.loads((work / 'releases/lab-release.json').read_text())
        if a.packages:
            packages = a.packages.resolve(); root = json.loads((ROOT / 'release/trust-roots.json').read_text())['roots']['production']; key, key_id = root['publicKey'], root['keyId']
        else: packages, key, key_id = work / 'releases/base', rel['base']['key'], rel['base']['key_id']
        run(sys.executable, '-I', ROOT / 'scripts/release-gate.py', packages, '--pubkey', key, '--scope', 'signing')
        guest_image(work, a.base or base_image()); machine = str(uuid.uuid4())
        run('docker', 'network', 'create', '--internal', NET, stdout=subprocess.DEVNULL)
        gate = out('docker', 'network', 'inspect', '--format', '{{(index .IPAM.Config 0).Gateway}}', NET)
        own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); own.connect(('192.0.2.1', 9)); own = own.getsockname()[0]
        listener = socket.create_server((own, 0)); assert not socket.create_connection((own, listener.getsockname()[1]), 5).close()  # answers here, must not answer there
        start = (f'docker run -d --name {NAME} --hostname {NAME} --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --network {NET} --add-host {HOST}:{gate} {NAME} >/dev/null && '
                 f'docker exec {NAME} sh -c "echo {machine} > /etc/pph-lab-uuid" && docker exec {NAME} sh -c "until systemctl is-active -q multi-user.target; do sleep 1; done"')
        port = 3000 if a.image else 3055
        lab = dict(lab=LAB, state=str(work / 'state'), server=f'https://{HOST}:3443', listen=f'{gate}:3443', real=f'127.0.0.1:{port}', stub_port=3444, ca=str(work / 'ca.pem'), tls_cert=str(work / 'server.pem'), tls_key=str(work / 'server.key'),
                   password_file=str(work / 'password'), packages=str(packages), key_id=key_id, next_key=rel['next']['key'], next_key_id=rel['next']['key_id'], next_version=rel['next_version'], foreign_release=str(work / 'releases/foreign'),
                   long_seconds=1, trivy=False, server_image=['true'], must_not_reach=[f'{own}:{listener.getsockname()[1]}'],
                   platforms={a.platform: dict(ssh=[str(wrapper(work))], known_hosts=str(work / 'ca.pem'), **{k + '_package': str(work / f"releases/{k}/patchplan-home-{rel['next_version']}-{arch}.zip") for k in ('next', 'foreign')},
                                               vm=dict(driver='command', name=NAME, uuid=machine, identity=['docker', 'exec', NAME, 'cat', '/etc/pph-lab-uuid'], disks=['docker', 'inspect', '--format', '{{.Name}}', NAME],
                                                       reset=['sh', '-c', f'docker rm -f {NAME} >/dev/null 2>&1; ' + start, NAME], start=['docker', 'start', NAME], poweroff=['docker', 'kill', NAME]))})
        (work / 'lab.json').write_text(json.dumps(lab)); (work / 'state').mkdir()
        Container, cases = cases_module(a.platform, arch.split('-')[1]); failed = []
        with guest(start), (work / 'switch.log').open('wb') as log, server(work, a.image, packages, port):
            switch = subprocess.Popen([sys.executable, '-I', str(ROOT / 'lab/switchboard.py'), 'serve', '--lab', str(work / 'lab.json')], stdout=log, stderr=log)
            try:
                time.sleep(3)
                if switch.poll() is not None: sys.exit('the test proxy does not run')
                for name in names:
                    began, t = now(), time.time(); log_file = a.output / f'container.{name}.log'; print(f'--- {name}', flush=True)
                    with log_file.open('w') as f, contextlib.redirect_stdout(f):
                        try:
                            L = Container(str(work / 'lab.json'), a.platform); cases[name](L); result = 'PARTIAL' if L.gaps else 'PASS'
                            print('CASE PASSED' if result == 'PASS' else 'CASE PARTIAL', name)
                        except (Exception, SystemExit) as e: print('FAILED', type(e).__name__, e); result = 'FAIL'
                    if result != 'PASS': failed.append(name); print(log_file.read_text()[-3000:])
                    results.append(dict(id='container.' + name, result=result, startedAt=began, finishedAt=now(), logSha256=hashlib.sha256(log_file.read_bytes()).hexdigest())); print(f'{result} {name} ({time.time() - t:.0f} s)', flush=True)
            finally:
                switch.terminate(); switch.wait(10)
                if failed and not a.image: print((work / 'server.log').read_text()[-3000:])
        doc = dict(kind='container', system=f'{a.platform} {arch}', packagesSha256=hashlib.sha256((packages / 'RELEASE-INDEX.json').read_bytes()).hexdigest(), keyId=key_id, server=a.image or 'source', cases=results)
        (a.output / 'agent-container.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
    if failed: sys.exit('FAILED: ' + ', '.join(failed))
    print(f'PASS: {len(results)} cases with the real agent in a container ({arch}); key {key_id}')


if __name__ == '__main__': main()
