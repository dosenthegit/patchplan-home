#!/usr/bin/env python3
"""Asserting Linux acceptance cases for scripts/native-acceptance.py. One process, one case.

  cases.py --lab lab.json --platform debian-12 <test-id>    exit 0 only if the whole criterion held
  cases.py --lab lab.json --platform debian-12 --list

The guest is a real disposable VM reached over SSH. Every case starts from its clean snapshot
(LAB_REUSE=1 keeps an idle, matching installation and is for development only). What each case must
show is written in release/acceptance-catalogue.json; a part that could not be checked is recorded
with L.gap() and the case then ends as PARTIAL (exit 4), never PASS. Nothing here writes evidence.
"""
import json, os, re, shlex, sys, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lab'))
from common import Lab, main, need, vulnerability_problems

COMPONENTS = json.loads((ROOT / 'package.json').read_text())['components']
AGENT, GUARD_VERSION = COMPONENTS['linux'], COMPONENTS['guard']
AG = '/var/lib/patchplan-home-agent'
CONF = '/etc/patchplan-home-agent'
GP = '/etc/patchplan-home-guard'
MAINT = 'patchplan-home-maint'
BIN = '/usr/local/lib/patchplan-home-agent-go'
SLOW_START, SLOW_DONE, SLOW_RUNS = '/var/lib/lab-slow.pid', '/var/lib/lab-slow.done', '/var/lib/lab-slow.runs'
KEEP = (f"sha256sum {CONF}/runner.json; ls {GP}/linux | sort | sha256sum; python3 -c \"import json;d=json.load(open('{GP}/linux.json'));d.pop('manifestSHA256');print(sorted(d.items()))\"; "
        "sha256sum /etc/patchplan-home-release-trust/release-keys.json")


def several(rows):
    """{name: [versions]}: one name can be installed for two architectures or in two versions."""
    found = {}
    for name, version in rows: found.setdefault(name, []).append(version)
    return found


class Apt:
    selected = ('tzdata', 'libc-bin', 'bash', 'gzip', 'tar', 'openssl', 'curl')
    kernels = r'linux-image-(virtual|generic|amd64|arm64|cloud-amd64|cloud-arm64)'
    audit_finds_half_installed = True
    def __init__(self, L): self.L = L
    def updates(self): return {n: v for n, v in re.findall(r'^([^/\n]+)/\S+ (\S+) ', self.L.sh('apt list --upgradable 2>/dev/null'), re.M)}
    def installs(self, excluded):
        """What apt itself would install now, with the exclusion held: phased updates are not in it."""
        self.L.sh('apt-mark hold ' + shlex.quote(excluded))
        try: out = self.L.sh('LC_ALL=C apt-get -s --no-remove upgrade')
        finally: self.L.sh('apt-mark unhold ' + shlex.quote(excluded))
        return dict(re.findall(r'^Inst (\S+) \[[^]]*\] \((\S+) ', out, re.M))
    def resolve(self, p):
        """{package: version} that this package manager itself would change for exactly this one package."""
        return {n.split(':')[0]: v for n, v in re.findall(r'^Inst (\S+) (?:\[[^]]*\] )?\((\S+) ', self.L.sh('LC_ALL=C apt-get -s --no-remove --only-upgrade install -- ' + shlex.quote(p)), re.M)}
    def installed(self): return several(x.split('\t')[1:] for x in self.L.sh("dpkg-query -W -f='${db:Status-Status}\\t${Package}\\t${Version}\\n'").splitlines() if x.startswith('installed\t'))
    def packages(self): return dict(x.split('\t') for x in self.L.sh("dpkg-query -W -f='${binary:Package}\\t${Version}\\n'").splitlines())
    def version(self, p): return self.L.sh("dpkg-query -W -f='${Version}' " + shlex.quote(p))
    def audit(self): return self.L.sh('dpkg --audit', ok=False).stdout.strip()
    def kernel_files(self, k): return [f'/boot/vmlinuz-{k}', f'/boot/initrd.img-{k}']
    def repair_slow(self): self.L.sh("printf '#!/bin/sh\\nexit 0\\n' > /var/lib/dpkg/info/lab-slow.postinst; dpkg --configure -a")
    def slow(self, seconds):
        self.L.sh(f'''set -e; mkdir -p /opt/labrepo && cd /opt/labrepo && rm -f *.deb
mk() {{ rm -rf b; mkdir -p b/DEBIAN; printf 'Package: lab-slow\\nVersion: %s\\nArchitecture: all\\nMaintainer: Lab <lab@invalid>\\nDescription: lab\\n' $1 > b/DEBIAN/control
 cp $2 b/DEBIAN/postinst; chmod 755 b/DEBIAN/postinst; dpkg-deb --root-owner-group -b b lab-slow_$1.deb >/dev/null; }}
printf '#!/bin/sh\\nexit 0\\n' > quick; printf '%s' {shlex.quote(slow_script(seconds))} > slow
mk 1.0 quick; dpkg -s lab-slow >/dev/null 2>&1 || dpkg -i lab-slow_1.0.deb >/dev/null; mk 2.0 slow; rm -rf b lab-slow_1.0.deb
python3 - <<'P'
import glob,hashlib,subprocess
o=''
for f in glob.glob('*.deb'):
    b=open(f,'rb').read(); o+=subprocess.check_output(['dpkg-deb','-f',f],text=True)+f'Filename: ./{{f}}\\nSize: {{len(b)}}\\nSHA256: {{hashlib.sha256(b).hexdigest()}}\\n\\n'
open('Packages','w').write(o)
P
echo 'deb [trusted=yes] file:/opt/labrepo ./' > /etc/apt/sources.list.d/lab.list''')
    other = 'DEBIAN_FRONTEND=noninteractive apt-get -y --only-upgrade install lab-slow'  # an administrator's own use of the package manager
    def more(self, names):
        """Further small packages, each installed as 1.0 and offered as 2.0. After slow()."""
        self.L.sh('''set -e; cd /opt/labrepo; for n in %s; do for v in 1.0 2.0; do mkdir -p b/DEBIAN; printf 'Package: %%s\\nVersion: %%s\\nArchitecture: all\\nMaintainer: Lab <lab@invalid>\\nDescription: lab\\n' $n $v > b/DEBIAN/control
dpkg-deb --root-owner-group -b b ${n}_$v.deb >/dev/null; done; rm -r b; dpkg -i ${n}_1.0.deb >/dev/null; rm ${n}_1.0.deb
printf '%%s\\nFilename: ./%%s_2.0.deb\\nSize: %%s\\nSHA256: %%s\\n\\n' "$(dpkg-deb -f ${n}_2.0.deb)" $n "$(stat -c %%s ${n}_2.0.deb)" "$(sha256sum ${n}_2.0.deb | cut -d' ' -f1)" >> Packages; done''' % ' '.join(names))
    query = '/usr/bin/dpkg-query'
    def newer(self, n, keep):
        """Makes version 3.0 and returns the script that publishes it, beside 2.0 or instead of it. After more()."""
        self.L.sh(f'''set -e; cd /opt/labrepo; mkdir -p b/DEBIAN; printf 'Package: {n}\\nVersion: 3.0\\nArchitecture: all\\nMaintainer: Lab <lab@invalid>\\nDescription: lab\\n' > b/DEBIAN/control
dpkg-deb --root-owner-group -b b {n}_3.0.deb >/dev/null; rm -r b; printf '%s\\nFilename: ./{n}_3.0.deb\\nSize: %s\\nSHA256: %s\\n\\n' "$(dpkg-deb -f {n}_3.0.deb)" "$(stat -c %s {n}_3.0.deb)" "$(sha256sum {n}_3.0.deb | cut -d' ' -f1)" > next''')
        # With the time and, for "instead", the size of before: APT must not take its cache of the old index for current.
        return 'cd /opt/labrepo; t=$(stat -c %Y Packages)\n' + ('' if keep else f"awk -v RS= -v ORS='\\n\\n' '!/^Package: {n}\\n/' Packages > left; cat left > Packages; rm {n}_2.0.deb\n") + 'cat next >> Packages; touch -d @$t Packages'


class Rpm:
    audit_finds_half_installed = False
    def __init__(self, L): self.L = L
    def installs(self, excluded): return {n: v for n, v in self.updates().items() if n != excluded}
    def installed(self): return several(x.split('\t') for x in self.L.sh("rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n' | grep -v ^gpg-pubkey").splitlines())
    def packages(self): return dict(x.split('\t') for x in self.L.sh("rpm -qa --qf '%{NAME}.%{ARCH}\\t%{VERSION}-%{RELEASE}\\n' | grep -v ^gpg-pubkey").splitlines())
    def version(self, p): return self.L.sh("rpm -q --qf '%{VERSION}-%{RELEASE}\\n' " + shlex.quote(p) + ' | sort -V | tail -1')
    def repair_slow(self): self.L.sh('rpm -e --noscripts --allmatches lab-slow; rpm --verifydb')
    def build(self, seconds):
        self.L.sh(f'''set -e; rm -rf /opt/labrepo /root/rpmbuild; mkdir -p /opt/labrepo; cd /root
printf '%s' {shlex.quote(slow_script(seconds))} > slow
mk() {{ printf 'Name: lab-slow\\nVersion: %s\\nRelease: 1\\nSummary: lab\\nLicense: MIT\\nBuildArch: noarch\\n%%description\\nlab\\n%%files\\n' $1 > lab.spec; [ -z "$2" ] || {{ printf '%%%%post\\n' >> lab.spec; tail -n +2 slow >> lab.spec; }}
 rpmbuild -bb --define '_rpmdir /opt/labrepo' lab.spec >/dev/null 2>&1; }}
mk 1.0 ''; rpm -q lab-slow >/dev/null 2>&1 || rpm -i /opt/labrepo/noarch/lab-slow-1.0-1.noarch.rpm; rm -rf /opt/labrepo/noarch; mk 2.0 slow; createrepo_c -q /opt/labrepo''')
    def more(self, names):
        self.L.sh('''set -e; cd /root; for n in %s; do for v in 1.0 2.0; do printf 'Name: %%s\\nVersion: %%s\\nRelease: 1\\nSummary: lab\\nLicense: MIT\\nBuildArch: noarch\\n%%%%description\\nlab\\n%%%%files\\n' $n $v > more.spec
rpmbuild -bb --define '_rpmdir /opt/labrepo' more.spec >/dev/null 2>&1; done; rpm -i /opt/labrepo/noarch/$n-1.0-1.noarch.rpm; rm /opt/labrepo/noarch/$n-1.0-1.noarch.rpm; done; createrepo_c -q /opt/labrepo''' % ' '.join(names))
    query = '/usr/bin/rpm'
    def newer(self, n, keep):
        self.L.sh(f'''set -e; cd /root; printf 'Name: {n}\\nVersion: 3.0\\nRelease: 1\\nSummary: lab\\nLicense: MIT\\nBuildArch: noarch\\n%%description\\nlab\\n%%files\\n' > more.spec; rpmbuild -bb --define '_rpmdir /opt/labnext' more.spec >/dev/null 2>&1''')
        return f'mv /opt/labnext/noarch/{n}-3.0-1.noarch.rpm /opt/labrepo/noarch/\n' + ('' if keep else f'rm /opt/labrepo/noarch/{n}-2.0-1.noarch.rpm\n') + 'createrepo_c -q /opt/labrepo'


class Dnf(Rpm):
    selected = ('tzdata', 'bash', 'gzip', 'tar', 'openssl-libs', 'curl', 'glibc-common')
    kernels = r'kernel-core'
    def resolve(self, p):
        out = self.L.sh('LC_ALL=C COLUMNS=250 dnf --assumeno upgrade ' + shlex.quote(p), ok=False).stdout.split('Transaction Summary')[0]
        return {n: v.split(':')[-1] for n, v in re.findall(r'^ (\S+) +(?:x86_64|aarch64|noarch|i686) +(\S+) +\S+ +[\d.]+ \S+$', out, re.M)}
    def updates(self):
        r = self.L.sh('dnf -q check-update --refresh', ok=False)
        if r.returncode not in (0, 100): raise SystemExit('dnf check-update failed: ' + r.stderr[-500:])
        rows = re.findall(r'^(\S+)\.(?:x86_64|noarch|aarch64|i686)\s+(\S+)\s+\S+$', r.stdout.split('\nObsoleting')[0], re.M)
        return {n: v.split(':')[-1] for n, v in rows}
    def audit(self): return '' if self.L.sh('dnf -q check', ok=False).returncode == 0 else 'dnf check reports problems'
    def kernel_files(self, k): return [f'/boot/vmlinuz-{k}', f'/boot/initramfs-{k}.img']
    other = 'dnf -y upgrade lab-slow'
    def slow(self, seconds): self.build(seconds); self.L.sh("printf '[lab]\\nname=lab\\nbaseurl=file:///opt/labrepo\\ngpgcheck=0\\nenabled=1\\nmetadata_expire=1\\n' > /etc/yum.repos.d/lab.repo")


class Zypper(Rpm):
    selected = ('timezone', 'bash', 'gzip', 'tar', 'libopenssl3', 'curl')
    kernels = r'kernel-default'
    def resolve(self, p):
        out = self.L.sh('zypper --non-interactive --no-refresh --xmlout update --dry-run ' + shlex.quote(p)); rows = re.findall(r'<solvable [^>]*>', out)
        field = lambda row, name: re.search(rf' {name}="(?:\d+:)?([^"]*)"', row)[1]
        return {field(r, 'name'): field(r, 'edition') for r in rows if 'type="package"' in r}
    def updates(self):
        out = self.L.sh('zypper --non-interactive refresh >/dev/null; zypper --non-interactive --no-refresh --xmlout list-updates')
        return dict(re.findall(r'<update [^>]*?name="([^"]+)"[^>]*?edition="(?:\d+:)?([^"]+)"', out))
    def audit(self): return '' if self.L.sh('zypper --non-interactive --no-refresh verify --dry-run', ok=False).returncode == 0 else 'zypper verify reports problems'
    def kernel_files(self, k): return [f'/boot/vmlinuz-{k}', f'/boot/initrd-{k}']
    other = 'zypper --non-interactive update lab-slow'
    def slow(self, seconds): self.build(seconds); self.L.sh('zypper --non-interactive removerepo lab >/dev/null 2>&1; zypper --non-interactive addrepo -G -f dir:/opt/labrepo lab')


class Apk:
    selected = ('tzdata', 'busybox', 'openssl', 'curl', 'musl-utils', 'ca-certificates-bundle')
    kernels = r'linux-(virt|lts)'
    audit_finds_half_installed = False
    def __init__(self, L): self.L = L
    def updates(self):
        out = self.L.sh('apk update -q; apk version -v -l "<"'); have = self.packages(); result = {}
        for row in out.splitlines():
            m = re.match(r'(\S+)\s+<\s+(\S+)', row)
            if m: result[next(n for n, v in have.items() if f'{n}-{v}' == m[1])] = m[2]
        return result
    def installs(self, excluded): return {n: v for n, v in self.updates().items() if n != excluded}
    def resolve(self, p): return {n: new or old for n, old, new in re.findall(r'^\(\d+/\d+\) (?:Upgrading|Installing) (\S+) \((\S+)(?: -> (\S+))?\)', self.L.sh('apk upgrade --simulate -- ' + shlex.quote(p)), re.M)}
    def installed(self): return several(self.packages().items())
    def packages(self): return dict(re.fullmatch(r'(.+)-([^-]+-r\d+)', x).groups() for x in self.L.sh('apk info -v 2>/dev/null').splitlines() if re.fullmatch(r'(.+)-([^-]+-r\d+)', x))
    def version(self, p): return self.packages()[p]
    def audit(self): return '' if self.L.sh('apk fix --simulate', ok=False).returncode == 0 else 'apk fix reports problems'
    def kernel_files(self, k): f = k.rsplit('-', 1)[1]; return [f'/boot/vmlinuz-{f}', f'/boot/initramfs-{f}']
    def repair_slow(self): self.L.sh('apk del lab-slow')
    def slow(self, seconds):
        self.L.sh(f'''set -e; adduser -D labbuild 2>/dev/null || true; addgroup labbuild abuild; H=/home/labbuild; rm -rf $H/lab /opt/labrepo; mkdir -p $H/lab/lab-slow; cd $H/lab/lab-slow
printf '%s' {shlex.quote(slow_script(seconds))} > lab-slow.post-upgrade; chmod 755 lab-slow.post-upgrade
mk() {{ printf 'pkgname=lab-slow\\npkgver=%s\\npkgrel=0\\npkgdesc=lab\\nurl=https://lab.invalid\\narch=noarch\\nlicense=MIT\\noptions="!check"\\n%s\\npackage() {{ mkdir -p "$pkgdir"/usr/share/lab; echo %s > "$pkgdir"/usr/share/lab/v; }}\\n' $1 "$2" $1 > APKBUILD; chown -R labbuild $H; su labbuild -c 'abuild -d -P $HOME/packages' >/dev/null 2>&1; }}
[ -d $H/.abuild ] || su labbuild -c 'abuild-keygen -a -n' >/dev/null 2>&1; cp $H/.abuild/*.pub /etc/apk/keys/
mk 1.0 ''; ls -d $H/packages/lab | grep -q . ; grep -q $H/packages/lab /etc/apk/repositories || echo $H/packages/lab >> /etc/apk/repositories; apk add -q lab-slow; mk 2.0 'install="lab-slow.post-upgrade"' ''')
    other = 'apk upgrade -- lab-slow'
    def more(self, names):
        self.L.sh('''set -e; H=/home/labbuild; for n in %s; do mkdir -p $H/lab/$n; cd $H/lab/$n
mk() { printf 'pkgname=%%s\\npkgver=%%s\\npkgrel=0\\npkgdesc=lab\\nurl=https://lab.invalid\\narch=noarch\\nlicense=MIT\\noptions="!check"\\npackage() { mkdir -p "$pkgdir"/usr/share/lab; echo %%s > "$pkgdir"/usr/share/lab/%%s; }\\n' $n $1 $1 $n > APKBUILD; chown -R labbuild $H; su labbuild -c 'abuild -d -P $HOME/packages' >/dev/null 2>&1; }
mk 1.0; apk update -q; apk add -q $n; mk 2.0; done; apk update -q''' % ' '.join(names))


MANAGERS = {'apt-get': Apt, 'dnf': Dnf, 'zypper': Zypper, 'apk': Apk}


def slow_script(seconds):
    """Maintainer script with a known duration. Every start is counted, so a rerun is visible."""
    return f'#!/bin/sh\necho $$ > {SLOW_START}\necho start >> {SLOW_RUNS}\nsleep {int(seconds)}\ndate +%s > {SLOW_DONE}\n'


class Linux(Lab):
    TRAP = "open('/root/trap', 'w').close()\n"

    def __init__(self, *a):
        super().__init__(*a); self._pm = None

    @property
    def pm(self):
        if not self._pm: self._pm = MANAGERS[self.sh('for m in apt-get dnf zypper apk; do command -v $m >/dev/null && { echo $m; break; }; done')](self)
        return self._pm

    @property
    def openrc(self): return isinstance(self.pm, Apk)

    def service(self, op):
        """stop | kill | start (does not wait) | disable | active (timer or service)"""
        name = 'patchplan-home-agent-go'
        if self.openrc:
            return {'stop': f'rc-service {name} stop', 'kill': "pkill -KILL -f '[p]atchplan-agent --loop'", 'start': f'rc-service {name} start',
                    'disable': f'rc-service {name} stop; rc-update del {name}', 'active': f'rc-service {name} status >/dev/null && echo active'}[op]
        return {'stop': f'systemctl stop {name}.service', 'kill': f'kill -KILL $(systemctl show -p MainPID --value {name}.service)', 'start': f'systemctl start --no-block {name}.service',
                'disable': f'systemctl disable --now {name}.timer', 'active': f'systemctl is-active {name}.timer'}[op]

    def cycle(self):
        if self.openrc: return self.sh(f'rc-service patchplan-home-agent-go stop >/dev/null 2>&1; {BIN}/patchplan-agent >> /var/log/patchplan-home-agent-go.log 2>&1', ok=False, timeout=1500)
        return self.sh('systemctl start patchplan-home-agent-go.service', ok=False, timeout=1500)

    def log(self): return self.sh('tail -n 20 /var/log/patchplan-home-agent-go.log' if self.openrc else 'journalctl -u patchplan-home-agent-go -n 20 --no-pager')
    def scan(self): return self.inventory('linux', rescan=True)
    def scan_rows(self): return next(x for x in self.api('GET', '/api/schedule/inventory?host=' + self.host)['snapshots'] if x['channel'] == 'linux')['updates']
    def exists(self, path): return self.sh(f'test -e {path}', ok=False).returncode == 0
    def hold(self): return self.sh(f'{MAINT} hold-status', ok=False).stdout
    def maint(self, *words, ok=True, **k): return self.sh(MAINT + ' ' + ' '.join(shlex.quote(w) for w in words), ok=ok, **k)
    def uninstall(self):
        """Local removal of an idle agent. A cycle that happens to run is refused by design, and so is a job
        whose executor was started less than 90 seconds ago; wait for them."""
        for _ in range(60):
            r = self.maint('--confirm', 'REMOVE', 'uninstall', ok=False)
            if r.returncode == 0: return r.stdout
            if not re.search('is busy|executor starting', r.stdout + r.stderr): break
            time.sleep(10)
        raise SystemExit('Removal failed: ' + (r.stdout + r.stderr)[-600:])

    def forget(self): (self.state / 'profile').unlink(missing_ok=True)

    def install(self, profile):
        if self.reuse and (self.state / 'host').exists() and (self.state / 'profile').exists():
            self.host = (self.state / 'host').read_text()
            if (self.state / 'profile').read_text() == profile and self.sh(f'test -x /usr/local/sbin/{MAINT} && test ! -e {AG}/hold.json && test ! -e {AG}/pending.json', ok=False).returncode == 0:
                self.marker(); self.upstream('real'); print('reuse existing idle', profile, 'installation'); return
        self.forget(); self.upstream('real'); self.vm('reset'); self.wait_up(); self.marker()
        code = self.new_host('linux', 'Linux'); self.enroll(profile, code); (self.state / 'profile').write_text(profile)

    def enroll(self, profile, code, retained=None):
        """retained: RECOVER (previous rights) or CLEAN (new rights) on a host that kept Home history."""
        self.tested_server()
        cmd = self.api('GET', '/api/security')['installCommands']['linux'].replace('sudo ', '', 1)
        sums = (Path(self.c['packages']) / 'INSTALL-SHA256SUMS').read_text()
        need(any(line.split()[0] in cmd for line in sums.splitlines() if '-linux-install.py' in line), 'the command shown by the server carries the launcher hash of the approved release sheet')
        choice = {'inventory': '1', 'managed': '2', 'full': '3'}[profile]
        ans = ([(r'Type RECOVER or CLEAN[^:]*: ', retained)] if retained else []) + [(r'Select \[1\]: ', choice)] + ([(r'confirm local rights: ', profile)] if profile != 'inventory' else []) + \
              [(r'Type the key ID to trust it: ', self.c['key_id']), (r'enrollment code: ', code)]
        rc, out = self.tty(cmd, ans)
        need(rc == 0 and 'Home setup completed' in out, f'launcher installed profile {profile} after key ID and code were typed locally')
        need(out.index('Verified Patchplan Home release') < out.index('Local Go runtime installed'), 'release signature verified before package code ran')
        arch = {'x86_64': 'linux-amd64', 'aarch64': 'linux-arm64'}[self.sh('uname -m')]; agent = 'patchplan-agent-' + arch
        want = self.packaged(arch, 'manifest.json', agent, 'patchplan-guard')
        have = self.sh(f'sha256sum {CONF}/manifest.json {BIN}/patchplan-agent /usr/local/libexec/patchplan-home-guard').split()[::2]
        need(have == [want['manifest.json'], want[agent], want['patchplan-guard']], 'installed manifest, agent and Guard are byte for byte those of the package under test')

    def start_slow_job(self, seconds):
        self.sh(f'rm -f {SLOW_START} {SLOW_DONE} {SLOW_RUNS}'); self.pm.slow(seconds); self.scan()
        self.plan('linux', ['lab-slow']); self.sh(self.service('start'))
        for _ in range(int(120 * self.slow)):
            if self.sh('test -s ' + SLOW_START, ok=False).returncode == 0: break
            time.sleep(2)
        else: raise SystemExit('Slow maintainer script never started: ' + self.log())
        need(True, 'package transaction is running in the guest')

    def slow_running(self): return self.sh(f'kill -0 $(cat {SLOW_START})', ok=False).returncode == 0
    def slow_done(self): return self.sh('test -s ' + SLOW_DONE, ok=False).returncode == 0
    def wait_slow(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if self.slow_done(): return
            time.sleep(3)
        raise SystemExit('The package transaction did not finish')

    def offer(self, **k):
        """A hostile or lab server offers one job and accepts everything the agent says."""
        job = dict({'id': '@UUID@', 'reservation': '@RES@', 'action': 'linux', 'packages': [], 'excluded': [], 'deadline': '@DEADLINE@'}, **k)
        self.upstream('stub', poll={'json': {'inventoryDue': False, 'job': job}}, claim={'json': {'accepted': True}}, report={'json': {'ok': True}})

    def denied(self, what, code, **k):
        self.offer(**k); self.meet(); r = [x['body'] for x in self.stub_log() if x['kind'] == 'report']
        need(r and r[-1]['state'] == 'action' and r[-1].get('code') == code, f'{what}: refused locally with {code} ({r and r[-1].get("code")})')


    def orders(self, plans):
        """The result row of each order, as the administrator sees it."""
        runs = {r['plan_id']: r['id'] for r in self.api('GET', '/api/schedule?host=' + self.host)['runs']}
        return [self.api('GET', f'/api/schedule/result?id={runs[p]}&host={self.host}')['rows'][0] for p in plans]


# ---------------------------------------------------------------------------------------------- cases
def install_clean(L):
    L.install('inventory'); L.cycle(); a = L.agent()
    need(a and a['agent_version'] == AGENT and a['channel'] == 'linux', f'agent {AGENT} reports to the server on the linux channel')
    need(GUARD_VERSION in L.sh('/usr/local/libexec/patchplan-home-guard version'), f'Guard {GUARD_VERSION} installed')
    need(L.c['key_id'] in L.maint('status') and [x.split()[0] for x in L.maint('trust', 'show').splitlines() if re.match(r'[0-9a-f]{16} ', x)] == [L.c['key_id']], 'local trust store holds exactly the approved key')
    need(L.sh(f'stat -c %a:%U {AG} {CONF}/runner.json') == '700:root\n600:root', 'state and credentials are private to root')


def inventory(L):
    L.install('inventory'); s = L.scan(); local = L.pm.updates(); shown = {u['id'] for u in s['updates']}
    need(set(local) == shown and local, f'server shows exactly the {len(local)} updates that the package manager lists')
    name, version, arch = L.sh(L.FACTS).split('|'); shown = s['system']
    need((shown['distro'], shown['version'], shown['arch']) == (name, version, arch), f'server shows the system that the machine reports: {name} {version} {arch}')
    L.api('POST', '/api/schedule/vulnerabilities', dict(host=L.host, action='scan')); report = L.vulnerabilities(s['received'])
    bad = vulnerability_problems(report, s['received'], f'{name} {version} {arch}', L.pm.installed(), set(local), covered=name != 'fedora')
    if L.c.get('trivy'): need(not bad, f"the vulnerability result describes this machine: {report and report.get('total')} findings in {report and report.get('packages')} packages. {'; '.join(bad)}")
    else:
        # Without a database only the evidence can be checked: system and packages, not the findings.
        need(report and not [b for b in bad if not b.startswith('status ')], 'the assessed system and packages are those of the machine: ' + '; '.join(bad)); L.gap('vulnerability findings (the lab server has no vulnerability database)')


def local_policy(L):
    # The local boundary must refuse what a server offers, whatever the server claims.
    L.install('inventory'); before = L.sh(f'sha256sum {CONF}/runner.json')
    for what, k in (('bulk', {}), ('selected', {'packages': ['tzdata']}), ('restart', {'action': 'reboot'})): L.denied('Inventory only, ' + what, 'LOCAL_POLICY_DENIED', **k)
    need(L.sh(f'sha256sum {CONF}/runner.json') == before and not L.exists(GP), 'local policy unchanged and no Guard policy was created')
    L.upstream('real'); L.uninstall(); L.enroll('managed', L.api('POST', '/api/schedule/runner', dict(host=L.host, channel='linux'))['token'], 'CLEAN')
    pol = L.sh(f'sha256sum {GP}/linux.json'); need(json.loads(L.sh(f'cat {GP}/linux.json'))['allowPatchAll'] is False, 'changed locally to Managed: no bulk or restart right')
    boot = L.boot(); L.denied('Managed, bulk', 'BULK_PATCH_NOT_ALLOWED'); L.denied('Managed, restart', 'REBOOT_NOT_ALLOWED', action='reboot')
    L.denied('Managed, expired start time', 'START_WINDOW_EXPIRED', packages=['tzdata'], deadline=1)
    need(L.sh(f'sha256sum {GP}/linux.json') == pol, 'Guard policy unchanged after hostile offers')
    # The offer itself is refused by the agent; ask the Guard directly as well: it must not rely on the agent.
    now = int(L.sh('date +%s')) * 1000
    def admit(**k): return L.sh('/usr/local/libexec/patchplan-home-guard linux admit', ok=False, stdin=json.dumps(dict({'profile': 'managed', 'id': __import__('uuid').uuid4().__str__(), 'action': 'linux', 'deadline': now + 600000, 'packages': ['tzdata'], 'excluded': []}, **k))).returncode
    need([admit(deadline=1), admit(packages=[]), admit(action='reboot', packages=[]), admit(profile='restricted')] == [13, 15, 16, 19], 'the Guard itself refuses expiry, bulk, restart and another profile (13, 15, 16, 19)')
    # The window has no remote or menu setting: only local root can put it into the policy.
    hour = int(L.sh('date -u +%H')); start = (hour + 6) % 23 * 60
    L.sh(f"""python3 -I - <<'P'
import json
p='{GP}/linux.json'; d=json.load(open(p)); d.update(startUTC={start},endUTC={start + 30}); open(p,'w').write(json.dumps(d))
P""")
    need(admit() == 12, 'outside the local maintenance window: refused (12)')
    time.sleep(75); need(L.boot() == boot, 'no restart happened')
    L.upstream('real'); L.uninstall(); L.enroll('full', L.api('POST', '/api/schedule/runner', dict(host=L.host, channel='linux'))['token'], 'CLEAN')
    p = json.loads(L.sh(f'cat {GP}/linux.json')); need(p['allowPatchAll'] and p['allowReboot'], 'Full exists only after local confirmation'); L.forget()


def patch_selected(L):
    L.install('managed'); s = L.scan(); listed = L.pm.updates(); pick = next(p for p in L.pm.selected if p in listed and p in {u['id'] for u in s['updates']})
    # What the package manager itself resolves for this one package: it and its strict dependencies.
    want = L.pm.resolve(pick); need(want.get(pick) == listed[pick], f'the package manager resolves {pick} to {len(want)} package(s): {want}')
    before = L.pm.packages(); L.plan('linux', [pick]); j = L.wait_result('installed', 'verified', 'failed', 'action', 'unknown'); after = L.pm.packages()
    need(j['state'] in ('installed', 'verified'), f"server records {j['state']} {j['report'].get('code')}"); need(L.pm.version(pick) == listed[pick], f'{pick} has the offered version {listed[pick]}')
    name = lambda n: re.sub(r'(\.(x86_64|aarch64|noarch|i686)|:\w+)$', '', n)
    changed = {name(n): v for n, v in after.items() if before.get(n) != v}; need(changed == want, f'exactly the resolved packages and versions changed: {changed}')
    need(not set(before) - set(after), 'no package removed'); need(L.pm.audit() == '', 'package database is consistent')


def patch_bulk(L):
    L.install('full'); s = L.scan(); listed = L.pm.updates(); ex = next(p for p in L.pm.selected if p in listed)
    old, before, wanted = L.pm.version(ex), L.pm.packages(), L.pm.installs(ex); L.exclude('linux', ex)
    need(len(wanted) >= 2 and ex not in wanted, f'{len(wanted)} updates are due besides the excluded {ex}')
    L.plan('linux'); j = L.wait_result('installed', 'verified', 'failed', 'action', 'unknown', tries=400)
    need(j['state'] in ('installed', 'verified'), f"bulk update recorded as {j['state']} {j['report'].get('code')}"); need(L.pm.version(ex) == old, f'excluded {ex} was not updated')
    wrong = {n: (L.pm.version(n), v) for n, v in wanted.items() if L.pm.version(n) != v}
    need(not wrong, f'every other due update has the offered version: {wrong}')
    need(not set(before) - set(L.pm.packages()), 'no package removed'); need(L.pm.audit() == '', 'package database is consistent')


def reboot(L):
    L.install('full'); L.scan(); b = L.boot(); count = lambda: int(L.sh('wc -l < /var/log/pph-lab-boots')); n = count(); jobs = f"find {GP}/linux -name 'u-*' | wc -l"; used = int(L.sh(jobs))
    L.plan('reboot'); L.cycle(); need(L.result()['state'] == 'running', 'the job stays open while the restart is only requested')
    r = L.maint('--confirm', 'REMOVE', 'uninstall', ok=False); need('requested restart may still happen' in r.stdout + r.stderr, 'local maintenance is refused while the restart may still happen')
    new = L.wait_up(b); booted = (time.time() - float(L.sh('cut -d" " -f1 /proc/uptime'))) * 1000
    j = L.wait_result('verified', 'unknown', 'failed', 'action'); need(j['state'] == 'verified' and j['finished'] > booted, 'server verified the restart after the new boot')
    for _ in range(20):
        s = L.inventory('linux')
        if s['received'] > booted: break
    need(s['received'] > booted and s['updateState'] == 'ok' and not s.get('truncated') and {u['id'] for u in s['updates']} == set(L.pm.updates()), 'complete inventory received after the restart')
    time.sleep(100); L.cycle(); L.cycle(); need(L.boot() == new and count() == n + 1, 'the machine booted exactly once'); need(int(L.sh(jobs)) == used + 1, 'one Guard authorization used')
    need(not L.exists(f'{AG}/pending.json') and 'No local mutation hold' in L.hold(), 'journal closed, no hold')


def long_running(L):
    secs = int(L.c.get('long_seconds', 5400)); L.install('managed'); L.start_slow_job(secs); t = time.time(); seen = 0
    while time.time() - t < secs * .8:
        time.sleep(min(60, secs / 10)); L.cycle()  # one agent cycle watches a running job for up to ten minutes
        if time.time() - t > secs - 30: break
        need(L.result()['state'] == 'running' and L.slow_running(), 'job still running, nothing interrupted'); seen += 1
    need(seen, 'the agent came and went while the transaction ran')
    j = L.wait_result('installed', 'verified', 'unknown', 'failed', tries=2000); need(j['state'] in ('installed', 'verified'), 'actual result reported after the long transaction')
    need(L.slow_done() and L.sh('wc -l < ' + SLOW_RUNS) == '1', 'maintainer script ran once, to its end')
    if secs < 5400: L.gap(f'duration {secs} s; the criterion is at least 90 minutes')


def busy_queue(L):
    """3.4.1: orders in a row while another program really uses the package manager. The jobs wait, in order; none is lost or run twice.
    A job for a named package is not tried again with DNF and APK, so there jobs for everything wait."""
    bound = isinstance(L.pm, (Apt, Zypper)); names = [f'lab-q{i}' for i in range(1, 6)]; short = lambda d: {k.split('.')[0]: v.split('-')[0] for k, v in d.items() if k.startswith('lab-')}
    L.install('managed' if bound else 'full'); L.pm.slow(150); L.pm.more(names); L.scan(); before = L.pm.packages(); offers = L.pm.updates(); need({'lab-slow', *names} <= set(offers), 'six packages of the lab are due')
    admitted = lambda: int(L.sh("find /var/lib /etc -path '*guard*' -name 'u-*' | wc -l")); start = admitted(); L.sh(f'rm -f {SLOW_START} {SLOW_DONE} {SLOW_RUNS}')
    L.sh(f"nohup setsid sh -c '{L.pm.other}' > /root/other.log 2>&1 < /dev/null &" if L.openrc else f"systemd-run --quiet --collect --unit=external-packages sh -c '{L.pm.other}'")
    for _ in range(120):
        if L.sh(f'test -s {SLOW_START}', ok=False).returncode == 0: break
        time.sleep(1)
    need(L.slow_running(), 'another package operation runs on the host: ' + L.pm.other); shown = {u['name'].split('.')[0].split(' ')[0]: u for u in L.scan_rows()}
    def order(n):
        p = shown[n]['id'] or shown[n]['name']; return L.choose('linux', p, 'latest') if isinstance(L.pm, Apk) else L.choose('linux', p)
    if bound: plans = [order(n) for n in names]
    else:
        named = order(names[0]); L.cycle(); r = L.orders([named])[0]; report = r.get('report') or {}
        need(r['state'] == 'action' and r['attempts']['count'] == 1 and admitted() == start and L.pm.version(names[0]).startswith('1.0'), f'a named package is not tried again, nothing was started: {report}')
        time.sleep(66); plans = [L.plan('linux') for _ in range(2)]
    L.cycle(); first, *rest = L.orders(plans)
    need(first['state'] == 'waiting' and first['attempts']['count'] == 1 and first['attempts']['history'][0]['outcome'] == 'busy' and first['wait']['reason'] == 'busy', 'the first job waits after one attempt that started nothing')
    need(all(r['state'] == 'waiting' and r['wait']['reason'] == 'queue' and 'attempts' not in r for r in rest) and [r['wait']['position'] for r in rest] == list(range(2, len(plans) + 1)), f'the other {len(rest)} keep their places')
    need(L.slow_running() and all(short(L.pm.packages())[n] == '1.0' for n in names), 'the other operation still runs, and no ordered package changed')
    need(admitted() == start and not L.exists(f'{AG}/hold.json') and not L.exists(f'{AG}/pending.json'), 'no authorization was used up, no hold and no journal are left')
    end = time.time() + 1500
    while time.time() < end and any(r['state'] in ('waiting', 'running') for r in L.orders(plans)):
        L.cycle(); time.sleep(5)
        if sum(r['state'] == 'running' for r in L.orders(plans)) > 1: raise SystemExit('two jobs at a time')
    done = L.orders(plans); want = ['installed'] * 5 if bound else ['installed', 'noop']; need([r['state'] for r in done] == want, 'all orders were carried out: ' + ' '.join(r['state'] for r in done))
    need(L.slow_done() and L.sh(f'grep -c start {SLOW_RUNS}') == '1', 'the other operation was neither stopped nor repeated')
    for i, r in enumerate(done): print('     ', i + 1, '; '.join(f"attempt {x['n']} {time.strftime('%H:%M:%S', time.localtime(x['claimed'] / 1000))} {x['outcome']}" for x in r['attempts']['history']))
    claims = [r['attempts']['history'][-1]['claimed'] for r in done]
    need(claims == sorted(claims) and min(b - a for a, b in zip(claims, claims[1:])) >= 60000, 'in the order of the orders, never two admissions in one minute')
    h = done[0]['attempts']['history']; need(len(h) >= 2 and [x['outcome'] for x in h] == ['busy'] * (len(h) - 1) + ['installed'] and all(len(r['attempts']['history']) == 1 for r in done[1:]), f'the history shows {len(h) - 1} attempts that waited and the one that installed')
    after = L.pm.packages(); need(short(after) == {**dict.fromkeys(names, '2.0'), 'lab-slow': '2.0'}, 'the ordered packages have the ordered version')
    if bound: need({k for k in {*before, *after} if before.get(k) != after.get(k)} == {k for k in after if k.startswith('lab-')}, 'and nothing else changed')
    if isinstance(L.pm, Apt): need(all(L.sh(f"grep -c ' upgrade {n}:all 1.0 2.0' /var/log/dpkg.log") == '1' for n in names), 'dpkg upgraded each of them once')
    need(admitted() - start == len(plans), f'Guard admitted {len(plans)} jobs with {len(plans)} IDs'); need(L.pm.audit() == '', 'package database is consistent')


def exact_version(L):
    """3.4.1: a job for one version installs that version or nothing, also when a newer one is published after the agent has compared the
    offers and before the package manager starts. APK takes no version, so there such a job starts nothing."""
    names = ['lab-q1', 'lab-q2']; L.install('managed'); L.pm.slow(1); L.pm.more(names); L.scan(); before = L.pm.packages()
    shown = {u['name'].split('.')[0].split(' ')[0]: u['id'] or u['name'] for u in L.scan_rows()}; versions = lambda: [L.pm.version(n).split('-')[0] for n in names]
    final = ('installed', 'verified', 'failed', 'action', 'unknown', 'noop')
    if isinstance(L.pm, Apk):
        row = next(h for h in L.api('GET', '/api/schedule/patches/hosts?channel=linux&package=' + shown[names[0]])['hosts'] if h['host'] == L.host)
        need(not row['selectable'] and 'Alpine' in row['reason'] and row['latestId'], 'Patches offers no order for one version, only for the latest one')
        L.plan('linux', [shown[names[0]]]); j = L.wait_result(*final); need(j['state'] == 'action' and j['report']['code'] == 'CANDIDATE_UNCLEAR' and L.pm.packages() == before, 'a named package of a schedule is refused, nothing changed'); return
    # The agent reads the package database as root after the comparison and before the start: at that moment the repository changes.
    q = L.pm.query; L.sh(f'mv {q} {q}.lab; cat > {q}; chmod 755 {q}', stdin=f'''#!/bin/sh
if [ "$(id -u)" = 0 ] && [ -f /opt/labpublish ]; then mv /opt/labpublish /opt/labpublished; sh -e /opt/labpublished >/dev/null 2>&1 || touch /opt/labbroken; fi
exec {q}.lab "$@"
''')
    try:
        for n, keep, start in ((names[0], True, lambda p: L.plan('linux', [p])), (names[1], False, lambda p: L.choose('linux', p))):
            script = L.pm.newer(n, keep); L.sh('rm -f /opt/labpublished'); time.sleep(66 - time.time() % 1)
            L.sh('cat > /opt/labpublish', stdin=script + '\n'); start(shown[n])  # in this order: the timer of the host can take the job at once
            j = L.wait_result(*final); need(L.exists('/opt/labpublished') and not L.exists('/opt/labbroken'), f'{n} 3.0 was published between the comparison and the start')
            need((j.get('report') or {}).get('code') not in ('CANDIDATE_CHANGED', 'CANDIDATE_UNCLEAR'), 'the agent had found the ordered version')
            if keep: need(j['state'] == 'installed' and versions() == ['2.0', '1.0'], 'exactly the ordered version is installed, not the newer one')
            else: need(j['state'] in ('failed', 'action') and versions() == ['2.0', '1.0'], f"the ordered version is gone: nothing is installed ({j['state']})")
        after = L.pm.packages(); need({k.split('.')[0] for k in {*before, *after} if before.get(k) != after.get(k)} == {names[0]}, 'no other package changed'); need(L.pm.audit() == '', 'package database is consistent')
    finally: L.sh(f'mv {q}.lab {q}')


def latest_version(L):
    """3.4.1: a job for the latest allowed version installs what the host offers when it starts, for the selected package only.
    A package that is current is proven so, and one from another source is not installed."""
    names = ['lab-q1', 'lab-q2']; L.install('managed'); L.pm.slow(1); L.pm.more(names); L.scan(); before = L.pm.packages()
    shown = {u['name'].split('.')[0].split(' ')[0]: u['id'] or u['name'] for u in L.scan_rows()}; first = shown[names[0]]
    final = ('installed', 'verified', 'failed', 'action', 'unknown', 'noop'); world = lambda: L.sh('cat /etc/apk/world 2>/dev/null; true'); wanted = world()
    L.sh('sh -e', stdin=L.pm.newer(names[0], True) + '\n'); L.choose('linux', first, 'latest')  # ordered while 2.0 is shown; the host offers 3.0
    j = L.wait_result(*final); after = L.pm.packages(); need(j['state'] == 'installed' and L.pm.version(names[0]).startswith('3.0'), 'the newest version is installed, not the one that the page showed')
    need({k.split('.')[0] for k in {*before, *after} if before.get(k) != after.get(k)} == {names[0]}, 'nothing else changed')
    done = j['report']['outcomes'][0]; need(done['id'] == first and done['state'] == 'updated' and done['to'].startswith('3.0'), f'the result names the version that was really installed: {done}')
    L.scan(); time.sleep(66); L.plan('linux', [first], intent='latest'); j = L.wait_result(*final)
    need(j['state'] == 'noop' and j['report']['outcomes'][0]['state'] == 'current' and L.pm.packages() == after, 'the package manager itself says that it is current')
    need(L.pm.version(names[1]).startswith('1.0') and world() == wanted and L.pm.audit() == '', 'the other package waits, local lists are unchanged, the database is consistent')


def _interrupted(L, op, what):
    L.install('managed'); L.start_slow_job(60 * max(1, L.slow)); L.sh(L.service(op)); print(what)
    need(L.slow_running(), 'package transaction survived'); L.wait_slow(600 * L.slow); time.sleep(5)
    j = L.wait_result('installed', 'verified', 'unknown'); print('server state:', j['state'], '| hold:', L.hold().strip())
    need(L.sh('wc -l < ' + SLOW_RUNS) == '1', 'transaction ran exactly once')
    recorded = 'OUTCOME_UNKNOWN' not in L.hold()
    # A verifiable result of the separate executor is reported; without one: unknown and a hold.
    need((j['state'] in ('installed', 'verified')) if recorded else j['state'] == 'unknown', 'recorded result reported' if recorded else 'OUTCOME_UNKNOWN with a local hold')
    if recorded: need(L.pm.version('lab-slow').startswith('2.0'), 'the reported result is true: version 2.0 is installed')


def interrupted_job(L): _interrupted(L, 'stop', 'agent service stopped during the transaction')
def agent_crash(L): _interrupted(L, 'kill', 'agent killed with SIGKILL')


def power_loss(L):
    L.install('managed'); L.start_slow_job(3600); L.sh('sync'); b = L.boot(); L.vm('poweroff'); time.sleep(3); L.vm('start'); L.wait_up(b)
    rows = 'dpkg -l lab-slow 2>/dev/null; rpm -qa lab-slow 2>/dev/null; apk info -v 2>/dev/null | grep lab-slow; true'; left = L.sh(rows); need(left, 'package state after the power loss: ' + left.splitlines()[-1])
    j = L.wait_result('unknown', 'installed', 'verified', 'failed', 'action'); need(j['state'] == 'unknown', 'server shows unknown after hard power-off')
    need('OUTCOME_UNKNOWN' in L.hold(), 'persistent local hold OUTCOME_UNKNOWN')
    for _ in range(3): L.cycle()
    need(L.sh('wc -l < ' + SLOW_RUNS) == '1' and L.sh(rows) == left, 'nothing was run again or repaired automatically in three more agent cycles')
    L.offer(packages=['tzdata']); L.meet(); need(not [x for x in L.stub_log() if x['kind'] == 'claim'], 'no new job is claimed'); L.upstream('real')
    def release(code, *more): return L.maint('--confirm', 'RELEASE ' + code, 'release-hold', code, *more, ok=False).returncode
    need(release('JOURNAL_MISSING') != 0 and 'OUTCOME_UNKNOWN' in L.hold(), 'another hold code does not lift it')
    if L.pm.audit_finds_half_installed:
        need(L.pm.audit() != '', 'the half-configured package is visible'); need(release('OUTCOME_UNKNOWN') != 0 and 'OUTCOME_UNKNOWN' in L.hold(), 'hold cannot be released while the package database is inconsistent')
        L.pm.repair_slow(); need(release('OUTCOME_UNKNOWN') == 0, 'released after the local repair')
    else:
        # rpm and apk do not record an interrupted script. The administrator reads the rows above and decides.
        L.pm.repair_slow(); need(release('OUTCOME_UNKNOWN', '--package-state-repaired') == 0, 'released by the local administrator, who confirms the repair')
    need('No local mutation hold' in L.hold() and L.pm.audit() == '', 'hold gone, package database consistent')


def claim_abandoned(L):
    L.install('full'); v = L.pm.packages()
    L.offer(packages=['tzdata']); plan = json.loads((L.root / 'stub.json').read_text()); L.upstream('stub', **dict(plan, claim={'hangup': True}))
    L.meet(); need('"claiming"' in L.sh(f'cat {AG}/pending.json'), 'journal is in phase claiming after the connection was lost')
    L.upstream('stub', poll={'json': {'inventoryDue': False, 'job': None}}, report={'json': {'ok': True}}); L.meet()
    r = [x['body'] for x in L.stub_log() if x['kind'] == 'report']; need(r and r[-1]['code'] == 'CLAIM_ABANDONED' and r[-1]['state'] == 'action', 'reported CLAIM_ABANDONED (action)')
    need(L.pm.packages() == v and not L.exists(f'{AG}/pending.json'), 'nothing installed, journal closed'); L.upstream('real')


def outcome_unknown(L):
    L.install('managed'); L.start_slow_job(3600); L.sh(L.service('stop'))
    for _ in range(3): L.cycle(); need(L.result()['state'] == 'running' and L.exists(f'{AG}/pending.json'), 'running executor is observed, not finalised')
    L.sh("pkill -KILL -f '[p]atchplan-agent --execute'; pkill -KILL -x 'apt-get|dpkg|dnf|dnf5|zypper|rpm|apk'; kill -KILL $(cat " + SLOW_START + "); true")
    L.wait_result('unknown'); need('OUTCOME_UNKNOWN' in L.hold(), 'lost outcome becomes unknown with a persistent hold')
    # A result file that turns up later is kept for the administrator but never lifts the hold.
    L.cycle(); L.cycle(); need('OUTCOME_UNKNOWN' in L.hold() and L.sh('wc -l < ' + SLOW_RUNS) == '1', 'the hold stays and nothing is run again')
    L.offer(packages=['tzdata']); L.meet(); need(not [x for x in L.stub_log() if x['kind'] == 'claim'], 'no new job is claimed while the hold is active'); L.upstream('real')


def offline_repair(L):
    L.install('managed'); L.upstream('down'); L.sh(L.service('disable')); out = L.maint('repair')
    need('completed offline' in out and L.sh(L.service('active')) == 'active', 'repair reactivated the agent with the server unreachable'); L.upstream('real'); L.cycle(); need(L.agent(), 'agent reports again')


def online_uninstall(L):
    L.install('managed'); L.cycle(); L.scan(); v = L.pm.version('tzdata')
    L.sh(L.service('disable'), ok=False); L.plan('linux', ['tzdata'])  # the agent's own timer must not take the job before the removal
    need(L.result()['state'] == 'waiting', 'a job is due and waits when the agent is removed')
    tok = L.sh(f'python3 -c "import json;print(json.load(open(\'{CONF}/runner.json\'))[\'token\'])"')
    need('PPH_UNINSTALLED' in L.uninstall(), 'server acknowledged the removal')
    d = L.api('GET', '/api/schedule/agents'); need(any(u['host'] == L.host for u in d['uninstalled']) and not L.agent(), 'explicit Uninstalled status, channel gone')
    need(any(h['id'] == L.host for h in L.api('GET', '/api/workspace')['data']['hosts']), 'host and history remain')
    u = L.sh(f'curl -s -o /dev/null -w %{{http_code}} -X POST -H "Content-Type: application/json" -H "Authorization: Bearer {tok}" -d "{{}}" {L.c["server"]}/api/runner/poll')
    need(u == '401', 'the old credential is rejected'); L.forget()
    code = L.api('POST', '/api/schedule/runner', dict(host=L.host, channel='linux'))['token']; L.enroll('managed', code, 'RECOVER')
    for _ in range(3): L.cycle()
    need(L.result()['state'] == 'cancelled', 'the server cancelled the waiting job'); need(L.agent() and L.pm.version('tzdata') == v and not L.exists(f'{AG}/pending.json'), 'fresh enrollment works; the job queued before the removal did not resume')


def offline_uninstall(L):
    L.install('managed'); L.start_slow_job(60 * max(1, L.slow)); L.sh(L.service('stop')); L.upstream('down')
    r = L.maint('--confirm', 'REMOVE', 'uninstall', ok=False); need(r.returncode != 0 and 'may still be running' in r.stdout + r.stderr, 'refused while a package transaction runs')
    need(L.slow_running(), 'transaction was not touched'); L.wait_slow(600 * L.slow); time.sleep(8)
    need('PPH_UNINSTALL_UNCONFIRMED' in L.uninstall(), 'idle agent removed offline')
    need(L.sh(f'ls {AG} | grep -c retained-') != '0' and L.exists(f'{GP}/linux') and L.exists('/etc/patchplan-home-release-trust/release-keys.json'), 'evidence, Guard and trust store retained')
    L.upstream('real'); L.forget()


def _send_next(L):
    # The product key and the lab key are different keys: the newer lab release needs a local decision.
    shown = L.maint('trust', 'show')
    if L.c['next_key'] not in shown and L.c['next_key_id'] not in shown:
        need(L.c['key_id'] in shown, 'only the release key is trusted before the local decision')
        rc, _ = L.tty(f"{MAINT} trust add-local --key {L.c['next_key']}", [(r'(?i)type [^\n]*: ', L.c['next_key_id'])])
        need(rc == 0, 'lab key added locally, on this disposable guest only')
    L.put(Path(L.c['next_package']).read_bytes(), '/root/next.zip')


def _upgrade(L):
    _send_next(L); return L.maint('--confirm', 'UPGRADE', 'upgrade', '--zip', '/root/next.zip', ok=False, timeout=900)


def signed_upgrade(L):
    L.install('managed'); L.scan(); L.plan('linux', ['tzdata']); L.wait_result('installed', 'verified', 'action', 'failed'); _send_next(L); k = L.sh(KEEP); r = _upgrade(L)
    need(r.returncode == 0, 'newer signed release installed: ' + (r.stdout + r.stderr)[-300:].strip())
    need(L.c['next_version'] in L.maint('status'), 'new package version reported'); need(L.sh(KEEP) == k, 'token, permissions, trust and replay markers retained')
    need(not L.exists(f'{AG}/upgrade.json'), 'no transaction marker left'); need(_upgrade(L).returncode != 0, 'same version refused')
    L.cycle(); need(L.agent() and L.scan(), 'the upgraded agent works with the server'); L.forget()


def rollback(L):
    L.install('managed'); L.cycle(); _send_next(L); old = L.sh(f'sha256sum {CONF}/manifest.json {BIN}/patchplan-agent'); k = L.sh(KEEP); need(_upgrade(L).returncode == 0, 'upgraded first')
    L.maint('--confirm', 'ROLLBACK', 'rollback'); need(L.sh(f'sha256sum {CONF}/manifest.json {BIN}/patchplan-agent') == old and L.sh(KEEP) == k, 'exact previous release, permissions, trust and token restored')
    need(L.maint('--confirm', 'ROLLBACK', 'rollback', ok=False).returncode != 0, 'second rollback refused'); L.cycle(); need(L.agent(), 'the restored agent reports'); L.forget()


def upgrade_interrupted(L):
    """Hard power-off at different moments of the upgrade, then one local repair command."""
    L.install('managed'); L.cycle(); _send_next(L); k = L.sh(KEEP); old = L.sh(f'sha256sum {CONF}/manifest.json'); L.sh('sync'); outcomes = set()
    agent = L.sh(f'sha256sum {BIN}/patchplan-agent')
    cuts = {'marker written': 'true', 'agent program replaced': f"! echo '{agent}' | sha256sum -c --status 2>/dev/null", 'manifest replaced': f"! echo '{old}' | sha256sum -c --status 2>/dev/null"}
    hits = 0
    for label, cut in cuts.items():
        r = L.sh(f"""{MAINT} --confirm UPGRADE upgrade --zip /root/next.zip > /root/upgrade.log 2>&1 </dev/null & p=$!
while kill -0 $p 2>/dev/null; do if [ -e {AG}/upgrade.json ] && {cut}; then echo CUT; break; fi; done""", ok=False)
        hits += 'CUT' in r.stdout; print('power cut at:', label if 'CUT' in r.stdout else 'after the transaction (the moment was too short)')
        b = L.boot(); L.vm('poweroff'); time.sleep(2); L.vm('start'); L.wait_up(b)
        r = L.maint('repair', ok=False); need(r.returncode == 0, 'one repair command finished: ' + (r.stdout + r.stderr).strip()[-160:])
        status = L.maint('status'); now = L.c['next_version'] if L.c['next_version'] in status else 'previous'; outcomes.add(now)
        need(not L.exists(f'{AG}/upgrade.json') and L.sh(KEEP) == k and 'verified against the installed manifest' in status, f'complete verified installation ({now} release), rights and token unchanged')
        L.cycle(); need(L.agent(), 'agent reports')
        if now != 'previous': L.maint('--confirm', 'ROLLBACK', 'rollback'); need(L.sh(f'sha256sum {CONF}/manifest.json') == old, 'back at the previous release for the next cut')
    print('outcomes seen:', sorted(outcomes))
    if hits < 2: L.gap('fewer than two power cuts hit the open transaction')
    need(_upgrade(L).returncode == 0, 'the upgrade succeeds when it is not interrupted'); L.forget()


def revoked_token(L):
    L.install('managed'); L.cycle(); L.api('POST', '/api/schedule/runner', dict(host=L.host, channel='linux', revoke=True)); L.cycle()
    log = L.log(); need('HTTP 401' in log or 'HTTP 403' in log, 'agent receives 401/403'); need('Guard: ' + GUARD_VERSION in L.maint('status'), 'local status still works'); L.maint('repair'); L.forget()


def tampered_package(L):
    L.install('managed'); L.cycle(); _send_next(L); L.sh(L.service('disable'), ok=False)
    # Every file of the installation, with content, owner and mode; so an added file is noticed too.
    state = (f"find {CONF} {BIN} {GP} /etc/patchplan-home-release-trust /usr/local/sbin /usr/local/libexec /usr/local/lib /etc/systemd/system /etc/init.d {AG} -xdev \\( -type f -o -type l \\) ! -name lock ! -name '*.lock' "
             "-exec stat -c '%n %U:%G %a' {} + -exec sha256sum {} + | sort"); before = L.sh(state)
    def refused(label, *how):
        r = L.maint('--confirm', 'UPGRADE', 'upgrade', *how, ok=False); need(r.returncode != 0, label + ' rejected: ' + (r.stdout + r.stderr).strip()[-140:])
        need(L.sh(state) == before and not L.exists('/root/trap'), label + ': nothing executed, no file changed or added')
    for label, data in L.bad_packages('upgrade-linux.py'): L.put(data, '/root/bad.zip'); refused(label, '--zip', '/root/bad.zip')
    for label, files in L.bad_downloads('linux', 'upgrade-linux.py'): L.upstream('stub', files=files); refused(label, '--download')
    L.upstream('real'); L.maint('repair'); L.cycle(); need(L.agent() and L.scan(), 'the installed agent still works'); need(_upgrade(L).returncode == 0, 'the unchanged package is accepted'); L.forget()


def compromised_server(L):
    L.install('managed'); files = f'sha256sum {GP}/linux.json {CONF}/runner.json /etc/patchplan-home-release-trust/release-keys.json'; pol = L.sh(files); pk = L.pm.packages()
    for label, k in (('option injection', dict(packages=['--allow-downgrades'])), ('shell metacharacters', dict(packages=['tzdata;id>/root/pwn'])), ('path as package', dict(packages=['/tmp/x.deb'])),
                     ('unknown action', dict(action='shell')), ('expired deadline', dict(packages=['tzdata'], deadline=1)), ('51 packages', dict(packages=['p%d' % i for i in range(51)])), ('bulk without right', {})):
        L.offer(**k); L.meet(); need(not [x for x in L.stub_log() if x['kind'] == 'report' and x['body']['state'] not in ('action', 'failed')], label + ': nothing executed')
    L.upstream('stub', poll={'json': {'job': None, 'removal': {'id': '@UUID@'}}}); L.meet(); need(L.exists(f'{BIN}/patchplan-agent'), 'remote removal refused')
    rel = Path(L.c['foreign_release']); L.upstream('stub', files={'/install/release-index.json': str(rel / 'RELEASE-INDEX.json'), '/install/release-index.sig': str(rel / 'RELEASE-INDEX.sig')})
    r = L.maint('--confirm', 'UPGRADE', 'upgrade', '--download', ok=False); need(r.returncode != 0 and 'does not trust' in r.stdout + r.stderr, "release signed with the server's own key refused")
    # A manipulated launcher: the administrator compares its hash with the independent release sheet.
    launcher = next(rel.glob('*-linux-install.py')); sums = (Path(L.c['packages']) / 'INSTALL-SHA256SUMS').read_text()
    need(__import__('hashlib').sha256(launcher.read_bytes()).hexdigest() not in sums, "the server's own launcher does not match the independent release sheet")
    need(L.pm.packages() == pk and not L.exists('/root/pwn'), 'no package changed, no command executed'); need(L.sh(files) == pol, 'policy, configuration and trust store unchanged'); L.upstream('real')


def kernel_update(L):
    L.install('managed'); s = L.scan(); meta = next((u['id'] for u in s['updates'] if re.fullmatch(L.pm.kernels, u['id'])), None)
    need(meta, 'a kernel package has an update'); before = set(L.sh('ls /lib/modules').split()); print('restart hook installed:', L.exists('/etc/kernel/postinst.d/update-notifier'))
    L.plan('linux', [meta]); j = L.wait_result('installed', 'verified', 'failed', 'action', 'unknown', tries=300); need(j['state'] in ('installed', 'verified'), f"{meta}: {j['state']} {j['report'].get('code')}")
    new = set(L.sh('ls /lib/modules').split()) - before; need(len(new) == 1, f'new kernel modules {new}'); k = new.pop()
    need(all(L.sh(f'test -s {f}', ok=False).returncode == 0 for f in L.pm.kernel_files(k)), 'kernel and initramfs were generated by the package scripts')
    if not L.openrc: need(L.sh("journalctl --no-pager | grep -ciE 'read-only file system|operation not permitted.*(modules|initramfs)' || true") == '0', 'no sandbox errors')
    need(L.pm.audit() == '', 'package database is consistent'); need(j['report'].get('reboot') is True, 'Restart required is reported')
    b = L.boot(); L.sh('reboot', ok=False); L.wait_up(b)
    if L.c['vm'].get('external_kernel'): L.gap('starting the new kernel (this machine gets its kernel from the hypervisor)'); return
    need(L.sh('uname -r') == k, f'the machine runs {k} after a restart')


def full_disk(L):
    L.install('managed'); L.cycle(); _send_next(L); keep = f'sha256sum {CONF}/manifest.json {GP}/linux.json'; man = L.sh(keep); pk = L.pm.packages()
    fill = 'cat /dev/zero > /var/fill 2>/dev/null; sync; df -P / | tail -1 | awk "{print \\$4}"'
    L.offer(packages=['tzdata']); need(int(L.sh(fill)) == 0, 'the file system with /var and /etc is full'); L.cycle(); need(L.pm.packages() == pk, 'nothing was installed on a full disk')
    r = L.maint('--confirm', 'UPGRADE', 'upgrade', '--zip', '/root/next.zip', ok=False, timeout=900); need(r.returncode != 0, 'upgrade refused: ' + (r.stdout + r.stderr).strip()[-160:])
    L.sh('rm -f /var/fill; sync'); L.upstream('real'); L.maint('repair'); need(L.sh(keep) == man, 'installation unchanged or restored by repair')
    L.cycle(); need(L.agent()['agent_version'] == AGENT, 'agent reports again')
    if 'No local mutation hold' not in L.hold():
        code = re.search(r'hold: (\w+)', L.hold())[1]; print('hold kept for the administrator:', code); L.maint('--confirm', 'RELEASE ' + code, 'release-hold', code, *([] if L.pm.audit_finds_half_installed else ['--package-state-repaired']))
    # The disk fills while a transaction runs: its outcome must not disappear silently.
    L.start_slow_job(60 * max(1, L.slow)); L.sh(fill); time.sleep(90 * L.slow); L.cycle(); L.sh('rm -f /var/fill; sync')
    j = L.wait_result('installed', 'verified', 'failed', 'unknown', 'action'); need(j['state'] != 'unknown' or 'OUTCOME_UNKNOWN' in L.hold(), f'outcome after a full disk is explicit: {j["state"]}')
    need(L.sh('wc -l < ' + SLOW_RUNS) == '1', 'nothing was run again'); L.forget()


CASES = {f.__name__.replace('_', '-'): f for f in (install_clean, inventory, local_policy, patch_selected, patch_bulk, kernel_update, reboot, interrupted_job, agent_crash, power_loss, claim_abandoned,
         outcome_unknown, offline_repair, online_uninstall, offline_uninstall, signed_upgrade, rollback, upgrade_interrupted, revoked_token, tampered_package, compromised_server, full_disk)}
CASES['long-running-install'] = long_running
CASES['busy-queue'] = busy_queue  # 3.4.1; not in the catalogue of the extended validation: lab.py try
CASES['exact-version'] = exact_version
CASES['latest-version'] = latest_version

if __name__ == '__main__':
    main(CASES, Linux)
