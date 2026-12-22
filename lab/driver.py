"""Hypervisor drivers for disposable lab machines: reset to a clean snapshot, start, hard power-off.

A driver refuses to act on anything that is not clearly the configured lab machine:
  - every machine name must start with the lab prefix ("pph-lab-"),
  - the hypervisor must report the configured machine UUID, before every operation,
  - Proxmox: also exactly that name, the tag "pph-lab" and only the configured isolated bridge, for
    the machine and for the snapshot; no template, no passed-through device and no lock. A lock means
    that Proxmox works on the VM (backup, migration, snapshot): wait, it is never skipped,
  - every driver: the guest behind the SSH address must report the same UUID and carry the marker
    file with the lab name (Lab.marker()). So the machine that is reset is the one that is tested.
Nothing here creates, clones or deletes machines.
"""
import json
import os
import re
import signal
import subprocess
import time
from pathlib import Path

PREFIX = re.compile(r'pph-lab-[a-z0-9][a-z0-9.-]{0,50}')
UUID = re.compile(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def fail(message):
    raise SystemExit('LAB REFUSED: ' + message)


def strict_ssh(argv, known_hosts=None):
    """The first value of an OpenSSH option wins: a configured argument cannot relax these."""
    if not argv: return []
    options = ['BatchMode=yes', 'StrictHostKeyChecking=yes', 'UpdateHostKeys=no'] + ([f'UserKnownHostsFile={known_hosts}', 'GlobalKnownHostsFile=/dev/null'] if known_hosts else [])
    return [argv[0], *(x for o in options for x in ('-o', o)), *argv[1:]]


class Driver:
    def __init__(self, vm):
        self.vm = vm
        if not isinstance(vm.get('name'), str) or not PREFIX.fullmatch(vm['name']):
            fail('the machine name must start with pph-lab-')
        self.uuid = str(vm.get('uuid', '')).lower()
        if not UUID.fullmatch(self.uuid):
            fail('vm.uuid must be the machine UUID that the hypervisor shows to the guest')


class Proxmox(Driver):
    """{"driver":"proxmox","name":"pph-lab-debian-12","vmid":9112,"uuid":"…","bridge":"vmbr9","snapshot":"clean","node_ssh":["ssh","root@pve"]}"""
    def qm(self, *args):
        prefix = strict_ssh(self.vm.get('node_ssh', []))
        return subprocess.run([*prefix, 'qm', *map(str, args)], capture_output=True, text=True, timeout=600, check=True).stdout

    def verify(self):
        vmid = self.vm['vmid']
        if type(vmid) is not int or vmid < 100:
            fail('vmid must be a number')
        for what, more in ((f'VM {vmid}', ()), (f'snapshot {self.vm["snapshot"]} of VM {vmid}', ('--snapshot', self.vm['snapshot']))):
            try:
                self.accept(what, dict(line.split(': ', 1) for line in self.qm('config', vmid, *more).splitlines() if ': ' in line))
            except subprocess.CalledProcessError as e:
                fail(f'{what} cannot be read: ' + e.stderr.strip()[-200:])

    def accept(self, what, config):
        if 'lock' in config:
            fail(f'{what} is locked by Proxmox ({config["lock"]}); wait until that operation is finished')
        tags = re.split(r'[;, ]+', config.get('tags', ''))
        if config.get('name') != self.vm['name'] or 'pph-lab' not in tags or config.get('template') == '1':
            fail(f'{what} is not the tagged lab machine {self.vm["name"]}')
        if f'uuid={self.uuid}' not in config.get('smbios1', '').lower().split(','):
            fail(f'{what} has another machine UUID than lab.json')
        if any(re.match(r'(hostpci|usb)\d', k) for k in config):
            fail(f'{what} has a passed-through device')
        nets = [v for k, v in config.items() if re.fullmatch(r'net\d+', k)]
        if not nets or any(f'bridge={self.vm["bridge"]}' not in v.split(',') for v in nets):
            fail(f'{what} is not only on the isolated lab bridge')

    def reset(self):
        self.verify()
        self.qm('rollback', self.vm['vmid'], self.vm['snapshot'])
        if 'running' not in self.qm('status', self.vm['vmid']):
            self.qm('start', self.vm['vmid'])

    def start(self):
        self.verify(); self.qm('start', self.vm['vmid'])

    def poweroff(self):  # power cut, no guest shutdown
        self.verify(); self.qm('stop', self.vm['vmid'])


class Qemu(Driver):
    """{"driver":"qemu","name":"pph-lab-ubuntu","uuid":"…","directory":"/lab/ubuntu","args":["qemu-system-x86_64",...]}

    directory/base.qcow2 is the clean image and is never written; the disk of a run is an overlay
    directory/run.qcow2, which args must use. args must contain -uuid with the configured UUID."""
    def __init__(self, vm):
        super().__init__(vm); self.dir = Path(vm['directory']); self.pid = self.dir / 'lab.pid'

    def verify(self):
        args = self.vm['args']; values = [v for k, v in zip(args, args[1:]) if k == '-uuid']
        if [v.lower() for v in values] != [self.uuid]:
            fail('the QEMU arguments must set -uuid to the configured UUID, once')
        disks = [part[5:] for v in args for part in v.split(',') if part.startswith('file=') and 'readonly=on' not in v]
        if disks != ['run.qcow2'] or any('locking=off' in v for v in args) or not (self.dir / 'base.qcow2').is_file():
            fail('the only writable disk must be the overlay run.qcow2 of base.qcow2, with image locking')

    def ours(self, pid):
        try: line = Path(f'/proc/{pid}/cmdline').read_bytes()
        except OSError: return False
        return b'run.qcow2' in line and self.uuid.encode() in line.lower()

    def poweroff(self):
        self.verify()
        try:
            pid = int(self.pid.read_text())
            if self.ours(pid):
                os.kill(pid, signal.SIGKILL)
                for _ in range(300):  # a dying process has no command line but may still hold its port and disk
                    try: state = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
                    except OSError: break
                    if state == 'Z': break
                    time.sleep(.1)
                else: fail('the previous QEMU process did not end')
        except (OSError, ValueError):
            pass
        self.pid.unlink(missing_ok=True)

    def start(self):
        self.verify()
        p = subprocess.Popen(self.vm['args'], cwd=self.dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.pid.write_text(str(p.pid)); time.sleep(1)
        if p.poll() is not None:
            fail('QEMU did not start')

    def reset(self):
        self.poweroff(); (self.dir / 'run.qcow2').unlink(missing_ok=True)
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2', 'run.qcow2'], cwd=self.dir, check=True)
        self.start()


class Command(Driver):
    """{"driver":"command","name":"pph-lab-x","uuid":"…","identity":[...],"reset":[...],"start":[...],"poweroff":[...]}
    for any other hypervisor (virsh, VBoxManage, govc). identity prints the UUID of the machine that the
    other commands act on, for example ["virsh","domuuid","pph-lab-x"]."""
    def verify(self):
        seen = subprocess.run(self.vm['identity'], capture_output=True, text=True, timeout=60).stdout.lower()
        if UUID.search(seen) is None or {m[0] for m in UUID.finditer(seen)} != {self.uuid}:
            fail('the hypervisor reports another machine UUID than lab.json')
    def run(self, name): self.verify(); subprocess.run(self.vm[name], check=True, timeout=600)
    def reset(self): self.run('reset')
    def start(self): self.run('start')
    def poweroff(self): self.run('poweroff')


def driver(vm):
    kinds = {'proxmox': Proxmox, 'qemu': Qemu, 'command': Command}
    if vm.get('driver') not in kinds:
        fail('unknown driver ' + json.dumps(vm.get('driver')))
    return kinds[vm['driver']](vm)
