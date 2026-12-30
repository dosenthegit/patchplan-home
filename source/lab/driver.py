"""Hypervisor drivers for disposable lab machines: reset to a clean snapshot, start, hard power-off.

A driver refuses to act on anything that is not clearly the configured lab machine:
  - every machine name must start with the lab prefix ("pph-lab-"),
  - the hypervisor must report the configured machine UUID, before every operation,
  - every writable disk must belong to that machine alone: a reset destroys its content,
  - Proxmox: also exactly that name, the tag "pph-lab" and only the configured isolated bridge, for
    the running, the pending and the snapshot configuration; no template, passed-through device, raw
    QEMU argument or hook, and no lock. A lock means that Proxmox works on the VM (backup, migration,
    snapshot): wait, it is never skipped,
  - QEMU: only the arguments that this file knows, and a directory that names the machine,
  - every driver: the guest behind the SSH address must report the same UUID and carry the marker
    file with the lab name (Lab.marker()). So the machine that is reset is the one that is tested.
Nothing here creates, clones or deletes machines.
"""
import json
import os
import re
import select
import signal
import stat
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
        snapshot = self.vm['snapshot']
        for what, more in ((f'VM {vmid}', ('--current',)), (f'the pending configuration of VM {vmid}', ()), (f'snapshot {snapshot} of VM {vmid}', ('--snapshot', snapshot))):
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
        for k, v in config.items():
            if re.match(r'(hostpci|usb|virtiofs|parallel)\d', k) or re.match(r'serial\d', k) and v != 'socket' or k in ('args', 'hookscript'):
                fail(f'{what} has a passed-through device or extra argument: {k}')
        nets = [v for k, v in config.items() if re.fullmatch(r'net\d+', k)]
        if not nets or any(f'bridge={self.vm["bridge"]}' not in v.split(',') for v in nets):
            fail(f'{what} is not only on the isolated lab bridge')
        # Every writable volume must be this VM's own: <storage>:[...]/vm-<vmid>-... and not shared.
        own = 0
        for k, v in config.items():
            if not re.fullmatch(r'(ide|sata|scsi|virtio|efidisk|tpmstate|unused)\d+|vmstate', k): continue
            volume, *options = v.split(',')
            if 'media=cdrom' in options and (volume == 'none' or re.fullmatch(r'[\w.-]+:iso/[\w.() +-]+', volume)): continue
            if not re.fullmatch(rf'[\w.-]+:([\w.-]+/)*vm-{self.vm["vmid"]}-[\w.-]+', volume) or '..' in volume or 'shared=1' in options:
                fail(f'{what} has a writable disk that is not its own: {k}: {volume}')
            own += k != 'vmstate' and not k.startswith('unused')
        if not own: fail(f'{what} has no disk of its own')

    def reset(self):
        self.verify()
        self.qm('rollback', self.vm['vmid'], self.vm['snapshot'])
        self.verify()  # the configuration is now the one of the snapshot
        if 'running' not in self.qm('status', self.vm['vmid']):
            self.qm('start', self.vm['vmid'])

    def start(self):
        self.verify(); self.qm('start', self.vm['vmid'])

    def poweroff(self):  # power cut, no guest shutdown
        self.verify(); self.qm('stop', self.vm['vmid'])


class Qemu(Driver):
    """{"driver":"qemu","name":"pph-lab-ubuntu","uuid":"…","directory":"/lab/ubuntu","args":["qemu-system-x86_64",...]}

    directory/lab-machine holds "<name> <uuid>": the directory names its machine. directory/base.qcow2
    is the clean image and is never written; the only writable disk is the overlay directory/run.qcow2.
    args is a closed list: what is not known here could open another disk, device or network."""
    PLAIN = ('-accel', '-cpu', '-smp', '-m', '-append', '-boot', '-rtc', '-vga', '-name')
    READ = ('-kernel', '-initrd', '-bios')
    DEVICE = r'(virtio-(net|blk|scsi|rng|balloon|gpu|vga)(-pci)?|e1000e?|ahci|ide-hd|ide-cd|scsi-hd|scsi-cd|nvme|qemu-xhci|usb-(kbd|tablet)|VGA)'
    DRIVE = ('file', 'if', 'index', 'media', 'format', 'readonly', 'id', 'cache', 'aio', 'discard', 'bus', 'unit')

    def __init__(self, vm):
        super().__init__(vm); self.dir = Path(vm['directory'])

    def arguments(self):
        args = self.vm['args']; writable = uuids = 0
        if not all(isinstance(a, str) and a and '\0' not in a and ',,' not in a for a in args) or not re.fullmatch(r'qemu-system-[a-z0-9_]+', Path(args[0]).name):
            fail('args must start with qemu-system-<arch>')
        rest = iter(args[1:])
        for flag in rest:
            if flag in ('-nodefaults', '-no-user-config', '-enable-kvm', '-no-reboot'): continue
            value = next(rest, ''); parts = value.split(','); options = [p.split('=', 1) for p in parts]; named = dict(o for o in options if len(o) == 2)
            if flag == '-uuid' and value.lower() == self.uuid: uuids += 1
            elif flag in self.PLAIN + self.READ or flag in ('-display', '-monitor', '-parallel') and value == 'none': pass
            elif flag in ('-machine', '-M') and not re.search(r'pflash|memory-backend', value): pass
            elif flag == '-serial' and (value in ('none', 'null') or re.fullmatch(r'file:[\w-]+\.log', value)): pass
            elif flag == '-device' and re.fullmatch(self.DEVICE, parts[0]): pass
            elif flag in ('-nic', '-netdev') and self.network(parts[0], options[1:]): pass
            elif flag == '-drive' and len(named) == len(options) and set(named) <= set(self.DRIVE) and named.get('if') != 'pflash':
                if named.get('file') == 'run.qcow2' and named.get('readonly', 'off') == 'off': writable += 1
                elif named.get('readonly') != 'on' or not named.get('file') or ':' in named['file'] or named['file'].startswith('/dev/'):
                    fail('the only writable disk must be the overlay run.qcow2 of base.qcow2: ' + value)
            else: fail(f'unknown or unsafe QEMU argument: {flag} {value}')
        if uuids != 1: fail('the QEMU arguments must set -uuid to the configured UUID, once')
        if writable != 1: fail('the only writable disk must be the overlay run.qcow2 of base.qcow2, once')

    def network(self, kind, options):
        if kind == 'bridge': return bool(self.vm.get('bridge')) and [v for k, *v in options if k == 'br'] == [[self.vm['bridge']]] and all(o[0] in ('br', 'id', 'model', 'mac') for o in options)
        return kind == 'user' and all(o[0] in ('id', 'model', 'mac', 'net', 'restrict', 'ipv6') or o[0] == 'hostfwd' and o[1].startswith('tcp:127.0.0.1:') for o in options)

    def image(self, name, backing):
        """A plain file of this directory, with exactly the expected backing file and no external data file."""
        f = self.dir / name; st = f.lstat() if os.path.lexists(f) else None
        if st is None or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1: fail(f'{f} must be a regular file with one name')
        r = subprocess.run(['qemu-img', 'info', '-U', '--output=json', name], cwd=self.dir, capture_output=True, text=True, timeout=60)
        info = json.loads(r.stdout) if r.returncode == 0 else {}
        if info.get('format') != 'qcow2' or 'data-file' in info.get('format-specific', {}).get('data', {}) or backing and info.get('backing-filename') != backing:
            fail(f'{f} is not the expected qcow2 image' + (f' on {backing}' if backing else ''))

    def verify(self):
        self.arguments(); named = self.dir / 'lab-machine'
        if self.dir.is_symlink() or not self.dir.is_dir() or named.is_symlink() or not named.is_file() or named.read_text().split() != [self.vm['name'], self.uuid]:
            fail(f'{self.dir} is not the directory of this machine: lab-machine must hold "{self.vm["name"]} {self.uuid}"')
        self.image('base.qcow2', None)

    def running(self):
        """The process of this machine, or None. A process that shares only a part of its identity is refused."""
        found = None
        for entry in Path('/proc').glob('[0-9]*'):
            try:
                line = (entry / 'cmdline').read_bytes().split(b'\0')[:-1]
                if not line or not Path(os.fsdecode(line[0])).name.startswith('qemu-system-'): continue
                here = Path(os.readlink(entry / 'cwd')) == self.dir.resolve(); same = [os.fsdecode(x) for x in line] == self.vm['args']
            except (FileNotFoundError, ProcessLookupError): continue
            if here and same and not found: found = int(entry.name)
            elif here or same or self.uuid.encode() in b' '.join(line).lower(): fail(f'another QEMU process ({entry.name}) uses the directory or UUID of this machine; end it yourself')
        return found

    def poweroff(self):
        self.verify(); pid = self.running()
        if pid is None: return
        try: handle = os.pidfd_open(pid)  # the process that was checked, also if its number is used again
        except ProcessLookupError: return
        try:
            if self.running() != pid: return
            signal.pidfd_send_signal(handle, signal.SIGKILL)
            # Readable when the process has ended and released its port and disk.
            if not select.select([handle], [], [], 60)[0]: fail('the previous QEMU process did not end')
        finally: os.close(handle)

    def start(self):
        self.verify(); self.image('run.qcow2', 'base.qcow2')
        if self.running(): fail('the machine is already running')
        p = subprocess.Popen(self.vm['args'], cwd=self.dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(1)
        if p.poll() is not None:
            fail('QEMU did not start')

    def reset(self):
        self.poweroff(); run = self.dir / 'run.qcow2'
        if os.path.lexists(run): self.image('run.qcow2', 'base.qcow2'); run.unlink()
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2', 'run.qcow2'], cwd=self.dir, check=True)
        self.start()


class Command(Driver):
    """{"driver":"command","name":"pph-lab-x","uuid":"…","identity":[...],"disks":[...],"reset":[...],"start":[...],"poweroff":[...]}
    for any other hypervisor (virsh, VBoxManage, govc). identity prints the UUID of the machine that the
    other commands act on, for example ["virsh","domuuid","pph-lab-x"]; disks prints one writable disk
    per line, whose file name must begin with the machine name. Every command must name the machine."""
    COMMANDS = ('identity', 'disks', 'reset', 'start', 'poweroff')
    def __init__(self, vm):
        super().__init__(vm)
        for c in self.COMMANDS:
            argv = vm.get(c)
            if not isinstance(argv, list) or not argv or not any(re.search(rf'(^|[^\w.-]){re.escape(vm["name"])}($|[^\w.-])', str(a)) or self.uuid in str(a).lower() for a in argv[1:]):
                fail(f'vm.{c} must be a command that names the machine {vm["name"]}')

    def verify(self):
        seen = subprocess.run(self.vm['identity'], capture_output=True, text=True, timeout=60).stdout.lower()
        if UUID.search(seen) is None or {m[0] for m in UUID.finditer(seen)} != {self.uuid}:
            fail('the hypervisor reports another machine UUID than lab.json')
        r = subprocess.run(self.vm['disks'], capture_output=True, text=True, timeout=60); disks = r.stdout.split('\n')[:-1]
        if r.returncode or not disks or any(not re.match(re.escape(self.vm['name']) + r'([._-]|$)', Path(d.strip()).name) or d.startswith('/dev/sd') or d.startswith('/dev/nvme') for d in disks):
            fail('a writable disk does not belong to this machine: ' + ', '.join(disks)[:200])
    def run(self, name): self.verify(); subprocess.run(self.vm[name], check=True, timeout=600)
    def reset(self): self.run('reset')
    def start(self): self.run('start')
    def poweroff(self): self.run('poweroff')


def driver(vm):
    kinds = {'proxmox': Proxmox, 'qemu': Qemu, 'command': Command}
    if vm.get('driver') not in kinds:
        fail('unknown driver ' + json.dumps(vm.get('driver')))
    return kinds[vm['driver']](vm)
