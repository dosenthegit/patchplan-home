#!/usr/bin/env python3
"""The acceptance lab acts only on the configured disposable machine (lab/driver.py, lab/common.py).
Simulated hypervisor and guest: no machine is started, stopped or contacted."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
import common
import driver

A, B = '0a5c9f00-0000-4000-8000-000000000001', '0a5c9f00-0000-4000-8000-000000000002'
work = tempfile.TemporaryDirectory(); W = Path(work.name)
os.environ['PATH'] = f'{W}:' + os.environ['PATH']


def tool(name, body): (W / name).write_text('#!/bin/sh\n' + body); (W / name).chmod(0o755)


def refused(work, text):
    try: work()
    except SystemExit as e: assert text in str(e), (text, str(e))
    else: raise AssertionError('accepted: ' + text)


# --- Proxmox
tool('qm', f'''echo "$@" >> {W}/calls
case "$1 $3" in "config --current") cat {W}/current ;; "config --snapshot") [ -f {W}/snap-$4 ] || {{ echo "snapshot '$4' does not exist" >&2; exit 2; }}; cat {W}/snap-$4 ;; "config ") cat {W}/config ;; "status ") echo "status: stopped" ;; esac''')
good = f'name: pph-lab-x\ntags: other;pph-lab\nnet0: virtio=AA,bridge=vmbr99\nsmbios1: uuid={A.upper()}\nscsi0: local:vm-9112-disk-0\n'
vm = dict(driver='proxmox', name='pph-lab-x', uuid=A, vmid=9112, bridge='vmbr99', snapshot='clean')


def proxmox(operation, config=good, snapshot=good, current=None, **change):
    (W / 'calls').write_text(''); (W / 'config').write_text(config); (W / 'current').write_text(current or config); (W / 'snap-clean').unlink(missing_ok=True)
    if snapshot: (W / 'snap-clean').write_text(snapshot)
    try: getattr(driver.driver(dict(vm, **change)), operation)()
    finally: proxmox.changes = [c for c in (W / 'calls').read_text().splitlines() if c.split()[0] in ('rollback', 'start', 'stop')]


linked = 'ide2: local:iso/debian-12.iso,media=cdrom\nide0: none,media=cdrom\nvirtio1: zfs:base-9000-disk-0/vm-9112-disk-1,size=8G\nscsi2: local:9000/base-9000-disk-0.qcow2/9112/vm-9112-disk-2.qcow2\nefidisk0: local:vm-9112-disk-4,size=4M\nserial0: socket\n'
proxmox('start', config=good + linked, snapshot=good + linked + 'vmstate: local:vm-9112-state-clean\n')
proxmox('reset'); assert proxmox.changes == ['rollback 9112 clean', 'start 9112']
proxmox('poweroff'); assert proxmox.changes == ['stop 9112'], 'a Proxmox lock must never be skipped'
for operation in ('reset', 'start', 'poweroff'):
    for text, change in (
            ('is locked by Proxmox (backup)', dict(config=good + 'lock: backup\n')),
            ('is not the tagged lab machine', dict(config=good.replace('pph-lab-x', 'pph-lab-y'))),
            ('is not the tagged lab machine', dict(config=good.replace(';pph-lab', ''))),
            ('is not the tagged lab machine', dict(config=good + 'template: 1\n')),
            ('not only on the isolated lab bridge', dict(config=good + 'net1: virtio=BB,bridge=vmbr0\n')),
            ('not only on the isolated lab bridge', dict(config=good.replace('vmbr99', 'vmbr990'))),
            ('another machine UUID', dict(config=good.replace(A.upper(), B))),
            ('passed-through device', dict(config=good + 'hostpci0: 01:00.0\n')),
            ('extra argument: args', dict(config=good + 'args: -drive file=/dev/sda\n')),
            ('extra argument: hookscript', dict(config=good + 'hookscript: local:snippets/x.pl\n')),
            ('extra argument: serial0', dict(config=good + 'serial0: /dev/ttyS0\n')),
            ('VM 9112 is not only on', dict(current=good.replace('vmbr99', 'vmbr0'))),
            ('pending configuration of VM 9112 is not only on', dict(current=good, config=good.replace('vmbr99', 'vmbr0'))),
            ('not its own: scsi1', dict(config=good + 'scsi1: /dev/disk/by-id/ata-DATA,size=4T\n')),
            ('not its own: scsi1', dict(config=good + 'scsi1: local:vm-911-disk-0\n')),
            ('not its own: virtio3', dict(config=good + 'virtio3: local:91120/vm-91120-disk-0.qcow2\n')),
            ('not its own: sata0', dict(config=good + 'sata0: local:vm-9112-disk-3,shared=1\n')),
            ('not its own: unused0', dict(config=good + 'unused0: local:vm-100-disk-0\n')),
            ('not its own: ide2', dict(config=good + 'ide2: /dev/cdrom,media=cdrom\n')),
            ('not its own: efidisk0', dict(snapshot=good + 'efidisk0: local:vm-100-disk-1\n')),
            ('no disk of its own', dict(config=good.replace('scsi0', 'description'))),
            ('snapshot clean of VM 9112 cannot be read', dict(snapshot='')),
            ('snapshot clean of VM 9112 is not only on', dict(snapshot=good.replace('vmbr99', 'vmbr0'))),
            ('snapshot clean of VM 9112 has another machine UUID', dict(snapshot=good.replace(A.upper(), B)))):
        refused(lambda: proxmox(operation, **change), text); assert not proxmox.changes, (operation, text)
for text, change in (('must start with pph-lab-', dict(name='prod')), ('vm.uuid', dict(uuid='')), ('vmid', dict(vmid='9112'))):
    refused(lambda: proxmox('reset', **change), text)

# The configuration that the snapshot brings back is checked before the machine starts.
tool('qm-real', (W / 'qm').read_text()); (W / 'qm').write_text((W / 'qm').read_text().replace('case "$1 $3"', f'[ "$1" = rollback ] && sed -i s/vmbr99/vmbr0/ {W}/current\ncase "$1 $3"'))
refused(lambda: proxmox('reset'), 'is not only on'); assert proxmox.changes == ['rollback 9112 clean']
(W / 'qm').write_text((W / 'qm-real').read_text())

# --- QEMU: a closed list of arguments, one writable overlay, a directory that names its machine
Q = W / 'q'; Q.mkdir(); image = lambda *a: subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', *a], cwd=Q, check=True)
image('base.qcow2', '1M'); (Q / 'lab-machine').write_text(f'pph-lab-q {A}\n')
# A program with the name and command line of QEMU that only waits.
(W / 'sleep-binary').write_text('x')
(W / 'fake.c').write_text('#include <unistd.h>\nint main(){for(;;)pause();}'); fake = W / 'qemu-system-fake'
subprocess.run(['gcc', '-o', str(fake), str(W / 'fake.c')], check=True)
args = [str(fake), '-uuid', A, '-m', '64', '-nic', 'user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22', '-drive', 'file=run.qcow2,if=virtio', '-drive', 'file=seed.iso,readonly=on,media=cdrom']
q = dict(driver='qemu', name='pph-lab-q', uuid=A, directory=str(Q), args=args)
D = lambda **change: driver.driver(dict(q, **change))
only = 'only writable disk'; unknown = 'unknown or unsafe'
for text, change in (('-uuid', args[:1] + args[3:]), (unknown, [B if a == A else a for a in args]), ('-uuid', args + ['-uuid', A]), (only, args + ['-drive', 'file=/dev/sda']), (only, args + ['-drive', 'file=run.qcow2']),
                     (only, [a.replace('run.qcow2', 'base.qcow2') for a in args]), (only, args + ['-drive', 'file=/srv/readonly=on.img']), (unknown, args + ['-drive', 'file.filename=/srv/x,readonly=on']),
                     (only, args + ['-drive', 'file=/dev/sda,readonly=on']), (only, args + ['-drive', 'file=nbd:host:10809,readonly=on']), (unknown, args + ['-drive', 'file=vars.fd,if=pflash']), (unknown, args + ['-blockdev', 'driver=qcow2,file=x']),
                     (unknown, args + ['-hda', '/srv/data.img']), (unknown, args + ['/srv/data.img']), (unknown, args + ['-virtfs', 'local,path=/']), (unknown, args + ['-device', 'vfio-pci,host=01:00.0']), (unknown, args + ['-device', 'usb-host']),
                     (unknown, args + ['-readconfig', 'x']), (unknown, args + ['-monitor', 'tcp:0.0.0.0:1']), (unknown, args + ['-nic', 'tap']), (unknown, args + ['-nic', 'bridge,br=br0']), (unknown, args + ['-nic', 'user,hostfwd=tcp::22-:22']),
                     (unknown, args + ['-nic', 'user,smb=/']), (unknown, args + ['-drive', 'file=run.qcow2,file.locking=off']), (unknown, args + ['-serial', 'file:/etc/passwd']), ('must start with', ['sh', *args[1:]]), ('must start with', args + ['a,,b'])):
    for operation in ('reset', 'start', 'poweroff'): refused(getattr(D(args=change), operation), text)
D(bridge='br-lab', args=args + ['-nic', 'bridge,br=br-lab,model=virtio']).verify()
assert not (Q / 'run.qcow2').exists()


def directory(text, prepare, *restore):
    prepare()
    for operation in ('reset', 'start', 'poweroff'): refused(getattr(D(), operation), text)
    for undo in restore: undo()


mark = Q / 'lab-machine'; own = mark.read_text(); base = Q / 'base.qcow2'; keep = Q / 'kept'
directory('not the directory', lambda: mark.write_text(f'pph-lab-q {B}'), lambda: mark.write_text(own))
directory('not the directory', mark.unlink, lambda: mark.write_text(own))
directory('regular file', lambda: (base.rename(keep), base.symlink_to(keep)), base.unlink, lambda: keep.rename(base))
directory('regular file', lambda: os.link(base, keep), keep.unlink)
directory('not the expected qcow2', lambda: (base.rename(keep), base.write_bytes(b'raw')), lambda: keep.replace(base))
# run.qcow2 that is not this overlay is neither started nor deleted.
run = Q / 'run.qcow2'
for prepare in (lambda: run.write_bytes(b'data of somebody'), lambda: run.symlink_to(W / 'sleep-binary'), lambda: image('run.qcow2', '1M'), lambda: (image('other.qcow2', '1M'), image('-b', 'other.qcow2', '-F', 'qcow2', 'run.qcow2'))):
    prepare()
    for operation in ('reset', 'start'): refused(getattr(D(), operation), 'run.qcow2')
    assert os.path.lexists(run); run.unlink()
machine = D(); machine.reset(); first = machine.running(); assert first and json.loads(subprocess.check_output(['qemu-img', 'info', '-U', '--output=json', 'run.qcow2'], cwd=Q))['backing-filename'] == 'base.qcow2'
refused(D().start, 'already running'); D().reset(); second = D().running(); assert second and second != first; D().poweroff(); assert D().running() is None
# Another process with only a part of the identity is left alone, and stops every change.
for line, where in ((args + ['-no-reboot'], Q), (args, W), ([str(fake), '-uuid', B], Q)):
    other = subprocess.Popen(line, cwd=where); time.sleep(.2)
    for operation in ('reset', 'start', 'poweroff'): refused(getattr(D(), operation), 'another QEMU process')
    assert other.poll() is None; other.kill(); other.wait()

# --- any other hypervisor
tool('hv', f'case $1 in uuid) cat {W}/hv-uuid ;; disks) cat {W}/hv-disks ;; *) echo $1 >> {W}/hv-calls ;; esac')
c = dict(driver='command', name='pph-lab-c', uuid=A, **{k: ['hv', v, 'pph-lab-c'] for k, v in dict(identity='uuid', disks='disks', reset='reset', start='start', poweroff='off').items()})
(W / 'hv-disks').write_text('/var/lib/libvirt/images/pph-lab-c.qcow2\n/dev/zvol/tank/pph-lab-c-data\n')
(W / 'hv-uuid').write_text(A.upper() + '\n'); driver.driver(c).reset(); assert (W / 'hv-calls').read_text() == 'reset\n'
for seen in (B, '', A + '\n' + B):
    (W / 'hv-uuid').write_text(seen); refused(driver.driver(c).poweroff, 'another machine UUID')
(W / 'hv-uuid').write_text(A)
for disks in ('', '/srv/data.qcow2\n', '/x/pph-lab-c.qcow2\n/srv/data.qcow2\n', '/x/pph-lab-cc.qcow2\n', '/dev/sdb\n'):
    (W / 'hv-disks').write_text(disks); refused(driver.driver(c).reset, 'does not belong to this machine')
for name in driver.Command.COMMANDS:
    for argv in (None, [], ['hv', 'reset'], ['hv', 'reset', 'pph-lab-c2'], ['pph-lab-c']): refused(lambda: driver.driver(dict(c, **{name: argv})), f'vm.{name} must be a command')
assert (W / 'hv-calls').read_text() == 'reset\n'

# --- the guest behind the SSH address
tool('ssh', f'''for last; do :; done; echo "$*" >> {W}/ssh-args
case "$last" in *product_uuid*) cat {W}/guest ;; *"'10.99.0.1',3443"*) exit $(cat {W}/server) ;; *create_connection*) exit $(cat {W}/other) ;; *boot_id*) echo new ;; *os-release*) cat {W}/system ;; *) echo "$last" >> {W}/ran ;; esac''')
doc = json.loads((ROOT / 'lab/lab.example.json').read_text()); (W / 'packages').mkdir(); (W / 'packages/RELEASE-INDEX.json').write_text('{}'); (W / 'known').write_text('')
doc.update(state=str(W / 'state'), packages=str(W / 'packages'), server='https://10.99.0.1:3443', must_not_reach=['192.168.1.1:443'])
p = doc['platforms']['debian-12']; p['known_hosts'] = str(W / 'known'); p['vm'].update(vm); del p['vm']['node_ssh']; (W / 'state').mkdir()
p['ssh'] = ['ssh', '-o', 'StrictHostKeyChecking=no', 'root@10.99.0.12']


def guest(identity=f'pph-lab-1\n{A.upper()}\n', server=0, other=1, system='debian|12|x86_64', **change):
    for name, value in dict(system=system + '\n', guest=identity, server=str(server), other=str(other), ran='').items(): (W / name).write_text(value)
    d = copy.deepcopy(doc); d.update(change); (W / 'lab.json').write_text(json.dumps(d)); return common.Lab(W / 'lab.json', 'debian-12')


L = guest(); L.sh('destroy'); L.sh('again'); assert (W / 'ran').read_text() == 'destroy\nagain\n'
first = (W / 'ssh-args').read_text().splitlines()[0]
assert first.index('StrictHostKeyChecking=yes') < first.index('StrictHostKeyChecking=no') and f'UserKnownHostsFile={W}/known' in first
(W / 'guest').write_text(f'pph-lab-1\n{B}\n'); (W / 'config').write_text(good); (W / 'current').write_text(good); (W / 'snap-clean').write_text(good)
L.vm('start'); refused(lambda: L.sh('destroy'), 'is not pph-lab-x')  # checked again after every start
L = guest(); L.sh('one'); (W / 'guest').write_text(f'pph-lab-1\n{B}\n'); L.wait_up('old'); refused(lambda: L.sh('two'), 'is not pph-lab-x')  # and after a restart from inside
for text, change in (('is not pph-lab-x', dict(identity=f'pph-lab-2\n{A}\n')), ('is not pph-lab-x', dict(identity=f'pph-lab-1\n{B}\n')), ('is not pph-lab-x', dict(identity=f'{A}\n')), ('is not pph-lab-x', dict(identity='')),
                     ('tested on Debian 11 amd64', dict(system='debian|11|x86_64')), ('tested on Ubuntu 24.04 amd64', dict(system='ubuntu|24.04|x86_64')), ('tested on Debian 12 arm64', dict(system='debian|12|aarch64')),
                     ('tested on kali 12 amd64', dict(system='kali|12|x86_64')), ('not isolated: the guest reaches 192.168.1.1:443', dict(other=0)), ('cannot reach the lab server', dict(server=1)), ('must_not_reach', dict(must_not_reach=[]))):
    for command in (lambda L: L.sh('destroy'), lambda L: L.put(b'x', '/etc/x'), lambda L: L.tty('destroy', [])):
        refused(lambda: command(guest(**change)), text); assert (W / 'ran').read_text() == '', text
p['known_hosts'] = str(W / 'missing'); refused(guest, 'known_hosts')
for name, platform in json.loads((ROOT / 'lab/lab.example.json').read_text())['platforms'].items(): driver.driver(platform['vm'])
print('PASS: the lab refuses another machine, disk, snapshot, network, SSH target, a locked VM and an unisolated guest.')
