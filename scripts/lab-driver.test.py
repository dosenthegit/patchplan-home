#!/usr/bin/env python3
"""The acceptance lab acts only on the configured disposable machine (lab/driver.py, lab/common.py).
Simulated hypervisor and guest: no machine is started, stopped or contacted."""
import copy
import json
import os
import sys
import tempfile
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
case "$1 $3" in "config --snapshot") [ -f {W}/snap-$4 ] || {{ echo "snapshot '$4' does not exist" >&2; exit 2; }}; cat {W}/snap-$4 ;; "config ") cat {W}/config ;; "status ") echo "status: stopped" ;; esac''')
good = f'name: pph-lab-x\ntags: other;pph-lab\nnet0: virtio=AA,bridge=vmbr99\nsmbios1: uuid={A.upper()}\nscsi0: local:vm-9112-disk-0\n'
vm = dict(driver='proxmox', name='pph-lab-x', uuid=A, vmid=9112, bridge='vmbr99', snapshot='clean')


def proxmox(operation, config=good, snapshot=good, **change):
    (W / 'calls').write_text(''); (W / 'config').write_text(config); (W / 'snap-clean').unlink(missing_ok=True)
    if snapshot: (W / 'snap-clean').write_text(snapshot)
    try: getattr(driver.driver(dict(vm, **change)), operation)()
    finally: proxmox.changes = [c for c in (W / 'calls').read_text().splitlines() if c.split()[0] in ('rollback', 'start', 'stop')]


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
            ('snapshot clean of VM 9112 cannot be read', dict(snapshot='')),
            ('snapshot clean of VM 9112 is not only on', dict(snapshot=good.replace('vmbr99', 'vmbr0'))),
            ('snapshot clean of VM 9112 has another machine UUID', dict(snapshot=good.replace(A.upper(), B)))):
        refused(lambda: proxmox(operation, **change), text); assert not proxmox.changes, (operation, text)
for text, change in (('must start with pph-lab-', dict(name='prod')), ('vm.uuid', dict(uuid='')), ('vmid', dict(vmid='9112'))):
    refused(lambda: proxmox('reset', **change), text)

# --- QEMU: the arguments and the running process are those of this machine
(W / 'q').mkdir(); (W / 'q/base.qcow2').write_text('clean')
args = ['qemu', '-uuid', A, '-drive', 'file=run.qcow2,if=virtio', '-drive', 'file=seed.iso,readonly=on']
q = dict(driver='qemu', name='pph-lab-q', uuid=A, directory=str(W / 'q'), args=args)
driver.driver(q).verify()
for text, change in (('-uuid', args[:1] + args[3:]), ('-uuid', [B if a == A else a for a in args]), ('-uuid', args + ['-uuid', A]), ('writable disk', args + ['-drive', 'file=/dev/sda']),
                     ('writable disk', [a.replace('run.qcow2', 'base.qcow2') for a in args]), ('locking', args + ['-blockdev', 'driver=qcow2,locking=off'])):
    for operation in ('reset', 'start', 'poweroff'): refused(getattr(driver.driver(dict(q, args=change)), operation), text)
(W / 'q/lab.pid').write_text(str(os.getpid())); driver.driver(q).poweroff()  # a reused process ID is another process
assert not (W / 'q/lab.pid').exists()

# --- any other hypervisor
tool('hv', f'case $1 in uuid) cat {W}/hv-uuid ;; *) echo $1 >> {W}/hv-calls ;; esac')
c = dict(driver='command', name='pph-lab-c', uuid=A, identity=['hv', 'uuid'], reset=['hv', 'reset'], start=['hv', 'start'], poweroff=['hv', 'off'])
(W / 'hv-uuid').write_text(A.upper() + '\n'); driver.driver(c).reset(); assert (W / 'hv-calls').read_text() == 'reset\n'
for seen in (B, '', A + '\n' + B):
    (W / 'hv-uuid').write_text(seen); refused(driver.driver(c).poweroff, 'another machine UUID')
assert (W / 'hv-calls').read_text() == 'reset\n'

# --- the guest behind the SSH address
tool('ssh', f'''for last; do :; done; echo "$*" >> {W}/ssh-args
case "$last" in *product_uuid*) cat {W}/guest ;; *"'10.99.0.1',3443"*) exit $(cat {W}/server) ;; *create_connection*) exit $(cat {W}/other) ;; *) echo "$last" >> {W}/ran ;; esac''')
doc = json.loads((ROOT / 'lab/lab.example.json').read_text()); (W / 'packages').mkdir(); (W / 'packages/RELEASE-INDEX.json').write_text('{}'); (W / 'known').write_text('')
doc.update(state=str(W / 'state'), packages=str(W / 'packages'), server='https://10.99.0.1:3443', must_not_reach=['192.168.1.1:443'])
p = doc['platforms']['debian-12']; p['known_hosts'] = str(W / 'known'); p['vm'].update(vm); del p['vm']['node_ssh']; (W / 'state').mkdir()
p['ssh'] = ['ssh', '-o', 'StrictHostKeyChecking=no', 'root@10.99.0.12']


def guest(identity=f'pph-lab-1\n{A.upper()}\n', server=0, other=1, **change):
    for name, value in dict(guest=identity, server=str(server), other=str(other), ran='').items(): (W / name).write_text(value)
    d = copy.deepcopy(doc); d.update(change); (W / 'lab.json').write_text(json.dumps(d)); return common.Lab(W / 'lab.json', 'debian-12')


L = guest(); L.sh('destroy'); L.sh('again'); assert (W / 'ran').read_text() == 'destroy\nagain\n'
first = (W / 'ssh-args').read_text().splitlines()[0]
assert first.index('StrictHostKeyChecking=yes') < first.index('StrictHostKeyChecking=no') and f'UserKnownHostsFile={W}/known' in first
(W / 'guest').write_text(f'pph-lab-1\n{B}\n'); (W / 'config').write_text(good); (W / 'snap-clean').write_text(good)
L.vm('start'); refused(lambda: L.sh('destroy'), 'is not pph-lab-x')  # checked again after every start
for text, change in (('is not pph-lab-x', dict(identity=f'pph-lab-2\n{A}\n')), ('is not pph-lab-x', dict(identity=f'pph-lab-1\n{B}\n')), ('is not pph-lab-x', dict(identity=f'{A}\n')), ('is not pph-lab-x', dict(identity='')),
                     ('not isolated: the guest reaches 192.168.1.1:443', dict(other=0)), ('cannot reach the lab server', dict(server=1)), ('must_not_reach', dict(must_not_reach=[]))):
    for command in (lambda L: L.sh('destroy'), lambda L: L.put(b'x', '/etc/x'), lambda L: L.tty('destroy', [])):
        refused(lambda: command(guest(**change)), text); assert (W / 'ran').read_text() == '', text
p['known_hosts'] = str(W / 'missing'); refused(guest, 'known_hosts')
for name, platform in json.loads((ROOT / 'lab/lab.example.json').read_text())['platforms'].items(): driver.driver(platform['vm'])
print('PASS: the lab refuses another machine, snapshot, network, SSH target, a locked VM and an unisolated guest.')
