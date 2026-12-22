"""Hypervisor drivers for disposable lab machines: reset to a clean snapshot, start, hard power-off.

A driver refuses to act on anything that is not clearly a lab machine:
  - every machine name must start with the lab prefix ("pph-lab-"),
  - Proxmox: before every operation `qm config` must show exactly that name, the tag "pph-lab" and
    the configured isolated bridge; the VM must not be a template,
  - every driver: the guest itself must carry the marker file with the lab name (Lab.marker()).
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


def fail(message):
    raise SystemExit('LAB REFUSED: ' + message)


class Driver:
    def __init__(self, vm):
        self.vm = vm
        if not isinstance(vm.get('name'), str) or not PREFIX.fullmatch(vm['name']):
            fail('the machine name must start with pph-lab-')


class Proxmox(Driver):
    """{"driver":"proxmox","name":"pph-lab-debian-12","vmid":9112,"bridge":"vmbr9","snapshot":"clean","node_ssh":["ssh","root@pve"]}"""
    def qm(self, *args):
        prefix = self.vm.get('node_ssh', [])
        return subprocess.run([*prefix, 'qm', *map(str, args)], capture_output=True, text=True, timeout=600, check=True).stdout

    def verify(self):
        vmid = self.vm['vmid']
        if type(vmid) is not int or vmid < 100:
            fail('vmid must be a number')
        config = dict(line.split(': ', 1) for line in self.qm('config', vmid).splitlines() if ': ' in line)
        tags = re.split(r'[;, ]+', config.get('tags', ''))
        if config.get('name') != self.vm['name'] or 'pph-lab' not in tags or config.get('template') == '1':
            fail(f'VM {vmid} is not the tagged lab machine {self.vm["name"]}')
        nets = [v for k, v in config.items() if re.fullmatch(r'net\d+', k)]
        if not nets or any(f'bridge={self.vm["bridge"]}' not in v.split(',') for v in nets):
            fail(f'VM {vmid} is not only on the isolated lab bridge')

    def reset(self):
        self.verify()
        self.qm('rollback', self.vm['vmid'], self.vm['snapshot'])
        if 'running' not in self.qm('status', self.vm['vmid']):
            self.qm('start', self.vm['vmid'])

    def start(self):
        self.verify(); self.qm('start', self.vm['vmid'])

    def poweroff(self):  # power cut, no guest shutdown
        self.verify(); self.qm('stop', self.vm['vmid'], '--skiplock', '1')


class Qemu(Driver):
    """{"driver":"qemu","name":"pph-lab-ubuntu","directory":"/lab/ubuntu","args":["qemu-system-x86_64",...]}

    directory/base.qcow2 is the clean image and is never written; the disk of a run is an overlay
    directory/run.qcow2, which args must use."""
    def __init__(self, vm):
        super().__init__(vm); self.dir = Path(vm['directory']); self.pid = self.dir / 'lab.pid'

    def poweroff(self):
        try:
            pid = int(self.pid.read_text())
            if b'run.qcow2' in Path(f'/proc/{pid}/cmdline').read_bytes():
                os.kill(pid, signal.SIGKILL)
                for _ in range(100):
                    if not Path(f'/proc/{pid}').exists() or b'run.qcow2' not in Path(f'/proc/{pid}/cmdline').read_bytes(): break
                    time.sleep(.1)
        except (OSError, ValueError):
            pass
        self.pid.unlink(missing_ok=True)

    def start(self):
        p = subprocess.Popen(self.vm['args'], cwd=self.dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.pid.write_text(str(p.pid)); time.sleep(1)
        if p.poll() is not None:
            fail('QEMU did not start')

    def reset(self):
        self.poweroff(); (self.dir / 'run.qcow2').unlink(missing_ok=True)
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2', 'run.qcow2'], cwd=self.dir, check=True)
        self.start()


class Command(Driver):
    """{"driver":"command","name":"pph-lab-x","reset":[...],"start":[...],"poweroff":[...]} for any other hypervisor (virsh, VBoxManage, govc)."""
    def run(self, name): subprocess.run(self.vm[name], check=True, timeout=600)
    def reset(self): self.run('reset')
    def start(self): self.run('start')
    def poweroff(self): self.run('poweroff')


def driver(vm):
    kinds = {'proxmox': Proxmox, 'qemu': Qemu, 'command': Command}
    if vm.get('driver') not in kinds:
        fail('unknown driver ' + json.dumps(vm.get('driver')))
    return kinds[vm['driver']](vm)
