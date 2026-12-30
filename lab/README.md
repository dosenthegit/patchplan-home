# Lab for the extended validation

Optional: no release depends on it. It runs the native cases on disposable virtual machines, with any hypervisor. CI runs 15 of the Linux cases by itself, in a container (`scripts/agent-container.test.py`). Nothing here creates, clones or deletes a machine, connects to production, signs, or publishes.

```
lab.py          check, try, run, summary
driver.py       Proxmox, QEMU, or your own commands: reset to snapshot, start, power cut
switchboard.py  one HTTPS address for the guests: real server, hostile server or no server
releases.py     controlled newer and foreign releases, signed with new lab keys
linux/          prepare.sh for the guest, cases.py (apt, dnf, zypper, apk; systemd and OpenRC)
windows/        prepare.ps1 for the guest, cases.py (over OpenSSH), native-check.ps1 (facts and evidence)
server/         upgrade.py: the server upgraded to a controlled newer release
```

## Safety

- Machine names and the lab name must start with `pph-lab-`.
- `vm.uuid` is the machine UUID. The hypervisor must report it before every operation, and the guest behind the SSH address must report the same one, together with the marker, before the first command after every start. The machine that is reset is therefore the machine that is tested.
- A reset destroys the content of every writable disk, so each must belong to the machine alone. Proxmox: only volumes named `vm-<vmid>-…`, not shared, no device path. Any other hypervisor: `disks` prints the writable disks, and their file names must begin with the machine name.
- Proxmox: also exactly that name, the tag `pph-lab`, no template flag, passed-through device, raw argument or hook, and only the configured lab bridge, for the running, the pending and the snapshot configuration. A locked VM is refused; the lock is never skipped.
- QEMU: `args` is a closed list (`lab/driver.py`); the only writable disk is `run.qcow2` on top of `base.qcow2`. The directory must hold the file `lab-machine` with `<name> <uuid>`. A process or image that matches only in part is left alone and stops the run.
- `reset`, `start`, `poweroff`, `identity` and `disks` of any other hypervisor must each name the machine.
- SSH accepts only the host key in `known_hosts` of that platform; arguments in `ssh` cannot relax this.
- `must_not_reach` lists addresses of your own network that answer, for example a router and the hypervisor. A guest that reaches one of them, or cannot reach the lab server, is refused.
- The guest must carry the lab name in `/etc/patchplan-lab` or `C:\ProgramData\patchplan-lab.txt`. `prepare` writes it and refuses a machine with an installed agent.
- Lab keys are created outside the repository and must differ from the committed trust roots. Production packages are tested as they are; only the newer lab release needs a local `trust add-local` on the disposable guest.

## Set up once

1. **Controller:** a Linux machine or VM with Python 3.12, Go 1.27.5, git, OpenSSH client and this commit.
2. **Network:** a bridge without uplink to your own network. Guests need the controller and their distribution mirrors (a proxy or NAT that blocks private ranges).
3. **Certificate:** a lab CA and a certificate for the lab server name.
4. **Guests:** install each platform from its official image, as `pph-lab-<platform>`. Leave updates pending: at least three packages and one kernel, or two Windows updates. Add the lab CA and server address, run `prepare`, shut down, take the snapshot `clean`.
   Put the guest's SSH host key in its own `known_hosts` file (`ssh-keyscan` from the controller, compared with the key on the console), and its UUID in `vm.uuid` (Proxmox: `smbios1` in `qm config`, libvirt: `virsh domuuid`, QEMU: `-uuid`).
   Proxmox: `qm set <id> --tags pph-lab --net0 virtio,bridge=vmbr99`, `qm snapshot <id> clean`.
5. **Server:** the candidate image with an empty volume, port reachable only from the controller.
6. **Releases:** `python3 -I lab/releases.py --work /lab/releases`.
7. **Configuration:** copy `lab.example.json` outside the repository and fill it in. `server_image` is a command that prints the image reference with digest that the lab server runs; formal runs compare it with the candidate.

## What a log proves

After every start the guest is asked for its operating system, version and architecture. They must match the platform, and the log carries them as `GUEST <system> | <version> | <architecture>`. Recording, assembly and the release gate need exactly one such line. For a case done by hand, `lab.py facts` prints it; it changes nothing on the machine.

## Run

```bash
python3 lab/switchboard.py serve --lab /lab/lab.json &
python3 -I lab/lab.py check --lab /lab/lab.json
python3 -I lab/lab.py try   --lab /lab/lab.json --platform debian-12 --tests install-clean,reboot    # no evidence
python3 -I lab/lab.py run   --lab /lab/lab.json --evidence /lab/evidence --candidate /lab/candidate.json
python3 -I lab/lab.py summary --evidence /lab/evidence
```

One lab runs one machine at a time, because the switchboard has one role. For speed, start a second controller with its own state directory, port and guests.

A case ends with 0 (whole criterion shown), 1 (failed), 3 (not implemented) or 4 (partial). Only 0 becomes a PASS. `run` stops at the first failure of a platform and keeps the log; move a failed attempt aside before you repeat it.

`busy-queue` (Linux) is not in the catalogue: run it with `try`. It orders packages while another program uses apt, dnf, zypper or apk. So are `latest-version` (Linux): a newer version is published after the order and installed, nothing else changes; and `exact-version` (Linux): it publishes a newer version between the comparison of the agent and the start of the package manager.

`windows/native-check.ps1` runs on the guest. `-Operation Probe` only reads and shows what Windows Update and Microsoft.WinGet.Client really answer (UpdateID, revision, `IsBusy`, versions, sources); `OtherUpdate` keeps Windows Update busy with one named KB; `Evidence` collects histories and events with masked tokens. With `-AsSystem` it runs in the account of the agent.

`slowness` stretches all time limits, for emulated guests. `long_seconds` must be at least 5400 for evidence.
