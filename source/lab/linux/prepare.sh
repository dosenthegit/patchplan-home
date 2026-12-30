#!/bin/sh
# Prepare a disposable lab guest before its clean snapshot is taken. Run as root in the new VM:
#   sh prepare.sh <lab name>
# Installs only what the acceptance cases need, writes the marker that allows destructive tests and
# counts boots. Never run it on a machine that is not going to be thrown away.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run as root'; exit 1; }
lab=${1:?Usage: sh prepare.sh <lab name>}
case $lab in pph-lab-*) ;; *) echo 'The lab name must start with pph-lab-'; exit 1 ;; esac
[ ! -e /etc/patchplan-home-agent ] || { echo 'A Patchplan agent is installed here. This is not a clean lab guest.'; exit 1; }
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive; apt-get update -q; apt-get install -y -q --no-upgrade python3 curl ca-certificates openssh-server
  # Nothing but the tested agent may change packages during a case.
  systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || :
elif command -v dnf >/dev/null; then
  dnf -y install python3 curl openssh-server rpm-build createrepo_c dnf-utils; systemctl disable --now dnf-makecache.timer dnf-automatic.timer 2>/dev/null || :
elif command -v zypper >/dev/null; then
  zypper --non-interactive install python3 curl openssh rpm-build createrepo_c
elif command -v apk >/dev/null; then
  apk add python3 curl openssh ca-certificates abuild coreutils util-linux; rc-update add local default
else echo 'Unsupported distribution'; exit 1; fi
if [ -d /run/systemd/system ]; then
  printf '[Unit]\nDescription=Patchplan lab boot counter\n[Service]\nType=oneshot\nExecStart=/bin/sh -c "cat /proc/sys/kernel/random/boot_id >> /var/log/pph-lab-boots"\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/pph-lab-boots.service
  systemctl daemon-reload; systemctl enable pph-lab-boots.service
else
  printf '#!/bin/sh\ncat /proc/sys/kernel/random/boot_id >> /var/log/pph-lab-boots\n' > /etc/local.d/pph-lab-boots.start; chmod 755 /etc/local.d/pph-lab-boots.start
fi
printf '%s\n' "$lab" > /etc/patchplan-lab
echo "Prepared as $lab. Add the lab CA and the lab server address, shut down, then take the snapshot."
