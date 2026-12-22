#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
if [[ $EUID != 0 ]]; then echo 'Run Home setup as root.' >&2; exit 2; fi
cd -- "$(dirname -- "$0")"
package_dir=$(pwd -P)
# Inspect the path before executing any sibling code. Never import root code from /tmp.
python3 -I -c '
from pathlib import Path
import stat,sys
p=Path(sys.argv[1])
for item in (p,*p.parents):
    st=item.lstat()
    if st.st_uid or st.st_mode & 0o022 or not stat.S_ISDIR(st.st_mode):
        sys.exit("Unsafe installer directory: "+str(item)+". Verify the ZIP and extract under /root before continuing.")
for name in ("preflight-linux.py","configure-guard-linux.py","trust-linux.py","release_verify.py"):
    st=(p/name).lstat()
    if st.st_uid or st.st_mode & 0o022 or not stat.S_ISREG(st.st_mode):
        sys.exit("Unsafe installer file: "+name)
' "$package_dir"
# 3.3.0 (P0-A): the whole package must carry a valid signature from a locally trusted release
# key (or, on a host without a trust store, from the key the verified launcher supplies)
# before setup runs any further package code. The launcher or patchplan-home-maint has already
# verified it with code outside this package; this is the second, independent check.
verify_package() { python3 -I "$package_dir/trust-linux.py" verify-package "$package_dir" "$1"; }
trust_bootstrap() {
 if [[ -n ${PATCHPLAN_HOME_TRUST_KEY:-} ]]; then python3 -I "$package_dir/trust-linux.py" bootstrap --key "$PATCHPLAN_HOME_TRUST_KEY"; fi
}
# An interrupted upgrade can leave the approval of either release in place, so the version order is
# checked after its recovery below. The signature and every file are verified here in any case.
upgrade_marker=/var/lib/patchplan-home-agent/upgrade.json
interrupted() { [[ -e $upgrade_marker || -L $upgrade_marker ]]; }
case "${1:-}" in
 --upgrade) if interrupted; then verify_package inspect; else verify_package upgrade; fi;;
 https://*) verify_package install;;
 *) verify_package inspect;;
esac
python3 -I "$package_dir/preflight-linux.py" "$package_dir"
exec 7>/run/patchplan-home-setup.lock
flock -n 7 || { echo 'Another Home setup is running.' >&2; exit 1; }


activate() {
 if command -v apk >/dev/null && command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
  rc-update add patchplan-home-agent-go default
  if ! rc-service patchplan-home-agent-go status >/dev/null 2>&1; then
   rc-service patchplan-home-agent-go start 7>&-
  fi
 else
  systemctl daemon-reload
  systemctl enable --now patchplan-home-agent-go.timer
  systemctl is-active --quiet patchplan-home-agent-go.timer
 fi
}
finish_setup() {
 if ! python3 -I "$package_dir/configure-guard-linux.py" --resume; then
  echo 'Home agent activation stopped. Resolve the local error and run bash setup.sh --resume. Existing credentials and policy retained.' >&2
  return 1
 fi
 if ! activate; then
  echo 'Home agent is registered but service activation could not be verified. Run bash setup.sh --resume after resolving the service error.' >&2
  return 1
 fi
 echo 'Home setup completed. Verify the first contact in Patchplan.'
}

recover_interrupted() {
 # Works on a host whose first migration to 3.3.0 was interrupted before patchplan-home-maint existed.
 if interrupted; then python3 -I "$package_dir/upgrade-linux.py" --recover; fi
}

if [[ $# == 3 && ( $1 == --recover || $1 == --clean ) ]]; then
 read -r -p "Confirm local operation and profile ($1 $3): " confirmation
 [[ $confirmation == "$1 $3" ]] || exit 1
 trust_bootstrap
 python3 -I "$package_dir/recover-linux.py" "$@"
 finish_setup
 exit
fi
if [[ $# == 1 && $1 == --full-remove ]]; then
 read -r -p 'Type FULL to remove the agent and retire its release pins: ' confirmation
 [[ $confirmation == FULL ]] || exit 1
 python3 -I "$package_dir/uninstall-linux.py" --confirm --full
 python3 -I "$package_dir/recover-linux.py" --retire
 exit
fi
if [[ $# == 1 && $1 == --uninstall ]]; then
 python3 -I "$package_dir/uninstall-linux.py" --confirm
 exit
fi
if [[ $# == 1 && $1 == --upgrade ]]; then
 trust_bootstrap
 if interrupted; then recover_interrupted; verify_package upgrade; fi
 python3 -I "$package_dir/upgrade-linux.py"
 finish_setup
 exit
fi
if [[ $# == 1 && $1 == --resume ]]; then
 # Uses only the installed, approved manifest and existing local policy.
 recover_interrupted
 finish_setup
 exit
fi
[[ $# == 2 && $1 == https://* ]] || { echo 'Usage: bash setup.sh https://server inventory|managed|full OR bash setup.sh --resume';exit 2; }
for p in /etc/patchplan-home-agent.retired /etc/patchplan-home-guard.retired /var/lib/patchplan-home-agent.retired /usr/local/libexec/patchplan-home-guard.retired /etc/patchplan-home-agent /etc/patchplan-home-guard /var/lib/patchplan-home-agent /usr/local/lib/patchplan-home-agent-go /usr/local/libexec/patchplan-home-guard /usr/local/sbin/patchplan-home-agent /usr/local/lib/patchplan-home-trust;do
 [[ ! -e $p && ! -L $p ]] || { echo "Existing deployment: $p. Stop. For an interrupted registered installation use bash setup.sh --resume.";exit 1; }
done
case "$2" in
 inventory) args=(--profile inventory);;
 managed|full)
  args=(--profile managed)
  echo 'Managed permits selected patches at any time. Full also permits bulk updates and reboots.'
  read -r -p "Type $2 to confirm local permissions: " choice
  [[ $choice == "$2" ]] || exit 1
  if [[ $2 == full ]];then args+=(--allow-patch-all --allow-reboot);fi;;
 *) exit 2;;
esac
trust_bootstrap
bash install.sh "${args[@]}" "$1"
finish_setup
