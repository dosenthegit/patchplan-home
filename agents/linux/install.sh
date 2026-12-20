#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

local_update=false
profile=inventory
allow_bulk=false
allow_reboot=false
allow_http=false
cert='' key='' ca=''
while [[ ${1:-} == --* ]]; do
    case "$1" in
      --with-trivy|--without-trivy) shift ;; # Legacy options; scanner runs on the server.
      --update) local_update=true; shift ;;
      --allow-patch-all) allow_bulk=true; shift ;;
      --allow-reboot) allow_reboot=true; shift ;;
      --profile) profile=${2:-}; case "$profile" in inventory|managed|restricted) ;; *) exit 2 ;; esac; shift 2 ;;
      --cert|--key|--ca)
        if [[ $# -lt 2 ]]; then echo "Missing file for $1." >&2; exit 2; fi
        case "$1" in --cert) cert=$2 ;; --key) key=$2 ;; --ca) ca=$2 ;; esac
        shift 2 ;;
      *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
if [[ $EUID -ne 0 ]] || { ! $local_update && [[ $# -ne 1 ]]; } || { $local_update && [[ $# -ne 0 ]]; }; then
    echo 'Usage: sudo bash install.sh [--cert CERT --key KEY [--ca CA]] [--profile inventory|managed|restricted] [--allow-patch-all] [--allow-reboot] SERVER_URL | sudo bash install.sh --update' >&2
    exit 2
fi
if { $allow_bulk || $allow_reboot; } && { $local_update || [[ $profile == inventory ]]; }; then
    echo 'Bulk patching/restart require a fresh Managed or Restricted local enrollment; upgrades preserve policy.' >&2
    exit 2
fi
init=systemd
if command -v apk >/dev/null && command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
    init=openrc
elif ! command -v systemctl >/dev/null; then
    echo 'systemd or Alpine OpenRC is required.' >&2
    exit 2
fi
if ! command -v python3 >/dev/null || ! command -v flock >/dev/null ||
   ! command -v useradd >/dev/null || ! command -v userdel >/dev/null || ! command -v getent >/dev/null; then
    echo 'Python 3, flock, getent and shadow user management tools are required.' >&2
    exit 2
fi

if [[ $init == systemd ]] && { systemctl is-enabled --quiet patchmon-rollout.timer 2>/dev/null ||
   systemctl is-active --quiet patchmon-rollout.timer 2>/dev/null; }; then
    echo 'After running jobs finish, disable the legacy patchmon-rollout.timer before continuing.' >&2
    exit 1
fi

agent_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) arch=unsupported;; esac
go_binary="$agent_dir/patchplan-agent-linux-$arch"
local_go=false
if [[ -f $go_binary && ! -L $go_binary ]]; then
    for name in patchplan-home-agent-go.service patchplan-home-agent-go.timer patchplan-home-agent-go.openrc; do
        [[ -f $agent_dir/$name && ! -L $agent_dir/$name ]] || { echo 'Verified Go package is incomplete.' >&2; exit 1; }
    done
    local_go=true
fi

$local_go || { echo 'Complete verified Go release required.' >&2; exit 1; }
python3 -I "$agent_dir/preflight-linux.py" "$agent_dir"
# Serialize fresh installations without creating deployment state before enrollment.
exec 8>/run/patchplan-home-install.lock
flock -n 8 || { echo 'Another Home installation is running.' >&2; exit 1; }
lock_state() {
    install -d -m 0700 /etc/patchplan-home-agent /var/lib/patchplan-home-agent
    exec 9>/var/lib/patchplan-home-agent/lock
    flock -n 9 || { echo 'The agent is running. Try again after it finishes.' >&2; exit 1; }
}
install_local_go() {
    # Only from an independently verified, local package; no executable fetch.
    [[ ! -e /var/lib/patchplan-home-agent/pending.json && ! -e /var/lib/patchplan-home-agent/go-migration.pending ]] ||
        { echo 'Resolve pending maintenance/migration before manual update.' >&2; exit 1; }
    [[ ! -L /usr/local/lib/patchplan-home-agent-go ]] || { echo 'Unexpected runtime symlink.' >&2; exit 1; }
    install -d -m 0755 /usr/local/lib/patchplan-home-agent-go
    staged=$(mktemp /usr/local/lib/patchplan-home-agent-go/.local-update-XXXXXX)
    install -m 0755 "$go_binary" "$staged"
    if ! "$staged" --version | grep -Eq '^Patchplan Go agent [0-9]+\.[0-9]+\.[0-9]+$'; then
        rm -f -- "$staged"
        echo 'Local binary failed version check.' >&2; exit 1
    fi
    [[ ! -d /usr/local/lib/patchplan-home-agent-go/patchplan-agent && ! -L /usr/local/lib/patchplan-home-agent-go/patchplan-agent ]] || { rm -f -- "$staged"; exit 1; }
    mv -f -- "$staged" /usr/local/lib/patchplan-home-agent-go/patchplan-agent
    if [[ $init == systemd ]]; then
        install -m 0644 "$agent_dir/patchplan-home-agent-go.service" /etc/systemd/system/
        install -m 0644 "$agent_dir/patchplan-home-agent-go.timer" /etc/systemd/system/
        systemctl daemon-reload
        # setup.sh verifies the installed release and activates the timer.
    else
        install -m 0755 "$agent_dir/patchplan-home-agent-go.openrc" /etc/init.d/patchplan-home-agent-go
        # setup.sh verifies the installed release and activates OpenRC.
    fi
    echo 'Local Go runtime installed. Finish setup and verify Guard before activation.'
}


if $local_update; then
    [[ -s /etc/patchplan-home-agent/runner.json && ! -e /var/lib/patchplan-home-agent/pending.json ]] ||
        { echo 'An existing installation with no pending maintenance is required.' >&2; exit 1; }
    $local_go || { echo 'Verified Go release required.' >&2; exit 1; }
    echo 'In-place agent upgrades are not supported. Use the documented local maintenance procedure.' >&2
    exit 2
fi

for p in /etc/patchplan-home-agent /var/lib/patchplan-home-agent /usr/local/lib/patchplan-home-agent-go; do
    [[ ! -e $p && ! -L $p ]] || { echo "Existing deployment: $p. Stop." >&2; exit 1; }
done
if [[ -t 0 ]]; then
    read -r -s -p 'One-time enrollment code: ' token
    printf '\n'
else
    IFS= read -r token
fi
if [[ ! $token =~ ^(home-)[a-f0-9]{64}$ ]]; then
    echo 'Invalid agent token.' >&2
    exit 2
fi

config=$(mktemp /run/patchplan-home-enroll.XXXXXX)
trap 'rm -f -- "$config"' EXIT
printf '%s' "$token" | python3 -I -c '
import json, pathlib, runpy, sys, os, re
os.umask(0o077)
runner = runpy.run_path(sys.argv[1])
allow_http = sys.argv[3] == "true"
token = sys.stdin.read()
try:
    url = runner["validate_server_url"](sys.argv[2], allow_http)
    config = {"url": url, "token": token, "allowHttp": allow_http, "init": sys.argv[7], "profile": sys.argv[8], "allowPatch": sys.argv[8] != "inventory", "allowPatchAll":sys.argv[9] == "true", "allowReboot":sys.argv[10] == "true"}
    if token.startswith("home-"):
        if not url.startswith("https://"):
            raise ValueError("Home enrollment requires HTTPS.")
        for path, key in zip(sys.argv[4:7], ("clientCert", "clientKey", "caFile")):
            if path:
                p = pathlib.Path(path).resolve(strict=True)
                if any(parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022 for parent in p.parents):
                    raise ValueError("TLS files must be in directories writable only by root.")
                if not p.is_file() or p.stat().st_uid != 0 or p.stat().st_mode & 0o022 or (key == "clientKey" and p.stat().st_mode & 0o077):
                    raise ValueError("TLS files must be owned by root, and the private key must be owner-only.")
                config[key] = str(p)
        credentials = runner["api"](config, "enroll", {"channel":"linux"})
        if credentials.get("channel") != "linux" or not re.fullmatch(r"[a-f0-9]{64}", credentials.get("token","")):
            raise ValueError("Enrollment returned incompatible credentials.")
        config["token"] = credentials["token"]
    json.dump(config, sys.stdout)
except (ValueError, OSError) as exc:
    sys.exit(str(exc))
' "$agent_dir/enroll.py" "$1" "$allow_http" "$cert" "$key" "$ca" "$init" "$profile" "$allow_bulk" "$allow_reboot" > "$config"
unset token

lock_state
if ! getent passwd patchplan-home-scan >/dev/null; then
    scan_shell=/usr/sbin/nologin
    if [[ ! -x $scan_shell ]]; then scan_shell=/bin/false; fi
    useradd --system --user-group --no-create-home --shell "$scan_shell" patchplan-home-scan
    touch /var/lib/patchplan-home-agent/owns-scan-account
fi

install -m600 "$agent_dir/approval.json" "$agent_dir/manifest.json" "$agent_dir/check-runtime.py" /etc/patchplan-home-agent/
install -Dm755 "$agent_dir/patchplan-guard" /usr/local/libexec/patchplan-home-guard
install -m600 "$config" /etc/patchplan-home-agent/runner.json
# 3.3.0 (H-05): local maintenance works offline from these approved copies.
install -d -m 0755 /usr/local/lib/patchplan-home-maint
for name in maint-linux.py release_verify.py trust-linux.py configure-guard-linux.py uninstall-linux.py recover-linux.py upgrade-linux.py; do
    [[ -f $agent_dir/$name && ! -L $agent_dir/$name ]] || { echo "Verified package lacks $name." >&2; exit 1; }
    install -m 0644 "$agent_dir/$name" /usr/local/lib/patchplan-home-maint/
done
install -D -m 0755 "$agent_dir/patchplan-home-maint" /usr/local/sbin/patchplan-home-maint
install_local_go
