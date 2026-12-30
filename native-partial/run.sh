set -e; useradd -r -s /usr/sbin/nologin patchplan-home-scan; mkdir -p /srv/x; cp /t/real.test /srv/x/; chmod 755 /srv /srv/x /srv/x/real.test
if [ -n "$1" ]; then rm -f /etc/os-release; printf 'ID=%s\nNAME=%s\nVERSION_ID=1\n' "$1" "$1" > /etc/os-release; fi
/srv/x/real.test -test.v -test.run TestRealManager
