# $1: source tree
. /tmp/env341.sh; cd $1/agents/go && CGO_ENABLED=0 go test -c -o /tmp/rpmimg/real.test . || exit 1
for id in ubuntu ubuntu-plain fedora fedora-dnf5 opensuse-leap; do img=pph-rpm; a=${id%-dnf5}; p=; case $id in ubuntu*) img=pph-ubuntu:noble; a=; [ $id = ubuntu-plain ] && p=1;; fedora-dnf5) img=pph-dnf5:ok;; esac
echo "=== $id"; timeout 240 docker run --rm -e PLAIN=$p -v /tmp/rpmimg:/t:ro $img bash -c "rm -rf /opt/r /opt/q /tmp/b /etc/dnf/dnf.conf; rpm -e --nodeps \$(rpm -qa) 2>/dev/null; bash /t/run.sh $a" 2>&1 | cut -c1-700 | grep -E "zz_real|===|^---|^ok|FAIL|PASS|rror|No match|not found" | grep -v "====="; done
