FROM pph-ubuntu:noble
RUN apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends rpm dnf zypper createrepo-c >/dev/null 2>&1; which rpm dnf zypper createrepo_c rpmbuild; rpm --eval %_dbpath; dnf --version | head -1; zypper --version
RUN mkdir -p /etc/rpm /var/lib/rpm && echo '%_dbpath /var/lib/rpm' > /etc/rpm/macros && rpm --initdb && mv /usr/bin/apt-get /usr/bin/apt-get.off
