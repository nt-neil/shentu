#!/bin/sh
# OpenBSD O2b: can a kernel erratum installed but not yet booted be told?
# The running kernel (kern.version, kern.boottime) against /bsd, KARL's
# relink state and each erratum's rollback contents, before and after
# syspatch installs what is missing (7.9's image lacks 040-065; 7.8's has
# them all, booted). Throwaway CI VM only.
set -x
O=formats
mkdir -p "$O"
cap() { n="$1"; shift; { echo "\$ $*"; "$@" < /dev/null; echo "exit=$?"; } > "$O/$n.txt" 2>&1; }
snap() { # tag
  cap "$1-sysctl" /sbin/sysctl kern.version kern.boottime kern.osrelease kern.osversion
  cap "$1-bsd-ls" sh -c 'ls -lT / | grep bsd; ls -lT /var/db/kernel.SHA256 /usr/share/relink/kernel/*/ 2>&1 | head -40'
  cap "$1-kernel-sha" sh -c 'cat /var/db/kernel.SHA256; sha256 /bsd'
  cap "$1-bsd-version" sh -c "grep -a -o 'OpenBSD [0-9.]* ([A-Z.]*) #[0-9]*: [A-Za-z0-9: ]*' /bsd | head -3; grep -a -o 'OpenBSD [0-9.]* ([A-Z.]*) #[0-9]*: [A-Za-z0-9: ]*' /bsd.booted 2>&1 | head -3"
  cap "$1-syspatch-dirs" sh -c 'for d in /var/syspatch/*; do echo "== $d"; ls -lT "$d"; tar -tzf "$d/rollback.tgz" | grep -E "relink/kernel|^\./bsd|^bsd" | head -5; done'
  cap "$1-syspatch-l" /usr/sbin/syspatch -l
  cap "$1-syspatch-c" /usr/sbin/syspatch -c
}
snap before
cap uptime uptime
cap apply /usr/sbin/syspatch
snap after
cap rc-reorder sh -c 'grep -n -A30 "reorder_kernel()" /etc/rc | head -60'
cap syspatch-script sh -c 'grep -n -E "bsd|relink|kernel|reorder" /usr/sbin/syspatch | head -80'
chmod -R a+rX "$O"
exit 0
