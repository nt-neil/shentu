#!/bin/sh
# OpenBSD O2b round 2: wait for boot's reorder_kernel to finish (syspatch
# refuses while it runs), then the running kernel against what syspatch
# changes: ctimes of /bsd, /bsd.booted, the relink objects and
# /var/syspatch's directories, before and after syspatch. CI VM only.
set -x
O=formats
mkdir -p "$O"
cap() { n="$1"; shift; { echo "\$ $*"; "$@" < /dev/null; echo "exit=$?"; } > "$O/$n.txt" 2>&1; }
i=0; while pgrep -qxf '/bin/ksh .*reorder_kernel' && [ $i -lt 120 ]; do sleep 5; i=$((i+1)); done
echo "waited $((i*5))s" > "$O/waited.txt"
snap() {
  cap "$1-sysctl" /sbin/sysctl -n kern.boottime kern.version
  cap "$1-boottime-raw" sh -c 'sysctl kern.boottime; date +%s; date'
  cap "$1-stat-bsd" sh -c 'stat -f "%N m=%m c=%c i=%i l=%l %z" /bsd /bsd.booted /bsd.sp /var/db/kernel.SHA256; cat /var/db/kernel.SHA256; sha256 /bsd /bsd.booted'
  cap "$1-stat-syspatch" sh -c 'stat -f "%N m=%m c=%c" /var/syspatch /var/syspatch/*'
  cap "$1-relink-newest" sh -c 'stat -f "%c %m %N" /usr/share/relink/kernel/GENERIC.MP/* | sort -n | tail -15; stat -f "%c %m %N" /usr/share/relink/kernel/GENERIC.MP /usr/share/relink/kernel/GENERIC.MP/relink.log 2>&1'
  cap "$1-syspatch-c" /usr/sbin/syspatch -c
}
snap before
cap apply /usr/sbin/syspatch
snap after
cap kernel-errata sh -c 'for d in /var/syspatch/*; do n=$(tar -tzf "$d/rollback.tgz" | grep -c "relink/kernel"); echo "$d kernel_objs=$n"; done'
cap reorder-script cat /usr/libexec/reorder_kernel
cap relink-log sh -c 'tail -20 /usr/share/relink/kernel/GENERIC.MP/relink.log'
chmod -R a+rX "$O"
exit 0
