#!/bin/sh
# OpenBSD O2: syspatch and package-update output, as root and as an
# ordinary user, reachable and unreachable mirror, into formats/ (run in
# a throwaway CI VM; never on anyone's machine).
set -x
O=formats
mkdir -p "$O"
cap() { n="$1"; shift; { echo "\$ $*"; "$@" < /dev/null; echo "exit=$?"; } > "$O/$n.txt" 2>&1; }
useradd -m shentuprobe
cap osrelease /sbin/sysctl -n kern.osrelease kern.version
cap installurl cat /etc/installurl
cap syspatch-l /usr/sbin/syspatch -l
cap syspatch-c /usr/sbin/syspatch -c
cap syspatch-R /usr/sbin/syspatch -R
cap var-syspatch ls -la /var/syspatch
cap var-syspatch-r sh -c 'ls -laR /var/syspatch | head -60'
cap user-syspatch-l su -m shentuprobe -c '/usr/sbin/syspatch -l' < /dev/null
cap user-syspatch-c su -m shentuprobe -c '/usr/sbin/syspatch -c' < /dev/null
cap user-var-syspatch su -m shentuprobe -c 'ls -la /var/syspatch' < /dev/null
# packages: what an update would change (dry run, no install)
cap pkg_add-u-n /usr/sbin/pkg_add -u -n -v
cap pkg_add-u-n-x /usr/sbin/pkg_add -u -n -x
cap pkg_info-q /usr/sbin/pkg_info -q
cap pkg_info-quirks /usr/sbin/pkg_info -q quirks
cap user-pkg_add-u-n su -m shentuprobe -c '/usr/sbin/pkg_add -u -n -v' < /dev/null
# the mirror unreachable: what syspatch and pkg_add say then
cp /etc/installurl /tmp/installurl.keep
echo 'http://127.0.0.1:9/pub/OpenBSD' > /etc/installurl
cap off-syspatch-c /usr/sbin/syspatch -c
cap off-pkg_add-u-n /usr/sbin/pkg_add -u -n -v
cp /tmp/installurl.keep /etc/installurl
# a mirror that answers but has no such release
echo 'https://cdn.openbsd.org/pub/OpenBSD-nosuch' > /etc/installurl
cap bad-syspatch-c /usr/sbin/syspatch -c
cp /tmp/installurl.keep /etc/installurl
# installurl missing
mv /etc/installurl /tmp/installurl.moved
cap none-syspatch-c /usr/sbin/syspatch -c
mv /tmp/installurl.moved /etc/installurl
# install every available patch, then list again (does -l change, does -c empty)
cap syspatch-apply /usr/sbin/syspatch
cap after-syspatch-l /usr/sbin/syspatch -l
cap after-syspatch-c /usr/sbin/syspatch -c
cap after-var-syspatch ls -la /var/syspatch
cap after-version /sbin/sysctl -n kern.version
# netstat for S-401-2 (LISTEN per family) with v4 and v6 listeners
cp /usr/bin/nc "/tmp/my daemon"
"/tmp/my daemon" -d -l 4446 < /dev/null > /dev/null 2>&1 &
"/tmp/my daemon" -d -6 -l 4447 < /dev/null > /dev/null 2>&1 &
sleep 1
cap netstat-inet /usr/bin/netstat -an -f inet
cap netstat-inet6 /usr/bin/netstat -an -f inet6
cap fstat-n /usr/bin/fstat -n
chmod -R a+rX "$O"
exit 0
