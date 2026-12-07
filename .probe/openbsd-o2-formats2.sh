#!/bin/sh
# OpenBSD O2 round 2: pkg_add -u -n when an update exists (a package
# installed from the release directory while packages-stable has a newer
# one), and one errata signature file's header.
set -x
O=formats
mkdir -p "$O"
cap() { n="$1"; shift; { echo "\$ $*"; "$@" < /dev/null; echo "exit=$?"; } > "$O/$n.txt" 2>&1; }
R=$(sysctl -n kern.osrelease)
M=$(cat /etc/installurl)
cap stable-index ftp -o - "$M/$R/packages-stable/amd64/index.txt"
cap stable-ls sh -c "ftp -o - '$M/$R/packages-stable/amd64/' | sed -n 's/.*href=\"\([^\"]*\.tgz\)\".*/\1/p' | head -80"
# first stable package whose stem also exists in the release directory
for p in $(ftp -o - "$M/$R/packages-stable/amd64/" 2>/dev/null | sed -n 's/.*href="\([^"]*\)\.tgz".*/\1/p'); do
  stem=$(echo "$p" | sed 's/-[0-9].*//')
  case "$stem" in quirks|*firmware*) continue;; esac
  rel=$(ftp -o - "$M/$R/packages/amd64/" 2>/dev/null | sed -n "s/.*href=\"\($stem-[0-9][^\"]*\)\.tgz\".*/\1/p" | head -1)
  if [ -n "$rel" ] && [ "$rel" != "$p" ]; then echo "$stem $rel $p" > "$O/picked.txt"; break; fi
done
read stem rel p < "$O/picked.txt"
cap install-old env PKG_PATH="$M/$R/packages/amd64/" pkg_add -I "$rel"
cap pkg_info-q pkg_info -q
cap pkg_add-u-n /usr/sbin/pkg_add -u -n
cap pkg_add-u-n-v /usr/sbin/pkg_add -u -n -v
cap pkg_add-u-n-x /usr/sbin/pkg_add -u -n -x
cap pkg_add-u-n-stem /usr/sbin/pkg_add -u -n -v "$stem"
cap user-pkg_add-u-n su -m nobody -c '/usr/sbin/pkg_add -u -n' < /dev/null
cap patch-sig sh -c 'head -40 /var/syspatch/*-001_*/*.patch.sig'
cap patch-sig-list sh -c 'ls /var/syspatch/*/*.patch.sig | head'
chmod -R a+rX "$O"
exit 0
