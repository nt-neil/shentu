#!/bin/sh
# OpenBSD O2 round 3: pkg_add -u -n -v when one package directory fails
# and the other answers (can a stable-directory failure look like "no
# update"?), with an update pending (abaddon/anubis from the release dir).
set -x
O=formats
mkdir -p "$O"
cap() { n="$1"; shift; { echo "\$ $*"; "$@" < /dev/null; echo "exit=$?"; } > "$O/$n.txt" 2>&1; }
R=$(sysctl -n kern.osrelease)
M=$(cat /etc/installurl)
case "$R" in 7.9) old=abaddon-0.2.3;; *) old=anubis-1.22.0v0;; esac
cap install-old env PKG_PATH="$M/$R/packages/amd64/" pkg_add -I "$old"
cap both-ok /usr/sbin/pkg_add -u -n -v
cap stable-refused env PKG_PATH="http://127.0.0.1:9/pub/OpenBSD/$R/packages-stable/amd64/:$M/$R/packages/amd64/" /usr/sbin/pkg_add -u -n -v
cap stable-404 env PKG_PATH="$M/$R/packages-nosuch/amd64/:$M/$R/packages/amd64/" /usr/sbin/pkg_add -u -n -v
cap release-refused env PKG_PATH="$M/$R/packages-stable/amd64/:http://127.0.0.1:9/pub/OpenBSD/$R/packages/amd64/" /usr/sbin/pkg_add -u -n -v
# the same with installurl pointing at a mirror whose stable dir 404s
cp /etc/installurl /tmp/iu.keep
echo "$M-nosuch" > /etc/installurl
cap installurl-404 /usr/sbin/pkg_add -u -n -v
cp /tmp/iu.keep /etc/installurl
cap env-pkgpath sh -c 'env | grep -c PKG_PATH'
chmod -R a+rX "$O"
exit 0
