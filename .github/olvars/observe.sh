#!/bin/bash
# n46 (observation only, never merged): how dnf (yum on Oracle Linux 7)
# expands https://yum$ociregion.$ocidomain/... when the ociregion variable
# file is there and empty (as the image ships it), not there at all, and
# set to -phx (a control: the variable is read). Run as root in a throwaway
# oraclelinux container; output in olvars/<case>/, judged by hand.
set -u
O=olvars
mkdir -p "$O"
cat /etc/os-release > "$O/os-release"
show_vars() {
  for d in /etc/dnf/vars /etc/yum/vars; do
    echo "-- $d"
    ls -la "$d" 2>&1
    for f in "$d"/*; do [ -f "$f" ] && echo "$f: [$(cat "$f")]"; done
  done
}
show_vars > "$O/vars-image.txt" 2>&1
grep -h '^baseurl' /etc/yum.repos.d/*.repo | sort -u > "$O/baseurls.txt"
if command -v dnf > /dev/null; then P=dnf; else P=yum; fi
. /etc/os-release
major=${VERSION_ID%%.*}
R=ol${major}_baseos_latest
[ "$major" = 7 ] && R=ol7_latest
echo "pkg $P, base repo $R" | tee "$O/tool.txt"
run() {
  c=$O/$1
  mkdir -p "$c"
  show_vars > "$c/vars.txt" 2>&1
  $P clean all > /dev/null 2>&1
  timeout 120 $P -v repolist --disablerepo='*' --enablerepo="$R" > "$c/repolist.txt" 2>&1; echo "exit $?" >> "$c/repolist.txt"
  $P clean all > /dev/null 2>&1
  timeout 300 $P makecache --disablerepo='*' --enablerepo="$R" > "$c/makecache.txt" 2>&1; echo "exit $?" >> "$c/makecache.txt"
  if [ "$P" = dnf ]; then
    timeout 60 dnf config-manager --dump-variables > "$c/dump-variables.txt" 2>&1; echo "exit $?" >> "$c/dump-variables.txt"
  fi
  echo "== $1"; grep -iE 'baseurl|exit|resolve|error|curl' "$c/repolist.txt" "$c/makecache.txt" | head -20
  [ -f "$c/dump-variables.txt" ] && grep -E 'ociregion|ocidomain|exit' "$c/dump-variables.txt"
}
run as-shipped
mkdir -p /tmp/moved
for d in /etc/dnf/vars /etc/yum/vars; do
  [ -e "$d/ociregion" ] && mkdir -p "/tmp/moved$d" && mv "$d/ociregion" "/tmp/moved$d/"
done
run missing
for d in /etc/dnf/vars /etc/yum/vars; do
  [ -d "$d" ] && echo -phx > "$d/ociregion"
done
run phx
exit 0
