#!/bin/sh
# S-447-2: what route -n get default (Shentu's read of the default gateways
# for block_ip's anti-lockout) prints when the default route goes out of a
# point-to-point link, in a throwaway BSD VM (CI only: it changes routes).
#   wg-iface  default route out of a WireGuard interface (no gateway address)
#   tun-iface default route out of a tun interface set point-to-point (no gateway)
#   tun-peer  default route to the tun link's far end, as ppp(8) adds it (HISADDR)
# Each case also records the routing tables (netstat -rn, both families). In
# tun-iface routes are added by hand through the real gateway, as a VPN
# client adds one to its server, in each way it is written: -host
# 192.0.2.77; as OpenVPN writes it, 198.51.100.9 (FreeBSD: -net
# 198.51.100.9/32; OpenBSD: -net 198.51.100.9 -netmask 255.255.255.255);
# and a network beside them, 203.0.113.0/24, not a server. IPv6: through
# the real IPv6 gateway if the VM has one, else only through ::1 (a long
# address, to see netstat print it whole; that proves nothing of a route
# through a gateway).
# Limits: no dialing. tun stands in for PPP (same point-to-point shape); ppp(8)
# and pppoe were not run, so their own output is not here. wg0 has no key and
# no peer: none is made, so none can be recorded. Output: p2p/<os>/<case>/.
set -u
os=$(uname -s | tr 'A-Z' 'a-z')
O=p2p/$os
mkdir -p "$O"
if [ "$os" = freebsd ]; then w=-rnW; else w=-rn; fi # FreeBSD cuts long addresses without -W
gw=$(route -n get default | awk '$1 == "gateway:" { print $2 }')
[ -n "$gw" ] || { echo "no default gateway to put back"; exit 1; }
echo "default gateway before: $gw"
# S-501-1: what route -n get prints when a family has no default route,
# IPv4 and IPv6, read from a routing table with no routes at all (FreeBSD:
# FIB 1; OpenBSD: routing table 1, made with lo1), so the VM's own routes are
# never touched. main6 is the main table's IPv6 read (the VM has no IPv6
# default route): it must be the same, word for word, as route6 here, or
# what an empty table prints is not what a host prints. Output: noroute/<os>/.
N=noroute/$os
mkdir -p "$N"
route -n get -inet6 default > "$N/main6.out" 2> "$N/main6.err"; echo $? > "$N/main6.exit"
if [ "$os" = freebsd ]; then
  if sysctl net.fibs=2 > "$N/fibs.txt" 2>&1; then
    setfib 1 route -n get default > "$N/route4.out" 2> "$N/route4.err"; echo $? > "$N/route4.exit"
    setfib 1 route -n get -inet6 default > "$N/route6.out" 2> "$N/route6.err"; echo $? > "$N/route6.exit"
  fi
else
  if ifconfig lo1 rdomain 1 > "$N/rdomain.txt" 2>&1 && ifconfig lo1 up >> "$N/rdomain.txt" 2>&1; then
    route -T 1 -n get default > "$N/route4.out" 2> "$N/route4.err"; echo $? > "$N/route4.exit"
    route -T 1 -n get -inet6 default > "$N/route6.out" 2> "$N/route6.err"; echo $? > "$N/route6.exit"
  fi
  ifconfig lo1 destroy > /dev/null 2>&1
fi
for x in out err exit; do
  if cmp -s "$N/main6.$x" "$N/route6.$x"; then echo "noroute: route6.$x same as main6.$x"; else echo "noroute: route6.$x DIFFERS from main6.$x"; fi
done

rec() { # case
  d=$O/$1; mkdir -p "$d"
  route -n get default > "$d/route4.out" 2> "$d/route4.err"; echo $? > "$d/route4.exit"
  route -n get -inet6 default > "$d/route6.out" 2> "$d/route6.err"; echo $? > "$d/route6.exit"
  ifconfig "$2" > "$d/ifconfig.out" 2>&1
  netstat $w -f inet > "$d/netstat4.out" 2> "$d/netstat4.err"; echo $? > "$d/netstat4.exit"
  netstat $w -f inet6 > "$d/netstat6.out" 2> "$d/netstat6.err"; echo $? > "$d/netstat6.exit"
}
back() { route -n delete default > /dev/null 2>&1; route -n add default "$gw" > /dev/null || { echo "FAIL: default route not put back"; exit 1; }; }

if [ "$os" = freebsd ]; then
  kldload -n if_wg
  ifconfig wg0 create
  ifconfig wg0 inet 10.9.0.2/24 up
  route -n delete default && route -n add default -interface wg0
else
  ifconfig wg0 create
  ifconfig wg0 inet 10.9.0.2/24 up
  route -n delete default && route -n add default -iface 10.9.0.2
fi
rec wg-iface wg0; back

ifconfig tun0 create
ifconfig tun0 inet 10.8.0.2 10.8.0.1 up
if [ "$os" = freebsd ]; then
  route -n delete default && route -n add default -interface tun0
else
  route -n delete default && route -n add default -iface 10.8.0.2
fi
gw6=$(route -n get -inet6 default 2> /dev/null | awk '$1 == "gateway:" { print $2 }')
echo "IPv6 default gateway: ${gw6:-none}"
route -n add -host 192.0.2.77 "$gw" > /dev/null || { echo "FAIL: host route"; exit 1; }
if [ "$os" = freebsd ]; then
  route -n add -net 198.51.100.9/32 "$gw" > /dev/null || { echo "FAIL: OpenVPN's /32 route"; exit 1; }
else
  route -n add -net 198.51.100.9 "$gw" -netmask 255.255.255.255 > /dev/null || { echo "FAIL: OpenVPN's /32 route"; exit 1; }
fi
route -n add -net 203.0.113.0/24 "$gw" > /dev/null || { echo "FAIL: network route"; exit 1; }
route -n add -inet6 -host 2001:db8:aaaa:bbbb:cccc:dddd:eeee:77 ::1 > /dev/null || { echo "FAIL: IPv6 host route"; exit 1; }
if [ -n "$gw6" ]; then
  route -n add -inet6 -net 2001:db8:9::9/128 "$gw6" > /dev/null || { echo "FAIL: IPv6 /128 route"; exit 1; }
fi
rec tun-iface tun0; back
# each deleted as it was added, then looked for: one still in a table
# fails the recording (the next case would hold it)
route -n delete -host 192.0.2.77 > /dev/null
if [ "$os" = freebsd ]; then
  route -n delete -net 198.51.100.9/32 > /dev/null
else
  route -n delete -net 198.51.100.9 -netmask 255.255.255.255 > /dev/null
fi
route -n delete -net 203.0.113.0/24 > /dev/null
route -n delete -inet6 -host 2001:db8:aaaa:bbbb:cccc:dddd:eeee:77 > /dev/null
[ -z "$gw6" ] || route -n delete -inet6 -net 2001:db8:9::9/128 > /dev/null
left=$(netstat $w -f inet | awk '{ print $1 }' | grep -xE '192\.0\.2\.77|198\.51\.100\.9(/32)?|203\.0\.113(\.0)?/24'
  netstat $w -f inet6 | awk '{ print $1 }' | grep -xE '2001:db8:aaaa:bbbb:cccc:dddd:eeee:77|2001:db8:9::9(/128)?')
[ -z "$left" ] || { echo "FAIL: routes not removed: $left"; exit 1; }
route -n delete default && route -n add default 10.8.0.1
rec tun-peer tun0; back

ifconfig wg0 destroy; ifconfig tun0 destroy
[ "$(route -n get default | awk '$1 == "gateway:" { print $2 }')" = "$gw" ] || { echo "FAIL: default gateway not $gw"; exit 1; }
# a key could only be here if one had been made: none is, and any line naming
# one is masked all the same
find p2p -type f -exec sed -i.bak -E 's/(wgpubkey|wgkey|public-key|private-key|pubkey)[[:space:]]+[A-Za-z0-9+\/=]+/\1 [masked]/' {} +
find p2p -name '*.bak' -delete
for f in $(find p2p noroute -type f | sort); do echo "== $f"; cat "$f"; done
