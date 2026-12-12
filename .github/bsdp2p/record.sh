#!/bin/sh
# S-447-2: what route -n get default (Shentu's read of the default gateways
# for block_ip's anti-lockout) prints when the default route goes out of a
# point-to-point link, in a throwaway BSD VM (CI only: it changes routes).
#   wg-iface  default route out of a WireGuard interface (no gateway address)
#   tun-iface default route out of a tun interface set point-to-point (no gateway)
#   tun-peer  default route to the tun link's far end, as ppp(8) adds it (HISADDR)
# Limits: no dialing. tun stands in for PPP (same point-to-point shape); ppp(8)
# and pppoe were not run, so their own output is not here. wg0 has no key and
# no peer: none is made, so none can be recorded. Output: p2p/<os>/<case>/.
set -u
os=$(uname -s | tr 'A-Z' 'a-z')
O=p2p/$os
mkdir -p "$O"
gw=$(route -n get default | awk '$1 == "gateway:" { print $2 }')
[ -n "$gw" ] || { echo "no default gateway to put back"; exit 1; }
echo "default gateway before: $gw"
rec() { # case
  d=$O/$1; mkdir -p "$d"
  route -n get default > "$d/route4.out" 2> "$d/route4.err"; echo $? > "$d/route4.exit"
  route -n get -inet6 default > "$d/route6.out" 2> "$d/route6.err"; echo $? > "$d/route6.exit"
  ifconfig "$2" > "$d/ifconfig.out" 2>&1
  netstat -rn -f inet > "$d/netstat4.out" 2>&1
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
rec tun-iface tun0; back
route -n delete default && route -n add default 10.8.0.1
rec tun-peer tun0; back

ifconfig wg0 destroy; ifconfig tun0 destroy
[ "$(route -n get default | awk '$1 == "gateway:" { print $2 }')" = "$gw" ] || { echo "FAIL: default gateway not $gw"; exit 1; }
# a key could only be here if one had been made: none is, and any line naming
# one is masked all the same
find p2p -type f -exec sed -i.bak -E 's/(wgpubkey|wgkey|public-key|private-key|pubkey)[[:space:]]+[A-Za-z0-9+\/=]+/\1 [masked]/' {} +
find p2p -name '*.bak' -delete
for f in $(find p2p -type f | sort); do echo "== $f"; cat "$f"; done
