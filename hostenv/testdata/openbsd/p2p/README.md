# Default route over a point-to-point link (openbsd)

Recorded by `.github/bsdp2p/record.sh` (workflow `bsd-p2p`) in a throwaway
OpenBSD 7.9 (7.8 printed the same lines, but for netstat's counters and wg0's wgport, random each time) VM on a GitHub runner (S-447-2). Each case
is `route -n get default` (`route4.out`), `route -n get -inet6 default`
(`route6.out`, `route6.err`, `route6.exit`: no IPv6 default route) and `ifconfig` of the
interface:

- `wg-iface`: the default route out of a WireGuard interface (wg0): no
  gateway line.
- `tun-iface`: the default route out of a tun interface set point-to-point
  (`inet 10.8.0.2 --> 10.8.0.1`): no gateway line.
- `tun-peer`: the default route to the tun link's far end, as ppp(8) adds it
  (its HISADDR): `gateway: 10.8.0.1`.

Limits: nothing was dialed. tun stands in for PPP (the same point-to-point
shape); ppp(8) and pppoe were not run, so their own output is not here. wg0
was made with no key and no peer, so no key, public or private, can be in
these files (the script masks any line naming one all the same, and the files
were scanned with gitleaks before commit).

Routing tables (2026-12-13, PR #500, run 49059250049): `netstat4.out` and
`netstat6.out` are `netstat -rn{W} -f inet` and `-f inet6` (FreeBSD with
`-W`, as Shentu reads it), both exit 0 with nothing on stderr. 7.8 printed the same routes. Spaces at the ends of OpenBSD's lines are dropped. In
`tun-iface` the recorder added these routes by hand before recording, and
removed them after:

- `route -n add -host 192.0.2.77 <the VM's gateway>`;
- the VPN server's route as OpenVPN writes it: FreeBSD `route -n add -net
  198.51.100.9/32 <gateway>` (printed `198.51.100.9 UGHS`), OpenBSD `route -n
  add -net 198.51.100.9 <gateway> -netmask 255.255.255.255` (printed
  `198.51.100.9/32 UGS`, no H);
- a network beside them, `203.0.113.0/24` through the same gateway;
- `2001:db8:aaaa:bbbb:cccc:dddd:eeee:77` through `::1`.

The VM has no IPv6 default gateway, so no IPv6 route through a real gateway
was recorded: the IPv6 route through `::1` shows only that netstat prints a
long address whole; how such a route through a gateway prints is not
proven here. Only the commands were run as OpenVPN writes them: OpenVPN
itself, ppp(8) and pppoe were not. The VM's own addresses (192.168.122.0/24,
QEMU's) are the only others.
