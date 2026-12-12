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
