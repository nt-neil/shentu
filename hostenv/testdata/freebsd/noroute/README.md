What `route -n get default` and `route -n get -inet6 default` print when a
family has no default route: FreeBSD 14.5 VM on a GitHub runner (S-501-1;
2026-12-13, PR #504, run 49081748058, `.github/bsdp2p/record.sh`).

- `route4.*`, `route6.*`: read with `setfib 1` after `sysctl net.fibs=2`
  (FIB 1 has no routes at all), so the VM's own routes were not changed.
- `main6.*`: the main table's IPv6 read (the VM has no IPv6 default route),
  the same as `route6.*` word for word, so an empty FIB prints what a host
  with no default route prints. Also the same as `../p2p/*/route6.*`.

IPv4 and IPv6 print the same line on stderr, `route: route has not been
found`, with nothing on stdout, and exit 255.
