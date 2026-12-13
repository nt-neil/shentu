What `route -n get default` and `route -n get -inet6 default` print when a
family has no default route: OpenBSD 7.9 VM on a GitHub runner (S-501-1;
2026-12-13, PR #504, run 49081748058, `.github/bsdp2p/record.sh`). OpenBSD
7.8 printed the same, file for file.

- `route4.*`, `route6.*`: read with `route -T 1` (routing table 1, made by
  `ifconfig lo1 rdomain 1`, has no default route), so the VM's own routes
  were not changed.
- `main6.*`: the main table's IPv6 read (the VM has no IPv6 default route),
  the same as `route6.*` word for word, so an empty table prints what a host
  with no default route prints. Also the same as `../p2p/*/route6.*`.

IPv4 and IPv6 print the same line on stdout, `get net default: not in
table` (`net default` for IPv6 too), with nothing on stderr, and exit 1.
