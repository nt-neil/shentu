Recorded on a GitHub-hosted macOS runner (job `install`, step "block_ip
with pf", 2026-12-13) from the pf live test's log, as run as root:

- `route4.out`: `/sbin/route -n get default`, standard output, exit 0.
- `route6.err`: `/sbin/route -n get -inet6 default`, exit 0 with no
  output but this line: the runner has no IPv6 default route.
- One trailing space at the end of `route4.out` is dropped.

The runner's own private gateway address only; no other host's data.
