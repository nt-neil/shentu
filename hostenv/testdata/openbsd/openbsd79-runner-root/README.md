# openbsd79-runner-root: recorded in a throwaway OpenBSD 7.9 VM, as root

Recorded by the `openbsd` workflow (`./hostfacts -record fixture` as root) in
an OpenBSD 7.9 amd64 VM (GENERIC.MP) that `vmactions/openbsd-vm` (pinned
commit f1ca8bc8ecc5b6ef7218e5b914836e067e1546d3, tag v1.4.9) starts with
QEMU on a GitHub ubuntu-24.04 runner, on branch plat-obsd-o2b (0814d646), run 47898872205.
Before recording the job started `nc` copied as `/tmp/my daemon`, listening
on TCP 4446 (IPv4), TCP 4447 (IPv6) and UDP 4448, so fstat lists a name with
a space. The VM was renamed `shentu-ci` before recording: its image name
`openbsd`, masked as a host name, would also rename the collector's paths.
Before recording the job also installed `png` from the release directory
(png-1.6.58; -stable has 1.6.59), so `pkg_add -u -n -v` names one update;
the image lacks errata 040 to 065, which `syspatch -c` lists. Both ask the
mirror (cdn.openbsd.org) and are recorded as answered. The kernel erratum
check reads `kern.osversion` and the stat of the relink objects' `vers.o`
(ctime 2026-10-20, the image's: none installed since the boot); the job
ran syspatch only after recording.
The job also wrote one failed SSH login to authlog with logger, from a
documentation address (203.0.113.9); the fixture holds it masked
(198.51.100.6), and the job checks that neither the manifest nor any blob
(unpacked from blobs.tgz) holds 203.0.113.9.

Masked by the recorder: the VM's address (as 10.0.0.1), its gateway (10.0.0.x),
the NTP servers and other public peers (198.51.100.x) and root's authorized
key (the action's own, as a placeholder key). authlog's other lines are the
image's: its host name `openbsd`, the action's logins, and the fingerprint
of the image builder's SSH key (not ours, not GitHub's). fstat's TCP control
block addresses are kernel addresses of this VM, kept as written. Every blob
was read before it was added; none holds an account, host name, internal
address or token of ours or GitHub's.

What is on the host and not ours: the action's packages (rsync, sshfs-fuse,
python and what they need) and its sshd settings (root login, empty
passwords and password login allowed, StrictModes off, AcceptEnv *). The
survey's Linux reads (dpkg-query, rpm, nft, /proc) were refused or found
nothing; they are recorded as such. The Linux PAM walk is not made on
OpenBSD (it has no PAM).
