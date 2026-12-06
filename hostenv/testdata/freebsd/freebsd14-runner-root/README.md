# freebsd14-runner-root: recorded in a throwaway FreeBSD 14.5 VM, as root

Recorded by the `freebsd` workflow (`./hostfacts -record fixture` as root) in
a FreeBSD 14.5-RELEASE amd64 VM that `vmactions/freebsd-vm` (pinned commit
811efaaac0668df8bfb8308c3ec997b5ab50037b) starts with QEMU on a GitHub
ubuntu-24.04 runner, at the head of PR #392 (bac7110b), run 47693878541.
Before recording the job started `nc` copied as `/tmp/my daemon`, listening
on port 4446 of an IPv4-and-IPv6 socket (`net.inet6.ip6.v6only=0`), so
sockstat lists a name with a space on a `tcp46` line.
The VM was renamed `shentu-ci` before recording: its image name `freebsd`,
masked as a host name, also changed `/bin/freebsd-version` in the command
keys.
For pkg audit the job fetched the vulnerability database (`pkg audit -F`)
and registered a sudo 1.8.31 by name and version only (`pkg register -M`,
no files), so the audit lists an advisory on CISA's KEV list
(CVE-2021-3156). pkg audit's answer keeps the VuXML ids (public advisory
ids, not this machine's).

Masked by the recorder: the VM's address (as 10.0.0.1) and root's
authorized key (the action's own, as a placeholder key). `/etc/nsswitch.conf`
is kept as written ("passwd: compat" names a database). Every blob was
read before it was added; none holds an account, host name, internal
address or token of ours or GitHub's.

What is on the host and not ours: the action's packages (rsync, fusefs-sshfs,
python312 and what they need; python312 and zstd have VuXML entries) and its
sshd settings (root login, empty passwords and password login allowed,
StrictModes off). The survey's Linux
reads (dpkg-query, rpm, nft, /proc/net) were refused or found nothing; they
are recorded as such. The Linux PAM walk is not made on FreeBSD.
