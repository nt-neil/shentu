# freebsd14-runner-root: recorded in a throwaway FreeBSD 14.5 VM, as root

Recorded by the `freebsd` workflow (`./hostfacts -record fixture` as root) in
a FreeBSD 14.5-RELEASE amd64 VM that `vmactions/freebsd-vm` (pinned commit
811efaaac0668df8bfb8308c3ec997b5ab50037b) starts with QEMU on a GitHub
ubuntu-24.04 runner, at the head of PR #388 (8b8cccf6), run 47643297892.
The VM was renamed `shentu-ci` before recording: its image name `freebsd`,
masked as a host name, also changed `/bin/freebsd-version` in the command
keys.

Masked by the recorder: the VM's address (as 10.0.0.1) and root's
authorized key (the action's own, as a placeholder key). Every blob was
read before it was added; none holds an account, host name, internal
address or token of ours or GitHub's.

What is on the host and not ours: the action's packages (rsync, fusefs-sshfs,
python312 and what they need) and its sshd settings (root login, empty
passwords and password login allowed, StrictModes off). The survey's Linux
reads (dpkg-query, rpm, nft, /proc/net, PAM folders) were refused or found
nothing; they are recorded as such.
