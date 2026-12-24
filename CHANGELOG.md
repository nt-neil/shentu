# Changelog

Each release has one section: `## vX.Y.Z — YYYY-MM-DD` (or `## vX.Y.Z (unreleased)`).
The website (`go generate ./cmd/sitegen`) reads this file. The rules added or removed in
a release are not written here: they are worked out from the rule snapshots in
`docs/site-src/rules-history/`. `CHANGELOG.zh-TW.md` holds the same releases in Traditional
Chinese for the zh-TW pages; keep the two in step.

## v0.6.0 (unreleased)

- npm aliases in package-lock.json ("old-minimist": "npm:minimist@1.2.5") are now checked under the
  package's real name and version; before, OSV was asked about the alias, so a vulnerable package
  could go unreported. The alias is given too, so it can be found in the lock file; where the same
  version is installed under its own name as well, both are said. This covers package-lock.json
  and npm-shrinkwrap.json (lockfileVersion 1 to 3); yarn.lock and pnpm-lock.yaml are not supported yet.
- What a lock file leaves unchecked is now said. In requirements.txt and Pipfile.lock, entries without
  a version to check (a requirements.txt line without `==`, a git, URL, local or editable install)
  are counted, and a file with nothing pinned is listed as not checked; before, it looked like a file
  with no vulnerabilities. Files a requirements.txt takes in with `-r` or `-c` are still not read
  unless they are named requirements.txt themselves. Paths that could not be read while looking for
  lock files are named, and so are those with folders below the 6th level, which are not looked into.
- npm-shrinkwrap.json is now checked like package-lock.json. Where both are in one folder both are read,
  and a package in the same version in both is reported once, with package-lock.json. A Pipfile.lock's own
  categories are checked besides `default` and `develop`.
- Vulnerability checks against OSV: one malformed entry no longer spoils the rest. Packages whose name
  or version is not one of their ecosystem's (an empty name, a git URL, a branch such as dev-master)
  are left out, counted and said as not checked; before, an empty or very long name made the whole
  batch fail, and a branch or URL was matched to advisories that did not apply. When OSV refuses a
  batch, the packages it refuses are found and named, and the others are still checked; an answer
  with results missing is an error, not "no vulnerabilities". Advisories past the first page are now
  read for application packages too. A gem with a platform (nokogiri 1.15.0-x86_64-linux) is looked
  up by its version, and a Go module without a path (go4.org) is no longer left out. A lock file that
  is empty, damaged, over 20 MiB or cannot be read is listed as not checked, where it used to look
  like one with no packages. yarn.lock, pnpm-lock.yaml, bun.lock, bun.lockb, uv.lock, pdm.lock and
  Cargo.lock, which are not supported yet, are listed the same way; before, nothing said so.
  At the limit of 100 lock files, the paths with more of them are named.
- PHP: a value `printf` or `sprintf` writes only as a number (`%d`, `%u`, `%f`, `%x`, `%e` and the
  other numeric conversions, with any flags) no longer counts as input in the text, when the whole
  format is written in the code. The format may also be given through `__()`, `_x()`, `esc_html__()`,
  `esc_attr__()`, `_n()` or `_nx()`, when their strings agree and their other arguments are literals (the
  count of `_n()` and `_nx()` may be anything), or be a variable of the function that is only ever set in
  ways the scan follows (not through a reference, `global` or `extract()`).
  `printf('%d items', $_POST['n'])` and `mysqli_query($c, sprintf('... WHERE p > %05.2f', $_GET['p']))` are no
  longer reported. A value also written with `%s` or `%c`, a format that holds input or a part not
  written out, a translation given other values (Laravel's `__('%d :name', ['name' => $x])`), a spread
  (`...$a`) and a placeholder PHP does not take still count as before.
- `python-ldapi-filter`: Flask's `request.authorization` (the Basic auth user name and password as the
  client sent them) is now read as input, so `'(uid=' + request.authorization.username + ')'` in an
  LDAP search filter is reported. Also reported now: python-ldap's `search`, `search_s`, `search_st`,
  `search_ext` and `search_ext_s` with the filter given as `filterstr=`, and `search(base, ldap.SCOPE_...,
  filter)`. `escape_rdn()` no longer counts as escaping a filter: it escapes a DN and leaves `*`, `(` and
  `)` as they are.
- New rule `php-sqli-adodb-pg-insert-id` (CVE-2025-46337): request input passed to ADOdb's
  `pg_insert_id()` as the table or column name is reported. ADOdb before 5.22.9 put both into the SQL
  unescaped. The rule does not read the installed ADOdb version, so a project already on 5.22.9 or
  later still sees it (as info). The fix is to upgrade, or to check the names against a fixed list.
- PHP: an SQL or NoSQL finding on a method such as `->where()` or `->find()` is no longer reported when the
  project itself declares that method and nothing in it names the library the rule is about (Yii, Joomla,
  CodeIgniter, Drupal, Doctrine, MongoDB). Files checked on their own now follow this too, not only calls
  followed across files. How many were left out is in `injection_findings_own_method`. Limit: when only part of a
  project is audited and the library comes from code outside it, such a finding may be missing. With a
  `composer.json`, `composer.lock` or `vendor/` in a folder above, files checked on their own keep these
  findings, and calls followed across files are judged as before; without one, audit the project's top folder.
- Webmin: CVE-2026-156569 (up to 2.680; no release fixes it yet) is now checked, from Webmin's own
  files in `/etc/webmin`. A Webmin in the range is a warning when it accepts PAM conversation logins
  (`pam_conv`) from users only PAM knows (`pamany`): anyone who reaches it can then log in without a
  password. The advice is to turn `pamany` or `pam_conv` off, or to let only trusted addresses reach
  Webmin, not to upgrade. Otherwise it is an info line saying what the configuration lacks. Before
  2.680, `pam_conv` alone is a warning of its own: a login request can give root (webmin.com/security),
  and there the advice is to upgrade to 2.680 first. A version or `miniserv.conf` that cannot be read
  is said to be not checked. `miniserv.users`, which holds password hashes, is not read.
- AI and MCP tools that serve without authentication are now reported when they listen beyond
  127.0.0.1, from their process's command line and environment: mcp-python-interpreter (it has no
  authentication; CVE-2026-155815) and gpt4free: its API (`api`, `dev`, `tray`, or no mode named) when
  no G4F_API_KEY or --g4f-api-key is seen, and its `gui` and `mcp --http`, which have no key to set
  (CVE-2026-156570, which upstream has not confirmed, is named as a report, not as fact). A key in the
  `.env` file of gpt4free's cookies folder is not looked at, and the line says so. All interfaces or a
  public address is a warning, a local network address an info line, and whether a firewall blocks it is
  said to be unchecked. Only whether a key is set is looked at; no key or other environment value is
  read out. Not checked, and said so in an info line: listeners whose program cannot be read (without
  root), and what runs in the containers whose ports Docker publishes. On macOS a process's
  environment cannot be read, so whether G4F_API_KEY is set there is said to be unknown, and the
  containers of Docker Desktop are not seen. Windows, FreeBSD and OpenBSD are not covered.
- VNC: a VNC server (Xvnc, Xtigervnc, x11vnc, wayvnc, KasmVNC, krfb, gnome-remote-desktop's VNC, QEMU
  with `-vnc` and others) or a container's VNC port (5900 to 5999) that Docker publishes is now reported
  when it listens on more than 127.0.0.1. All interfaces or a public address is a warning; a local
  network address (10.x, 172.16-31.x, 192.168.x) or one of Tailscale's or a carrier's network
  (100.64.0.0/10) is an info line. Whether a firewall blocks the port is not looked at, and the line
  says so instead of saying it can be reached; for Docker it adds that ufw's rules do not filter
  published ports. When the program on such a port cannot be read, as without root, the line says it was
  not checked. Not seen: containers' ports when Docker runs with `userland-proxy: false`, macOS's own
  Screen Sharing, and Docker Desktop's containers. Windows, FreeBSD and OpenBSD are not covered. The advice is
  to listen on 127.0.0.1 and use an SSH tunnel; Khoj's computer container before 2.0.0 (CVE-2026-156964)
  is named as one that publishes VNC with a fixed password.
- LXD (snap): the Critical and High advisories of 2026-12-01 and 2026-12-18 (27 CVEs, CVSS up to
  9.9) are now checked against the version in `/snap/lxd/current/meta/snap.yaml`, each CVE with its
  own fixed version per branch (4.0, 5.0, 5.21, 6.10): a 5.21.10 is reported only for those fixed in
  5.21.12. A release between the supported branches (5.1 to 5.20, 6.0 to 6.9) is reported as
  affected with no fix in its own branch; 3.x, whose branch gets no fixes, is said to be unknown.
  The Critical and High ones of 2026-11-26 and CVE-2026-141355 (2026-12-03) are not listed; the
  versions advised fix them too. Most need a user LXD restricts, so it is a warning only when one
  may be there: LXD listens beyond 127.0.0.1 on its API's default port (8443), or lxd-user's socket
  lets in users who cannot open LXD's main socket (members of its group outside the main socket's
  group; lxd-user gives them a confined project, while the main socket's group has full access
  anyway). Otherwise it is an info line. The advice names the fixed version and says to run snap
  refresh lxd and, if the version stays below it, to wait for the channel to receive it.
  CVE-2026-140085 (6.10 before 6.10.2) needs only a local account on Ubuntu, so there it is a
  warning by itself. A proxy device's port, DNS (53) and BGP (179) are not taken for LXD's API;
  another port of LXD's may be its API, metrics or storage buckets, which is said to be unknown.
  When the listeners' programs (without root), the sockets or the account files cannot be read, it
  is said to be unknown. The deb package (Ubuntu 18.04's 3.0) is not checked here.
- `app_vulns`: globally installed npm packages (`npm install -g`) are now checked against OSV, as
  the Python packages in site-packages are. They come with no lock file, so they were not checked
  before. The folders read are the system's (`/usr/lib/node_modules`, `/usr/local/lib/node_modules`,
  Homebrew's; one that is a symlink, as on Fedora, is followed to a folder only root can write to) and,
  under the app paths, nvm's and `~/.npm-global`; each package's `package.json` gives its name and
  version, and the packages it brings along in its own `node_modules` are checked too: for those the
  advice is to update the package that brings them, such as npm itself. One being exploited (CISA KEV)
  is pushed by the patrol. Linked packages (`npm link`), names and versions that are not npm's,
  unreadable folders and `package.json` files and folders past the limits are listed in `partial`.
  Not covered: the global folders of Linuxbrew, fnm, volta, asdf, pnpm and yarn, and Windows'
  `%APPDATA%\npm`.
- Listening ports on Linux: when the tables in `/proc/net` cannot be read, wholly or in part (IPv4's
  but not IPv6's), the survey and the daily report now say once that what is open to the network was
  not checked, or only in part, and the patrol leaves its list of known ports as it was. Before, the
  host looked as if nothing listened. What can be read is still checked. Without root, ports whose
  program cannot be seen are said too, and `listening_ports` names the tables that are missing. On
  FreeBSD and OpenBSD, the survey, the daily report and `listening_ports` now say that this release
  does not support checking the listening ports there yet; before, they showed none.
- nginx: CVE-2026-137663 and CVE-2026-141135 (both fixed in 1.31.11 and 1.30.9) are now judged by the
  configuration. They are a warning when it makes subrequests (ssi, add_before_body or add_after_body,
  auth_request, mirror, slice, or a cache's background update such as proxy_cache_background_update)
  or serves HTTP/3 with OCSP (listen ... quic with ssl_stapling, or ssl_ocsp with client
  certificates), and an info line as before otherwise.
- PHP's Apache module is now also found on Alpine (`/usr/lib/apache2/mod_php83.so` from php83-apache2)
  and on Windows (the `php8apache2_4.dll` that Apache's `LoadModule php_module` names), so the two CVEs
  in the module are reported there too.
- PHP 8.2: php.net's security support for 8.2 ends on 2026-12-31. From 2027-01-01 a PHP 8.2 not
  installed from the distribution is reported as a branch php.net no longer fixes, as 8.1 and older
  are. One older than 8.2.37 keeps its CVE warning, which now advises moving to a branch that is
  still fixed instead of to 8.2.37. The distribution's 8.2 is still judged by its advisories.
- PHP and nginx versions: PHP's fixes of 2026-12-17 (15 CVEs, in 8.2.37, 8.3.38, 8.4.29, 8.5.14 and
  8.6.1) and nginx's of 2026-11-23 (CVE-2026-132779, in 1.31.10 and 1.30.8) and 2026-12-09 (6 CVEs,
  in 1.31.11 and 1.30.9) are now checked. PHP's Apache module (libphp) is now found too: the two
  CVEs in it are reported for a PHP that has it, not for php-fpm or php-cgi alone.
  Before, PHP 8.6.0 and the releases fixed on 2026-11-19 (8.2.36, 8.3.37, 8.4.28, 8.5.13) were
  reported as not affected, and so were nginx 1.30.7, 1.30.8, 1.31.9 and 1.31.10. Each release of
  fixes is checked against its own fixed versions: 8.2.36 is not reported for the CVEs of
  2026-11-19. The advice now names PHP 8.6.1 and nginx 1.31.11 and 1.30.9; PHP 8.1 and older are
  still reported as branches php.net no longer fixes.
- PHP: scanning a file whose functions call one another a lot is faster again. Since v0.5.9, a test file
  of 30 mutually recursive functions took about 3 times as long as before; now about 1.5 times.
- Linux without nftables (Ubuntu 20.04 ships without it): `block_ip` now blocks with ipset. Each
  block is an entry with a timeout in shentu's sets `shentu4` and `shentu6`, so the kernel ends it on
  time; shentu's own iptables chain `SHENTU`, jumped to from the first rule of `INPUT`, drops what
  they hold. It works with legacy iptables and with iptables' nf_tables build, and beside ufw: tested
  on Ubuntu 20.04 (legacy) and Debian 11 (nf_tables), where blocks held through ufw's reload and
  through its disable and enable. It refuses, saying what to install, when firewalld is running (its
  reload removes these rules), when ipset or iptables is not installed, or when it cannot tell which
  iptables this is; when a step fails, what was made is taken away again, so nothing is left half
  made. The reply's `backend` says `ipset` (or `nftables`) and `ends` that the block ends on time.
  Not tested yet: what happens to these blocks after a restart, and whether ipset is installed by
  default on Ubuntu 20.04 and Debian 11. With legacy iptables, an IPv6 address is refused while the
  kernel's IPv6 filter module is not loaded. A block longer than ipset allows (about 596 hours) is
  refused, not cut short. Hosts with the bot: `shentu setup`
  (interaction 3 or 4) now also gives the bot service `CAP_NET_RAW`, which legacy iptables and
  iptables' set match need; run `sudo shentu setup` again to get it. The installer no longer says
  `block_ip` will not work where iptables and ipset are installed. Hosts with nftables installed
  are unchanged.
- Linux with OpenRC (Alpine): Shentu's services can now be installed. The guided setup, or
  `sudo shentu service install` (and `--bot`), puts the patrol and the daily report in root's
  crontab and the bot in `/etc/init.d/shentu-bot`, which is started again 30 seconds after it ends;
  `sudo shentu service uninstall` takes them out again, and with them `block_ip`'s ipset chain and
  sets (the blocks still in place end then, and it says how many). They run as a new `shentu`
  account with only the permissions the systemd services have, and check that before they run;
  commands typed as root run as that account too. Installing the services stops and says why where
  a `shentu` account that can log in is there already, or `state_dir` is another folder. Wider than with systemd: the network families
  are not limited and `/tmp` is not private. SSH logins there are taken as unverified by `block_ip`
  (they come from the system log file). From Alpine 3.25 the default kernel works only with iptables'
  nf_tables build (Alpine's own `iptables` package); legacy iptables was tested in a container only.
  Tested in an Alpine 3.20 container booted with OpenRC; a real Alpine host and a restart are not
  tested yet. Other inits (SysV, runit) are still refused.
- Linux without systemd: after a patrol removed the pairing of a Telegram bot that is no longer the
  notification channel, the daily report gives the command that turns the bot off with OpenRC, or, where
  no service runs it, says to stop the bot if you run it yourself.
- Telegram bot: when it is stopped while Telegram cannot be reached, it ends at once.
- When Shentu's action log (`log.jsonl`, which also counts AI usage) cannot be written, the patrol's
  report and `shentu usage` now say so. Before, nothing said it, and the monthly AI budget did not
  count what was used. When it cannot be read, `shentu budget` now says that and why; before, it
  showed only what it had read, as 100% used.
- Linux with OpenRC, if you run `shentu patrol` as root from a schedule of your own: when
  `/var/lib/shentu` is a link or is not root's, the patrol now stops, and says why and what to do on
  its output and in the system log (`shentu patrol did not run`). Before, it ran and wrote there. A
  `state_dir` elsewhere is not affected.
- Linux with neither systemd nor OpenRC running (a system with runit or SysV init, a container):
  the installer now stops before installing anything and says so. Before, it installed the program and
  its settings and then failed at the services, leaving a half-made install (tested on Alpine 3.20
  and Debian 12). `SHENTU_NO_SERVICE=1` now installs Shentu without its services, for you to run
  `shentu patrol` and `shentu patrol --daily` from your own scheduler. `yes` and `true` work as `1`
  does; any other value (`on`, for example) stops the installer before it installs anything. Where
  Shentu's services were installed before, they are left as they are, and the installer says that
  a running bot keeps the old program until it is restarted.
- When the model's answer is cut off mid-way (the connection reset), the error now says the
  connection failed (`LLM answer cut off`) instead of calling it an unexpected answer. For a model
  on this host it no longer quotes the part of the answer that arrived.
- FreeBSD and OpenBSD: when `route` prints its no-default-route line but exits with a code other
  than the one measured, or prints a route beside that line, `block_ip` now refuses to block. The
  codes measured are 255 on FreeBSD 14.5 and 1 on OpenBSD 7.8 and 7.9; other FreeBSD releases are
  not measured yet, and a different code there is refused too. Before, the line was read and the
  exit code was not.
- Amazon Linux: when a repository's metadata gives no checksum for its advisories, `package_vulns`
  no longer reads them unchecked: the main repository fails the check, and an amazon-linux-extras
  topic is listed as not checked. Tested on Amazon Linux 2023 and 2 (extras topics included): every
  repository with advisories gives a checksum.
- FreeBSD and OpenBSD: `block_ip` now refuses when `route` prints a "no default route" line that is
  not the exact line recorded on that system (for example, with extra text before or after it).
  FreeBSD no longer accepts "not in table", which it has never been seen to print.
- macOS, FreeBSD and OpenBSD: `block_ip` now refuses when `route` says a family has no default
  route but prints other lines beside it, naming the first. Before, those lines were ignored and the
  family was taken to have no default gateway to keep.
- FreeBSD and OpenBSD: `block_ip` with the default route out of a point-to-point tun link and no
  gateway now blocks, keeping that link's far end and every route to one address through a gateway
  on another interface (a VPN client's route to its server, written as a host or as /32, the way
  OpenVPN adds it) from being blocked. Before it refused every address. WireGuard, a link whose far
  end cannot be read, a routing table that cannot be read or is not understood, or more than 64 such
  routes: refused, as before.
- macOS: `block_ip` now refuses when the default route names no gateway address (a VPN's utun
  interface), as on FreeBSD and OpenBSD, naming the interface. Before, macOS took it as no default
  gateway and blocked anyway: the link's far side could be blocked, cutting the host's own connection.
- Oracle Linux 7, 8, 9 and 10: `package_vulns` now checks installed packages, against the advisories
  (ELSA) Oracle publishes on yum.oracle.com: every repository the host enables there (or on one of
  Oracle's regional yum servers) is read, such as BaseOS, AppStream and UEK. Before, Oracle Linux said
  "cannot tell" and checked nothing. A package from a module stream (nodejs:20) is matched to its own
  stream's fixes only. If the base repository cannot be read the check fails and says so; another
  repository that cannot be read is named, the rest still checked. A host with no enabled repository on
  yum.oracle.com (ULN, its own mirror), its base repository not enabled, or a repository address naming a
  variable not set, gets "cannot tell" with the reason, never "no vulnerabilities". Oracle Linux 7's
  public advisories have had no new ones since 2024-12, so the daily report says its public fixes have
  stopped and later fixes come only with Oracle's extended support.
- Red Hat Enterprise Linux 10: `package_vulns` checks installed packages against Red Hat's advisories
  in OSV, those of every minor release of RHEL 10, so a fix that comes with a later minor release than
  the host's is reported too. Limit: a host kept on an earlier minor release with Extended Update
  Support (EUS) is checked the same way, so a package already fixed through EUS may still be reported;
  the answer and the daily report say so.
- Red Hat Enterprise Linux 7: `package_vulns` now checks installed packages, against Red Hat's
  advisories for the host's product (Server, Workstation, Client or Compute Node, from os-release) and
  those of Red Hat's Extended Life Cycle Support (ELS). Before, RHEL 7 said "cannot tell" and checked
  nothing. RHEL 7's maintenance support ended on 2024-06-30: the advisories since are ELS's, so an
  advisory found only there is listed in `fix_only_extended_support` (its fix comes with that
  subscription; whether the host has it is not read), and the daily report says the host is past its
  maintenance support and how many fixes are only in extended support. If either query fails, the
  check fails and says so. CentOS Linux 7 is still not checked; its "cannot tell" now also says that
  its support ended on 2024-06-30.
- Fewer false positives from `php-xss-echo-script`: `sanitize_key()` is now one of its sanitizers, as
  it already is of `php-xss-echo-html` and `php-xss-echo-attribute`. It keeps only lowercase letters,
  digits, `_` and `-`, so no quote, backslash, `<` or bracket is left to end a string or call anything
  in a script.
- The Telegram bot, `shentu setup` and notifications: when a message cannot be sent, the error says
  only why (for example timed out, the proxy did not answer, the connection was refused), no longer the proxy's or the far end's address. `shentu setup` says it in your language.
- Windows daily report: when the CISA KEV list could not be read, the report now says the missing
  fixes (the .NET Framework's included) were not checked against it, as on Linux. Before, the line was left out on Windows and an
  exploited fix could read only as "exploit code is public".
- `package_vulns` on rpm hosts (AlmaLinux, RHEL, Rocky Linux, Amazon Linux): an advisory found for
  several packages built from one source rpm (`glibc-common` and `glibc-devel`) counts once in
  `total_vulns` and `fix_available`; each package's entry still lists it. Before, it counted once per
  package, so these numbers may be smaller after upgrading: the counting changed, not the host. Two
  installed versions of a package (two kernels) still count separately; the subpackages of one kernel
  (`kernel-core`, `kernel-modules`) count once.
- Debian: when dpkg gives a signed package's `Built-Using` once per architecture (multiarch) and the
  lines differ, the package is named in `partial` with why. Before, the last line was taken.
- `package_vulns`: a package installed at two versions (two kernels) is two entries, each with the
  advisories found for its own version. Before, they were one entry named with the first version, and
  an advisory found for both versions was counted once. `actively_exploited` in each entry counts the
  ones found for that version only; before, every entry of the name showed the same number.
  `affected_packages` is now the number of package names affected: a package at several versions, or
  a source package looked up at the version other packages were built from, counts once.
- Debian: `package_vulns` checks the signed boot packages. `grub-efi-amd64-signed`, `shim-signed`,
  `shim-helpers-amd64-signed` and `fwupd-amd64-signed` are looked up as the source package and
  version their `Built-Using` names (`grub2` 2.06-13+deb12u2, `shim` 16.1-2~deb12u1, `fwupd-efi`
  1:1.4-1), which is what was signed; their own versions (1+2.06+13+deb12u2) are not their sources'.
  Before, each was named in `partial` on every Debian host with EFI. When the signed source's
  version differs from the unsigned package installed, both are looked up, and the entry found for
  the signed one says so in `via`. A package of a signing source whose `Built-Using` is empty
  (`shim-signed-common`, scripts only) is looked up by its own source. One whose `Built-Using`
  could not be read, or names several sources, is still named in `partial`.
- Node.js: the survey (every patrol) finds the node installed on Linux, macOS and FreeBSD (the
  official tarball under /usr/local or /opt, Homebrew, a distribution's or NodeSource's package, nvm
  in each home, and a running node) and warns when its major line is past its end of life, or when a
  security release of its line is out and it is older. Its version is read from the install's
  `node_version.h`, its package, or nvm's path; node is never run. When these give different
  versions, that node is not judged, and both versions are listed as not checked. A distribution's own package is
  left to its package check. The release data is read once a day from nodejs.org
  (`https://nodejs.org/dist/index.json`) and the Node.js release schedule
  (`https://raw.githubusercontent.com/nodejs/Release/main/schedule.json`), and kept; when neither
  can be read, the newer of the copy kept and the data built in (dated) is used, and the report
  says so. On Windows, node.exe is
  listed as not checked.
- Windows: a release MSRC revises after it came out (CVE-2026-105519, an exploited IIS flaw fixed
  out of band, was added to the December 2026 release two days later) is read again as soon as
  MSRC's list shows the revision, checked daily. Before, a server that had read that release kept
  its copy for up to a week and did not know of the fix until then. This holds for the two newest
  releases; older ones are still read again monthly, as MSRC revises them in batches. When reading
  a revised release again fails, the copy already read is used, and the report says so.
- PHP rules: a `global` variable every write of which gives it WordPress's `$wpdb` (`global $wpdb, $db;
  $db = $wpdb;`, `$db = &$wpdb`, `$GLOBALS['db'] = $wpdb`), in any file of the project, is `$wpdb` where
  a function declares it `global` and queries through it, so request input concatenated into such a
  query is reported; a property given `$wpdb` through a local (`$this->db = $db = $wpdb`) is too.
  Before, such a variable was not a sink. Any other write leaves it as it was: another value,
  `$GLOBALS[$k]` with a computed name, `extract()` or passing it to a function (which may change it by
  reference) in a function that declares it, a closure capturing it by reference (`use (&$db)`), a
  `foreach` target. A local or class property of the same
  name is not the global.
- Red Hat Enterprise Linux 8 and 9: `package_vulns` checks the installed packages against Red Hat's
  advisories in OSV (BaseOS, AppStream and CodeReady Builder; each package is looked up in all
  three). A package from a module stream (nodejs:18) is reported only its own stream's advisories,
  and one not from a module only the advisories not of a module: OSV lists a stream's advisory for
  every older version of the package, whatever its stream. An advisory whose stream could not be
  told is kept and said (partial). Before, RHEL's packages were not checked ("cannot tell"). CentOS is
  still not checked.
- Windows: when CISA lists CVE-2026-142748 (ASP.NET on the .NET Framework under IIS) as actively
  exploited, as it has since 2026-12-09, the patrol's finding for a server lacking its fix says so
  (it said only that exploit code is public), and `msrc_vulns`'s `role_cves` entry has
  `actively_exploited` (and `known_ransomware`). Before, the KEV check read only the operating
  system's missing fixes, which never include a .NET Framework one.
- Debian: `package_vulns` checks the kernel. Its image (`linux-image-amd64`) is built from the source
  package `linux-signed-amd64`, while Debian's advisories in OSV name the source `linux`: the kernel
  matched nothing, and nothing said so. It is now looked up as `linux` at the image's own version
  (6.1.194-1, which is `linux`'s; the signing package's is 6.1.194+1), as recorded on Debian 12
  and 13 with the kernel installed. The KEV check's cap of 300 now
  counts only the advisories whose CVEs have to be looked up: the kernel's hundreds of
  `DEBIAN-CVE-…` name theirs and are all checked.
- Rocky Linux, openSUSE and SUSE: `package_vulns` also looks each package up by its source package's
  name (rpm's `SOURCERPM`), as these distributions' advisories in OSV name only that. Before, a
  package installed without the one of its source's name (`glibc-common` or `openssl-libs` without
  `glibc` or `openssl`) was not found vulnerable. When rpm does not give the source names, the
  result says so (partial). AlmaLinux's advisories name every package: it is looked up as before.
- Release binaries are built with Go 1.27.5, which fixes four standard library vulnerabilities:
  GO-2026-7052, GO-2026-7051 and GO-2026-7049 (net/http) and GO-2026-7038 (encoding/json).
- FreeBSD and OpenBSD: release archives (`shentu_freebsd_amd64.tar.gz`, `shentu_freebsd_arm64.tar.gz`,
  `shentu_openbsd_amd64.tar.gz`, `shentu_openbsd_arm64.tar.gz`, in `checksums.txt` with the others)
  and `install.sh` for them: `shentu` goes in `/usr/local/shentu/bin`, root's alone, where
  `shentu service` runs it from, with a link in `/usr/local/bin`; settings in `/etc/shentu` (kept on
  an upgrade), state in `/var/lib/shentu`. Piped from the release, `install.sh` fetches with the base
  system's `fetch` (FreeBSD) or `ftp` (OpenBSD) and checks the archive with `sha256`. The patrols and
  the bot are installed by `shentu service install` (and `--bot`, `--pf`), with sudo on FreeBSD and
  doas on OpenBSD. On Linux and macOS, `install.sh` runs as before.
- A scoped IPv6 address (with `%zone`) in a login record counts as one source however its letters
  are written (`FE80::1%12` and `fe80::1%12`); before, it was counted as two in the login counts.
- The daily patrol's alert for repeated failed logins over 24 hours is pushed again within the
  cooldown when a source not pushed within it joins; sources already pushed are not, with more
  failures or with fewer sources left. Before,
  once the alert was pushed, a new source over the threshold waited for the cooldown to end.
- The daily report says a vulnerability feed it could not reach (MSRC, OSV, the CISA KEV list,
  Amazon Linux's ALAS) by a fixed reason only: a timeout, a failed name lookup, a proxy that could
  not be reached, a refused connection, TLS, or a failed connection. Before, the error was passed
  on as it came, with the address and port of a proxy or of this host, and went to Telegram with
  the report. A failed name lookup no longer names the host either.
- Windows: CVE-2026-145705 (MSRC: HTTP.sys information disclosure, December 2026, rated Important;
  not exploited, not publicly disclosed) is a warning in the daily patrol on a server with IIS installed
  (the W3SVC service, running or not) without the month's cumulative update: Windows Server 2019 KB5134640, 2022
  KB5133464, 2025 KB5134635 (or its hotpatch KB5134633). The text gives MSRC's title, its rating and
  the KB. Before, the missing update was only counted with the others. Nothing else is read: MSRC
  names no condition. Windows Server 2016 is not in MSRC's list.
- Windows: a confirmation answered through a pipe from Windows PowerShell 5.1 (`'y' | shentu chat ...`)
  was read as a refusal, since PowerShell starts what it pipes with a byte order mark. One leading
  mark is now ignored in `shentu chat`'s confirmations, `shentu bot pair` and `shentu bot approve`;
  every other answer reads as before.
- Windows: `shentu bot totp` answered by a script, which reads the key it prints and then writes
  the code to its input with a UTF-8 byte order mark in front (as Windows PowerShell 5.1 puts before
  what it sends to a program), read the code as wrong. One leading mark is now ignored; the code is
  checked as before.
- `[tools] block_max_per_hour` (default 30) and `block_max_per_day` (default 200): how many
  addresses Shentu itself may block for a remote request (Telegram: its buttons and its chat) in
  an hour and in a day, on every platform. Past either, the request is refused
  (`block_rate_limit`), nothing changed, saying when the next is allowed; at the cap the buttons
  still show, and pressing one is refused. `block_ip` at the server's terminal is counted but
  never refused. A block is counted once made (one that fails is not), an address blocked again
  within a day once. A count that cannot be read refuses Telegram's requests, saying how to
  repair it, and lets the terminal block with a warning; one that cannot be written refuses them
  until it can. The blocks whose count the bot itself could not write are counted then; those from
  the server's terminal, or from before the bot restarted, are not. On Windows a record held a
  moment by another program (an antivirus, the indexer) is tried again. A button refused for the
  cap or for the record is not spent: it can be pressed again. This limits only how many blocks
  Shentu makes, not any traffic; 0 is no cap.
- Linux: `block_ip` now also cuts the TCP connections already made with the address (`ss -K`).
  nft drops its packets from then on, but a connection made before was only paused and went on
  when the block ended (an idle SSH session included); deleting its conntrack entry did not end
  it. The reply says the connections were cut only when none is left after (read back with
  `ss`); otherwise it says they were not cut and why (no `ss`, `ss` could not check them after, or
  a kernel that cannot close them), in the Telegram reply too. An IPv6 address is given to `ss`
  in brackets.
  Connections inside containers' own network namespaces are not cut.
- `log_search` refusing a log because it is root's but sits in a folder another account owns (an
  nginx log folder made `www-data`'s, as on some older Debian hosts) now says which owners and how to
  read it: make the folder root's (`chown root`). That account could move a root file from elsewhere
  in its own tree into the folder, so such a file is still not read; a log owned by the folder's owner
  is read as before.
- FreeBSD, a first step: host facts on FreeBSD 14 (platform, memory and load, pkg's packages,
  accounts, processes, listening sockets from `sockstat`, sshd's settings and authorized keys).
  Patches, services, pf and sign-in events are said not collected yet. sshd settings not in its config are FreeBSD's own defaults (no root login, no
  `PasswordAuthentication`). Not run as root, processes and listeners are said partial (other users'
  may be hidden). An answer from pkg, sockstat, freebsd-version or ps that is empty or not understood
  is said unknown or partial, never read as none.
- FreeBSD: `package_vulns` checks the installed packages with `pkg audit` against FreeBSD's
  vulnerability database (VuXML) as the host keeps it, and marks those on CISA's KEV list. When pkg is
  missing, the database is missing, more than 7 days old (`pkg audit -F` fetches it; FreeBSD's daily
  security run does), not a regular file, under 1 MB or dated ahead of the clock, or pkg's answer is
  not understood, it says it cannot tell, never that nothing is vulnerable. The base system's patches
  are not checked yet.
- FreeBSD: `shentu service install|uninstall|start|stop|status [--bot]`, run as root. Cron runs the
  patrol every 30 minutes and the daily report at 09:00 (`/usr/local/etc/cron.d/shentu`); the bot runs
  under daemon(8) from rc.d (`/usr/local/etc/rc.d/shentu_bot`), started again 30 seconds after it
  ends. Logs go to `/var/log/shentu` (root's alone), rotated by newsyslog. The only system setting
  changed is `shentu_bot_enable` in `/etc/rc.conf`, written and removed with sysrc; uninstall removes
  the rest and keeps the logs. The binary must be root's alone, with every folder above it
  (`/usr/local/shentu/bin/shentu`), or install refuses it.
- FreeBSD: `ssh_logins` reads sshd's lines in `/var/log/auth.log` (not verified: anyone can add a line
  to it with logger, as to Linux's text logs). Attack detection reads the default nginx and Apache
  logs (`/var/log/nginx/access.log`, `/var/log/httpd-access.log`, and their error logs) when they and
  every folder above them are root's alone, never verified. `block_ip` and `unblock_ip` block with pf,
  in an anchor `shentu`: `sudo /usr/local/shentu/bin/shentu service install --pf` turns pf on (now and
  at every start, with sysrc) after adding the line `anchor "shentu"` to pf's rules file (`pf_rules`,
  `/etc/pf.conf` unless set; a file of that one line when there is none and pf is off; refused when pf
  is on and the file is not there), checked with `pfctl -n` first and loaded with `pf_flags`, as rc.d
  does. When pf was off, install says how many rules already in the file apply from then on.
  `uninstall --pf`, and `uninstall`, put pf, `pf_enable` and the rules file back as they were, and can
  be run again after a step failed or the line was removed by hand. block_ip is refused while pf is
  off or its rules do not name the anchor, and never blocks the default gateways, the DNS servers in
  `/etc/resolv.conf`, an address with an SSH session (sockstat) or one in `admin_networks`; when one
  of these cannot be read, it refuses. A block cuts the address's open connections, and the patrol
  ends it up to 30 minutes late.
- OpenBSD, a first step: host facts on OpenBSD 7.9 and 7.8 (platform, memory and load, pkg_info's
  packages, accounts, processes, listening sockets from `fstat` with `netstat` saying which TCP
  sockets listen, sshd's settings and authorized keys, and sshd's failed logins in `/var/log/authlog`,
  not verified). sshd settings not in its config are OpenSSH's own defaults (root by key only,
  passwords yes), as `sshd -T` says on OpenBSD. Patches, services and pf are said not collected yet.
  An answer from fstat, netstat, pkg_info or sysctl that is
  empty or not understood is said unknown or partial, never read as none. `ssh_logins` reads
  `/var/log/authlog` (not verified).
- OpenBSD: sshd's failed logins (host facts, `ssh_logins`) also come from `/var/log/authlog.0.gz`,
  newsyslog's last turned-over authlog, when it was written in the last 24 hours, as `auth.log.1` is
  read on Linux. When an older one (`authlog.1.gz`) is in the window too, after turnovers forced or
  by size, it is not read and the counts are partial. A turned-over file that cannot be looked at
  (a link loop) is said unreadable. Known issue: with the `Z` flag taken out of newsyslog.conf,
  the turned-over file is plain text (`authlog.0`), which is not read (OpenBSD's default has `Z`).
- A gzip log is read up to 256 MB unpacked; past that, what was read counts and the result is
  partial. The line cut there is dropped, not read as a line: half of it could name another
  address, or count an sshd event from half its line. `log_search` then gives the matches found in the first 256 MB and says the rest of
  the file was not searched. A gzip file read while recording a fixture is kept as its text, masked; before, its
  compressed bytes were kept, which the masking could not reach.
- OpenBSD: `package_vulns` lists the errata out for the release but not installed (`syspatch -c`)
  and the installed packages with a newer build out (`pkg_add -u -n`), by version: OpenBSD names no
  CVE for an erratum and publishes no vulnerability list for packages, so neither is checked against
  the CISA KEV list. Both ask the mirror in `/etc/installurl` and need root. A failed or
  unrecognized answer is "cannot tell", never "up to date"; that includes `pkg_add` exiting 0 after
  one package directory failed, which drops that directory's updates. Kernel errata changed after
  the last boot (installed by syspatch, or taken out with `syspatch -r`) are told as waiting for a
  reboot (`kernel_reboot_needed`: the ctime of the kernel relink objects' `vers.o` and the mtime of
  `/var/syspatch` against init's start). The first boot after an install or upgrade unpacks those
  objects again, and does not count. Known limit: only the mirror in
  `/etc/installurl` is asked, not other sources a `PKG_PATH` names.
- OpenBSD: `shentu service install|uninstall|start|stop|status [--bot]`, run as root. Root's
  crontab runs the patrol every 30 minutes and the daily report at 09:00. OpenBSD has no cron.d, so
  these lines sit between marker lines of Shentu's own, and uninstall takes out only those, leaving
  the rest of the crontab byte for byte as it was. rc.d runs the bot (`/etc/rc.d/shentu_bot`,
  enabled and started with rcctl). rc.d does not start again a process that ended, so one more
  crontab line checks every 5 minutes and starts the bot when it is not running. Stop the bot with
  `service stop --bot`, which takes that line out first: `rcctl stop` alone is undone within 5
  minutes. All output goes to syslog (`/var/log/daemon`), turned over by the system's newsyslog.
  With no Telegram token set yet, `install --bot` neither starts the bot nor adds that line, and
  says to run `service start --bot` once the token is set. A marker is a whole line and nothing
  else: marker lines not in pairs or found twice, or a marker's words anywhere else (in a comment,
  after spaces), are refused by install and uninstall, and the crontab is left alone. The binary and every folder
  above it must be root's alone (`/usr/local/shentu/bin/shentu`), or install refuses.
- OpenBSD: attack detection reads the web logs in `/var/www/logs` (`access.log`, `error.log`):
  httpd's when `/etc/httpd.conf` is there, the nginx package's when only it is installed. httpd's
  `common` and `combined` log styles are read (its lines begin with the server's name); the style
  comes from `log style` in each server block of httpd.conf (a server that sets none logs
  `common`). What httpd.conf does not make plain is not guessed: another style (`connection`,
  `forwarded`), servers logging in different styles, a server setting its style twice, a style set
  in a `location` block, an `include` (but the top `types` block's of `/usr/share/misc/mime.types`), a macro in a
  log statement, a macro not defined, a macro whose value holds `log`, `style`, `access`, `include`
  or a brace (httpd puts the value in as it is), a quote not closed, braces that
  do not balance, an httpd.conf that cannot be read, or httpd and nginx both installed (both write
  the same file) leave the access log's format unknown. The logs are read only when they and every folder above them are root's
  alone, and are never verified: what they show is reported, never enough alone to block. Known
  limits: a log written elsewhere (`log access` in httpd.conf, nginx's `access_log`) is not read;
  httpd logs a path after resolving `..`, so `/../../etc/passwd` reads as `/etc/passwd`: path
  traversal attacks (`../`) cannot be seen in OpenBSD httpd's log.
- OpenBSD: `block_ip` and `unblock_ip` block with pf, in the anchor `shentu`, as on FreeBSD; the
  patrol removes a block up to 30 minutes after its end. `doas /usr/local/shentu/bin/shentu service
  install --pf` shows the two lines it adds at the end of `/etc/pf.conf` and adds them only when
  `yes` is typed, then checks the file with `pfctl -n` and loads it; `service uninstall --pf` (and
  `service uninstall`) removes the blocks and those lines and loads the file again, as it was. pf is
  on in a fresh OpenBSD: one turned off is refused, saying how to turn it on, and shentu does not
  turn it on. A `/etc/pf.conf` that is a symbolic link, or missing while pf is on, is refused.
  block_ip never blocks the default gateways, the DNS servers or the address of an SSH session (read
  with fstat from root's processes, sshd's privileged one among them: fstat writes IPv6 addresses in
  full, and other users cannot make a line look like a session; OpenBSD has no sockstat). The bot
  service, run as root from rc.d, blocks once pf is ready. Known limit: the anchor is at the end of `/etc/pf.conf`,
  so a `pass quick` rule before it lets a blocked address through.
- FreeBSD: the bot service could never block: it looked for Linux's CAP_NET_ADMIN in
  `/proc/self/status`, which FreeBSD does not have, and said at start that it could not change the
  firewall, with Linux's advice (`sudo shentu setup`). It now blocks once pf is ready (`service
  install --pf`), as on OpenBSD; while pf is not, it says why and how to make it ready.
- OpenBSD: the sub-agents can read the attacks the patrol's detection found (`attack_attempts`),
  which the attack and incident roles need to know which addresses to propose blocking.
- FreeBSD and OpenBSD: block_ip also refuses when a default route names no gateway address, and on
  OpenBSD when fstat writes more fields after a socket's than expected (they were skipped). When
  `service install --pf` cannot put the rules file back after a failed check, it says so rather
  than that the file was left as it was.
- FreeBSD and OpenBSD: `shentu setup` runs no systemctl and writes no systemd file. Choosing
  interaction 3 or 4 wrote a systemd drop-in under `/etc/systemd`, which these systems do not use;
  turning patrols on, starting the bot and `setup --local` ran systemctl, which is not there, and
  failed with an empty message. Now setup says, in the wizard's language, that the patrol runs from
  cron set up by `service install`, that the bot can block once pf is ready (`service install
  --pf`), and how to install, restart or remove the bot's rc.d service; `setup --local` does not
  run Linux's Ollama installer (an Ollama already installed is used), and `shentu bot resume` and
  pairing name `service start --bot`. block_ip's refusal when the
  default route names no gateway address says why (a route straight out of an interface, as over a
  VPN tunnel or PPP) and what to do.
- macOS host facts: `ps` listing nothing, or `sysctl`'s memory size or load not understood, is said
  unknown (it read as no processes, or 0 bytes). `resources` is partial on macOS and FreeBSD: the
  memory available is not read, and its 0 means not known.
- SSH passwords through PAM: sshd is said to take passwords when `PasswordAuthentication` is yes, or
  when `KbdInteractiveAuthentication` (or its old name `ChallengeResponseAuthentication`) is yes with
  `UsePAM` yes, as PAM then asks for the password. Before, only `PasswordAuthentication` was read, so
  a host with it off and keyboard-interactive left at OpenSSH's default of yes under PAM (FreeBSD's
  stock sshd, a file that sets only `PasswordAuthentication no`) was not reported. The same rule
  judges each Match block: one that turns passwords on for some users is reported, and one that cannot
  be judged (an Include in it, or an Include path with a `%` token) is said cannot-tell, naming it.
  Settings a file does not set take OpenSSH's defaults (keyboard-interactive yes, `UsePAM` no),
  FreeBSD's both yes; Windows' sshd has no PAM. Debian's and Ubuntu's files set keyboard-interactive
  off. On every recorded host the findings and survey risks are unchanged; on a distribution not
  known, a file that sets neither key now leaves the cloud-init sudo pairing unknown instead of no
  (still info).
- macOS: a release archive (`shentu_darwin_arm64.tar.gz`, `shentu_darwin_amd64.tar.gz`, not signed or
  notarized) and `install.sh` for it: `shentu` goes in `/usr/local/shentu/bin`, root's alone, with a
  link in `/usr/local/bin`; settings in `/etc/shentu`, state in `/var/db/shentu`. The patrol every 30
  minutes, the daily report at 09:00 and the bot are LaunchDaemons run as root
  (`com.github.nt-neil.shentu.patrol`, `.daily`, `.bot`), installed by `shentu setup` or
  `sudo /usr/local/shentu/bin/shentu service install|uninstall|start|stop|status [--bot]` (on macOS
  commands run with sudo are written with that full path, since `/usr/local/bin` may be a user's,
  and install.sh leaves its mode as it is); the bot is started again 30 seconds
  after it fails. `service install` refuses a binary that is not root's alone with every folder above
  it (group or others could write, or a link), since launchd runs it as root. Their output goes to
  `/var/log/shentu` (root only), rotated by newsyslog. Run as root on macOS, shentu refuses a
  configuration folder that is a link, not root's, or writable by group or others. Setup on macOS reads
  the memory with sysctl, asks to start the Ollama app instead of installing Ollama, and says that
  blocking IPs is not available there; so do `block_ip`'s refusal, its description and the survey's
  `firewall:none` risk on macOS (they named nftables). See `packaging/macos/INSTALL.md`.
- macOS host facts: `auth_events` counts sshd's failed logins by source over 24 hours from the unified
  log (root's sshd only, as `ssh_logins` reads it; it said not collected), asked from a time in UTC
  with its zone, so a recording replays the same on a Mac in another time zone. Run as root (the launchd
  daemons), the listeners lsof lists are every process's, so the fact is complete, not `partial`. Two
  facts only macOS has for now: `connections`, the established TCP connections counted by remote
  address (the 50 busiest named), the inbound ones by listener port and the rest as outbound, with
  no process, command line or user; and `remote_access.screen_sharing`, whether Screen Sharing (tcp
  5900, whatever program listens there) and Remote Management (ARDAgent, 3283) are on, read from the
  listeners and processes. As root, lsof reporting errors, or address lines not understood, make
  the listeners and connections `partial`. Linux and Windows facts are unchanged.
- macOS: web attack detection reads Homebrew's nginx and Apache logs at their default paths (both
  prefixes), as unverified sources: Homebrew's folders are a user's, so attempts are reported but a
  block cannot be approved from Telegram on their word alone. Every role of the agent runs on macOS
  (patrol, attack and incident too), and `attack_attempts` works there. Homebrew's logs are
  unverified, so they never start the automatic incident check; verified sources, such as failed
  SSH logins from the unified log, work as on Linux and Windows. Read as root, a log is read only as a regular file with one
  link owned by its Homebrew folder's owner (checked on the file opened), so a link there to another
  file is not read, nor is a log written as root (a server started with sudo). A log written elsewhere by the configuration is not read.
- macOS: `block_ip` and `unblock_ip` work, with pf, in an anchor of their own (`com.apple/shentu`,
  tables `shentu_block4` and `shentu_block6`; `/etc/pf.conf` is not changed). pf has no expiry per
  address, so the patrol removes a block at its first round after its end: up to 30 minutes late,
  as the bot's reply and the notice say; blocking an address again never ends its block sooner. The
  connections already made with a blocked address are cut, both ways. Never blocked: the Mac's
  gateways, the DNS servers of every resolver (`scutil --dns`: a VPN's and split DNS too), addresses
  with an SSH, Screen Sharing or Remote Management connection to it, `[tools] admin_networks`; when
  those connections cannot be read, nor anything else. With pf off, block_ip refuses and says how to
  turn it on; setup asks whether to turn it on now and at every start (a LaunchDaemon,
  `com.github.nt-neil.shentu.pf`; only on a typed yes, so not with `--yes`), loading `/etc/pf.conf`
  only when pf was off. Uninstalling the patrol removes the blocks and that daemon and gives back
  shentu's hold on pf (`pfctl -X`): pf goes off only if nothing else, a VPN or Internet Sharing, holds
  it on. A hold taken before the last restart is never given back (its number may be another
  program's by then); when it is not, or its record is missing, uninstall says how to turn pf off. The bot answers at
  interaction 3 and above when pf is on, and the attack role may propose a block on macOS. The SSH
  login check before a block reads the unified log, where only root's sshd's own events count.
- Windows: `block_ip` and `unblock_ip` work. A block is one Windows Firewall rule in the rule group
  `Shentu`, named `Shentu-Block-<address>`, inbound, on every profile, and a one-time scheduled task
  `\Shentu\Shentu-Block-<address>`, run as SYSTEM (and at the next start if the host was off), that
  removes the rule when the block ends, so a block ends even if shentu stops or is removed. The patrol
  also removes rules past their time, and `shentu service uninstall` removes every block shentu made,
  its tasks and the `\Shentu\` task folder.
  shentu removes only rules it made (named `Shentu-Block-` and in its own record in the state
  directory): a rule of its name in another group is refused, and one the user put in the group stays;
  uninstall skips, with a warning, a rule shentu made that was since moved to another group. The patrol
  service and ShentuBot change that record in turn, under a lock across processes (a change waits at
  most 30 seconds for the other process, then is refused), and the patrol removes an expired block
  only if its record still says so once it holds the lock, so a block renewed meanwhile stays (it lets
  the record go between two rules, so a block_ip waiting meanwhile gets its turn); a
  damaged record stops blocking and removing until it is repaired, and the error says where it is and
  how.
  Each block is read back from the firewall store and the task store, the task's start included; one
  that does not read back as written, or whose PowerShell fails or is cut off midway, is taken out
  again and reported as failed, and if that fails too the error names the rule left behind. A block
  lasts at least a minute on Windows. A block is refused when Windows
  Firewall is off for a profile in force, or when group policy ignores local rules
  (`AllowLocalPolicyMerge` 0). As on Linux it refuses loopback, this host's own addresses, its default
  gateways and DNS servers and the addresses of current SSH and RDP sessions, and goes through the
  same gate: the login evidence is the Security log (4624, 4625), and from a chat channel only an
  address with verified evidence is blocked, with no override.
- Windows `block_ip` cleanup: the patrol forgets a block that ended, whose rule and task are both gone,
  without starting PowerShell; uninstall removes a task left in `\Shentu\` only when its name is
  exactly of shentu's form (`Shentu-Block-` and the address, compared case-sensitively).
- Windows: attack detection reads IIS's access logs (the W3C format, IIS's default), in the patrol and
  in `shentu detect`. Each site's log folder comes from applicationHost.config (the site's own
  `<logFile>`, else the site defaults', then `W3SVC<id>`), and the newest two files of each site are
  read, so the end of one period is read after IIS moved on to the next file. The fields are read in the
  order of the `#Fields` line above them, also when IIS writes a new one in the middle of a file. A log
  is verified when only SYSTEM, Administrators and TrustedInstaller can change it and the folders
  above it up to the log directory, and nobody else can replace a folder above that, up to the drive
  root (a drive root letting Users add folders is fine); the lines of any other log are read as
  unverified. IIS without its HTTP Logging role service writes no access log, and the round's notices
  say so, as they do for a site whose log directory is not an absolute path once expanded, a site
  logging to ETW only, and sites kept in another file (`configSource`).
- Windows: `shentu setup` runs, from an elevated prompt, with the same questions as on Linux. It
  makes `%ProgramData%\Shentu` readable and writable by SYSTEM and Administrators only (a folder
  someone else made first is refused), writes each file anew so none keeps an older file's
  permissions (the keys go to its `env` file), hides the key as it is typed, and at the end installs
  and starts the `Shentu` service, and `ShentuBot` when the bot is to answer (restarted so it reads
  the new settings). Run again while `Shentu` runs, it restarts it so the new settings take effect
  (if that fails it says to run `shentu service stop` and `shentu service start`). It waits for a
  service that is starting or stopping, sets one changed to Manual or Disabled back to start with
  Windows, and refuses one that runs another binary. Notifications only stops `ShentuBot` and sets
  it to Disabled. A local model needs Ollama for Windows installed and running first.
- Windows: attack detection's block proposals and automatic incident checks, as on Linux, with the
  same gates: the attack and incident sub-agents read `attack_attempts` there and may propose
  blocks; a proposal's button blocks only an address in a verified L2 or L3 group, or one with login
  events of its own in the Security log (failed logons, 4625, or successful remote logons, 4624 of
  type 3, 8 or 10), as sshd's login events count on Linux. An L1, unverified or overflow group alone
  blocks nothing, and Telegram cannot override these checks. An address you once logged on from
  remotely has that evidence and can be blocked, so put your management addresses in
  `[tools] admin_networks`. `[agents] auto_incident` is off by default, `[bot] interaction` must be 3 or more for
  the buttons, and `[bot] confirm` 2 (✅ and a one-time code) is the default. The bot may act only
  while it runs elevated (ShentuBot as LocalSystem) with the Windows Firewall and Task Scheduler
  services running and a block rule would be in force (the profile in force on, group policy merging
  local rules); when it may not, its log says why. `block_ip` on Windows also refuses an address with an established WinRM
  connection (5985, 5986 and the ports of WinRM's listeners); if the listeners cannot be read it
  refuses every block and says so. The bot's messages name commands as they are run on Windows
  (`shentu …` in an elevated prompt, not `sudo shentu …`).
- `[tools] admin_networks` (Linux and Windows): networks or addresses this server is managed from.
  `block_ip` refuses an address in them, from a chat button or on the server, with the same message
  on both. Empty by default, which changes nothing; an entry that does not parse stops loading the
  configuration, naming the entry, as does an IPv4-mapped network shorter than /96. Write IPv4 and
  IPv6 networks separately: `::/0` does not cover IPv4. `0.0.0.0/0` or `::/0` is loaded with a
  warning, since no address of that family can then be blocked.
- `admin_networks`: an IPv4-mapped network is warned about as the IPv4 network it is read as, so
  `::ffff:0:0/96` (every IPv4 address) is warned about like `0.0.0.0/0`.
- Linux: `block_ip` runs nft as `/usr/sbin/nft`, never one found first on `PATH`. Where it is not
  installed (Ubuntu 20.04 ships without nftables), `block_ip` and `unblock_ip` refuse before any
  check and name the command that installs it; setup and `install.sh` say the same.
- `package_vulns` on RHEL itself, CentOS and Oracle Linux: says it cannot tell and that the packages
  are not checked (no security data source for them yet; Rocky Linux and AlmaLinux are checked),
  never that nothing was found.
- `package_vulns` and the daily report on a release past its support (Debian 11 since 2026-08-31,
  the end of its LTS, which published fixes until then; Ubuntu 20.04 LTS since 2025-05-31; the date
  read in UTC): OSV is still asked and what it lists is reported, but finding nothing no longer reads
  as no vulnerabilities. Both say the release's support ended, on which date, with the vendor's
  announcement, since vulnerabilities found later may have no fix data; with some found, that more
  may be missing. Amazon Linux 1, which has no feed here, now says its end date (2023-12-31) and AWS's
  page too.
- Debian 11, Ubuntu 20.04, Rocky Linux 8 and AlmaLinux 8 are checked in containers on every pull
  request: the release packages install, the units pass `systemd-analyze verify`, `block_ip`'s nft
  commands work with their nft, and each package feed is the right one. Their systemd and journald
  are not checked yet.
- `shentu setup`, on every system: when it was run again and the notification channel changed, the
  first report it offers to send went to the old channel; the patrols' own reports and alerts went to
  the new one. It goes to the new one now. Every version since v0.2.0 did this: if you changed the
  channel and had the first report sent, look at what the old channel received (a report lists this
  server's findings).
- `shentu setup` removes, when it starts, the new files an earlier run left in the configuration
  folder when it stopped before renaming them (`env.<digits>.tmp` may hold an older key): only
  regular files with those names that root (on Windows SYSTEM or Administrators) owns.
- `shentu setup`, on every system: a key, webhook URL or bot token is asked for only where it can be
  hidden as it is typed. Where the terminal's echo cannot be turned off it is not asked for: set
  `SHENTU_API_KEY`, `SHENTU_NOTIFY_URL` or `SHENTU_BOT_TOKEN`, or with `--provider` send the key on
  stdin from a pipe or a file. Each file setup writes is written anew, to a new file made under a
  random name in the same folder, and renamed over the old one; its owner is root, `env` is 0600, and
  `llm.toml` and `setup.toml` keep the old file's mode where that is stricter. A link in place of
  `env`, `llm.toml` or `setup.toml` is refused (remove it and run setup again), on every system.
  `/etc/shentu` is created before the questions and must be root's, not a link, and not writable by
  group or others, or setup stops (it does not change it); `setup --provider` no longer fails where
  the folder did not exist. The error for a setup without a terminal now names `SHENTU_API_KEY`.
- IIS logs: a log with no `#Fields` line is searched back for one once, not on every round; a log
  directory written with forward slashes (`D:/logs`) is read as `D:\logs`.
- Design change: app_code_audit no longer lists in its findings a finding that the calls across
  files show checked, when the check is certain: every file's calls pass of the audit ran to its end
  with nothing cut (no limit, no capped or ambiguous call, no clock), none of them reports the line,
  and following the file's calls reached that sink only with the input stopped at a sanitizer or
  check (`checked_by`). Such a finding moves to `checked` in the JSON, with `"suppressed": true`, a
  `suppressed_reason` and its `checked_by`; `injection_findings_checked` counts them and the
  injection counts leave them out. `shentu patrol` gives their number, and
  `shentu patrol --dry-run --show-checked` lists them with the others, each marked
  `[checked_by file:line]` (without `--dry-run`, `--show-checked` pushes them as before). The attack
  detection surface keeps their sinks. When any of the three
  conditions fails the finding is listed and pushed as before, marked `checked_by`. cvebench moves
  them the same way, lists every moved line with its check in "Moved to checked", and names any case
  caught only with them; `-show-checked` keeps them.
- JavaScript: a function that returns an object literal (`return { full, target }`) is read key by
  key. A caller that reads one key (`r.full`, `const { full } = f(x)`, `f(x).full`) gets only what
  that key holds, so a path the function checked is no longer reported in the same file because
  another key carries the input, and in another file of the project the finding is marked
  `checked_by`. Reading the whole result, a key the literal does not have, a key of a result that
  was passed to a function, aliased or written through another name (`fill(r)`, `q = r`,
  `Object.assign(r, ...)`), or whose variable or one of its keys is written anywhere but its
  declaration (in a closure too: `req.on("data", () => { r = ... })`), or the result of a function some return of which carries input and is
  no such literal (a spread, a computed key, a conditional expression) or has a key whose value is a
  function, reads the whole value, as before.
- PHP (WordPress): `apply_filters('hook', ...)` and `do_action('hook', ...)` now call the callbacks
  `add_filter('hook', ...)` and `add_action('hook', ...)` register for the same literal hook name, in
  the same file or in another file of the project: a function name (`'cb'`), `'C::m'`,
  `[C::class, 'm']`, `['C', 'm']`, and inside class `C` also `[$this, 'm']`, `[self::class, 'm']`,
  `[static::class, 'm']` and `array(__CLASS__, 'm')`. Each callback gets the arguments after the hook
  name, as many as the registration's `accepted_args` (1 when not given, none when it is 0), so input
  passed to the hook is reported at the callback's sink. `apply_filters_ref_array` and
  `do_action_ref_array` pass the elements of a literal list (`array($a, $b)`, `[$a, &$b]`) the same way.
- PHP: a method called on an object whose class the code gives without a type on the variable now
  reaches that class's method, in the same file or another file of the project: `$c = get_c()` and
  `get_c()->m()` when every `return` of `get_c` is `new C(...)`; `$c = C::instance()` and
  `C::instance()->m()` when every `return` of the method is `new self`, `new C(...)` or
  `self::$instance`, where `$instance` is a `private static` property and every write of it in the
  class is `new self` or `new C(...)`; `K::make()->m()` when every `return` of `make` (declared in `K`
  or a parent of `K`) is `new static`: the class is `K`; and `$this->c->m()` in a method of the class
  declaring `c`, when `c` is declared with a class type (`private C $c`, or promoted in the
  constructor: `__construct(private C $c)`), or is private without a type and every mention of `->c`
  in the file is `$this->c = new C(...)` (one class) or `$this->c->...`.
- PHP: a class imported under another name (`use Lib\K as KK;` then `new KK()`, `KK::m()`) is now
  found in the project: the index kept the class's own name (`K`) for the alias, so the call was
  not followed. Every item of a group use (`use Lib\{K as KK};`) and of `use A, B as C;` is indexed,
  and `use function` / `use const` name no class. A class a `use` names in full that is not in the
  project (one in vendor/) is not followed, where a class of the same short name was taken. A name
  written in full (`new \KK()`, `new \K()`) takes no use clause, and in a file of several namespaces
  only such names are followed: its use clauses and namespace hold for part of the file only. A
  singleton test `self::$i instanceof C` and `$this->c instanceof C` count as reads.
- TypeScript (.tsx): an element with type arguments (`<List<Item> value={v} />`,
  `<List<Item>>{...}</List>`, `<ui.List<A<B>> />`) is read to the end of its tag: the type arguments
  end at their matching `>`. Before, their `>` ended the tag, so the attributes were read as element
  text, and a self-closing element never closed: the rest of the file was not analysed, and code
  after the element, a sink too, was not reported.
- Code audit: a finding at a sink in another file now lists, under `via` (JSON `"via": [{"path",
  "line"}]`), the calls in the scanned file that reach it, where the input enters and a fix often
  goes: at most 8, by path and line, the calls of every file reaching it whatever order the files are
  read in. The patrol text adds `; via path:line, ...` to such a finding and
  says once what it is. A finding at a sink in the scanned file has no `via`, and its JSON is as
  before. cvebench adds two columns, caught and fixed FP with caller lines, which also count a finding
  whose `via` is at the fix; the main verdict and the other columns are unchanged.
- PHP, JavaScript, Python: a function or method reached only through a callable written as a value
  and given to a PHP builtin that calls it (`call_user_func('f', $x)`,
  `call_user_func(array($this, 'm'), $x)`, `[$this, 'm']`, `array('C', 'm')`, `'C::m'`, also with
  `call_user_func_array`, `array_map` and the like), or only through an object the file's top-level
  code makes from one of its own classes (`$c = new C(); $c->m($_GET['x'])`; `r = R()` then
  `r.m(...)`; `const r = new R()` then `r.m(...)` in a route callback), is now followed, when the file
  is scanned on its own and on the product path. Before, nothing in the file seemed to call it, so
  the file's calls were not followed and a sink inside it was not reported.
- Rules: `[[args]]` takes `when_at = "top"`, which makes `when` look only at the top of the call's
  arguments: an argument itself (`verify=False`) or an element or key of a literal argument
  (`{ rejectUnauthorized: false }`), not inside what either holds (`json=dict(verify=False)`,
  `headers=g(a, verify=False)`, `{ tls: { rejectUnauthorized: false } }`). A rule without sources
  can name a code fragment that is not a call as a sink: an assignment (`.verify = False`,
  `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`) or an option in an object literal
  (`rejectUnauthorized: false`); the rules README now describes it.
- PHP: a method no code calls that calls through a property whose class the same file declares
  (`private C $c;`, a constructor's `private C $c` parameter, or a private untyped property the
  constructor sets with `new C()`) is followed into that class's method: `$this->c->m($_GET['x'])`
  in such a method reports a sink in `C::m`, on its own and in a project, as it did already when the
  method was called or `C` was declared in another file.
- MCP servers: a tool's arguments, which the model calling the tool chooses, are input for the
  command, SQL and code rules (not for path, fetch or other rules: a file or fetch tool is meant
  to read what it is given). JavaScript and TypeScript: the handler of `McpServer`'s `tool()` and
  `registerTool()` (its first parameter, destructured too) and `request.params.arguments` in a
  `setRequestHandler(CallToolRequestSchema, ...)` handler, read from the parameter or destructured
  in it (`({ params: { arguments } })`; not `request.params.name`, nor another request's handler). Python: each parameter of a FastMCP `@mcp.tool()` function, except one
  annotated `int`, `float`, `bool`, `Literal[...]`, `Context` or an enum the file declares, and the
  `arguments` of an `@server.call_tool()` function. Such a finding's route has no method or URL.
  The parameter of a JavaScript tool handler that `tool()`, `registerTool()` or `setRequestHandler`
  registers holds the tool's arguments whatever it is named: named `request` or `req`, it is no
  HTTP request, and the rules' request sources (`request.params`, `req.body`) do not match it.
- JavaScript, every rule: a name destructured from a path (`const { cmd } = cfg`,
  `const { arguments: args } = request.params`, nested and with a default) holds the value of
  that member when the member holds input and the object as a whole does not; before, it held
  nothing. A request's own destructuring (`const { headers } = req`) is read as before.
- Python, FastAPI and FastMCP: a parameter annotated with an enum the file declares
  (`class Color(str, Enum)`, `level: Color`) is not input: FastAPI and FastMCP check the value
  against the enum before the handler runs. Flask and Django do not, and are unchanged.
- MCP servers in JavaScript and TypeScript that keep their tools in a table or in classes: an object
  literal with a `name`, a `schema` or `inputSchema` and a `handler`, `run` or `execute` (a function
  or a method), and a class setting `inputSchema` (a field, or `this.inputSchema` in its
  constructor), its `run`, `execute` or `handler` method: the first parameter holds the tool's
  arguments, input for the command, SQL and code rules. A file of such tools need not name the SDK
  when another file of the project names `McpServer` or `CallToolRequestSchema`; a file scanned on
  its own must name one. A class's `static` field and a `run` written as an arrow field
  (`run = async (p) => {}`) count; TypeScript's typed and `readonly` fields do too.
- JavaScript, every rule: a schema check called as a method (zod's `Args.parse(x)`,
  `Args.safeParse(x).data`, `await Args.parseAsync(x)`) returns its input checked for type, the
  strings unchanged: what it returns is still the input when passed to a function of the project, in
  the same file or another (`const { branch } = Args.parse(args); runGit(branch)`, `runGit` running
  `execSync`). Before, only a sink right after it was reported. A receiver written in lower case,
  a chain (`z.object({...}).parse(x)`) and `this.schema.parse(x)` count. The well-known parsers
  are as before, named by their receiver: `JSON`, `Date`, `Number`, `BigInt`, `Math`, `path`, `url`, `querystring`, `qs`, `URLSearchParams`, `ipaddr`, `semver`, `uuid`, `bytes`, `acorn`, `esprima`, `espree`, `parse5`, `chrono`.
- Rules: the `verify-off` class also takes CWE-295, a TLS certificate check turned off in the code
  (it held only CWE-347, a token whose signature is not checked); its label reads "Signature or
  certificate check turned off". One new rule, tier `info`:
  - `python-verify-off-tls`: `ssl._create_unverified_context()`; `verify=False` in a requests or
    httpx call or client; `ssl=False` or `verify_ssl=False` in an aiohttp session call or
    `TCPConnector`; urllib3's `PoolManager(cert_reqs='CERT_NONE')`; python-ldap's
    `set_option(..., OPT_X_TLS_NEVER)` or `OPT_X_TLS_ALLOW`. Only a switch written in the call: one
    read from configuration, a CA bundle or a default context is not reported. `verify=False` counts
    on any receiver; `ssl=False` only on a receiver aiohttp made or one named as a session, since on
    another client (redis, a key-value store) it may mean no TLS at all.
  - Three new bench cases: apache-airflow-providers-databricks (CVE-2026-32794) and lemur
    (CVE-2026-44305), both caught, and DIRAC (CVE-2026-61668), a known gap: the call is in code kept
    as a string template. The cves set may hold up to 150 cases.
- Python: `abort(...)` called through its module ends the request as `abort(...)` does:
  `bottle.abort(400)`, `flask.abort(403)`, `werkzeug.exceptions.abort(404)` and
  `exceptions.abort(404)` after `from werkzeug import exceptions`, so a check that rejects with it
  guards what follows. The name before it must be the file's import of that module: another object's
  `abort`, a name assigned again, or a module of the project is not one. `from flask import Flask` no
  longer counts as binding the name `flask` again, for this and for a sanitizer called through its
  module. Every exit call (`abort(...)`, `die()`, `wp_die(...)`, `bottle.abort(...)`, `sys.exit(...)`,
  `process.exit(...)`, Koa's `ctx.throw(...)`) ends the request only when it is the whole statement
  (a `;` or a comment after it is fine), or a branch of a conditional expression that is the whole
  statement (below): `process.exit(1) || f()` and `ctx.throw(400) ? a : b` no longer do.
- Python: a function run later is followed as the call it makes: `gevent.spawn(f, a)`,
  `threading.Thread(target=f, args=(a,), kwargs={'k': b})` (or by place), `asyncio.to_thread(f, a)`,
  `executor.submit(f, a)` and `loop.run_in_executor(None, f, a)` count as `f(a)`, in the file or across
  files. The first three are known by their module, imported under any name; `submit` and
  `run_in_executor` count only when the function is a `def` of the file, a name it imports,
  `self.m`/`cls.m` or an imported module's function.
- Rules: `python-verify-off-tls` also reads a check turned off by an assignment: `.verify = False`
  on a session requests made or one named as a session, `.verify_mode = ssl.CERT_NONE` on any
  context, and `ssl._create_default_https_context = ssl._create_unverified_context`. `verify=False`
  counts only as the call's own keyword: `requests.post(u, json=dict(verify=False))` is no longer
  reported. An httpx transport is read as a client is: `httpx.Client(transport=httpx.HTTPTransport(verify=False))`
  is reported at the transport (`AsyncHTTPTransport` too).
- Python, the receiver conditions (`receiver`, `receiver_from`): a name bound by a `with` statement
  (`with jinja2.Environment() as env`, `async with` too) holds what the statement names; a tuple
  assignment gives each name the item at its place (`env, n = Engine(), 0`, `(env, n) = (...)`,
  `env, n = [...]`), where the last name took the whole right side; and `mylib.Engine()` is an object
  of another class, as `Engine()` is (`j2.Environment()` after `import jinja2 as j2` still names
  `jinja2`). So
  `with Engine() as env: env.from_string(s)` and `fh.find(x)` after `with open(p) as fh` are no
  longer reported, and `with jinja2.Environment() as e: e.from_string(s)` now is.
- Rules: `php-verify-off-tls` (`verify-off`, CWE-295, tier `info`), the PHP form: `curl_setopt` and
  `curl_setopt_array` with `CURLOPT_SSL_VERIFYPEER` or `CURLOPT_SSL_VERIFYHOST` set to `false` or
  `0`, and `stream_context_create` or `stream_context_set_option` with `'verify_peer' => false`,
  `'verify_peer_name' => false` or `'allow_self_signed' => true`, as an array or as
  `stream_context_set_option($ctx, 'ssl', 'verify_peer', false)`; `false` and `true` in any of
  their usual spellings (`FALSE`, `False`). A switch read from configuration is not reported. One
  new bench case, nukeviet (CVE-2026-61832), caught.
- cvebench: a github case may be PHP, for a project whose releases Packagist does not hold.
- Python: a module imported under another name is that module for a sanitizer called through it:
  after `import markupsafe as m` or `import sqlalchemy as sa`, `m.escape(...)` and `sa.text(...)` count
  as `markupsafe.escape(...)` and `sqlalchemy.text(...)` (before, an alias read as a name bound again,
  so the call did not clean, and input passed through it was reported). `abort(...)` through an alias
  ends the request as through the module: `fl.abort(403)` after `import flask as fl` does as
  `flask.abort(403)` does. Also `import markupsafe as html`,
  an `import ... as` inside a function, a later item of an import line (`import a as n, markupsafe as m`)
  and of a bracketed list (`from os import (sep, path as p)`). Not when the alias is assigned again, a
  parameter, another module's in another import of the file, a module of the project, a `with ... as`
  name, or the module is bound through a string (`sys.modules['markupsafe'] = x`).
- Python, the receiver conditions: a tuple assignment with a trailing comma (`env, n, = Other(), 0`),
  a nested one (`(env, n), m = (Other(), 0), 1`) and a tuple or list of one (`env, = Other(),`,
  `[env] = [Other()]`) give each name the item at its place, and a name in parentheses
  (`(env) = Other()`) is assigned as without them; before, these names went by their name only.
  `env, = make()` still does: what `make()` returns is unpacked.
- Python, the `literal` and `not_literal` conditions: strings written one after another
  (`'abc' 'def'`, also over lines inside brackets), which Python reads as one string, are a string
  written in the code. So `jwt.encode(p, 'abc' 'defghijk')`, a password or a constant written that way
  is reported by `python-hardcoded-secret-credentials`, and `os.system('ls ' '-la')` is no longer
  reported by `python-cmdi-shell-built`, nor `jinja2.Template('Hello ' '{{ name }}')` by
  `python-code-eval-jinja-unsandboxed`. A string next to an f-string with a value in it
  (`'ls ' f'{a}'`) is not one.
- Rules: `js-verify-off-tls` (`verify-off`, CWE-295, tier `info`), the JavaScript and TypeScript
  form: `rejectUnauthorized: false` written in an object literal, wherever the literal is (an option
  of `new https.Agent`, a WebSocket, `tls.connect`, a database driver's `ssl`), the same option set
  on an options object afterwards (`tlsOptions.rejectUnauthorized = false`), and
  `process.env.NODE_TLS_REJECT_UNAUTHORIZED` set to `'0'` or `0`, which turns the check off for the
  whole process. A value read from configuration or a caller is not reported. One new bench case,
  @graphql-tools/executor-legacy-ws (CVE-2026-103921), caught.
- Rules: `python-xxe-lxml-default-parser` (`xxe`, CWE-611, tier `reference`): lxml's `parse`,
  `fromstring` and `XML` with the default XML parser, and `XMLParser`, where the code does not say how
  to treat entities (no `resolve_entities=`). An HTML parser loads no external entity, so
  `lxml.html` (`lxml.html.fromstring`, `lxml.html.parse`) and a call given `parser=` or
  `etree.HTMLParser()` are not reported. Before lxml 5.0 such a parser resolves external entities; lxml
  5.0 changed the default to internal entities only, and the rule cannot tell which lxml a project
  runs, hence the reference tier. A receiver that is not lxml's (the standard library's ElementTree,
  defusedxml's wrapper) is not reported, nor is a document written out in the call as a string to
  `XML` or `fromstring` (`etree.XML('<path id="W"/>')`), which cannot bring in an external
  entity; `parse('feed.xml')` is still reported, since the file may hold one. Two bench cases now cite it, petl (CVE-2020-29128) and
  svglib (CVE-2020-10799), both caught in the "with reference" columns, neither reported in its
  fixed release.
- Python rules that read request values: Bottle's form values (`request.forms`) and its query and
  form values merged (`request.params`) are a source of every rule that reads form values, and `request.query` (Bottle, aiohttp) of the nine that did not
  read it yet. CVE-2026-77309 (NASA AIT-GUI: a posted script name joined to the script folder and
  opened in a function `gevent.spawn` runs) is now reported at the file it opens.
- Python, JavaScript: a sink written as a bare name (`text(`, `exec(`) no longer matches a call of a
  function the file defines itself under that name, at the top or inside another function, when the
  file does not also import the name, star-import a module (`from m import *`), or bind the name some
  other way (`text = sqlalchemy.text`, `text, y = ...`, `text: object = ...`, `(text := ...)`,
  `const exec = util.promisify(cp.exec)`, a parameter, a loop or `with` target, `for k, text in`,
  `for (const [k, exec] of ...)`) where the call can read it: at the top, in the calling function or
  one around it, or (`global text`, a class attribute, JavaScript `exec = ...` with no declaration)
  anywhere. A local of another function does not count (`text = resp.text`, `for text in rows`,
  `let exec = 1`, a parameter `text` or `exec = 1`), nor a name only read: `cache[text] = 1`,
  `def g(text): x = 1`, or `console.log(exec)` followed, with no semicolon, by `const y = 2` on the
  next line. `def text(message)` that builds a tool's reply, then
  `text(f"job {job}")`, is not reported by `python-sqli-sqlalchemy-text`, nor `exec(...)` of a
  `function exec(c)` of the file by `js-cmdi-exec`. Such a call is followed into the function, so a
  sink inside it is reported there (`def text(m): return sqlalchemy.text(m)`). A method of that name
  does not count, and PHP is as before.
- JavaScript, TypeScript: the same holds for a method written with its `{` on the line after its
  `)` (Allman style) at the top of a class body or an object literal. In `class A {`, `run(exec:
  string)`, `{ return exec }`, `}`, `exec` is a parameter of `run` only, so `exec(...)` of the file's
  own `function exec(c)` in a handler is not reported by `js-cmdi-exec`. `init()` followed by
  `{ var exec = cp.exec }` on the next lines is still a call and a block, also after `lbl:` or
  `case 1:`; that binding counts for the whole file and the call is reported.
- Python, JavaScript, PHP: a conditional expression that is the whole statement (`X if C else Y`,
  `C ? X : Y;`) is read as `if C: X else: Y`, so an exit call in one branch ends the request on that
  branch's path only: `abort(403) if not p.startswith(BASE) else None` ends the request
  where the path is outside `BASE`, and what follows is guarded, as after the `if` it stands for;
  `ok ? null : process.exit(1);` and `!ok ? die('no') : null;` too, and an exit in a nested `else`
  branch. Not where the expression is a value: assigned (`x = ... if ... else ...`), returned, echoed,
  one of a list, or in a class body (`m?(): T;` in TypeScript).
- `python-path-traversal-upload-filename`: a path object built with `anyio.Path(...)` from an
  upload's file name is a sink, as `pathlib.Path(...)` already was. Written as `Path(...)` after
  `from anyio import Path` it was already reported, as any bare `Path(`; under another name
  (`import anyio as aio` then `aio.Path(...)`, or `from anyio import Path as P`) it is not.
  CVE-2026-115875 (everos: an uploaded document's own name joined to its folder and written with
  `anyio.Path(target).write_bytes`) is now reported at that line. Two more bench cases, both known
  gaps: express-restify-mongoose (CVE-2026-85281, a JSON query passed to Mongoose's `where`) and
  kimai (CVE-2026-63008).
- Python request sources made uniform across the rules: `request.cookies` (and Django's
  `request.COOKIES`) is now a source in 16 rules that read other request values but not cookies;
  `request.headers` in the four SQL injection rules, both SSRF rules and
  `python-open-redirect-redirect`; a JSON body (`request.json`, `request.get_json(`,
  `request.json(`) in `python-open-redirect-redirect`, `python-path-traversal-send-file` and
  `python-xss-response`. A request value of these kinds that reaches the rule's sink is now
  reported where another request value already was.
- Fewer false positives from `php-open-redirect-redirect`: it reads only the first argument of
  `redirect(` and `->redirect(` as the URL, as a later one is a status or a message
  (`$this->redirect($url, 'success', $message)`). A call that passes arguments by name
  (`redirect(status: 302, to: $url)`) has every argument read, as before. A CakePHP route array
  whose `_host` comes from the request is still reported.
- `js-open-redirect-framework` reads the Referer header as input when read through Koa's getters
  (`ctx.get('Referer')`, `ctx.request.get('Referrer')`, either spelling), `ctx.request.header.referer`
  or Koa's aliases `ctx.header`, `ctx.headers` and `ctx.request.headers` (`.referer`, or an index
  `['referer']` in any case, also as a template literal; a name in a variable is not the Referer).
  CVE-2025-62595 (koa: `ctx.back()` redirected to a Referer starting with `/`, as `//other.example`
  does) is now reported at that line. Known issue: the fixed release is still reported, since a
  comparison of the parsed URL's host with the request's host is not read as a check.
- `php-open-redirect-redirect` reads Laminas MVC (Zend Framework) redirects: `$this->redirect()->toUrl($url)`
  is a sink, and the controller Params plugin is input (`$this->params()->fromQuery()`, `fromPost()`,
  `fromRoute()` and its shortcut `$this->params('name')`; of the route parameters, `controller` and
  `action` come from the route, not the client). `toRoute()` is not taken as a sink; known issue: a
  Hostname route whose host parameter comes from the request is not reported.
- Fewer false positives from `php-sqli-string-concat`: `->query(` on a PEAR `Net_DNS2_Resolver` or
  `Net_DNS_Resolver` is not a SQL sink. Its argument is a host name to look up in DNS. In cvebench's
  library mode, Serendipity's bundled `Net/DNSBL.php` is no longer reported at its three lookups.
- `python-open-redirect-redirect`: a redirect target passed by keyword is reported too, as the first
  argument already was: Django `redirect(to=...)` and `HttpResponseRedirect(redirect_to=...)`
  (`HttpResponsePermanentRedirect` as well), Flask `redirect(location=...)`, Starlette's
  `RedirectResponse(url=...)` and Tornado's `self.redirect(url=...)`. Input in another keyword
  (`permanent=`, `code=`) is not the target and is not reported, and neither is input after a fixed
  path (`to='/a?' + q`), as in the first argument.
- Rules that need a fixed prefix now look at the value of an argument passed by name, not at its
  name: in `php-open-redirect-redirect`, `redirect(status: 302, to: '/a?' . $q)` is no longer
  reported, as `redirect('/a?' . $q)` was not.
- `python-ssrf-http-request`: a URL passed by keyword is reported too, as the first argument already
  was: `requests.get(url=...)` (and `post`, `put`, `patch`, `delete`, `head`),
  `requests.request(method, url=...)`, `httpx.get(url=...)`, `httpx.post(url=...)`,
  `httpx.request(..., url=...)`, `aiohttp.request(..., url=...)` and `urlopen(url=...)`. Input only in
  another keyword (`params=`, `json=`) or after a fixed scheme and host (`url='https://api.example.com/'
  + x`) is not reported.
- Fewer false positives from six PHP rules: `sanitize_key()` is now a sanitizer of
  `php-path-traversal-file-include`, `-file-read`, `-file-write`, `-wp-filesystem`,
  `php-deserialization-phar-wrapper` and `php-deserialization-wp-maybe-unserialize`. It keeps only
  lowercase letters, digits, `_` and `-`, so no `/`, `.`, `:` or serialized data is left. The SSRF
  rules do not take it: a name like `localhost` passes it unchanged.
- Fewer false positives from `php-open-redirect-redirect` and `php-open-redirect-redirect-response`:
  a route array given to `redirect(` or `$this->redirect(` (CakePHP, Yii) counts only by the
  values under `_host`, `_port`, `_base`, `_full` and `_scheme` and by Yii's route (`$route[0]`: the
  first value without a key, or one under the key `0`), so `$this->redirect(['action' => 'edit', 5,
  $id])`, a URL on this site, is no longer reported. An array with a spread, a key not written out
  as a string or a key that looks like another number is read whole, as before.
- 28 PHP rules read CakePHP 4 and 5 request values as input: `getQuery()`, `getData()`,
  `getParsedBody()`, `getCookie()`, `getHeaderLine()`, `getUploadedFile()`, `getParam()`, `getBody()`
  and the other `ServerRequest` readers, called on `$this->request` or `$this->getRequest()`.
  `php-weak-crypto-password-hash` takes only the password fields (`getData('password')`), as it does
  for `$_POST`. `h()` is now a sanitizer of `php-xss-echo-html` and `php-xss-echo-attribute`. The two
  open-redirect rules do not take these sources yet. CVE-2026-62955 (baserCMS theme file write, a
  known gap) is now reported by `php-path-traversal-file-write`.
- Attack detection has signatures for CVE-2026-142748 (MSRC: .NET Framework remote code execution,
  CVSS 9.8, no account needed; listed as not exploited and not publicly disclosed). The request is one
  GET whose URL carries it all; IIS's W3C log keeps three-dot segments (`/.../`), U+2028 and, with a
  cookieless token, a `?\` left in the stem. A segment of three or more dots with U+2028 or U+2029
  matches, and two such segments with `\..\` in the query or `?\` in the stem. Alerts only on a host whose surface has
  CVE-2026-142748, at L2. The log lines the tests use are what IIS wrote on GitHub's Windows Server
  2022 and 2025 runners for URL shapes sent to 127.0.0.1. A request HTTP.sys drops before IIS (the
  longest one did) is logged only in HTTP.sys's error log, which detect does not read.
- PHP: a method called on a parameter typed with an interface (`FilesServiceInterface $service`,
  which the framework's container fills) is followed into the one class of the project that
  implements the interface, as where the parameter is typed with that class:
  `$service->copy($_POST['p'])` is reported at the `copy(...)` sink inside
  `class FileService implements FilesServiceInterface`. Where that class has no such method of its
  own, its parent's runs.
- Attack detection: four signatures no longer alert on ordinary text that looked like an attack.
  A title such as "JavaScript: The Good Parts", a comment naming 169.254.169.254, a search for
  `time.sleep(1)`, and text such as "(see note) and size = large" each hit one before. Each still
  catches the attack forms; the UNION SELECT signature also catches a digit right before `union`
  (`1union select`), which it missed. What each gives up, and the forms left matching on purpose, are in
  [the limits document](docs/attack-detection-limits.md#narrowed-to-spare-ordinary-text).
- The line saying the login check was done only in part gives its reason in the report's language:
  the Windows Security log cleared (with the time, now in the host's time with its offset, as in
  `2026-12-09 16:00:00 UTC+08:00`), more matching events
  than are read, or journald showing a user outside root, systemd-journal and adm only part of the log. Before, a
  Chinese report gave these in English. Any other reason keeps the words the system gave, after a
  Chinese lead in a Chinese report.
- Windows: CVE-2026-142748 (ASP.NET on the .NET Framework under IIS, December 2026; exploit code is
  public) is alerted in the daily patrol, critical, on a server with IIS and its ASP.NET role
  service, for the .NET Framework 4.x or 3.5: a Windows Server 2022 with the .NET Framework 4.8.1 and without KB5137284 gets an alert
  saying exploit code is public and to install KB5137284 as soon as possible. Before, nothing was said:
  MSRC lists this fix for the .NET Framework, whose rows the comparison with MSRC did not read. The
  KB is the one for the .NET Framework version installed (4.6.2 to 4.7.2, 4.8 or 4.8.1), which MSRC
  lists with 3.5 too; where it does not (Windows Server 2016 with 4.8), a server with ASP.NET 3.5 is
  reported as not checked. The fix counts as installed when its KB, or a later .NET Framework security update for the same version,
  is. A server whose .NET Framework version, installed updates or IIS components cannot be read is
  reported as not checked, and so is Windows Server 2012 or 2012 R2 with the role, for which Microsoft
  no longer provides fix data. Known issue: a later non-security .NET Framework update, which carries
  the fix too, is not in MSRC's lists, so a server with only that is still alerted.
- Windows: a Windows fix that matters only on a server running one role is alerted in the daily
  patrol where that role is installed. The first is CVE-2026-122851 (Windows DNS Server, December
  2026): a Windows Server 2022 with the DNS Server role at build 20348.5773, short of KB5133464, gets
  an alert naming the KB to install; before, the fix was only counted among the missing updates, as
  only those on the CISA KEV list alerted. The alert is critical where the server has DNSSEC trust
  anchors, and otherwise a warning saying whether DNSSEC validation is on could not be confirmed. A
  server without the role gets none; one whose services cannot be read is reported as not checked.
  Windows Server 2025's hotpatch (KB5134633) counts as the fix. A fix on the CISA KEV list alerts
  once, as exploited.
- Windows: failed logons are checked every patrol, as SSH logins are on Linux. The Security log's
  failed logons of the last hour give one alert per source address at `[patrol] ssh_threshold` (default
  10), each with its own cooldown, saying how they came (RDP, network logons such as file sharing) and
  how many logons from that address worked. Failed logons with no remote address (made on the host, or
  a loopback address) are not an attack source: the report gives their count. A Security log that
  cannot be read is reported as not checked, and one cleared within the hour as checked in part, never
  as no failed logons. The daily 24-hour count (`auth.bruteforce`) stays; in a round that alerts for an
  address it leaves that address out, and is still pushed for the other addresses over the 24-hour
  count (one trying slowly while another is alerted by the hour). Its addresses are now read as the
  hourly check reads them, so `::ffff:203.0.113.9` and `203.0.113.9` are one address there too, not two.
- `shentu setup`, run again to change the notification channel, now fully turns off the previous
  channel; before this release it stayed partly on. The same goes for choosing notifications only for
  the Telegram bot: to ask it questions again later, run setup again and pair the account again.
  Where the bot cannot be turned off, setup says so with the commands to run, and does not end as
  done; on FreeBSD and OpenBSD it gives the command that removes the bot's service. When the new
  channel cannot be set up and you do not try again, the previous one is kept. A Telegram bot set up in place of another one now answers; it could stay silent before.
- Telegram bot: unpairing (by you, by `/lockdown`, by setup or by a patrol) and pairing another account
  reset the one-time code app. After pairing, run `shentu bot totp` as an administrator, also
  when you ran it before pairing; until then, where actions are confirmed with a one-time code, they
  are refused. `shentu bot pair` says so.

### Upgrade notes

- If you ever changed the notification channel from Telegram to another one, or to none, or set the
  Telegram bot to notifications only: before this release that was not fully turned off. If you no
  longer ask the Telegram bot questions, run
  these two commands after updating (restarting the bot is not enough):
  - Linux: `sudo shentu bot unpair`, then `sudo systemctl disable --now shentu-bot`
  - Windows (as an administrator): `shentu bot unpair`, then `shentu service uninstall --bot`

  Where patrols run, the next one also removes the pairing by itself when the settings clearly have no
  Telegram channel and no bot token, and the daily report says so; the bot's service is left for you to
  turn off. It does not do this for a bot set to notifications only: run the two commands.

  Notifications may also still go to the earlier Telegram chat. If `shentu setup` still says that
  telegram is already set, remove the Telegram url from `shentu.toml`.
- `shentu setup` now stops, changing nothing, where the configuration folder (`/etc/shentu`, or the
  folder of `SHENTU_CONFIG`) is a link, is not root's, or group or others may write to it, and where
  `env`, `llm.toml` or `setup.toml` in it is a link. Fix: `sudo chown root /etc/shentu && sudo chmod
  go-w /etc/shentu`; replace a link with the folder or file itself. On Windows `%ProgramData%\Shentu`
  must be SYSTEM's and Administrators' only, as the services already required. Patrols and the bot
  read the configuration as before.

### Known issues

- PHP: a method called on a parameter typed with an interface is not followed where two or more
  classes of the project implement the interface (an anonymous class counts), where none does, where
  a class implements only an interface extending it, or where the interface is declared in a file of
  several namespaces. A class that is `abstract`, under `tests/`, or in a file of several namespaces
  counts toward the two but is never the one followed; where the method of the one class is too large
  to follow to the end, it is not followed either. A sink inside the method is then not reported for
  that call. `vendor/` is not scanned, so a class implementing the interface there is not seen: with
  one class of the project implementing it, that one is followed.
- Python, request values under another name are not read: `req.forms` after
  `from bottle import request as req`, or `rq.query` after `rq = bottle.request`, is no source. A
  source is matched as written, as for Flask (`from flask import request as r`) and the other
  frameworks.
- Python, the receiver conditions: every assignment of a name in the file counts, in any function and
  in any order: `env = jinja2.Environment()` in one function makes `env` a Jinja environment in
  another, and a later `env = Engine()` does not undo it. A name a function returns, also a function
  of the file (`db = get_db()`, `with get_db() as db`, `db, n = get_db(), 0`), is not a MongoDB
  collection, so `python-nosqli-mongo-query` does not report `db.users.find_one(q)` there.
  `mod.Class()` is always an object of another class, also when it wraps one a rule names: after
  `session = aiohttp_retry.RetryClient()`, `session.get(u, ssl=False)` is not reported by its name.
- `python-verify-off-tls` does not read a call through a from-import or an import alias
  (`from requests import get`, `import ssl as s`), or options kept in a variable
  (`requests.get(u, **opts)`). `ssl=False` on an aiohttp session is still read anywhere among the
  call's arguments (`session.post(u, json=dict(ssl=False))` is reported). It misses `ssl=False` on an
  aiohttp session passed in or returned by a function under another name (`s`, `get_session()`), and
  urllib3's `HTTPSConnectionPool(..., cert_reqs='CERT_NONE')`. Where a receiver was made (aiohttp's
  `ssl=False`, a requests session's `.verify = False`) is read from the file's assignments, so some
  forms are missed or wrongly counted: a subscript receiver (`sessions[k].verify = False`), a name
  assigned more than once (any of its assignments counts, not the last), an annotated assignment
  (`s: Session = requests.Session()`) and an assignment expression (`(s := requests.Session())`).
- `php-verify-off-tls` reads a variable only for a value written out in the same function: a whole
  array (`$opts = array(CURLOPT_SSL_VERIFYPEER => false); curl_setopt_array($ch, $opts)`) or a
  single value (`$verify = false; curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $verify)`).
  It does not read options set one index at a time (`$opts[CURLOPT_SSL_VERIFYPEER] = false`),
  passed in from another function (`function open($url, $opts)`) or kept in a class property
  (`stream_context_create($this->opts)`), WordPress's `'sslverify' => false` or Guzzle's
  `'verify' => false`. It still reports such an array literal when a later
  `$opts[CURLOPT_SSL_VERIFYPEER] = true` turns the check back on. It reports `'verify_peer' => false` wherever it is in the array, also under
  `'http'`, where it turns nothing off (`stream_context_create(['http' => ['verify_peer' => false]])`).
- `js-verify-off-tls` does not read the value through a variable (`const insecure = false;
  { rejectUnauthorized: insecure }`) or spread from one (`{ ...tlsOptions }`), the option written
  with a quoted key (`{ 'rejectUnauthorized': false }`), the request library's
  `strictSSL: false`, a `checkServerIdentity` that accepts any host, minified code's
  `rejectUnauthorized:!1`, `NODE_TLS_REJECT_UNAUTHORIZED` set outside the code (a command line, a
  `.env` file), or set in an environment object rather than on `process.env` itself
  (`{ ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0' }` for a child process,
  `Object.assign(process.env, { NODE_TLS_REJECT_UNAUTHORIZED: '0' })`).
- Python deferred calls are not followed when the function is passed some other way (a lambda, a
  variable, a parameter, `(f)`), when `args` or `kwargs` are not one bracket written out (`args=a`,
  `kwargs=d`, `args=(a,) if x else ()`), on a call's result (`ThreadPoolExecutor().submit(f, a)`), in
  a deferred call's own arguments (`gevent.spawn(f, gevent.spawn(f, a))`), for `gevent.spawn_later`
  and `functools.partial`, nor for a `threading.Thread` that is neither a statement of its own nor
  assigned in one (`threads.append(Thread(target=f, args=(a,)))`), one assigned with a `;` after it
  (`t = Thread(target=f, args=(a,));`), or one written after the `:` of an `if` or `with` on the same
  line (`if x: Thread(target=f, args=(a,)).start()`). A file's own `submit`,
  `run_in_executor`, or a name it defines again over an import (`def spawn`), is the file's.
- Python: a file scanned on its own cannot see a module of the project named like a framework (a
  `flask.py` of the project), so `flask.abort(...)` there is taken as Flask's, as a sanitizer called
  through such a module is, under an alias too (`fl.abort(...)` after `import flask as fl`,
  `m.escape(...)` after `import markupsafe as m`); a project scan tells them apart.
- FreeBSD `package_vulns` knows only the answer pkg 2.x gives on FreeBSD 14.5; any other format is
  said to be one it cannot tell.
- Recording host facts for tests masks every string of a UUID's shape, so a public file name of that
  shape is masked too.
- FreeBSD and OpenBSD: the bot runs as root (daemon(8), rc.d), as on macOS (launchd) and on Linux,
  where systemd also runs it as root but limits it to reading (`CAP_DAC_READ_SEARCH`,
  `CAP_SYS_PTRACE`, plus `CAP_NET_ADMIN` for `[bot] interaction` 3 or 4) with `ProtectSystem=strict`.
  The BSDs have no such limit.
- FreeBSD: the web servers' configurations are not read: a log written elsewhere is not read, and none
  is verified. newsyslog's rotated `auth.log.0.bz2` is not read. `anchor "shentu"` goes at the end of
  an existing `/etc/pf.conf`: a `pass quick` rule before it lets an address through.
- FreeBSD: a pf rules file that is a symbolic link, or is below one, is not supported: `service
  install --pf` refuses it and changes nothing, and `uninstall --pf` leaves such a file as it is.
- FreeBSD: `block_ip` keeps from blocking the default gateway `route -n get default` shows; another
  FIB's gateway, or another path of a multipath route, is not protected (a block drops only packets
  from the gateway itself).
- SSH passwords: each Match block is judged alone, against the global settings. A `Match all` block
  that turns passwords off while the global setting is yes still reports passwords accepted (said
  too much, never too little).
- `block_ip` on Windows and FreeBSD, as on Linux: the address in `SSH_CLIENT` is compared as written
  (not normalised); an SSH session counts only on port 22 (sshd on another port is not protected); and
  a session opened between the connection table's read and the rule being written is not protected.
  The platforms are to be fixed together.
- `python-xxe-lxml-default-parser` does not report `XMLParser(resolve_entities=x)` whatever `x` is:
  a name or a parameter that is `True` at run time (`def load(p, resolve=True)`) is not reported,
  and `python-xxe-parser-entities` reports only `True` written in the call.
- `python-xxe-lxml-default-parser` reports `lxml.html` imported under another name
  (`from lxml import html as lhtml`, then `lhtml.fromstring(s)`) and an HTML parser with options given
  by place (`etree.fromstring(s, etree.HTMLParser(encoding='utf-8'))`). It does not report
  `etree.iterparse(f)`, `fromstring(s)` after `from lxml.etree import fromstring`, or
  `parse(src, parser=None)` (the default parser). It reports a document made from a string written
  out (`'<a/>'.encode()`), and `XMLParser(load_dtd=True)` once more on the line
  `python-xxe-parser-entities` reports.
- `python-xxe-lxml-default-parser`, rare forms: an HTML parser from `lxml.html` stored first and
  given by place (`p = lxml.html.HTMLParser()`, then `etree.parse(f, p)`) and
  `html5parser.fromstring(s)` are still reported; `lxml.html.etree.parse(f)` is not, though it
  parses with the XML parser.
- `block_ip` on Windows checks that Windows Firewall is on and that group policy does not ignore local
  rules; a firewall policy set by MDM (Intune) is not checked, and under one a block rule may do
  nothing.
- Attack detection on Windows reads no error log, so no attempt there is backed by one; IIS's central
  logging (one file for every site) and its IIS, NCSA and custom formats are not read (a site using one
  is reported as not read). IIS logs the path (`cs-uri-stem`) after resolving it: `/a/../b` and
  encoded slashes and dots in the path are logged as the path they resolve to, so path traversal and
  encoding tricks in the path are not seen on IIS (the query is logged as sent and read as on Linux).
  A line cut at 16 KiB before its client address (a very long query) is counted as unparsed, not
  read. Fewer attempts reach L3 on IIS than on Linux (no error log backs one), so fewer automatic
  incident checks start there; the evidence they need is the same. A folder above an IIS log that is a
  junction to another drive is judged itself, but the folders above its target are not.
- `shentu setup` reads a key from stdin as it is when stdin is a pipe: through `ssh -T` (no
  terminal on the server) your own terminal may show it as you type. Use `ssh -t`, or
  `SHENTU_API_KEY`.
- `block_ip` on Windows does not read WinRM's compatibility listeners (80 and 443, when
  `EnableCompatibilityHttpListener` or `EnableCompatibilityHttpsListener` is set): a session through
  one is not protected. A WinRM listener on 443 protects every HTTPS client of the server, so an
  attacking address there cannot be blocked.
- Two `shentu setup` runs at the same time: one may remove the other's new file before it is
  renamed, and that run then stops with an error (nothing is written in its place).
- On Windows, setup restarts a running `Shentu` service at once, also in the middle of a patrol:
  that round's progress is not saved, and the next round may send its alerts again.
- `shentu setup` on Windows does not install Ollama.
- `block_ip` on Windows: a block's task is due at the block's end written with its UTC offset; if it
  does not run then (for example the host's clock or time zone was changed during the block), the
  patrol removes the rule after the block's end, within one patrol run.

- A line one file's calls pass reports in another file, past the cap of 20 findings of one rule in
  one file, may still be marked `checked_by` there (it is never moved to `checked`): what a pass's
  cap left out is kept per pass, not per file it names.
- PHP, a file of several namespaces: its use aliases are not followed at all, nor a class named
  twice in it, and a class of no namespace written in such a file (`namespace A {} namespace { class
  K {} }`) is not found by `\K`.
- Not followed: a hook name that is not a literal (`apply_filters($name, ...)`); a closure registered
  in place (`add_filter('hook', function ($v) { ... })`); a callback kept in a variable or made in place
  (`[$obj, 'm']`, `[new C(), 'm']`); a namespaced function name (`'NS\\cb'`); the `_ref_array` forms
  when the list is not a literal or has keys.
- A callback `[$this, 'm']` or `[static::class, 'm']` reaches `m` of the class the registration is written in;
  an override of `m` in a subclass is not followed, and `[parent::class, 'm']` is not followed at all. An
  `accepted_args` written as a string (`'0'`) or as `-1` counts as not a literal: every argument is passed.
- A receiver from `global $c` or an untyped parameter is not typed, nor a public or protected
  property without a type, nor a function that may return anything else (`return null`) or has a
  `yield`. Where the class is not certain the call is not followed: `new static` reached through
  `self::make()`, `static::make()` or a function; a `public` or `protected` static property, or one
  written `new static`; an untyped private property mentioned any other way (`return $this->c`, as
  an argument, in `list()` / `foreach` / `[...] =`, after `&`, `unset`, on another object such as
  `$o->c`), or in a file with `->{...}` or `->$name`, or in a class with a trait, `__get` /
  `__set` or `foreach ($this as ...)`; a singleton read with `??` (`return self::$i ?? (self::$i = new
  self())`). A fully qualified call (`\App\get_c()`) is not typed. A typed property reaches the
  declared class's method, not a subclass's override of it. A property written through Reflection
  (`ReflectionProperty::setValue`) or `unserialize` is taken for the class its writes in the file
  make. A method
  called on a typed receiver in a file that has no other call of it is not followed when the file is
  scanned on its own (`$c = new C(); $c->m($_GET['x'])` too, when `C` is declared in another file);
  on the product path the project pass follows it from other files.
- A function or method reached only through a callable kept in a variable
  (`$cb = [$this, 'm']; call_user_func($cb, $x)`), made in place (`call_user_func([new C(), 'm'], $x)`)
  or passed in as a parameter (`function run($cb, $x) { call_user_func($cb, $x); }`), or only through
  a top-level name the file gives objects of two classes (`$c = new A(); $c = new B(); $c->m($x)`, also
  when the other is a local of the same name inside a function of the file), is still not followed
  when nothing else in the file calls it.
- A sink written as an option (`rejectUnauthorized: false`) also matches a conditional expression
  that reads the same way (`a ? rejectUnauthorized : false`).
- `when_at = "top"` does not count a literal spread into the call (`**{'verify': False}`) or a PHP
  `array(...)` (`[...]` counts), and of flags joined by `|` takes the first only
  (`LIBXML_DTDLOAD | LIBXML_NOENT`).
- A fragment sink is matched as written: a quoted key (`'rejectUnauthorized': false`) and an index
  (`process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0'`) are not reported.
- `receiver_from` (method and fragment sinks alike) does not follow a receiver written with an index
  (`a[b] = requests.Session()`), an assignment with a type (`s: requests.Session = ...`) or `:=`. A
  name made by the class once still counts after it is assigned something else.
- PHP, a call through a property (`$this->c->m()`) is not followed when the property is declared in
  a parent class or a trait, when its type is a union or an intersection (`A|B`, `A&B`), when its
  class is given only in a docblock (`/** @var C */`) or under a `use` alias (`use X\C as K;
  private K $c;`), when the class has no `m` of its own (only a
  parent class has it), or in a method of another file that a call of the scanned file reaches. It is
  not followed either for a property an anonymous class inside the class names as `$this->c` (that
  `$this` is the anonymous object), nor, in a file of several namespaces, for a class not written in
  full (`\X\C`) or whose short name the file declares twice; before, these could reach the wrong
  class's method.
- MCP: a tool declared in a table or a class is read as one whether or not a request reaches it
  (a declared tool the server never lists still counts), and in JavaScript and TypeScript only:
  Python tools are read through FastMCP's decorator and `@server.call_tool()` only; a TypeScript
  tool's argument declared with a zod number, boolean or enum (`z.number()`, `z.enum([...])`) is
  still input; a Python parameter
  annotated `Optional[Color]`, `Color | None` or with an enum of another file is still input, and so
  is one whose enum's name the file also gives another class or imports; a file must name
  `McpServer`, `CallToolRequestSchema`, `FastMCP` or `mcp` (an import from it) for its tools to be read.
- JavaScript schema checks: the parsers left out are named by the receiver only, so one reached
  another way (`globalThis.JSON.parse(x)`, a parser imported under another name) passes its input
  into functions, and `contentType.parse(req).type` is input; what `JSON.parse` and
  `querystring.parse` return is still not followed into functions.
- MCP tool declarations not read: a handler imported from another file (`handler: runLog`, `runLog`
  imported) or written as a member or a bound function (`impl.fn`, `fn.bind(this)`); a class whose
  `inputSchema` or `run` is its parent class's, a class expression, and `inputSchema` set as a
  constructor parameter property. In a project naming the SDK, an object with a `name`, a schema and
  a `handler` that is no MCP tool (a CLI command table, a job table) is read as one; a file under
  test only, a `.d.ts` or a property naming `McpServer` makes the project count as using the SDK.
- JavaScript destructuring from a path whose member holds input is not followed through `...rest`,
  a computed or string key (`{ ["arguments"]: a }`, `{ "arguments": a }`), an assignment without a
  declaration (`({ arguments: a } = request.params)`), `request.params ?? {}`, or a step through the
  object above the member (`const { params } = request`, `const p = request.params`, then
  `.arguments`): those names hold nothing. A route handler in another file than its registration
  is not read (Express's too).
- Flask and Django: a parameter annotated `int` is left out as if the framework checked it; it
  passes the raw string.
- Python: SQLAlchemy's `text(` written as a bare name is matched in a file that does not import
  SQLAlchemy, and where the file both defines a function `text` and imports the name or
  star-imports a module, or binds it otherwise where the call can read it, even when the
  definition comes after (order is not followed). A class attribute `text` counts for the whole
  file, and a block (`if`, a JavaScript `{ let exec }`) for the function around it.
- JavaScript: a regular expression right after a `}` (`/{/.test(s)`) is read as a division, so a
  lone brace in it can stretch a function's range over the top-level code after it; a binding there
  (`var exec = cp.exec`) is then taken for the function's own, and a bare-name sink call before it
  is not reported.
- JavaScript: a name or path cut down to safe characters with a regular-expression replace
  (`s.replace(/[^a-z0-9-]/gi, '')`) is not read as cleaned: a path or other sink it reaches is still
  reported.
- MCP servers whose tools exist to read or write the files and URLs the model gives them (a file
  manager, a fetch tool) are reported for doing so: such findings are by design, not a flaw of the
  server.
- A JavaScript MCP tool declared in a table or a class, its handler's parameter named `request` or
  `req`, is still read as an HTTP request too: its arguments are input for every rule, path and
  fetch rules included. An HTTP route can be declared the same way (Fastify's
  `route({ name, url, schema, handler })`), and its request must stay input.
- Windows: RDP that reaches the host through an RDP gateway or a reverse proxy on the same host can
  log its failed logons with a loopback address. Those are counted in the report, not alerted per
  source: the real address is not in the event.
- PHP (WordPress): a value stored from the request under a literal key, in an option, a transient or a
  user, post, term or comment meta (`update_option('k', $_POST['k'])`), is input again where the same key
  is read (`get_option('k')`), in any file of the project; such a finding names the writes it comes from.
  A write stores no input for a rule when the value passed one of the rule's sanitizers, a cast or a
  numeric call, or a character whitelist (`preg_replace('/[^#0-9A-F]/', '', ...)`) that keeps out the
  characters the rule's sink needs. A whitelist does not count where the file reading the value can
  decode the characters kept into others (`hex2bin`, `html_entity_decode` and the like). A key made at
  run time, a custom table or an SQL column does not pair.

## v0.5.9 — 2026-11-30

- PHP: in the `crlf` rules, a call that removes both line-break characters makes its result no input
  for their sinks, as long as it only goes through assignment, concatenation and interpolation, on a
  local variable (not a property) no reference, `extract()` or `global` may rewrite (through any function, `implode()` and a
  decoder such as `urldecode` included, it is the input again):
  `str_replace` or `str_ireplace` with a literal search list holding `"\r"` and `"\n"` in any order
  and among other elements, and literal replacements none of which holds either character; `strtr`
  with literal keys and values, or literal `from` and `to`, on the same terms; `preg_replace` with
  one literal pattern that matches every `\r` and `\n`, no `e` modifier, a literal replacement and
  no limit. Only these written-out forms count, and for that class only; removing one of the two,
  a single-quoted `'\r'`, a heredoc, or anything not written as a literal leaves the input reported, as
  does an unqualified `str_replace(` in a file that declares a namespace or a `use function` of it.
- PHP: in the `crlf` rules, a value with its line breaks removed stays so when it is interpolated
  (`"KEY={$v}"`, `"KEY=$v"`) or appended with `.=`, as it already did through concatenation; the
  string is free of line breaks only if every part holding input is, so `"{$clean}\r\n{$_GET['x']}"`
  and `$h = $clean; $h .= $_GET['x'];` are reported. A property interpolated (`{$this->v}`) is
  reported as before.
- PHP: an array every key of which is a literal (`['db.host' => $_POST['h']]`) keeps its keys literal
  when it is given to a function, or to a method of the class no subclass can override (`$this->m($u)`
  of a private or final method or in a final class, `self::m($u)` in a class that extends nothing; not
  from inside a closure or arrow function, whose `$this` and scope can be rebound): a
  `foreach` over the parameter reads its keys as no input there, as it does in the caller; its values
  are still input. This holds only where the caller shows every write of the array (no `extract()`,
  no reference parameter of a call before it, no `global`), and a function's own parameter is no
  longer read as a variable of the global scope.
- A call's value is now what the call returns. Since v0.2.5 the engine read, after a call, what the
  callee's name held, so a source returned by an arrow or a function expression assigned to a name, or
  by a function a destructured `require` binds, was lost
  (`const get = (r) => r.query.x; res.send(get(req))`). Such findings are now reported, in every
  language.
- A function taken from a module the file imports whole is now followed into that module, as a call
  through an import already was: `const headerOf = utils.headerOf`, `const { headerOf } = utils` (also
  renamed) and `const headerOf = require('./utils').headerOf`, after `const utils = require('./utils')`.
  Only where the file cannot bind the name to anything else: a top-level `const` the file only calls, of
  a module the file names once and only reads. Otherwise the call is not followed, as before.
- A sanitizer the code binds to something else of the same name no longer hides the input: a local
  `def secure_filename(x): return x`, `const path = { basename: (x) => x }`, a PHP namespace's own
  `function basename($x)`, `from os.path import normpath as secure_filename`, a parameter of that name,
  or `use function` of another one, in the file itself and, in a project, in any file. A project's
  function of the sanitizer's name that calls the real one through its module
  (`def secure_filename(x): return werkzeug.utils.secure_filename(x)`) still cleans, as does a call of a
  bare-name sanitizer through a module it is known to come from (`werkzeug.utils`, `html`, `markupsafe`,
  `os.path`), which was reported before; through any other module (`re.escape`, `urllib.parse.quote`)
  the input stays reported.
- app_code_audit marks a finding with `checked_by` (cross-file check annotation) when following the
  calls of its file into the project's other files reaches that sink only with the input stopped at a
  sanitizer or check there (a path helper in another file that refuses `..` and absolute paths, a
  Tornado base class's `self.sanitize_next_url()`). The finding is still listed and pushed, with its
  severity unchanged; `checked_by` gives the file, line and kind of that sanitizer or check, its note
  says a check was seen and asks to confirm it covers the flow, and in a file such findings come after
  the others of the same severity. No finding is left out for it. The v0.5.8 known issue "A redirect
  target checked in another file ... is still reported" stands: such a finding is now marked, and still
  listed. A sanitizer whose name, or the object it is called on, appears in its file other than in
  calls and plain imports, or that some file of the project writes as a member
  (`String.prototype.startsWith = ...`), marks nothing; nor does a line some other file's flow reaches
  unchecked, and an audit that could not follow every file's calls marks none. cvebench's
  `-scanpath product` marks findings
  the same way and counts the fixed FP whose findings at the fix all carry `checked_by` apart; the fixed
  FP count itself is unchanged.
- PHP: `extract()` with `EXTR_SKIP` keeps a variable already defined. A function's parameter, and in a
  closure a variable its `use (...)` captures (null if the enclosing scope never set it), count as
  defined, so `extract($atts, EXTR_SKIP)` no longer makes them input: Code Snippets 3.9.2's fix of
  CVE-2025-13035 (a shortcode's attributes extracted in a closure that includes the path it
  captures) is not reported any more, and 3.9.1 still is. `EXTR_IF_EXISTS` replaces a captured
  variable, as PHP does, and is reported.
- cvebench: a `github` case (source from the git tag) may be JavaScript or Python as well as
  TypeScript, and says which with `lang` (`ts`, `js` or `python`, the language of its fix files; a
  `.jsx` file fits `js` as a `.tsx` file fits `ts`). A
  `github` case without `lang` is `ts`, as every one was before, so the existing cases load and score
  the same.
- Rules: a new class, `verify-off` (CWE-347), for a token whose signature is not checked, with two
  rules:
  - `python-verify-off-jwt-unverified`: PyJWT's `jwt.decode` with
    `"verify_signature": False` or `verify=False`, and python-jose's `jwt.get_unverified_claims`.
    A decode with the key, the unverified header alone, or another check turned off is not reported;
    nor yet a decode through an import alias (`import jwt as pyjwt`).
  - `js-verify-off-alg-from-token`: jsonwebtoken's `jwt.verify` told which algorithms to accept by the
    header of the token it checks (read with `jwt.decode`), which lets a token name `none`. A fixed
    list is not reported.
  - Both are tier `info`. Four new bench cases: OpenLearnX (CVE-2026-44720),
    tugtainer (CVE-2026-87004), SQLBot (CVE-2025-15598, not caught yet: the fix is further from the
    decode than the bench reads), and parse-server (CVE-2026-27804, no longer a known gap).
- Rules: a new class, `crlf` (CWE-93, CWE-77), for a line break written into a line-based format,
  with two PHP rules, both tier `info` until measured:
  - `php-crlf-mail-header`: request input, the `Host` header included, in the extra headers of
    `mail()` or `wp_mail()` (their 4th argument).
  - `php-crlf-env-write`: request input in what `file_put_contents` writes to a `.env` file.
  - A value whose line breaks are removed first is not reported, as the line-break entry above says.
    Two new bench cases: Serendipity (CVE-2026-39971) and ci4ms (CVE-2026-39394), both caught.
    A third, Element Pack Addons for Elementor (CVE-2026-0673), was found by measuring the rules
    on the existing cases after they were written; it is caught, and the rules were not changed for it.
- PHP: input that goes through an array function inside a function it is given to (`array_merge`,
  `array_values`, `array_slice`, `array_keys`, `array_flip`, `array_combine`, `array_unique`,
  `array_reverse`, `array_chunk`, `array_column`, `array_replace`, `array_fill_keys`, and the first
  argument of `array_diff` and `array_intersect`) is now followed there, as it already was in the
  function that reads the input: `g($_POST)` with `function g($u) { foreach (array_flip($u) as $k => $v)`
  putting `$k` into a mail header is reported. So is a function that reads input itself and returns it
  through one of them, when the input is among the values or keys (input only in an offset, a length, a
  flag, a search value or a column name is not reported, as before). `parse_str($q, $out)` now fills `$out` with the input of
  `$q`, its fields and keys, line breaks that `%0d%0a` decodes to included; the one-argument form is not
  followed, as before.
- PHP: a closure called where it is written is followed after every keyword the PHP grammar lets an
  expression follow (php-src's `zend_language_parser.y`): `clone` and `yield from` join `return`,
  `echo`, `print`, `throw`, `yield`, `include`/`require` and `and`/`or`/`xor`, in any case. A method or
  static of a keyword's name (`$o->return(...)(...)`, `$o->do(...)`, `Foo::clone(...)`) is a call of it,
  and no longer reported as such a closure; a function of that name neither.
- app_code_audit's cross-file check annotation (`checked_by`) is no longer given through a member
  alias (`const f = b.f`) whose member any file of the project may write: `require('./b').f = ...`
  under any specifier of the module, through a handle on it, with any assignment operator, as a
  destructuring target or a computed key, on an object that may be it, or wherever the module
  object is used other than by reading or calling a member (passed to `Object.assign`,
  `Object.defineProperty` or any function). The finding is reported as before. A write on another
  module, or on a file's own `exports`, keeps the annotation.
- PHP: `unset($p)` leaves `$p` undefined, so a later `extract(..., EXTR_SKIP)` sets it from the array,
  as does `EXTR_PREFIX_SAME` (no collision then), and input that arrives so is reported: a parameter,
  a method's, a closure's `use` variable or a local, also when only one branch unsets it. `$p = null`
  still counts as defined, and so does `$p` assigned again after `unset()`; the other `extract()` flags
  read as before.
- PHP: in the XSS output rules (`php-xss-echo-html`, `php-xss-echo-attribute`, `php-xss-echo-url`), an
  escape function the code may bind to something else no longer hides the input, as in the other rules:
  in a file that declares a namespace, an unqualified `esc_html(`, `esc_attr(`, `esc_url(` or another
  escape function is reported when the project declares a function of that name in a namespace, or a
  `use function` brings in another one. `\esc_html(` is the global one, and in a file of no namespace a
  function of that name is WordPress's own, as before.
- Python: an empty string literal (`''`, `b''`) in a file no longer turns off the sanitizers called
  through their module there (`werkzeug.utils.secure_filename(x)` after `import werkzeug.utils`): the
  check that the module's name is not bound to anything else read any empty string as that name. A
  module name bound again (`werkzeug = fake`, `import evil as werkzeug`) is still no sanitizer.
- Python: a sanitizer the rules write with its module (`html.escape(`, `markupsafe.escape(`,
  `os.path.basename(`, `tornado.escape.xhtml_escape(`), and an escape function the output rules read
  so, counts only where the call is of that module as the file imports it from outside the project:
  `import html`, `import os` or `from os import path` then `path.basename(x)`, `from urllib import
  parse` then `parse.quote(x)`. A project's own `html.py`, `import re as html`, `import html.parser as
  html`, `html = re`, a parameter named `html`, the function rewritten (`markupsafe.escape = ...`,
  `setattr`), a name imported from two different modules, or no import at all leave the input
  reported, as does a method of an object
  (`self.escape(x)`). A module imported under another name (`import markupsafe as m`) is reported as
  before.

### Known issues

- A sanitizer kept in a variable (`const clean = escapeHtml; res.send(clean(req.query.x))`) no longer
  cleans, and a name given a clean function after holding a source (`let f = <source>; f = () => ...`)
  is read as both: the input is reported.
- A function imported from another file, a destructured `require` too, gives its call the taint of its
  arguments; its body is not read, so a helper that checks or rewrites the input is still reported.
  A destructured `require` is now read as `h.pick(x)` already was. Code whose fix is such a helper goes
  from not reported to reported, and carries no `checked_by`, as the check in the other file is not seen.
- A `checked_by` mark of JavaScript or Python may name the sanitizer or check a function had before
  the project bound its name to another one in a way the audit does not read (a rebinding in another
  file, a decorator spanning lines): the finding is still listed, and the note asks to confirm.
- When a framework's own source is scanned, a sanitizer or check it imports from one of its own
  modules is read as bound to something else (engine-sanitizer-shadowing): an `if` check such as
  `url_has_allowed_host_and_scheme` no longer stops the input, and findings are over-reported;
  `safe_join` is over-reported on some call paths too. An application that imports them from the
  installed package is not affected.
- When the project has a file of the same name as a package a sanitizer is imported from
  (`util/flask.py` beside `from flask import url_for`), that sanitizer is read as bound to something
  else (engine-sanitizer-shadowing), and the input it stops is reported. So is a sanitizer called
  through its module (`util/html.py` beside `import html`, then `html.escape(x)`).
- In Python, a member of the same name as a sanitizer in the same file (`n = cfg.secure_filename`), read
  or written, makes that sanitizer read as bound to something else (engine-sanitizer-shadowing), and
  the input it stops is reported.
- Serendipity 2.6.0, the fixed release of CVE-2026-39971, is still reported
  (`php-crlf-mail-header`): its headers have their line breaks removed, but they are then passed by
  reference through a plugin hook and joined with `implode()`, and either one makes them input again.
- ci4ms 0.31.4.0, the fixed release of CVE-2026-39394, is still reported (`php-crlf-env-write`): the
  value has its line breaks removed, but it then goes into the file through `preg_replace`, and any
  function makes it input again.
- Element Pack Addons for Elementor 8.3.16, the fixed release of CVE-2026-0673, is still reported
  (`php-crlf-mail-header`) for three reasons, each enough on its own. The file declares a
  namespace, so its unqualified `str_replace(` removing the line breaks is not read, as the
  line-break entry above says. Headers built in a variable and then given to `wp_mail` lose the
  mark, since `wp_mail` is not known to take its arguments by value (given to `mail`, or passed
  straight as the argument, they keep it). And the email in the header is checked with `is_email`
  only in a condition (here, one that sets an error flag): a condition is not read as a check, in any
  form (`if (!is_email($m)) { return; }` neither); only `is_email`'s value used in place of the input
  is.
- PHP: a field of `parse_str($q, $out)` that a project's own helper then makes clean is still reported:
  `urlencode` applied to each value while a helper builds a query string, `esc_sql` inside a query
  builder's method, or a table name checked against the real tables. The engine does not read the
  cleaning inside such helpers.
- JavaScript and PHP, in the XSS output rules: a name bound to an escape function is no escape function
  (`const esc = require("escape-html")`, `const enc = require("he").encode`,
  `const esc = escapeHtml.bind(null)`, PHP `$esc = 'htmlspecialchars';`), and the input is reported.
- PHP: an expression in a `case` label is not read (the parser skips it), so a closure called there,
  or a sink in it, is not reported.
- PHP: in a file that declares a namespace, an escape function (`esc_html(` and the like) is no escape
  function when that file has a class method of the same name, or when another file of the project
  declares a function of that name in another namespace (or in none); the input is reported.
- Python: in a file that calls `Markup(...)` after `from markupsafe import Markup`, `Markup.escape(x)` is
  no escape function there (the call reads as the name bound again), and the input is reported.
- `python-verify-off-jwt-unverified` reports a token decoded without its signature checked also when
  the code then verifies it with the provider's keys, and a decode with `verify_signature` off that
  runs unless a setting turns verification on: the rule reads the decode, not what follows it or the
  condition around it. The v0.5.9 release measurement has 2 such lines.
- PHP: input an AJAX handler reflects is reported also when the handler first checks the user's
  capability and the request's nonce through a helper method (`$this->verify()` calling
  `current_user_can()` and `check_ajax_referer()`), which leaves only the user's own request. The
  v0.5.9 release measurement has 1 such line.
- `php-crlf-mail-header` reports some `wp_mail()` calls whose headers carry no input, when the headers
  sit in the same array as an input value such as the recipient (`''` included, with or without
  `apply_filters()`): the rule reads the whole array as input. The v0.5.9 release measurement has 4
  such lines, in a plugin and in WordPress itself; 2 more come from the v0.5.6 known issue on a value
  read back from a query that takes input.

## v0.5.8 — 2026-11-29

- A new rule tier, `reference`, for a rule about how a call is made rather than about input reaching
  it (only a rule with `sources = []` may have it). app_code_audit and chat list its findings after
  the others, marked as reference; the daily report gives them one line with their count. They are
  never pushed and never given to attack detection. The `info` and `alert` tiers are unchanged.
- A Debian or Ubuntu package held with `apt-mark hold` (dpkg state `hi`), or marked for removal but
  still installed (`ri`, `pi`), is checked as an installed one is. The package list went by dpkg's
  `ii` only, so a held package was neither checked nor said (the v0.5.7 known issue). A package dpkg
  has on the disk but not installed in full marks the package list partial, named there with its
  state (20 at most, the rest counted). One whose files are all unpacked (unpacked, half-configured,
  triggers awaited, triggers pending) is checked at the version dpkg records. One half-installed, or
  in a state not read, is not checked: it is listed in `packages_not_checked` with its state, before
  the ones with only their configuration left (config-files), which are listed only. The first 20
  are listed, the rest counted in `packages_not_checked_more`. The tool's description says both
  fields.
- block_ip reads the server's DNS servers and default gateways (`/etc/resolv.conf`, systemd-resolved's
  copy, `/proc/net/route`, `/proc/net/ipv6_route`) through the host source, as the SSH sessions it
  also checks: a replay or another host's survey is never answered by the machine running it. One of
  them there but not read now refuses the block (`state_error`); before, the error was dropped and the
  list taken for empty, so the gateway or DNS server could be blocked. A file absent (no
  systemd-resolved, no IPv6) is still no entry.
- app_code_audit, app_vulns (lock files and site-packages) and the WordPress plugin list walk the
  host source, as the web roots they start from already came from it: a replay or another host's
  survey is never answered by the machine running the check. Links are still not followed, a file
  is read only if it is the one the walk saw, and the limits are the same. A web root or app path
  there but not read (no permission, or a replay that lacks it) is now listed in the audit's
  `not_checked`; before, it was audited as an empty folder. A replay of a fixture recorded before
  this version says every such path not read, never "not there".
- package_vulns reads every page of OSV's answer: OSV gives at most 1000 advisories a query and
  names the next page; only the first was read, so the kernel's list stopped at 1000 (on Ubuntu
  24.04, 383 CVEs fewer than another scanner found). Past 10 pages a package's rest is said in
  `partial`, never cut quietly.
- package_vulns on Ubuntu: a USN covers every release it fixed, and its aliases name CVEs some other
  release has only (USN-7980-1 names CVE-2025-11187, which OSV has for 25.10 and 26.04, not 24.04).
  Of a USN only the CVEs OSV also lists for that package on the host's release count now, so a CVE
  of another release is no longer marked actively exploited (KEV) on this host, nor counted on the
  surface, nor taken for a CVE OSV already reports when a third-party PHP or nginx is compared with
  upstream. A USN whose package has no CVE-named advisory to tell its CVEs' release by is counted in
  `kev_unchecked` and named, never dropped quietly.
- Windows: Shentu's own files opened without following a link (the dispatch log, the AI budget
  reservations, the auto-incident and audit locks) are checked and used through one handle, opened
  not following a symlink or junction. Before, the file was looked at, then opened by its name, and
  the two compared in a way that cannot tell on Windows: a file swapped for a link in between was
  opened through the link. A deduplicated file (Windows Server Data Deduplication) is still opened;
  another kind of reparse point is said, not opened.
- Windows: site_profile, the processes, listening ports, accounts and SSH tools, log_search and the
  Python site-packages check go by the host read (Windows or not), as the macOS ones do, not by the
  machine running the check. Replaying a Windows host's reads, or checking one from another machine,
  no longer gives the Linux answer, and site-packages matches a Windows venv's `RECORD` paths (without
  case, as Windows names files, and with an old pip's `\`): a genuine `.pth` a package's `RECORD`
  lists is no longer reported as unknown. On a Windows host where Apache shows (an `httpd.exe` process
  or service, `C:\Apache24\conf\httpd.conf` or `C:\xampp\apache`), site_profile's `risks` list one
  more unchecked risk, `unchecked:notyet:apache:windows`: Apache there is not checked yet, so
  CVE-2026-119618 (HTTP/2) is not evaluated. The daily report lists it under "Not checked by this
  release yet", not under the missing-permission heading.
- `app_vulns` and the daily patrol check the Python packages in Docker images against OSV as PyPI,
  with the CISA KEV mark. They are read from Docker's overlay2 image store on disk; no container is
  started and the daemon is not asked. Each tagged image's layers are stacked as overlayfs stacks
  them: a higher layer's file replaces a lower one's, a deleted file (a whiteout) removes only that
  name in its own folder, and an opaque folder hides the lower layers' files in it. Until now a
  package inside an image was not checked at all. A store that is there but could not be read
  (not root, a file not read, past the bounds of 50 images, 200 layers or 200,000 files) is
  reported as not checked, each such line of the daily report on its own; a host with no Docker
  store says so apart. The store's folders are not followed when they are symlinks, and when the
  run is stopped the images left are said not checked. Images in containerd's store (new
  Docker releases keep them there by default: `/var/lib/containerd`, or `containerd-snapshotter`
  turned on in `daemon.json`) are not read by this release: `partial` says so rather than "no
  images", and the daily report lists it under what this release does not check yet. The store is
  read only when the host read is this machine itself: a replay says the images were not checked.
  A `.pth` in an image is never taken as a tool's own.
- package_vulns' overview tells how many of the vulnerabilities a fix is known to be out for
  (`fix_available`, also per package) and how many it is not known for (`fix_unconfirmed`). A
  fix is known when the advisory is a distribution's update notice (DSA, DLA, USN, RLSA, ALSA,
  SUSE-SU) or an ALAS. A php.net or nginx.org entry is counted in `fix_available` too: the fixed
  release is out upstream, though the repository the package came from (sury, for one) may not have
  packaged it yet. The rest, such as
  a CVE entry of Debian's or Ubuntu's tracker, are unconfirmed: the overview does not fetch each
  advisory to tell, and `fix_note` says that unconfirmed is not "no fix". Until now the count
  mixed them; `package` set still gives each one's `fixed_version`, without the counts.
- The patrol's cooldown of `sudo:nopasswd` compares its rules too, every one (not only the three
  its text shows): when a no-password rule is added or removed while the risk is already reported,
  it is pushed again within the cooldown; the same rules stay quiet as before. After upgrading, the first patrol
  pushes a `sudo:nopasswd` already reported once more (its cooldown is kept under a new key).
- site_profile on Linux and macOS says two more risks. `sudo:nopasswd` (a warning): sudoers lets
  someone run every command with no password: `ALL` anywhere among the commands a NOPASSWD tag
  covers (it holds up to a PASSWD tag), a command alias that is ALL or cannot be told, a command
  whose path is a folder or holds a wildcard (`/usr/bin/`, `/usr/bin/*`: sh among them; a
  wildcard in the arguments only is not), a command masked as a secret would be, or
  `Defaults !authenticate` for everyone, a user or a run-as account; in any sudoers file, for a
  group or ALL. The one exception is the cloud image's default user: such a rule in
  `/etc/sudoers.d/90-cloud-init-users` (that path only) for cloud-init's `default_user` (read from
  `/etc/cloud/cloud.cfg` and `cloud.cfg.d/*.cfg`, not user-data; one set in a way not read, such as
  `{name: x}`, a quoted key or JSON, is none) alone is `sudo:nopasswd:cloud-init`
  (info, in the report only), whose text says it is safe only while that user logs in with a key
  alone. NOPASSWD for some commands only, or `Defaults!cmd !authenticate` for some, is
  `sudo:nopasswd:some` (info). Each rule is listed with what it runs and the account it runs as.
  The rules are read through every `#include`/`@include` and `includedir` as sudo reads them (names
  with a dot or ending in `~` skipped). A file not read, or sudoers from sss or ldap, is said as
  `unchecked:sudoers`, never taken for no such rule. A recording keeps sudo's tags only in sudoers
  files (`/etc/sudoers`, `/etc/sudoers.d/*` and what they include), in their rule lines, where the
  word after the tag is a command (`ALL=NOPASSWD: /path`, `(root) NOPASSWD: DEPLOY`, `sudoedit`, an
  option), so a replay reads these rules as written; everywhere else the secret masking is as
  before, and now also masks the value in `(x) PASSWD: !<password>` and `FOO: PASSWD: ALL-<password>`. `reboot:pending` (a warning): an update waits
  for a reboot, its old kernel or libraries still running. On Debian and Ubuntu it is
  `/run/reboot-required` (with the packages it names); elsewhere a kernel in `/boot` newer than the
  running one of the same flavor (`+debug`, UEK and the distribution's own kernel compared apart).
  A running kernel not in `/boot` (a container) is not compared.
- file_changes and log_search's hard-link check read the host as the other checks do, through the
  host source: a replay or another host's survey reads that host's files, not the machine running
  the check, a Linux or macOS host's recording read on a Windows machine too (its paths keep their
  "/": the walks, the log allowlist, the site-packages search, the WordPress plugin search,
  app_vulns' and app_code_audit's path argument, and the audit resuming where it stopped spell them
  as the host does). The host source's file details now carry the status-change time (ctime, which
  file_changes counts as before: a file whose mtime was set back still shows) and the hard links;
  these checks are made on Unix only (on Windows the details say they do not apply, never 0).
- A file app_code_audit, app_vulns' lock-file search or the WordPress plugin search would read that
  is not a regular file (a FIFO, a device, a cloud or HSM placeholder such as a OneDrive file not
  on the disk) is said rather than skipped quietly: the audit's `not_checked` and app_vulns'
  `partial` count them and name the first three; a plugin's `.php` file of that kind is named among
  what was not read when no header was found. A link is not followed, as before, and not counted.
- A refused connection to a model outside this host is said "connection refused" on Windows too;
  it was said "connection failed" there (Windows gives WSAECONNREFUSED).
- sudo's risk texts say each rule by its file, whom it is for, what it runs and as whom
  (`/etc/sudoers.d/90-admins: %admin (every command, as root)`), not by its line: a pushed text
  is no longer masked to `[REDACTED]`. A secret in a command's arguments or a run-as list,
  written as `key=value` or in one of the forms below, is masked in the text itself, so the
  survey's own output (onboard, the saved profile) does not hold it either.
- `hostfacts -record` records what site_profile reads of the host as well as the facts:
  cloud-init's configuration (whose default user's sudo rule is told apart), the web servers'
  package queries, `/run/reboot-required`, Docker's and Podman's sockets. A replay of the
  recording no longer loses `sudo:nopasswd:cloud-init`.
- The secret masking (fixtures, logs, what the model is given, Windows checks' command lines)
  now also masks a password given as a command's own argument: `-p<secret>` after a program of
  the mysql family (`mysql`, `mysqldump`, `mysqlcheck`, `mysqladmin`, `mysqlbinlog` and the
  others, `mariadb` and its tools, in any case, `.exe` too), `--password <secret>` or
  `--passwd <secret>` as the next argument, and curl's or wget's `-u user:<secret>` /
  `--user user:<secret>`; also in a JSON argv on one line (`["mysqladmin","ping","-p<secret>"]`,
  `"--password", "<secret>"`, `"-u", "user:<secret>"`, as docker inspect and a healthcheck write
  them). `key=value` was masked before. A process's command line (`/proc`, `ps`, Windows') is
  masked argument by argument, so a `;`, `|` or `&` in a password is masked with it; in other text
  (a log line, a shell's history) a command reaches only to an unquoted `;`, `|` or `&`, so a git
  refspec (`git push -u main:main`) or `tar -pcf` after it is left. `-P 3306`, `docker run -p
  8080:80`, the `mysqld` and `mariadbd` daemons' `-port=`, `--password-file=/path` and a bare `-p`
  are left as they are.
- The host survey parses commands' output as written, not masked first (packages and rpm vendors,
  the firewall's rules, macOS's platform, accounts, processes, listeners, pf and protections): an unclosed private key marker in one process's path, or in
  an iptables rule's comment, no longer hides the processes or rules after it. The output is
  parsed as written; the fields kept from it are masked, and so is a command's error text in a
  message. nginx's and PHP's package queries are read masked (the package manager's text).
- The cryptominer check matches a process's command line as written (Linux, macOS, Windows): a
  renamed miner whose options follow a password the mask takes whole (`mysql -p' -o stratum+tcp://…
  '`) is still found. Its evidence, and what the model is given, stay masked.
- Attack detection reads PHP's error logs and journald's messages as written, not masked first:
  a request's text echoed before PHP's location (an unclosed private key marker) no longer takes
  the location with it, so the sink keeps its error-log evidence. The events keep only times and
  locations, and nothing from them is output. That evidence counts only from a source the web
  account cannot write: a journald message from a unit's root process while the application
  cannot run as root. An error log file (nginx's, Apache's, PHP-FPM's) and PHP's own messages,
  which FPM's workers write (to a file, syslog or stdout), never count: on a PHP-FPM host a
  request does not reach L3 by them.
- rpm's changelog, searched for a CVE's fix backported by the package (nginx, PHP, a bundled
  library), is read as written: an unclosed private key marker in an entry no longer hides the
  entries after it, so a backported fix is no longer reported as open.
- On Windows, log_search masks a field's value on its own before its name and value together: a
  value starting with a program (`CommandLine=mysql -u root -p<secret>`) is masked; masked only as
  `Name=value`, the `=` before it hid the program. A masked value's marker stays whole after its
  field's name (`Password=[REDACTED PRIVATE KEY]`, not `[REDACTED] PRIVATE KEY]`).
- sudo's rule for cloud-init's default user (every command, no password) is a warning, not info,
  when sshd lets every user log in with a password: PasswordAuthentication yes, or sshd's default
  on a known distribution, and no Match block in any sshd config file (every file read; an
  Include with a %-token or ~ counts as maybe one; with no main sshd_config, as with no sshd or
  openSUSE's /usr/etc/ssh alone, it is not raised). If that user has a password set (cloud-init
  locks it by default), whoever guesses it is then root at once. The survey's sshd facts say whether a Match block may change a setting (`match`)
  and which settings a file sets (`set`).
- On Windows the checks read a service's command line, a registry string and a scheduled task's
  XML as written, not masked first: an unclosed private key marker in a service's path, a home's
  path or a task's description no longer hides an unquoted service path, a startup folder or the
  task. What they output stays masked.
- The site's home page: a section that rises into view (the tally, open source, the latest release
  with the river) no longer stays blank when the page is reached in its middle, as from a link to
  an anchor, by going back to the page, or by a jump. A section shows once any part of it is in the
  window; sections in the window when the page loads, and every section on a page opened at an
  anchor, show at once.
- PHP rules follow `extract()` of an array not written out. After `extract($args)`,
  `extract($_POST)` or `extract(wp_parse_args($atts, [...]))` (which keeps every key of `$atts`),
  each variable of the function may hold that input until it is assigned again: one defined before
  (a template loader's `$template_name`, overwritten by `extract($args)`) and one never assigned
  (`$team_id` after `extract($opts)`). Before, no variable was set, so a shortcode's attributes
  passed this way reached `include` or `call_user_func()` unreported (CVE-2023-6996).
  `extract(shortcode_atts($defaults, $atts))` sets the keys of `$defaults` only, and never
  `$defaults` itself; `EXTR_SKIP` and the `EXTR_PREFIX_*` flags overwrite nothing; a property of a
  value `extract()` set (`$wpdb->prefix` after `global $wpdb`) holds no input, an index of it does.
  The flags count as PHP reads them: `EXTR_SKIP` and `EXTR_PREFIX_SAME` overwrite nothing,
  `EXTR_IF_EXISTS` overwrites but creates nothing, `EXTR_PREFIX_ALL` and `EXTR_PREFIX_IF_EXISTS` set
  only `prefix_` names (any such name when the prefix is not written out). A variable `extract()`
  creates around a closure is seen in it only through its `use (...)`, and its parameters are the
  caller's values.
- PHP rules: after `preg_match($p, $s, $m)`, `preg_match_all()`, `parse_str($q, $out)` or
  `exec($c, $output)`, the variable written by reference is the call's, so a value `extract()` set
  there before is gone; whether it holds the subject's input is still not followed, but a variable
  that is the subject itself (`preg_match($p, $m, $m)`, `parse_str($q, $q)`) keeps what it held.
  A `catch (E $e)` variable is the exception, not what the name held before.
- PHP rules: WordPress's `$wpdb` kept in a property (`$this->wpdb = $wpdb`, `$this->db = &$wpdb`,
  `self::$mysqli =& $wpdb`) is `$wpdb` wherever the same file queries through it
  (`$this->wpdb->get_results(...)`), so request input concatenated into such a query is reported;
  before, only `$wpdb` itself was a sink. The class (or a trait of the file it uses) must show the
  assignment: a property named `wpdb` or `db` alone, one set in another file (a parent class), or
  one another class of the file gives `$wpdb` is not read as `$wpdb`.
- PHP rules: request input passed to `$wpdb->prepare()` for a `%s` placeholder written inside
  backticks, where the value is a column or table name (also a numbered `%2$s`), is reported
  (`php-sqli-prepare-identifier`): `prepare()` quotes the value as a string, which does not protect
  an identifier. Before, `prepare()` counted as escaping every value. A `%s` between quotes, standing
  alone, after `ORDER BY` or in `LIMIT`, `%d` and `%i` are not reported.
- PHP rules: input put in `array(...)` and passed to another function keeps its input, as `[...]`
  did (`edit_status(array($_REQUEST['id']))`); before, `array(...)` read as a call the engine does
  not know, so the input did not cross into that function's sinks.
- Python rules: Tornado request arguments (`self.get_argument()`, `self.get_query_argument()`,
  `self.get_body_argument()`) passed to `self.redirect()` are reported; before, neither the arguments
  nor `self.redirect()` were read by the redirect rule.
- PHP rules: PSR-7 request input (`$request->getQueryParams()`, `->getParsedBody()`) passed to a
  redirect response (`new RedirectResponse($url)`) is reported.
- PHP rules: a Symfony request's body (`$request->getContent()`, `$request->toArray()`) written into
  SQL in the same function is reported, an ORDER BY column too.
- PHP rules: a cell read with `fgetcsv()`, as from an imported CSV file, and passed to `unserialize()`
  without `['allowed_classes' => false]` is reported.
- A new JavaScript rule, `js-file-upload-client-name-write`: an upload written with
  `fs.createWriteStream()`, `fs.writeFile()`, `fs.writeFileSync()` or `fs.promises.writeFile()` under
  the name the client sent (multer's `file.originalname`) is reported. express-fileupload's `.name` is
  not read.
- Route models can name the hook a call registers (`hooks`): the call counts only when its first
  argument is one of those names, written out as one string; a variable, a constant or a joined
  string there does not count. `path` and `hooks` cannot be used together.
- PHP rules: the editor data Elementor passes to `elementor/editor/after_save` callbacks (the second
  parameter, every element's settings, which contributors and up write) is request input. Before,
  a URL read from a widget's settings there and fetched (`getimagesize()`) was not reported.
- cvebench scans as app_code_audit does by default (`-scanpath product`): each file on its own,
  then the calls across files, merged. Before, it decided each flow with the calls across files
  (`Project.Scan`, now `-scanpath project`), so a check written in another file took a finding away
  that app_code_audit still shows. The rules are the same; the bench's fixed false positives
  usually rise, closer to what a user sees (measured on v0.5.8's cases: nothing reported
  fewer). The report's header names the scan path and the project caps.
- bench: the baselines are rerun on the product scan path (`baseline.md` for cves, and now
  `baseline-holdout.md`, `baseline-cves-ts.md`); the one before was the first run, on 59 cases,
  scanned file by file.
- `php-nosqli-mongo-query` and the CodeIgniter, Doctrine, Drupal, Joomla and Yii SQL rules: a
  method sink (`$Db->find(...)`, `->where(...)`) reached from another file is not reported when the
  project's own classes declare a method of that name and nothing app_code_audit reads names the
  library: not its PHP code, a string in it, composer.json, composer.lock, nor the name of a package
  under vendor/ (whose files it does not read). The call is the project's own (a WordPress plugin's
  SQL helper). Before, a method of that name counted on any object. It stays reported when anything
  names the library, when no class of the project declares the method, and whenever app_code_audit
  left a file out: a folder it skips (node_modules/, .git/), one more than 8 levels deep, a PHP
  file over 1 MiB or not readable (a script or another language's file left out does not count),
  more than 20,000 files, a walk cut short, or composer.json, composer.lock or vendor/ not read. A
  call found in the file it is written in is reported as before.
- `php-deserialization-wp-maybe-unserialize`: an argument that is an array on every path is not
  reported (`maybe_unserialize(array('fields' => $_POST['f']))`, an array written by key, `explode()`),
  also when a function of the code's own passes its parameter on as is: `maybe_unserialize()`
  unserializes strings only and returns an array as is. Before, the input in the array counted. One
  value of the array, a string made from it, and a path where the input arrives as a string are
  still reported, and so is an array the code may write some way the engine does not follow: a
  variable of the global scope or declared `global`, a file with `$$name`, `${...}` or `$GLOBALS`,
  or one passed whole to a method, a computed callee, a PHP function that takes it by reference, or
  a function the project does not declare (WordPress's own, but for a few that take it by value) or
  declares with a parameter by reference. An object's property or what a call returned is never
  taken as an array (`$this->x`, `$o->p`, `self::$x`), nor an index of a variable assigned an object
  with `new` (ArrayAccess); only a variable of the function or an index of it.

- Rule patterns: a sanitizer, source or sink written as a call that holds an unclosed inner call
  (`str_replace(array("\r", "\n"`) matches the whole outer call, as the `[...]` form does. Before,
  it covered only the inner `array(...)`, so such a sanitizer cleaned nothing. No rule shipped uses
  one; `php-nosqli-mongo-query`'s `json_decode(file_get_contents('php://input'` source now spans the
  whole `json_decode(...)` and reports as before.
- Rules: a function sink's `[[args]]` can name the argument holding a handle (`handle`, with
  `receiver`): `fwrite($fp, ...)` then counts only when `$fp` was made by one of `receiver`
  (`fsockopen()` say): in place, by the nearest assignment before the call in the same function, or,
  for `$this->fp`, by an assignment to the property elsewhere in its class's file. A handle whose
  origin the code does not show does not count (a parameter, `STDOUT`, a method's return value, a
  static property set in another method, an array element or a `foreach` variable). A file with
  more than 4096 property assignments is given up for this (its scan records the cut
  `handle-table`). Nothing is kept unless a rule uses it, and no shipped rule uses it yet.
- PHP: a `foreach ($a as $k => $v)` over an array whose every key is written in the code
  (`['db.host' => $_POST['h']]`, `array('a' => ...)`, a list, later writes by literal key only) gives
  `$k` no input: only the values are input. A key header (`"X-Key: {$k}"`) or query part built from
  such a `$k` was reported. The key is still input when the array is written under a computed key,
  given input whole (`$a = $_POST`), redefined by `extract()`, passed by reference to a function that
  may write it, not a literal on one path, or holds a computed key or a spread (`...$a`).
- PHP: a closure called where it is written (`(function ($atts) use ($path) { ... })($atts)`, also
  `static function` and more parentheses around) gets each argument in the parameter of its place,
  as a helper function does: input passed there that reaches a sink, or an `extract()` of it inside,
  is reported. The parameter was not tied to the argument, so nothing passed in was input. A closure
  returned by another and then called (`(function () { return function ($a) { ... }; })()($x)`) is
  not followed yet.
- PHP: `parse_str($q)` and `mb_parse_str($q)` with no result array (before PHP 8 they set a variable
  of the scope for each key) are followed as `extract()` with no flags: a variable defined before is
  input after it. A result array, a method of that name or a string with no input sets none. Both
  calls and `extract()` are read in any case, after `@`, a leading `\` or `$r =`.

### Known issues

- A recording (`hostfacts -record`) holds what the facts and site_profile read through the host
  source. What a check reads of the machine directly is not in it: certbot's certificates
  (cert_expiry), Docker's and containerd's image stores. A test holds the list of such reads in
  tools and checks, line by line, so a new one is told; hostenv (the host source itself) and attack
  detection are not scanned. Only Linux fixtures are checked this way so far, and the survey is recorded with
  no app paths (lock files under `APP_PATHS` are not recorded).
- A Python package's `RECORD` with a line that opens a quote and never closes it is read as one
  field from there to its end: the rows after that line are not used, and a `.pth` file they would
  prove a tool's (setuptools, virtualenv, an editable install) is listed as not proven (reported
  more, never hidden).
- A command's own password is not masked when it is only JSON punctuation (`, : { } [ ]` and
  spaces), past a space in it (a command line joins argv with spaces; quoted in a shell line it is
  masked whole), past an unquoted `;`, `|` or `&` in a log line or a shell's
  history, in a JSON argv printed over several lines or after a string holding `]`, or given to
  another program's option (`sshpass -p`, `redis-cli -a`, `ldapsearch -w`,
  `smbclient -U user%<secret>`, `mongosh -p`, `htpasswd -b`, curl's `--pass` and
  `-E cert:<secret>`).
- The cloud-init sudo warning reads PasswordAuthentication only: it is raised although
  `AuthenticationMethods publickey` allows keys alone, and not raised when PasswordAuthentication is
  no but `KbdInteractiveAuthentication yes` with `UsePAM yes` still takes a password.
- Drupal installed without Composer (no `composer.lock`) has no host check yet for core's installer
  advisories (SA-CORE-2026-017, SA-CORE-2026-019); one installed with Composer is reported by
  app_vulns through OSV, and marked as exploited when CISA's KEV catalog lists it.
- Some checks still read texts masked when read in: on Windows event data (each field masked on
  its own; log_search's text of an event is masked field by field).
- A secret whose name and value an event gives in two fields (a name in one, the value in the next)
  is not masked in log_search's text; Windows' own events give none so (CommandLine, ImagePath and
  ScriptBlockText are one field each).
- A user's name of `mysql` given to an option in text (a log line, a shell's history, a cron line:
  `--user mysql -p5432`, `psql -U mysql -p5432`) is read as the program, and the `-p` after it is
  masked (a process's command line, judged argument by argument, is not); a file named `.mysql`
  (`psql -f backup.mysql -p5432`) is read so in text and in a process's command line alike.
- log_search matches the masked text: what the mask covers cannot be found. A pattern matched
  against the text as written would tell, match by match, what a masked secret is.
- A recording (a fixture) holds the masked text only, so a check replayed from it can decide
  otherwise than on the live host: the cryptominer check, on options the mask covered, and attack
  detection, which can have less error-log evidence (an error log or journald message whose
  location the mask covered).
- A redirect target checked in another file (a Tornado base class's `self.sanitize_next_url()`) is
  still reported: app_code_audit reads each file on its own first, and that finding stays when the
  calls across files show the check.
- `js-file-upload-client-name-write` reads no allowlist as a check: an upload written under the
  client's name after its extension or MIME type was checked against a list (express-cart 1.1.7) is
  still reported.
- Input handed to a route generator that builds a path on the site is still reported in a redirect
  (PSR-7's `urlFor()`, Flarum's `$url->to(...)->route()`, Tornado's `reverse_url()`).
- `fgetcsv()`: a row assigned in a `while` condition (`while (($row = fgetcsv($h)) !== false)`) is not
  followed into the loop, so that usual way of reading a CSV file is missed. A CSV file the
  application ships itself is reported as well.
- A value escaped with a database library's `->escape()` and written inside quotes is still reported
  (`php-sqli-string-concat`): the rule does not read `->escape(` as a check, as some libraries'
  escape adds no quotes and a numeric position is left open. A Symfony body now reaches it too.
- A Symfony body decoded with `json_decode()` and passed to another function loses its input there,
  so a field decoded in a controller and written into SQL in another class is missed.
- After `extract()` of input, a property of a variable it set (`$cfg->path`) reads as no input:
  `extract()` of request data sets strings and arrays. `extract((array) json_decode($in))` and
  `extract(get_object_vars(json_decode($in)))` can set objects whose properties are input, and these
  are missed.
- A `reference` rule misreads a few forms. A command written out in full is still reported when it
  is split into adjacent string literals (`os.system('ls ' '-l')`, which Python joins into one) or
  joined from a list of literals (`' '.join(['ls', '-l'])`). An attribute receiver
  (`h.env.from_string(s)`) is known by its name only, even where the file assigns it
  (`h.env = Engine()`). `o.system(cmd)` after `import os as o`, and a function imported under
  another name (`m(x)` after `from hashlib import md5 as m`), are not reported.
- On a non-Windows machine replaying a Windows host's recording, the code audit's ASP check, its
  web-root ACL check and its case-insensitive path comparison are not turned on yet, and
  app_vulns' and app_code_audit's path argument is refused unless it is one of the app paths
  exactly (v0.5.9).
- A route model reads a handler only in the file that registers it: an
  `elementor/editor/after_save` callback written in another file than its `add_action()` (the hook in
  the main plugin file, the function in an include) is not read as one, so a fetch there is not
  reported. The other route models share the limit.
- Code scanning takes more CPU than in v0.5.7. On the E7 corpora (six frameworks, each file on its
  own and then the calls across files, the same way in both versions) it is about 10% more (bench VM,
  180-183 to 199 user seconds), with about the same memory (1.24-1.30 GB at most). Two costs make
  most of it: the larger per-variable state the newer checks keep (allocating and clearing it, about
  7%) and the record of how a literal is built (`rawInput`, about 1%). Each is spread over many calls,
  with no one cheap fix; both are planned for v0.5.9. The CVE bench's cves suite takes 24% more CPU
  than v0.5.7's (1280 to 1583 user seconds), but that is not all a slowdown: v0.5.8's bench scans as
  app_code_audit does, each file on its own and then the calls across files, one more pass than
  v0.5.7's bench made.

## v0.5.7 — 2026-11-26

- PHP rules read `filter_input()`. A value from `filter_input(INPUT_GET, ...)`, `INPUT_POST` or
  `INPUT_COOKIE`, and from an application's own method of that name (`->filterInput(`,
  `->filter_input(`) when its first argument is one of these constants, is request input in each
  PHP rule that reads `$_GET`, `$_POST` or `$_COOKIE`. A first argument that is a variable or
  another constant (such as `INPUT_SERVER`) is not. A number or bool filter (`FILTER_VALIDATE_INT`,
  `FILTER_VALIDATE_BOOL`, `FILTER_SANITIZE_NUMBER_INT` and others, also as a named `filter:`
  argument) gives a value with no input in it, but not with flags or-ed into it
  (`FILTER_VALIDATE_INT | FILTER_NULL_ON_FAILURE` is another filter ID, which PHP 7 reads as
  `FILTER_DEFAULT`); `FILTER_SANITIZE_SPECIAL_CHARS` cleans in the rules that take
  `htmlspecialchars()` as a sanitizer; a URL filter does not clean.
- macOS: a listening socket netstat gives with pid 0 has no owner to name, so the list of listening
  ports is marked partial and says how many, no longer complete as if every owner were known.
- PHP rules know an application's own guard function. A function that returns true only after
  a check of its path parameter (an allowlist, as Welcart's `usces_is_reserved_file()`, or
  `realpath($p)` with `strpos($real, $base) === 0`) cleans the value it was given where its result
  is true (`if (guard($f)) { ... }`, or after `if (!guard($f)) { die(); }`), also as a method of
  another class. A guard that assigns its parameter, returns true before the check, or only checks
  that the file exists does not. `strpos(` and `stripos(` compared `=== 0` or `!== 0` are a prefix
  check in the path rules, of their first argument only (`strpos('/var/logs/', $real)` holds for
  `/` and `/var`). Where `realpath($p)` found the file, `$p` is no longer a URL or a
  `phar://` wrapper for the server-side request and phar rules; the path rules still report it. An
  `in_array()` lookup of `basename($p)` or `intval($id)` no longer validates `$p` or `$id`:
  `../../x/log.txt` and `1 OR 1` pass it.
- `shentu patrol --dry-run` prints all its titles (each attack attempt, the summary past the
  round's limit, the attack detection notice) in the setting's language, as they are sent; they
  were always in English.
- Fixed the v0.5.6 known issue: `new $var(...)` is no longer taken as a call of the parameter
  `$var`. It makes an object of the class `$var` names and calls no callable, as `NEW $var(...)` in
  any case does too. A caller passing a variable there is no longer marked as having calls not all
  followed, and the argument's input no longer reaches the function's return, where it could be
  reported falsely (`echo get_entity($_GET['a'], $c)` reported `php-xss-echo-html`). Plugins that
  bundle the Freemius SDK (`fs_get_entity($entity, $class)`) had the most such files.
- block_ip's login index reads a flood with a lighter read, with the same result as the full read.
  While the index is full, addresses with no event in the window are pruned at most once an hour of
  event time, no longer for every event of an address without a slot. A journal line of string
  fields only is read by a flat reader that gives the same fields as the full one; any other line
  goes to the full reader as before. The patrol reads on past a read cut short by its time, each
  read saved, until it has read to the end or spent 15 minutes, so a check between patrols reads
  only what came since. An address that may be among those past the index's 65,536 is still refused,
  never let through.
- The patrol catches the login index up after its checks, its notice and the attack detection
  alerts, not before them: in a flood the catching up can take up to 15 minutes, and that round's
  notices no longer wait for it.
- block_ip's login index tells journal entries of the same time apart by their numbers in the
  journal (the cursor's `s=` and `i=`). After a vacuum that removed an entry with the same time as
  the first one left, the index took the removed entry as still there. An address whose event was
  removed was then seen as sshd's own, where the whole read sees nothing, and a forged event that
  was removed still refused the block. When a number is not known (an index saved by an older
  version, a cursor not of that form, a journal made anew), times decide on the strict side: an
  entry that refuses the block counts as there at the first entry's own time, and an event that
  lets it through does not.
- The site's release river: a release's peek stays inside the river at every width (at 844px the
  pages scrolled sideways by 3px); the labels under the lamps (version, date, rule count) show only
  where they have room, the newest and the x.y.0 releases first, and a hidden one shows on hover or
  focus of its lamp (they ran into each other at 844px and 1440px); each lamp's link reads out its
  version, date, rule count and bench result.
- A code audit's scan stops on work done, no longer on time: a file's first pass and a project's
  calls passes each have a work cap (60M and 1.5G), and the clock stays only as a safety net. What
  is followed, and so what is reported, no longer depends on how fast or how loaded the machine
  is; a slow machine takes longer instead of stopping sooner. On WordPress 7.1.4 (2,148 PHP files)
  the files left unfinished went from about 800 to 1,100, different on every run, to 16 on every
  run, with no rise in memory.
- `app_vulns` and the daily patrol check the Python packages installed in site-packages folders
  (venvs under the app paths, `/usr/local/lib/python3*`, and what pip installed in
  `/usr/lib/python3*`) against OSV as PyPI, with the CISA KEV mark, as they check a lock file. Until
  now only lock files were read, so a package installed with pip and listed in none was not
  checked. The scan has bounds (8 folders deep, 100 site-packages folders, 5,000 packages in one,
  the first 64 KiB of each METADATA, no symlinks followed); what it did not cover is reported as not
  checked.
- They also list the `.pth` files there with lines Python runs at every start: the file and how many
  such lines, not their text. A file is marked as a tool's own (setuptools, virtualenv, an editable
  install) only when it can be proven: every such line is exactly the tool's, the tool's own record
  of it is there (a RECORD that lists the file itself, and its module, with their hashes,
  virtualenv's key in `pyvenv.cfg`, or the system package manager's folder), and the folder, every
  folder above it and those files can be written by root alone. In a folder a user can write,
  whoever wrote the file could have written the record too: setuptools', virtualenv's and editable
  install files there are listed in the daily report as not proven. The patrol pushes the others as
  warnings.
- PHP XSS in a `<script>` body: a value escaped with `esc_attr()`, `esc_url()`, `esc_html()` or
  `htmlspecialchars(..., ENT_QUOTES)` inside a quoted JS string
  (`var tab = '<?php echo esc_attr($_GET['tab']); ?>';`) is no longer reported when the text after
  the PHP block closes that string on the same line: a `<script>` body decodes no entity, so with
  both quotes and `<` encoded the value stays inside the string. It is still reported in an `on*`
  attribute (which decodes entities first), in a template literal, after a block that writes a
  quote or a backslash, on a line ending in a `\` continuation, with `htmlspecialchars()` without
  `ENT_QUOTES`, and with `sanitize_text_field()`.
- PHP's server-side request rule takes a start that is a local path as fixed: a directory
  constant then a literal with a path segment (`WP_CONTENT_DIR . '/uploads/' . $name`, also through
  a variable that holds it, as in Welcart) or a drive (`'C:\\data\\' . $name`). The input then
  cannot choose a scheme or a host, so `file_get_contents()` of it is no longer reported as a
  server-side request; the path rules still report it. The constants are `__DIR__`,
  `DIRECTORY_SEPARATOR` and the directory constants of WordPress, Drupal and Joomla (`ABSPATH`,
  `WP_CONTENT_DIR`, `DRUPAL_ROOT`, `JPATH_ROOT` and others). Still reported: a plugin's own
  constant, a constant defined from input (also one of these names, as in
  `define('ABSPATH', $_GET['b'])`), a bare `/` or `/a` after the constant, `C:` alone, a `\\`
  start, and an escape such as `\x3a` in the literal.
- SQL injection and XSS rules take arithmetic as a number, which carries no quote or markup:
  a page offset `(max($_GET['paged'], 1) - 1) * 20` in a `LIMIT` (as in Welcart), PHP's
  `$_GET['n'] + 1`, JavaScript's `req.query.n - 1` and Python's `request.args['n'] - 1` are no
  longer reported there. Arithmetic is `-`, `/`, `*`, `%` and `**`, with a `+` next to a number
  in PHP; in Python it is `//`, `**`, and `-` or `/` next to a number. Still input: PHP `+` of two
  arrays (their union), `|` of two strings, `.` next to `-`, JavaScript's binary `+`, Python's `*`
  (which repeats a string), Python's `-` of two sets or two `Counter`s (their difference, as in
  `set(request.args.getlist('id')) - {'0'}`), and a number in the path rules.
- The package vulnerability check (`vulns`) compares third-party PHP and nginx packages (from
  deb.sury.org, the ondrej PPA, Remi's repository or nginx.org) with php.net's and nginx.org's
  releases of 2026-11-19, the tables of the PHP and nginx checks. OSV has only the distributions'
  advisories, so these packages matched nothing there and were only listed in
  `third_party_unchecked`. Now each CVE in a package's range is in the vulnerability surface
  (ecosystem `upstream:php` or `upstream:nginx`, with the fixed version, KEV when CISA lists it)
  and in `third_party_upstream`, and counts in `total_vulns` and `affected_packages`, once per source package and CVE with
  OSV's; one that CISA lists is in `actively_exploited` too (one entry naming the binaries), so the daily patrol sends its critical KEV alert as for a
  distribution's package. A CVE the package's changelog names (a backported fix) is listed as
  backported and not reported. php-fpm also gets the FPM and status page CVEs, php-cgi the CGI
  one; mod_php and the CLI get the engine's only. Each compared package says the tables' date
  (`as_of`). A package whose version cannot be read, on a branch php.net no longer fixes, or newer
  than the tables' newest release (such as PHP 8.3.38, 9.0 or nginx 1.32) stays in
  `third_party_unchecked` with the reason in `why`. The OSV results of these packages are kept: a
  build can also be older than the distribution's fix.

### Known issues

- A value read back from the database is input when the query that read it was given input,
  even escaped (`$row = $db->LoadSingle("... '" . mysqli_real_escape_string($c, $_POST['id']) . "'")`,
  then `$row['tag']` in another query): the engine takes what an unknown function returns as
  carrying its arguments' input. YesWiki's despam.php is reported this way.
- An application's own URL builder for a page of the same site (YesWiki's
  `$this->wiki->Href('', $name)`, `href()`) is not known as one, so a redirect to it reports as an
  open redirect (YesWiki's LoginAction.php and DuplicateHandler.php).
- macOS 27 hides the Internet sockets from netstat for any process started by an ad-hoc signed
  program, as the release binaries are: `netstat -anv` writes nothing there (exit 0). shentu then
  lists the listening ports with lsof, which sees only its own user's processes, and marks the list
  partial. Run from a terminal, netstat shows them. macOS 15 is not affected.
- A Debian or Ubuntu package held with `apt-mark hold` (dpkg status `hi`) is not checked: the
  package list keeps only `ii` packages, so `vulns`, the daily patrol and the vulnerability surface
  do not see it, and it is not listed as not checked either. The next release fixes this.

## v0.5.6 — 2026-11-24

- A file cut short says what cut it (#172). The code audit's unfinished files carry a `cause`:
  the token cap, the file's time limit, nesting, a rule's work cap for following calls, the
  project's cap (its time, memory or tokens), a call that may reach another file with no one
  callee to follow, or a callee's summary cut short (with why: its own work cap, a chain of
  summaries too long, too many parameters, or a cut inside it). The CVE bench counts files whose
  calls were not all followed, which it did not count before, and lists cuts by cause.

- PHP function and method names in sinks and sanitizers match in any case, as PHP calls them
  (#189). `System($_GET['x'])`, `SYSTEM(...)`, `\SYSTEM(...)`, `System(...)` inside a namespace
  and `Shell_Exec($c)` in a function a call reaches now report as the lower-case spelling does,
  and a sanitizer written `EscapeShellArg($x)` cleans. A method that happens to be named `system`
  (`$o->System(...)`, `Task::SYSTEM(...)`) is still no sink. JavaScript and Python names keep
  their case. A builtin named in a string with an escaped backslash (`array_map('\\system', $x)`,
  `"\\system"`), which PHP reads as `\system`, is that builtin as well. A pattern naming a PHP
  function no longer matches a class built with `new` (`new File($p)`, `new System(...)`) or a
  function of a namespace (`Storage\file($p)`, and `namespace\file($p)` in a file that declares a
  namespace), as the lower-case `new file(` and `A\file(` did before; `\file($p)` is still PHP's.
  The method and class names of member patterns match in any case too (#198): `$wpdb->Query(...)`
  and `$wpdb->GET_RESULTS(...)` are `php-sqli-wpdb-unprepared`'s sinks, `$wpdb->Prepare(...)`
  cleans, and `DB::RAW(...)` is a sink; a variable keeps its case (`$WPDB` is not `$wpdb`).

- Calls through callables are followed (#182, #184, #188). A PHP function that calls its own
  parameter (`$cb($v)`, as `tap()` and `Arr::first()` do) is followed at each caller with what the
  caller passes: a closure, a function name (`'run_cmd'`, `'Cmd::run'`), an array callable
  (`[Cmd::class, 'run']`, `[$this, 'run']`) or a first-class callable (`run_cmd(...)`). A closure
  handed to a PHP builtin that calls it (`array_map`, `array_filter`, `array_walk`, `usort`,
  `array_reduce`, `preg_replace_callback`, `call_user_func` and others) is analysed with the input
  the builtin gives it, and a builtin's name given as the callable is that builtin:
  `array_map('system', $_GET['x'])` and `array_map(function ($v) { system($v); }, $_GET['a'])` now
  report. Fewer files are left with calls not followed (#174, #178, #179, #182): Python's
  standard-library imports (`import json` in a package with its own `json.py`) and a closure that
  cannot leave its function are no longer taken as calls of the project's other files. On the E7
  corpus, laravel-framework's unfinished files went from 280 to 115 and Django's from 135 to 24.

- Fewer false findings from checks and fixed values (#185, #187). After `unset($x)`,
  `unset($a['k'])` or `unset($this->p)` the value carries no input; `is_numeric`, `is_int`,
  `is_float`, `ctype_digit` and the other number checks count as checks in every rule
  (`if (is_numeric($p)) { ... "WHERE id = " . $p }` no longer reports). `wp_create_nonce()` and
  `wp_hash()` return a value with no input. A sink inside a function, called after the caller's
  `check_admin_referer()` or another nonce check, is treated as a sink written in the caller is. A
  sink that needs the input at its start (`header("Location: $u")`) is not reached through a
  function when the argument starts with a fixed text (`go(admin_url('x') . '?a=' . $v)`).

- The host survey checks PHP against php.net's releases of 2026-11-19 (8.2.36, 8.3.37, 8.4.28,
  8.5.13; 8.6.0 and later are fixed). The version is the one each PHP binary names itself with
  (`php`, `php-fpm`, `php-cgi` and their versioned names, in the distributions' places,
  `/usr/local` as in the official Docker images, Remi's `/opt/remi`, cPanel's `/opt/cpanel/ea-php*`
  and CloudLinux's `/opt/alt/php*`), read from the file, not by running it; on Windows, the
  `php-cgi.exe` IIS runs as a FastCGI application. This covers PHP the package scan does not see:
  deb.sury.org, the ondrej PPA, Remi's repository, an rpm whose vendor is not the distribution's
  (IUS, cPanel), Docker images, builds from source and IIS. A binary naming several versions, a
  program with none, and a FastCGI path that is not a local absolute one are named as not
  checked. As for nginx, a package whose changelog names a CVE is not warned
  about for it. CVE-2026-129291 and CVE-2026-129289 are warned about only when php-fpm runs, and
  CVE-2026-129292 (the status page) only when a pool's `pm.status_path` can be reached from
  outside: its socket takes connections from other hosts, or nginx (in a server not listening on
  127.0.0.1 only) or Apache passes the path on to FPM without `deny all` or `Require local`. Each
  branch reads its own pools; includes are followed and comments left out. CVE-2026-129538 is warned about only when php-cgi
  runs or IIS runs it. The other fourteen are one line by version. A branch php.net no longer
  fixes (before 8.2) is noted only when no distribution package holds it, and what could not be
  read (the process list, a configuration file, IIS's configuration) is named in a line saying
  which of these could not be checked.

- On Windows, the host survey and the daily vulnerability surface look for php-cgi.exe run by
  Apache as CGI (httpd.conf and what it includes, XAMPP's `httpd-xampp.conf` too: a `ScriptAlias`
  onto php-cgi.exe or its folder, an `Action` through such an alias, or `AddHandler cgi-script .exe`
  in that folder) and check it for CVE-2024-4577 (fixed in 8.1.29, 8.2.20, 8.3.8) and its bypass
  CVE-2024-8926 (8.1.30, 8.2.24, 8.3.12). The system code page (ACP) decides: 932, 936 or 950 for
  CVE-2024-4577, an OEM code page set as the ANSI one for CVE-2024-8926; when it cannot be read,
  they are reported as a warning with "code page unconfirmed". Branches before 8.1 are reported as
  a warning, as the advisories do not list them and they get no fix. The surface marks an entry
  KEV only when the CISA KEV catalog lists it. php-cgi.exe under IIS is not reported for them,
  as the advisories cover Apache only; the version line says so. Apache is the one a service
  runs, or at XAMPP's or Apache Lounge's place when only administrators may write its httpd.conf;
  a network or device path in the configuration (`\\host\share`) is never read, nor an included
  file whose link leads to one. Without a `LoadModule` of cgi_module or cgid_module in what was
  read, Apache would not run CGI, so the entry is a warning, not critical (one inside an
  `<IfModule>` counts as loaded); when some of the configuration could not be read, it stays
  critical and says so. A path whose links cannot be checked, or with `:` or `?` after the drive
  (an alternate data stream), is not read either.

- Attack detection has a signature for CVE-2024-4577 (#199): php-cgi's command-line options sent
  in the query string of a `.php` file (with a PATH_INFO or not), the site's index page (`/`) or
  `/php-cgi/php-cgi.exe` (a soft hyphen, `%AD` or `%C2%AD`, then a one-letter option, or
  a hyphen and an option letter standing alone). It is matched to the host by the CVE, so it
  alerts on a host whose surface has CVE-2024-4577, with the KEV mark that entry carries; on any
  other host its hits are counted as noise.

- What the patrol's own checks found is in Chinese too with a Chinese `language`: new listening ports,
  suspicious processes, UID 0 accounts, authorized_keys changes, links and shared keys, ld.so.preload,
  PAM modules, webshells, certificates, SSH login failures, CISA KEV vulnerabilities and unreadable
  authorized_keys lines. The English text is word for word what it was, and the model is still sent
  the English list. Findings from the tools (survey risks, changes since the last survey, the code
  audit) are still in English.

- The package vulnerability check (`vulns`) names the packages that came from a repository other
  than the distribution's, as `third_party_unchecked` with the repository and how it was told
  apart. OSV covers the distribution's packages only, so these were compared as if the
  distribution had built them and matched nothing: that silence is not "no vulnerabilities".
  A package is told apart by its version (deb.sury.org's `+deb.sury.org`, nginx.org's
  `-N~codename`), by the package index of a third-party apt repository, or by an rpm vendor that
  is not the distribution's. Third-party repositories (apt, and Alpine repositories other than
  main, community and testing) are listed in `third_party_repositories`; when one is configured but its
  packages cannot be told apart, a note says so. A flat repository (a `Packages` with no `Release`)
  is third party. An rpm vendor counts as the distribution's only on that distribution (Oracle's
  MySQL packages on Rocky are third party). Indexes that could not be read, or rpm vendor output
  cut short, are listed in `origin_unread`. An Origin, a vendor and a repository path are written
  by whoever publishes the repository, so a third-party repository that names itself after the
  distribution is taken for it: this check can only add packages to the list, never show that a
  package is the distribution's.

- block_ip's check of an address's SSH logins no longer reads a month of journal each time. The
  login events of sshd's units (ssh, sshd, and the socket-activated ssh@ and sshd@) are kept per
  address in `loginindex.json` in the state directory (0600, written whole and renamed in place),
  and each check, and the patrol every hour, reads on from the journal cursor where the last read
  stopped. The rules are the same: an address's events count only when sshd itself (`_COMM` sshd or
  sshd-session, `_UID` 0) wrote every one of them in the window (the last day if it has any there,
  else 720 hours), and the text logs are read as before for an address journald has none of.
  On a VM journal of 1.2 million entries one check had read for about 37 seconds.

- The index answers as strictly as reading the whole window, and no more so for what that read
  cannot see: with no index (the first run, a file of an older format) it starts from 720 hours
  back, and a window it does not reach back to is read whole, as before. Each read also asks where
  sshd's units now start in the journal: whatever the index kept from before that (vacuumed, or
  flooded out by an attacker) no longer counts for an address or against it. When the cursor's own
  entry is gone, journalctl seeks to the nearest one without an error: the index reads from its
  cursor's entry, sees that it is gone, reads on from the first entry still there (that one
  included), and notes it. Entries are read whole up to the 1 MiB line the whole read takes, so an
  event with a 70 KB user name counts for its address; only an entry past that, which the whole read
  fails on, makes a window holding it unverified for every address. A read cut short by the check's
  time keeps what it read, so a flooded journal is read through over the checks, each within its
  time. Past 65,536 addresses the others' events are counted together, and an address that may be
  among them is refused, never let through. A saved cursor that is not one, or an address saved as
  null, is dropped when the index is read.

- A ✅ press whose checks ran out of time is refused as not checked in time (`timeout`), no longer as
  records that could not be read (`state_error`).

### Known issues

- Only php-cgi.exe that Apache runs as CGI on Windows gets CVE-2024-4577 in the surface (#200).
  php-cgi.exe under IIS's FastCGI does not, as the advisories name Apache only; neither does an
  Apache whose configuration Shentu does not read (not a service's, not at XAMPP's or Apache
  Lounge's place, or writable by other users). On those hosts the signature's hits stay noise.

- On a host whose surface has CVE-2024-4577, a one-word query with no `=` that starts with a byte
  that is not UTF-8 and a letter (a Latin-1, Big5 or Shift-JIS word not sent as UTF-8) matches the
  CVE-2024-4577 signature as `%AD` does: requests are matched decoded, where every such byte reads
  as U+FFFD (`docs/attack-detection-limits.md`).

- `new $var(...)` is taken as a call of the parameter `$var` (#182). A plugin that bundles the
  Freemius SDK has many files whose calls are marked as not all followed, and a false finding may
  come of it. No findings were lost on the E7 and CVE bench measurements. To be fixed in v0.5.7.

## v0.5.5 — 2026-11-23

- What a dispatch in progress has already used no longer counts twice near the budget limit: its
  reservation knows the dispatch and when it started, and the others count only the rest of it,
  from the same read of the log as the month's use. A reservation that cannot be matched counts in
  full, as before.

- The survey (site_profile) checks the Docker and Podman sockets through the host source, like its
  other reads: a replay or a fixture is no longer answered by the machine running the survey.

- The nginx and Apache version checks (and nginx's changelog) read the surveyed host through its
  host source, like every other check: a replay or a fixture is no longer answered by the machine
  running the survey. Their package queries are exact commands in the allowlist.

- macOS: `listening_ports` and `processes` (and the patrol's process checks) read the Mac itself
  (netstat or lsof, and ps; no root needed) instead of Linux's /proc, which found nothing there and
  looked like a host with nothing running. An unreadable table is an error, and a partial one says so.

- macOS: `accounts_audit` reads the Mac's accounts (dscl; no root needed) and the authorized_keys of
  the login accounts and root, and sudoers when it can be read. What could not be read is in a note;
  the Linux-only checks (ld.so.preload, PAM modules not from a package) are listed as not applicable.

- macOS: `file_changes` finds a file by its status-change time (a faked modification time no longer
  hides it) with its owner's name, watches macOS's own places by default (/private/etc, Homebrew,
  launchd jobs), and lists directories it could not read; `cert_expiry` also reads Homebrew's certbot.

- macOS: `ssh_logins` (and the patrol's SSH check) reads sshd's login events from the unified log
  (`/usr/bin/log show --info --style ndjson`) and counts them as on Linux, marked verified: only
  events of sshd-session's or sshd's own image path, logged by root (userID 0), are counted. A
  macOS 15 VM showed both hold: a program copied to /tmp under that name logs its own path, and a
  user's own sshd (the system's binary with a configuration of their own) logs that user's ID, not
  0. The events left out are counted in the result's source with their reason
  (`not_logged_by_root`, `not_sshd_image`, `no_user_id`, `unreadable_event`). An event with no
  userID or one that cannot be read, or output without log show's closing line, makes the result
  incomplete (the counts are a lower bound), not a complete one with fewer events. Only root and the
  admin group can read that log: anyone else gets a permission error saying so, not an empty result.

- macOS: `log_search` reads macOS's text logs (system.log, install.log) by default, not Homebrew's
  nginx and Apache logs, whose directories their user could link root's files into (add them
  knowingly). A log under /var is found by the path log_paths gives it (on macOS /var is a link to
  /private/var, and such a path used to be refused). A log file with more than one hard link is
  refused (a root-only file linked into a log directory looks the same). sshd is in the unified
  log, which log_search does not read: the tool says no match there says nothing about SSH logins.

- The host survey's nginx check covers the rest of nginx's advisories of 2026-11-18 (#190).
  CVE-2026-118899, an infinite loop reading a request body over TLS 1.3, is warned about for nginx
  1.13.0 through 1.31.8 with a TLS server (`listen ... ssl`, or `ssl on`) that speaks TLS 1.3: its
  `ssl_protocols`, its own or else the http block's, names `TLSv1.3`, or it has none and nginx is
  1.23.4 or later, whose default includes TLS 1.3. Turning HTTP/2 off does not avoid it.
  CVE-2026-113425, a use-after-free in the mail proxy, is warned about only when a `mail` block has
  a server. The six medium and minor ones (the resolver, HTTP/3, stream with client certificates or
  `ssl_preread`, `try_files` with `alias`, PROXY protocol v2) are one line of advice by version,
  as the check does not look for those features. All are fixed in 1.31.9 and 1.30.7. As for
  HTTP/2, a distribution package whose changelog names a CVE is not warned about for it, and a
  configuration file that could not be read is named in a line saying which of these could not
  be checked.

- The daily report and the new-findings report follow `language` now: with a Chinese setting their title, section headings
  and fixed lines (what was not checked, incomplete vulnerability checks, attack detection, sub-agent dispatches,
  automatic incident checks, SSH logins) are in Chinese; up to v0.5.4 they were in English whatever `language` said.
  What a check found, error text and the model's answer are not translated: they are added as they came.

- macOS and Windows (#206): `block_ip` is refused as `unsupported` before any check. From Telegram
  on macOS it used to read up to a month of the unified log (about two minutes) before refusing a
  block that nftables cannot make there.

- Proposal buttons (Linux, #206): the checks run before the buttons are sent end together within 90
  seconds; a proposal not checked by then is listed as `timeout`, without a button, instead of
  holding back every button. A check of the dispatch archive cut short by its time limit is
  `timeout` too, not `state_error`. One address's SSH logins are read once for the archive, the
  buttons and Telegram's precheck (the answer is reused for two minutes); `block_ip` itself reads
  them again when it runs.

- Upgrade note (#206): going back to v0.5.4, that version reads a dispatch record whose gate is
  `timeout` or `unsupported` as a bad line, and the automatic incident checks can stop for up to 72
  hours.

## v0.5.4 — 2026-11-23

- Shared AI budget (#161): a dispatch from the bot, `shentu chat` or the automatic incident check
  reserves its whole token cap in `state_dir/reservations.json` while it runs, and every budget
  check counts the others' reservations, so together they overspend `[budget] monthly_tokens` by
  about one dispatch's cap (120k tokens) plus the answer in progress. Upgrading: while a dispatch runs, a question elsewhere
  can be told that its reservation leaves too little of the month's budget (it is released within
  about 17 minutes); a reservations file that cannot be trusted stops every AI answer and dispatch until it is
  moved aside (the bot says which file); and `auto_incident` with `monthly_tokens` of 150000 or less now warns, as no automatic
  check could ever start.

- Model prices (#162): `[agents] price_per_mtok_in` and `price_per_mtok_out` (dollars per million
  tokens) price each dispatch's reservation at its token cap times the higher of the two, so the
  monthly cost limit is shared between dispatches as the token limit is. When only the cost limit
  is filled by the others' reservations, the reply names the dollars reserved.

- `shentu usage` and the bot's /usage count the sub-agents' model calls (and any other actor's) (#164):
  they were left out of the totals, and a dispatch's calls now have a line of their own.

- `auto_incident` on with no `[notify] url` now warns (#165), when the bot starts, on the daily
  patrol and in its report: a check starts only from an L3 alert the patrol pushed, and the patrol
  pushes through the notify url alone, so none would ever start.

- A proposal press cut short by the bot stopping is logged as that (#166): "the bot stopped during
  the checks" or "before it was confirmed", not as a refusal or as declined by the operator.

- `shentu dispatch stats --json` has a versioned form for the weekly summary: `v` (1), `shentu` (the
  release), `until` (the UTC date) besides the days, counts, roles and suggestions, which are always
  lists. It holds numbers and fixed words only: no host name, address, path, dispatch id or trigger.

- One call two rules report stays the rule's it is left to (`yields_to`) also when only one of
  them follows a call in the file (#160). Before, `DB::select(DB::raw("..." . $_GET['a'] . "..." .
  col()))` with a local `col()` returning `get_query_var('o')` (input only
  php-sqli-orderby-identifier reads) was reported by both php-sqli-laravel-raw and
  php-sqli-orderby-identifier; the rules that yield to php-sqli-yii-query had the same gap.

- JavaScript request aliases (#160): after an `if`/`else`, a name holds what it held at the end of
  a branch that goes on, so a name reassigned on every branch (`let q = req; if (a) { q = {...} }
  else { q = {...} }`) is no longer read as the request. A branch that returns or throws drops
  out; one that ends in `break` or `continue` still counts.

- Read-only calls a URL check keeps (#160): `typeof window` (any global object after `typeof`)
  no longer ends them for the whole file. `String` after the colon of a conditional
  (`const S = c ? y : String;`) now does, as `String` used as a value does; before, it was read
  as a TypeScript type.

- PHP: `Request::get(` in a file whose `use` makes `Request` another library's class
  (`use Httpful\Request`, `use Unirest\Request`, `use Httpful\Http as Request`) is no longer read
  as Laravel's request facade (#160).

- The dispatch archive reads fields it does not know (#197): from v0.5.4 a record or feedback
  line written by a later version with a new field is read, its known fields checked as before,
  instead of being refused as unreadable (which stopped the automatic incident checks until a
  repair). Such lines are counted in `shentu dispatch stats` (`unknown_field_lines` in JSON) and in
  the daily report; `repair` leaves them; the unknown fields' content reaches no output.

- Upgrade note: going back to a version before v0.5.4, the dispatch records v0.5.4 wrote with
  items not checked (their `unchecked_why`) cannot be read there. Their proposal buttons answer
  that the dispatch is not in the archive; `shentu dispatch stats` skips them as unreadable lines;
  and automatic incident checks stop, the archive not being trusted, until
  `sudo shentu dispatch repair` moves those lines to `*.jsonl.bad` (kept, not deleted), after which
  they count again from the next patrol.

- Notices follow `language` (F-1, F-4 of the v0.5.3 real-bot round): the automatic incident check,
  "Approved from Telegram", pairing and unpairing, and the attack detection titles were English
  whatever the setting said; they now go out in Chinese when `language` is Chinese, as the bot's
  own messages do. The incident check's notice says in words what it found and what it did not
  check and, with no proposal, "nothing is suggested this time". What was not checked is said in
  fixed words only (the sub-agent's own text stays out of a notice, as before): the sub-agent now
  names the tool and picks a reason (`tool_failed`, `permission_denied`, `not_applicable`,
  `time_limit`; anything else is "other"), the program adds `not_available` and `findings_cut`, the
  archive keeps them (`unchecked_why`), the notice marks the sub-agent's picks as its own word,
  not confirmed, and items with no fixed words are counted, to be treated as unknown. The approval notice says first what happens
  ("blocking 192.0.2.30, lifted after 24 hours; the bot's reply says whether it worked"), the
  nft command after it as a detail. The daily and new-finding reports' own lines are not
  translated yet.

- Sub-agent proposals leave a trace (F-3): every report a role that may propose writes is logged
  as a `proposals` entry (how many it wrote, how many were kept), and each one dropped says why, in
  fixed words: `ip_is_a_network`, `ip_not_one_address`, `action_not_propose_block_ip`,
  `duplicate_ip`, `too_many_proposals`, `role_cannot_propose` (the first 20 listed, in shape only:
  a network in canonical form, otherwise only an address's characters; the total counted; the
  archive's own cap logs as `proposals_cut`). Before, a dropped proposal and no proposal looked
  the same. The sub-agents that may propose are now told to propose only addresses with strong
  evidence (a verified attack group's, or verified SSH logins with many failures), never one
  taken from log text such as headers, and one address per proposal, never a network. The
  automatic check tells its sub-agent it comes from a verified L3 alert, and that alert's address
  is kept first; duplicates no longer take places. A proposal is still only a button: the gate
  and the press are unchanged.

## v0.5.3 — 2026-11-22

- A proposal button pressed always gets an answer (#163): it says at once that it checks the
  address again, the log notes the press (`proposal_press`) before the checks, the checks run
  within a minute and past it the press is refused with the gate's word, and a failure inside is
  answered and logged. As before, a pressed button is used up whatever follows: one refused
  because its checks ran out of time, failed or were cut by a restart cannot be pressed again,
  and the next check's buttons are the ones to use.
- Telegram blocks ask only what the gate would allow (#155, #158): from a chat channel, block_ip
  runs the checks of #108's gate before asking for ✅. An address the gate refuses is refused at
  once, with no ✅ to press; the agent is told the gate's fixed word (and the address), and the
  gate's own message stays in the server's log only. When the block itself fails after the
  confirmation, its error too stays in the log only. Confirmed blocks are checked again when they
  run, as before.
- While the bot waits (#156, #158): a message sent meanwhile is told what it waits for (the ✅
  above, the authenticator code, or the server's approval with `sudo shentu bot approve`) instead
  of "Still working"; a question sent meanwhile is not passed to the agent (the authenticator code
  and the commands /lockdown, /new, /usage and /attacks still work). A proposal or suggestion
  button pressed meanwhile stays, to be pressed again later; a suggestion is no longer used up.
- `shentu dispatch` (#158): wrong arguments get the usage first, before the configuration is read
  and whoever runs it; `stats` and `repair` then ask for root (an elevated prompt on Windows).
  `sudo shentu dispatch repair` keeps each broken line in `*.jsonl.bad` once, and the daily report
  says how many moved lines were new to it.
- Next 15: `const h = await headers(); h.get(name)` and the sync `const h = headers()` are read
  as `headers().get(name)` in a file that imports `next/headers`, so a Host header read this way
  and passed to a redirect is reported by js-open-redirect-next (and by the SSRF and command
  injection rules that read `headers()`) (#157).
- Koa: a middleware a Koa application or router registers with `use` is followed through
  destructuring and aliases of its context, as a route handler is
  (`app.use(async (ctx) => { const { host } = ctx.request.headers; ... })`), when the function
  uses its first parameter as a context. An HTTP client's interceptor or a library's plugin
  registered with `use` is not read as one (#157).
- Laravel: `$request->sort`, a magic property, and the closure of
  `->when($request->input('sort'), fn ($q, $s) => $q->orderBy($s))` (and `->unless`) are read
  by php-sqli-orderby-identifier, where `$request` may be Laravel's request: the file uses a
  class of Illuminate, declares it with a `Request` type, or holds a class extending a
  Controller, or, in a project using Illuminate, it is a function's untyped parameter (#157).
- SSRF: the check of a URL's host is no longer kept at `console.log(u)`, `JSON.stringify(u)` or
  `String(u)` in a file that may replace them unseen in more ways: `Function` as a value,
  `Function.prototype.bind`, `getPrototypeOf`, `Reflect.construct`, vm's runners, `GLOBAL`,
  `top`, `this` other than read through a named member, the `console` module required or
  imported, and a `require(` or `import(` of anything but a plain string, or `createRequire` (#157).

### Upgrade notes

- Files with any of the patterns above report an SSRF finding again at `fetch(u)` after
  `console.log(u)`, as before v0.4.3. With the new Next, Koa and Laravel reads, the routes
  attack detection takes as reachable may change.

### Known issues

- A data object whose type name ends in `Request` (`SearchRequest $request`) is read as
  Laravel's request, as a FormRequest is.
- Next's `headers()` is followed only in a file that imports `next/headers` itself.
- `in_array($request->query('s'), [...], true) ? $request->query('s') : null` is not taken as
  a check of the value, with a request call as the source (the same with a magic property is).
- `shentu usage` leaves out the model calls of an automatic incident check's sub-agents
  (`sub:incident`): on a test server it listed 9 calls where the log held 13. `shentu budget`
  counts them. The fix (#164) is planned for v0.5.4.
- The automatic incident check's notice and the "Approved from Telegram" notice are in English
  whatever `language` is set to.

## v0.5.2 — 2026-11-20

- The sub-agents' own model (#135): `[agents] base_url`, `model` and `api_key_env` give them a
  model of their own; unset, they use `[llm]`. A model outside this host (anything but
  127.0.0.0/8, ::1 and localhost) needs `[budget] monthly_tokens`, or no sub-agent runs and
  nothing is sent; a dispatch that used one says so to the agent, in the archive and in the daily
  report. What it is sent is masked as before. From it, an error answer keeps only its status, as
  its text could quote the key; redirects are not followed, and a request that fails keeps only
  the kind of failure, not its URL. `[llm]`'s errors have the key replaced, as is and in its common
  encodings, before they are cut.
- Sub-agents at once (#136): on a model outside this host they run together, each with an equal
  share of the dispatch's token cap, when this month's token limit has room for a whole dispatch
  and, with `monthly_cost` set, under half of it is spent. On a model at this host, in any address
  form, they still take turns.
- `sudo shentu dispatch repair` (#134): moves the archive's unreadable lines to
  `<date>.jsonl.bad` and drops empty ones, so automatic incident checks resume without waiting up
  to 72 hours. Files are replaced in one rename, and the archive's lock is `dispatch/.lock`. On
  Windows it and `dispatch stats` run from an elevated prompt; run by anyone else, both say so
  before reading the configuration.
- Operator feedback (#137): under a dispatch's report the bot offers 👍 useful and 👎 false
  positive, once, for 7 days, to the paired user. `sudo shentu dispatch stats [--days 7] [--json]`
  adds the numbers up by role and suggests changes within fixed ranges (steps 4 to 10, tokens
  20,000 to 60,000, a prompt review). A tool could only ever be suggested away, never added; no
  tool suggestion is made yet. Shentu applies none itself.
- Platforms (#138): a role gets only the tools that work on this platform, and the others are
  listed as unchecked; proposals only on Linux; on macOS only `surface` runs for now; automatic
  incident checks run on Linux only and take no daily slot elsewhere.

### Upgrade notes

- An `[agents]` model on a LAN address or a host name, Ollama on another machine of the network
  included, counts as outside this host, and so do 127.1, 0.0.0.0, [::] and this host's own LAN
  address: set `[budget] monthly_tokens`.

### Known issues

- With a costly model, a dispatch's cost can pass half of `monthly_cost` in one go; the limit
  stops the next calls, not that one.
- The bot and the patrol each reserve room for their dispatches without seeing the other's.
- Automatic incident checks are off on Windows and macOS for now, the incident role included (on
  Windows it runs with fewer tools and proposes nothing).

## v0.5.1 — 2026-11-20

- Dispatch archive (#112): each sub-agent dispatch is saved to `state_dir/dispatch/<date>.jsonl`
  (0600 in a 0700 directory, kept 30 days) before its reports go back: roles, statuses and
  reasons as fixed words, counts, and the proposed addresses in canonical form with what the
  Telegram gate says of each. No text a sub-agent or a log wrote is kept. Every field is checked
  when a record is written and when it is read; an archive another user could write, or a link,
  is not read. The daily report has a section on the last day's dispatches, with addresses
  masked to /24 (/64 for IPv6).
- Proposal buttons (#116, #122): after a Telegram answer that dispatched, the bot lists the
  proposed blocks, with a button for each one that passes the checks `block_ip` runs from
  Telegram (#108's gate included) at that moment and was written in canonical form, at most
  five; any other gets a fixed word for why. A button carries only the dispatch id and a number.
  Pressing it runs the checks again, then asks for ✅ (with `[bot] confirm = 4` too), then
  blocks. A press is refused for another pairing, after 24 hours, a second time (after a restart
  too), or when the archive's address differs.
- Automatic incident checks (#117), off by default (`[agents] auto_incident`): an L3 group the
  patrol pushed dispatches the read-only `incident` sub-agent on its own. One a round, at most 3
  a day, a group once a day; none for unverified or overflow groups, none without
  `[budget] monthly_tokens` or past 80% of it, and none while the archive or `log.jsonl` cannot
  be read to its end. The notice carries fixed words and numbers; its proposals get the same
  buttons, sent only while the bot service runs and can change the firewall.
- The bot's and `shentu chat`'s monthly AI budget limit counts a `log.jsonl` it could not read
  to its end as used up.

### Known issues

- Sub-agents still run one after another, and they are built and tested for Linux only.
- A line cut short in the archive (a full disk, say) stops automatic incident checks for at most
  72 hours (usually about two days), until its file is out of the window they read; the daily
  report says so.
- With a 7B local model, sub-agents often use up their 6 steps and are reported incomplete.

## v0.5.0 — 2026-11-20

- Sub-agents (Linux, one host): in the Telegram bot and `shentu chat`, the agent can hand
  read-only checks to up to 3 sub-agents with the `dispatch` tool, each in one role: `patrol`,
  `surface`, `attack` or `incident` (#101). Each role has a fixed list of read-only tools; a
  sub-agent cannot block or unblock an address, notify, use a skill or dispatch again. They run
  one after another. Patrol rounds and the eval bot never dispatch.
- Limits: a sub-agent gets at most 6 model calls, 3 tool calls a step, 2048 output tokens a
  call, 40,000 tokens and 5 minutes; a dispatch at most 120,000 tokens and 12 minutes, and the
  monthly budget still applies. Tokens are estimated before each call and counted after it,
  reasoning tokens included. A sub-agent stopped by a limit, or one that does not answer in the
  required report, is reported incomplete with the reason, never as done. A model call cut off
  by a time limit is no longer retried.
- Reports: each sub-agent answers in a fixed JSON shape (findings, proposals, what it did not
  check), checked field by field and masked, and the agent reads it marked untrusted. A proposal
  to block is only a suggestion: after a dispatch, every `block_ip` or `unblock_ip` in that
  conversation asks for the ✅ button even with `[bot] confirm = 4`, until `/new`, and its audit
  log line names the dispatch. The bot's progress message shows the sub-agents' steps (the last
  12), and a tool name it does not know as "unknown tool".

## v0.4.3 — 2026-11-20

- SSRF: after a URL's host is checked, `console.log(u)`, `JSON.stringify(u)` or `String(u)`
  no longer ends the check, while the file uses `console`, `JSON` and `String` only to call
  them (no parameter or declaration of those names, no `console.log = f`) and holds nothing that
  may replace them unseen (a global object such as `globalThis` other than read through a named
  member, `eval`, `Function(`, a `with` statement, anything under a built-in's prototype)
  (#119).
- JavaScript route handlers: destructuring with a string key,
  `const { 'x-forwarded-host': xfh } = req.headers`, is followed, so the value is reported by
  js-ssrf-host-header instead of js-ssrf-http-request. In a Koa route handler, a destructured
  parameter taking `request` (`({ request }) => request.header.host`) is read as Koa's context
  when the file, or another file of the project, imports `koa`, `@koa/router` or `koa-router`
  (#119).
- New sources: Next 15's `(await headers()).get(...)`, so a Host header read that way and passed
  to a redirect is reported by js-open-redirect-next; Laravel's `Request::query(` and
  `Request::get(` in php-sqli-orderby-identifier (`DB::raw`, `->orderBy(`) (#118).
- NestJS: a field of a whole `@Headers()` object written into a response (`h['x-note']` in
  `res.send(`) is reported by js-xss-response (#125).
- Duplicate reports removed. One call, one SQL injection rule: where two rules report the same
  call on the same line, one of them leaves it to the other (`yields_to`). `->where(` with
  Symfony's `$request->query->get(` is php-sqli-doctrine-query-text's, no longer also
  php-sqli-drupal-db-query's; `DB::raw(...)` inside one of php-sqli-laravel-raw's calls is
  laravel-raw's where laravel-raw reports it. Another call on the same line is still reported
  (#125). And in the SSRF rules, after `const x = h` where `h` is a whole NestJS `@Headers()`
  object or Express's `r.headers`, `x.host` (also `x['Host']`, `x['x-forwarded-host']`) is
  reported by js-ssrf-host-header alone, no longer by js-ssrf-http-request too; a name that may
  also hold another value of the request (`r.query` on one branch) is still reported by both
  (#132).

### Upgrade notes

- Some findings move to another rule: `sa.text(...)` built from request input is reported by
  python-sqli-sqlalchemy-text instead of python-sqli-dbapi-format (#118); a string-key
  destructuring of a Host header by js-ssrf-host-header instead of js-ssrf-http-request (#119);
  and a call two SQL injection rules reported is reported once (#125). php-sqli-laravel-raw's fix
  now says an ORDER BY column or direction needs an allowlist. With them, the routes attack
  detection takes as reachable may change.

### Known issues

- A Koa middleware registered with `app.use` is not a route handler: its context is followed
  only as written (`ctx.request.headers['x-forwarded-host']`), not through destructuring
  (`const { host } = ctx.request.headers`) or an alias (`const h = ctx.request.headers`).
- A name reassigned on every branch is still followed after them, which reports more than it
  must.
- Next 15's `const h = await headers(); h.get(name)` and the sync `h = headers()` are not
  sources yet.
- The JavaScript read-only calls do not yet see `Object.getPrototypeOf`, an alias of `Function`,
  `Reflect.construct`, `vm.compileFunction`, or a global object reached through `this`, `GLOBAL`
  or `top`; and `typeof window` sends the whole file back to ending the check at `console.log(u)`.

## v0.4.2 — 2026-11-20

- The JavaScript rules follow a route handler's request whatever it is called: a parameter not
  named `req` (`(r, s) =>`), a Koa context not named `ctx`, an alias (`const q = r`,
  `const h = r.headers`) and destructuring (`({ headers }, res) =>`,
  `const { headers, hostname: hn } = r`, `const { host } = req.headers`). So `r.hostname`,
  `r.get('host')`, `c.host` and a destructured `headers` are reported now; a Host header read this
  way goes to js-ssrf-host-header, other headers to js-ssrf-http-request. A request header index
  is read in lower case, as Node stores it (`r.headers['Host']`). In the SSRF rules, Koa's
  `ctx.header` and `ctx.request.get(` are sources too, and so are `ctx.request.header.host` and
  `ctx.request.headers.host` for the Host header (#106).
- NestJS: `@Request()` counts as the handler's request, as `@Req()` does, in the 13 JavaScript
  rules that read `@Req()` (SSRF, SQL and NoSQL injection, command injection, code evaluation, path
  traversal, LDAP injection, deserialization). Both count as NestJS's only when the file, or another
  file of the project, imports `@nestjs/common` or `@nestjs/core`; elsewhere they are an object like
  any other (#103, #106).
- Python: `global` and `nonlocal` continued with a backslash are read to the end of the
  statement, so a name on the next line is declared too (#103).
- SSRF: after a URL's host is checked, `a = u.valueOf()` followed by a change to `a`, or a method
  of `u` called by a computed name (`u['valueOf']()`, `u[k](...)`), ends the check, as `a = u`
  does (#103).

### Fixed

- A web log owned by the server's own account no longer backs a block when systemd's userdb
  directories (`/etc/userdb`, `/run/userdb`, `/run/host/userdb`, `/usr/local/lib/userdb`,
  `/usr/lib/userdb`) hold any entry or cannot be read: userdb can add accounts and group
  memberships that `/etc/passwd` and `/etc/group` do not show (#113).
- Hardening only: the block check also reads an address in an `inet_aton` form (`3405803788`,
  `0xcb.0.113.12`, ...), and the block check and campaigns read `::ffff:a.b.c.d` as `a.b.c.d`.
  Access logs never yield these forms (since v0.4.0 a client must be a plain address, and
  `::ffff:` is read as IPv4), so nothing changes in practice (#113, #124).

### Upgrade notes

- Some JavaScript findings move to another rule: a Host header read as
  `r.headers['X-Forwarded-Host']` or `const { host } = req.headers` is reported by
  js-ssrf-host-header instead of js-ssrf-http-request; `@Req()` in a project that does not import
  NestJS is reported by js-ssrf-http-request; `const { host } = req.headers` written into a
  response is no longer reported by js-xss-response, as Host has not been XSS input since v0.4.1.
  With them, the routes attack detection takes as reachable may change.
- On a host whose systemd userdb directories hold any entry, the server's own account no longer
  counts as apart after the upgrade: a log that could back a block in v0.4.1 (Rocky 9 nginx's,
  say) is judged `web_user_writable` again. The conditions are in `docs/attack-detection-limits.md`
  under "Which web logs can back a block". Default Ubuntu 24.04 and Rocky 9 installs have none of
  the five directories, so they are not affected (checked on both at 4fcfc52).
- A correction to v0.4.1's notes: "an address logged in another form (brackets, a port, a
  zone, leading zeros) is refused" cannot happen through the access logs, which keep only plain
  addresses. It takes effect only when a log has an IPv4-compatible (`::a.b.c.d`) or NAT64
  (`64:ff9b::a.b.c.d`) client. The released v0.4.1 entry is left as it was.

### Known issues

- A Koa handler's context is recognized by how the handler uses it (`c.request`, `c.response`,
  `c.state`, `c.throw`, `c.assert`, or setting `c.body`, `c.status` or `c.type`); any other
  parameter is read as Express's request. A destructured parameter is read as Express's request,
  so Koa's `({ request }) =>` is not followed. Nested patterns (`{ headers: { host } }`) and
  string keys (`{ 'x-forwarded-host': xfh }`) are not followed either; the latter is still
  reported, by js-ssrf-http-request.
- Request aliases are kept per function, and an alias reassigned on one branch is no longer
  followed on any path.
- `@Req() req` in a file that does not import NestJS, outside a project that does, is not NestJS's:
  its `req.headers.host` is reported by both js-ssrf-host-header and js-ssrf-http-request.
- The URL check fails closed: `global u` or `nonlocal u` anywhere in a file, backslash-continued
  too, ends it for every `u` of the file; `fetch(u.valueOf())` after a check, and a harmless
  `u['toString']()`, are reported.

## v0.4.1 — 2026-11-20

- The host survey warns about nginx 1.9.5 through 1.31.8 serving HTTP/2 (a `listen ... http2`, or
  `http2 on` for a server): CVE-2026-123007 and CVE-2026-123633, HTTP/2 memory corruption that lets
  a client crash the workers. Upgrade to 1.31.9 or 1.30.7, or to the distribution's fixed package;
  until then, turning HTTP/2 off avoids it. It is advice: the configuration is not changed. A
  distribution package whose changelog names the CVEs (a backported fix) is not warned about; the
  package scan reports the distributions' advisories once they reach OSV, and this check covers
  nginx.org's packages and builds from source, which that scan does not.
- A web log owned by the server's own account (`nginx` on Rocky Linux, say) can back a block,
  as a log root owns can, when nothing else runs as that account: no PHP-FPM pool, systemd unit,
  crontab, supervisord program, sudo or doas rule or login shell, and at the patrol no process
  but the server's own; the account databases come only from the files, and everything checked
  was read. Anything unread leaves the log `web_user_writable`. The shared default accounts
  (`www-data`, `apache`, `nobody`) never count. The other conditions are in
  the limits document, `docs/attack-detection-limits.md`, under "Which web logs can back a block".
- nginx's access log sent to journald (`access_log syslog:server=unix:/dev/log,...`) is read and
  verified line by line: a line counts only when it came over syslog from nginx's own program,
  running as nginx's worker account in `nginx.service`. A line another program sent is read but not
  verified.
- `shentu log-trust suggest` prints the changes that would let this host's web logs back a block:
  the journald line for nginx, a drop-in lifting journald's rate limit for nginx,
  `kernel.yama.ptrace_scope = 1`, and PHP-FPM pools of their own account. It only prints them and
  changes nothing.
- Apache's modules are judged against a list: modules that only configure, control access, cache
  or proxy are no concern; those that run programs as the children's account, and `RewriteMap`'s
  `prg:`, want `ptrace_scope` 1 or more; `mod_php`, `mod_cgi` and unknown modules count as
  application code.
- An attack hit in a route placeholder's segment that carries `;` parameters (`/user/42;x` for
  `/user/:id`) now reaches L2; before, it stayed at L1.
- The response-size baseline used for L3 now leaves out only requests taken to L2; requests with
  hits that are unanchored or noise are learned from.
- Rule precision: findings that two rules both reported on one line now have one owner (Host
  header against SSRF, SQL injection, `ORDER BY` identifiers), and an SSRF host checked against a
  fixed allowlist on a parsed URL counts as checked. Some findings appear or go away, and with them
  the routes attack detection takes as reachable.

### Fixed

- From Telegram, `block_ip` now blocks only an address with evidence Shentu verified: a verified L2
  or L3 attack group listing it, or SSH login events sshd itself logged. Any other address is
  refused there, to be checked and blocked on the server with `shentu chat`, as v0.4.0 said of
  unverified attempts. Before, an address its attack groups did not list (past the ten a group
  lists, in a group evicted from the state, or logged in another form) was judged by its SSH logins
  alone, so one with none could be blocked from Telegram on unverified attempts. A group lists at
  most ten addresses, so the eleventh and later of even a verified L2 or L3 group are refused from
  Telegram too, by design, and are to be blocked on the server.
- On the server, an address past the addresses a group lists is refused as a listed one is, also
  after the group is merged into an overflow summary, and so is the rest of its network. So is an
  address logged in another form: brackets, a port, a zone, leading zeros (read both ways), or IPv4
  embedded in IPv6. A verified group allows a block only of the address it lists. Once an overflow
  or sink-wide summary has more sources than it keeps hashes of (64), it refuses every address it
  does not list; the operator may override on the server.

### Upgrade notes

- v0.4.0's known issue that default nginx logs cannot back a block, planned for v0.4.1, now
  stands as follows (`docs/attack-detection-limits.md` has the details):
  Debian 12 and Ubuntu 24.04 nginx stay `web_user_writable` (`www-data` is PHP's account too):
  send the access log to journald, with `ptrace_scope` 1. Debian 12 and Ubuntu 24.04 Apache are
  verified with `ptrace_scope` 1. Rocky 9 nginx stays `web_user_writable`, because the default
  `nsswitch.conf` also asks sss: taken out (where no SSSD is used), with PHP-FPM as `apache`, it
  is verified. Rocky 9 httpd wants `ptrace_scope` 1, and `AllowOverride None` everywhere if
  `mod_lua` stays loaded.
- Once a log is judged verified, new attempts go into verified groups, while the old unverified
  groups expire only after up to 7 days: until then one target may show two groups. A new
  journald source is read the first time from its latest position on, not from the past.

## v0.4.0 — 2026-11-18

- Attack detection (Linux): each patrol round reads the web server's logs and picks out the
  requests aimed at vulnerabilities this host really has. It alerts; it never blocks on its
  own. What it cannot see and what it may miss are listed in
  `docs/attack-detection-limits.md`.
- The vulnerability surface: the daily round saves what this host is known to be vulnerable to
  in `state_dir/surface.json`, and the other rounds read it: code audit findings, with the
  routes registering the handler a finding sits in when the same file shows them (#84);
  advisories of application dependencies and of installed OS packages, compared in dpkg's and
  rpm's version order; installed WordPress plugins and their versions (#91). A surface missing,
  unreadable or older than 26 hours is said in the round's notices and the report, never used quietly.
- Log sources: the access logs nginx and Apache are configured to write, custom formats
  included, PHP-FPM's logs and journald for application units, read from where the last round
  stopped across rotation (#85). A log counts as verified only when root alone could have
  written it; otherwise its attempts are marked unverified and the alert names the reason.
- 27 attack signatures, written for Shentu or drafted from reviewed nuclei-templates (MIT,
  see `detect/sig/NOTICE`), matched after decoding a request at most twice (#87). A request
  that only reaches a route of a vulnerable handler is L1; one that also carries a payload of
  the vulnerability's class is L2; L3 needs a sign it had an effect: a response size far from
  the route's usual one, or an error at the vulnerable file and line (#90). A request cut where
  it may hide a payload is Unknown. A vulnerability the host does not have is noise.
- Alerts are the detector's own plain text, sent through the notify channel, not through the
  model. Attempts are grouped by network (/24 or /64), target and level, and a group is sent
  once a day. L1 is counted in the daily report, never pushed; Unknown is pushed only when one
  target gets 20 of them within 24 hours. Sensitive parameters in samples are masked, and the daily file
  `state_dir/reports/attacks-<date>.txt` (kept 30 days) masks addresses (#90, #91).
  `shentu detect [--since] [--json]` reads and judges a round without sending or saving;
  the `attack_attempts` tool and the bot's `/attacks` list the last day's groups.
- `block_ip` and attack detection: an address the detector saw is blocked, after the operator
  confirms, only for a verified L2 or L3 group of its own. Attempts from unverified logs, at L1
  or Unknown, and internal addresses are refused unless the operator overrides with
  `override_unverified` on the server (`shentu chat`); Telegram never can. An address listed
  only in an overflow summary of many sources is refused, override or not (#91).
  On an Ubuntu VM, an attack in a verified log was judged L3 and could be blocked; one in an
  unverified log reached L2 at most, and its block was refused from Telegram.
- `block_ip`'s SSH evidence counts a login only when sshd's own events in journald confirm it
  (#91): sshd lines that another program in sshd's own unit writes to journald (for example
  with `logger`) no longer back a block; v0.3.1 blocked on them. Lines forged into text logs
  were refused already.
- Engine: summary runs that cannot change the result are skipped, and the analysis copies less.
  Measured as user CPU time on a Mac, WordPress is scanned about 34% faster than v0.3.1 and
  TypeScript projects about 22% faster, with the same findings (#92). Measured as elapsed time
  on an Ubuntu 24.04 VM (arm64, 4 CPUs, 4 GB), one version after another on the same machine,
  the WordPress scan took 97.2 s (v0.3.1 120.0 s, v0.3.0 72.1 s), 19% less than v0.3.1, with
  the same 2279 files and 43 findings and a peak memory of 848–858 MB in all three; the daily
  patrol as root took 126 s (v0.3.1 146 s, v0.3.0 99 s). Benchmark unchanged: published vulnerabilities 16 of 97 caught, 1
  fixed-release false positive; held-out cases 3 of 30; TypeScript cases 1 of 18 with 1
  fixed-release false positive.
- `tools/detecteval`, run in CI, measures attack detection on synthetic requests (#94): requests converted from nuclei-templates v10.5.2: a signature of the same class matched 40.5% of them (1548 of 3822 classified templates). This is a match on the request line, not an alert; ordinary requests for 152 routes of 8 applications: 0 false alerts; 363 of them differ in more than tracking parameters, so the rate can only be said to be below about 0.8% (95% upper bound); templates for vulnerabilities the test host has: 3 of 10 alerted, 2 of them only at L1 (the payload is in the request body).

### Fixed

- When one request hits several rules on the same line of code, you get one alert that lists
  every rule, instead of one alert per rule (#97).
- Alerts for a package's CVE no longer carry the note on what routes mean; that note is for
  alerts about your own code only (#97).
- When an ACL lets another account write a log or a directory above it, the reason names that
  account, for example `ACL grants write to www-data (uid 33)` (#97).
- When the patrol runs as an account that is not root and not in the `systemd-journal` or `adm`
  group, the SSH result is marked as only partly read (#97).

### Upgrade notes

- An attack state saved by a v0.4.0 build from before these fixes (one group per rule) is
  merged into the new format (one group per line of code) when it is loaded (#97, #98). The
  counts from before the upgrade are a lower bound: when rules of different classes on the same
  line were hit by different requests, the count may be too low. This changes only the counts
  shown, not alerts or blocks. v0.3.x keeps no attack state, so an upgrade from it has nothing
  to merge.

### Known issues

- Attack detection is for Linux only.
- Access logs do not record request bodies (POST forms, JSON, uploads): a payload there is
  never seen, and such a request is L1 at most.
- The signatures expect the plain form of an attack. Rewritten forms (other encodings, padded
  paths, comments or other whitespace inside SQL, commands split by quotes) may be missed.
- With nginx as installed by default on Debian, Ubuntu and Rocky Linux, v0.4.0 judges its access
  log `web_user_writable` (the web server's account could write it or a directory above it): its
  attempts are alerted on, but they cannot back a block. On Debian and Ubuntu nginx and PHP both
  run as `www-data`, so the risk is real (on Ubuntu the log is `www-data:adm`, and logrotate
  creates it with `create 0640 www-data adm`). On Rocky Linux nginx runs as `nginx` and PHP-FPM
  as `apache`, which cannot write nginx's log: there v0.4.0 is only being cautious. Changing the
  log's owner by hand is undone at the next rotation. This is planned for v0.4.1. Rocky Linux's default httpd configuration loads modules outside the list
  Shentu knows to be safe, so its Apache logs are always judged `web_user_writable` too; weighing
  those modules is planned for v0.4.1.
- There are no signatures for particular WordPress plugin vulnerabilities yet.
- Scans are still slower than v0.3.0: WordPress about 35% (elapsed time on the Ubuntu VM above),
  TypeScript projects about 20% (user CPU time on a Mac, #92).
- Still open from v0.3.1: CVE-2021-23664's fixed release is reported; `filesize()` on an
  upload's temporary path in WordPress; `markup` not followed through a variable.

## v0.3.1 — 2026-11-16

- Code audit rules: 70 → 127 (PHP 25 → 51, Python 22 → 43, JavaScript and TypeScript
  23 → 33). PHP: WordPress, Laravel, Symfony, Joomla, Drupal, CodeIgniter, Yii and Smarty
  sinks, sockets and HTTP clients, XML DTDs, template strings, crypto keys and shortcodes
  (#76). Python: keyword arguments (`args=`, `search_filter=`, `where=`), ldap3 filters and
  helper flows (#36). JavaScript and TypeScript: Koa and chained Express responses, BSON and
  launder sanitizers, Host-header redirects and SSRF; `.execute(` counts only on a receiver
  that may be a database client (#70).
- The v0.2.5 known false positives are fixed in the engine: TypeORM repository calls in a file
  importing `typeorm` are no MongoDB queries, unless the file uses a MongoDB repository, driver
  or Mongoose (`unless_imports`, #59); `spawn()` and `execFile()` with `shell: true` are reported
  only when the command or its arguments carry input, not the options (several `[[args]]` blocks
  per sink, #62); a Server-Sent Events handler (`Content-Type: text/event-stream` set on every
  path) is no XSS (`unless_content_type`, #58; `unless_at`, #57); `->get_settings()` is Elementor
  widget input only in classes extending `\Elementor\Widget_Base` (#60); a placeholder list built
  by `array_map` with a callback returning a constant is no input (#61);
  `zipfile.ZipFile(request.files[...])` opens the upload's stream, not a path
  (`unless_subscript`, #67).
- `js-ssrf-http-request` now reads the referrer and origin in Koa, hapi and Fetch API spelling
  (`ctx.request.header.referer`, `request.headers.referer`, `request.headers.get('x-callback-url')`;
  not Host), which were missed. Input written into a prepared statement's text is reported once,
  by `php-sqli-prepare-query-text`, instead of also by `php-sqli-string-concat`. The benchmark
  numbers are unchanged.
- Engine: `new URL(a, base)` takes its path and query from `a` when `a` starts with `/` or a
  scheme (#63); method calls on an object of a class in the same file are followed (#64); an
  anchored regex test fixing a value's start (`re.match(re.escape(base) + r'/[a-z]', url)`) is
  a check for redirect and URL rules (#65); a helper returning a string constant is followed
  (#66); `markup` makes an output sink count input only after literal markup (#71); recursive
  cycles are followed until they settle and paid for once, so WordPress files whose calls were
  cut went from 48 to 4 (#72); `route_input = false` for the Host-header rules, and Koa's `ctx`
  in the Express model (#50).
- Survey warns about Apache 2.4.55–2.4.70 with `mod_http2` loaded and `h2` or `h2c` in
  `Protocols` (CVE-2026-119618; upgrade to 2.4.71, or set `Protocols http/1.1` until then)
  (#54). When a file that could load `mod_http2` or turn on h2 cannot be read (no rights, a link
  not trusted), the check is listed as not checked instead of passed over; the warning says it
  can be ignored when the distribution has backported the fix.
- Code audit: a resumed walk cut before its stored position keeps that position, and the
  position is stored by the root's path; vendor, node_modules and WordPress code folders count
  only below the site root; `wp-content/blogs.dir/*/files` and `/var/www/<uploads|files>`
  without a site's index are upload folders; `authorized_key_unparsed` lists the first 20 line
  numbers (#73).
- The hourly and daily reports list SSH logins as not checked when the login logs could not
  be read in full (journald hiding the system's entries from a non-root user, `auth.log` or
  `secure` unreadable, a log cut short). Before, such a run said "nothing new" (#80).
  The reason given is what kept the logs from counting (on a quiet host: a journal with no sshd
  entry and no text auth log), and running as root is advised only when rights were missing; on
  macOS, which keeps sshd's events where Shentu does not read, the report says it has no sshd log
  source there.
- Linux builds no longer send an EDNS(0) record with DNS queries, as glibc does not: some
  DNS servers, VMware's NAT DNS among them, answered such queries without the address, so
  every lookup (OSV, GitHub) failed with "no such host". When a lookup still fails, the daily
  report's Not checked line says to check the host's DNS (#80).
- `block_ip` refuses an IP whose SSH login events come only from text
  logs anyone on the host can write to (`verified` false), or whose logins cannot be read;
  `override_unverified` goes ahead after the operator has checked them, from `shentu chat`
  only. From the Telegram bot it is always refused, at every confirm level.
  The check covers SSH login evidence only: a block based on other logs (syslog, nginx, an
  application log through `log_search`) is not checked and is the operator's to judge.
  On a host whose journald has no sshd entries (text logs only), `block_ip` refuses every IP
  with SSH login events, whatever the date of the lines; such a block cannot be made from
  Telegram, only on the server with `shentu chat` and `override_unverified`. `ssh_logins`
  looks back at most 720 hours, as far as the check (#80). A refusal for login events that may
  be forged names the text logs they are in.
- macOS: binary plists count array and dictionary entries, and UTF-16 strings at 9 bytes a
  character, against the decoding limit; a program path ending in a space is kept as it is;
  a process named on two `ps` lines is marked `parse_error`; `periodic_conf_files` past 16
  files are listed as not read (#80). CI runs `go vet` and `go test` on macOS 15 (#81); no
  macOS binary is published yet.
- Tests build credential-shaped fake values at run time, so the tree has no secret-shaped
  literals (#77).
- Benchmark against v0.3.0: published vulnerabilities 16 of 97 caught (was 15), 1 fixed-release
  false positive (was 0, see below); held-out cases 3 of 30 (was 2), no fixed-release false
  positive; TypeScript cases 1 of 18 with 1 fixed-release false positive
  (n8n), both unchanged.

### Known issues

- CVE-2021-23664 (`@isomorphic-git/cors-proxy`): `js-ssrf-http-request` still reports the
  fixed release. The proxy forwards `req.url` after an allow check the engine does not yet read
  as a sanitizer; reading such checks before a request is planned.
- Scans take longer with the added rules, as each file is run through more rules: WordPress
  about 40–60% depending on the machine (on an Ubuntu VM the code audit went from 73.8 s to
  120.0 s and the daily patrol from 100 s to 144 s, with the same findings and peak RSS),
  TypeScript projects about 43%. The fix at the root is planned after v0.3.1.
- `block_ip`'s check covers SSH login evidence only (see above): a block based on other logs
  is the operator's to judge.
- `php-deserialization-phar-wrapper` still reports `filesize()` on an upload's temporary path
  in WordPress's REST attachments controller: the engine cannot yet tell an upload's
  `tmp_name` from its client-set `name`.
- `markup` does not follow markup put together in a variable first
  (`const h = '<p>' + x; ctx.body = h`).

## v0.3.0 — 2026-11-13

- Windows Server 2022 and 2025, verified on GitHub-hosted windows-2022/2025 runners (amd64;
  arm64 built too): a Windows collector reads the host
  through the Windows APIs only (registry, services, processes, sockets, accounts, scheduled
  tasks, the event log, WMI and the firewall), no PowerShell and no external commands.
- Windows checks: autostart entries (Run keys, services, scheduled tasks, startup folders, WMI
  event subscriptions), RDP without NLA, SMB signing and SMBv1, insecure WinRM, firewall
  profiles, Defender state and exclusions, logon failures and cleared logs.
- Missing Windows updates against Microsoft's monthly security releases (MSRC), with the
  CISA KEV list marking the exploited ones first.
- IIS: web roots from `applicationHost.config`; the code audit reads ASP and ASP.NET pages and
  flags webshells and scripts in upload folders, UTF-16 pages included.
- Two Windows services, `Shentu` (patrol) and `ShentuBot` (Telegram), installed with
  `shentu service install [--bot]` from `%ProgramFiles%\Shentu`; configuration and state in
  `%ProgramData%\Shentu`, open to SYSTEM and Administrators only.
- The `ssh_logins`, `processes`, `accounts_audit` and `log_search` tools work on Windows
  (logon events, process list, local accounts, event logs).
- Failed SSH logins are read from journald first: its ssh and sshd units are labelled by
  journald itself, so a local user cannot forge them. The text logs (`auth.log`, `secure`)
  are read when journald is missing, times out (60 s), or has no sshd entries; anyone on the
  host can write an sshd line to them with `logger`, so `auth_events` is then partial with
  the new reason `unverified_source`, and brute-force findings and patrol SSH alerts carry a
  note saying so.
  A journal that hides the system's entries from a non-root user is no longer reported as
  "no failed logins".
- Amazon Linux 2 and 2023: package vulnerabilities come from Amazon's ALAS advisories
  (the repositories' `updateinfo`, checked against the sha256 in `repomd.xml` and cached),
  Amazon Linux 2's extras topics included. Amazon Linux 1, past its end of life, answers
  "cannot tell". Recorded on an Amazon Linux 2023 VM; Amazon Linux 2 is covered by tests only.
- Alpine Linux: packages from the apk database (OSV), OpenRC services and runlevels,
  `/etc/local.d`, busybox crond (`/etc/crontabs`, `/etc/periodic`) and `/etc/inittab` as
  persistence, and sshd lines of busybox syslog's auth facilities, marked unverified.
  Recorded on an Alpine 3.22 VM, as root and as a user.
- SUSE: openSUSE Leap and Tumbleweed, and SLES, SLED and SLES for SAP (one OSV ecosystem per
  SLE 15 module; the ones OSV does not carry are listed as not queried). Leap is tested with
  a synthetic fixture and SLES on no real host yet.
- The daily report says when a vulnerability check failed or covered only part, and a
  package list that parsed to nothing is "cannot tell" instead of "no vulnerabilities".
- macOS (new, read-only, never with sudo): platform, accounts (dscl), processes, listeners
  (netstat, or lsof when macOS hides sockets), the application firewall, SIP, Gatekeeper,
  FileVault, XProtect, launchd jobs and other persistence, sshd settings, and installed apps
  and Homebrew packages. The OS version is checked against Apple's software update catalog
  (gdmf.apple.com); packages answer "cannot tell", since OSV has no Homebrew ecosystem.
  Tested only with a synthetic fixture (an invented host); not yet verified on a real Mac.
  Login items are not parsed (the Background Task Management store), so macOS persistence is
  always partial.
  periodic.conf and daily/weekly/monthly.local are listed line by line, every line but blanks
  and plain comments (a # line with no quote, $ or backtick: in a heredoc such a line is data
  and runs its commands); they are short. A stock /etc/defaults/periodic.conf is left out, and
  the files periodic_conf_files names are read too.
- A code audit root written with a trailing slash (`/var/www/html/`) or as `/` is no longer
  skipped when an audit resumes inside it. Roots are now cleaned, so the first audit after
  the upgrade does not find the place the last one stopped and walks from the start once.
- sshd settings: a `Match` block inside an included file (`Include sshd_config.d/*.conf`) no
  longer hides the settings that follow the Include in the main file (sshd restores the Match
  state after each Include), so e.g. a later `PermitRootLogin yes` is reported. An Include
  nested more than 4 deep, or past 256 config files, is listed as unread.

### Known issues

- Building from source now needs Go 1.26 or later (was 1.23): the Windows collector uses
  golang.org/x/sys, the second dependency.
- Windows is read-only: `block_ip` and `unblock_ip` are not supported there.
- Windows Server 2019 is best effort: expected to work (the same Windows APIs, build 17763)
  but not verified on GitHub-hosted runners (they offer no 2019 image).
- `shentu setup` does not run on Windows yet; the configuration is written by hand.
- The Windows binary is not code-signed and there is no MSI; SmartScreen or an antivirus may
  warn about it.

## v0.2.5 — 2026-11-13

- `app_code_audit` follows calls across files: input read in one file and used in a sink
  of another is reported at the sink, with the file it came from.
- Framework route models: the parameters of WordPress hooks, shortcodes and REST routes,
  Laravel routes, Django URLs, Flask and FastAPI views and Express handlers are input,
  also when the route is registered in another file.
- New rule classes: LDAP injection, NoSQL operator injection, dangerous file uploads,
  weak cryptography and hard-coded credentials; TypeScript files are checked with the
  JavaScript rules.
- Audits keep their results between runs, so a large application is covered over a few
  patrols instead of one.
- The audit sizes itself to the server: heap at most min(1 GiB, 25% of available memory,
  50% of the service's cgroup), workers from the CPU count and the load.
- Fewer false positives: `wp_send_json` output, `JSON_HEX_TAG` data blocks, MongoDB queries
  on objects that are not collections, and Django `_meta.get_field` checks.

### Known issues

- An audit spread over several runs can still report a few findings that differ from one
  run without a time limit; a fix is in progress.
- `php-deserialization-phar-wrapper` reports `filesize()` on an upload's temporary path in
  WordPress's REST attachments controller, a false positive: the path is PHP's own, but the
  engine cannot yet tell an upload's `tmp_name` from its client-set `name`.
- js-nosqli-mongo-query reports TypeORM repository calls on SQL databases (find/findOne whose
  options hold a where built from request values, e.g. n8n's public API and credential
  lookups) as MongoDB queries; TypeORM sends those values as SQL parameters, so these are
  false positives, to be told apart by a TypeORM-aware receiver check in v0.2.6.
- `js-cmdi-spawn-shell` still reports `spawn()` and `execFile()` calls whose command and
  arguments are fixed when only the options (such as `cwd` or `env`) carry request values.
- js-xss-response has no Server-Sent Events exception: res.write("data: " + value) in a
  text/event-stream handler is reported as XSS (a false positive), and nothing is missed
  because of SSE; telling streams apart by the handler's Content-Type is planned for v0.2.6.
- `->get_settings()` counts as Elementor widget input in every class, so `WP_Widget::get_settings()`
  and WooCommerce `WC_Settings_Page::get_settings()` values (saved by administrators) are reported
  too. Limiting the source to classes extending `\Elementor\Widget_Base` needs class-scoped sources
  in the engine (planned for v0.2.6). Values read through ->get_settings() can also be followed
  into WordPress admin field definitions and into a few SQL sinks that are already guarded (an
  isset() check, or a value bound through $wpdb->prepare() inside ORDER BY FIELD()), which gives
  extra false positives there. Narrowing the source to Elementor widgets is planned for v0.2.6.
- In `$wpdb->prepare()`/`->prepare()` formats, a placeholder list built by a callback that returns
  a constant (`implode(',', array_map(fn($v) => '%d', $ids))`, or the same with
  `function ($v) { return '%d'; }`) is still treated as input and reported when `$ids` comes from
  the request. `array_fill(0, count($ids), '%d')` and `sizeof()` are recognised. Reading a callback's
  return value needs an engine change (planned for v0.2.6).
- `python-path-traversal-send-file` reports `zipfile.ZipFile(request.files[...])`, which opens the
  uploaded stream rather than a path, a false positive. Telling a request's file stream from a
  client-set file name inside one argument needs an engine change (planned for v0.2.6).

## v0.2.4 — 2026-11-09

- Rules move to their own format, checked in CI, starting with 33 rules.
- `accounts_audit` reports shared SSH keys, `ld.so.preload` and PAM modules that belong
  to no package.
- `processes` flags cryptominers.
- Patrol reports one line per webshell.

## v0.2.3 — 2026-11-09

- `app_code_audit`: an offline audit of the applications' own files.

## v0.2.2 — 2026-11-08

- `package_vulns` reports each actively exploited CVE once.

## v0.2.1 — 2026-11-08

- `shentu bot`: talk to Shentu from Telegram, with guarded pairing and four ranges of levels.
- Usage tracking and an optional monthly AI budget.
- Round 2 of the model comparison: 14 models, 11 scenarios.

## v0.2.0 — 2026-11-07

- One command from install to running: a guided setup.
- Site survey and an application dependency scan.

## v0.1.1 — 2026-11-07

- `package_vulns` marks actively exploited vulnerabilities (CISA KEV).
- Slack and Discord webhooks.
- Security invariant tests, a prompt-injection suite and govulncheck before each release.

## v0.1.0 — 2026-11-07

- First release: `shentu chat` and `shentu patrol` for Linux servers, with `shentu setup`
  for a local model or an API key.
