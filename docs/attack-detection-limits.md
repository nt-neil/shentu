# Attack detection: known limitations in v0.4.1

[繁體中文](attack-detection-limits.zh-TW.md)

How detection works, how to read an alert and why a block needs you: [attack-detection.md](attack-detection.md).

Since v0.6.0, Shentu ships 31 attack signatures, measured below; they are not extended to catch rewritten forms of an attack.
v0.4.1 shipped 27 (as v0.4.0 did), which caught 1548 of the same 3822 templates.
The cases below are known misses. A miss only costs an alert: Shentu misses the request or rates it lower. None of them can make Shentu block the wrong address.
v0.4.0 never blocks on its own: `block_ip` always needs the operator's confirmation. Its attacks are checked too: an address with attack attempts is blocked only for a verified L2 or L3 group of its own, not an overflow summary of many sources. Attempts that only reached a route (L1), could not be judged (Unknown) or come from unverified logs do not back a block; the address's SSH logins that journald itself confirms still can. An internal address (private, loopback, CGNAT and the like) is refused. `override_unverified` lifts all of these checks but one, and only from the server (`shentu chat`), never from Telegram: attempts that are unverified, L1 or Unknown no longer hold a block back, SSH logins are not checked, and an internal address may be blocked, so the block rests on the operator's own reading of the logs. An address listed in an overflow summary is still refused, unless it also has a verified L2 or L3 group of its own. From Telegram, since v0.4.1, `block_ip` blocks only an address with evidence Shentu verified (a verified L2 or L3 group listing it, or SSH login events sshd itself logged); any other address, one no group lists included, is refused there and is for the operator on the server. A group lists at most ten addresses: past those, the eleventh and later of even a verified L2 or L3 group are refused from Telegram, by design, and are to be blocked on the server.

## What is never seen

- **Linux and Windows only.** Attack detection reads the logs of Linux hosts (nginx, Apache) and Windows hosts (IIS). On Windows it reads no error log, so no attempt there is backed by one; IIS's central logging (one file for every site) and its IIS, NCSA and custom formats are not read; an IIS log is verified by its ACLs and those of its folders up to the log directory, and by nobody else being able to replace a folder above that, up to the drive root. IIS logs the path after resolving it (`/a/../b` and encoded slashes and dots in the path are logged as the path they resolve to), so path traversal and encoding tricks in the path are not seen on IIS; the query is logged as sent. An IIS line cut at 16 KiB before its client address is counted as unparsed.
- **Some log formats are refused.** nginx's and Apache's access logs are read, custom formats from their configuration included. A format with a field Shentu does not support, with `escape=none` or with a custom time format is refused.
- **No protocol-layer attacks.** An access log records the requests a server parsed, not the HTTP/2 frames or TLS records that carried them, so an attack on the protocol layer itself (nginx's HTTP/2 flaws CVE-2026-123007 and CVE-2026-123633, for example) is never seen here. The host survey covers those by version and configuration instead: it warns when an affected nginx serves HTTP/2. It reads a distribution's backported fix from the package changelog. Images without changelogs (Ubuntu's minimized images, some container images) keep the warning after the fix; there, the distribution's advisory is what counts. A host where the nginx package was removed with its configuration left behind, and another nginx was built from source outside the places the survey looks for one, may get no warning. When an nginx `include` passes through a directory that its group can write or that root does not own (`sites-enabled` pointing into a deploy account's directory, for example), the HTTP/2 check is listed as not checked. This is cautious by design, not a false alarm.
- **No request bodies.** Access logs do not record POST bodies, JSON or uploads, so a payload there is never seen. A route reached that way is L1 at most.
- **Two decoding rounds.** URL encoding is decoded at most twice (with `%u` and overlong UTF-8). Base64, gzip and other encodings are not decoded.
- **Unknown requests are counted, and L1 is not pushed.** A request cut where it may hide a payload (Unknown) is counted, and pushed only when one sink gets 20 of them within 24 hours. L1 attempts are counted and reported, never pushed as alerts.
- **Unverified logs never back a block.** Attempts from a log Shentu cannot verify are marked unverified, and the alert names the reason. `block_ip` refuses them as a basis for blocking; only the operator on the server can override that (see above). The reasons:
  - `web_user_writable`: an account application code runs as (PHP-FPM's, an application unit's, or one shared by the web server and PHP such as `www-data` or `apache`) owns the log or can write a directory above it. This is the default for nginx on Debian and Ubuntu, whose logrotate creates the log as `www-data`. A server that runs application code in its own processes (mod_php, mod_lua with a handler, application modules in nginx), and application code that can ptrace the server's workers count the same. See below for what lets such a log pass.
  - `untrusted_owner`: the log, a link to it or a directory above it is owned by an account other than root, or the log is writable by group or others, or a directory above it by others.
  - `unverified_source`: Shentu cannot confirm that only root can change the log: a directory writable by a group whose members are not known, an ACL, account databases or links that could not be read. Also a file that is not the one judged when it is read (replaced in between), and a rotated file that fails the check. When the web server's configuration could not be read in full, or it names more log sources than Shentu reads, every log is unverified for this reason.
  - `not_regular_file`: the log is not a regular file.
  - `symlink_not_followed`: the log could only be looked at by following a link, which Shentu does not do.
  - `client_from_header`: the server takes the client address from a request header (nginx's realip, Apache's mod_remoteip), so the logged address is what a proxy or the client wrote.
  - `custom_format`: the log format is not a standard one (nginx combined or main, Apache combined or common). Its lines are matched, but a field the client writes shifting the others is not ruled out.
- **SSH logins read by a user other than root**: journald's SSH logins count as complete for a block only for root or a member of the systemd-journal or adm group. A member of wheel (RHEL, Fedora), who may read the whole journal, is taken as reading only part of it, so its SSH logins do not back a block. An adm member is taken as reading all of it even where the journal grants adm nothing (for example a journal kept only in /run/log/journal).

## Which web logs can back a block

A log backs a block only when the account application code runs as cannot change what it holds: not by writing the file, not through the server's workers that hold it open, and not by passing itself off as the server. The attacker in mind runs code as the web application (a PHP flaw, say). Out of scope: root compromised, and nginx or Apache itself broken into (its workers running the attacker's code), which no log check stands against.

- **The server's own account.** A log owned by the account nginx's workers or Apache's children run as is trusted as root's would be, when nothing else runs as that account: no PHP-FPM pool, no other systemd unit, no crontab or lingering user manager, no supervisord program, no sudo or doas rule running commands as it, no login shell for it, and at the patrol no process but the server's own program (nginx's or httpd's, root's) running with its uid or group; and each of these read; the server runs no application code; the account is in `/etc/passwd` and is the only one with its uid; the account databases come only from the files, and no systemd userdb directory (`/etc/userdb`, `/run/userdb`, `/run/host/userdb`, `/usr/local/lib/userdb`, `/usr/lib/userdb`) holds an entry or is unreadable, as userdb can add accounts and group memberships the files do not show; and the configuration was read in full. Then the workers' ptrace is no concern either, as no application account can trace them. The shared default accounts (`www-data`, `apache`, `nobody`, ...) never count as the server's own, whatever shentu read: something it did not read may run as them.
- **Apache's modules.** Modules that only configure, control access, cache or proxy are no concern. Those that run programs as the children's account (`mod_actions`, `mod_ext_filter`, `mod_include`, `mod_suexec`, `mod_userdir`, `mod_cgid`), and `RewriteMap`'s `prg:`, want `kernel.yama.ptrace_scope` 1 or more, which keeps the programs from tracing the children; the alert says so. `mod_lua` counts as application code when any directive names Lua or any `AllowOverride` is other than `None`. `mod_cgi`, `mod_php` and any module shentu does not know count as application code.
- **nginx through journald.** nginx can also send its access log to journald (`access_log syslog:server=unix:/dev/log,nohostname combined;`). journald records each line with the sender's unit, account and program, which no process can set. shentu reads that log from `nginx.service`'s entries and verifies a line only when it came over syslog from nginx's program running as the workers' account in that unit. A `logger` run by PHP is in another unit and is another program: read, not verified. This needs `/dev/log` to be journald's, `nginx.service` to start nginx by its path, one `user` directive, the tag used by no other nginx log, and `ptrace_scope` 1 or more unless the workers' account is the server's own. The file log stays as it is. While nginx writes both, one request gives two alerts: a verified one from the journald line and an unverified one from the file, marked as not to be blocked from Telegram. journald fills in the unit and program from /proc by the sender's pid after the message arrives: a sender that exits at once, its pid then reused by an nginx worker, could in theory be recorded as nginx. The web account cannot time that; newer systemd takes the sender by SCM_PIDFD, which closes it.

Default installs, as measured on GitHub runners and an Ubuntu VM (`ptrace_scope`: Ubuntu measured 1, Debian inferred 1, Rocky inferred 0):

| | default | what lets it pass |
|---|---|---|
| Debian 12, Ubuntu 24.04 nginx | `web_user_writable` (`www-data:adm 0640`, `www-data` is PHP's too) | the journald line, with `ptrace_scope` 1 |
| Debian 12, Ubuntu 24.04 Apache | verified with `ptrace_scope` 1 (`root:adm 640`, 19 default modules) | `ptrace_scope` 1 |
| Rocky 9 nginx | `web_user_writable`: `root 0644` until the first rotation, then `nginx:root 0640`; the default `nsswitch.conf` also asks sss, so the account databases are not complete | with `sss` taken out of `nsswitch.conf` and PHP-FPM as `apache`: verified, before and after rotation |
| Rocky 9 httpd | `web_user_writable` with `ptrace_scope` 0 (the alert says `ptrace_scope=1` lets it pass) | `ptrace_scope` 1, and `AllowOverride None` everywhere if mod_lua stays loaded |


**Rocky 9 and sss.** On a default Rocky 9 install, nginx's log is `web_user_writable` before any other check, because `/etc/nsswitch.conf` reads `passwd: files sss systemd`. shentu trusts the server's own account only when the `passwd`, `group` and `initgroups` lines name nothing but `files`, `compat` and `systemd`: an account or group that SSSD serves (from LDAP, Active Directory or FreeIPA) is not in the files shentu reads, and it may have the server account's uid or put an application account in the server's group. shentu does not relax this. A host that uses no SSSD may take sss out:

1. Check that SSSD serves nothing: `systemctl is-enabled sssd` and `systemctl is-active sssd` say disabled and inactive, `/etc/sssd/sssd.conf` is missing or names no domain, and no one logs in with an account that is not in `/etc/passwd`.
2. See what authselect has: `authselect current` gives the profile (`sssd` by default) and its features, such as `with-faillock` or `with-mkhomedir`.
3. Switch to the profile with no sss, keeping those features and a backup: `authselect list` names it (`local`, `minimal` on older releases); then `authselect select local <the features> --backup=before-shentu`. Do not edit `nsswitch.conf` by hand while authselect manages it: the next `authselect apply-changes` writes it back. With no authselect configuration (`authselect current` says none), take `sss` off the `passwd`, `group` and `initgroups` lines of `/etc/nsswitch.conf` yourself.
4. Check: `grep -E '^(passwd|group|initgroups):' /etc/nsswitch.conf` shows no `sss`, and `getent passwd nginx` still answers.

What it changes: accounts and groups from SSSD can no longer be resolved or log in (PAM's `pam_sss` goes with the profile), sudo rules and automount maps from SSSD stop, and files they own show bare numbers. Local accounts are not touched. `authselect backup-restore before-shentu` puts it back. On the next patrol shentu judges the log again; the rest of the row above (PHP-FPM as `apache`) still applies.

`shentu log-trust suggest` prints the changes that apply to the host it runs on: the journald line, a drop-in lifting journald's per-unit rate limit for nginx (by default it keeps 10000 entries per 30 s from a unit and drops the rest, so attacks in a busy moment would go unseen; it also says how many journald dropped in the last day), `kernel.yama.ptrace_scope = 1` (an account can then no longer attach a debugger to its own running processes), and PHP-FPM pools of their own account. It changes nothing: the operator applies what they choose, and the next patrol judges the logs again. Changing the log's owner in logrotate is not suggested: whether nginx's reopen hands the file back to its workers is still to be checked on a VM, and a package upgrade may put the distribution's setting back.

## Requests that may be missed

- **Path traversal written differently.** The traversal signatures expect the plain form. An attacker can pad the path with doubled or backslash separators, `./` segments or `;` path parameters, and those requests may not match.
- **SQL injection written differently.** These may not match:
  - a comment placed between keywords;
  - whitespace characters other than space and tab;
  - a comment that ends the value;
  - an always-true condition on a number with no quote.
- **Command injection written differently.** These may not match:
  - a command called by its full path;
  - a command outside the short list the signature names;
  - a command name split by quotes.
- **Log4Shell lookups written differently or sent elsewhere.** A lookup built from nested lookups may not match. So may one sent in the Referer header, which is not checked.
- **Deserialization payloads written differently.**
  - A PHP serialized object with a sign before its length, or a custom-serialized one, may not match.
  - For Java, the branch for raw serialized bytes never matches, because the request text is lower-cased first. The base64 and hex forms still match.
- **Other PHP stream wrappers.** The signature covers `php://filter`, `php://input`, base64 `data:`, `expect://` and `zip://`. Other wrappers (such as `glob://` or `compress.zlib://`) and `data:` without base64 do not match. `phar://` is not in this signature, but the deserialization signature matches a value that starts with it.
- **Flarum's open redirect (composer-cves) without slashes.** A redirect target written as a scheme and a colon, with no `//`, may not match, though browsers still leave the site for it.
- **Flarum under a directory with a dot.** Flarum's logout route is anchored: only directories, or `index.php` right before it, may come first. Flarum mounted under a directory whose name has a dot (such as `/v1.2/`) is missed.
- **An encoded `/` in a route parameter.** Routes are matched on the decoded path. A request whose route parameter holds an encoded `/` (such as `/files/:name`) does not reach the route, unless the route takes several segments.
- **WordPress plugins.** There are no signatures for particular WordPress plugin vulnerabilities. A request against an installed vulnerable plugin is seen only if a generic class signature catches it, and then it is not tied to that plugin's CVE.

## Parameter names and path segments

Class signatures are tried on parameter names and on each path segment too, so ordinary traffic has more text that can match.

- A hit in a parameter name counts like one in its value: on a route of the same class it is L2.
- A hit in a path segment is L2 only where a route's placeholder took that segment. Otherwise the route stays at L1 and the hit is unanchored.
- For a route written as a regular expression, its capture groups are the placeholders. A route with no group leaves a path segment hit at L1. A fixed word inside a group (such as `(user|list)`) is taken as a placeholder value, so a hit in that word is L2.
- A placeholder's value is taken both from the path with `;` parameters cleaned away and from the path that keeps them, so a hit in a `;` parameter of the placeholder's segment (such as `/user/:id` with `/user/42;…`) is L2. One in a `;` parameter of the route's own words or of a mount prefix stays L1.
- Some routers drop a path's `;` parameters before the handler sees them. Shentu still matches their values as payloads, so such a request may add an L2 that did not reach the code.
- A route's usual response size is learned from its ordinary responses; only requests a hit took to L2 are left out (an unanchored hit or noise is learned). A route whose ordinary requests often carry a class signature's text where its placeholder or a parameter takes it, and get larger responses, still learns too small a usual size. An L2 on that route then gets size evidence more easily. An L3 on a single piece of evidence is at most high.

## Narrowed to spare ordinary text

Three class signatures were narrowed so that the three forms listed below no longer match them:

- a common word followed by a space and a parenthesis, such as "system (";
- a quote, a space and a double dash, as in a search;
- a semicolon followed by "id" and more words.

Ordinary text of other forms still matches, for example:

- one of the function names the signature lists, a space and a parenthesis whose content starts with a quote, `$` or another call (a parenthesis inside a parenthesis alone does not match);
- a value ending in a quote, `--` and at least one more space or `-`;
- a semicolon followed by a short command name.

The cost is misses. A call with a space before its parenthesis is caught only when its argument looks like code (a quote, `$` or another call). After the quote, only `--` must end the value when a space comes first; `#` and `/*` are still caught after a space. `id` after a separator is not caught when arguments or a quote follow it.

Four more were narrowed after a set of requests written to look like attacks was counted. Each still catches the attack forms; each gives up one form, listed with it:

- **xss-script.** `javascript:` followed by a space and nothing but letters, digits and spaces ("JavaScript: The Good Parts") no longer matches. Any other character after it, a line break included, still matches: JS without one calls nothing. The event-handler branch is unchanged: bounding its length or refusing a `<` inside the tag would let padding or a `<` in an attribute value through.
- **ssrf-metadata.** A metadata address must be at the start of the value or after a separator (`//`, `\`, `/`, `:`, `@`, `=`, a quote, or the `.` or `-` of a nip.io-style name). An address after a space in prose no longer matches.
- **sqli-time-delay.** `sleep`, `pg_sleep` and `benchmark` after `.`, `$`, `::` or `->` (a method, such as `time.sleep(1)`) no longer match. `pg_catalog.pg_sleep` (quoted, or with comments around the dot), `dbms_lock.sleep` and `dbms_session.sleep` are caught by name.
- **sqli-tautology.** After a quote it is as before. After a parenthesis the left side must be a number, `true`, `false`, `null` or a quoted string (`1) or 2=2`); a column compared with itself after a parenthesis (`) or a=a`) is caught only when more SQL follows: a comment, a `)`, a null byte, `and`/`or`, `limit`, `order`, `group`, `having`, `union`, `into` or `procedure`. At the end of the value, or before other text, it is missed.

## Ordinary text that still matches

These forms were left as they are: narrowing them would let an attacker drop the alert by adding a space or pointing elsewhere, and a miss costs more than an extra L2.

- **Path text with a space.** A relative link (`../../images/a.png`) in an editor's body, or an article that names `/etc/passwd` or `/etc/hosts`, matches the path traversal and sensitive-file signatures.
- **`file://` links.** A bookmark or a document field holding `file:///C:/...` matches the scheme signature.
- **`ldap://` settings.** An admin form's LDAP server field matches the scheme signature: a setting and an attack look the same.
- **`union select` in prose.** A search for "trade union select committee" matches the UNION SELECT signature: a column or sort parameter injected with `id union select password`, or `null union select …`, is written the same way.
- **A search for `<script>`.** A search box or a forum post holding an HTML tag matches the XSS signature: it is written exactly as a probe is.

## CVE-2024-4577: a byte that is not UTF-8

The CVE-2024-4577 signature (since v0.5.6) looks for a soft hyphen at the start of a query string. Requests are matched decoded, and a decoded byte that is not UTF-8 reads as U+FFFD whatever byte it was. So a query of one word with no `=` that starts with such a byte and a letter, a Latin-1 or a Big5 or Shift-JIS word sent unencoded as UTF-8, matches it too, as `%AD` does. It alerts only on a host whose surface has CVE-2024-4577 (PHP-CGI on Windows), at L2. Telling `%AD` from the other bytes would take matching the query as it was sent, which the signatures cannot do yet.

## CVE-2026-142748: what the IIS log keeps

The CVE-2026-142748 signatures (since v0.6.0) read the URL as IIS's W3C log writes it, measured on GitHub's Windows Server 2022 and 2025 runners. The cookieless token the attack starts with (`/(X(...))/`) is not in the logged stem, so it is not matched. A segment of three or more dots (`/.../`; four or five are read as `..` too) with U+2028 or U+2029 matches; two such segments with `\..\` in the query or `?\` in the stem match too. IIS logs backslashes in the path as slashes (`\...\` is logged `/.../`), so a path written with backslashes is matched the same. A form with no such segment is not matched. U+2028 sent without encoding is logged garbled (its UTF-8 bytes read as another code page) and is not matched. A request HTTP.sys drops before IIS (on the runners, the longest form) is written only to HTTP.sys's error log, which is not read. They alert only on a host whose surface has CVE-2026-142748, at L2: one the Windows role check found running IIS with ASP.NET (3.5 or 4.x) and missing the fix. Where that check could not read the .NET version, the IIS components or the installed updates (Windows Server 2012 and 2012 R2 too), the host is not in the surface and hits stay noise.

## Measured detection

The numbers come from the evaluation tool (`tools/detecteval`, PR #94) with the signatures and matching of integ adff9e6 (#87, #90 and #91 merged); they are the ones in `tools/detecteval/baseline.json` next to this document. They include parameter names, path segments, anchored routes and the three narrowed signatures. CI's detect-eval measures them again on every change and fails when any differs from the baseline; v0.4.1 (integ 37dc016) gives the same numbers.

What they mean:

- **"Detected"**: a signature of the same class matched the request line a template converts to. It is not an alert, and not an L2 on a host.
- **"False alert"**: an ordinary request matched any signature other than a scanner's.
- **The samples are synthetic**: requests converted from nuclei templates, and requests generated with a fixed seed. They are not real traffic.

The results:

- **All templates: 40.5% detected (1549 of 3822).**
  - Source: nuclei-templates v10.5.2 (commit 5442582a), the 11835 templates under `http/`.
  - Templates the tool could not convert (1143), unclassified ones (6618) and `rce-unspecified` ones (252) are not counted.
- **Ordinary traffic: no false alerts in 1216 requests.**
  - The requests are 8 for each of 152 routes of 8 applications (WordPress, Django, Flask, Laravel, Express, Immich, Nest, Next). Where a route's fillers run out, tracking parameters make the request differ.
  - Of the 1216 requests, 363 differ in more than tracking parameters (campaign tags, click ids, language, cache buster); with that many, the false-alert rate can only be said to be below about 0.8% (95% upper bound), and they come from only 152 routes. The tool counts both (`normal_distinct`, `normal_routes` in `baseline.json`).
- **Templates for a vulnerability the host really has: 3 of 10 alerted.** Each row is what `-explain-host` reports.

| CVE | Alert | Why |
|---|---|---|
| CVE-2017-9841 | L1 | Has its own signature. The payload is in the request body, which access logs do not record, so it reaches L1 only. |
| CVE-2021-3129 | L1 | Has its own signature. The payload is in the body, so L1 only. |
| CVE-2024-21641 | L2 | Has its own signature. |
| CVE-2021-21315 | none | No signature of its own. A class signature matched the path, but class signatures are never tied to a package's CVE, whatever their class, so it is noise. |
| CVE-2021-23337 | none | No signature of its own. The payload is in the body. |
| CVE-2022-29078 | none | No signature of its own, and no class signature matched. |
| CVE-2023-0297 | none | No signature of its own. The payload is in the body. |
| CVE-2023-3452 | none | No signature of its own. A class signature of the same class matched the path, but a package CVE needs a signature of its own, so it is noise. |
| CVE-2024-3136 | none | No signature of its own. The payload is in the body. A class signature matched the path and is noise as well. |
| CVE-2025-69971 | none | No signature of its own. The flaw is a hard-coded secret, so the request line carries no payload. |

No template that names none of these CVEs alerts on the host: Shibboleth SP's logout no longer maps to Flarum's CVE-2024-21641.

Raising "class matches and the host has the package vulnerability" to L1 is deferred to v0.4.1.
