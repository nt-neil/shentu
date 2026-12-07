# php-verify-off-tls: new rule, TLS certificate verification turned off in the code
Kind: cve

## Case
- CVE-2026-61832 (`bench/cves/CVE-2026-61832.toml`): github nukeviet/nukeviet 4.5.08 → 4.6.00, verify-off.
- Cited in the new rule's `refs`, so it counts as "rule source".
- Missed because no PHP rule read a TLS connection whose certificate check is off.
- A github case: Packagist holds nukeviet 4.6.00 but not 4.5.08, and 4.4.01 has no cURL path in
  `nv_check_url`, so cvebench now lets a github case be PHP.

## Root cause
- `includes/functions.php`, `nv_check_url()`, which checks a remote URL, turns the check off on
  every path it takes:
  ```
  curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false);                                  // :2209
  $context = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]); // :2237, :2258
  ```
  The fix (commit 099ec8cc, first released in 4.6.00) turns VERIFYPEER on, sets VERIFYHOST to 2
  with the CA bundle from `curl.cainfo`, and sets `verify_peer` and `verify_peer_name` to true.

## Design
- A new rule in the `verify-off` class (CWE-295), the PHP form of `python-verify-off-tls`; no
  source: the sink is the call that turns the check off, reported only when the switch is
  written out in it.
  - `curl_setopt(` and `curl_setopt_array(` with `CURLOPT_SSL_VERIFYPEER` or
    `CURLOPT_SSL_VERIFYHOST` set to `false` or `0`.
  - `stream_context_create(` and `stream_context_set_option(` with `'verify_peer' => false`,
    `'verify_peer_name' => false` or `'allow_self_signed' => true`, in either quote, or
    `stream_context_set_option($ctx, 'ssl', 'verify_peer', false)`, the function's other form.
  - PHP reads `true` and `false` in any case: `FALSE`, `False`, `TRUE` and `True` are written
    out too (round 1 of review, N-402-1; the four-argument form is N-402-2).
- Not reported: a switch read from configuration (`(bool) $config['verify_peer_ssl']`), the
  checks on, other options set to false (`CURLOPT_SSL_VERIFYSTATUS`).
- Known limits: options kept in a variable (`$opts = [...]`, `curl_setopt_array($ch, $opts)`)
  are not read; WordPress's `'sslverify' => false` and Guzzle's `'verify' => false` are not
  in this rule (not in the case); a mixed case other than these three (`fAlSe`) is not read.
- Known false positive: the ssl option is read wherever it is in the array, so
  `stream_context_create(['http' => ['verify_peer' => false]])`, which turns nothing off, is
  reported, as `python-verify-off-tls` reports a nested `verify=False`.
- Tier `info`, as for Python.

## Probes
The rule's samples, on base and on this change:

| fixture | base | this change | expected |
|---|---|---|---|
| `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false)` | no rule | reported | reported |
| `curl_setopt_array($ch, [... CURLOPT_SSL_VERIFYHOST => 0])` | no rule | reported | reported |
| `stream_context_create(['ssl' => ['verify_peer' => false, ...]])` | no rule | reported | reported |
| VERIFYPEER true, VERIFYHOST 2, a CA file | no rule | not reported | not reported |
| `'verify_peer' => (bool) $config[...]` | no rule | not reported | not reported |
| `CURLOPT_FOLLOWLOCATION, false`, `CURLOPT_SSL_VERIFYSTATUS, false` | no rule | not reported | not reported |

## Process
- Rule lane: the case (GitHub advisories with CWE-295, fix diffs only), the root cause, the
  rule, the single-case run.
- Commander: R3 only with a public CVE, switches written out, tier `info`; E7 findings sampled
  by hand, those in test files and scripts counted apart.

## Review
- Round 1 (第二期審查, cc78fd94): B0 N2 S3. Fixed: `FALSE`/`TRUE` in capitals (N-402-1), the
  four-argument `stream_context_set_option` (N-402-2); the `'http'` false positive and the known
  issues written in the CHANGELOG (S-402-1, S-402-3); a stray marker removed (S-402-2).

## Measurement
VM A/B (12-07, base 057af12d, head fcc35ab7, each segment valid):
- cves 31 → 32 caught (the new case, nukeviet), holdout 5 → 5, cves-ts 1 → 1; no report lost.
- Reports of this rule outside its case, read by hand: 101 in 11 packages (each place in both
  releases): froxlor, nukeviet's other files, houzez-property-feed, masterstudy-lms and motors
  (the same bundled Mailchimp library), usc-e-shop (with its bundled tcpdf),
  wp-ultimate-csv-importer, yeswiki, wp-event-aggregator, phpMyFAQ and composer. Every one is
  `CURLOPT_SSL_VERIFYPEER`/`VERIFYHOST` set to `false` or `0`, or `'verify_peer' => false` in a
  `stream_context_create` array, written in the code; none reads the switch from a variable.
- E7: 131 → 134. The three are WordPress's bundled Requests library
  (`wp-includes/Requests/src/Transport/Curl.php:194`, `:195`, `:202`), which turns the check off
  only when its caller passes `verify => false` or `verifyname => false`: the library doing what
  its caller asked, reported as written.
- A check turned off in a test file is reported too, as for `python-verify-off-tls` (tier `info`).
