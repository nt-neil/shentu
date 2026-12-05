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
    `'verify_peer_name' => false` or `'allow_self_signed' => true`, in either quote.
- Not reported: a switch read from configuration (`(bool) $config['verify_peer_ssl']`), the
  checks on, other options set to false (`CURLOPT_SSL_VERIFYSTATUS`).
- Known limits: options kept in a variable (`$opts = [...]`, `curl_setopt_array($ch, $opts)`)
  are not read; WordPress's `'sslverify' => false` and Guzzle's `'verify' => false` are not
  in this rule (not in the case).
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
- Not reviewed yet.

## Measurement
MEASUREMENT
