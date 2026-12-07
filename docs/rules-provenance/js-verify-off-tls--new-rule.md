# js-verify-off-tls: new rule, TLS certificate verification turned off in the code
Kind: cve

## Case
- CVE-2026-103921 (`bench/cves/CVE-2026-103921.toml`): npm @graphql-tools/executor-legacy-ws 1.1.34 → 1.1.35, verify-off.
- Cited in the new rule's `refs`, so it counts as "rule source".
- Missed because no JavaScript rule read a TLS connection whose certificate check is off.
- The only qualifying case found: in the other npm advisories with CWE-295, the fixed release
  does not remove a value written in the code. nodemailer's fixed release still writes
  `rejectUnauthorized: false` (the caller may override it), so it would be reported too;
  xmlhttprequest-ssl's issue is a default left undefined, with no `false` written in the code; the
  rest are flaws in how a chain is checked, not a check turned off.

## Root cause
- `cjs/index.js:30` (and `esm/index.js:25`), in the executor that opens the legacy subscriptions
  socket:
  ```
  new WebSocketImpl(subscriptionsEndpoint, 'graphql-ws', { followRedirects: true, headers, rejectUnauthorized: false, skipUTF8Validation: true })
  ```
  The constructor is a parameter (`WebSocketImpl`), so its name is the caller's choice. The fix
  takes the option from the caller, on by default
  (`rejectUnauthorized: options?.rejectUnauthorized ?? true`).

## Design
- A new rule in the `verify-off` class (CWE-295), no source (`sources = []`). Its sinks are not
  calls but code fragments, matched where they are written (engine support documented in
  `rules/README.md`, "Rules without sources"):
  - `rejectUnauthorized: false` in an object literal, wherever the literal is: an argument of
    any call or `new`, a variable, a nested option (`ssl: { rejectUnauthorized: false }` of a
    database driver). The call cannot be named here, as the case shows, and an options object is
    often built in a variable before it is passed.
  - `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'` (or `0`), and the same with
    `process.env['NODE_TLS_REJECT_UNAUTHORIZED']`: the check is off for the whole process.
- Values are matched as written: `'0'` and `"0"` are the same string, `0` is listed apart.
  `=== '0'` (a test of the switch) and `rejectUnauthorized: true` are not reported.
- Not read, all in the CHANGELOG's known issues: a value through a variable
  (`{ rejectUnauthorized: insecure }`) or spread from one (`{ ...tlsOptions }`); the option with
  a quoted key (`{ 'rejectUnauthorized': false }`: the engine matches the bare key only); the request
  library's `strictSSL: false`; a `checkServerIdentity` that accepts any host; the switch set
  outside the code (a command line, a `.env` file).
- Tier `info`: a check turned off in a test, a fixture or a development script is common, so the
  rule says where it is and leaves the call to the reader.
- The cves set: this case takes it to 132 (cap 150), on integ with #367 merged.

## Probes
The rule's samples, on base f3a40e16 and on this change:

| fixture | base f3a40e16 | this change | expected |
|---|---|---|---|
| `new WebSocketImpl(..., { headers, rejectUnauthorized: false })` | no rule | reported | reported |
| `new https.Agent({ keepAlive: true, rejectUnauthorized: false })` | no rule | reported | reported |
| `new Pool({ ..., ssl: { rejectUnauthorized: false } })` | no rule | reported | reported |
| `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'` | no rule | reported | reported |
| `process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = "0"` | no rule | reported | reported |
| `rejectUnauthorized: options?.rejectUnauthorized ?? true` | no rule | not reported | not reported |
| `new https.Agent({ rejectUnauthorized: true, ca: ... })` | no rule | not reported | not reported |
| `if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0')` | no rule | not reported | not reported |
| `{ rejectUnauthorized: process.env.NODE_ENV === "production" }` | no rule | not reported | not reported |
| `process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = '0'` (double-quoted key) | no rule | reported | reported |
| `{ 'rejectUnauthorized': false }` (quoted key) | no rule | not reported | reported (known issue) |

## Process
- Rule lane: the case search (GitHub advisories with CWE-295, fix diffs only), the root cause,
  the rule, the single-case runs.
- Rule engine: fragment sinks for rules without sources, measured on integ f3a40e16 and written
  into the README.
- Commander: the batch (R1 to R6) and its order; only switches written out, tier `info`; E7
  findings sampled by hand, those in test files and scripts counted apart.

## Measurement
A/B in a throwaway Linux VM on the Mac mini (`tools/vmbench.sh`), base 057af12d, head b2f7466f
(this rule before the integ merge), 12-07; every segment valid (the mini's load at most 3.78).

| set | base caught | head caught | base at sink line | head at sink line |
|---|---|---|---|---|
| cves (base 117 cases, head 118: the basis case added) | 31 | 32 | 37 | 38 |
| holdout (53) | 5 | 5 | 6 | 6 |
| cves-ts (18) | 1 | 1 | 1 | 1 |

- Nothing the base reports is lost, in any set.
- cves: the head adds 2 findings, both in the basis case's vulnerable release
  (executor-legacy-ws 1.1.34, `cjs/index.js:30` and `esm/index.js:25`); the fixed release 1.1.35 is
  not reported.
- holdout: no difference.
- E7: the four outputs are identical (md5); the express corpus writes no check turned off.
- cves-ts: caught unchanged; the head adds 66 findings, 33 places in 7 packages, each reported in both
  the vulnerable and the fixed release (the places are not the cases' flaws). Read one by one, every
  one is a literal `rejectUnauthorized: false`; none is a value other than `false` read as one.
  - 15 places are in test files (Budibase specs and test utils, angular-cli specs and e2e tests, an
    astro test util). Test files are reported, as `python-verify-off-tls` does (one in GeoNode's
    `tests/pavement.py`); tier `info` leaves the call to the reader.
  - 18 places are product code: an `https.Agent` and a mail transport in Budibase; Flowise's Redis
    with TLS on but unchecked, Elasticsearch, and a data source given a CA with the check still off;
    8 in n8n, most of them in the branch taken when the user ticks "allow unauthorized certificates"
    (Webhook, HTTP Request, EmailSend, Postgres), Rundeck's written out; one in nocodb; nuxt's dev
    server connection to itself.
  - The n8n and Flowise places chosen by the user in a setting are reported as written: the switch is
    in the code, the choice is not visible to the rule.
