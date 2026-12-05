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
- The cves set: this case takes it to 124 (cap 140).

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
MEASUREMENT
