# js-verify-off-alg-from-token: new rule, jwt.verify told the algorithm by the token it checks
Kind: cve

## Case
- CVE-2026-27804 (`bench/cves/CVE-2026-27804.toml`): npm parse-server 8.6.2 → 8.6.3, verify-off.
- Cited in the new rule's `refs`, so it counts as "rule source".
- Was a known gap: there was no verify-off rule for JavaScript.

## Root cause
- `lib/Adapters/Auth/google.js`: the header of the token is decoded without a check,
  through a helper in `lib/Adapters/Auth/utils.js`
  (`jwt.decode(token, { complete: true })`), and its `alg` becomes the list of
  algorithms the token is then verified with (`:107`):
  ```
  jwt.verify(token, signingKey, { algorithms: algorithm, audience: clientId })
  ```
  A token naming `none`, with a `kid` the key set does not have, passes without a
  signature, and its `sub` signs in as any account. `apple.js:92` and `facebook.js:140`
  are the same.
- The fix lists the algorithms itself, `algorithms: ['RS256']`, in all three adapters.

## Design
- A new rule: source `jwt.decode(` (jsonwebtoken's decode never checks the signature);
  sink `jwt.verify(`, its third argument's `algorithms` key only (`[[args]]` with `key`).
- The rest of the decoded token is not reported: reading the `kid` from it to choose the key
  is how key sets are used.
- Not chosen: every `jwt.decode(` as a sink. It is the usual way to read a header, and the
  flow into `algorithms` is what the case shows.
- The engine already follows the header out of the helper in another file
  (`require('./utils')`, a namespace require), so no engine change.
- Tier `info` for now: the tier is set from the E7 measurement.
- Known limit: a helper written as an arrow function in the same file is not followed (an
  engine gap, reported to the engine lane); a `function` helper and a helper in another
  file are.

## Probes
Neutral fixtures, product path, run on integ 37f1b639 with the rule as a probe,
then the rule's samples in the rules test:

| fixture | base 2bc8a727 | this change | expected |
|---|---|---|---|
| helper in another file (arrow, shorthand export), destructured and renamed | no rule | reported | reported |
| the same without destructuring, without renaming | no rule | reported | reported |
| same file, a `function` helper | no rule | reported | reported |
| inline `{ header }` and `[header.alg]` | no rule | reported | reported |
| same file, an arrow helper | no rule | not reported | reported (the known limit) |
| algorithms fixed to `['RS256']`, the header only gives the `kid` | no rule | not reported | not reported |
| `aud` read from the decode, algorithms fixed | no rule | not reported | not reported |

## Process
- Rule lane: the root cause, the probe that showed the engine already follows the helper, the
  rule.
- Engine lane: read the cross-file summary and confirmed the probe on the real files.
- Commander: the case becomes a normal one (the known gap dropped), the tier from E7.

## Review
- Not reviewed yet.

## Measurement
Single case, CVE bench, work Mac through the test queue (1-minute load 3.4 to 5.4); E7 on the
bench VM is queued after the engine lane's run, and the tier waits for it.

| build | caught vulnerable | fixed release | findings vulnerable / fixed |
|---|---|---|---|
| integ 2bc8a727 (the case a known gap) | - | - | - |
| this change | caught (google.js:107, apple.js:92, facebook.js:140) | not reported | 5 / 2 |
