# python-verify-off-jwt-unverified: new rule, a JWT decoded with its signature check turned off
Kind: cve

## Case
- CVE-2026-44720 (`bench/cves/CVE-2026-44720.toml`): github th30d4y/OpenLearnX v2.0.3-security-fix → v2.0.4, verify-off.
- CVE-2026-87004 (`bench/cves/CVE-2026-87004.toml`): github Quenary/tugtainer v1.31.2 → v1.31.3, verify-off.
- CVE-2025-15598 (`bench/cves/CVE-2025-15598.toml`): github dataease/SQLBot v1.4.0 → v1.5.0, verify-off.
- All three are cited in the new rule's `refs`, so they count as "rule source".
- Missed because there was no verify-off class: no rule read a decode whose signature check is off.

## Root cause
- OpenLearnX: `backend/routes/dashboard.py:29`, `backend/main.py:443` and
  `backend/activity_logger.py:9` decode the bearer token and take the user from its claims:
  ```
  decoded = jwt.decode(token, options={"verify_signature": False}, algorithms=["HS256"])
  ```
  `main.py` imports PyJWT as `pyjwt`. The fix (commit 05f081b2) passes the secret and
  refuses a token it cannot verify.
- tugtainer: the single sign-on callback,
  `backend/modules/auth/providers/auth_oidc_provider.py:301`, takes the user from
  `jwt.get_unverified_claims(token["id_token"])` (python-jose). The fix verifies the
  identity token against the provider's keys.
- SQLBot: the embedded page check, `backend/apps/system/middleware/auth.py:140`, decodes
  with `"verify_signature": False` and looks up the account it names. The fix adds a
  verified decode further down (`:209`) and keeps the first one.

## Design
- A new class, `verify-off` (CWE-347), and a rule with no source (`sources = []`): the sink is
  the decode itself, reported when its signature check is off.
  - `jwt.decode(` with `when` on the options: `"verify_signature": False`
    (either quote) or PyJWT 1's `verify=False`.
  - `jwt.get_unverified_claims(` (python-jose), its first argument.
- Not reported: a decode with the key, `jwt.get_unverified_header(` (it only picks the key),
  and other checks turned off with the signature still verified (`"verify_aud": False`).
- Not chosen: any `jwt.decode(` whose key argument is missing. A key passed by keyword or
  through a variable would be misread, and the cases all spell the option out.
- Tier `info` for now: the tier is set from the E7 measurement.
- Not chosen: `pyjwt.decode(` as a sink. It was added once to catch OpenLearnX's `main.py`,
  which imports PyJWT as `pyjwt`, and taken out: a pattern for one project's alias is tuning to
  the case, and another alias would still be missed. The engine does not resolve an import
  alias to its module for a sink (see Probes), so the decode is missed, a gap for later
  ("Python import aliases for sinks").
- Known limits:
  - over-report: an unverified decode that only reads the issuer to choose the key, with the
    token verified right after in the same function (multi-tenant single sign-on, and SQLBot's
    fixed release at `:195`), is reported. It is kept as a sample that is reported, and E7 counts
    this shape apart: if it gives more false positives than true ones, the rule goes to tier
    `reference`. An engine condition ("verified later") waits for that measurement.
  - not read yet, until a case needs them: `options=dict(verify_signature=False)` and PyJWT 1's
    positional `jwt.decode(token, None, False)`. Options held in a variable and
    `from jwt import decode` belong with the import alias gap below (an engine item).
  - a module imported under another name (`import jwt as pyjwt`, `from jwt import decode as
    jwt_decode`) is not read: OpenLearnX is caught at 2 of its 3 decodes.
  - options built in a variable first and passed as `options=opts` are not read
    (`when` sees the call's text).
  - SQLBot is not caught: the rule reports the unverified decode (`:140`, and `:195` in the
    fixed release), but the fix changes lines 30 further on, beyond the bench's 10 lines.
    The fixed release still has that decode, so the case stays as it is: a miss with the
    sink line recorded in `[[sinks]]`.

## Probes
The rule's samples, and three neutral fixtures for the import alias run through the CVE bench
probe (product path) on this change:

| fixture | this change | expected |
|---|---|---|
| `import jwt`, `jwt.decode(token, options={"verify_signature": False}, ...)` | reported | reported |
| `import jwt as pyjwt`, `pyjwt.decode(...)` the same | not reported | reported (the gap) |
| `from jwt import decode as jwt_decode`, `jwt_decode(...)` the same | not reported | reported (the gap) |

The samples:

| fixture | base 2bc8a727 | this change | expected |
|---|---|---|---|
| PyJWT 2 `options={"verify_signature": False}` | no rule | reported | reported |
| PyJWT 1 `verify=False` | no rule | reported | reported |
| python-jose `get_unverified_claims` of an id_token | no rule | reported | reported |
| decoded with the key and a fixed algorithm | no rule | not reported | not reported |
| the unverified header only picks the key | no rule | not reported | not reported |
| `"verify_aud": False`, the signature still verified | no rule | not reported | not reported |
| the issuer read unverified to choose the key, then verified | no rule | reported | not reported (the known over-report) |

## Process
- Rule lane: the case search (advisories and fix diffs only), the root causes, the rule,
  the probe showing the engine does not resolve the `pyjwt` alias.
- Commander: the class and CWE, shape 1 first, the tier from E7; no sink for one project's
  alias: OpenLearnX is recorded at 2 of 3 and the alias kept as a gap.

## Review
- Not reviewed yet.

## Measurement
Single cases, CVE bench, work Mac through the test queue (1-minute load 3.4 to 5.4); E7 on
the bench VM is queued after the engine lane's run, and the tier waits for it.

| case | caught vulnerable | fixed release | findings vulnerable / fixed | this rule's reports |
|---|---|---|---|---|
| CVE-2026-44720 OpenLearnX | caught | not reported | 71 / 69 | dashboard.py:29, activity_logger.py:9 (not main.py:443, the alias) |
| CVE-2026-87004 tugtainer | caught | not reported | 2 / 1 | auth_oidc_provider.py:302 |
| CVE-2025-15598 SQLBot | - | - | 22 / 23 | auth.py:140; fixed :195 and :81 |
