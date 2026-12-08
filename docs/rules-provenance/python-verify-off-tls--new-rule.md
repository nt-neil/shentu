# python-verify-off-tls: new rule, TLS certificate verification turned off in the code
Kind: cve

## Case
- CVE-2026-32794 (`bench/cves/CVE-2026-32794.toml`): pypi apache-airflow-providers-databricks 7.11.0 → 7.12.0, verify-off.
- CVE-2026-44305 (`bench/cves/CVE-2026-44305.toml`): pypi lemur 1.8.2 → 1.9.0, verify-off.
- CVE-2026-61668 (`bench/cves/CVE-2026-61668.toml`): pypi DIRAC 8.0.78 → 8.0.79, verify-off, a known gap (below).
- All three are cited in the new rule's `refs`, so they count as "rule source".
- Missed because `verify-off` held only signature checks (CWE-347): no rule read a TLS
  connection whose certificate check is off.

## Root cause
- airflow-providers-databricks: the Kubernetes token exchange in
  `src/airflow/providers/databricks/hooks/databricks_base.py` posts the service account token
  with the check off, once with requests (`:673`, the option at `:680`) and once with aiohttp
  (`:736`, the option at `:743`):
  ```
  resp = requests.post(token_request_url, ..., verify=False, ...)
  async with self._session.post(token_request_url, ..., ssl=False, ...) as resp:
  ```
  The fix (PR 63704, released in 7.12.0) verifies against the in-cluster CA file
  (`verify=K8S_CA_CERT_PATH`, `ssl=ssl.create_default_context(cafile=...)`).
- lemur: `lemur/auth/ldap.py:173`, with LDAP over TLS on, sets the global option
  `ldap.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_NEVER)`, so the login bind
  accepts any server certificate. The fix (commit 898717d4) takes the level from
  configuration, `OPT_X_TLS_DEMAND` by default, on the connection.
- DIRAC: `src/DIRAC/WorkloadManagementSystem/Utilities/PilotWrapper.py:247` downloads the
  second stage pilot through `ssl._create_unverified_context()` and runs it. The fix (commit
  68029dfb) uses `ssl.create_default_context()` with the grid CA folder.

## Design
- A new rule in the `verify-off` class, which now takes CWE-295 as well as CWE-347; no source
  (`sources = []`): the sink is the call that turns the check off, reported only when the
  switch is written out in it.
  - `ssl._create_unverified_context(`, any call.
  - Request calls (`.get(`, `.post(`, `.put(`, `.patch(`, `.delete(`, `.head(`, `.options(`,
    `.request(`, `.stream(`, `.ws_connect(`) with `verify=False` among their arguments, on any
    receiver: the keyword is specific enough, and the tier is info.
  - The same calls with `ssl=False` or `verify_ssl=False` (aiohttp's spelling) only on a receiver
    aiohttp made (`aiohttp.request`, `cs = aiohttp.ClientSession()`) or one named `session`,
    `_session` and the like (`self._session.post` in airflow): on another client (`redis.Redis()`,
    a key-value store) `ssl=False` may mean no TLS at all.
  - httpx's `.Client(` and `.AsyncClient(` with `verify=False` only: `ssl=False` on another
    library's client often means no TLS at all, not a check turned off.
  - aiohttp's `TCPConnector(` and `.TCPConnector(` with `ssl=False` or `verify_ssl=False`, on its
    own or inside `ClientSession(connector=...)`.
  - urllib3's `.PoolManager(` and `PoolManager(` with `cert_reqs='CERT_NONE'` (either quote) or
    `cert_reqs=ssl.CERT_NONE`.
  - `.set_option(` with `OPT_X_TLS_NEVER` or `OPT_X_TLS_ALLOW` (python-ldap).
- Not reported: a switch read from configuration (`verify=settings.VERIFY_TLS`), a CA bundle
  (`verify="/path/ca.pem"`), a default context, `OPT_X_TLS_DEMAND`.
- Not read, all in the CHANGELOG's known issues: a check turned off by an assignment
  (`session.verify = False`, `ctx.verify_mode = ssl.CERT_NONE`,
  `ssl._create_default_https_context = ssl._create_unverified_context`): a rule with no source has no
  assignment sink (asked of the engine with R2's option and assignment sinks); a call through a
  from-import or an import alias (`from requests import get`, `import ssl as s`); a switch kept in a
  variable (`opts = {"verify": False}`, `requests.get(u, **opts)`); code kept in a string, as
  DIRAC's.
- Not read either (CHANGELOG known issues): `ssl=False` on a session bound by `with` or
  `async with`, or passed in or returned by a function under another name (`s`, `get_session()`);
  httpx given a context whose check is off (`verify=ctx`); urllib3's `HTTPSConnectionPool`.
- Known false positive: `when` reads every argument, nested ones too, so
  `requests.post(u, json=dict(verify=False))` is reported. A `when` that reads only the call's own
  keywords is asked of the engine.
- Tier `info`: a check turned off in a test or a one-off script is common, so the rule says
  where it is and leaves the call to the reader.
- The class label on the site now reads "Signature or certificate check turned off".
- The cves set may hold up to 150 cases (it was 120; bench/README.md says why); with these three and
  the cases added since, it holds 131.

## Probes
The rule's samples, on base a48ff35c and on this change:

| fixture | base a48ff35c | this change | expected |
|---|---|---|---|
| `ssl._create_unverified_context()` passed to `urlopen` | no rule | reported | reported |
| `requests.post(..., verify=False)` | no rule | reported | reported |
| aiohttp `session.post(..., ssl=False)` | no rule | reported | reported |
| `httpx.Client(..., verify=False)` | no rule | reported | reported |
| `ldap.set_option(OPT_X_TLS_REQUIRE_CERT, OPT_X_TLS_NEVER)` | no rule | reported | reported |
| `requests.post(..., verify="/etc/ssl/private-ca.pem")` | no rule | not reported | not reported |
| `requests.get(..., verify=settings.VERIFY_TLS)` | no rule | not reported | not reported |
| `ssl.create_default_context(cafile=...)` | no rule | not reported | not reported |
| LDAP with `OPT_X_TLS_DEMAND` and a CA file | no rule | not reported | not reported |
| `options.get("verify", False)` (a dict) | no rule | not reported | not reported |
| `aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))` | no rule | reported | reported |
| `urllib3.PoolManager(cert_reqs="CERT_NONE")` | no rule | reported | reported |
| `kvstore.Client(host, port, ssl=False)` | no rule | not reported | not reported |
| `urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs=...)` | no rule | not reported | not reported |
| `async with aiohttp.ClientSession() as s` then `s.get(url, ssl=False)` | no rule | not reported | reported (known issue) |
| `client = redis.Redis(...)` then `client.get(key, ssl=False)` | no rule | not reported | not reported |

## Process
- Rule lane: the case search (GitHub advisories with CWE-295, fix diffs only), the root
  causes, the rule, the single-case runs.
- Commander: the batch (R1 to R6) and its order; only switches written out, tier `info`; E7
  findings sampled by hand, those in test files and scripts counted apart.

## Review
- Round 1 (第二期審查, a58a0d71): B0 N2 S4. Fixed: `.TCPConnector(` and urllib3's `PoolManager`
  added; the uncovered forms listed as known issues; request calls only on an HTTP library's
  receiver and httpx clients with `verify=False` only (a plain `kv.Client(..., ssl=False)` and a
  dict's `.get(..., verify=False)` no longer reported); lemur's fixed lines match the vulnerable
  ones; the cves bounds are one constant. Left to the engine: `when` on the call's own keywords.
- Round 2 (b7056b5d): B0 N1 S3. Fixed: `verify=False` counts on any receiver again (r1 had limited
  it, which lost `with requests.Session() as s`); `ssl=False` stays limited to aiohttp's receivers,
  now without `client` names (a `redis.Redis()` client was reported); the forms still missed are
  known issues. Left to the engine: receiver_from following `with` and `async with` bindings.

## Measurement
The VM run below is of the rule as first written (4fa5f5b2); the review changed its sinks and
`when`. On the work Mac, the rule after review 2 gives the same verdicts and finding counts in the
five cases it touches (CVE-2026-32794, CVE-2026-44305, CVE-2026-61668, CVE-2025-15598,
CVE-2026-46745). The cves and holdout groups and the hand-read reports are run again on the bench
VM with the final head before merging.

CVE bench, three groups, and E7, base a48ff35c against this change 4fa5f5b2, on the bench VM
(Mac mini's 1-minute load at most 5.0 in every segment, the VM's at most 2.9; no segment voided).

| group | cases (base / this change) | caught (base / this change) | fixed FP |
|---|---|---|---|
| cves | 115 / 117 (one more, DIRAC, as a known gap) | 29 / 31 | 5 / 5 |
| cves-ts | 18 / 18 | 1 / 1 | 1 / 1 |
| holdout | 53 / 53 | 5 / 5 | 0 / 0 |

- The two cases caught are this rule's own: CVE-2026-32794 (`databricks_base.py:673` and
  `:736`) and CVE-2026-44305 (`ldap.py:173`), neither reported in its fixed release. DIRAC's
  pilot wrapper is a known gap.
- No other case changed its verdict. Findings changed in two cases only, by this rule:
  CVE-2025-15598 (SQLBot, 22 / 23 → 24 / 24) and CVE-2026-46745 (airflow FAB, 2 / 0 → 3 / 1).
- E7: the same 131 findings on both sides, both runs. (The first version of this record said the
  corpus is PHP; it is not: E7 also scans django, flask and express. None of their Python files holds
  `verify=False`, `CERT_NONE` or `_create_unverified_context`, grep 0 lines, so the rule has nothing
  to report there.)
- Every report of this rule outside the cases it was designed from, read by hand. First run
  (7 reports, 4 places), in the table below; the final VM run on integ (8473b77e → 0072d960),
  with the cases added since, has 19 reports in 11 places: these 4, minus DIRAC's script (now
  counted with its own case), plus GeoNode 5.0.1 / 5.0.2 (`geofence.py` 4 calls, `wms.py`,
  `pavement.py`, `tests/pavement.py`, all `verify=False` written in the call) and potato 2.14.0 /
  2.14.1 in holdout (`deploy/remote.py:204`, `verify=False`). One of the 11 is in a test file
  (`tests/pavement.py`): a check turned off in a test is reported too, as written, which is what
  tier `info` is for (see the reason above).

| release | place | what it is | verdict |
|---|---|---|---|
| SQLBot v1.4.0 | `backend/apps/db/es_engine.py:113` | `requests.post(..., verify=False)` to an Elasticsearch data source | check off, as written |
| SQLBot v1.4.0, v1.5.0 | `backend/common/utils/http_utils.py:15` | `requests.get(url, ..., verify=False)`, a reachability check | check off, as written |
| airflow FAB 3.6.3, 3.6.4 | `security_manager/override.py:1898`, `:1947` | `OPT_X_TLS_ALLOW` when the deployment sets `AUTH_LDAP_ALLOW_SELF_SIGNED` | check off, behind a setting |
| DIRAC 8.0.78, 8.0.79 | `TransformationSystem/scripts/dirac_production_runjoblocal.py:60` | `ssl._create_unverified_context()` in a command-line script | check off, in a script |
