# python-verify-off-tls: checks turned off by an assignment, verify=False at the top only
Kind: precision

## Case
- No new case. The known issues of the rule's first version (#367): a check turned off by an
  assignment was not read, and `verify=False` nested in another argument was reported.
- Both became writable in the engine: a rule without sources may name a code fragment that is not
  a call as a sink, and `when_at = "top"` makes `when` look at the call's own arguments only
  (#370).

## Design
- New fragment sinks:
  - `.verify = False`, only on a receiver requests made (`s = requests.Session()`) or one named as
    a session (`session`, `_session`, `http_session`, `sess`): another object's `verify` (a form
    field, a setting) is not reported.
  - `.verify_mode = ssl.CERT_NONE`, on any receiver: the value names the ssl module's constant.
  - `ssl._create_default_https_context = ssl._create_unverified_context`: every default context of
    the process stops checking.
- `when_at = "top"` on the `verify=False` blocks (request calls, httpx clients) and on
  `TCPConnector`: `requests.post(u, json=dict(verify=False))` is no longer reported.
- Not on the aiohttp block: it names `arg = 10` only because rules_test wants an argument on a second
  block of the same sinks, and `when_at` would then look at that argument only. `ssl=False` there is
  still read anywhere in the call (a known issue).
- Known issues added: where a receiver was made is read from the file's assignments, so a subscript
  receiver, a name assigned more than once, an annotated assignment and an assignment expression are
  missed or wrongly counted (the engine's wording, #370). A tuple assignment and a name bound by
  `with` are read since #381 (integ 818b3d58); two samples check the tuple form.

## Review
- Round 1 (7b430d99): B0 N1 S2. `when_at = "top"` had stopped reporting
  `httpx.Client(transport=httpx.HTTPTransport(verify=False))`, a check truly turned off: the
  transports (`.HTTPTransport(`, `.AsyncHTTPTransport(`) are now sinks of the httpx block, with a
  sample; `json=dict(verify=False)` is still not reported (N-410-1). The known issue went back
  next to the receiver one (S-410-1); rules/README's `receiver_from` no longer says the last name of
  a tuple assignment takes the whole right side (S-410-2).

## Probes
The rule's samples, on #367's head 057af12d and on this change:

| fixture | 057af12d | this change | expected |
|---|---|---|---|
| `s = requests.Session()` then `s.verify = False` | not reported | reported | reported |
| `ctx = ssl.create_default_context()` then `ctx.verify_mode = ssl.CERT_NONE` | not reported | reported | reported |
| `ssl._create_default_https_context = ssl._create_unverified_context` | not reported | reported | reported |
| `requests.post(url, json=dict(verify=False, ...))` | reported | not reported | not reported |
| `self.verify = False` in a class that is not a session | not reported | not reported | not reported |
| `ctx.verify_mode = ssl.CERT_REQUIRED` | not reported | not reported | not reported |
| aiohttp `session.post(url, json=body, ssl=False)` | reported | reported | reported |

## Process
- Rule engine: fragment sinks and `when_at` (#370), and the receiver forms it does not follow.
- Commander: the follow-up after #367 and #370 are merged, on integ.

## Measured on
Designed from the first version's known issues (#367), no case; measured on every `bench/cves/` and
`bench/cves-ts/` case in the VM run below. The lines that changed are all in `bench/cves/` (cves-ts
unchanged), each in both the vulnerable and the fixed release:

| case | package | lines added (each release) | lines lost |
|---|---|---|---|
| CVE-2026-61668 | DIRAC | 2: `TornadoBaseClient.py:669` `session.verify = False`, `OpenNebulaEndpoint.py:81` `CERT_NONE` | 0 |
| CVE-2026-44305 | lemur | 1: `common/utils.py:453` `CERT_NONE` | 0 |
| CVE-2025-54140 | pyload-ng | 1: `ClickNLoad.py:191` `CERT_NONE` | 0 |
| CVE-2026-88029 | pymongo | 12, all in `test/` | 0 |
| CVE-2025-67724 | tornado | 4: 3 in `tornado/test/`, `simple_httpclient.py:469` | 0 |

## Holdout check
The hold-out set, base 20c74a38 against head ef27f593 in the same VM run: 5 caught on both sides, no
finding added or lost. On integ a17852c9 (12-08, below): 6 caught on both sides, none lost, 2 added:
potato-annotation's `training/agent.py:97` (`context.verify_mode = ssl.CERT_NONE`), in both releases.

## Measurement
A/B in a throwaway Linux VM on the Mac mini (`tools/vmbench.sh`), base 20c74a38, head ef27f593
(this change before the integ merge), 12-07; every segment valid (the mini's load below 3.8). The
head adds no case.

| set | base caught | head caught |
|---|---|---|
| cves (117) | 31 | 31 |
| cves-ts (18) | 1 | 1 |

- Nothing the base reports is lost, in either set: counting `verify=False` only at the call's top
  removed no finding.
- E7: the four outputs are identical (md5).
- The head adds 40 findings, all `python-verify-off-tls`, 20 places in 5 packages, each reported in
  both the vulnerable and the fixed release (the places are not the cases' flaws). Read one by one,
  every one is an assignment that turns the check off:
  - 15 places are in test files: pymongo's `test/` 12, tornado's `tornado/test/` 3. Test files are
    reported, as for the rest of the rule.
  - 5 places are product code: DIRAC `TornadoBaseClient.py:669` (`session.verify = False`, in the
    branch with no CA), DIRAC `OpenNebulaEndpoint.py:81`, lemur `common/utils.py:453` (its comment
    says the certificate may be self-signed) and pyload-ng `ClickNLoad.py:191`
    (`verify_mode = ssl.CERT_NONE`), and tornado `simple_httpclient.py:469`, which runs only when
    the caller passes `validate_cert=False`: the library turning the check off at its caller's
    request, reported as written.
- Caught is unchanged: the basis cases (DIRAC, databricks, lemur) were caught already; DIRAC's call
  in a string template is still the known gap.

### Re-measured on integ a17852c9 (12-08)
One VM run on the Mac mini measured four sides at once (`tools/vmbench-multi.sh`): integ a17852c9,
#409 38462993, #410 5f22e20f, #411 367e6fb7; 21 segments, all valid (the mini's load at most 3.91).
Each side is compared with integ; no side loses a finding in any set (the hold-out set's numbers are
under Holdout check), and E7's eight outputs (two
runs a side) are identical (134 findings).

| set | integ caught | this change caught |
|---|---|---|
| cves (132) | 33 | 33 |
| cves-ts | 1 | 1 |

- cves: 46 findings added, 23 places in both releases, every one an assignment that turns the check
  off: the 20 of 12-07, and GeoNode (CVE-2026-33050, added to the bench after 12-07) 3:
  `geonode/utils.py:1013` `session.verify = False` and `tests/utils.py:111`, `:129`
  `self._session.verify = False`.
- cves-ts: no difference. An httpx transport (review 1, N-410-1) is written nowhere in the corpora.
