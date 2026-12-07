# python-verify-off-tls: checks turned off by an assignment, verify=False at the top only
Kind: design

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
  receiver, a tuple assignment, a name assigned more than once, an annotated assignment and an
  assignment expression are missed or wrongly counted (the engine's wording, #370).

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

## Measurement
A/B in a throwaway Linux VM on the Mac mini (`tools/vmbench.sh`), base 20c74a38, head ef27f593
(this change before the integ merge), 12-07; every segment valid (the mini's load below 3.8). The
head adds no case.

| set | base caught | head caught |
|---|---|---|
| cves (117) | 31 | 31 |
| holdout (53) | 5 | 5 |
| cves-ts (18) | 1 | 1 |

- Nothing the base reports is lost, in any set: counting `verify=False` only at the call's top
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
