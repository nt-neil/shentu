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
MEASUREMENT
