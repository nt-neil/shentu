# engine: a call's value is what the call returns
Kind: precision

## Root cause
- In `postfix`'s call branch, `key := ""` (the callee's summary key) shadowed
  the outer `key` of the value path. The bug came in with be77d707 (v0.2.5,
  "fix the review of #21"). After a call, `apply()` re-read the state entry of
  the **callee's name** in place of the call's value.
- So a name the state holds a value for stood for the result of calling it: a
  function expression or an arrow assigned with `const`, or a name a `require()`
  destructuring binds. A source the callee returns was lost
  (`const get = (r) => r.query.x; res.send(get(req))`).
- Found in the review of the cross-file annotation (S-SD-1): the file on its own
  reported nothing for a call of a helper bound by a destructured `require`.

## Design
- The inner variable is renamed (`ck`). A call's value is now what the call
  returns, in every language; PHP's `$obj->m()` (the member branch) takes the
  same path.
- Findings come back that base hid by accident. Known issues (v0.5.9, in the
  CHANGELOG):
  - a sanitizer kept in a variable (`const clean = escapeHtml;
    res.send(clean(req.query.x))`) no longer cleans: on base the name `clean`
    happened to hold the sanitized value; and a name given a clean function
    after holding a source is read as both;
  - a function imported from another file, a destructured `require` too, gives
    its call the taint of its arguments; its body is not read, so a helper that
    checks or rewrites the input is still reported, with no `checked_by`. A
    destructured `require` call now goes the way `h.pick(x)` already went (on
    base too).
- Commander's decision: fix either false-positive shape only if cvebench or E7
  shows it as a real false positive; otherwise a known issue. Narrowing the
  imported-function case (a callee's source across files) is a v0.6 engine item.
- Not changed: the engine's existing rule that input coming back only through a
  call the analysis does not know does not cross into another function's sink
  (`interproc.go`). With the call's value read correctly, that rule now applies
  where base passed it by accident (Measured on, the WordPress plugin).

## Probes
- `TestCallPathKeepsTheCallValue` (20 rows, product path `auditPath` over a
  `Project`):
  - fixed, reported now and not on base: an arrow with braces or with an
    expression body, an async arrow, an arrow with a default parameter, a
    function expression, an arrow through a variable, a destructured `require`,
    a renamed destructured `require`;
  - unchanged: a function declaration, `array_map('trim'|'basename', ...)`, a
    PHP method of an object holding input (`$req->get('x')`), a method of the
    request object;
  - not reported: an arrow that returns no input, a sanitizer called by its
    name.
- Reverse check on base: the 8 fixed rows fail, plus 2 known-limit rows.
- `TestCallPathInputPassedOnCrossesFunctions`: a method writing its parameter
  into `prepare()`, called with the request's input directly or through a
  helper of another file that returns it unchanged: reported on base and here.
- Reverse probes for the lost lines (the same on base): another caller with
  `$_GET` and the `call_user_func` forms are reported; `$f = 'name'; $f($x)`,
  `add_filter`/`add_action` callbacks, a caller in another file passing `$_GET`
  and an incomplete project are not reported on base either (v0.6 engine items).

## Process
- Rule-engine lane: the cause (traced on the real releases), the change, the
  rows, the VM measurement (step 4 of the v0.5.9 chain) and the line-by-line
  triage of every added and lost line.
- Reviewer: one round.
- Commander: the known-issue decision, accepting the lost lines as a false
  positive removed, and accepting the fixed-release finding of CVE-2026-25951.

## Review
- Round 1 (0f98543d): B0 N0 S1. No true positive lost; the added false
  positives are all the known limit of a sanitizer kept in a variable.
  S-323-1: common sanitizer aliases (`const X = require('<pkg>')`, a PHP string
  callable) become false positives; left as a todo, since more findings is the
  safe direction. Merged as #323 (head ad7a72ca).

## Measured on
- CVE-2025-69971 (npm @frangoteam/fuxa 1.2.11 → 1.3.0, a case of another class):
  24 lines added, 12 per release (`js-path-traversal-exists-probe`, `-fs-ops`,
  `-send-file`), all a validation helper in another file whose result is still
  read as tainted (the known issue). No verdict changed.
- CVE-2026-110284 (lifterlms 10.3.1 → 10.3.2): 2 lines lost,
  `php-sqli-prepare-query-text`, one per release: a false positive removed
  (commander, 11-29). The project reduces to two files: the controller and the
  file defining the plugin's post lookup helper. The input base carried into
  `prepare()` was a list of ids the helper's object reads from the database; the
  helper takes the request's id and calls `get_post()`, which the analysis does
  not know, so the `interproc.go` rule above applies. No neutral fixture
  reproduces it yet, so the CHANGELOG does not claim it.
- cves-ts, CVE-2022-35204 (vite v2.9.12 → v2.9.13): 2 lines added, one per
  release, a real unchecked `resolve(`.${url}`)` of the request's URL (a gain).
- cves-ts, CVE-2026-3089 (actualbudget/actual v26.2.1 → v26.3.0): 4 lines added,
  2 per release, a borderline value read back from a stored record.
- CVE-2026-25951 (FUXA v1.2.10 → v1.2.11, added to the bench after step 4): in the
  last integration check, the fixed release goes from not reported to reported
  (14 lines, `js-path-traversal-exists-probe`, `-fs-ops`, `-send-file`); caught
  is unchanged and the case becomes a fixed FP (cves 3 → 4). None of its findings
  at the fix carries `checked_by`. Cause: the known issue of a function imported
  from another file. Accepted by the commander for v0.5.9; a callee's source
  across files is the first v0.6 engine item.

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| step 4, base | CVE-2025-69971 | @frangoteam/fuxa | - / - | 3 / 3 |
| step 4, head | CVE-2025-69971 | @frangoteam/fuxa | - / - | 15 / 15 |
| step 4, base | CVE-2026-110284 | lifterlms | - / - | 5 / 3 |
| step 4, head | CVE-2026-110284 | lifterlms | - / - | 4 / 2 |
| step 4, base | CVE-2022-35204 | vitejs/vite | - / - | 2 / 2 |
| step 4, head | CVE-2022-35204 | vitejs/vite | - / - | 3 / 3 |
| step 4, base | CVE-2026-3089 | actualbudget/actual | - / - | 8 / 8 |
| step 4, head | CVE-2026-3089 | actualbudget/actual | - / - | 10 / 10 |
| last check, integ 1b0024ff | CVE-2026-25951 | frangoteam/FUXA | caught / - | 18 / 6 |
| last check, with the chain | CVE-2026-25951 | frangoteam/FUXA | caught / still reports | 18 / 20 |

## Holdout check
- Step 4 ran the hold-out set on base and head: 22 cases, caught 3 → 3, the same
  269 finding lines (159 distinct) on both sides.

## Measurement
- Step 4 of the v0.5.9 chain, in a throwaway Linux VM: base integ 457cc3d6 with
  #325, #318 and #321 merged, head that with this PR merged; mini load 1.97 at
  the start, 3.58 at the peak; 11 segments, all valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 2 / 24 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 6 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- cves 3332 → 3354 lines; cves-ts 155 → 161; E7 125 on both sides, both runs.
- Last integration check, cves only, in the same VM setup: integ 1b0024ff vs
  that integ with the seven v0.5.9 engine PRs merged; mini load 2.23 at the
  start, 3.81 at the peak; 3 segments, all valid. The diff is the chain's
  cumulative diff line for line (80 lines added, 2 lost) plus CVE-2026-25951's
  14 lines; no other line changed. Fixed FP 3 → 4 (independent 1 → 2).
