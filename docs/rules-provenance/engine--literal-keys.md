# engine: the keys of an array the code wrote are not input (litKeys)
Kind: precision

## Root cause
- In PHP, `foreach ($a as $k => $v)` gave `$k` input whenever `$a` held input,
  though for `['db.host' => $_POST['h'], 'db.pass' => $_POST['p']]` only the values
  come from the request: the keys are the code's literals.
- A key header (`"X-Key: {$k}"`) or a query part built from such a `$k` was
  reported. The shape showed in an installer that writes a settings file from a
  literal-keyed array of posted values, still reported in its fixed release.

## Design
- `entry` and `val` carry `litKeys`: the array's every key is a literal on every
  path, kept apart from taint (review round 1, N-311-1):
  - set by an array literal, `[...]`, `[]` or `array(...)`, whose every element
    has a literal key (a number, or a string with no interpolation) or none, with
    input in it or not;
  - kept by a write under a literal key; cleared by any write under a computed
    key, whatever its value;
  - joined with a plain AND in `mergeInto` and `or`: every path, not only the
    tainted ones;
  - carried by `=`, through `expr` when the expression is one term, and by the
    read of the whole variable unless `arrUnsure` flags it.
- It is read in one place: the foreach key binding, when the iterated
  expression is the literal itself or a plain variable `arrUnsure` does not flag
  (a reference, `extract()`, a call that may take it by reference, the global
  scope).
- Known limits:
  - an array passed to a method's parameter and iterated there keeps input keys
    (planned with the per-key array work of v0.5.9);
  - a key written from a variable is computed, even if the variable is a literal.

## Probes
- `TestLitKeysForeach` (product path), 23 rows:
  - not reported: `[...]` and `array(...)` with literal keys, a double-quoted key
    with no variable, literal keys written by literal key since, a list with no
    keys, a copy of a literal (`$b = $u`), one branch an empty literal;
  - reported: the value itself, `$_POST`'s keys, `array_keys($_GET)`;
  - reported, the key stays input: written under a computed key after the
    literal (input value or not), given `$_POST` whole, `extract($_POST)` in the
    function, passed by reference to a function that writes a key, a copy of that
    array, one branch not a literal, one branch an empty literal then written
    under a key from input, a ternary whose other side has a computed key, a
    computed, interpolated or heredoc key, a spread in the literal.
- Reverse checks, each part taken out in turn: the bind case (the not-reported
  rows fail), the plain AND in the merge and in `or`, the clearing on a
  computed-key write, `arrUnsure` in the bind and on the whole-variable read, the
  no-interpolation test of a string key; each makes its rows fail.

## Process
- Rule lane: the miss triage of the installer case and the neutral fixture.
- Engine lane: the design (the mark used only at the foreach key bind), the
  tests, the reverse checks.
- Reviewer: two rounds. Commander: the design choice and the measurement gate.

## Review
- Round 1 (8511bb3d): B0 N1 S0. N-311-1: a merge where the side without input
  wrote a computed key took the tainted side's mark; litKeys must be kept apart
  from taint, cleared by any `[*]` write, joined with a plain AND.
- Round 2 (24502420): N-311-1 fixed, B0 N0 S0.
- Before round 1, two more cases were fixed: an interpolated or heredoc key is
  computed, and a whole-variable copy goes through `arrUnsure`.

## Measured on
- The PHP cases with the most findings, where a change of key handling would
  show:

| measurement | case | package | findings vulnerable / fixed |
|---|---|---|---|
| x25b, base 2881815b | CVE-2023-6120 | usc-e-shop | 87 / 86 |
| x25b, head 5af111d4 | CVE-2023-6120 | usc-e-shop | 87 / 86 |
| x25b, base 2881815b | CVE-2026-104899 | geodirectory | 45 / 45 |
| x25b, head 5af111d4 | CVE-2026-104899 | geodirectory | 45 / 45 |
| x25b, base 2881815b | CVE-2024-4359 | bdthemes-element-pack-lite | 34 / 31 |
| x25b, head 5af111d4 | CVE-2024-4359 | bdthemes-element-pack-lite | 34 / 31 |

No line of any case changed. No shipped rule reports a foreach key the way the
CRLF header rules (not yet in the rule set) do, so no change was expected.

## Holdout check
- x25b ran the hold-out set on base and head: the same report on both sides (141 lines with the timing cells removed, 269 finding lines).

## Measurement
- x25b, bench VM, base integ 2881815b vs head 5af111d4; mini load 2.3 at the
  start, 5.5 at the peak; no segment voided.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |
