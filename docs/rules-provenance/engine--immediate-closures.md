# engine: a closure called where it is written gets its arguments; one-argument parse_str() as extract()
Kind: precision

## Why
- Two engine gaps found while reading CVE-2025-13035 (a WordPress plugin that
  passes a shortcode's attributes into an immediately called closure, which
  `extract()`s them and includes a captured path):
  - a closure called where it is written, `(function ($atts) use ($path) { ... })($atts)`,
    had its parameter tied to nothing: input passed there was not input inside,
    so neither its sinks nor an `extract()` of the parameter were reported; the
    same body in a helper function was;
  - `parse_str($q)` with no result array (before PHP 8 it sets a variable of the
    scope for each key) was not followed, though `extract()` with no flags was.
- This change is the engine part alone. CVE-2025-13035 is not a bench case yet:
  it comes with its rule entry, its case and its cve record, as
  `engine--function-sink-handle.md` describes for its own rule.

## Root cause
- `pcallSeeds` seeded a closure literal's parameters only when the closure was
  given to a builtin or a summarized callee that calls it, not when the closure
  was the callee itself.
- `extractStmt` read `extract(` only, at the start of a statement, and in its
  exact spelling.

## Design
- `iifeCall` finds `( [static] Func )(`, with any number of parentheses around,
  and `pcallSeeds` seeds the closure through `passCallable`, argument to the
  parameter of its place (review round 1, S-312-1).
  - A `(` that is a call's own (`wrap(function ...)(...)`) is not one;
  - a keyword before it (`return`, `echo`, `print`, `yield`, `throw`, `include`,
    `require`, `and`, `or`) is not a name (round 2, S-312-3).
- `parse_str($q)` and `mb_parse_str($q)` with one argument go to `extractAny`
  with no flags (overwrite and create), and count in `writtenOtherwise` (a
  variable written some way not followed). `arrDynamic` already read them.
- `extractStmt` reads the call past `$r =`, `@` and a leading `\`, and the names
  in any case, as PHP does (S-312-2); `$n = extract($_GET)` is followed too.
- Known limits:
  - a closure returned by another and then called
    (`(function () { return function ($a) { ... }; })()($x)`) is not followed;
  - `case`, `clone` and `from` before a closure are still read as a name (v0.5.9).

## Probes
- `TestExtractFixtures`, the neutral fixtures in `rules/engine/testdata/extfx`
  (product path):
  - a closure called where it is written, its parameter from the shortcode: base
    none, head reported;
  - the helper's `extract()` inside such a closure that captures the path: base
    none, head reported;
  - the same through a helper function, and `extract()` of `$atts`: reported on
    both;
  - `EXTR_SKIP`, `EXTR_PREFIX_ALL`, `EXTR_OVERWRITE`: unchanged, only the last
    reported.
- `TestParseStrScope`: reported for `parse_str` and `mb_parse_str` of input,
  with `@`, `\`, capitals or `$r =`, and for `$n = extract($_GET)`; not reported
  for a result array, a method or static method of that name, a string with no
  input, `EXTR_SKIP`.
- `TestImmediateClosureArgs`: argument to parameter by place, `static`, extra
  parentheses, `return` and `echo` before it: reported; the sink on the other
  parameter, no input passed, input only in a `use` variable, a closure given to
  a call whose result is called, a closure returned and then called: not.
- Reverse checks: with the changes taken out, exactly the reported rows fail;
  on the round-1 head, the S-312-1/2 rows and `wrap(...)(...)` fail; with the
  keywords read as names, the `return` and `echo` rows fail.

## Process
- Rule lane: the two gaps found with CVE-2025-13035, the neutral fixtures, and
  the rule-scope decision that the include rule keeps no `$_SERVER['QUERY_STRING']`
  source (so one fixture's `parse_str` of it stays unreported).
- Engine lane: the change, the tests, the reverse checks.
- Reviewer: three rounds. Commander: the measurement gate.

## Review
- Round 1 (d547c146): B0 N0 S2. S-312-1: `( static Func )` and extra parentheses;
  S-312-2: `@`, `\`, any case, `$r =`.
- Round 2 (5a6e2fa2): both fixed, B0 N0 S1. S-312-3: keywords before the closure
  were read as names. The reviewer agreed that `$n = extract($_GET)` is reported.
- Round 3 (24b764ef): S-312-3 fixed, B0 N0 S0.

## Measured on
- The cases of the include rule, where both changes would show:

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| x26, base 2881815b | CVE-2024-3136 | masterstudy-lms-learning-management-system | caught / - | 11 / 10 |
| x26, head a393995d | CVE-2024-3136 | masterstudy-lms-learning-management-system | caught / - | 11 / 10 |
| x26, base 2881815b | CVE-2023-3452 | canto | caught / - | 20 / 22 |
| x26, head a393995d | CVE-2023-3452 | canto | caught / - | 20 / 22 |
| x26, base 2881815b | CVE-2026-110284 | lifterlms | - / - | 5 / 3 |
| x26, head a393995d | CVE-2026-110284 | lifterlms | - / - | 5 / 3 |

No line of any case changed: no bench case calls a closure where it is written
or uses one-argument `parse_str`.

## Holdout check
- x26 ran the hold-out set on base and head: the same report on both sides (141 lines with the timing cells removed, 269 finding lines).

## Measurement
- x26, bench VM, base integ 2881815b vs head a393995d (rounds 1–3); mini load 3.1
  at the start, 3.91 at the peak; no segment voided.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- E7 CPU went 213 / 212 → 249 / 250 user seconds on this change (+17%), found at
  the release measurement; `engine--file-flags.md` records the fix.
