# engine: extract() with EXTR_SKIP keeps a parameter and a use capture
Kind: precision

## Root cause
- PHP's `extract($a, EXTR_SKIP)` does not overwrite a variable that is already
  defined. The engine read every `extract()` with input as making any variable
  input, so with `EXTR_SKIP` a function's own parameter, or a variable a closure
  captures with `use (...)`, became input too.
- Found with CVE-2025-13035 (Code Snippets): a shortcode's attributes are
  `extract()`ed inside an immediately called closure that includes a path it
  captures with `use`. The fixed release 3.9.2 passes `EXTR_SKIP`, so the
  attributes cannot replace the path; it was still reported.
  `engine--immediate-closures.md` records the engine part that made the
  closure's flow visible; CVE-2025-13035 is not a bench case yet.

## Design
- `extractAny`: with `EXTR_SKIP` (alone or with `EXTR_REFS`), a parameter of
  the function (`a.curParams`) counts as defined and keeps its value.
- `closureScope`: a variable a closure captures with `use (...)` counts as
  defined in the closure, as null when the enclosing scope never set it, so
  `extract(..., EXTR_SKIP)` there does not make it input.
- `EXTR_IF_EXISTS` replaces a captured variable, as PHP does, and stays
  reported; so do `EXTR_OVERWRITE` (and with `EXTR_REFS`), no flag, a flag held
  in a variable, and `EXTR_PREFIX_SAME` read through the prefixed name.
- The change removes findings, so it keeps to the two explicit forms (a
  parameter, a `use` capture). No other way a variable becomes defined is read
  (commander's convergence rule).
- Known limit (review, S-325-1, there on base too): after `unset($p)`, `$p` is
  still read as defined, so `unset($p); extract($_GET, EXTR_SKIP); include $p;`
  is not reported.

## Probes
- `TestExtractSkipDefined` (product path, `auditPath` over a `Project`, the
  real rule `php-path-traversal-file-include`):
  - the fixture `rules/engine/testdata/extfx/g/a.php`, three closures called
    where they are written: `EXTR_SKIP` with the path captured by `use`, and
    `EXTR_SKIP` with the path a parameter of the closure: not reported; no flag:
    reported (only line 15);
  - 7 rows: a named function's parameter with `EXTR_SKIP`, and a `use` of a
    name the enclosing function never set: not reported; a parameter with no
    flag, a name defined nowhere, a `use` of a variable `extract()` set around
    the closure, `EXTR_OVERWRITE`, `EXTR_IF_EXISTS`: reported.
- The reviewer's 12 rows on base and head: only the parameter with `EXTR_SKIP`
  and with `EXTR_SKIP | EXTR_REFS` changed, from reported to not reported; every
  true-positive row stayed reported.

## Process
- Rule lane: the case and the fixture.
- Rule-engine lane: the change, the tests, the VM measurement (step 1 of the
  v0.5.9 chain).
- Reviewer: one round. Commander: the convergence rule and the measurement
  gate.

## Review
- Round 1 (740569ea): B0 N0 S1. S-325-1: `unset()` before `extract()`, a miss
  there on base too, left as a todo. Merged as #325 (head 59ba3519).

## Measured on
- Three of the cvebench cases whose releases call `extract()` with
  `EXTR_SKIP`: CVE-2026-104899 (geodirectory), CVE-2025-14383 (booking) and
  CVE-2018-15133 (laravel/framework). The whole cves set changed by 0 / 0
  lines, so no other case changed either.

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| step 1, base 457cc3d6 | CVE-2026-104899 | geodirectory | - / - | 45 / 45 |
| step 1, head | CVE-2026-104899 | geodirectory | - / - | 45 / 45 |
| step 1, base 457cc3d6 | CVE-2025-14383 | booking | - / - | 36 / 36 |
| step 1, head | CVE-2025-14383 | booking | - / - | 36 / 36 |
| step 1, base 457cc3d6 | CVE-2018-15133 | laravel/framework | - / - | 0 / 0 |
| step 1, head | CVE-2018-15133 | laravel/framework | - / - | 0 / 0 |

No line of any case changed, so these cases show no change, not the change at
work; it rests on the tests above.

## Holdout check
- Step 1 ran the hold-out set on base and head: 22 cases, caught 3 → 3, the same
  269 finding lines (159 distinct) on both sides.

## Measurement
- Step 1 of the v0.5.9 chain, in a throwaway Linux VM: base integ 457cc3d6, head
  that commit with this PR merged; mini load 1.54 at the start, 3.99 at the peak;
  9 segments, all valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- cves: 3276 lines on both sides. E7: 120 lines on both sides, both runs.
