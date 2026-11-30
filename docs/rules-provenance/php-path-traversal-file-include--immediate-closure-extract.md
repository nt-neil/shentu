# php-path-traversal-file-include: shortcode attributes extracted over a path captured by an immediately called closure
Kind: cve

## Case
- CVE-2025-13035 (`bench/cves/CVE-2025-13035.toml`): wordpress-plugin code-snippets 3.9.1 → 3.9.2, path-traversal.
- Cited in `refs` from this change, so it counts as "rule source".
- Missed because the engine did not tie an immediately called closure's
  parameter to its argument; the rule itself needed no new entry.

## Root cause
- `php/front-end/class-front-end.php`: a snippet shortcode's attributes
  (`$atts`, from the post content) go to `evaluate_shortcode_from_flat_file()`,
  which runs the snippet file inside a closure called where it is written:
  ```
  ( function( $atts ) use ( $filepath ) {
      extract( $atts );
      require_once $filepath;
  } )( $atts );
  ```
  An attribute named `filepath` replaces the captured path, and `:296` requires it.
- The fix adds `EXTR_SKIP` to both `extract()` calls (`:277`, the database
  snippet path, and `:295`), so a key never replaces a variable that is already
  there:
  ```
  -			extract( $atts );
  +			extract( $atts, EXTR_SKIP );
  ```
- The include rule's sink `require_once` and its `extract()` reading were
  already there. What was missing was the engine's binding of the closure's
  parameter to `$atts`, made in `engine--immediate-closures.md`.

## Design
- This record adds the case and its citation, no rule entry: the engine change in
  `engine--immediate-closures.md` (a precision record, the engine part alone)
  is what makes the rule catch it.
- The fixed release was first still reported: `EXTR_SKIP` keeps a variable
  that already exists, but the engine did not count a variable the closure
  captures in its `use` list as one that exists, so the
  `extract( $atts, EXTR_SKIP )` at `:295` was read as replacing `$filepath`.
  `engine--extract-skip.md` (a precision record) fixed that; with it the fixed
  release is no longer reported (Measurement).
- Known limit: a closure stored in a variable and called later is still
  reported with `EXTR_SKIP`, because only a closure called where it is written
  binds its parameters and `use` captures. For example
  `$c = function( $atts ) use ( $filepath ) { extract( $atts, EXTR_SKIP ); require_once $filepath; }; $c( $atts );`
  is reported. That errs toward reporting, not toward missing a flow.

## Probes
Neutral fixtures, product path. "reported" and "not reported" are the include
rule's result; "not run" means the fixture did not exist yet on that build:

| fixture | before the closure binding (6d845c74) | integ 37f1b639 | integ ff9fdf7f | expected |
|---|---|---|---|---|
| a helper `extract()`s the shortcode's `$atts`, no flag, and requires its own path parameter | reported | reported | reported | reported |
| an immediately called closure that captures the path with `use`, `extract( $atts )`, no flag | not reported | reported | reported | reported |
| the same closure, `extract( $atts, EXTR_SKIP )` | not run | reported | not reported | not reported |
| the path as a parameter of the closure, `extract( $atts, EXTR_SKIP )` | not run | not reported | not reported | not reported |
| `EXTR_SKIP` or `EXTR_PREFIX_ALL` in a plain function, the path assigned before | not reported | not reported | not reported | not reported |
| a closure stored in `$c`, captures the path with `use`, `EXTR_SKIP`, called as `$c( $atts )` | not run | not run | reported | not reported (the known limit) |

The three closure rows with `use` or a parameter are
`rules/engine/testdata/extfx/g/a.php` (`:9`, `:15`, `:21`), checked by
`TestExtractSkipDefined` in `rules/engine/extrskip_test.go`. The ff9fdf7f column
is from the review's probe (19 shapes, `.agent-team` only), run again by the
rule lane on the head of this change: besides the rows above, a `use` capture
by reference, `EXTR_SKIP | EXTR_REFS` and a static closure are not reported, and
`unset` before `EXTR_SKIP`, `EXTR_OVERWRITE`, `EXTR_PREFIX_SAME`, a flag given as
a number or a variable, and `call_user_func` are reported.

## Process
- Rule lane: the case, reading the fix, the neutral fixtures, the probe that
  found the immediately called closure gap and then the `EXTR_SKIP` gap.
- Engine lane: the closure binding (`engine--immediate-closures.md`) and
  `EXTR_SKIP` with a parameter or a `use` capture (`engine--extract-skip.md`).
- Commander: the case is scored as it stands before the `EXTR_SKIP` gap is
  fixed, so the bench keeps the before and after; the measurement gate.

## Review
- Round 1, 23fc4037: B0 N0 S4 (the probe table's wording and its ff9fdf7f
  column, the finding left in the fixed release, the Measurement groups and
  peak load, the stored-closure limit); all four taken.

## Measurement
This change adds a case and a citation, no rule entry and no engine code, so E7
and the other cases are not affected: the "rule source" group gains this case,
"independent" and the hold-out cases are unchanged.

Single case, CVE bench, product path, load (1-minute) 11.4 at the start and 11.5
at the peak (sampled at the start and the end), not voided:

| build | caught vulnerable | fixed release | findings vulnerable / fixed |
|---|---|---|---|
| integ 6d845c74 (before the closure binding), the fix file alone | - | - | 0 / 0 in that file |
| integ 37f1b639 + this case | caught (`php-path-traversal-file-include`) | still reports | 2 / 2 |

The same case on integ ff9fdf7f (with `engine--extract-skip.md`) + this case,
load (1-minute) 4.46 at the start and 4.46 at the peak (sampled at the start and
the end), not voided:

| build | caught vulnerable | fixed release | findings vulnerable / fixed |
|---|---|---|---|
| integ ff9fdf7f + this case | caught (`php-path-traversal-file-include`) | - | 2 / 1 |

The finding left in the fixed release is `php-code-eval-eval` at
`php/snippet-ops.php:663`, the `eval( $code )` in `execute_snippet()` that runs a
snippet an administrator wrote: the plugin's purpose, another class than the
case's, outside the fix files, and the file is the same in both releases, so
both report it. It is not a fixed-release report of this case, which counts the
case's class within 10 lines of the fix. In `class-front-end.php` 3.9.1 reports
only `:296` (`php-path-traversal-file-include`) and 3.9.2 reports nothing.
