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
- Known limit: the fixed release is still reported. `EXTR_SKIP` keeps a
  variable that already exists, but the engine does not yet count a variable
  the closure captures in its `use` list as one that exists, so the
  `extract( $atts, EXTR_SKIP )` at `:295` is still read as replacing
  `$filepath`. The case is scored as it stands: caught, fixed release still
  reported. The engine fix is scheduled for v0.5.9, and the fixed-release
  result will be added under Measurement when it lands.

## Probes
Neutral fixtures, product path, run through the CVE bench probe:

| fixture | base 6d845c74 | integ 37f1b639 | expected |
|---|---|---|---|
| a helper `extract()`s the shortcode's `$atts` and requires its own path parameter | reported | reported | reported |
| the same inside an immediately called closure that captures the path with `use` | - | reported | reported |
| the closure with `use`, `extract( $atts, EXTR_SKIP )` | not run | reported | not reported (the known limit) |
| the closure with `use`, `extract( $atts )`, no flag | not run | reported | reported |
| the path as a parameter of the closure, `extract( $atts, EXTR_SKIP )` | not run | - | not reported |
| `EXTR_SKIP`, `EXTR_PREFIX_ALL` in a plain function, the path assigned before | - | - | not reported |

The `EXTR_SKIP` with `use` row is the acceptance check for the engine fix: it
must turn to not reported, the no-flag row must stay reported.

## Process
- Rule lane: the case, reading the fix, the neutral fixtures, the probe that
  found the immediately called closure gap and then the `EXTR_SKIP` gap.
- Engine lane: the closure binding (`engine--immediate-closures.md`).
- Commander: the case is scored as it stands before the `EXTR_SKIP` gap is
  fixed, so the bench keeps the before and after; the measurement gate.

## Review
- Not reviewed yet.

## Measurement
Single case, CVE bench, product path, load (1-minute) 11.4 at the start and 11.5
at the end, not voided:

| build | caught vulnerable | fixed release | findings vulnerable / fixed |
|---|---|---|---|
| integ 6d845c74 (before the closure binding), the fix file alone | - | - | 0 / 0 in that file |
| integ 37f1b639 + this case | caught (`php-path-traversal-file-include`) | still reports | 2 / 2 |
