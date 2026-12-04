# engine: checked_by, a finding marked where the calls across files reach a check
Kind: precision

## Root cause
- A file scanned on its own cannot follow a call into another file. A value a
  helper there returns counts as still holding the input, so app_code_audit
  listed the finding even where following the calls across files shows the
  helper checks it (the v0.5.8 known issue: a redirect target checked in another
  file). The cases were taguette 1.5.2 (`self.sanitize_next_url()` in a Tornado
  base class) and a path helper in another file that refuses `..` and absolute
  paths.

## Design
- The pull request started as a clearing design: a finding of the file on its
  own was left out when the calls pass reached that sink only with the input
  stopped. Three review rounds each found new ways the binding and sanitizer
  checks could be bypassed, so a true positive would be left out (5, then 16,
  then 18 rows). The commander chose annotation for every language: a finding
  is **marked, never left out**.
- A finding of the file on its own gets `checked_by` when the project's calls
  pass reached that sink only with the input stopped at a sanitizer or check it
  can name, and does not report the line itself. The finding is listed and
  pushed as before, severity unchanged. `checked_by` has `path`, `line`, `kind`
  (sanitizer or check), `what` (the pattern or the check's text) and a `note`
  ("a check of this input was seen following the calls into another file;
  confirm it covers this flow"). In a file, marked findings come after the
  others of the same severity; a summary line counts them.
- `rules/engine/stops.go`: a value carries a stop when a sanitizer took input
  in or a check made a variable holding input clean, through assignments,
  merges, `expr` terms, returns (`summary.retStop`) and call values. A sink
  reached only with clean values records `Evidence`. The second read of an
  operand (`peek`) runs with no summaries, no project and a copy of the budget:
  it changes no cap, cut or result.
- `nameShadowed`: a sanitizer or built-in predicate marks nothing when the
  project may bind its name to something else (the name in its file other than
  in calls and a plain import from outside the project, its receiver other than
  in member reads and its import, names bound dynamically, or any file writing
  the name as a member: `fileIndex.Members`).
- Fail closed (review 4, N-SD-9): a line any file's calls pass reports is marked
  by none, and an audit with a file whose calls were not all followed (waiting,
  cut, timed) marks nothing; cvebench likewise.
- cvebench `-scanpath product` marks findings the same way. Its report adds
  "Checked across files": every marked line with its check, and the fixed FP
  whose findings at the fix all carry `checked_by`. The fixed FP count is
  unchanged.
- Known issue (S-SD-3, in the CHANGELOG): a JavaScript or Python mark may name
  the check a function had before a rebinding the audit does not read; the
  finding is still listed, and the note asks to confirm.

## A2 (v0.6.0): a design change, findings moved to `checked`
- The commander's A2 decision changes "marked, never left out" where the check
  is certain. A marked finding leaves `CodeAudit.Findings` for
  `CodeAudit.Checked` (`suppressed`, `suppressed_reason`, `checked_by`) only
  when every file's calls pass of the audit ran whole (`engine.WholePass`: no
  error, no `Cut`, not `Timed`, no rule left out as too slow), none of them
  reports the line, and the file's own pass stopped every input reaching it.
  Missing any one, it is listed and pushed as before, marked.
- The injection counts leave moved findings out;
  `injection_findings_checked` counts them. `shentu patrol` gives the number;
  `shentu patrol --show-checked` reports them with the others.
- cvebench `-scanpath product` moves them to `scanResult.Suppressed` with the
  same `engine.WholePass`, lists every moved line under "Moved to checked"
  (case, release, line, rule, near the fix, check), and names the cases caught
  only with them (`LostToChecked`); `-show-checked` keeps the old behaviour.
- Tests: `tools/checkedsuppress_test.go` (moved with every condition; reported
  with no check, with the line reported by the calls pass, with a cut calls
  pass), `TestPatrolCodeFindingsShowChecked`, `TestJudgeLostToChecked`,
  `TestScanPathCheckInAnotherFile`.

## Probes
- The review's rows on the product path (`AppCodeAudit`), 69 in round 4 and 50
  in round 5: every row is listed on head as on base 457cc3d6; the controls with
  a real sanitizer or check are marked, each at its sanitizer or check; the
  rebinding and impersonation rows are not.
  - `rules/engine/checkedby_review_test.go` (28 rows),
    `tools/checkedby_review_test.go` (20) and
    `tools/checkedby_review3_test.go` (25).
- `TestCheckedByFixtures`, `TestCheckedByOnlyWhereChecked` (two paths to one
  line, a return that skips the check, a check on one branch, a check only
  logged, another variable checked, `startsWith(base)` with no separator:
  listed, not marked), `TestAnnotateCheckedConditions`,
  `TestCheckedByCutListed`.
- `TestAppCodeAuditChecksAcrossFiles`, `TestAppCodeAuditCheckedKept` (PHP
  `realpath()` and `strpos(...) !== 0` with a separator: marked; the check
  removed: not; put back: marked), `TestAppCodeAuditPHPChecksThatDoNotHold`,
  `TestAppCodeAuditCheckedAfterOthers`,
  `TestAppCodeAuditNotCheckedWhenAnotherFileReachesRaw` (fails without the
  N-SD-9 exclusion), `TestScanPathCheckInAnotherFile` (the taguette shape:
  reported and marked), `TestAllChecked`.

## Process
- Rule-engine lane: the cause (probes on the real releases), the clearing
  design, then the annotation, the tests, the VM measurement (step 2 of the
  v0.5.9 chain).
- Reviewer: five rounds, the third proposing annotation instead of clearing.
- Commander: the strict release conditions for a mechanism that leaves findings
  out, then the decision to mark instead.

## Review
- Round 1 (9893f49f): B0 N3 S1. Among them N-SD-1: the call was resolved by
  name, not by the function actually exported or rebound, so true positives
  were left out; N-SD-4 (round 1 addendum): a sanitizer of the same name could
  stand in for the real one.
- Round 2 (b418bd2e): B0 N3 S1. Among them N-SD-5: thirteen rebinding forms not
  read; N-SD-6: three more impersonations of a sanitizer.
- Round 3 (5d597b44): B0 N1. N-SD-8: the allowlist kept enumerating, with more
  than ten bypasses a round; the review proposed marking instead.
- Round 4 (60dd58a9, the annotation): B0 N1 S1. No finding left out (69 rows);
  N-SD-9 above; S-SD-3, the known issue above.
- Round 5 (dd909769): B0 N0 S0. Merged as #318 (head c83eacca).

## Measured on
- CVE-2025-67502 (taguette 1.5.1 → 1.5.2): the fixed release's two redirects
  in `taguette/web/views.py` (:83 and :140), reported through the calls into the
  base class, are now marked with the check at `taguette/web/base.py:474`
  (`is_next_url_safe(...)`).

| measurement | case | findings vulnerable / fixed | fixed FP | lines marked | fixed FP with every finding at the fix marked |
|---|---|---|---|---|---|
| step 2, base | CVE-2025-67502 | 3 / 3 | still reports | 0 | 0 of 3 |
| step 2, head | CVE-2025-67502 | 3 / 3 | still reports | 2 | 1 of 3 |

No finding was added or removed in any case; only the mark is new.

## Holdout check
- Step 2 ran the hold-out set on base and head: 22 cases, caught 3 → 3, the same
  269 finding lines (159 distinct) on both sides.

## Measurement
- Step 2 of the v0.5.9 chain, in a throwaway Linux VM: base integ 457cc3d6 with
  #325 merged, head that with this PR merged; mini load 2.16 at the start, 3.58
  at the peak; 11 segments, all valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- cves: 3276 lines on both sides; cves-ts 155; E7 120 on both sides, both runs.
