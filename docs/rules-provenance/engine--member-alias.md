# engine: a member taken from a module imported whole is followed into that module
Kind: precision

## Root cause
- A call across JavaScript files is resolved through the file's imports. Only
  `require()` and import declarations were indexed, so a member taken from a
  module imported whole lost the callee, and the source it returns was dropped:
  `const utils = require('./utils'); const headerOf = utils.headerOf;`,
  `const { headerOf } = utils;` (also renamed), and
  `const headerOf = require('./utils').headerOf;`.
- `require('./m').f` was indexed as the whole module.
- Found with the call-value fix (`engine--call-value.md`): its rows showed a
  `require` destructured after it as a known limit.

## Design
- `indexJSMemberAliases` adds these aliases to `Imports` after the imports
  themselves, so the order of the file does not matter, when the member is read
  alone (not `m.f(x)` nor `m.f.bind(m)`), the right side is a module imported
  whole, and no import already uses the same local name (that import wins).
  `require('./m').f` is no longer the whole module. The index version goes to
  13.
- Fail closed (review, S-324-1): an alias is indexed only where the file cannot
  bind the name to anything else:
  - its declaration is a top-level `const`, and every other use of it is a call;
  - the module's name is declared once, by a top-level `const` or
    `import * as`, and otherwise only read (`m.x`, or the right side of a
    destructuring): never assigned, written as a member, declared again, a
    parameter, nor passed on;
  - the file names that module once, through one `require()`, `import` or
    `export ... from` (automated security review): a second handle
    (`const h2 = require('./b'); h2.f = ...`, `require('./b').f = ...`) can
    change its members.
  - Any other use means the file has no alias of the module, and the call is
    not followed, as before.
- Without this, a rebound alias still reported (the file's own pass reports
  it), but the call was followed into the module, so the cross-file annotation
  (`engine--checked-across-files.md`) could show a wrong `checked_by`.
- Known limit: a nested destructuring (`const { a: { f } } = m`) is not
  followed.
- Known issue (S-324-2, v0.5.9, in the CHANGELOG): the count of how often a file
  names a module uses the specifier as written and looks at that file only, so
  `require('./b')` and `require('./b.js')` count as two modules, and a third
  file writing `require('./b').f = ...` goes unseen. This affects only the
  `checked_by` annotation, not findings. Planned: resolve the specifier to its
  file before counting, and read member writes across the project.

## Probes
- `TestCallPathKeepsTheCallValue`: the call-value row "a require destructured
  after it" moves from known limit to reported; new rows cover each form above.
- `TestJSMemberAliasesIndexed`, and `TestJSMemberAliasRebound` (4 alias rows
  and 16 rebinding rows; all 16 fail with the old index, and the three
  second-handle rows fail without that check).
- `TestMemberAliasReboundReported` (tools, product path): the review's 11 rows
  are all reported. `TestMemberAliasReboundNotChecked`: the rows the file can
  rebind are reported with no `checked_by`, and an alias it cannot rebind
  carries the other file's check.
- Reverse check on base (the call-value head with this PR's tests): 6 rows of
  `TestCallPathKeepsTheCallValue` fail (a `require` destructured after it, also
  renamed; a member of a required module kept in a name; a member of an
  imported namespace kept in a name; a member read off `require()` itself; the
  alias before the `require` it reads), and so do `TestJSMemberAliasesIndexed`
  and the alias rows of `TestJSMemberAliasRebound`.

## Process
- Rule-engine lane: the change, the tests, the VM measurement (step 5 of the
  v0.5.9 chain).
- Reviewer: three rounds. Commander: the S-324-2 known issue and its plan.

## Review
- Round 1 (3a900bf8): B0 N0 S1. S-324-1: with #318's annotation, a rebound alias
  would carry a wrong mark.
- Round 2 (60c32045): B0 N0 S0. The 11 review rows still reported; the alias
  forms the file cannot rebind are followed.
- Round 3 (ff411495, the second-handle check): B0 N0 S1. S-324-2, the known
  issue above. Merged as #324 (head 8ed3d63b).

## Measured on
- CVE-2025-69971 (npm @frangoteam/fuxa 1.2.11 → 1.3.0), the JavaScript case
  whose findings the call-value fix changed in the step before.

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| step 5, base | CVE-2025-69971 | @frangoteam/fuxa | - / - | 15 / 15 |
| step 5, head | CVE-2025-69971 | @frangoteam/fuxa | - / - | 15 / 15 |

No line of any case changed (cves and cves-ts), so the cases show no change,
not the change at work; it rests on the tests above, which fail on base.

## Holdout check
- Step 5 ran the hold-out set on base and head: 22 cases, caught 3 → 3, the same
  269 finding lines (159 distinct) on both sides.

## Measurement
- Step 5 of the v0.5.9 chain, in a throwaway Linux VM: base integ 457cc3d6 with
  #325, #318, #321 and #323 merged, head that with this PR merged; mini load
  2.02 at the start, 4.42 at the peak; 11 segments, all valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- cves 3354 lines, cves-ts 161 and E7 125 on both sides. E7 time between 2:57.2
  and 2:57.9 in both runs on both sides, so the alias index costs nothing
  measurable.
