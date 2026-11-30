# engine: a sanitizer the code binds to something else no longer hides the input
Kind: precision

## Root cause
- The file-alone pass took any call matching a sanitizer's text as that
  sanitizer. A name the code binds to something else hid the input. On integ
  457cc3d6 each of these was suppressed as the real sanitizer is (no finding,
  where the rule fires without a sanitizer):
  `def secure_filename(x): return x`; `const path = { basename: (x) => x }`;
  `path.basename = (x) => x` after the require;
  `namespace Lib; function basename($x) { return $x; }`;
  `from os.path import normpath as secure_filename`.
- A false negative of the file-alone pass, found while building the
  cross-file `checked_by` annotation (`engine--checked-across-files.md`), whose
  `nameShadowed` judgement this change reuses.

## Design
- `sanitizerAt` skips a function-sanitizer match that `nameShadowed` reports,
  in the file itself and, in a project, in any file (`shadowedAlone` for a file
  scanned on its own: its tokens, its imports, the members it writes).
- `nameShadowed` reads the call's own receiver (`x.name()`, `A::name()`), else
  the pattern's. PHP `\name()` is the global function. A PHP function of the
  name in some namespace counts only for an unqualified call in a file that
  declares a namespace. A check's built-in predicate (`rel.startsWith(...)`) is
  judged by its name only.
- The lookup is three-valued (`notShadowed`, `isShadowed`, `shadowUnknown`).
  Where the file tokens or the index are not at hand, `sanitizerAt` reads
  unknown as not shadowed (as before), and a stop, a check's predicate and a
  module call read it as shadowed (no mark, no new sanitizer).
- PHP, a file of no namespace: a definition of the sanitizer's name is no
  shadow. A built-in cannot be declared again in the global namespace (PHP
  stops with "Cannot redeclare"), and a userland sanitizer's definition in the
  project is the sanitizer itself, as WordPress core defines `esc_html`
  (commander's decision). In a namespaced file a definition still shadows.
- A key of a JavaScript object literal binds no name, only where the innermost
  open bracket is a `{`; not in Python (an annotated parameter looks the same)
  nor in a TypeScript parameter list.
- `moduleSanitizerAt`: a bare-name sanitizer called through a module the file
  imports from outside the project, from a list of modules the name is known to
  come from (`sanitizerModules`: `secure_filename` from `werkzeug.utils` or
  `werkzeug`; `escape` from `html`, `markupsafe`, `flask`, `jinja2`,
  `django.utils.html`; `conditional_escape`; `basename` from `os.path`,
  `posixpath`, `ntpath`), cleans when not shadowed. Without it a project's
  wrapper of the sanitizer's name that calls the real one through its module
  would become a false positive. Any other module (`re.escape`, `glob.escape`,
  `urllib.parse.quote`) is not read. This also removes findings: such a direct
  call was reported before.
- Known issue (v0.5.9, in the CHANGELOG): when a framework's own source is
  scanned, a sanitizer or check it imports from one of its own modules is read
  as bound to something else, so an `if` check such as
  `url_has_allowed_host_and_scheme` no longer stops the input and `safe_join` is
  over-reported on some call paths. The safe direction (more findings, none
  lost); narrowing it is a v0.6 engine item.
- Review suggestions left as todos: S-321-1, a module-qualified sanitizer pattern
  (`html.escape(`) is matched by text only (a miss on base too); S-321-2, the PHP
  output rules' escape functions do not go through this judgement.

## Probes
- `TestSanitizerShadowing` (file alone and product path): reported (7): a local
  def of the name, an object named as the module, a namespace's own function,
  another function imported under the name, the sanitizer as a parameter, a
  `use function` of another `basename`, no sanitizer. Not reported (8): the real
  `secure_filename`, `path.basename`, PHP's `basename` (also in a namespace with
  none of its own), and the wrappers calling the real sanitizer through its
  module.
- `TestModuleSanitizer*`: `re.escape`, `mylib.escape`, `urllib.parse.quote`,
  `shlex.quote`, `glob.escape` and sqlstring's `escape`: reported;
  `html.escape`, `markupsafe.escape`: not.
- `TestSanitizerImportedFromProjectModule` pins the known issue.
- Reverse checks: without the shadow gate in `sanitizerAt` the six shadowed rows
  fail; without `moduleSanitizerAt` the two Python wrappers and the two module
  rows fail.

## Process
- Rule-engine lane: the cause, the change, the tests, the VM measurement (step 3
  of the v0.5.9 chain), the line-by-line triage of every new finding.
- Reviewer: four rounds.
- Commander: the known-module list in place of any outside module, the PHP
  definition rule, the known issue for a framework's own source, and the
  follow-up below.

## Review
- Round 1 (ef2fe6af): B0 N1. N-321-1: `moduleSanitizerAt` took a function of the
  same name in any outside module as the sanitizer; fixed with the known-module
  list.
- Round 2 (d55cb6fb): B0 N0 S1 (S-321-1).
- Round 3 (23cd623d): B0 N0 S1 (S-321-1 as before).
- Round 4 (d0ebe3b6): B0 N0 S2 (S-321-1, S-321-2). Merged as #321 (head
  423b036a).

## Measured on
- Step 3 of the v0.5.9 chain added 56 lines in the CVE set and lost none,
  counted over the full diff by project and release:
  - CVE-2021-35042, CVE-2022-28346, CVE-2022-34265 and CVE-2025-59681 (Django):
    34 lines, 4 per release in 3.2.x and 4.0.x and 5 per release in 5.2.x, in
    `django/views/i18n.py`, `django/views/static.py` and
    `django/contrib/auth/admin.py`: a framework's own source, the known issue
    above.
  - CVE-2022-2872 (OctoPrint 1.8.2 → 1.8.3): 18 lines, 8 per release in
    `src/octoprint/server/api/users.py` and 1 in `src/octoprint/server/views.py`.
  - CVE-2026-104899 (geodirectory 2.8.187 → 2.8.188): 4 lines,
    `php-sqli-prepare-query-text` at two lines of the REST markers controller
    in each release.
  - The OctoPrint and geodirectory lines are applications, not a framework's
    own source. The triage traced them to three misreadings, which the
    follow-up below handles.

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| step 3, base | CVE-2021-35042 | Django | - / - | 37 / 37 |
| step 3, head | CVE-2021-35042 | Django | - / - | 41 / 41 |
| step 3, base | CVE-2022-28346 | Django | - / - | 36 / 36 |
| step 3, head | CVE-2022-28346 | Django | - / - | 40 / 40 |
| step 3, base | CVE-2022-34265 | Django | - / - | 36 / 36 |
| step 3, head | CVE-2022-34265 | Django | - / - | 40 / 40 |
| step 3, base | CVE-2025-59681 | Django | - / - | 26 / 26 |
| step 3, head | CVE-2025-59681 | Django | - / - | 31 / 31 |
| step 3, base | CVE-2022-2872 | OctoPrint | - / - | 34 / 35 |
| step 3, head | CVE-2022-2872 | OctoPrint | - / - | 43 / 44 |
| step 3, base | CVE-2026-104899 | geodirectory | - / - | 45 / 45 |
| step 3, head | CVE-2026-104899 | geodirectory | - / - | 47 / 47 |

No case verdict changed.

## Follow-up: three misreadings narrowed (#329)
- The step 3 triage found the name read as bound to something else in three
  cases where nothing rebinds it:
  - B1, a member of another value: `$term->count` read as binding `count`
    (geodirectory), and in Python `cfg.secure_filename`;
  - B2, a partial module match: `from flask import url_for` read as importing
    the project's own `server/util/flask.py`, because the project's resolver
    matches a file whose path only ends with the module name (OctoPrint);
  - B3, an import spanning lines: `importedPlain` looked for the `import` on the
    name's own line only, so `from m import (\n    name,\n)` read the name as
    rebound (OctoPrint's views module).
- What was kept:
  - B1 for PHP only: after `->`, `?->` or `::`, read or written, a member binds
    nothing (PHP cannot bind a function name again at run time). A namespace's
    own `function count()` stays a binding.
  - B3: `importedPlain` walks back to the statement's `import`, crossing a line
    only inside the import's parentheses or after a comma ending a line; once at
    the `(` it keeps to that line.
- What was withdrawn (commander: fail closed, no third round), both v0.5.9
  known issues in the CHANGELOG:
  - B2 after review 1 (N-329-2): a project module may sit anywhere on sys.path
    (PYTHONPATH, `.pth`, `sys.path.insert`), so folder relations cannot decide
    it; the resolver gets a design of its own in v0.6.
  - B1's Python half after review 2 (N-329-4): a member written across a
    backslash continuation (`M \` then `= ...`, `del \` then `M`) was read as a
    read.
- Tests: `TestSanitizerShadowingMemberAccess` (19 rows; 4 PHP rows fail on integ
  ecb9acde; every Python member form, written or read, stays reported) and
  `TestSanitizerImportSpanningLines` (16 rows; 5 fail on integ; a dict, a list
  or a call's arguments spanning lines, a comment line ending with a comma and
  `from x import (` in a string stay reported).
- One cell goes from reported to not reported, accepted by the commander: a
  project module imported across lines, the file scanned alone (1 → 0; the
  product path reports it on both). The same import on one line was already 0
  alone; the 1 came only from misreading the import spanning lines.
- Reviews: round 1 (e43ba7b0) B0 N3 S1; round 2 (7315e9b6) B0 N1; round 3
  (8ee7fd52) B0 N0 S0. Merged as #329.
- VM A/B, integ ecb9acde vs 8ee7fd52: only CVE-2026-104899's 4 lines went. The
  OctoPrint views lines stay: on the real release the file alone no longer
  reports them (B3), but the product path does, through the project's
  `server/util/flask.py` (B2, withdrawn). They join the 16 API-module lines
  under the B2 known issue.

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| #329, base ecb9acde | CVE-2026-104899 | geodirectory | - / - | 47 / 47 |
| #329, head 8ee7fd52 | CVE-2026-104899 | geodirectory | - / - | 45 / 45 |
| #329, base ecb9acde | CVE-2022-2872 | OctoPrint | - / - | 43 / 44 |
| #329, head 8ee7fd52 | CVE-2022-2872 | OctoPrint | - / - | 43 / 44 |
| #329, base ecb9acde | CVE-2021-35042 | Django | - / - | 41 / 41 |
| #329, head 8ee7fd52 | CVE-2021-35042 | Django | - / - | 41 / 41 |

## Holdout check
- Step 3 and the #329 A/B ran the hold-out set on base and head: 22 cases,
  caught 3 → 3, the same 269 finding lines (159 distinct) on both sides.

## Measurement
- Step 3 of the v0.5.9 chain, in a throwaway Linux VM: base integ 457cc3d6 with
  #325 and #318 merged, head that with this PR merged; mini load 2.30 at the
  start, 4.13 at the peak; 11 segments, all valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 38 |
| cves, rule source (32) | 10 → 10 | 0 / 18 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 5 |

- cves 3276 → 3332 lines (the rule-source lines are the Django cases
  CVE-2022-28346 and CVE-2025-59681); cves-ts 155 on both sides. E7 120 → 125 lines, both
  runs: the 5 added lines are Django's own source (`contrib/auth/admin.py`,
  `views/i18n.py`, `views/static.py`), the known issue above.
- #329 A/B, integ ecb9acde vs 8ee7fd52, same VM setup: mini load 1.42 at the
  start, 4.46 at the peak; 11 segments, all valid. cves 3392 → 3388 lines (4
  lost, none added); cves-ts 161 and E7 125 (two runs) identical; case
  verdicts unchanged (caught 23, fixed FP 4).
