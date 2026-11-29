# engine: what only a file's tokens decide is worked out once per file (fileFlags)
Kind: precision

## Root cause
- The v0.5.8 release measurement put E7's CPU 35% over v0.5.7's (180 / 183 →
  246 / 244 user seconds on the bench VM), 17% of it from one change
  (`engine--immediate-closures.md`).
- A CPU profile of the E7 WordPress project, scanned as the E7 runner does
  (NewProject, then Scan and ScanCalls file by file; two runs on each side,
  merged), put `writtenOtherwise` first among the increases: 34.9 s cumulative,
  8.9% of v0.5.7's 393.9 s.
- `writtenOtherwise` (added with `fixed_ext`, also read by `not_array`'s
  `arrUnsure`) scanned every token of the file for each name it was asked about,
  and since the change above asked of every token, through `wordFold` and
  `parseStrScope`, whether it starts `extract(` or a one-argument `parse_str(`.
  It ran once per name per analysis, and a file has one analysis per rule and
  one per summary, all over the same tokens.

## Design
- First step: whether the file calls `extract()` or one-argument `parse_str()`
  is worked out once (`setsAnyName`), not once per name. The profile showed it
  still costing 21.7 s, as it ran once per analysis.
- `fileFlags` holds what only the file's tokens decide: `writtenOtherwise`'s
  names, `setsAnyName` and `arrDynamic`. One is made per scanned file and shared
  by every rule's analysis and every summary's analysis of it (the three
  analyses engine.go makes and the two interproc.go copies). An analysis built
  without one, as for another file of a project, gets its own.
- Rules are scanned one after another in a file's scan, so the shared flags need
  no lock. They are never shared across files: each scan makes its own.
- No change of behavior: the same names are written otherwise, on the same files.
- Known limits, recorded as v0.5.8 known issues: E7 CPU stays about 10% over
  v0.5.7's, mostly allocation and clearing of the larger per-variable state the
  newer checks keep (about 7%) and `rawInput` in literal records (about 1%),
  each spread over many calls.

## Probes
- `TestFileFlagsPerFile`: a file with `extract($_POST)` and one without, both
  passing an input array to `maybe_unserialize()`, scanned by one engine and one
  project in both orders: each is reported as when scanned on its own (with
  `extract()`: reported; without: not). Reverse check: with one `fileFlags` for
  every file, the file without `extract()` is reported already on its own, and the
  test fails.
- `TestNotArray*`, `TestParseStrScope`, `TestExtract*`, `TestLitKeys*`,
  `TestImmediateClosureArgs`, `TestCallParen*`, `TestArray*`: pass unchanged.

## Process
- Commander: the release measurement asked for the cost to be found, and for
  any item over 5% with a cheap fix to be fixed before the release.
- Engine lane: the profile, the two steps, the test, the bench measurement.
- Reviewer: two rounds; the commander's review focus was that the shared flags
  do not leak across files or replays.

## Review
- Round 1 (748d3a65): B0 N0 S0.
- Round 2 (92b8daee, CHANGELOG and the generated site only): B0 N0 S0.

## Measured on
- The slowest cases of the CVE bench, where the cost shows most:

| measurement | case | package | findings vulnerable / fixed | scan time vulnerable / fixed |
|---|---|---|---|---|
| x27, base 37f1b639 | CVE-2023-6120 | usc-e-shop | 87 / 86 | 92.7 s / 91.5 s |
| x27, head 748d3a65 | CVE-2023-6120 | usc-e-shop | 87 / 86 | 60.4 s / 59.5 s |
| x27, base 37f1b639 | CVE-2026-9231 | wp-travel-engine | 21 / 19 | 67.5 s / 67.6 s |
| x27, head 748d3a65 | CVE-2026-9231 | wp-travel-engine | 21 / 19 | 43.9 s / 43.7 s |
| x27, base 37f1b639 | CVE-2026-104899 | geodirectory | 45 / 45 | 37.3 s / 37.6 s |
| x27, head 748d3a65 | CVE-2026-104899 | geodirectory | 45 / 45 | 35.2 s / 35.3 s |

No line of any case changed.

## Holdout check
- x27 ran the hold-out set on base and head: the same report on both sides (141 lines with the timing cells removed, 269 finding lines).

## Measurement
- x27, bench VM (4 CPU, 6 GB, each segment under `/usr/bin/time -v`), base integ
  37f1b639 vs head 748d3a65; mini load 1.6 at the start, 5.55 at the peak; no
  segment voided.

| suite | caught (base → head) | lines removed / added | CPU, user s | wall | max RSS, MiB |
|---|---|---|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 | 1892 → 1583 (all of cves) | 15:35 → 12:31 | 1010 → 1055 |
| cves, rule source (32) | 10 → 10 | 0 / 0 | (in the row above) | | |
| holdout (22) | 3 → 3 | 0 / 0 | 103 → 92 | 0:48 → 0:43 | 441 → 434 |
| cves-ts (18) | 1 → 1 | 0 / 0 | 268 → 254 | 2:09 → 1:57 | 1135 → 1067 |
| E7, run 1 / run 2 | — | 0 / 0 | 239 / 243 → 199 / 199 | 3:27 / 3:30 → 2:46 / 2:47 | 1283 / 1253 → 1236 / 1283 |

- Against v0.5.7 (release run, same VM image): E7 CPU 180 / 183 → 199 s
  (+9.6%, from +35%); cves 1280 → 1583 s (+24%), which includes the pass across
  files the product scan path makes and v0.5.7's bench did not.
