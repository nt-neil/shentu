# engine: a pattern name(name( matches the outer call (callParen)
Kind: precision

## Root cause
- A sanitizer, source or sink pattern is matched token by token; where a call's
  span ends is decided by `callParen` (pattern.go), the `(` whose group is still
  open at the end of the pattern.
- For a pattern that opens two calls and closes neither, such as a CRLF
  sanitizer written `str_replace(array("\r", "\n"`, `callParen` took the last open
  `(`, the inner `array(`. The match then ended with `array(...)`, so the value
  passed through the outer `str_replace(...)` was not inside the sanitizer: input
  cleaned this way was still reported.
- One shipped rule has such a pattern: `php-nosqli-mongo-query`'s source
  `json_decode(file_get_contents('php://input'`, whose span ended with the inner
  `file_get_contents(...)`.

## Design
- A pattern that starts with a name and its `(` and leaves that `(` open is that
  call: `callParen` returns the first `(`, and the match spans the whole outer
  call, for a sink, a sanitizer and a source alike.
- A namespace written before the name (`\str_replace(`, `ns\str_replace(`,
  `A\B\str_replace(`) is part of the name (review round 1, S-309-1).
- Patterns that do not start with `name(` keep the last open `(`: a member chain
  (`$wpdb->prepare(`, `->where(`) or a dotted name (`subprocess.run([`,
  `shlex.split(request.get_json(`) is unchanged.
- `rules/README.md` says, in the pattern notes, that `name(name(` spans the outer
  call (S-309-2).
- Known limit: none of the shipped rules uses the sanitizer shape yet; the CRLF
  rules that need it come in a pull request of their own.

## Probes
- `TestCallParen`: 12 patterns with the index expected, among them `mail(` → 1,
  `str_replace(array(` → 1, `json_decode(file_get_contents(` → 1, `\str_replace(array(`
  → 2, `ns\str_replace(array(` → 3, `A\B\str_replace(array(` → 5, `$wpdb->prepare(` → 3,
  `->where(` → 2, `subprocess.run([` → 3, `shlex.split(request.get_json(` → 7.
- `TestCallParenSanitizerAndSource`, on the product path (`auditPath`), with a
  rule whose sink is `mail(`'s fourth argument and whose sanitizers are both
  `str_replace` forms:
  - the `array(` form and the `[...]` form: not reported;
  - no sanitizer, and the input passed outside the call: reported;
  - the mongo source, now spanning the whole `json_decode(...)`: still reported.
- Reverse check: with the change taken out, the `array(` rows and the namespace
  rows fail; the mongo row passes on both, so its result does not change.
- Every pattern of every shipped rule was scanned for the shape (a name, its `(`,
  and an inner call left open): only the mongo source has it.

## Process
- Rule lane: the CRLF case that showed the miss, the neutral fixture
  (`str_replace(array("\r", "\n"` around a header value).
- Engine lane: the change, the tests above, the scan of every rule's patterns.
- Reviewer: two rounds. Commander: the measurement gate.

## Review
- Round 1 (bb8c8ab0): B0 N0 S2. The reviewer scanned the 132 rules by reflection
  and found the mongo source the only pattern affected. S-309-1: skip a leading
  namespace; S-309-2: say it in the README.
- Round 2 (0f1c97b8): both fixed, B0 N0 S0.

## Measured on
- CVE-2026-88023 (composer mongodb/mongo-php-library), the case of the one rule
  whose pattern changed span.

| measurement | case | rule | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| x24, base 6d845c74 | CVE-2026-88023 | php-nosqli-mongo-query | - / - | 0 / 0 |
| x24, head bb8c8ab0 | CVE-2026-88023 | php-nosqli-mongo-query | - / - | 0 / 0 |

No line of any case changed. This case reports nothing on either side, so it
shows no change, not the wider span at work: the mongo row of
`TestCallParenSanitizerAndSource` shows that the source spanning the whole
`json_decode(...)` is still reported.

## Holdout check
- x24 ran the hold-out set on base and head: the same report on both sides (141 lines with the timing cells removed, 269 finding lines).

## Measurement
- x24, bench VM, base integ 6d845c74 vs head bb8c8ab0 (the namespace step of
  round 2 changes no shipped rule, so it was not measured again); mini load 1.6 at
  the start, 5.39 at the peak; no segment voided.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| cves-ts (18) | 1 → 1 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |
