# engine: a call that removes both line breaks marks its result for the crlf rules
Kind: precision

## Root cause
- The crlf rules (a mail header rule and an `.env` write rule, from the rules
  lane) need a call that strips line breaks to read as clean. Sanitizer
  prefixes (`str_replace(["\r", "\n"]`, ...) miss a search list with another
  element first: `array('"', "\r", "\n")`, Serendipity 2.6.0's `fromName`, the
  fixed release of CVE-2026-39971. So a fixed release stayed reported.
- `engine--call-paren.md` made a sanitizer pattern of that shape match the whole
  call; this change reads what the call does.

## Design
- `lineBreakStripAt` (`rules/engine/linebreak.go`), read in `term` after the
  rule's own sanitizers, for a PHP rule of class `crlf` only, reads these
  written-out forms:
  - `str_replace`, `str_ireplace`: a search list (`array(...)` or `[...]`, no
    keys) of string literals holding `"\r"` and `"\n"` as elements of their own,
    in any order, among others; a replacement that is one literal, or a list of
    literals, none holding either character;
  - `strtr`: an array of literal pairs whose keys hold `"\r"` and `"\n"` and
    whose values all hold neither; or literal `from` and `to`, both characters
    in `from` at places `to` reaches, neither in `to`;
  - `preg_replace`: one literal pattern matching every `\r` and `\n` (a
    non-negated class holding both, or `\s` or `\v`, read element by element;
    `\R`, `\s`, `\v`; an alternation of `\r`, `\n`, `\r\n`), modifiers only among
    `imsuUDSJ`, a literal replacement with no line break and no back reference,
    and no limit but `-1`.
  - PHP literals are decoded as PHP does; a heredoc or nowdoc, one character
    only, `"\r\n"` as one element, a single-quoted `'\r'`, a non-literal value,
    a keyed list, `[^...]`, a limit, `preg_replace_callback`, a pattern list, and
    two calls removing one character each are not read and stay reported.
- The call is no sanitizer (review 1, N-320-2). Its value is the subject's,
  marked `lb`: the input with its line breaks removed, which a crlf sink does
  not count (`hits`). The mark goes through assignment, merges and
  concatenation; any function builds a new value without it, so a decoder
  (`urldecode`, `rawurldecode`, `base64_decode`, `stripcslashes`), `trim` or a
  project function after the strip leaves the input reported. No decoder is
  listed. The `implode()`/`join()` exception of round 1 was removed after a
  bypass was found on it (commander's rule).
- A read keeps `lb` only on a local variable itself (`$name`, not a property or
  an element under one), only for a key the state holds, and only where
  `arrUnsure` says nothing may rewrite it: no `&` reference, call that may take
  one, `extract()`, `parse_str()`, `$$`, `$GLOBALS` or `global` (reviews 2 and
  3). An index the state does not hold, and a `foreach` over the value, drop it
  (nested arrays and keys are not stripped).
- In a file that declares a namespace only `\str_replace(` and the like count
  (N-320-3); in a file with a `use` clause naming a function, none; in a callee
  file read without its tokens, none.
- For any other class the call is no sanitizer: an xss rule still reports
  `echo str_replace(["\r", "\n"], '', $_POST['v'])`.
- Known issues (v0.5.9, in the CHANGELOG, from the rules lane's cases):
  Serendipity 2.6.0 (CVE-2026-39971) is still reported, since its stripped
  headers then pass by reference through a plugin hook and are joined with
  `implode()`; ci4ms 0.31.4.0 (CVE-2026-39394) is still reported, since the
  stripped value then goes through `preg_replace`.

## Probes
- `TestLineBreakStrip`, a test-defined crlf rule on `mail()`'s 4th argument:
  - not reported (13): the `i` and `u` modifiers; the fixture shapes of the rules
    lane's `engine-strreplace-list` (a quote first; LF, CR, NUL, `>`), `[...]`
    with one replacement, `str_ireplace`, a shorter replacement list, `strtr`
    with an array and with from/to, `preg_replace` of a class, `\R`, `\s`, an
    alternation, and with limit `-1`;
  - reported (30 rows, plus each review round's rows): the `x` modifier
    with raw breaks, the `A` modifier, escaped backslashes in a class, a range,
    hex escapes, no removal, every form left unread above, a replacement putting
    CRLF back (`str_replace(["\r","\n","x"], ["","","\r\n"], $v)`), a `strtr`
    value putting LF in, the `e` modifier, nowdoc and heredoc lists, a decoder or
    `trim` after, decoding later in a variable, `implode` then `urldecode`, a raw
    header beside a cleaned one, a namespace with its own `str_replace`,
    `use function`, `array_walk(&$v)`, `$r = &$h`, a function taking the array
    by reference, `extract()` after, a global another function rewrites, a
    property another method rewrites, a static property, a property of another
    object.
- Reverse check on base (the litkey-param head with this PR's
  `linebreak_test.go`): 14 rows fail, one or more for each form the CHANGELOG
  names. Without the namespace guard its row fails; without the property gate
  the first two property rows fail.

## Process
- Rules lane: the crlf rules, their cases and fixtures (on their own branch,
  merged later).
- Rule-engine lane: the change, the tests, the VM measurement (step 7 of the
  v0.5.9 chain).
- Reviewer: four rounds. Commander: removing the `implode()` exception once a
  bypass was found on it.

## Review
- Round 1 (6ab0368f, then 3e74c16c with the automated security review's
  pattern fixes): B0 N3. N-320-1: a nowdoc was decoded as a double-quoted
  string; N-320-2: decoding after the strip brings CR and LF back; N-320-3: an
  unqualified `str_replace` in a namespace may be another function.
- Round 2 (a5c56025): B0 N1. N-320-4: a variable or array with `lb` rewritten
  another way kept the mark.
- Round 3 (4b2fb842): B0 N1. N-320-5: a property rewritten by another method of
  the class kept the mark.
- Round 4 (d43725d6): B0 N0 S0. Merged as #320 (head b5142a9a).

## Measured on
- When step 7 ran, the crlf rules and their cases (CVE-2026-39971,
  CVE-2026-39394) were not in integ yet: the change was measured with no crlf
  rule loaded, on the PHP cases with the most findings.

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| step 7, base | CVE-2023-6120 | usc-e-shop | caught / - | 87 / 86 |
| step 7, head | CVE-2023-6120 | usc-e-shop | caught / - | 87 / 86 |
| step 7, base | CVE-2026-104899 | geodirectory | - / - | 47 / 47 |
| step 7, head | CVE-2026-104899 | geodirectory | - / - | 47 / 47 |
| step 7, base | CVE-2024-4359 | bdthemes-element-pack-lite | caught / - | 34 / 31 |
| step 7, head | CVE-2024-4359 | bdthemes-element-pack-lite | caught / - | 34 / 31 |

No line of any case changed, as expected with no rule of the class: the change
rests on the tests above, which fail on base.

## Holdout check
- Step 7 ran the hold-out set on base and head: 22 cases, caught 3 → 3, the same
  269 finding lines (159 distinct) on both sides.

## Measurement
- Step 7 of the v0.5.9 chain (PHP only, so no cves-ts), in a throwaway Linux VM:
  base integ 457cc3d6 with #325, #318, #321, #323, #324 and #319 merged, head
  that with this PR merged; mini load 2.35 at the start, 3.75 at the peak; 9
  segments, all valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- cves 3354 lines and E7 125 on both sides.
