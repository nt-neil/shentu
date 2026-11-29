# engine: an array of literal keys keeps them when given to a function
Kind: precision

## Root cause
- An array every key of which is a literal
  (`$u = ['db.host' => $_POST['h'], 'db.pass' => $_POST['p']]`) reads its keys
  as no input in a `foreach` of the same function (`engine--literal-keys.md`).
  Given to a function, the callee's summary was worked out with the parameter
  as a whole value holding input, so a `foreach ($u as $k => $v)` there made
  `$k` input again. The rules lane's neutral fixture `engine-litkey-param`
  has the shape of ci4ms's `Install.php`.
- Found alongside: a function's parameter (`function g($u)`) or a closure's
  `use (...)` was read as a variable of the global scope, so any function with a
  parameter of that name made every array of that name unsure in the file, the
  caller's too.

## Design
- `litKeysArg`: at a call whose argument is a plain variable with a litKeys
  entry, and only where the caller sees every write of it (`litKeysSure`: no
  `extract()`, no reference parameter of a call before it, no `global`, no
  `$$k`), the callee's sinks are worked out again with that entry as the
  parameter's value, through the existing `keyedSinks` (cached per callee,
  parameter and entry; another file's function too). When that variant is not
  worked out (a cycle being settled, the clock), the summary for the whole
  parameter stands.
- `globalScoped`: a variable in a function's parameter list or a closure's
  `use (...)` is of the function's scope.
- `arrCallUnsure` / `ownMethod`: a method call is read by the method's own
  parameters only when nothing else can take its place:
  - `$this->m($a)`: the class around the call declares `m` once, and `m` is
    `private` or `final`, or the class is `final` (review 1, N-319-1: a subclass
    in this file, another one or an anonymous `new class extends C` can override
    any other);
  - `self::m($a)`: the class declares `m` once and extends, implements and uses
    nothing;
  - neither from inside a closure or arrow function, whose `$this` and scope can
    be rebound with `bindTo` or `Closure::bind` (review 2, N-319-2);
  - `static::m($a)` and any other method call: unsure, as before.
- Known limit: an array literal written in the call (`g(['a' => $x])`) is not
  read as litKeys there; it is reported as before.
- Left as a todo (S-319-1, a miss on base too): a callee turning values into
  keys (`array_flip`, `array_combine`, `parse_str($q, $u)`).

## Probes
- `TestLitKeysParam` (product path):
  - not reported: a method given the array (the fixture), a function, a
    function of another file, an array passed on to a third function, a static
    method, a final method, a public method of a final class, a closure that
    ended before the call;
  - reported: the values, `$_POST` given, a variable holding `$_POST`, a
    computed key in the array, the callee writing a computed key first, the
    callee replacing the parameter, an array literal written in the call, a
    caller writing keys by reference first, `extract()` in the caller, a global
    of the same name, a method of the file taking it by reference first, a
    method of another object given it first, one caller with literal keys and
    another with `$_POST`;
  - method rows: a public method overridden by a subclass of another file, of
    the same file and by an anonymous class, a protected method, a class
    extending another, a class using a trait, `static::`, `bindTo`,
    `Closure::bind` on a final class, `self::` in a closure with its scope
    rebound, a closure inside `array_map(\Closure::bind(...), ...)`: reported.
- Reverse check on base (the member-alias head with this PR's tests): 8 rows of
  `TestLitKeysParam` fail (the not-reported rows above), and the row "another
  function has a parameter of the same name" fails (reported on base).
- `TestLitKeysForeach`, `NotArray*`, `Extract*`, `ParseStr*` pass unchanged.

## Process
- Rule lane: the neutral fixture.
- Rule-engine lane: the change, the tests, the VM measurement (step 6 of the
  v0.5.9 chain).
- Reviewer: three rounds. Commander: the whole class fail closed for methods.

## Review
- Round 1 (f8b9d9e9, and eaee46ca pushed during it): B0 N1 S1. N-319-1: a
  public method could be overridden by a subclass, so a true positive was lost;
  S-319-1, the todo above.
- Round 2 (e832bb05): B0 N1. N-319-2: a closure in a class can have its `$this`
  rebound.
- Round 3 (df2e82e4): B0 N0 S0. Of the reviewer's 34 rows, 5 differ from base,
  all expected (two closures ended before the call, `self::` with a subclass, a
  private method, and the false positive of a parameter read as global).
  Merged as #319 (head 963f7544).

## Measured on
- The PHP cases with the most findings, where a change of key handling would
  show (as for `engine--literal-keys.md`):

| measurement | case | package | caught vulnerable / fixed | findings vulnerable / fixed |
|---|---|---|---|---|
| step 6, base | CVE-2023-6120 | usc-e-shop | caught / - | 87 / 86 |
| step 6, head | CVE-2023-6120 | usc-e-shop | caught / - | 87 / 86 |
| step 6, base | CVE-2026-104899 | geodirectory | - / - | 47 / 47 |
| step 6, head | CVE-2026-104899 | geodirectory | - / - | 47 / 47 |
| step 6, base | CVE-2024-4359 | bdthemes-element-pack-lite | caught / - | 34 / 31 |
| step 6, head | CVE-2024-4359 | bdthemes-element-pack-lite | caught / - | 34 / 31 |

No line of any case changed, so the cases show no change, not the change at
work; it rests on the tests above, which fail on base.

## Holdout check
- Step 6 ran the hold-out set on base and head: 22 cases, caught 3 → 3, the same
  269 finding lines (159 distinct) on both sides.

## Measurement
- Step 6 of the v0.5.9 chain (PHP only, so no cves-ts), in a throwaway Linux VM:
  base integ 457cc3d6 with #325, #318, #321, #323 and #324 merged, head that with
  this PR merged; mini load 2.15 at the start, 3.65 at the peak; 9 segments, all
  valid.

| suite | caught (base → head) | lines removed / added |
|---|---|---|
| cves, independent (74) | 12 → 12 | 0 / 0 |
| cves, rule source (32) | 10 → 10 | 0 / 0 |
| holdout (22) | 3 → 3 | 0 / 0 |
| E7 (six frameworks, two runs) | — | 0 / 0 |

- cves 3354 lines and E7 125 on both sides.
