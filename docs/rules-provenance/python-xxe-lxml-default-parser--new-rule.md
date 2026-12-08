# python-xxe-lxml-default-parser: new rule, XML parsed with lxml's default entity handling
Kind: cve

## Case
- CVE-2020-29128 (`bench/cves/CVE-2020-29128.toml`): pypi petl 1.6.7 → 1.6.8, xxe.
- CVE-2020-10799 (`bench/cves/CVE-2020-10799.toml`): pypi svglib 0.9.3 → 0.9.4, xxe.
- Both are cves cases, missed in the miss triage (11-27, row 7: "missing sink"). As with the first
  expansion batch, the commander chose (12-06) to cite them in the new rule's `refs`, so they now
  count as "rule source", not "independent".
- Missed because `python-xxe-parser-entities` reports only a parser told to resolve entities
  (`resolve_entities=True`, `load_dtd=True`, `no_network=False`); a parser left at lxml's default
  was no sink.

## Root cause
- petl: `petl/io/xml.py:172`, the XML table reader, `tree = etree.parse(xmlf)`, lxml's default
  parser. The fix (1.6.8) builds `etree.XMLParser(resolve_entities=False)` unless the caller gives a
  parser, and passes it as `parser=`.
- svglib: `svglib/svglib.py:1431`, `load_svg_file`,
  `parser = etree.XMLParser(remove_comments=True, recover=True)`, then `etree.parse(path, parser=parser)`.
  The fix (0.9.4) adds a `resolve_entities` parameter, `False` by default, and passes it to the parser.
- Both releases predate lxml 5.0 (2023-12-29), whose changelog reads: "lxml no longer expands
  external entities (XXE) by default ... The new default is `resolve_entities='internal'`." Under an
  older lxml the default parser resolves external entities.

## Design
- A rule without sources, tier `reference`: it is about how the parser is set up, not about input
  reaching it, and whether the default is unsafe depends on the lxml version, which the code does not
  show. It is counted only in cvebench's "with reference" columns and listed after other findings.
- Method sinks on a receiver lxml made (`receiver_from = ["lxml"]`: `from lxml import etree`,
  `import lxml.etree as etree`):
  - `.parse(`, `.fromstring(`, `.XML(` unless the call gives `parser=` or builds one in place with
    `resolve_entities=`;
  - `.XMLParser(` unless it sets `resolve_entities=` to any value: a value the code chose (svglib's
    fixed `resolve_entities=resolve_entities`) is the code's own decision, and `resolve_entities=True`
    is `python-xxe-parser-entities`'s.
- Not reported: the standard library's ElementTree (`from xml.etree import ElementTree as etree`),
  which does not fetch external entities; defusedxml's lxml wrapper (`from defusedxml import lxml`,
  `import defusedxml.lxml as etree`); a parser assigned first with `resolve_entities=False` and passed
  by position (`etree.parse(src, p)`).
- Known issue (CHANGELOG): `resolve_entities=` given a name is never reported, also when the name
  is `True` at run time; a sample locks it.
- `fix` says what changed in lxml 5.0 and asks for `resolve_entities=False` (or defusedxml) whatever
  the version.

## Probes
The rule's samples, on base 494a32c1 and on this change:

| fixture | base 494a32c1 | this change | expected |
|---|---|---|---|
| `etree.parse(f)`, no parser | not reported | reported | reported |
| `etree.XMLParser(remove_comments=True, recover=True)` | not reported | reported | reported |
| `etree.fromstring(request.body)` after `import lxml.etree as etree` | not reported | reported | reported |
| `etree.parse(src, parser=etree.XMLParser(resolve_entities=False, no_network=True))` | not reported | not reported | not reported |
| `from defusedxml import lxml as etree`, `etree.parse(src)` | not reported | not reported | not reported |
| `import defusedxml.lxml as etree`, `etree.fromstring(src)` | not reported | not reported | not reported |
| `from xml.etree import ElementTree as etree`, `etree.parse(src)` | not reported | not reported | not reported |
| `p = etree.XMLParser(resolve_entities=False)`, `etree.parse(src, p)` | not reported | not reported | not reported |
| `etree.XMLParser(recover=True, resolve_entities=resolve_entities)` | not reported | not reported | not reported |
| `XMLParser(resolve_entities=resolve)`, `resolve=True` by default | not reported | not reported | reported (known issue) |

## Process
- Rule lane: the miss triage row, the two fixes read, the rule, the single-case runs, lxml 5.0's
  changelog read.
- Commander: the choice of row 7, the cases as rule source, the neutral samples asked for (a parser
  given in the call, defusedxml, a parser assigned first), the reference tier, the fix wording.

## Review
- Round 1 (40991a39): B0 N1 S2. lxml's HTML parser loads no external entity, and it was reported
  (N-411-1):
  - `sanitizers = ["lxml.html"]`: a receiver made by lxml.html is not lxml's XML parsing
    (`lxml.html.fromstring`, `lxml.html.parse`, `import lxml.html as LH`), as the rules README
    says of `receiver_from`.
  - `unless` takes `etree.HTMLParser()`, `HTMLParser()` and `lxml.etree.HTMLParser()`: another
    fragment than an option must be a whole argument, so an HTML parser given by place without
    options is not reported, nor one stored first (`p = etree.HTMLParser(); etree.parse(f, p)`).
  - Probed: these 8 forms are no longer reported; `from lxml import html as lhtml` and
    `etree.HTMLParser(encoding='utf-8')` by place still are (known issues). `etree.parse`,
    `lxml.etree.parse`, `objectify.fromstring`, `XMLParser(recover=True)` and
    `etree.parse(f, etree.XMLParser())` are still reported. Two safe samples hold the change.
  - The CHANGELOG no longer says "with no parser": the default XML parser.
- S-411-1 and S-411-2 (iterparse, a bare `fromstring` from-import, `parser=None`, `'<a/>'.encode()`,
  `load_dtd=True` reported by both rules) are known issues.
- Round 2 (d37b8434): B0 N0 S1. S-411-3, three rare forms in the known issues: an `lxml.html`
  HTML parser stored and given by place, and `html5parser.fromstring`, still reported;
  `lxml.html.etree.parse(f)` not reported, though XML. With integ a17852c9 (#407) the adjacent-string
  known issue is gone.

## Holdout check
- 12-07 (base 494a32c1, head 262cada1): caught unchanged (the rule is reference); 1 report added,
  WsgiDAV's `etree.XML(text)`.
- 12-08 (integ a17852c9 against #411 367e6fb7): 6 caught on both sides (with reference too), none
  lost, 6 added: WsgiDAV's `etree.XML(text)` and potato-annotation's SAML backend
  (`etree.fromstring(...)` of the SAML response, 2 places), each in both releases.

## Measurement
VM A/B (12-07, base 494a32c1, head 262cada1): cves and cves-ts caught unchanged (the rule
is reference); both cases caught (reference), neither reported in its fixed release; E7 identical.
Outside the hold-out set the rule added the two cases' lines and 24 in svglib's tests/test_basic.py, all a document written out in the call.

Design: for `XML` and `fromstring`, the document (the first argument) written out as a string is
not reported (`not_literal`): such a string cannot bring in an external entity, in a test or not.
`parse` is left out of this: its first argument names a file or URL, whose content may hold one
(`etree.parse('feed.xml')` stays reported; a sample checks it). Single cases
after that change (lockq): both still caught (reference), neither reported in its fixed release;
svglib's findings 17 / 16 → 8 / 7. Three of them were svglib's test calls writing the document as
adjacent strings ('...' '...'), then not read as written out. Since #407 (integ a17852c9) they are:
review 1 measured `tests/test_basic.py` lines 138, 536 and 544 going from reported to not, and
`svglib/svglib.py:1432`, the vulnerable line, still reported. A safe sample holds adjacent strings.

### Re-measured on integ a17852c9 (12-08)
One VM run on the Mac mini measured four sides at once (`tools/vmbench-multi.sh`): integ a17852c9,
#409 38462993, #410 5f22e20f, #411 367e6fb7; 21 segments, all valid (the mini's load at most 3.91).
Each side is compared with integ; no side loses a finding in any set (the hold-out set's numbers are
under Holdout check), and E7's eight outputs (two
runs a side) are identical (134 findings).

| set | integ caught (with reference) | this change caught (with reference) |
|---|---|---|
| cves (132) | 33 (36) | 33 (38) |
| cves-ts | 1 (1) | 1 (1) |

- cves: the two basis cases are caught with reference (petl `io/xml.py:172`, svglib
  `svglib.py:1432`), neither reported in its fixed release; fixed FP with reference stays 6. svglib's
  tests are no longer reported (#407). GeoNode (added to the bench after 12-07) adds 3 places in both
  releases, each lxml's default XML parser: `objectify.fromstring(sld)`, an
  `XMLParser(remove_blank_text=True)` given to owslib's etree, and a test's `etree.fromstring(element)`
  over a fixture list.
- cves-ts: no difference.
