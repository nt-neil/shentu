# python-path-traversal-send-file: Bottle request sources for the Python rules
Kind: cve

## Case
- CVE-2026-77309 (`bench/cves/CVE-2026-77309.toml`, GHSA-jrjx-9jjw-747m): github NASA-AMMOS/AIT-GUI
  2.5.0 → 2.5.1, path-traversal. Found in the 90-day advisory list (12-06), not a hold-out case.
- `python-path-traversal-send-file` cites it in `refs`, so it counts as "rule source".
- Missed for two reasons: no Python rule read Bottle's form values (`request.forms`), and the path
  reached `open()` through `gevent.spawn`, which the engine did not follow before the deferred-call
  change (#385).

## Root cause
- `ait/gui/__init__.py` 2.5.0, the `/script/run` handler (lines 1127-1136): `script_name =
  bottle.request.forms.get("scriptPath")`, `script_path = os.path.join(ScriptRoot, script_name)`, then
  `gevent.spawn(bg_exec_script, script_path)`; `bg_exec_script` (line 1182) opens it at line 1186.
- The fix (2.5.1, commit beb8fc08) resolves the path under the script folder and refuses one outside
  it with `is_relative_to` and `bottle.abort(400, ...)`.

## Design
- `request.forms`, and `request.params` (Bottle's query and form values merged, so the same input), are
  added to all 19 Python rules that read `request.form`, each with a vulnerable sample reading
  `request.params` (review S-417-1), and `request.query`
  (Bottle, aiohttp) to the 9 of them that did not read it yet. Both spellings are Bottle's (and
  aiohttp's) only: Flask and Django use `form`, `args`, `GET`, `POST`.
- Names bound to the request object under another name (`from bottle import request as req`,
  `rq = bottle.request`) are not sources: sources are matched as written, as for every framework
  (a known issue in the CHANGELOG).
- Left out: `request.files`, `request.json`, `request.cookies` and `request.headers`. Flask and
  Django use the same spellings, so adding them widens those frameworks' sources too; which rules read
  them was decided rule by rule. A separate proposal measures that first.
- The case's sink is 50 lines below the fix, so the main verdict cannot count it; `[[sinks]]` puts the
  `open()` of `bg_exec_script` in the "with sink lines" column.
- `bottle.abort(...)` written with the module ends the request since integ read exits called through
  their module (`bottle.abort(400)`, `flask.abort(403)`); the first version of this change listed it
  as a known issue, dropped when it merged integ 80de1118. Two safe samples hold both spellings
  (`from bottle import abort`, and `bottle.abort(...)` as the fixed release writes it).

## Probes
Samples of `python-path-traversal-send-file`, on #385's head d2fe2d6e without and with this change
(the first version; the `bottle.abort` row re-checked on integ 80de1118 as a sample):

| fixture | d2fe2d6e | this change | expected |
|---|---|---|---|
| `bottle.request.forms.get(...)` joined to a folder, opened in a function `gevent.spawn` runs | not reported | reported | reported |
| the same value resolved and checked with `is_relative_to`, then `abort(...)` (imported from bottle) | not reported | not reported | not reported |
| the same, `bottle.abort(...)` | not reported | reported (on d2fe2d6e); not reported on integ 80de1118 | not reported |
| Flask `request.args`, checked in the caller, opened in a callee | not reported | not reported | not reported |

Single case on this change merged with integ 80de1118 (cvebench, product path, 12-08): main verdict
not caught (sink 50 lines from the fix); with sink lines caught; findings 1 / 0, so the fixed release
is no longer reported.

## Measurement
To fill in after the VM run: cves and cves-ts against integ, and the E7 corpus, with the new
findings read one by one (the hold-out set's numbers go under a Holdout check section).
