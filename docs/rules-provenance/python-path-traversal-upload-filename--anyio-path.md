# python-path-traversal-upload-filename: anyio.Path as a sink
Kind: cve

## Case
- CVE-2026-115875 (`bench/cves/CVE-2026-115875.toml`, GHSA-grm3-hcqf-hm28): pypi everos 1.2.0 → 1.2.1,
  path-traversal. Found in the 12-08 advisory list; its fix diff was read before the rule change, so
  it is a cves case, not a hold-out case.
- `python-path-traversal-upload-filename` cites it in `refs`, so it counts as "rule source".
- Missed before this change (integ f3a1478e, product path): no finding near the fix or at the sink.

## Root cause
- `routes/knowledge.py` 1.2.0 (line 451): `source_name = file.filename` of a multipart upload, passed
  as `source_name=` to `create_document` (`service/knowledge.py` line 182), then to
  `_write_original_file(md_path, source_name, file_content)` (line 225).
- `_write_original_file` joins it under the document's folder, `target = original_dir / source_name`
  (line 949), and writes it with `await anyio.Path(target).write_bytes(file_content)` (line 950).
- The fix (1.2.1, commit 42629dfd) reduces the name with `_safe_original_filename` before the join.
- The rule reads `file.filename` already. Its sinks name `Path(` and `pathlib.Path(`: a `Path` built
  from the upload's name is reported where it is built. A bare `Path(` matches only a call written
  `Path(...)`, so `anyio.Path(...)` is no sink.

## Design
- `anyio.Path(` is added to the sinks, next to `pathlib.Path(` and `anyio.open_file(`. It follows how
  the rule treats `pathlib.Path`: the path object built from the name is the sink, whichever method
  then reads or writes it. No method name (`.write_bytes(`, `.write_text(`, `.open(`) is a sink on its
  own: any object may have one.

## Probes
- The rule's own samples: a vulnerable one (`target = ORIGINAL_DIR / file.filename` written with
  `await anyio.Path(target).write_bytes(content)`) and a safe one (the name reduced with
  `os.path.basename` first).
- The E7 corpus (3006 Python files) and the MCP server corpus (931 Python files, 98 of them using
  anyio) hold no `anyio.Path(` call, so the new sink cannot add a finding there. `pathlib.Path(`
  is found in 9 files of the MCP corpus, so the search does reach its Python files.

## Measurement
Single case on this change merged with integ (cvebench, product path, 12-08): caught, not reported
in the fixed release; findings 3 / 2.
