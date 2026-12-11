# js-open-redirect-framework: the Referer request header as a source

## Case
- CVE-2025-62595 (`bench/cves/CVE-2025-62595.toml`): npm koa 3.0.2 → 3.0.3, open-redirect.
- Cited in `refs` from this change, so it counts as "rule source".
- Missed because the rule's sources were query, body and route parameters only;
  the request's Referer header was not one.

## Root cause
- `lib/response.js:323` `const referrer = this.ctx.get('Referrer')` reaches
  `:327` `this.redirect(referrer)` when the value starts with `/`. A value such
  as `//other.example` starts with `/` and is a URL on another host.
- The fix removes that branch and keeps the one after it:
  ```
  -      // referrer is a relative path
  -      if (referrer.startsWith('/')) {
  -        this.redirect(referrer)
  -        return
  -      }
         // referrer is an absolute URL, check if it's the same origin
         const url = new URL(referrer, this.ctx.href)
         if (url.host === this.ctx.host) {
  ```
- The header is sent by the client and can be set by a page that links to the
  site, so it is as much request input as a query parameter.

## Design
- Sources: the Referer header (both spellings, `referer` and `referrer`, with
  and without a capital, in single or double quotes) read through Koa's
  getters, `ctx.get(` and `ctx.request.get(`, and through
  `ctx.request.header.referer` / `.referrer`.
- These are the forms the rule missed. The probes showed the headers objects
  `ctx.headers.*`, `ctx.request.headers.*` and Fastify's `request.headers.*`
  were already reported on base, so they are not added.
- The source side only: the rule's sinks already include `ctx.redirect(`,
  `this.redirect(` and `reply.redirect(`.
- Not chosen:
  - every header through `ctx.get(`: most headers are not URLs, and no case
    redirects to another one;
  - `startsWith('/')` as a sanitizer: the case shows it is not one
    (`//host`).
- Known limits:
  - a header name in another case (`ctx.get('REFERER')`) or held in a
    variable is not covered;
  - the fixed release's `new URL(...).host === ctx.host` check may not be read
    as a check, so 3.0.3 may be reported (see Measurement).

## Probes
Each fixture is a Koa route handler (`router.get(..., async (ctx) => {...})`)
unless noted; run as the rule's samples on base 36ced1e4 and on the new build.

| fixture | base 36ced1e4 | new build | expected |
|---|---|---|---|
| `ctx.get("Referrer")` checked with `startsWith("/")` → `ctx.redirect` | - | reported | reported |
| `this.ctx.get('Referrer')` → `this.redirect` (the case's helper shape) | - | reported | reported |
| `ctx.redirect(ctx.request.header.referer \|\| "/")` | - | reported | reported |
| `ctx.redirect(ctx.request.get("Referrer"))` | - | reported | reported |
| `ctx.redirect(ctx.request.header.referrer)` | - | reported | reported |
| `ctx.redirect(ctx.get("referer"))` | - | reported | reported |
| `ctx.headers.referer`, `ctx.headers.referrer`, `ctx.headers['referer']`, `ctx.request.headers.referer` → `ctx.redirect` | reported | reported | reported |
| Fastify `reply.redirect(request.headers.referrer)` | reported | reported | reported |
| the header only picks between fixed paths (`.includes("/orders") ? "/orders" : "/"`) | - | - | not reported |
| `client.redirect(ctx.get("Referer"))` | - | - | not reported |
| `ctx.redirect("/login?from=" + encodeURIComponent(ctx.get("Referer")))` | - | - | not reported |
| another header only picks a fixed path (`ctx.get("X-Back") ? "/a" : "/"`) | - | - | not reported |

The rule's samples gained three vulnerable and one safe Koa sample; the other
samples of the rule stay as they were.

## Process
- Rule lane: miss triage (miss-triage-vm8 R1), design, probes.
- Commander: approved R1; the measurement gate.
- Reviewer: to come.

## Review
To come.

## Measurement
Single case, base 36ced1e4, rules of this change: missed → caught, and the
fixed release is still reported.

| release | base 36ced1e4 | this change |
|---|---|---|
| 3.0.2 | not reported | `lib/response.js:327` (the case) and `:334` |
| 3.0.3 | not reported | `lib/response.js:328` |

In 3.0.2, `:334` and, in 3.0.3, `:328` are the branch the fix keeps:
`this.redirect(referrer)` after `new URL(referrer, this.ctx.href).host ===
this.ctx.host`. The engine does not read a comparison of the parsed URL's host
as a check, so these are false positives: a fixed false positive for this
case. The commander accepted it as a known false positive rather than read
that comparison as a check.

Full measurement, base and head, every segment valid:

| set | base | this change |
|---|---|---|
| cves (130): caught / fixed FP | 36 / 6 | 37 / 7 |
| cves finding lines | 4570 | 4573 |
| holdout (60): caught / fixed FP | 7 / 1 | 7 / 1, line for line the same |
| cves-ts (20) | 2 / 1 | the same, line for line |
| E7 findings (each side twice) | 134 | 134, line for line the same |

cvebench ran on a Mac mini VM on 12-11, base integ 747d5a28 and this change
merged with it (d2c32e21). The only new lines are the three above (3.0.2
`:327`, `:334`, 3.0.3 `:328`); the one more caught case is CVE-2025-62595 and
the one more fixed false positive is 3.0.3 `:328`, which the commander
accepted. E7 ran on the work Mac on 12-10, base integ 8952a9e8 and this
change at 39b098ef.
