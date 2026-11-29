# AGENTS.md

Working context for coding agents and future maintainers. User-facing
documentation lives in README.md; this file carries the development status,
hard invariants, internals, and verification steps needed before changing
the tool.

## What a run collects

Per reachable prefix, in order:

1. classify: Aura / LWR / Visualforce / denied / dead / non-SF
2. capture the **per-site** object map (`getConfigData`/`getCurrentApp`
   `apiNamesToKeyPrefixes` + `supportedEntities`, REST `/sobjects`, all
   `EntityDefinition` pages, `--types FILE`)
3. count matrix - GraphQL-first, with a classic `getItems` fallback on
   prefixes where the uiapi GraphQL bridge is disabled (detected with one
   `User{totalCount}` liveness probe; cells that would otherwise read as
   `transport_dropped` are re-counted through
   `SelectableListDataProviderController/getItems` and tagged `via getItems`).
   One typed verdict per object, never an empty cell:
   `n` (guest-readable rows came back with the count), `0` (countable but
   empty), `countable_not_readable` (`totalCount>0` but zero readable rows,
   the `RecordType` shape), `not_in_schema` (object absent from this site's
   schema), `cost_guardrail` (`OPERATION_TOO_LARGE` cost limit: reachable,
   row count unproven), `context_required` (present but needs a parent or
   filter the guest does not hold), `transport_dropped` (action dropped
   before execution; retried solo up to 3 times), `no_access` (a true refusal
   none of the above names explains), `error` (query failed). The terminal
   summary relabels these; `matrix.csv` keeps raw codes and an `edges`
   column with the readable-row count.
4. describe fields for rows>0 or PII-suggestive names (Aura `getObjectInfo`,
   batched; falls back to GraphQL `objectInfos` for names only where the Aura
   describe is refused but the GraphQL bridge is live - the inverse of the
   count matrix's `getItems` case)
5. file layer: `ContentDocument` **and** `ContentVersion`, plus
   `Attachment`/`Document`; inventory of 5, `VersionData` or servlet fallback,
   magic-byte classification
6. history rows with `OldvalString` / `NewvalString`
7. access paths: guest identity, guest debug-mode flag, list views,
   self-registration, LWR bridge/data, Apex REST `/services/apexrest/` and
   `/apex/` (Aura included), classic read-only controllers (`getItems`,
   `getLookupItems`), `getPageComponent` document path, the Services Data
   API version/sobjects index, and a SOAP partner-API probe (reachability is
   reported `reachable (auth required)`, never a finding; with `--sid` a
   `getUserInfo` read that transacts raises `session_valid`)
8. Apex descriptors: LWR view bundles automatically; Aura via route table,
   pageLoader, captured defs
9. class-existence oracle on every discovered class - **never executes a method**
10. model layer - six cheap reads (site record, `ProcessDefinition` catalogue,
    `RecordType` developer names, `BusinessHours`, `AppMenuItem`,
    `Profile`, guest `User`); `--no-model` skips it
11. doc titles - `--doc-titles N` enumerates up to N `ContentDocument` titles
    (metadata only, one read)
12. optional: read-only probes with `--probe-read` + `--allow-list` (Aura and
    LWR)

Object-type discovery is target-derived and always on: it merges advertised
types from Aura (`apiNamesToKeyPrefixes` + `rootLayoutConfig...supportedEntities`),
the Services Data API `/sobjects` index, and every `EntityDefinition` page.
`--types FILE` adds operator-supplied names (for example an external wordlist);
`--max-objects` still caps how many are probed.

Managed-package class names (`apex://ns.Class/ACTION$m`,
`@salesforce/apex/ns.Class.m`) are preserved and split into
`namespace`/`classname` when probed.

Visualforce prefixes are classified but descriptor enumeration is not
implemented: they carry `methods_unimplemented` in `run.json` instead of a
silent `methods=0`. `--probe-read` on a VF/other prefix records `probe_skipped`.

## Data handling - full breakdown

| Query | What comes back | Stored |
| --- | --- | --- |
| object counts | `first:1 { totalCount edges { node { Id } } }`, or classic `getItems` (`getCount:true, pageSize:1`) where GraphQL is off | count plus whether rows are actually readable (`edges`, or the returned page) |
| `EntityDefinition` | API names | names |
| field describe | field metadata | names |
| file layer | `ContentVersion(first:5)` metadata | id/name/size |
| record samples | `{object}(first:5)` safe scalar fields, or classic `getItems` records where GraphQL is off (tagged `via getItems`) | ≤5 per object, or all rows under `--dump-all` |
| file body | `VersionData` or servlet fallback for the **smallest 5**, each ≤1 MB | ≤5 bodies |
| `Attachment`/`Document` | metadata + servlet body fallback, ≤5 each | ≤5 bodies each |
| model layer | `Network`, `ProcessDefinition`, `RecordType` developer names, `BusinessHours`, `AppMenuItem`, `Profile`, guest `User` | names, ids, totals |
| doc titles | `ContentDocument(first:N)` | up to N id/title pairs |
| history | ≤3 objects × 3 rows, `OldvalString`/`NewvalString` | ≤9 rows |
| access paths | guest user id, list-view names/ids, Data API version/sobject names | ids, names |
| SOAP API | one `getServerTimestamp` (guest) or `getUserInfo` (with `--sid`) to `/services/Soap/u/vXX` | `reachable`/`session_valid` verdict, endpoint, never the SID |
| Data API | version list, sobjects index | version, count, first 10 names |

Record samples carry the object's full scalar field set (String, TextArea,
Picklist, DateTime, Date, Boolean, Currency, Double, Int, Percent, Email, Phone,
Url) - references, compounds and base64 fields are excluded, and any field the
API rejects is dropped and the query retried. Defaults: **5 records per accessible object**,
**the first 10 readable objects** (file objects excluded - the file layer handles those),
and **5 file bodies per site** (each ≤1 MB), plus 9 history rows maximum.
`--samples N` changes the per-object row count. `--dump-all` is the deliberate
opt-in exception to the no-bulk-dump default: it samples **every** readable
object with no 10-object cap, includes the file objects, and pages through
**all readable rows** per object (page size 200, cursor pagination on GraphQL,
`currentPage` paging on getItems) - pass an explicit `--samples N` to keep a
row cap. Even then only safe
scalar fields are read (`VersionData`/body blobs stay out); it is off by default
and the run records which objects were sampled via `samples_fallback`/`via`.
`--counts-only` still reads `ContentVersion` metadata (names and sizes) but never
requests the body.

## Verification

Both suites pass offline against the local mock - run them before and after
any change:

```
uv run python tests/test_units.py   -> 238 checks PASS
uv run python tests/test_smoke.py   -> 66 checks PASS
```

## Module layout

```
autoprobe/                       this package
├── pyproject.toml               uv/pip metadata, console script
├── README.md                    user-facing documentation
├── AGENTS.md                    this file
├── .gitignore
├── src/autoprobe/
│   ├── cli.py                   arguments + orchestration
│   ├── http.py                  stdlib transport: proxy, TLS, rate, budget, evidence
│   ├── client.py                Fetcher: Aura + GraphQL helpers, method classifier
│   ├── discovery.py             robots, sitemaps, routes, LWR views
│   ├── classify.py              prefix verdict: aura | lwr | vf | denied | dead
│   ├── objects.py               object map, count matrix, fields, file layer
│   ├── history.py               typed history rows (OldvalString/NewvalString)
│   ├── aura.py                  route table, pageLoader, def fetch, bundle parse
│   ├── apex.py                  descriptors, class oracle, allow-listed reads
│   ├── outputs.py               graph, matrix/methods csv, findings, diff
│   └── state.py                 per-site capture registry
└── tests/
    ├── mock_server.py           local Experience Cloud mock
    ├── test_smoke.py            66 end-to-end checks, no external traffic
    └── test_units.py            238 unit checks, no network
```

## Development status (2026-11-08)

The typed verdict model shipped with edge-aware counting and solo
retries for transient cells. Adds the model layer, `--doc-titles`,
the denial-marker classifier, bodies off in `--fast`, and the
`TopicAssignment` adapter retry. Adds the opt-in Aura-liveness probe
for login-gated prefixes; the tool now drops the default request budget (0 = no
cap; a truncation gap now only appears when an operator caps a run). This
repository keeps no live target data: what a run finds lives in the run
directory (`run.json`, `matrix.csv`, `methods.csv`, `findings.json`), not
in the repo.

### Open items

Done (already shipped in this release): model layer
(`Network`, `ProcessDefinition`, `RecordType` developer names,
`BusinessHours`, `AppMenuItem`, `Profile`, guest `User`), `--doc-titles N`,
`denied_body` detection, `--fast` no longer downloads file bodies, and the
`TopicAssignment` adapter retry (`first:1000`).

| # | Item | Note |
| --- | --- | --- |
| 1 | Multi-context `VersionData` retry | on denial, retry the body with the community-app context harvested from the page; the guest context can deny where the community context returns the body |
| 2 | Scope posturing | the default scope is the seed host automatically (no flag needed for a single hostname); widening requires an explicit `--scope`. `--set-debug-mode` still demands an explicit `--scope` |
| 3 | `--bundle-map` | defs per prefix; `--bundles` is seed-only today |
| 4 | Descriptor re-test on stubborn sites | a site may still refuse `auraCmpDef` for generated `_def` ids; retest it with the new pageLoader path |
| ~~5~~ | Aura liveness probe on `denied` prefixes | `--probe-denied` runs one `getConfigData` on a login-gated prefix; a live reply promotes the prefix to a full pass and raises the `LOGIN_GATED_AURA` finding. |

## Known limitations (2026-11-08)

Fixed: count vs readability (decided by the same read and shown as
`countable_not_readable` when refused), the `OPERATION_TOO_LARGE` mislabel
(now `cost_guardrail`), three failure shapes sharing one verdict (now
typed), and transient verdicts without retest (solo 3-attempt retests).

Fixed: the denial marker (now recorded `denied_body`, never saved
as a file), adapter-specific restrictions like `TopicAssignment`
(`first:1000` retry on the `MALFORMED_QUERY` error text), and `--fast`
downloading bodies (now metadata only).

Remaining known gaps are the open items above; no undocumented accuracy gap
is known at this release.

## Aura component definitions - internals

Bundle discovery reads the real `auraFW/javascript/<fwuid>` and
`/s/sfsites/l/.../app.js` URLs from the page `Link` header/HTML, reuses the
loaded app id, and replays the `renderCtx` cookie. It never guesses
`/s/sfsites/l/x/app.js` (which returns HTTP 400).

`pageLoader` must be called with the correct attributes (`viewId` = route
`id`, `params.viewid` = the route `view_uuid`, `hasAttrVaringCmps:false`,
`priority:"0"`, and `aura.context.uad:false`) - otherwise the response
carries no methods. A live check (2026-11-08) confirmed the pageLoader path
returns the full method list with no capture where the older code path
yielded only a handful; class names live in `methods.csv`.

## Invariants (do not reintroduce)

- GraphQL needs the `queryInput` envelope; `fwuid:"x"` triggers
  `clientOutOfSync`; harvest the real fwuid from
  `/s/sfsites/auraFW/javascript/<fwuid>/`.
- `apex://` class regex must not backtrack one character
  (`(?![A-Za-z0-9_/:"])`).
- History values are `OldvalString`/`NewvalString`, not `OldValue`.
- `getObjectInfo` returns `fields` as a dict, not a list. It stays the primary
  describe (its 200-vs-403 gives an access signal the plural GraphQL
  `objectInfos` cannot); `objectInfos` is a name-only fallback, used only when
  the Aura describe returned no `fields` (refused/dropped) and `gql_live` is
  true, and it never carries an access verdict.
- Reference and compound fields cannot take `{ value }`; excluded fields are
  dropped and the query retried.
- Method classification tokenizes camelCase and lets a deny verb anywhere in
  the name win; ambiguous names fail closed to `unknown`.
- Error attribution reads structured `paths` first, then word-boundary text
  match only (substring matching confuses `Note` with `ContentNote`).
- Numeric CLI flags are range-checked; a budget-exhausted run exits `3` with a
  completeness gap instead of pretending to be clean.
- Services Data API discovery stores version, count and names only, never
  records.
- The count matrix is GraphQL-first; the `getItems` fallback fires only when a
  cell is transient **and** `gql_live(prefix)` is false, so GraphQL-healthy
  sites never pay for it. Fallback counts are tagged `via getItems` and mapped
  through `classify_cell`, keeping the same typed verdicts (the returned page
  stands in for `edges` to prove readability). The same inversion backs the
  field describe (GraphQL `objectInfos` when Aura `getObjectInfo` is refused)
  and record samples (classic `getItems` records when GraphQL is off) - all
  three keep GraphQL primary and fall back only on the dead transport.
- The SOAP probe never treats reachability as exposure: without `--sid` it
  records `reachable (auth required)`; only a `--sid` `getUserInfo` that
  returns `getUserInfoResponse` raises `session_valid`. An HTML/404 (no SOAP
  envelope) is `not_soap`. The SID travels in the `<sessionId>` body header and
  is never written to `access`/evidence.
- Object-type discovery stays target-derived and unfiltered
  (`apiNamesToKeyPrefixes`, `supportedEntities`, `/sobjects`,
  `EntityDefinition`, `--types FILE`); never filter back to `__c` only.
- `--sid` becomes `Cookie: sid=` (and the SOAP `<sessionId>` header);
  `--token` becomes `aura.token`; no login flow is ever performed.
- File bodies fall back to the servlet when GraphQL has no `VersionData`.
- Experience sites use `/prefix/s/` as the page root; never fetch `/prefix/`
  (it 301-loops and burns budget).
- `fwuid`, `loaded` app id and `app.js` URLs come from the page `Link` header
  or HTML; `/s/sfsites/l/x/app.js` is a wrong guess (400).
- Site-set cookies (`renderCtx`) are replayed with a minimal jar; `gql()` must
  pass `fwuid=None` so it uses the harvested value.
- Login redirects are classified `denied` before any Aura POST; the only
  exception is the explicit `--probe-denied` single getConfigData probe,
  which the default run never performs.
- Aura probes use `ApexActionController/ACTION$execute` and read
  `actions[0].state` plus `actions[0].error[]`, not the HTTP status; success
  detection tolerates JSON whitespace.
- When porting classifier logic: classify from the full error text with
  whitespace flattened, and count per record, not per line (textarea
  descriptions contain embedded newlines).

## Operational cautions

- HARs and captured bundles may contain session cookies and customer content;
  `.gitignore` excludes `*.har`, `capture*.js`, `*-cmpdef.js`.
- The tool never invokes write-classified Apex methods. The single write is
  `--set-debug-mode`, explicit and scoped. Empty-param writes against real
  Apex endpoints have created records in the past; keep write invocation
  behind `--allow-list`.
- Use `--proxy` when Burp is running.
- Run artifacts (`run-*` directories, `matrix.csv` captures) may hold live
  target data; they are gitignored and must never be committed.
