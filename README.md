# sfdc-autoprobe

Standalone Salesforce Experience Cloud surface mapper. Unauthenticated by
default; optional read-only `--sid` / `--token` reuses an existing session.
Stdlib plus `rich` for CLI output.

## Scan a domain - the command

```bash

uv run sfdc-autoprobe \
  --seed https://service.example.com/ \
  --authorized \
  --discover --depth 3 --max-prefixes 25 \
  --max-objects 40 --budget 900 --rate 5 \
  --insecure \
  --out run-service
```

- `--seed` takes the host **root** (or any prefix) - discovery finds the rest.
- `--discover` walks `robots.txt` → sitemap index → `sitemap-view-N.xml` →
  page hints → bootstrap routes.
- `--fast` makes it cheaper (no oracle, 3 describes, 20 objects). It does **not**
  suppress file bodies: 5 bodies per site (smallest first, each ≤1 MB) are still
  saved unless you add `--counts-only` or `--no-files`. Drop `--fast` for a
  full pass; the command above is the full one.
- `--proxy http://127.0.0.1:8080` if you want Burp in the path.
- `--sid "$SID" --token "$AURA_TOKEN"` to reuse an existing authenticated
  session (read-only; no login flow).
- Drop `--insecure` when the TLS chain validates.

Install once instead of `uv run` each time:

```bash
uv tool install .
sfdc-autoprobe --seed https://host/ --authorized --discover --insecure
```

## What it does per prefix

1. classify: Aura / LWR / Visualforce / denied / dead / non-SF
2. capture the **per-site** object map (`getConfigData`/`getCurrentApp`
   `apiNamesToKeyPrefixes` + `supportedEntities`, REST `/sobjects`, all
   `EntityDefinition` pages, `--types FILE`)
3. count matrix - one typed verdict per object, never an empty cell:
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
4. describe fields for rows>0 or PII-suggestive names
5. file layer: `ContentDocument` **and** `ContentVersion`, plus
   `Attachment`/`Document`; inventory of 5, `VersionData` or servlet fallback,
   magic-byte classification
6. history rows with `OldvalString` / `NewvalString`
7. access paths: guest identity, guest debug-mode flag, list views,
   self-registration, LWR bridge/data, Apex REST `/services/apexrest/` and
   `/apex/` (Aura included), classic read-only controllers (`getItems`,
   `getLookupItems`), `getPageComponent` document path, and the Services Data
   API version/sobjects index
8. Apex descriptors: LWR view bundles automatically; Aura via route table,
   pageLoader, captured defs (see below)
9. class-existence oracle on every discovered class - **never executes a method**
10. optional: read-only probes with `--probe-read` + `--allow-list` (Aura and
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

## Data handling - no bulk dump

| Query | What comes back | Stored |
| --- | --- | --- |
| object counts | `first:1 { totalCount edges { node { Id } } }` | count plus whether rows are actually readable (`edges`) |
| `EntityDefinition` | API names | names |
| field describe | field metadata | names |
| file layer | `ContentVersion(first:5)` metadata | id/name/size |
| record samples | `{object}(first:5)` with **all safe scalar fields** | ≤5 per object |
| file body | `VersionData` or servlet fallback for the **smallest 5**, each ≤1 MB | ≤5 bodies |
| `Attachment`/`Document` | metadata + servlet body fallback, ≤5 each | ≤5 bodies each |
| history | ≤3 objects × 3 rows, `OldvalString`/`NewvalString` | ≤9 rows |
| access paths | guest user id, list-view names/ids, Data API version/sobject names | ids, names |
| Data API | version list, sobjects index | version, count, first 10 names |

Record samples carry the object's full scalar field set (String, TextArea,
Picklist, DateTime, Date, Boolean, Currency, Double, Int, Percent, Email, Phone,
Url) - references, compounds and base64 fields are excluded, and any field the
API rejects is dropped and the query retried. Defaults: **5 records per accessible object**
and **5 file bodies per site** (each ≤1 MB), plus 9 history rows maximum.
`--samples N` changes the count.

For zero record data:

```bash
--counts-only     # no history rows, no VersionData body - counts/metadata only
```

`--counts-only` still reads `ContentVersion` metadata (names and sizes) but never
requests the body.

## Known limitations (2026-11-08)

Fixed and no longer open: count vs readability (now decided by the
same read and shown as `countable_not_readable` when refused), the
`OPERATION_TOO_LARGE` mislabel (now `cost_guardrail`), three failure shapes
sharing one verdict (now typed), and transient verdicts without retest (now
solo 3-attempt retests).

Still open:

- **The denial marker is stored as a file.** A refused `VersionData` decodes to
  the 19-byte ASCII string `There was an error.` (28 base64 chars); today it is
  written out with `kind=unknown`. It should be recorded `denied_body`.
- **Adapter-specific restrictions are not retried.** `TopicAssignment` rejects
  the plain count read with `MALFORMED_QUERY` until the query carries
  `first:1000` or an `EntityId` filter; the error text is the only hint.
- **`--fast` still saves bodies** (see the scan section above).

## Aura component definitions - automatic on tested sites

`siteforce:routerInitializer` returns the route table. `pageLoader`, called
with the correct attributes (`viewId` = route `id`, `params.viewid` = the
route `view_uuid`, `hasAttrVaringCmps:false`, `priority:"0"`, and
`aura.context.uad:false`), returns the page's component definitions. The tool
prioritizes `/` and other non-dynamic public routes, parses the response, and
only falls back to `_def` ids if that yields no methods.

Bundle discovery reads the real `auraFW/javascript/<fwuid>` and
`/s/sfsites/l/.../app.js` URLs from the page `Link` header/HTML, reuses the
loaded app id, and replays the `renderCtx` cookie. It no longer guesses
`/s/sfsites/l/x/app.js` (which returns HTTP 400).

Live check (2026-11-08): on a portal prefix the pageLoader path returned the full method list with no capture, where the older code path yielded only a handful. Class names live in `methods.csv`, not in this file.

Some sites still refuse `auraCmpDef` for the generated `_def` id. For those, a
browser capture remains the guaranteed fallback.

Capture once (browser → DevTools → Network → save HAR on the page load), then:

```bash
# one-off: replay the HAR
sfdc-autoprobe --seed https://host/prefix --authorized --insecure \
  --defs-from capture.har

# or persist it for that site - later runs need no flags
sfdc-autoprobe --seed https://host/prefix --authorized --insecure \
  --learn "host:/prefix:capture.har" --state ~/.local/state/sfdc-autoprobe/defs.json
```

A saved `auraCmpDef` bundle works the same way with `--bundles capture.js`.

## Options

| Flag | Meaning |
| --- | --- |
| `--seed URL` | start host/prefix (root is fine) |
| `--authorized` | **required** acknowledgement that you may test the target |
| `--scope FILE` | optional host allow-list; seed must be in it |
| `--discover` / `--depth N` | sitemap recursion |
| `--max-prefixes`, `--max-objects` | hard caps |
| `--budget`, `--rate`, `--timeout` | request budget, req/s, socket timeout |
| `--user-agent UA` | HTTP User-Agent (default `sfdc-autoprobe/1.0`) |
| `--sid SID` | SID cookie for an authenticated read-only run |
| `--token TOKEN` | Aura token for an authenticated Aura run |
| `--fast` | no oracle, 3 describes, 20 objects (file bodies still saved unless `--counts-only`/`--no-files`) |
| `--no-fields`, `--no-files`, `--no-oracle` | skip layers |
| `--force-files` | query `ContentVersion`/`VersionData` even at count 0 |
| `--samples N` | records/bodies saved per accessible object (default 5) |
| `--counts-only` | no record data: no history rows, no file body |
| `--defs FILE` | auraCmpDef ids (one per line) |
| `--defs-from FILE` | harvest `_def` ids from a HAR / HTML / JS |
| `--bundles FILE\|DIR` | parse saved auraCmpDef bundles offline |
| `--components FILE` | component names for `getComponent` |
| `--types FILE` | extra object API names, one per line (`#` comments) |
| `--state FILE` / `--learn HOST:/PREFIX:PATH` / `--no-state` | per-site capture registry |
| `--probe-read --allow-list F` | invoke only allow-listed read methods with `{}` (Aura/LWR) |
| `--set-debug-mode on/off` | **WRITE** one User field; requires `--scope`, off by default |
| `--compare old/matrix.csv` | remediation diff |
| `--dry-run` | gate without sending |
| `--quiet` | suppress progress; final summary only |
| `--verbose` | list findings and per-prefix errors |

## Output (per run)

```
run.json          full record (maps, counts, access, files, methods, oracle)
summary.json      counts, gaps, diff
matrix.csv        site,object,verdict,total_count,edges
methods.csv       site,class,method,classification,source
findings.json     rule-based findings
graph.json/.dot   nodes + edges
map.md            human-readable tree
diff.csv          with --compare
evidence.jsonl    every request: method,url,status,bytes,sha1
raw/              saved pages, LWR bundles, sampled file
```

Exit codes: `0` complete, `2` refused (no `--authorized`, scope mismatch,
`--probe-read` without allow-list), `3` completeness gap, `1` error.

## Safety model

- Read-only by default. The sole opt-in write is `--set-debug-mode on/off`
  (one `User.UserPreferencesUserDebugModePref` field, requires `--scope`);
  no other writes, deletes, or OTP triggers.
- Method names classified `read` / `write` / `unknown`; the deny list always wins.
  Only `read` **and** allow-listed names are ever invoked, with `{}`.
- Class existence is tested with a non-existent method name - an oracle, not an
  execution.
- Up to 5 file bodies per site, ≤1 MB each, smallest first, magic-byte
  classification.
- Debug mode is read by default (`DEBUG_MODE_ENABLED` if already on). The
  opt-in `--set-debug-mode on/off` flag calls `RecordUiController.updateRecord`
  for that single field and requires `--scope`; it is never automatic.
- `--sid` / `--token` are transport credentials only; they are never written
  to evidence. The tool does not perform a login flow.
- Every finding comes from recorded data.

The only write is explicit and scoped:

```bash
sfdc-autoprobe --seed https://host/prefix --authorized \
  --scope hosts.txt --set-debug-mode on
```

Use `--set-debug-mode off` to restore it. Without `--scope` the tool refuses
with exit `2` before sending anything.

## Development status (2026-11-08)

The typed verdict model shipped together with edge-aware counting
and solo retries for transient cells. This document keeps no
live target data: what a run finds lives in the run
directory (`run.json`, `matrix.csv`, `methods.csv`, `findings.json`), not
in the repo.

### Open items

| # | Item | Note |
| --- | --- | --- |
| 1 | `--doc-titles N` | enumerate `Title` for `ContentDocument`/`ContentVersion` up to N per site; on documents-heavy portals the titles alone separate customer identity files from assets, which five-row samples cannot do |
| 2 | Denial-marker classifier | record `denied_body` instead of saving a 19-byte `unknown` file when `VersionData` is refused |
| 3 | Model-layer reads | one read per prefix for `Network`, `ProcessDefinition`, `RecordType` developer names, `BusinessHours`, `AppMenuItem`, `Profile`, guest `User`; six reads per prefix, and on any Experience Cloud org those names expose site and workflow configuration to guests |
| 4 | Multi-context `VersionData` retry | on denial, retry the body with the community-app context harvested from the page; the guest context can deny where the community context returns the body |
| 5 | `--fast` semantics | decide whether bodies belong in a cheap pass; today they are saved unless `--counts-only`/`--no-files` |
| 6 | Scope guard | before the tool leaves this repo make `--authorized` + `--scope` mandatory |
| 7 | `--bundle-map` | defs per prefix; `--bundles` is seed-only today |
| 8 | Descriptor re-test on stubborn sites | a site may still refuse `auraCmpDef` for generated `_def` ids; retest it with the new pageLoader path |
| 9 | `TopicAssignment` retry | `first:1000` (or an `EntityId` filter) satisfies the adapter restriction; the plain read trips `MALFORMED_QUERY` |

### Invariants (do not reintroduce)

- GraphQL needs the `queryInput` envelope; `fwuid:"x"` triggers
  `clientOutOfSync`; harvest the real fwuid from
  `/s/sfsites/auraFW/javascript/<fwuid>/`.
- `apex://` class regex must not backtrack one character
  (`(?![A-Za-z0-9_/:"])`).
- History values are `OldvalString`/`NewvalString`, not `OldValue`.
- `getObjectInfo` returns `fields` as a dict, not a list.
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
- Object-type discovery stays target-derived and unfiltered
  (`apiNamesToKeyPrefixes`, `supportedEntities`, `/sobjects`,
  `EntityDefinition`, `--types FILE`); never filter back to `__c` only.
- `--sid` becomes `Cookie: sid=`; `--token` becomes `aura.token`; no login
  flow is ever performed.
- File bodies fall back to the servlet when GraphQL has no `VersionData`.
- Experience sites use `/prefix/s/` as the page root; never fetch `/prefix/`
  (it 301-loops and burns budget).
- `fwuid`, `loaded` app id and `app.js` URLs come from the page `Link` header
  or HTML; `/s/sfsites/l/x/app.js` is a wrong guess (400).
- Site-set cookies (`renderCtx`) are replayed with a minimal jar; `gql()` must
  pass `fwuid=None` so it uses the harvested value.
- Login redirects are classified `denied` before any Aura POST.
- Aura probes use `ApexActionController/ACTION$execute` and read
  `actions[0].state` plus `actions[0].error[]`, not the HTTP status; success
  detection tolerates JSON whitespace.
- When porting classifier logic: classify from the full error text with
  whitespace flattened, and count per record, not per line (textarea
  descriptions contain embedded newlines).

### Verification

Both suites pass offline against the local mock:

```
uv run python tests/test_units.py   -> 132 checks PASS
uv run python tests/test_smoke.py   -> 52 checks PASS
```

### Operational cautions

- HARs and captured bundles may contain session cookies and customer content;
  `.gitignore` excludes `*.har`, `capture*.js`, `*-cmpdef.js`.
- The tool never invokes write-classified Apex methods. The single write is
  `--set-debug-mode`, explicit and scoped. Empty-param writes against real
  Apex endpoints have created records in the past; keep write invocation
  behind `--allow-list`.
- Use `--proxy` when Burp is running.

## Tests

```bash
uv run python tests/test_smoke.py      # 52 checks, local mock, no external traffic
uv run python tests/test_units.py      # 132 checks, no network (incl. typed verdicts)
```

## Layout

```
autoprobe/                       this package
├── pyproject.toml               uv/pip metadata, console script
├── README.md                    this file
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
    ├── test_smoke.py            40 end-to-end checks, no external traffic
    └── test_units.py            119 unit checks, no network
```

Every run writes to `<--out>_<epoch>` (default `run-<host>_<epoch>`), e.g.
`--out run-hello` → `run-hello_1793972308/`. Each directory is self-contained
(`run.json`, `matrix.csv`,
`methods.csv`, `findings.json`, `graph.*`, `map.md`, `diff.csv`,
`evidence.jsonl`, `raw/`).
