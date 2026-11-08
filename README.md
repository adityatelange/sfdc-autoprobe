# sfdc-autoprobe

Standalone Salesforce Experience Cloud surface mapper. Unauthenticated by
default; optional read-only `--sid` / `--token` reuses an existing session.
Stdlib only.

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
- `--fast` makes it cheaper (no oracle, 3 describes, 20 objects). Drop it for a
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
3. count matrix - one verdict per object, never an empty cell
   (`n` / `0` / `not_in_schema` / `no_access`)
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
| object counts | `first:1 { totalCount }` - **no nodes** | count only |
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

## Why Aura needs one captured HAR (and cannot be fully automatic)

Three facts, verified on the live sites:

1. **The route table is reachable.** `siteforce:routerInitializer` returns 13
   routes with `view_uuid`, `event`, `themeLayoutType`, `is_public`.
2. **`pageLoader` was refused with the original attribute shape.** The request
   has since been corrected against public research: `viewId` is the route
   `id` (not `view_uuid`), `params.viewid` is the view UUID, and
   `hasAttrVaringCmps:false` plus `priority:"0"` are required (with
   `aura.context.uad:false`). The tool now sends that shape automatically.
3. **The page def id is browser-issued.** The site only serves
   `auraCmpDef` for `sitelayout://siteforce-generatedpage-<uuid>.c<N>`, and the
   `<N>` is minted at render time. 80 combinations (`<uuid>.c1…c60` across both
   route UUIDs) plus 4 descriptor variants all returned
   `componentDefLoaderError`.

Consequence: **LWR is fully automatic; a captured Aura def remains the
guaranteed path.** Without one an Aura prefix may report only 3 framework
references; with one the same run reports the real surface. If the corrected
`pageLoader` shape succeeds on a site, no capture is needed there.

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
| `--fast` | no oracle, 3 describes, 20 objects |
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

## Output (per run)

```
run.json          full record (maps, counts, access, files, methods, oracle)
summary.json      counts, gaps, diff
matrix.csv        site,object,verdict,total_count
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
- One file body per site, ≤1 MB, magic-byte classification.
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

## Tests

```bash
uv run python tests/test_smoke.py      # 40 checks, local mock, no external traffic
uv run python tests/test_units.py      # 108 checks, no network
```

## Layout

```
autoprobe/                 the scanner (this package)
├── pyproject.toml         uv/pip metadata, console script
├── README.md              this file
├── .gitignore
├── src/autoprobe/
│   ├── cli.py             arguments + orchestration
│   ├── http.py            stdlib transport: proxy, TLS, rate, budget, evidence
│   ├── client.py          Fetcher: Aura + GraphQL helpers, method classifier
│   ├── discovery.py       robots, sitemaps, routes, LWR views
│   ├── classify.py        prefix verdict: aura | lwr | vf | denied | dead
│   ├── objects.py         object map, count matrix, fields, file layer
│   ├── history.py         typed history rows (OldvalString/NewvalString)
│   ├── aura.py            route table, pageLoader, def fetch, bundle parse
│   ├── apex.py            descriptors, class oracle, allow-listed reads
│   ├── outputs.py         graph, matrix/methods csv, findings, diff
│   └── state.py           per-site capture registry
└── tests/
    ├── mock_server.py     local Experience Cloud mock
    ├── test_smoke.py      40 end-to-end checks, no external traffic
    └── test_units.py      108 unit checks, no network
├── legacy/                    older one-off scripts, not part of the package
└── bin/                       shared venv (python, uv tooling)
```

Every run writes to `<--out>_<epoch>` (default `run-<host>_<epoch>`), e.g.
`--out run-hello` → `run-hello_1793972308/`. Each directory is self-contained
(`run.json`, `matrix.csv`,
`methods.csv`, `findings.json`, `graph.*`, `map.md`, `diff.csv`,
`evidence.jsonl`, `raw/`).
