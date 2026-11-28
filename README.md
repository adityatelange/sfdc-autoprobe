# sfdc-autoprobe

[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**A standalone, unauthenticated surface mapper for Salesforce Experience
Cloud sites.**

Point it at a community/site host and it classifies every reachable prefix
(Aura / LWR / Visualforce / denied / dead), builds the guest-accessible
object map, counts and samples what the guest user can actually read,
pulls field descriptors, inventories files, walks Apex/Aura method
surfaces, and raises findings - all read-only by default, with evidence
for every claim it makes.

No login flow is ever performed. An optional `--sid` / `--token` lets you
*reuse* an existing authenticated session for read-only requests; the tool
never authenticates on your behalf and the only write path
(`--set-debug-mode`) is explicit, scoped, and off by default.

> **Use responsibly.** This tool is for authorized security testing -
> engagements you have permission to run, bug bounty programs that permit
> this kind of enumeration, CTFs, and your own infrastructure. See
> [Safety model](#safety-model) and [Legal / responsible use](#legal--responsible-use).

## Table of contents

- [Why](#why)
- [Install](#install)
- [Quick start](#quick-start)
- [What it does per prefix](#what-it-does-per-prefix)
- [Data handling - no bulk dump](#data-handling--no-bulk-dump)
- [Aura component definitions](#aura-component-definitions--automatic-on-tested-sites)
- [Options](#options)
- [Output (per run)](#output-per-run)
- [Safety model](#safety-model)
- [Legal / responsible use](#legal--responsible-use)
- [Tests](#tests)
- [Contributing](#contributing)
- [License](#license)

## Why

Salesforce Experience Cloud (formerly Community Cloud) sites routinely
expose more to the **guest** user than their owners realize: the Aura/LWR
data APIs behind a "login required" page frequently still answer
unauthenticated, object permissions drift from what the page UI implies,
and classic read-only controllers (`getItems`, `getLookupItems`) are easy
to miss in a manual review. `sfdc-autoprobe` automates the enumeration a
careful tester would do by hand - consistently, with every request logged
as evidence - so you spend your time triaging findings instead of
replaying Aura actions in Burp.

## Install

Requires Python 3.10+. Dependencies are `rich` and `rich-argparse` only -
stdlib for everything else (HTTP, TLS, proxying).

```bash
# install the console script directly from the repo
uv tool install git+https://github.com/adityatelange/sfdc-autoprobe
sfdc-autoprobe --seed https://site.com --discover --probe-denied

# or, from a local clone
git clone https://github.com/adityatelange/sfdc-autoprobe
cd sfdc-autoprobe
uv run sfdc-autoprobe --seed https://site.com --discover --probe-denied
```

## Quick start

The baseline run - host root, discover the rest, and probe login-gated
prefixes whose Aura backend may still answer:

```bash
sfdc-autoprobe --seed https://site.com --discover --probe-denied
```

`--probe-denied` is what catches the single most common Experience Cloud
misconfiguration: the login **page** is gated (401/403/redirect) but the
Aura data API behind it still executes unauthenticated. On a denied prefix
it fires one `getConfigData` probe; if the backend answers, the prefix is
promoted and fully enumerated, raising a High-severity `LOGIN_GATED_AURA`
finding. It stays read-only. Add `--scope` if `--discover` may reach hosts
beyond the seed that you are authorized to test, and `--budget N` for a
hard request cap.

The full-featured form, with explicit depth, caps, rate, and output dir:

```bash
uv run sfdc-autoprobe \
  --seed https://service.example.com/ \
  --discover --depth 3 --max-prefixes 25 --probe-denied \
  --max-objects 40 --budget 900 --rate 5 \
  --insecure \
  --out run-service
```

- `--seed` takes the host **root** (or any prefix) - discovery finds the rest.
- There is **no request budget by default**: runs go until the operator stops
  them (SIGINT keeps partial results). Pass `--budget N` only when you want a
  hard cap; exhausting an explicitly set cap still exits `3` with a
  completeness gap, while a budgetless run never truncates on its own.
- `--discover` walks `robots.txt` -> sitemap index -> `sitemap-view-N.xml` ->
  page hints -> bootstrap routes.
- `--fast` makes it cheaper (no oracle, 3 describes, 20 objects). It does **not**
  suppress file bodies: 5 bodies per site (smallest first, each ≤1 MB) are still
  saved unless you add `--counts-only` or `--no-files`. Drop `--fast` for a
  full pass; the command above is the full one.
- `--proxy http://127.0.0.1:8080` if you want Burp in the path.
- `--sid "$SID" --token "$AURA_TOKEN"` to reuse an existing authenticated
  session (read-only; no login flow).
- Drop `--insecure` when the TLS chain validates.

## What it does per prefix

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
   pageLoader, captured defs (see below)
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

## Data handling - no bulk dump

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

For zero record data:

```bash
--counts-only     # no history rows, no VersionData body - counts/metadata only
```

`--counts-only` still reads `ContentVersion` metadata (names and sizes) but never
requests the body.

## Aura component definitions - automatic on tested sites

The route table comes from `siteforce:routerInitializer`; `pageLoader` then
returns each page's component definitions. The tool prioritizes `/` and other
non-dynamic public routes, parses the response, and only falls back to `_def`
ids if that yields no methods.

Some sites still refuse `auraCmpDef` for the generated `_def` id. For those, a
browser capture remains the guaranteed fallback.

Capture once (browser → DevTools → Network → save HAR on the page load), then:

```bash
# one-off: replay the HAR
sfdc-autoprobe --seed https://host/prefix --insecure \
  --defs-from capture.har

# or persist it for that site - later runs need no flags
sfdc-autoprobe --seed https://host/prefix --insecure \
  --learn "host:/prefix:capture.har" --state ~/.local/state/sfdc-autoprobe/defs.json
```

A saved `auraCmpDef` bundle works the same way with `--bundles capture.js`.

## Options

| Flag | Meaning |
| --- | --- |
| `--seed URL` | start host/prefix (root is fine) |
| `--scope "h1,h2"` | host entries the target may reach; free-text, comma-separated. `example.com` includes its subdomains, `*.example.com` also works, `=host.example.com` is exact-only. Default: seed host alone. |
| `--discover` / `--depth N` | sitemap recursion |
| `--max-prefixes`, `--max-objects` | hard caps |
| `--budget N` | hard request cap; `0` (default) = no cap, run until you stop it; a truncated run exits `3` with a completeness gap only when you set a cap |
| `--rate`, `--timeout` | req/s, socket timeout |
| `--user-agent UA` | HTTP User-Agent (default `sfdc-autoprobe/1.0`) |
| `--sid SID` | SID cookie for an authenticated read-only run |
| `--token TOKEN` | Aura token for an authenticated Aura run |
| `--fast` | no oracle, 3 describes, 20 objects, no file-body downloads (metadata only) |
| `--doc-titles N` | enumerate up to N `ContentDocument` titles (metadata) |
| `--no-model` | skip the model layer reads |
| `--no-fields`, `--no-files`, `--no-oracle` | skip layers |
| `--force-files` | query `ContentVersion`/`VersionData` even at count 0 |
| `--samples N` | rows saved per accessible object (default 5; file bodies default 5 too) |
| `--dump-all` | sample records from **every** readable object (no 10-object cap), file objects included, **all rows** unless `--samples` caps them - a deliberate bulk dump, off by default |
| `--counts-only` | no record data: no history rows, no file body |
| `--defs FILE` | auraCmpDef ids (one per line) |
| `--defs-from FILE` | harvest `_def` ids from a HAR / HTML / JS |
| `--bundles FILE\|DIR` | parse saved auraCmpDef bundles offline |
| `--components FILE` | component names for `getComponent` |
| `--types FILE` | extra object API names, one per line (`#` comments) |
| `--state FILE` / `--learn HOST:/PREFIX:PATH` / `--no-state` | per-site capture registry |
| `--probe-denied` | one `getConfigData` on a login-gated prefix; a live reply promotes it to a full pass |
| `--probe-read --allow-list F` | invoke only allow-listed read methods with `{}` (Aura/LWR) |
| `--set-debug-mode on/off` | **WRITE** one User field; requires `--scope`, off by default |
| `--compare old/matrix.csv` | remediation diff |
| `--graph` | also write `graph.json`/`graph.dot` (off by default) |
| `--dry-run` | gate without sending |
| `--quiet` | suppress progress; final summary only |
| `--verbose` | list findings and per-prefix errors |

## Output (per run)

`run.json` is the **canonical record** (carries `schema_version`, the redacted
`command`, `started_at`, and every prefix/object/method/access/file/finding).
Every other default file is a projection of it; `Run.from_dict` reconstructs the
model so a run can be re-derived from `run.json` alone.

```
run.json          canonical record (schema_version, command, maps, counts,
                  access, files, methods, findings, oracle)
report.html       human report - findings + the full collected evidence:
                  object matrix, record samples (masked), fields, file
                  inventory, model layer, access paths, home URLs, methods
summary.json      counts, command, gaps, diff
matrix.csv        site,org,object,verdict,total_count,edges,note
methods.csv       site,tech,class,method,classification,source
findings.json     rule-based findings
map.md            human-readable tree
command.txt       the redacted invocation (written first, crash-safe)
evidence.jsonl    every request: n,at,method,url,status,bytes,sha1
raw/              saved pages, LWR bundles, sampled bodies, samples-<obj>.json
diff.csv          with --compare (state tally is in summary.json["diff"])
graph.json/.dot   nodes + edges - only with --graph
```

`report.html` carries the **evidence behind each verdict**, not just the
verdicts: record samples are rendered **masked and collapsed** (field names and
counts visible; values behind a toggle), so the report - like `run.json` and
`raw/` - is sensitive and should be handled accordingly. `graph.json`/`graph.dot`
are **opt-in** (`--graph`); nothing reads them by default. `diff-summary.json` is
no longer written - its state tally lives in `summary.json["diff"]`.

Every run writes to `<--out>_<epoch>` (default `run-<host>_<epoch>`), e.g.
`--out run-hello` → `run-hello_1793972308/`. Each directory is self-contained.

Exit codes: `0` complete, `2` refused (scope mismatch,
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
sfdc-autoprobe --seed https://host/prefix \
  --scope "127.0.0.1" --set-debug-mode on
```

Use `--set-debug-mode off` to restore it. Without `--scope` the tool refuses
with exit `2` before sending anything.

## Legal / responsible use

Run this only against systems you own, or are explicitly authorized to
test (a signed engagement, a bug bounty program's in-scope assets, your
own Salesforce org/sandbox, or a CTF target). Unauthenticated enumeration
of a live site still generates real traffic against someone else's
infrastructure - respect `--rate`, `--budget`, and the scope you're given.
The maintainers accept no liability for misuse; see [LICENSE](LICENSE).

## Tests

Both suites pass offline against the local mock - no external traffic:

```bash
uv run python tests/test_smoke.py      # 66 end-to-end checks
uv run python tests/test_units.py      # 238 unit checks, no network
```

Run them before and after any change. See [AGENTS.md](AGENTS.md) for the
full module layout, invariants, and development status.

## Contributing

Issues and PRs are welcome. Before opening one:

1. Run both test suites (above) - they must pass before and after your change.
2. Read [AGENTS.md](AGENTS.md) for the hard invariants (GraphQL envelope
   quirks, history field names, classifier rules, etc.) that have caused
   regressions before and must not be reintroduced.
3. Keep new network calls read-only unless explicitly adding to the one
   write path, and gate anything new behind a flag, not a default.
4. Runs may contain live target data (`run-*` directories, HARs, captured
   bundles) - these are gitignored; never commit them.

## License

GPL-3.0-only - see [LICENSE](LICENSE).
