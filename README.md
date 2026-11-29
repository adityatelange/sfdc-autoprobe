<div align="center">

![](docs/sfdc-autoprobe-logo.svg)

# sfdc-autoprobe

[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

</div>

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
- [What it does](#what-it-does)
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

Experience Cloud sites routinely expose more to the **guest** user than
their owners realize - the data API behind a "login required" page often
still answers unauthenticated, and object permissions drift from what the
UI implies. `sfdc-autoprobe` automates the enumeration a careful tester
would do by hand, logs every request as evidence, and hands you findings to
triage instead of Aura actions to replay in Burp.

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

Point it at a host, let it discover the rest, and probe login-gated
prefixes whose backend may still answer:

```bash
sfdc-autoprobe --seed https://site.com --discover --probe-denied
```

That's the whole baseline. `--probe-denied` catches the most common
Experience Cloud misconfiguration - a gated login **page** in front of a
data API that still executes unauthenticated - and raises a High-severity
`LOGIN_GATED_AURA` finding when it does. Everything stays read-only.

There is **no request budget by default**; the run goes until it finishes or
you stop it (Ctrl-C keeps partial results). Add `--budget N` for a hard cap,
and `--scope` if discovery may reach hosts beyond the seed.

Common additions:

| Add | When |
| --- | --- |
| `--scope "h1,h2"` | discovery may reach other in-scope hosts |
| `--budget 900` | you want a hard request cap |
| `--rate 5` | throttle to 5 req/s |
| `--proxy http://127.0.0.1:8080` | route through Burp |
| `--sid "$SID" --token "$AURA_TOKEN"` | reuse an existing session (read-only) |
| `--insecure` | the TLS chain doesn't validate |
| `--fast` | cheaper pass (no oracle, fewer describes/objects, metadata-only files) |
| `--out run-service` | name the output directory |

See [Options](#options) for the full list.

## What it does

![sfdc-autoprobe run pipeline](docs/pipeline.svg)

With `--discover`, it first maps the target's surface - walking `robots.txt`
→ sitemap index → `sitemap-view-N.xml` → page hints → bootstrap routes to
find every prefix to probe. Then, for each one, a run gives you:

- **a classification** - Aura / LWR / Visualforce / denied / dead / non-SF;
- **the guest-accessible object map** - every object type the site advertises,
  derived from the target itself (not a wordlist, though `--types FILE` adds
  one);
- **a count matrix** - one typed verdict per object (readable count, empty,
  countable-but-not-readable, out-of-schema, needs-context, and so on), so no
  cell is ever silently blank;
- **field descriptors** for objects with rows or PII-suggestive names;
- **a file inventory** - `ContentDocument`/`ContentVersion`, `Attachment`,
  `Document`, with up to 5 bodies pulled (≤1 MB each, magic-byte classified);
- **the method surface** - Apex/Aura descriptors, with a class-existence oracle
  that **never executes a method**;
- **access paths** - guest identity, list views, self-registration, Apex REST,
  classic read-only controllers, Data API and SOAP reachability;
- **findings** - every one backed by a recorded request in `evidence.jsonl`.

The exact verdict codes, the GraphQL/`getItems` fallback mechanics, and the
per-layer details live in [AGENTS.md](AGENTS.md#what-a-run-collects).

Tune the depth with `--fast` (cheaper), `--no-model` / `--no-fields` /
`--no-files` / `--no-oracle` (skip a layer), `--doc-titles N`, and
`--max-objects` (cap how many objects are probed).

## Data handling - no bulk dump

By default the tool samples, it does not exfiltrate. The caps:

- **5 records** per object, from the **first 10 readable objects** (file
  objects excluded), safe scalar fields only;
- **5 file bodies** per site, smallest first, **≤1 MB** each;
- **9 history rows** maximum.

`--samples N` changes the per-object row count, and `--counts-only` keeps
record and body data out entirely (metadata still read). `--dump-all` is the
deliberate opt-in that lifts the caps - every readable object, all rows - and
is off by default.

The full per-query breakdown (exactly what is requested and what is stored for
each layer) is in [AGENTS.md](AGENTS.md#data-handling---full-breakdown).

## Aura component definitions - automatic on tested sites

On most sites the tool walks the route table and `pageLoader` to pull each
page's component definitions automatically - no setup needed.

A few sites still refuse the generated definition ids. For those, a browser
capture is the guaranteed fallback: capture once (browser → DevTools →
Network → save HAR on the page load), then replay or persist it:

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

## License

GPL-3.0-only - see [LICENSE](LICENSE).
