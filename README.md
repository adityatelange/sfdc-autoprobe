<div align="center">

![](docs/sfdc-autoprobe-logo.svg)

# sfdc-autoprobe

[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**An unauthenticated surface mapper for Salesforce Experience Cloud sites.**

</div>

Point it at a Salesforce community/site. It finds every page prefix it can
reach, works out what the **guest** (not-logged-in) user is allowed to see,
and writes up what it found, with a saved request behind every claim.

It is **read-only by default**. It never logs in for you, and it never runs
a method that could change data.

> **Use it only where you're allowed to.** Authorized engagements, bug
> bounty programs that permit this kind of scanning, CTFs, and your own
> Salesforce orgs. See [Responsible use](#responsible-use).

## Contents

- [What it finds](#what-it-finds)
- [Install](#install)
- [Quick start](#quick-start)
- [Common options](#common-options)
- [What a run writes out](#what-a-run-writes-out)
- [Staying safe](#staying-safe)
- [Responsible use](#responsible-use)
- [Tests](#tests)
- [References](#references)
- [License](#license)

## What it finds

Experience Cloud sites often expose more to the guest user than their owners
expect: the data API behind a "login required" page frequently still answers
without a login, and object permissions drift from what the UI suggests.
sfdc-autoprobe automates the check a careful tester would do by hand.

For each prefix it reaches, a run gives you:

- **what the prefix is**: Aura, LWR, Visualforce, denied, dead, or not
  Salesforce;
- **which objects the guest can see**: a list pulled from the site itself,
  with one plain verdict per object (readable, empty, blocked, not present,
  and so on, but never a blank);
- **a sample of readable records and their fields**, capped so it samples
  rather than dumps;
- **a file inventory**: documents and attachments, with a few small bodies
  downloaded and identified;
- **the Apex/Aura methods the site exposes**, each tagged read / write /
  unknown (it only ever checks that a class *exists*; it never runs a
  method);
- **access paths**: guest identity, list views, self-registration, Apex
  REST, and which APIs answer;
- **findings**, each one backed by a request recorded in `evidence.jsonl`.

The exact verdict codes and per-layer mechanics live in
[AGENTS.md](AGENTS.md#what-a-run-collects).

## Install

Needs Python 3.10+. The only dependencies are `rich` and `rich-argparse`;
everything else (HTTP, TLS, proxying) is Python standard library.

```bash
# install the command straight from the repo
uv tool install git+https://github.com/adityatelange/sfdc-autoprobe

# or run it from a local clone
git clone https://github.com/adityatelange/sfdc-autoprobe
cd sfdc-autoprobe
uv run sfdc-autoprobe --help
```

## Quick start

Point it at a host, let it find the other prefixes, and probe login-gated
ones whose backend might still answer:

```bash
sfdc-autoprobe --seed https://site.com --discover --probe-denied
```

That's the baseline. `--probe-denied` catches the most common Experience
Cloud mistake, a login page sitting in front of a data API that still runs
unauthenticated, and raises a High-severity `LOGIN_GATED_AURA` finding when
it happens. Everything stays read-only.

By default there is **no request cap**: the run goes until it finishes or you
stop it (Ctrl-C keeps whatever it collected so far). The scope is locked to
the seed host unless you widen it with `--scope`.

Run `sfdc-autoprobe --help` for the full, grouped option list.

## Common options

| Flag | What it does |
| --- | --- |
| `--seed URL` | the host (or host/prefix) to start from (**required**) |
| `--discover` | find more prefixes via robots, sitemaps, and page routes |
| `--probe-denied` | on a login-gated prefix, try one request; promote it if it answers |
| `--scope "h1,h2"` | allow discovery to reach other hosts (default: seed host only) |
| `--budget N` | stop after N requests (default `0` = no cap) |
| `--rate R` | throttle to R requests/second (default 5) |
| `--workers N` | scan N prefixes in parallel (default 1) |
| `--proxy URL` | route through a proxy, e.g. Burp at `http://127.0.0.1:8080` |
| `--insecure` | skip TLS certificate checks |
| `--fast` | quicker pass: no class oracle, fewer describes/objects, file metadata only |
| `--sid SID` `--token TOKEN` | reuse an existing session for read-only requests (never logs in) |
| `--samples N` | rows saved per readable object (default 5) |
| `--dump-all` | **bulk** sample every readable object and all its rows (off by default) |
| `--compare old/matrix.csv` | diff this run against a previous one |
| `--out NAME` | name the output directory |

This is the short list. There are more flags for skipping layers, Aura
component capture, and opt-in probing; see `sfdc-autoprobe --help` for all of
them, and [AGENTS.md](AGENTS.md) for what each layer does.

## What a run writes out

Every run creates its own directory, `run-<host>_<epoch>/`. The key files:

| File | What's in it |
| --- | --- |
| `report.html` | the human report: findings plus all collected evidence |
| `run.json` | the canonical record; every other file is derived from it |
| `matrix.csv` | one row per object: verdict, count, readable rows |
| `methods.csv` | discovered methods and their read/write/unknown tag |
| `findings.json` | the findings on their own |
| `map.md` | a quick human-readable tree of the run |
| `evidence.jsonl` | every request made, with status, size, and a hash |
| `command.txt` | the exact command (secrets redacted), written first |
| `summary.json` | top-level counts, gaps, and any `--compare` diff |
| `raw/` | saved pages, bundles, and sampled file bodies |

`report.html`, `run.json`, and `raw/` can contain real data from the target,
so treat them as sensitive. In the report, record samples are **masked and
collapsed**: field names show, values hide behind a toggle.

Exit codes: `0` done, `2` refused (e.g. scope mismatch), `3` finished with a
completeness gap, `1` error, `130` interrupted with Ctrl-C.

## Staying safe

- **Read-only by default.** No writes, no deletes, no OTP triggers.
- **It never logs in.** `--sid` / `--token` only *reuse* a session you
  already have, and are never written to evidence.
- **It never runs a method.** Class existence is tested with a made-up method
  name, so nothing executes.
- **Sampling is bounded** (5 records per object, the first 10 objects, 5
  small file bodies) unless you deliberately pass `--dump-all`.

The one and only write is explicit and must be scoped:

```bash
sfdc-autoprobe --seed https://host/prefix --scope "host.example.com" \
  --set-debug-mode on     # use "off" to restore it
```

`--set-debug-mode` toggles a single guest debug-mode field. Without `--scope`
the tool refuses and exits before sending anything. The full safety model is
in [AGENTS.md](AGENTS.md).

## Responsible use

Run this only against systems you own or are explicitly authorized to test:
a signed engagement, a bug bounty program's in-scope assets, your own
Salesforce org or sandbox, or a CTF target. Even read-only scanning sends
real traffic to someone else's infrastructure, so respect `--rate`,
`--budget`, and the scope you were given. The maintainers accept no liability
for misuse; see [LICENSE](LICENSE).

## Tests

Both suites run offline against a local mock, with no external traffic:

```bash
uv run python tests/test_smoke.py      # 66 end-to-end checks
uv run python tests/test_units.py      # 238 unit checks
```

Run them before and after any change. See [AGENTS.md](AGENTS.md) for the
module layout, invariants, and development status.

## References

Background on Salesforce / Experience Cloud enumeration and testing:

- [Salesforce enumeration index](https://www.enumerated.ie/index/salesforce) (enumerated.ie)
- [Salesforce penetration testing fundamentals](https://projectblack.io/blog/salesforce-penetration-testing-fundamentals/) (projectblack.io)

## License

GPL-3.0-only. See [LICENSE](LICENSE).
