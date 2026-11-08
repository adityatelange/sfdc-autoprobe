#!/usr/bin/env python3
"""sfdc-autoprobe - standalone Salesforce surface mapper (unauthenticated by default).

Stdlib only.

    uv run sfdc-autoprobe \
      --seed https://host/prefix --authorized \
      [--scope "h1,h2"] [--proxy http://127.0.0.1:8080] --insecure

Read-only by default. Apex methods are never invoked unless `--probe-read`
AND `--allow-list` are supplied. The only write is `--set-debug-mode`, which
requires `--scope` and is off by default.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .apex import class_oracle, enumerate_all, probe_reads
from .aura import defs_from_file, harvest_defs, load_lines, parse_bundles
from .state import DEFAULT_STATE, load as state_load, lookup, record, save as state_save
from .client import BudgetExceeded, Fetcher, HostNotAllowed, PrefixInfo, Run
from .discovery import bootstrap_routes, from_page, from_sitemaps
from .outputs import (build_graph, compare, completeness, findings,
                    load_baseline, write_diff, write_outputs)
from .history import history_samples
from .objects import (access_paths, counts, fields, files, sample_records,
                      set_debug_mode, site_map)
from .classify import classify


def non_negative_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected an integer, got {value!r}") from exc
    if n < 0:
        raise argparse.ArgumentTypeError(f"must be >= 0, got {n}")
    return n


def positive_int(value: str) -> int:
    n = non_negative_int(value)
    if n == 0:
        raise argparse.ArgumentTypeError("must be >= 1, got 0")
    return n


def non_negative_float(value: str) -> float:
    try:
        x = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected a number, got {value!r}") from exc
    if not math.isfinite(x) or x < 0:
        raise argparse.ArgumentTypeError(f"must be a finite number >= 0, got {x}")
    return x


def load_scope(path: str) -> set[str]:
    hosts = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        line = line.replace("https://", "").replace("http://", "").strip("/")
        hosts.add(line.split("/")[0])
    return hosts


def load_allow(path: str) -> set[str]:
    if not path:
        return set()
    names = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(line.split(".")[-1])
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", required=True)
    ap.add_argument("--scope", default="",
                    help="file of allowed hostnames (optional but recommended)")
    ap.add_argument("--authorized", action="store_true",
                    help="acknowledge you are authorised to test the target")
    ap.add_argument("--depth", type=non_negative_int, default=1)
    ap.add_argument("--max-prefixes", type=positive_int, default=10)
    ap.add_argument("--max-objects", type=non_negative_int, default=60)
    ap.add_argument("--budget", type=positive_int, default=500)
    ap.add_argument("--rate", type=non_negative_float, default=5.0,
                    help="requests/second; 0 disables throttling")
    ap.add_argument("--timeout", type=positive_int, default=20)
    ap.add_argument("--proxy", default=None)
    ap.add_argument("--user-agent", default="sfdc-autoprobe/1.0",
                    help="HTTP User-Agent (default: sfdc-autoprobe/1.0)")
    ap.add_argument("--sid", default="",
                    help="SID cookie value for an authenticated read-only run")
    ap.add_argument("--token", default="null",
                    help="Aura token for an authenticated Aura run "
                         "(default: null)")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--out", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--discover", action="store_true")
    ap.add_argument("--no-fields", action="store_true")
    ap.add_argument("--no-files", action="store_true")
    ap.add_argument("--samples", type=non_negative_int, default=5,
                    help="records/bodies saved per accessible object (default 5)")
    ap.add_argument("--counts-only", action="store_true",
                    help="no record data at all: no history rows, no file body")
    ap.add_argument("--force-files", action="store_true",
                    help="query ContentVersion/VersionData even when the count is 0")
    ap.add_argument("--no-oracle", action="store_true",
                    help="skip the class-existence oracle (fewer requests)")
    ap.add_argument("--fast", action="store_true",
                    help="preset: no oracle, 3 describes, 20 objects")
    ap.add_argument("--defs", default="",
                    help="file of auraCmpDef def ids (captured from a browser)")
    ap.add_argument("--components", default="",
                    help="file of component names to resolve via getComponent")
    ap.add_argument("--types", default="",
                    help="file of extra object API names, one per line")
    ap.add_argument("--defs-from", default="",
                    help="HAR/HTML/JS file to harvest _def ids from")
    ap.add_argument("--bundles", default="",
                    help="saved auraCmpDef bundle (file or dir) to parse offline")
    ap.add_argument("--state", default=str(DEFAULT_STATE),
                    help="per-site capture registry (default ~/.local/state/...)")
    ap.add_argument("--no-state", action="store_true",
                    help="ignore the capture registry")
    ap.add_argument("--learn", action="append", default=[],
                    metavar="HOST:PREFIX:PATH",
                    help="seed the registry from a captured bundle")
    ap.add_argument("--probe-read", action="store_true")
    ap.add_argument("--allow-list", default="")
    ap.add_argument("--set-debug-mode", choices=("on", "off"), default=None,
                    help="WRITE: set the guest user's Lightning debug-mode "
                         "preference (requires --scope; off by default)")
    ap.add_argument("--compare", default="")
    args = ap.parse_args()

    if not args.authorized:
        print("refusing: pass --authorized to confirm you may test this target",
              file=sys.stderr)
        return 2

    parsed = urlparse(args.seed)
    seed_host = parsed.netloc or (parsed.hostname or "")
    scope_host = parsed.hostname or ""
    allow_hosts = load_scope(args.scope) if args.scope else None
    if allow_hosts is not None and scope_host not in allow_hosts:
        print(f"refusing: {scope_host} not in --scope", file=sys.stderr)
        return 2
    if args.set_debug_mode and not args.scope:
        print("refusing: --set-debug-mode requires --scope", file=sys.stderr)
        return 2

    stamp = int(datetime.now(timezone.utc).timestamp())
    base = args.out if args.out else f"run-{seed_host.replace(':', '_')}"
    out = Path(f"{base}_{stamp}")
    n = 2
    while out.exists():
        out = Path(f"{base}_{stamp}-{n}")
        n += 1

    scheme = urlparse(args.seed).scheme or "https"
    f = Fetcher(out, scheme=scheme, proxy=args.proxy, insecure=args.insecure,
                timeout=args.timeout, rate=args.rate, budget=args.budget,
                dry_run=args.dry_run, allow_hosts=allow_hosts,
                user_agent=args.user_agent, sid=args.sid, token=args.token)

    seed_prefix = urlparse(args.seed).path.rstrip("/")
    run = Run(seed=args.seed)

    prefixes = [seed_prefix]
    if args.discover:
        f.bind(seed_host)
        sm_prefixes, pages = from_sitemaps(f, seed_host, seed_prefix,
                                           max_depth=args.depth)
        page_info = from_page(f, seed_host, seed_prefix)
        routes = set(page_info["routes"]) | set(
            bootstrap_routes(f, seed_host, seed_prefix))
        found = set(sm_prefixes) | set(page_info["prefixes"])
        # a route is only a prefix if the site root serves it
        for r in sorted(routes):
            found.add("/" + r.lstrip("/"))
        for p in sorted(found):
            if p and p not in prefixes:
                prefixes.append(p)
        run.notes.append(
            f"discovered {len(found)} prefixes from {len(pages)} sitemap pages; "
            f"csp={page_info['csp_hosts'][:5]}")
        run.leads += [{"type": "csp_host", "host": h}
                      for h in page_info["csp_hosts"]]
        run.leads += [{"type": "sitemap_page", "url": u} for u in pages[:50]]
    prefixes = prefixes[: args.max_prefixes]
    run.notes.append(f"prefixes: {prefixes}")

    if args.fast:
        args.no_oracle = True
        args.max_objects = min(args.max_objects, 20)
        describe_cap = 3
    else:
        describe_cap = 5

    state = {} if args.no_state else state_load(Path(args.state))
    for spec in args.learn:
        try:
            h, pfx, path = spec.rsplit(":", 2)
        except ValueError:
            print(f"bad --learn {spec!r}, want HOST:PREFIX:PATH", file=sys.stderr)
            return 2
        h = h.split(":")[0]
        pfx = "/" + pfx.strip("/") if pfx.strip("/") else ""
        body = Path(path).read_text(encoding="utf-8", errors="replace")
        record(state, h, pfx, defs=harvest_defs(body), bundles=[path])
    if not args.no_state:
        state_save(Path(args.state), state)
        reg_defs, reg_bundles = lookup(state, scope_host, seed_prefix)
    else:
        reg_defs, reg_bundles = [], []

    defs = load_lines(args.defs) + reg_defs
    if args.defs_from:
        defs += [d for d in defs_from_file(args.defs_from) if d not in defs]
    bundles = [args.bundles] if args.bundles else []
    bundles += reg_bundles
    if bundles and not args.no_state:
        record(state, scope_host, seed_prefix,
               defs=[d for d in defs], bundles=bundles)
        state_save(Path(args.state), state)
    components = load_lines(args.components)
    types = load_lines(args.types)
    allow = load_allow(args.allow_list)
    if args.probe_read and not allow:
        print("refusing: --probe-read requires --allow-list", file=sys.stderr)
        return 2

    try:
        for prefix in prefixes:
            f.bind(seed_host)
            p = PrefixInfo(host=seed_host, prefix=prefix)
            # Keep the partial record even if classify hits the budget cap.
            run.prefixes.append(p)
            try:
                classify(f, seed_host, prefix, p)
            except BudgetExceeded:
                raise
            except Exception as exc:  # noqa: BLE001
                p.tech = "error"
                p.errors.append(f"classify: {type(exc).__name__}: {exc}")
            print(f"[/{prefix.strip('/')}] tech={p.tech} {p.org or ''}",
                  flush=True)

            if p.tech == "aura":
                try:
                    objects = site_map(f, prefix, p, extra_names=types)
                    counts(f, prefix, objects, p, max_objects=args.max_objects)
                    access_paths(f, prefix, p,
                                 include_records=not args.counts_only)
                    if args.set_debug_mode:
                        set_debug_mode(f, prefix, p,
                                       args.set_debug_mode == "on")
                    if not args.counts_only:
                        history_samples(f, prefix, p)
                        sample_records(f, prefix, p, n=args.samples)
                    if not args.no_fields:
                        fields(f, prefix, p, max_describe=describe_cap)
                    if not args.no_files:
                        files(f, prefix, p, force=args.force_files,
                              body=not args.counts_only,
                              bodies=max(0, args.samples))
                except BudgetExceeded:
                    raise
                except Exception as exc:  # noqa: BLE001
                    p.errors.append(f"objects: {type(exc).__name__}: {exc}")

            if p.tech == "aura" and bundles and prefix == seed_prefix:
                p.methods.extend(parse_bundles(bundles))
                p.methods = list({(m.cls, m.method): m
                                  for m in p.methods}.values())

            if p.tech in ("aura", "lwr", "vf"):
                try:
                    enumerate_all(f, seed_host, prefix, p,
                                  defs=defs, components=components)
                    if p.methods and not args.no_oracle:
                        class_oracle(f, prefix, p, max_classes=10)
                except BudgetExceeded:
                    raise
                except Exception as exc:  # noqa: BLE001
                    p.errors.append(f"apex: {type(exc).__name__}: {exc}")

            if args.probe_read and allow:
                try:
                    probe_reads(f, seed_host, prefix, p, allow)
                except Exception as exc:  # noqa: BLE001
                    p.errors.append(f"probe: {type(exc).__name__}")

    except HostNotAllowed as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except BudgetExceeded as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        run.notes.append(f"budget exhausted: {exc}")

    run.requests = f.requests
    graph = build_graph(run)
    findings(run)
    gaps = completeness(run)
    write_outputs(run, graph, out)

    diff_summary = None
    if args.compare:
        diff_summary = write_diff(compare(run, load_baseline(args.compare)), out)

    (out / "summary.json").write_text(json.dumps({
        "seed": run.seed, "requests": run.requests,
        "prefixes": [{"key": p.key, "tech": p.tech, "objects": len(p.objects),
                      "methods": len(p.methods)} for p in run.prefixes],
        "findings": len(run.findings), "gaps": gaps, "diff": diff_summary,
    }, indent=2))

    print(f"\nrequests={run.requests} prefixes={len(run.prefixes)} "
          f"findings={len(run.findings)}")
    if diff_summary:
        print("diff: " + ", ".join(f"{k}={v}" for k, v in diff_summary.items()))
    for g in gaps:
        print(f"GAP {g}")
    print(f"out={out}")
    return 0 if not gaps else 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
