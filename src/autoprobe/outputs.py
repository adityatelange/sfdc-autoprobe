"""Graph assembly, findings rules and output writers."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .apex import ORACLE_KNOWN_STATES
from .client import Run

VERDICTS = {"n", "0", "not_in_schema", "no_access", "error"}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def load_baseline(path: str) -> dict[tuple[str, str], tuple[str, int | None]]:
    """Read a previous matrix.csv into {(site, object): (verdict, count)}."""
    import csv as _csv
    out: dict[tuple[str, str], tuple[str, int | None]] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in _csv.DictReader(fh):
            c = row.get("total_count", "")
            out[(row["site"], row["object"])] = (
                row.get("verdict", ""), int(c) if c not in ("", None) else None)
    return out


def compare(run: Run, baseline: dict) -> list[dict]:
    """Diff the current matrix against a previous run.

    States: still_open | fixed_or_closed | regressed | unchanged_secure |
    new_check | not_tested_now.
    """
    cur: dict[tuple[str, str], tuple[str, int | None]] = {}
    for p in run.prefixes:
        for o, v in p.objects.items():
            cur[(p.key, o)] = (v.verdict, v.count)

    rows: list[dict] = []
    for key in sorted(set(cur) | set(baseline)):
        site, obj = key
        b_v, b_c = baseline.get(key, (None, None))
        c_v, c_c = cur.get(key, (None, None))
        if c_v is None:
            state = "not_tested_now"
        elif b_v is None:
            state = "new_check"
        elif (b_c or 0) > 0 and (c_c or 0) > 0:
            state = "still_open"
        elif (b_c or 0) > 0 and not (c_c or 0):
            state = "fixed_or_closed"
        elif not (b_c or 0) and (c_c or 0) > 0:
            state = "regressed"
        else:
            state = "unchanged_secure"
        rows.append({"site": site, "object": obj,
                     "baseline_verdict": b_v, "baseline_count": b_c,
                     "current_verdict": c_v, "current_count": c_c,
                     "state": state})
    return rows


def write_diff(rows: list[dict], out: Path) -> dict:
    import csv as _csv
    with (out / "diff.csv").open("w", newline="", encoding="utf-8") as fh:
        w = _csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else
                            ["site", "object", "state"])
        w.writeheader()
        w.writerows(rows)
    summary: dict[str, int] = {}
    for r in rows:
        summary[r["state"]] = summary.get(r["state"], 0) + 1
    (out / "diff-summary.json").write_text(json.dumps(summary, indent=2))
    return summary


def build_graph(run: Run) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(nid: str, ntype: str, **attrs) -> str:
        nodes.setdefault(nid, {"id": nid, "type": ntype, **attrs})
        return nid

    def edge(a: str, b: str, rel: str, **attrs) -> None:
        edges.append({"from": a, "to": b, "rel": rel, **attrs})

    for p in run.prefixes:
        h = node(f"host:{p.host}", "host")
        pf = node(f"prefix:{p.key}", "prefix", tech=p.tech, status=p.status,
                  title=p.title)
        edge(h, pf, "has_prefix")
        if p.org or p.network:
            site = node(f"site:{p.key}", "site", org=p.org,
                        network=p.network, site_prefix=p.site_prefix)
            edge(pf, site, "serves")

        for o, v in p.objects.items():
            on = node(f"object:{o}", "object", object=o)
            edge(pf, on, "matrix_cell", verdict=v.verdict, count=v.count)
            if v.verdict == "n":
                node(f"data:{o}", "data", object=o)
                edge(on, f"data:{o}", "has_rows", count=v.count)

        for m in p.methods:
            cn = node(f"class:{m.cls}", "class", cls=m.cls)
            edge(pf, cn, "exposes")
            if m.method:
                mn = node(f"method:{m.cls}.{m.method}", "method",
                          cls=m.cls, method=m.method,
                          classification=m.classification)
                edge(cn, mn, "declares", source=m.source)

        for path, val in p.access.items():
            if path in ("fields", "class_oracle", "read_probes"):
                continue
            an = node(f"access:{p.key}{path}", "access_path", path=path,
                      value=str(val)[:100])
            edge(pf, an, "access")

        if p.files.get("sampled_id"):
            fn = node(f"file:{p.files['sampled_id']}", "file",
                      name=p.files.get("sampled_name"),
                      bytes=p.files.get("sampled_bytes"),
                      kind=p.files.get("kind"))
            edge(pf, fn, "samples_file")

    return {"nodes": list(nodes.values()), "edges": edges}


def findings(run: Run) -> list[dict]:
    out: list[dict] = []

    for p in run.prefixes:
        if p.tech in ("", "unknown"):
            out.append({"rule": "PREFIX_UNCLASSIFIED", "severity": "Medium",
                        "where": p.key, "detail": "no tech verdict"})
        if p.tech == "aura" and p.map_source in ("", "none"):
            out.append({"rule": "MISSING_MAP", "severity": "High",
                        "where": p.key, "detail": "aura open, no object map"})

        for o, v in p.objects.items():
            if v.verdict == "n" and (v.count or 0) > 0:
                sev = "High"
                if o in ("ContentVersion", "ContentDocument"):
                    kind = p.files.get("kind")
                    if kind in ("jpeg", "png", "gif", "bmp", "webp/wav") \
                            and (v.count or 0) <= 5:
                        sev = "Low"
                    else:
                        sev = "Critical"
                elif o in ("Cardamom_Document__c", "Cardamom_Document__History"):
                    sev = "Critical"
                out.append({"rule": "GUEST_ROWS", "severity": sev,
                            "where": p.key, "object": o,
                            "count": v.count,
                            "detail": f"guest totalCount={v.count}"})
            if v.verdict == "no_access" and v.note == "OPERATION_TOO_LARGE":
                out.append({"rule": "PERMISSION_NO_ROW", "severity": "Medium",
                            "where": p.key, "object": o,
                            "detail": "object addressable by guest, >100k rows"})

        write_methods = [m for m in p.methods
                          if m.classification == "write"
                          and (m.method or "").strip()]
        if write_methods:
            out.append({"rule": "GUEST_WRITE_METHODS", "severity": "High",
                        "where": p.key,
                        "count": len(write_methods),
                        "detail": ", ".join(
                            f"{m.cls}.{m.method}" for m in write_methods[:12])})

        oracle = p.access.get("class_oracle") or {}
        if isinstance(oracle, dict):
            unknown = sorted(c for c, s in oracle.items()
                             if s not in ORACLE_KNOWN_STATES)
            if unknown:
                out.append({"rule": "ORACLE_UNKNOWN_RESPONSE",
                            "severity": "Medium", "where": p.key,
                            "count": len(unknown),
                            "detail": "non-definitive oracle result for: "
                                      + ", ".join(
                                          f"{c}={oracle[c]}"
                                          for c in unknown[:12])})

        if p.access.get("debug_mode") == "enabled":
            detail = ("guest user has Lightning debug mode enabled; error "
                      "responses may leak stack traces/code")
            write = p.access.get("debug_mode_write") or {}
            if isinstance(write, dict) and write.get("result") == "enabled":
                detail += " (enabled by this run via --set-debug-mode)"
            out.append({"rule": "DEBUG_MODE_ENABLED", "severity": "Medium",
                        "where": p.key, "detail": detail})

        if str(p.access.get("data_api_sobjects", "")).startswith("status=200"):
            out.append({"rule": "DATA_API_OPEN", "severity": "Info",
                        "where": p.key,
                        "count": p.access.get("data_api_objects"),
                        "detail": f"Services Data API v{p.access.get('data_api_version')} "
                                  "returns a sobjects index"})

        if p.tech == "lwr" and p.access.get("lwr_bridge") == "live":
            out.append({"rule": "LWR_BRIDGE", "severity": "Info",
                        "where": p.key,
                        "detail": "webruntime/api/apex/execute live"})

        kind = p.files.get("kind")
        if kind not in (None, "unknown"):
            image = kind in ("jpeg", "png", "gif", "bmp", "webp/wav")
            out.append({"rule": "FILE_BODY_READ",
                        "severity": "Info" if image else "High",
                        "where": p.key, "object": "ContentVersion",
                        "detail": f"{p.files.get('sampled_name')} "
                                  f"{p.files.get('sampled_bytes')}B {kind}"
                                  + (" (image asset)" if image else "")})

    out.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    run.findings = out
    return out


def completeness(run: Run) -> list[str]:
    """Return gate failures; empty list means the run is complete."""
    bad: list[str] = []
    if not run.prefixes:
        bad.append("no prefixes processed")
    if any(n.startswith("budget exhausted") for n in run.notes):
        bad.append("request budget exhausted: run truncated")
    for p in run.prefixes:
        if p.tech in ("", "unknown"):
            bad.append(f"{p.key}: no tech verdict")
        if p.tech == "aura":
            if p.map_source in ("", "none"):
                bad.append(f"{p.key}: aura open but no object map")
            for o, v in p.objects.items():
                if v.verdict not in VERDICTS:
                    bad.append(f"{p.key}/{o}: bad verdict {v.verdict!r}")
            if p.objects and any(v.verdict == "" for v in p.objects.values()):
                bad.append(f"{p.key}: empty matrix cell")
    return bad


def write_outputs(run: Run, graph: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "run.json").write_text(json.dumps(run.to_dict(), indent=2))
    (out / "graph.json").write_text(json.dumps(graph, indent=2))
    (out / "findings.json").write_text(json.dumps(run.findings, indent=2))

    with (out / "matrix.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["site", "org", "object", "verdict", "total_count", "note"])
        for p in run.prefixes:
            for o, v in p.objects.items():
                w.writerow([p.key, p.org, o, v.verdict,
                            "" if v.count is None else v.count, v.note])

    with (out / "methods.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["site", "tech", "class", "method", "classification", "source"])
        for p in run.prefixes:
            for m in p.methods:
                w.writerow([p.key, p.tech, m.cls, m.method,
                            m.classification, m.source])

    # dot
    lines = ["digraph autoprobe {", '  rankdir=LR;']
    for n in graph["nodes"]:
        label = n.get("object") or n.get("cls") or n.get("path") or n["id"]
        lines.append(f'  "{n["id"]}" [label="{label}", shape=box];')
    for e in graph["edges"]:
        lines.append(f'  "{e["from"]}" -> "{e["to"]}" [label="{e["rel"]}"];')
    lines.append("}")
    (out / "graph.dot").write_text("\n".join(lines))

    # human map
    md = ["# Autoprobe map", "", f"Seed: `{run.seed}`", "",
          f"Requests: {run.requests}", ""]
    for p in run.prefixes:
        md.append(f"## {p.key} - `{p.tech}`")
        if p.title:
            md.append(f"- title: {p.title}")
        if p.org:
            md.append(f"- org: `{p.org}` network `{p.network}`")
        md.append(f"- map source: {p.map_source or 'none'}")
        md.append(f"- objects: {len(p.objects)} · methods: {len(p.methods)}")
        rows = [(o, v) for o, v in p.objects.items() if v.verdict == "n"]
        for o, v in rows[:20]:
            md.append(f"  - **{o}** = {v.count}")
        if p.files:
            md.append(f"- files: {json.dumps(p.files)}")
        md.append("")
    (out / "map.md").write_text("\n".join(md))
