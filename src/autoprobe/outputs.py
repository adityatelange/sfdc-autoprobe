"""Graph assembly, findings rules and output writers."""
from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .apex import ORACLE_KNOWN_STATES
from .client import Run
from .objects import PII_NAME_RE

VERDICTS = {"n", "0", "not_in_schema", "no_access", "error",
            "cost_guardrail", "context_required", "transport_dropped",
            "countable_not_readable"}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
VERDICT_LABEL = {"n": "with rows", "0": "empty", "not_in_schema": "absent",
                 "no_access": "blocked", "error": "error",
                 "cost_guardrail": "guardrail", "context_required": "needs id",
                 "transport_dropped": "dropped",
                 "countable_not_readable": "count only"}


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

        dt = p.files.get("doc_titles")
        if isinstance(dt, list) and dt:
            sev = "Medium" if len(dt) >= 20 else "Info"
            sample = ", ".join(str(t.get("title"))[:40] for t in dt[:3])
            out.append({"rule": "DOC_TITLES_READABLE", "severity": sev,
                        "where": p.key, "object": "ContentDocument",
                        "count": len(dt),
                        "detail": f"guest enumerates {len(dt)} document "
                                  f"titles, e.g. {sample}"})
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
                elif PII_NAME_RE.search(o):
                    sev = "Critical"
                out.append({"rule": "GUEST_ROWS", "severity": sev,
                            "where": p.key, "object": o,
                            "count": v.count,
                            "detail": f"guest totalCount={v.count}"})
            if v.verdict == "cost_guardrail":
                out.append({"rule": "COST_GUARDRAIL", "severity": "Medium",
                            "where": p.key, "object": o,
                            "detail": "guest-reachable, row count unproven "
                                      "(query-cost guardrail on the count read)"})
            if v.verdict == "countable_not_readable":
                out.append({"rule": "COUNTABLE_NOT_READABLE", "severity": "Low",
                            "where": p.key, "object": o, "count": v.count,
                            "detail": f"guest counts {v.count} rows but "
                                      "cannot read any of them"})
            if v.verdict == "context_required":
                out.append({"rule": "OBJECT_CONTEXT_REQUIRED", "severity": "Low",
                            "where": p.key, "object": o,
                            "detail": "present; needs a parent or filter the "
                                      "guest probe does not hold"})
            if v.verdict == "transport_dropped":
                out.append({"rule": "TRANSPORT_BLOCKED", "severity": "Info",
                            "where": p.key, "object": o,
                            "detail": "Aura action dropped before execution; "
                                      "still unreachable after retries"})

        lg = p.access.get("login_gate_aura") or ""
        if isinstance(lg, str) and lg.startswith("executes"):
            out.append({"rule": "LOGIN_GATED_AURA", "severity": "High",
                        "where": p.key,
                        "detail": "login-gated page but the Aura backend "
                                  "executes; the prefix was promoted and a "
                                  "full discovery pass may be possible"})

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

        lvs = p.access.get("list_views") or {}
        if isinstance(lvs, dict):
            exposed = []
            for obj, entry in lvs.items():
                views = (entry or {}).get("views") if isinstance(entry, dict) \
                    else None
                for v in views or []:
                    if isinstance(v, dict) and v.get("records"):
                        total = v.get("total")
                        exposed.append(
                            f"{obj}/{v.get('name')}"
                            + (f" ({total})" if total is not None else ""))
            if exposed:
                out.append({"rule": "LIST_VIEW_RECORDS", "severity": "High",
                            "where": p.key, "count": len(exposed),
                            "detail": "guest reads records via list view(s): "
                                      + ", ".join(exposed[:8])})

        selfreg = p.access.get("self_registration") or {}
        if isinstance(selfreg, dict) and selfreg.get("enabled"):
            detail = ("guest self-registration is enabled; an unauthenticated "
                      "visitor can create an account")
            if selfreg.get("url"):
                detail += f" ({selfreg['url']})"
            out.append({"rule": "SELF_REGISTRATION_ENABLED", "severity": "High",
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


# -- HTML report ----------------------------------------------------------
_REPORT_CSS = """
:root{color-scheme:light dark;
  --bg:#fff;--fg:#1a1a1a;--muted:#5c5c5c;--card:#f7f7f8;--line:#e3e3e6;
  /* text colors: tuned for contrast as foreground on --bg (WCAG AA, >=4.5:1
     on white) - mids are darkened from the badge hues so labels stay legible */
  --crit:#b00020;--high:#c0392b;--med:#8a6d00;--low:#0b5cab;--info:#5c636e;
  --good:#1a7f37;--accent:#0b5cab;
  /* badge fills: saturated solids that carry white text (>=4.5:1 on #fff) */
  --bc-crit:#b00020;--bc-high:#c0392b;--bc-med:#7a5f00;--bc-low:#0b5cab;
  --bc-info:#565d68;--badge-fg:#fff}
@media (prefers-color-scheme:dark){:root{
  --bg:#15171a;--fg:#e6e6e6;--muted:#aab0b6;--card:#1e2126;--line:#2b2f36;
  /* text colors: lightened so they read on the dark --bg (>=4.5:1 on #15171a) */
  --crit:#ff8a80;--high:#ff9e92;--med:#e8c14a;--low:#6cb0ff;--info:#aab0b6;
  --good:#54c767;--accent:#6cb0ff;
  /* badge fills stay the same saturated hues but now carry DARK text, since
     the fills are light against the dark page */
  --bc-crit:#ff6b6b;--bc-high:#ff8a80;--bc-med:#e8c14a;--bc-low:#6cb0ff;
  --bc-info:#8a9099;--badge-fg:#15171a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:24px 20px 64px}
h1{font-size:20px;margin:0 0 4px}
h2{font-size:15px;margin:32px 0 10px;border-bottom:1px solid var(--line);
  padding-bottom:6px}
.sub{color:var(--muted);font-size:13px;margin:0 0 20px}
html{scroll-behavior:smooth}
h2{scroll-margin-top:12px}
/* index: compact chips linking to each section, with its row count */
.toc{margin:0 0 8px}
.toc ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:8px}
.toc li{display:flex}
.toc a{display:inline-flex;align-items:center;gap:6px;
  text-decoration:none;color:var(--accent);background:var(--card);
  border:1px solid var(--line);border-radius:6px;padding:4px 10px;
  font-size:13px;font-weight:600}
.toc a:hover{border-color:var(--accent)}
.toc-n{color:var(--muted);font-weight:600;font-size:11px;
  font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:13px;
  table-layout:auto}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);
  border-right:1px solid var(--line);vertical-align:top}
/* no rule on the outer right edge */
th:last-child,td:last-child{border-right:none}
th{color:var(--muted);font-weight:600;font-size:12px;
  text-transform:uppercase;letter-spacing:.03em}
tbody tr:hover{background:var(--card)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
/* numeric columns: right-aligned, tabular figures so digits line up by
   place value (7 under the 0 of 100), monospace for even spacing */
.num{text-align:right;white-space:nowrap;
  font-variant-numeric:tabular-nums;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
th.num{text-align:right}
/* short code / status cells should not wrap; let free-text columns reflow */
td.nowrap,th.nowrap{white-space:nowrap}
/* Compact columns shrink to their content; the one free-text column per
   table (marked .fill) absorbs the remaining width, so columns sit flush
   instead of floating with ragged gaps. width:1% + nowrap is the standard
   shrink-to-fit trick: the browser grows them only as far as content needs. */
td.nowrap,th.nowrap,td.num,th.num{width:1%}
td.fill,th.fill{width:auto;white-space:normal}
.badge{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;
  font-weight:700;color:var(--badge-fg);white-space:nowrap}
.b-Critical{background:var(--bc-crit)}.b-High{background:var(--bc-high)}
.b-Medium{background:var(--bc-med)}.b-Low{background:var(--bc-low)}
.b-Info{background:var(--bc-info)}
.v{font-weight:600}.v-n{color:var(--good)}.v-0{color:var(--muted)}
.v-not_in_schema{color:var(--med)}.v-no_access{color:var(--high)}
.v-error{color:var(--crit)}
.v-cost_guardrail{color:var(--med)}.v-context_required{color:var(--low)}
.v-countable_not_readable{color:var(--med)}
.v-transport_dropped{color:var(--info)}
.tech{font-weight:600}
.muted{color:var(--muted)}
.empty{color:var(--muted);font-style:italic;padding:12px 0}
footer{margin-top:40px;color:var(--muted);font-size:12px}
@media print{tbody tr:hover{background:none}tr{break-inside:avoid}}
"""


def _esc(x) -> str:
    return html.escape("" if x is None else str(x))


def _report_html(run: Run, gaps: list[str]) -> str:
    parts: list[str] = []
    parts.append(f"<h1>sfdc-autoprobe report</h1>")
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    parts.append(
        f'<p class="sub">seed <code>{_esc(run.seed)}</code> · '
        f'{len(run.prefixes)} prefixes · {run.requests} requests · '
        f'{len(run.findings)} findings · generated {generated}</p>')

    # work out which sections will render, so the index only links what exists
    home_rows = []
    for p in run.prefixes:
        urls = (p.access or {}).get("object_home_urls")
        if isinstance(urls, dict):
            for api, url in urls.items():
                if api in ("error", "status", "found"):
                    continue
                home_rows.append((p.key, api, url))
    all_methods = [(p, m) for p in run.prefixes for m in p.methods]
    n_objects = sum(len(p.objects) for p in run.prefixes)

    # index: id, label, count (None = no count shown), present?
    toc = [
        ("findings", "findings", len(run.findings), True),
        ("object-matrix", "object matrix", n_objects, True),
        ("object-home-urls", "object home URLs", len(home_rows),
         bool(home_rows)),
        ("apex-methods", "apex methods", len(all_methods), bool(all_methods)),
        ("gaps", "completeness gaps", len(gaps), bool(gaps)),
    ]
    parts.append('<nav class="toc" aria-label="sections"><ul>')
    for anchor, label, count, present in toc:
        if not present:
            continue
        parts.append(
            f'<li><a href="#{anchor}">{_esc(label)}'
            f'<span class="toc-n">{count}</span></a></li>')
    parts.append("</ul></nav>")

    # findings (severity-sorted; the sub line above carries the count)
    parts.append('<h2 id="findings">findings</h2>')
    if run.findings:
        rows = sorted(run.findings, key=lambda f: SEV_ORDER.get(
            f.get("severity"), 9))
        parts.append('<table><thead><tr><th class="nowrap">severity</th>'
                     '<th class="nowrap">rule</th>'
                     '<th class="nowrap">where</th><th class="nowrap">object</th>'
                     '<th class="fill">detail</th></tr></thead><tbody>')
        for f in rows:
            sev = f.get("severity", "Info")
            parts.append(
                f'<tr><td class="nowrap">'
                f'<span class="badge b-{sev}">{sev}</span></td>'
                f'<td class="nowrap"><code>{_esc(f.get("rule"))}</code></td>'
                f'<td class="muted nowrap">{_esc(f.get("where"))}</td>'
                f'<td class="nowrap">{_esc(f.get("object"))}</td>'
                f'<td class="fill">{_esc(f.get("detail"))}</td></tr>')
        parts.append("</tbody></table>")
    else:
        parts.append('<p class="empty">no findings</p>')

    # per-prefix object matrix
    parts.append('<h2 id="object-matrix">object matrix</h2>')
    any_obj = False
    for p in run.prefixes:
        if not p.objects:
            continue
        any_obj = True
        parts.append(
            f'<h3 style="font-size:13px;margin:18px 0 6px">'
            f'<span class="tech">{_esc(p.key)}</span> '
            f'<span class="muted">{_esc(p.tech)}'
            + (f' · {_esc(p.org)}' if p.org else "") + '</span></h3>')
        parts.append('<table><thead><tr><th class="nowrap">object</th>'
                     '<th class="nowrap">verdict</th>'
                     '<th class="num">count</th><th class="fill">note</th>'
                     "</tr></thead><tbody>")
        for o, v in sorted(p.objects.items(),
                           key=lambda kv: (SEV_ORDER.get("", 9),
                                           -(kv[1].count or 0), kv[0])):
            label = VERDICT_LABEL.get(v.verdict, v.verdict)
            parts.append(
                f'<tr><td class="nowrap"><code>{_esc(o)}</code></td>'
                f'<td class="v nowrap v-{_esc(v.verdict)}">{_esc(label)}</td>'
                f'<td class="num">{"" if v.count is None else v.count}</td>'
                f'<td class="muted fill">{_esc(v.note)}</td></tr>')
        parts.append("</tbody></table>")
    if not any_obj:
        parts.append('<p class="empty">no objects mapped</p>')

    # object home URLs (CMCAppController.getAppBootstrapData)
    if home_rows:
        parts.append('<h2 id="object-home-urls">object home URLs</h2>')
        parts.append('<table><thead><tr><th class="nowrap">object</th>'
                     '<th class="fill">home URL</th><th class="nowrap">where</th>'
                     "</tr></thead><tbody>")
        for key, api, url in sorted(home_rows, key=lambda r: (r[1], r[0])):
            parts.append(
                f'<tr><td class="nowrap"><code>{_esc(api)}</code></td>'
                f'<td class="fill"><code>{_esc(url)}</code></td>'
                f'<td class="muted nowrap">{_esc(key)}</td></tr>')
        parts.append("</tbody></table>")

    # methods
    if all_methods:
        parts.append('<h2 id="apex-methods">apex methods</h2>')
        parts.append('<table><thead><tr><th class="nowrap">class</th>'
                     '<th class="nowrap">method</th>'
                     '<th class="nowrap">class.</th>'
                     '<th class="nowrap">where</th><th class="fill">source</th>'
                     "</tr></thead><tbody>")
        cls_color = {"read": "var(--good)", "write": "var(--high)",
                     "unknown": "var(--med)"}
        for p, m in all_methods:
            col = cls_color.get(m.classification, "var(--fg)")
            parts.append(
                f'<tr><td class="nowrap"><code>{_esc(m.cls)}</code></td>'
                f'<td class="nowrap"><code>{_esc(m.method)}</code></td>'
                f'<td class="nowrap" style="color:{col};font-weight:600">'
                f'{_esc(m.classification)}</td>'
                f'<td class="muted nowrap">{_esc(p.key)}</td>'
                f'<td class="muted fill">{_esc(m.source)}</td></tr>')
        parts.append("</tbody></table>")

    if gaps:
        parts.append('<h2 id="gaps">completeness gaps</h2><ul>')
        for g in gaps:
            parts.append(f"<li>{_esc(g)}</li>")
        parts.append("</ul>")

    parts.append(
        '<footer>Generated by sfdc-autoprobe. Read-only reconnaissance; '
        'all data from recorded responses. Treat object names, counts and '
        'file contents as sensitive.</footer>')

    body = "\n".join(parts)
    return (f"<!doctype html><html lang=\"en\"><head>"
            f"<meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width,"
            f"initial-scale=1\">"
            f"<title>sfdc-autoprobe · {_esc(run.seed)}</title>"
            f"<style>{_REPORT_CSS}</style></head>"
            f"<body><div class=\"wrap\">{body}</div></body></html>")


def write_html_report(run: Run, out: Path, gaps: list[str]) -> None:
    (out / "report.html").write_text(_report_html(run, gaps), encoding="utf-8")


def write_outputs(run: Run, graph: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "run.json").write_text(json.dumps(run.to_dict(), indent=2))
    (out / "graph.json").write_text(json.dumps(graph, indent=2))
    (out / "findings.json").write_text(json.dumps(run.findings, indent=2))

    with (out / "matrix.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["site", "org", "object", "verdict", "total_count",
                    "edges", "note"])
        for p in run.prefixes:
            for o, v in p.objects.items():
                w.writerow([p.key, p.org, o, v.verdict,
                            "" if v.count is None else v.count,
                            "" if v.edges is None else v.edges, v.note])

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
