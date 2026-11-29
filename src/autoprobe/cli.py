#!/usr/bin/env python3
"""sfdc-autoprobe - standalone Salesforce surface mapper (unauthenticated by default).

Stdlib only.

    uv run sfdc-autoprobe \
      --seed https://host/prefix \
      [--scope "h1,h2"] [--proxy http://127.0.0.1:8080] --insecure

Read-only by default. Apex methods are never invoked unless `--probe-read`
AND `--allow-list` are supplied. The only write is `--set-debug-mode`, which
requires `--scope` and is off by default.
"""
from __future__ import annotations

import argparse
import json
import math
import shlex
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from rich import box
from rich.color import Color
from rich.columns import Columns
from rich.console import Console
from rich.markup import escape
from rich.progress import (BarColumn, Progress, SpinnerColumn, TextColumn,
                           TimeElapsedColumn)
from rich.rule import Rule
from rich.style import Style
from rich.table import Table
from rich.theme import Theme
from rich.tree import Tree
from rich_argparse import RawDescriptionRichHelpFormatter

from . import __version__
from .apex import class_oracle, enumerate_all, probe_reads
from .aura import defs_from_file, harvest_defs, load_lines, parse_bundles
from .classify import classify
from .client import (BudgetExceeded, Fetcher, HostNotAllowed, PrefixInfo, Run,
                     scope_matches)
from .discovery import bootstrap_routes, from_page, from_sitemaps
from .history import history_samples
from .objects import (access_paths, counts, doc_titles, fields, files,
                      model_layer, sample_records, set_debug_mode, site_map)
from .outputs import (build_graph, compare, completeness, findings,
                      load_baseline, write_diff, write_html_report,
                      write_outputs)
from .state import DEFAULT_STATE
from .state import load as state_load
from .state import lookup, record
from .state import save as state_save

# One centralized theme: semantic style names defined once, so the colours are
# not scattered as inline literals across the renderers (and NO_COLOR / a
# non-TTY still degrades everything in one place).
THEME = Theme({
    "label": "bold cyan",      # the left-hand key column / field labels
    "muted": "dim",            # metadata, secondary detail
    "heading": "bold",         # section headings
    "good": "green",           # safe / read / rows present
    "warn": "yellow",          # needs attention / unknown
    "bad": "red",              # blocked / write / error
    "accent": "cyan",          # neutral emphasis (files, counts)
    "probe": "blue",
    "rule.line": "dim",
})

console = Console(highlight=False, theme=THEME)
err_console = Console(highlight=False, stderr=True, theme=THEME)

# Startup banner. The logo (docs/sfdc-autoprobe-logo.svg) is a Salesforce
# cloud with a magnifying glass over its right edge and the handle trailing to
# the lower-right. On a truecolor terminal we rasterize those exact SVG shapes
# into half-block pixels; otherwise we fall back to a plain two-colour wordmark.
_LOGO_BLUE = (11, 150, 255)   # #0B96FF  cloud + lens
_LOGO_NAVY = (18, 52, 90)     # #12345A  magnifier handle

# The byline printed to the right of the art, top-aligned.
_BANNER_TEXT = [
    "[heading]sfdc-autoprobe[/]",
    "[muted]unauthenticated Salesforce Experience Cloud surface mapper[/]",
    "",
    "[muted]by [/][accent]@adityatelange[/]",
    "[accent]https://github.com/adityatelange/sfdc-autoprobe[/]",
    "[muted]v{version} · read-only by default[/]",
]


def _logo_pixels(cols: int = 34):
    """Rasterize the SVG logo to (top_rgb, bottom_rgb) cells, one per character.

    Returns a list of rows; each row is a list of ``(top, bottom)`` tuples where
    each side is an ``(r, g, b)`` tuple or ``None`` (transparent). Rendered with
    the upper-half block so two pixel rows share one text line.
    """
    import math

    def seg_dist(px, py, ax, ay, bx, by):
        dx, dy = bx - ax, by - ay
        l2 = dx * dx + dy * dy
        t = 0.0 if l2 == 0 else max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / l2))
        return math.hypot(px - (ax + t * dx), py - (ay + t * dy))

    def color_at(x, y):
        def inc(cx, cy, r):
            return (x - cx) ** 2 + (y - cy) ** 2 <= r * r
        cloud = (inc(150, 304, 56) or (150 <= x <= 300 and 304 <= y <= 360)
                 or inc(214, 278, 82) or inc(300, 256, 104))
        if cloud and not inc(300, 256, 58):      # lens hole punched in the cloud
            return _LOGO_BLUE
        if seg_dist(x, y, 366.5, 322.5, 421.6, 377.6) <= 20:   # handle
            return _LOGO_NAVY
        return None

    x0, x1, y0, y1 = 84, 452, 150, 420
    cell = (x1 - x0) / cols
    rows = int((y1 - y0) / cell)
    rows += rows % 2                             # even rows pair into half-blocks

    def sample(cx, cy):
        acc = [0, 0, 0]
        hit = 0
        for ox in (0.25, 0.75):
            for oy in (0.25, 0.75):
                c = color_at(x0 + (cx + ox) * cell, y0 + (cy + oy) * cell)
                if c:
                    acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; hit += 1
        return (acc[0] // hit, acc[1] // hit, acc[2] // hit) if hit else None

    out = []
    for ry in range(0, rows, 2):
        out.append([(sample(cx, ry), sample(cx, ry + 1)) for cx in range(cols)])
    return out


def _banner(con: "Console | None" = None) -> None:
    """Print the logo banner (skipped under --quiet; also used atop --help)."""
    from rich.text import Text

    con = con or console
    text = [t.format(version=__version__) for t in _BANNER_TEXT]
    truecolor = con.color_system == "truecolor" and not con.no_color

    # Guard legacy / non-UTF-8 consoles (old Windows conhost, misconfigured
    # locales): if stdout cannot encode the decorative middle-dot, fall the
    # whole banner back to an ASCII-only separator.
    enc = getattr(con.file, "encoding", None) or "utf-8"
    try:
        "·".encode(enc)
    except (UnicodeEncodeError, LookupError):
        text = [t.replace(" · ", " - ") for t in text]

    con.print()
    if truecolor:
        grid = _logo_pixels()
        # vertically centre the byline against the taller logo
        pad = max(0, (len(grid) - len(text)) // 2)
        captions = [""] * pad + text
        for i, row in enumerate(grid):
            line = Text("  ")
            for top, bot in row:
                if top and bot:
                    line.append("▀", Style(color=Color.from_rgb(*top),
                                           bgcolor=Color.from_rgb(*bot)))
                elif top:
                    line.append("▀", Style(color=Color.from_rgb(*top)))
                elif bot:
                    line.append("▄", Style(color=Color.from_rgb(*bot)))
                else:
                    line.append(" ")
            cap = captions[i] if i < len(captions) else ""
            if cap:
                line.append("   ")
                line.append(Text.from_markup(cap))
            con.print(line)
    else:
        for line in text:
            con.print(f"  {line}" if line else "")
    con.print()

TECH_COLOR = {"aura": "magenta", "lwr": "cyan", "vf": "blue",
              "denied": "yellow", "dead": "red", "non_sf": "dim"}
SEV_COLOR = {"Critical": "bold red", "High": "red", "Medium": "yellow",
             "Low": "cyan", "Info": "dim"}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
# Fixed-width uppercase badges: same cell width keeps findings left-aligned,
# a filled background makes severity pop at a glance. Each pairing is chosen
# for legibility on BOTH light and dark terminals: dark fills (red) carry
# white text, bright fills (yellow/cyan) carry black text, and the Info badge
# uses a mid grey with black text instead of the old black-on-bright_black
# (near-invisible dark-on-dark on most themes). bold lifts the glyph weight.
SEV_BADGE = {"Critical": "[bold white on red] CRIT [/]",
             "High": "[bold white on red] HIGH [/]",
             "Medium": "[bold black on yellow] MED  [/]",
             "Low": "[bold black on cyan] LOW  [/]",
             "Info": "[bold black on grey70] INFO [/]"}


def _badge(severity: str) -> str:
    return SEV_BADGE.get(severity, f"[white on grey23] {escape(severity)} [/]")


# Raw verdict/classification codes are terse; relabel them in the human summary
# only. matrix.csv and run.json keep the original codes for machine consumers.
VERDICT_LABEL = {"n": "with_rows", "0": "empty", "not_in_schema": "absent",
                 "no_access": "blocked", "error": "error",
                 "cost_guardrail": "guardrail",
                 "context_required": "needs_id",
                 "countable_not_readable": "count_only",
                 "transport_dropped": "dropped"}
VERDICT_COLOR = {"n": "green", "0": "dim", "not_in_schema": "yellow",
                 "no_access": "red", "error": "red",
                 "cost_guardrail": "yellow", "context_required": "yellow",
                 "countable_not_readable": "yellow",
                 "transport_dropped": "dim"}
METHOD_COLOR = {"read": "green", "write": "red", "unknown": "yellow"}


def _chips(data: dict, labels: dict, colors: dict, order: list,
           hide_zero: bool = True) -> str:
    """Render `label count` chips for the given ordered keys."""
    out = []
    for k in order:
        v = data.get(k, 0)
        if hide_zero and not v:
            continue
        col = colors.get(k, "white")
        out.append(f"[{col}]{labels.get(k, k)}[/] [bold]{v}[/]")
    return "  ".join(out) if out else "[dim]none[/]"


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


def _mode(args) -> str:
    if args.sid:
        return "authenticated (sid)"
    if args.token and args.token != "null":
        return "authenticated (token)"
    return "guest"


# Flags whose values are secrets: keep the flag (so the run is reproducible as
# a template) but mask the value so command.txt is safe to share.
_SECRET_FLAGS = {"--sid", "--token"}


def _invocation(argv: list[str]) -> str:
    """Rebuild a re-runnable command line from argv, redacting secret values
    and shell-quoting each token so it can be copy-pasted as-is."""
    toks = list(argv)
    if toks:
        toks[0] = "sfdc-autoprobe"      # normalize the program name
    out = []
    i = 0
    while i < len(toks):
        tok = toks[i]
        flag = tok.split("=", 1)[0]
        if flag in _SECRET_FLAGS:
            if "=" in tok:              # --token=xyz
                out.append(f"{flag}=***REDACTED***")
            else:                       # --token xyz
                out.append(flag)
                if i + 1 < len(toks):
                    out.append("***REDACTED***")
                    i += 1
        else:
            out.append(shlex.quote(tok))
        i += 1
    return " ".join(out)


def _prefix_line(p: PrefixInfo) -> str:
    label = escape(p.prefix or "/")
    color = TECH_COLOR.get(p.tech, "white")
    parts = [f"[{color}]●[/] [bold]{label}[/]", f"[{color}]{escape(p.tech)}[/]"]
    if p.org:
        parts.append(f"[dim]org={escape(p.org)}[/]")
    if p.objects:
        rows = sum(1 for v in p.objects.values() if v.verdict == "n")
        row_color = "green" if rows else "dim"
        parts.append(f"objects=[bold]{len(p.objects)}[/]"
                     f"([{row_color}]{rows} with rows[/])")
    if p.methods:
        c = Counter(m.classification for m in p.methods)
        parts.append(
            f"methods=[bold]{len(p.methods)}[/]"
            f"([green]read={c['read']}[/], [red]write={c['write']}[/], "
            f"[yellow]unknown={c['unknown']}[/])")
    if p.files:
        bodies = sum(len(p.files.get(k) or []) for k in (
            "bodies_saved", "attachment_bodies", "document_bodies"))
        if bodies:
            parts.append(f"[cyan]files={bodies}[/]")
    probes = p.access.get("read_probes") or {}
    if probes:
        parts.append(f"[blue]probes={len(probes)}[/]")
    debug = p.access.get("debug_mode")
    if debug:
        dcolor = "red" if debug == "enabled" else "dim"
        parts.append(f"[{dcolor}]debug={escape(str(debug))}[/]")
    if p.access.get("login_gate"):
        parts.append("[yellow]login-gated[/]")
    if p.errors:
        parts.append(f"[red]errors={len(p.errors)}[/]")
    return " ".join(parts)


def _object_table(p: PrefixInfo) -> Table:
    """Per-prefix object matrix as a rich table: fixed columns, verdict colour,
    right-justified counts, and one flexible note column that takes the width.
    Same ordering as the HTML report (most rows first, then name)."""
    t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False,
              header_style="muted", padding=(0, 2), expand=True)
    t.add_column("object", style="accent", no_wrap=True)
    t.add_column("verdict", no_wrap=True)
    t.add_column("count", justify="right", no_wrap=True,
                 style="bold")
    t.add_column("note", style="muted", overflow="fold", ratio=1)
    for o, v in sorted(p.objects.items(),
                       key=lambda kv: (-(kv[1].count or 0), kv[0])):
        label = VERDICT_LABEL.get(v.verdict, v.verdict)
        color = VERDICT_COLOR.get(v.verdict, "white")
        t.add_row(escape(o), f"[{color}]{escape(label)}[/]",
                  "" if v.count is None else str(v.count),
                  escape(v.note or ""))
    return t


def _print_summary(run: Run, out: Path, gaps: list[str], elapsed: float,
                   verbose: bool) -> None:
    techs = Counter(p.tech for p in run.prefixes)
    verdicts = Counter(v.verdict for p in run.prefixes
                       for v in p.objects.values())
    methods = Counter(m.classification for p in run.prefixes
                      for m in p.methods)
    sev = Counter(f["severity"] for f in run.findings)

    # A borderless aligned grid: the blank line above it and the bold labels
    # carry the structure, no box.
    console.print()
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="label", justify="right", no_wrap=True)
    grid.add_column(overflow="fold")

    # Reconnaissance facts first (what's there), then the verdict last: the
    # findings are what the operator came for, so they read as the climax.
    if techs:
        grid.add_row("tech", "  ".join(
            f"[{TECH_COLOR.get(k, 'white')}]{escape(k)}[/] [bold]{v}[/]"
            for k, v in sorted(techs.items())))
    grid.add_row("objects", _chips(
        verdicts, VERDICT_LABEL, VERDICT_COLOR,
        ["n", "0", "not_in_schema", "cost_guardrail", "no_access",
         "context_required", "countable_not_readable", "transport_dropped",
         "error"]))
    grid.add_row("methods", _chips(
        methods, {"read": "read", "write": "write", "unknown": "unknown"},
        METHOD_COLOR, ["read", "write", "unknown"]))
    file_prefixes = sum(
        1 for p in run.prefixes
        if any(p.files.get(k) for k in
               ("bodies_saved", "attachment_bodies", "document_bodies")))
    if file_prefixes:
        grid.add_row("files",
                     f"[accent]{file_prefixes}[/] prefix(es) with bodies")
    probes = sum(len(p.access.get("read_probes") or {})
                 for p in run.prefixes)
    if probes:
        grid.add_row("probes", f"[probe]{probes}[/] method(s) invoked")
    if sev:
        grid.add_row("", "")   # blank spacer before the verdict
        grid.add_row("findings", "  ".join(
            f"{_badge(k)}[bold]{v}[/]"
            for k, v in sorted(sev.items(),
                               key=lambda kv: SEV_ORDER.get(kv[0], 9))))
        rules = Counter(f["rule"] for f in run.findings)
        grid.add_row("rules", "  ".join(
            f"{escape(r)}=[bold]{c}[/]" for r, c in rules.most_common(8)))
    console.print(grid)
    npfx, nfnd = len(run.prefixes), len(run.findings)
    console.print(f"[muted]{run.requests} requests · "
                  f"{npfx} prefix{'es' if npfx != 1 else ''} · "
                  f"{nfnd} finding{'s' if nfnd != 1 else ''} · "
                  f"{elapsed:.1f}s[/]")

    for p in run.prefixes:
        if p.errors:
            console.print(f"  [bad]![/] [bold]{escape(p.key)}[/]: "
                          + escape("; ".join(p.errors[:3])))
    if verbose:
        # Object matrix per prefix: a heading line, then an evenly spaced table.
        for p in run.prefixes:
            if not p.objects:
                continue
            console.print()
            meta = escape(p.tech) + (f" · {escape(p.org)}" if p.org else "")
            console.print(Rule(
                f"[heading]{escape(p.key)}[/]  [muted]{meta}[/]",
                style="rule.line", align="left"))
            console.print(_object_table(p))
    if verbose and run.findings:
        # Group findings under a node per severity (most severe first) so the
        # eye reads them by risk tier instead of scanning a flat table.
        multi_prefix = len({f.get("where") for f in run.findings}) > 1
        ordered = sorted(run.findings,
                         key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
        tree = Tree("[heading]findings[/]", guide_style="rule.line")
        by_sev: dict[str, list[dict]] = {}
        for f in ordered:
            by_sev.setdefault(f.get("severity", "Info"), []).append(f)
        for sev_name in sorted(by_sev, key=lambda s: SEV_ORDER.get(s, 9)):
            items = by_sev[sev_name]
            branch = tree.add(f"{_badge(sev_name)} [bold]{len(items)}[/]")
            for f in items:
                rule = escape(str(f.get("rule", "")))
                obj = escape(str(f.get("object", "")))
                detail = escape(str(f.get("detail", "")))
                head = f"[bold]{rule}[/]"
                if obj:
                    head += f" [muted]·[/] {obj}"
                if multi_prefix and f.get("where"):
                    head += f" [muted]@ {escape(str(f['where']))}[/]"
                node = branch.add(head)
                if detail:
                    node.add(f"[muted]{detail}[/]")
        console.print(tree)
    if gaps:
        console.print("[warn]gaps[/]")
        for g in gaps:
            console.print(f"  [warn]-[/] {escape(g)}")
    console.print()
    console.print(f"[muted]→[/] {escape(str(out))}[muted]/[/]", soft_wrap=True)
    console.print("  [muted]report.html  run.json  matrix.csv  methods.csv  "
                  "findings.json  map.md  evidence.jsonl  command.txt[/]")



def parse_scope(text: str) -> set[str]:
    """--scope entries: comma or newline separated; '#' lines dropped."""
    out: set[str] = set()
    for tok in (text or "").replace("\n", ",").split(","):
        tok = tok.strip()
        if not tok or tok.startswith("#"):
            continue
        out.add(tok.rstrip("."))
    return out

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


class _BannerParser(argparse.ArgumentParser):
    """ArgumentParser that prints the logo banner above --help output."""

    def print_help(self, file=None):
        if file in (None, sys.stdout):
            _banner()
        super().print_help(file)


def _run() -> int:
    # Theme the rich help so it matches the rest of the TUI: coloured group
    # titles, option flags, and metavars instead of a flat monochrome wall.
    fmt = RawDescriptionRichHelpFormatter
    fmt.styles.update({
        "argparse.groups": "bold cyan",
        "argparse.args": "green",
        "argparse.metavar": "dim cyan",
        "argparse.prog": "bold",
        "argparse.help": "default",
        "argparse.syntax": "bold",
    })
    fmt.group_name_formatter = str  # keep group titles lowercase as written

    ap = _BannerParser(
        prog="sfdc-autoprobe",
        description="Standalone, unauthenticated Salesforce Experience Cloud "
                    "surface mapper. Read-only by default.",
        epilog="examples:\n"
               "  sfdc-autoprobe --seed https://host/ --discover\n"
               "  sfdc-autoprobe --seed https://host/p --fast\n"
               "  sfdc-autoprobe --seed https://host/p "
               "--probe-read --allow-list reads.txt\n"
               "\noutput: a run-<host>_<epoch>/ dir with report.html, run.json,"
               " matrix.csv, findings.json and more.",
        formatter_class=fmt)

    g = ap.add_argument_group("target")
    g.add_argument("--seed", required=True, metavar="URL",
                   help="start host/prefix to scan (root is fine)")
    g.add_argument("--scope", action="append", default=[],
                   metavar="'h1,h2'",
                   help="comma-separated hosts the target may reach; "
                        "supports 'example.com' (subdomains included), "
                        "'*.example.com', '=exact.example.com'; default is "
                        "the seed host alone")

    g = ap.add_argument_group("discovery")
    g.add_argument("--discover", action="store_true",
                   help="walk robots/sitemaps/routes to find more prefixes")
    g.add_argument("--depth", type=non_negative_int, default=1, metavar="N",
                   help="sitemap recursion depth (default 1)")
    g.add_argument("--max-prefixes", type=positive_int, default=10, metavar="N",
                   help="hard cap on prefixes scanned (default 10)")

    g = ap.add_argument_group("scope & depth of collection")
    g.add_argument("--max-objects", type=non_negative_int, default=60,
                   metavar="N", help="max objects per prefix (default 60)")
    g.add_argument("--samples", type=non_negative_int, default=None,
                   metavar="N",
                   help="rows saved per object (default 5; with --dump-all "
                        "and no --samples: every readable row)")
    g.add_argument("--dump-all", action="store_true",
                   help="sample records from EVERY readable object (no 10-object "
                        "cap), file objects included, ALL rows unless --samples "
                        "caps them - a deliberate bulk dump; off by default")
    g.add_argument("--fast", action="store_true",
                   help="preset: no oracle, 3 describes, 20 objects")
    g.add_argument("--counts-only", action="store_true",
                   help="no record data: no history rows, no file bodies")
    g.add_argument("--force-files", action="store_true",
                   help="query ContentVersion/VersionData even at count 0")
    g.add_argument("--doc-titles", type=non_negative_int, default=0,
                   metavar="N", help="enumerate up to N ContentDocument "
                                     "titles (metadata only, one read)")
    g.add_argument("--no-model", action="store_true",
                   help="skip the model layer (Network/ProcessDefinition/"
                        "RecordType/BusinessHours/AppMenuItem/Profile/User)")
    g.add_argument("--no-fields", action="store_true",
                   help="skip the field-describe layer")
    g.add_argument("--no-files", action="store_true",
                   help="skip the file layer")
    g.add_argument("--no-oracle", action="store_true",
                   help="skip the class-existence oracle (fewer requests)")
    g.add_argument("--types", default="", metavar="FILE",
                   help="file of extra object API names, one per line")

    g = ap.add_argument_group("budget & transport")
    g.add_argument("--budget", type=non_negative_int, default=0, metavar="N",
                   help="hard request budget; 0 (default) = no cap -"
                        " run until the operator stops it")
    g.add_argument("--rate", type=non_negative_float, default=5.0, metavar="R",
                   help="requests/second; 0 disables throttling (default 5)")
    g.add_argument("--workers", type=positive_int, default=1, metavar="N",
                   help="scan up to N prefixes in parallel (default 1 = "
                        "serial); the global --rate and --budget still apply "
                        "across all workers")
    g.add_argument("--timeout", type=positive_int, default=20, metavar="S",
                   help="per-request socket timeout, seconds (default 20)")
    g.add_argument("--proxy", default=None, metavar="URL",
                   help="HTTP proxy, e.g. http://127.0.0.1:8080 (Burp)")
    g.add_argument("--insecure", action="store_true",
                   help="do not verify the TLS certificate chain")
    g.add_argument("--user-agent", default="sfdc-autoprobe/1.0", metavar="UA",
                   help="HTTP User-Agent (default: sfdc-autoprobe/1.0)")

    g = ap.add_argument_group("authentication (optional)")
    g.add_argument("--sid", default="", metavar="SID",
                   help="SID cookie value for an authenticated read-only run")
    g.add_argument("--token", default="null", metavar="TOKEN",
                   help="Aura token for an authenticated Aura run")

    g = ap.add_argument_group("aura component definitions")
    g.add_argument("--defs", default="", metavar="FILE",
                   help="file of auraCmpDef def ids (captured from a browser)")
    g.add_argument("--defs-from", default="", metavar="FILE",
                   help="HAR/HTML/JS file to harvest _def ids from")
    g.add_argument("--bundles", default="", metavar="FILE|DIR",
                   help="saved auraCmpDef bundle to parse offline")
    g.add_argument("--components", default="", metavar="FILE",
                   help="component names to resolve via getComponent")
    g.add_argument("--state", default=str(DEFAULT_STATE), metavar="FILE",
                   help="per-site capture registry (default ~/.local/state/...)")
    g.add_argument("--no-state", action="store_true",
                   help="ignore the capture registry")
    g.add_argument("--learn", action="append", default=[],
                   metavar="HOST:PREFIX:PATH",
                   help="seed the registry from a captured bundle")

    g = ap.add_argument_group("active probing (opt-in)")
    g.add_argument("--probe-denied", action="store_true",
                   help="on a login-gated prefix, try one getConfigData: "
                        "a live reply promotes the prefix to a full pass "
                        "and raises LOGIN_GATED_AURA")
    g.add_argument("--probe-read", action="store_true",
                   help="invoke read-classified Apex methods (needs --allow-list)")
    g.add_argument("--allow-list", default="", metavar="FILE",
                   help="method names probe-read may invoke, one per line")
    g.add_argument("--set-debug-mode", choices=("on", "off"), default=None,
                   help="WRITE: set guest Lightning debug mode (requires --scope)")

    g = ap.add_argument_group("output")
    g.add_argument("--out", default="", metavar="NAME",
                   help="output dir prefix (default run-<host>_<epoch>)")
    g.add_argument("--compare", default="", metavar="matrix.csv",
                   help="baseline matrix.csv for a remediation diff")
    g.add_argument("--graph", action="store_true",
                   help="also write graph.json / graph.dot (off by default)")
    g.add_argument("--quiet", action="store_true",
                   help="suppress progress; print only the final summary")
    g.add_argument("--verbose", action="store_true",
                   help="list findings and per-prefix errors")
    g.add_argument("--dry-run", action="store_true",
                   help="gate requests without sending them")

    args = ap.parse_args()

    parsed = urlparse(args.seed)
    seed_host = parsed.netloc or (parsed.hostname or "")
    scope_host = parsed.hostname or ""
    # Default scope: the tool is bounded to exactly the seed host.
    # --scope only widens it to an explicit allow-list of hosts.
    raw = ",".join(args.scope or [])
    allow_hosts = parse_scope(raw) if raw else {scope_host}
    if not scope_matches(scope_host, allow_hosts):
        err_console.print(f"[red]refusing:[/] {escape(scope_host)} not in "
                          "--scope")
        return 2
    if args.set_debug_mode and not args.scope:
        err_console.print("[red]refusing:[/] --set-debug-mode requires "
                          "--scope")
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
    # Record the invocation first thing, so re-running or auditing a run is
    # trivial. Written now (the Fetcher just created the dir) so it survives
    # even if the scan crashes or is interrupted. Secrets are redacted.
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    command_str = _invocation(sys.argv)
    (out / "command.txt").write_text(
        f"# sfdc-autoprobe run · {started_at}\n"
        f"{command_str}\n", encoding="utf-8")
    if not args.quiet:
        _banner()
        # One compact line, no box: name · target · mode/limits. The output
        # directory prints once at the end, not here.
        console.print(
            f"[muted]sfdc-autoprobe[/]  [label]seed[/] [bold]{escape(args.seed)}[/]"
            f"  [muted]{escape(_mode(args))} · "
            f"budget {'unlimited' if not args.budget else args.budget}"
            f" · {args.rate}/s · {args.timeout}s timeout[/]",
            soft_wrap=True)

    seed_prefix = urlparse(args.seed).path.rstrip("/")
    run = Run(seed=args.seed, command=command_str, started_at=started_at)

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
    if not args.quiet and args.discover:
        shown = prefixes[:40]
        more = [] if len(prefixes) <= 40 else [f"[muted]+{len(prefixes)-40}[/]"]
        console.print(f"[bold]discovery[/] [bold]{len(found)}[/] prefixes "
                      f"from {len(pages)} sitemap pages")
        # Columns packs the prefixes into aligned, terminal-width columns
        # instead of one long space-joined line that truncates off-screen.
        console.print(Columns(
            [f"[accent]{escape(s)}[/]" for s in shown] + more,
            padding=(0, 2), expand=False))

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
            err_console.print(f"[red]bad --learn[/] {escape(repr(spec))}, "
                              "want HOST:PREFIX:PATH")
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
        err_console.print("[red]refusing:[/] --probe-read requires "
                          "--allow-list")
        return 2

    started = time.monotonic()
    interrupted = False
    # A live progress bar. The bar tracks *steps* (classify, counts, field
    # describe, …) - `est` is the per-prefix step estimate and the total is
    # `est * len(prefixes)` - so it moves during a run instead of sitting at
    # `0/1` for a single-prefix scan. The description names the current
    # prefix/phase and the running request count. phase() self-corrects the
    # total when a prefix runs more steps than estimated, and prefix
    # completion returns unused estimate slack so the bar can reach the end.
    # Auto-disabled when output is not a TTY (pipes/CI) and under --quiet, in
    # which case phase()/advance are no-ops.
    use_status = not args.quiet and console.is_terminal
    progress = Progress(
        SpinnerColumn(style="probe"),
        BarColumn(bar_width=24, style="rule.line", complete_style="good",
                  finished_style="good"),
        TextColumn("[muted]{task.completed}/{task.total}[/]"),
        TimeElapsedColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console, transient=True, disable=not use_status)
    # Steps a fully-featured aura prefix runs: classify, object map, counts,
    # access paths, then history + samples, field describe, file layer, model
    # layer, apex descriptors + class oracle (plus doc titles / read probes
    # when enabled). Non-aura or failing prefixes run fewer; phase() and the
    # completion block correct the total either way.
    est = (4 + 2                                   # classify/map/counts/access + samples/apex
           + (0 if args.no_fields else 1)
           + (0 if args.no_files else 1)
           + (0 if args.no_model else 1)
           + (0 if args.no_oracle else 1)
           + (1 if args.doc_titles else 0)
           + (1 if args.probe_read and allow else 0))
    n_pfx = len(prefixes)
    task = progress.add_task("starting", total=max(1, n_pfx * est))

    total_steps = [max(1, n_pfx * est)]
    phase_ran: dict[str, int] = {}
    progress_lock = threading.Lock()
    # The phase text WITHOUT the request suffix; the heartbeat re-renders it
    # with a fresh count twice a second, so the line moves even inside a long
    # phase (a 2000-row dump, a 60-request count matrix).
    cur_desc = ["starting"]

    def req_suffix() -> str:
        req = (f"req {f.requests}/{args.budget}" if args.budget
               else f"req {f.requests}")
        return f" [muted]({req})[/]"

    def render() -> None:
        """Re-render the description (fresh req count). Caller holds the lock."""
        progress.update(task, description=cur_desc[0] + req_suffix())

    def _set_desc(text: str) -> None:
        with progress_lock:
            cur_desc[0] = text
            render()

    def make_tick(prefix: str):
        def tick(done: int, total: int, label: str) -> None:
            if not use_status:
                return
            _set_desc(f"[accent]{escape(prefix or '/')}[/] · {label} "
                      f"[muted]{done}/{total}[/]")
        return tick

    def make_page_tick(prefix: str):
        def page(rows: int, total: int | None, obj: str) -> None:
            if not use_status:
                return
            shown = total if total else "…"
            _set_desc(f"[accent]{escape(prefix or '/')}[/] · samples {obj} "
                      f"[muted]{rows}/{shown} rows[/]")
        return page

    if use_status:
        heartbeat_stop = threading.Event()

        def _heartbeat() -> None:
            while not heartbeat_stop.wait(0.5):
                with progress_lock:
                    render()

        heartbeat = threading.Thread(target=_heartbeat, daemon=True)
    else:
        heartbeat_stop = None
        heartbeat = None

    def phase(prefix: str, name: str) -> None:
        # One shared progress line. With workers>1 the per-prefix phase text is
        # less meaningful (several run at once), so we show the active prefix
        # plus the step count and the global request count. Each call is one
        # bar step; a prefix running more steps than estimated grows the
        # total on the fly so completed never exceeds it.
        with progress_lock:
            cur_desc[0] = (f"[accent]{escape(prefix or '/')}[/] · {name}")
            render()
            ran = phase_ran.get(prefix, 0) + 1
            phase_ran[prefix] = ran
            if ran > est:
                total_steps[0] += 1
                progress.update(task, total=total_steps[0])
            progress.advance(task, 1)

    def scan_prefix(i: int, prefix: str, fetch, p: PrefixInfo) -> None:
        """Full analysis of one prefix with its own Fetcher. Shared Transport
        enforces rate/budget across all workers; BudgetExceeded/HostNotAllowed
        propagate out to stop the run."""
        fetch.bind(seed_host)
        phase(prefix, f"classify [{i}/{n_pfx}]")
        try:
            classify(fetch, seed_host, prefix, p,
                     probe_denied=args.probe_denied)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            p.tech = "error"
            p.errors.append(f"classify: {type(exc).__name__}: {exc}")
        if p.tech == "aura":
            try:
                phase(prefix, "object map")
                objects = site_map(fetch, prefix, p, extra_names=types)
                phase(prefix, f"counts ({len(objects)} objects)")
                counts(fetch, prefix, objects, p, max_objects=args.max_objects,
                       tick=make_tick(prefix))
                phase(prefix, "access paths")
                access_paths(fetch, prefix, p,
                             include_records=not args.counts_only)
                if args.set_debug_mode:
                    set_debug_mode(fetch, prefix, p,
                                   args.set_debug_mode == "on")
                if not args.counts_only:
                    phase(prefix, "history + samples")
                    history_samples(fetch, prefix, p)
                    sample_records(
                        fetch, prefix, p,
                        n=(args.samples if args.samples is not None
                           else (None if args.dump_all else 5)),
                        max_objects=(None if args.dump_all else 10),
                        include_files=args.dump_all,
                        tick=make_tick(prefix),
                        page=make_page_tick(prefix))
                if not args.no_fields:
                    phase(prefix, "field describe")
                    fields(fetch, prefix, p, max_describe=describe_cap)
                if not args.no_files:
                    phase(prefix, "file layer")
                    files(fetch, prefix, p, force=args.force_files,
                          body=not args.counts_only,
                          bodies=(0 if args.fast
                                  else (args.samples if args.samples is not None
                                        else 5)))
                # Metadata layers that run regardless of --no-files:
                # they read names, never records.
                if not args.no_model:
                    phase(prefix, "model layer")
                    model_layer(fetch, prefix, p)
                if args.doc_titles:
                    phase(prefix, "doc titles")
                    doc_titles(fetch, prefix, p, n=args.doc_titles)
            except (BudgetExceeded, HostNotAllowed):
                raise
            except Exception as exc:  # noqa: BLE001
                p.errors.append(f"objects: {type(exc).__name__}: {exc}")

        if p.tech == "aura" and bundles and prefix == seed_prefix:
            p.methods.extend(parse_bundles(bundles))
            p.methods = list({(m.cls, m.method): m
                              for m in p.methods}.values())

        if p.tech in ("aura", "lwr", "vf"):
            try:
                phase(prefix, "apex descriptors")
                enumerate_all(fetch, seed_host, prefix, p,
                              defs=defs, components=components)
                if p.methods and not args.no_oracle:
                    phase(prefix, f"class oracle ({len(p.methods)} methods)")
                    class_oracle(fetch, prefix, p, max_classes=10)
            except (BudgetExceeded, HostNotAllowed):
                raise
            except Exception as exc:  # noqa: BLE001
                p.errors.append(f"apex: {type(exc).__name__}: {exc}")

        if args.probe_read and allow:
            try:
                phase(prefix, "read probes")
                probe_reads(fetch, seed_host, prefix, p, allow)
            except (BudgetExceeded, HostNotAllowed):
                raise
            except Exception as exc:  # noqa: BLE001
                p.errors.append(f"probe: {type(exc).__name__}")

        # Progress is a Live region; console.print lands above the bar and the
        # bar redraws below it. A finished prefix returns its unused step
        # estimate to the total so the bar can still reach 100%. Guarded so
        # concurrent workers don't interleave a print with a bar redraw.
        with progress_lock:
            if not args.quiet:
                progress.console.print(_prefix_line(p), soft_wrap=True)
            leftover = est - phase_ran.pop(prefix, 0)
            if leftover > 0:
                total_steps[0] -= leftover
                progress.update(task, total=total_steps[0])

    # Pre-create one PrefixInfo per prefix in order, so run.prefixes keeps
    # prefix order no matter which worker finishes first.
    pinfos = [PrefixInfo(host=seed_host, prefix=pfx) for pfx in prefixes]
    run.prefixes.extend(pinfos)

    try:
        progress.start()
        if heartbeat is not None:
            heartbeat.start()
        if args.workers <= 1:
            for i, prefix in enumerate(prefixes, 1):
                scan_prefix(i, prefix, f, pinfos[i - 1])
        else:
            # One Fetcher per worker thread, each sharing the one Transport
            # (shared rate limiter + budget + cookie jar + evidence log).
            from concurrent.futures import ThreadPoolExecutor, as_completed
            workers = min(args.workers, n_pfx)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = {
                    pool.submit(scan_prefix, i, prefix, f.clone(),
                                pinfos[i - 1]): i
                    for i, prefix in enumerate(prefixes, 1)}
                try:
                    for fut in as_completed(futs):
                        fut.result()      # re-raise worker exceptions here
                except (BudgetExceeded, HostNotAllowed):
                    # Stop handing out work; let in-flight prefixes settle.
                    for fut in futs:
                        fut.cancel()
                    raise

    except HostNotAllowed as exc:
        err_console.print(f"[red]refused:[/] {escape(str(exc))}")
        return 2
    except BudgetExceeded as exc:
        err_console.print(f"[yellow]stopped:[/] {escape(str(exc))}")
        run.notes.append(f"budget exhausted: {exc}")
    except KeyboardInterrupt:
        # Stop scanning but keep whatever we collected: write the partial
        # outputs and summary below rather than losing the whole run.
        interrupted = True
        run.notes.append("interrupted by user (SIGINT); partial results")
        err_console.print("\n[yellow]interrupted[/] - writing partial results "
                          "collected so far")
    finally:
        if heartbeat_stop is not None:
            heartbeat_stop.set()
        if heartbeat is not None:
            heartbeat.join(timeout=2)
        progress.stop()

    run.requests = f.requests
    findings(run)
    gaps = completeness(run)
    # graph.* is opt-in (--graph): no test or consumer depends on it, so the
    # default run no longer pays to build or write it.
    graph = build_graph(run) if args.graph else None
    write_outputs(run, out, graph=graph)
    write_html_report(run, out, gaps)

    diff_summary = None
    if args.compare:
        diff_summary = write_diff(compare(run, load_baseline(args.compare)), out)

    # summary.json sources command/started from the canonical run, not a second
    # recompute, so it can never disagree with command.txt / run.json.
    (out / "summary.json").write_text(json.dumps({
        "seed": run.seed, "requests": run.requests,
        "command": run.command, "started": run.started_at,
        "prefixes": [{"key": p.key, "tech": p.tech, "objects": len(p.objects),
                      "methods": len(p.methods)} for p in run.prefixes],
        "findings": len(run.findings), "gaps": gaps, "diff": diff_summary,
    }, indent=2))

    _print_summary(run, out, gaps, time.monotonic() - started, args.verbose)
    if diff_summary:
        console.print("[bold]diff[/]      " + "  ".join(
            f"{escape(k)}={v}" for k, v in diff_summary.items()))
    if interrupted:
        return 130  # 128 + SIGINT, the conventional Ctrl-C exit code
    return 0 if not gaps else 3


def main() -> int:
    """Console-script entry point: owns the top-level error/interrupt handling
    so `uv run sfdc-autoprobe` (which calls this directly, bypassing the
    `__main__` guard) and `python cli.py` behave identically."""
    try:
        return _run()
    except KeyboardInterrupt:
        # A Ctrl-C outside the scan loop (setup, discovery, output writing):
        # exit quietly with the conventional SIGINT code, no traceback.
        err_console.print("\n[yellow]aborted[/]")
        return 130
    except Exception as exc:  # noqa: BLE001
        err_console.print(f"[bold red]ERROR:[/] {type(exc).__name__}: "
                          f"{escape(str(exc))}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
