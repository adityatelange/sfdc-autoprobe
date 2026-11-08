"""Prefix discovery: robots, sitemap indexes, page routes, bootstrap, CSP."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from .client import Fetcher, site_root

SITEMAP_RE = re.compile(r"^\s*Sitemap:\s*(\S+)", re.I | re.M)
LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
PREFIX_HINT_RE = re.compile(r"/([A-Za-z0-9][A-Za-z0-9_.-]{1,60})/s/")
ROUTE_PATH_RE = re.compile(r'"path"\s*:\s*"/([A-Za-z0-9][A-Za-z0-9_.-]{0,60})"')
DEVNAME_RE = re.compile(r'"devName"\s*:\s*"([A-Za-z0-9_.-]+)"')
CSP_HOST_RE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
VIEW_RE = re.compile(
    r"(/[A-Za-z0-9_.-]+/webruntime/view/[0-9a-f]+/prod/en-US/([A-Za-z0-9_]+)_view)")


def robots(f: Fetcher) -> list[str]:
    try:
        r = f.get(f.url("/robots.txt"), save="robots.txt")
    except Exception:
        return []
    if r.status >= 400 or not r.body:
        return []
    return [m.group(1) for m in SITEMAP_RE.finditer(r.body)]


def sitemap(f: Fetcher, url: str, host: str,
            depth: int, max_depth: int,
            seen: set[str], pages: list[str], prefix_hints: set[str]) -> None:
    """Recursively walk a sitemap or sitemap index."""
    if depth > max_depth or url in seen:
        return
    seen.add(url)
    try:
        r = f.get(url)
    except Exception:
        return
    if r.status >= 400 or not r.body:
        return
    body = r.body
    locs = LOC_RE.findall(body)
    children = [l for l in locs if l.lower().endswith(".xml")]
    for c in children:
        sitemap(f, c, host, depth + 1, max_depth, seen, pages, prefix_hints)
    for loc in locs:
        if loc.lower().endswith(".xml"):
            continue
        if host not in loc:
            continue
        pages.append(loc)
        p = prefix_of(loc)
        if p:
            prefix_hints.add(p)


def prefix_of(url: str) -> str:
    seg = urlparse(url).path.strip("/").split("/")[0] if urlparse(url).path.strip("/") else ""
    if not seg or seg in ("s", "webruntime", "services", "sfc", "servlet",
                          "apex", "static", "resource", "assets", "lwr",
                          "aura", "login", "file"):
        return ""
    return "/" + seg


def from_sitemaps(f: Fetcher, host: str, seed_prefix: str,
                  max_depth: int = 3) -> tuple[list[str], list[str]]:
    """Return (prefixes, pages) reachable from robots + sitemap indexes."""
    seen: set[str] = set()
    pages: list[str] = []
    hints: set[str] = set()

    roots = [sm for sm in robots(f) if host in sm]
    roots += [f.url("/sitemap.xml"), f.url(f"{seed_prefix}/s/sitemap.xml")]
    for root in roots:
        sitemap(f, root, host, 0, max_depth, seen, pages, hints)

    hints.discard(seed_prefix)
    return sorted(hints), pages


def from_page(f: Fetcher, host: str, prefix: str) -> dict:
    """Page-level hints: sibling prefixes, aura/LWR routes, CSP hosts."""
    out = {"prefixes": [], "routes": [], "csp_hosts": []}
    try:
        r = f.page(prefix)
        if r.body:
            f.t.save(f"home-{host.split('.')[0]}-"
                     f"{prefix.strip('/') or 'root'}.html", r.body)
    except Exception:
        return out
    body = r.body or ""
    hints = {"/" + m.group(1) for m in PREFIX_HINT_RE.finditer(body)}
    hints.discard(prefix)
    out["prefixes"] = sorted(hints)

    routes = {m.group(1) for m in ROUTE_PATH_RE.finditer(body)}
    routes |= {m.group(1) for m in DEVNAME_RE.finditer(body)}
    out["routes"] = sorted(r for r in routes if r)

    csp = set()
    for m in CSP_HOST_RE.finditer(body):
        h = m.group(1)
        if h.endswith(("siteforce.com", "force.com", "salesforce.com")):
            csp.add(h)
    out["csp_hosts"] = sorted(csp)
    return out


def bootstrap_routes(f: Fetcher, host: str, prefix: str) -> list[str]:
    """Routes declared in the site bootstrap bundle (Aura or LWR)."""
    routes: set[str] = set()
    f.page(prefix)
    paths = [site_root(prefix) + "bootstrap.js"] + list(f.app_js_urls)
    for path in paths:
        url = path if path.startswith(("http://", "https://")) else f.url(path)
        try:
            r = f.get(url)
        except Exception:
            continue
        if r.status != 200 or not r.body:
            continue
        routes |= {m.group(1) for m in ROUTE_PATH_RE.finditer(r.body)}
        routes |= {m.group(1) for m in DEVNAME_RE.finditer(r.body)}
    return sorted(routes)


def lwr_views(body: str) -> dict[str, str]:
    return {name: url for url, name in VIEW_RE.findall(body)}
