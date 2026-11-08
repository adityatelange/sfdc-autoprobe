"""Aura component-definition pipeline.

Headless limits first: an Aura community only exposes `auraCmpDef` for a
`_def` id that the browser receives at runtime (`sitelayout://siteforce-
generatedpage-<uuid>.c<N>`). That id is not present in the HTML, the app
bundle or the router component on the sites tested, so it cannot be derived
offline.

What this module does:

* extracts `auraCmpDefBaseURI` from the app bundle (the `_au`, `_style`,
  `_plk`-family parameters),
* fetches and parses defs supplied by the operator (`--defs FILE`), which is
  how a browser-captured def is replayed,
* parses any component-definition JS for `apex://Class/ACTION$method`,
* probes component names supplied with `--components FILE` via
  `ComponentController.getComponent`.
"""
from __future__ import annotations

import re
from pathlib import Path

from .client import Fetcher, MethodInfo, PrefixInfo, classify_method, short

CLASS_PART = r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)?"
APEX_ACTION_RE = re.compile(
    rf"apex://({CLASS_PART})/ACTION\$([A-Za-z0-9_]+)")
LWR_APEX_RE = re.compile(
    rf"@salesforce/apex/({CLASS_PART})\.([A-Za-z0-9_]+)")
APEX_CLASS_RE = re.compile(
    rf'apex://({CLASS_PART})(?![A-Za-z0-9_/:".])')
BASE_URI_RE = re.compile(r'"auraCmpDefBaseURI"\s*:\s*"([^"]+)"')
DEF_RE = re.compile(r'(?:sitelayout|markup|component)://[A-Za-z0-9_./-]{4,160}')
SUCCESS_RE = re.compile(r'"state"\s*:\s*"SUCCESS"')


def is_success(body: str) -> bool:
    """True for an Aura action success, tolerating JSON whitespace."""
    return bool(SUCCESS_RE.search(body or ""))


def base_uri(f: Fetcher, host: str, prefix: str) -> str:
    """Find the auraCmpDef base query string in the site's app bundle."""
    try:
        page = f.page(prefix)
    except Exception:  # noqa: BLE001
        return ""
    srcs = [s for s in re.findall(r'<script[^>]+src="([^"]+)"',
                                  page.body or "")
            if "/s/sfsites/l/" in s]
    for s in getattr(f, "app_js_urls", []):
        if s not in srcs:
            srcs.append(s)
    for src in srcs[:8]:
        url = src if src.startswith("http") else f.url(src)
        try:
            js = f.get(url).body or ""
        except Exception:  # noqa: BLE001
            continue
        m = BASE_URI_RE.search(js)
        if m:
            return m.group(1)
    return ""


def fetch_def(f: Fetcher, host: str, prefix: str, base: str, def_id: str) -> str:
    url = f.url(f"{prefix}/s/sfsites{base}&_def={def_id}")
    try:
        r = f.get(url)
    except Exception:  # noqa: BLE001
        return ""
    body = r.body or ""
    return "" if "componentDefLoaderError" in body[:200] else body


def parse(text: str, source: str = "cmpdef") -> list[MethodInfo]:
    out: list[MethodInfo] = []
    seen = set()
    pairs = APEX_ACTION_RE.findall(text) + LWR_APEX_RE.findall(text)
    for cls, meth in pairs:
        key = (cls, meth)
        if key in seen:
            continue
        seen.add(key)
        out.append(MethodInfo(cls=cls, method=meth,
                              classification=classify_method(meth),
                              source=source))
    for cls in APEX_CLASS_RE.findall(text):
        key = (cls, "")
        if key in seen:
            continue
        seen.add(key)
        out.append(MethodInfo(cls=cls, method="", classification="unknown",
                              source=source))
    return out


DEF_PARAM_RE = re.compile(r"[?&]_def=([^&\"'\\s]+)")
DEF_URI_RE = re.compile(r"(?:sitelayout|markup|component)://[A-Za-z0-9_./-]{4,160}")


def harvest_defs(text: str) -> list[str]:
    """Pull _def values out of a HAR, saved HTML or JS bundle."""
    from urllib.parse import unquote
    found: list[str] = []
    for raw in DEF_PARAM_RE.findall(text):
        d = unquote(raw)
        if d and d not in found:
            found.append(d)
    for d in DEF_URI_RE.findall(text):
        if not d.startswith(("markup://c:", "component://", "sitelayout://siteforce-generatedpage")):
            continue
        if d not in found:
            found.append(d)
    return found


def defs_from_file(path: str) -> list[str]:
    try:
        return harvest_defs(Path(path).read_text(encoding="utf-8",
                                                 errors="replace"))
    except Exception:  # noqa: BLE001
        return []


def parse_bundles(paths: list[str]) -> list[MethodInfo]:
    """Parse saved auraCmpDef bundles offline (no network)."""
    out: list[MethodInfo] = []
    for pth in paths:
        p = Path(pth)
        files = [p] if p.is_file() else sorted(p.glob("*.js"))
        for fp in files:
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                continue
            out.extend(parse(text, source=f"bundle:{fp.name}"))
    seen, deduped = set(), []
    for m in out:
        k = (m.cls, m.method)
        if k in seen:
            continue
        seen.add(k)
        deduped.append(m)
    return deduped


def load_lines(path: str) -> list[str]:
    if not path:
        return []
    out = []
    for line in open(path, encoding="utf-8").read().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def from_defs(f: Fetcher, host: str, prefix: str, out: PrefixInfo,
              defs: list[str], max_defs: int = 10) -> None:
    if not defs:
        return
    base = base_uri(f, host, prefix)
    out.access["cmpdef_base"] = bool(base)
    if not base:
        out.errors.append("cmpdef: no auraCmpDefBaseURI found")
        return
    for d in defs[:max_defs]:
        body = fetch_def(f, host, prefix, base, d)
        if not body:
            out.access.setdefault("cmpdef_misses", []).append(short(d, 80))
            continue
        methods = parse(body)
        out.access.setdefault("cmpdef_defs", {})[d] = {
            "bytes": len(body), "methods": len(methods)}
        out.methods.extend(methods)
    if out.methods:
        seen, deduped = set(), []
        for m in out.methods:
            k = (m.cls, m.method)
            if k not in seen:
                seen.add(k)
                deduped.append(m)
        out.methods = deduped


def from_components(f: Fetcher, host: str, prefix: str, out: PrefixInfo,
                    names: list[str], max_components: int = 10) -> None:
    for name in names[:max_components]:
        full = name if name.startswith("markup://") else f"markup://c:{name}"
        try:
            resp = f.aura(prefix,
                          "aura://ComponentController/ACTION$getComponent",
                          {"name": full})
        except Exception as exc:  # noqa: BLE001
            out.errors.append(f"component {full}: {type(exc).__name__}")
            continue
        body = getattr(resp, "body", "") or ""
        if not is_success(body):
            out.access.setdefault("component_misses", []).append(short(full, 60))
            continue
        methods = parse(body, source="component")
        if methods:
            out.access.setdefault("component_defs", {})[full] = len(methods)
            out.methods.extend(methods)


def routes_from_router(f: Fetcher, prefix: str) -> dict:
    """Route table from siteforce:routerInitializer (path -> metadata)."""
    try:
        resp = f.aura(prefix, "aura://ComponentController/ACTION$getComponent",
                      {"name": "markup://siteforce:routerInitializer"})
    except Exception:  # noqa: BLE001
        return {}
    try:
        import json as _json
        rv = _json.loads(resp.body or "{}")["actions"][0]["returnValue"]
        return (rv.get("model") or {}).get("routes") or {}
    except Exception:  # noqa: BLE001
        return {}


def acquire_via_pageloader(f: Fetcher, host: str, prefix: str,
                           out: PrefixInfo, max_routes: int = 4) -> None:
    """Try to make the server render a page and hand back its componentDefs.

    Records the route table either way; pageLoader is best-effort because on
    the tested sites it answers with an internal error when called headlessly.
    """
    routes = routes_from_router(f, prefix)
    if routes:
        out.access["routes"] = sorted(routes)[:20]
        out.access["route_meta"] = {
            p: {k: v.get(k) for k in ("dev_name", "id", "view_uuid",
                                      "view_uddid", "event", "is_public",
                                      "themeLayoutType")}
            for p, v in list(routes.items())[:20]}
    page_defs: list[str] = []

    def route_rank(item: tuple[str, dict]) -> tuple:
        path, meta = item
        dynamic = 1 if ":" in path else 0
        public = 0 if str(meta.get("is_public", "")).lower() == "true" else 1
        return (0 if path == "/" else 1, dynamic, public, path)

    for path, meta in sorted(routes.items(), key=route_rank)[:max_routes]:
        view_uuid = meta.get("view_uuid")
        route_id = meta.get("id")
        if not view_uuid or not route_id:
            continue
        # Route shape per public research: `viewId` is the route record id;
        # `params.viewid` is the view UUID. Omitting hasAttrVaringCmps /
        # priority makes pageLoader answer with an internal error.
        attrs = {
            "viewId": route_id,
            "routeType": meta.get("event") or "home",
            "themeLayoutType": meta.get("themeLayoutType") or "Inner",
            "params": {"viewid": view_uuid,
                       "view_uddid": meta.get("view_uddid", ""),
                       "entity_name": "", "audience_name": "",
                       "picasso_id": "", "routeId": ""},
            "hasAttrVaringCmps": False,
            "pageLoadType": "STANDARD_PAGE_CONTENT",
            "includeLayout": True,
            "priority": "0",
        }
        try:
            resp = f.aura(prefix,
                          "aura://ComponentController/ACTION$getComponent",
                          {"name": "markup://siteforce:pageLoader",
                           "attributes": attrs})
        except Exception:  # noqa: BLE001
            continue
        body = getattr(resp, "body", "") or ""
        if not is_success(body):
            out.access.setdefault("pageloader_errors", []).append(
                f"{path}: {short(body, 80)}")
            continue
        defs = DEF_URI_RE.findall(body)
        if defs:
            out.access.setdefault("pageloader_defs", {})[path] = defs[:8]
        for d in defs:
            if d.startswith(("sitelayout://", "component://", "markup://c:")) \
                    and d not in page_defs:
                page_defs.append(d)
        out.methods.extend(parse(body, source="pageloader"))
    if page_defs and not any(m.method for m in out.methods):
        # Fall back to the _def ids only when pageLoader itself yielded no
        # real methods (some sites still refuse auraCmpDef for these ids).
        from_defs(f, host, prefix, out, page_defs[:8])
    if out.methods:
        seen, deduped = set(), []
        for m in out.methods:
            k = (m.cls, m.method)
            if k in seen:
                continue
            seen.add(k)
            deduped.append(m)
        out.methods = deduped
