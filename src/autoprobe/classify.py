"""Prefix classification and access-path probing (standalone)."""
from __future__ import annotations

import json
import re

from .client import BudgetExceeded, Fetcher, PrefixInfo, short

CONFIG_DESC = ("serviceComponent://ui.force.components.controllers.hostConfig."
               "HostConfigController/ACTION$getConfigData")
LWR_BRIDGE = "/webruntime/api/apex/execute"
LWR_DATA = "/webruntime/api/data/v64.0/"
FALLBACK_AURA = "/aura"

# Host suffixes that are unambiguously Salesforce-owned. A host ending in one
# of these IS Salesforce regardless of what its home page renders, so it must
# never be written off as non_sf (e.g. *.lightning.force.com shells, org
# domains, or community sites that redirect to a login without the usual
# community markers). Covers force.com and its lightning./my. subdomains,
# salesforce.com, the *-sites and my.site.com community domains, Visualforce,
# and Salesforce-hosted content domains.
SF_HOST_SUFFIXES = (
    ".force.com", ".salesforce.com", ".salesforce-sites.com",
    ".site.com", ".siteforce.com", ".visualforce.com",
    ".force-user-content.com", ".documentforce.com",
    ".salesforce-experience.com", ".sfcrmproducts.com",
)


def is_salesforce_host(host: str) -> bool:
    """True when the host is on a known Salesforce-owned domain."""
    h = (host or "").split(":", 1)[0].strip().lower().rstrip(".")
    return any(h == s.lstrip(".") or h.endswith(s) for s in SF_HOST_SUFFIXES)


def _try_aura_promotion(f: Fetcher, prefix: str, out: PrefixInfo,
                        key: str) -> None:
    """One opt-in getConfigData probe against a denied/gated prefix: a 'closed'
    site whose Aura endpoint still answers unauthenticated is promoted to a
    full Aura pass. `key` names the access-map entry for the outcome."""
    try:
        resp = f.config(prefix)
        val, raw = parse_aura(resp)
        if isinstance(val, dict) and val.get("siteURLPrefix") is not None:
            out.tech = "aura"
            out.site_prefix = val.get("siteURLPrefix", "")
            out.network = val.get("currentNetworkId", "")
            out.org = val.get("defaultOrgDomain", "")
            out.access[key] = "executes; promoted"
        else:
            out.access[key] = short(raw, 80) or "no answer"
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access[key] = type(exc).__name__


def parse_aura(resp) -> tuple[dict, str]:
    """Return (returnValue, raw body)."""
    body = getattr(resp, "body", "") or ""
    try:
        payload = json.loads(body)
    except Exception:  # noqa: BLE001
        return {}, body
    acts = payload.get("actions") or []
    if acts and isinstance(acts[0], dict):
        rv = acts[0].get("returnValue")
        return (rv if isinstance(rv, dict) else {}), body
    return {}, body


def classify(f: Fetcher, host: str, prefix: str, out: PrefixInfo, *,
             probe_denied: bool = False) -> None:
    base = f.url(prefix)

    home = f.page(prefix)
    body = home.body or ""
    out.status = home.status
    out.access["fwuid"] = getattr(f, "fwuid", "")
    out.access["context_loaded"] = bool(getattr(f, "loaded", {}))
    app_js = getattr(f, "app_js_urls", [])
    if app_js:
        out.access["app_js"] = app_js[:3]
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    out.title = (m.group(1).strip()[:120] if m else "")
    if body:
        f.t.save(f"home-{host.split('.')[0]}-"
                 f"{prefix.strip('/') or 'root'}.html", body)

    login_gate = (home.status in (401, 403)
                  or "CommunityLoginPage" in body
                  or "redirectOnLoad" in body
                  or "/s/login?ec=302" in body)
    if login_gate:
        out.tech = "denied"
        out.access["login_gate"] = "true"
        # Opt-in single probe: a "closed site" from a browser login gate whose
        # Aura endpoint still answers. Data findings have come from exactly that
        # shape, which a default run would drop.
        if probe_denied:
            _try_aura_promotion(f, prefix, out, "login_gate_aura")
        return
    if out.title.lower() in ("page not found", "404 not found") \
            or "pageNotFound.html" in body:
        out.tech = "dead"
        return

    is_lwr = "/webruntime/" in body or "lwrjs" in body or "webruntime-app" in body
    is_vf = "vforcesite" in body

    # Aura
    try:
        resp = f.config(prefix)
        val, raw = parse_aura(resp)
        if val.get("siteURLPrefix") is not None:
            out.tech = "aura"
            out.site_prefix = val.get("siteURLPrefix", "")
            out.network = val.get("currentNetworkId", "")
            out.org = val.get("defaultOrgDomain", "")
            out.access["aura_getConfigData"] = "SUCCESS"
            return
        if "invalidSession" in raw:
            out.tech = "denied"
            out.access["aura_getConfigData"] = "invalidSession"
            return
        out.access["aura_getConfigData"] = short(raw, 160)
    except BudgetExceeded:
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["aura_getConfigData"] = type(exc).__name__

    # LWR bridge
    try:
        br = f.get(base + LWR_BRIDGE,
                   save=f"lwr-{host.split('.')[0]}-{prefix.strip('/') or 'root'}.json")
        b = br.body or ""
        if br.status == 400 and "JSONObject" in b:
            out.tech = "lwr"
            out.access["lwr_bridge"] = "live"
        else:
            out.access["lwr_bridge"] = f"status={br.status} {short(b, 80)}"
    except Exception as exc:  # noqa: BLE001
        out.access["lwr_bridge"] = type(exc).__name__

    if out.tech == "lwr":
        try:
            r = f.get(base + LWR_DATA)
            out.access["lwr_data"] = f"status={r.status} {short(r.body or '', 60)}"
        except Exception as exc:  # noqa: BLE001
            out.access["lwr_data"] = type(exc).__name__
        return

    if is_lwr:
        out.tech = "lwr"
        return

    for path in ("/services/apexrest/", "/apex/"):
        try:
            r = f.get(base + path)
            out.access[f"path{path}"] = f"status={r.status} {short(r.body or '', 60)}"
        except Exception as exc:  # noqa: BLE001
            out.access[f"path{path}"] = type(exc).__name__

    if is_vf:
        out.tech = "vf"
    elif home.status in (301, 302):
        out.tech = "denied"
    elif home.status == 404:
        out.tech = "dead"
    elif is_salesforce_host(host):
        # Known Salesforce domain that showed no community/Aura/LWR/VF surface
        # (typically a Lightning/org domain or a gate that redirected us to a
        # login without the usual markers). It is Salesforce, just not an open
        # community - record it as denied, never non_sf, so it isn't silently
        # dropped.
        out.tech = "denied"
        out.access["sf_host"] = "salesforce domain; no open community surface"
        # Same opt-in probe as the login-gate path: the Aura backend may still
        # answer on a gated SF host.
        if probe_denied:
            _try_aura_promotion(f, prefix, out, "sf_host_aura")
    else:
        out.tech = "non_sf"
