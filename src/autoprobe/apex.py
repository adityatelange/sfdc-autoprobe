"""Apex descriptor enumeration and the non-invoking class oracle (standalone)."""
from __future__ import annotations

import json
import re

from .aura import (acquire_via_pageloader, from_components, from_defs,
                   is_success)
from .client import (BudgetExceeded, Fetcher, HostNotAllowed, MethodInfo,
                     PrefixInfo, classify_method, short, site_root,
                     split_apex_class)
from .discovery import lwr_views
from .classify import LWR_BRIDGE

CLASS_PART = r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?"
APEX_RE = re.compile(
    rf"@salesforce/apex/({CLASS_PART})\.([A-Za-z0-9_]+)")
AURA_APEX_RE = re.compile(
    rf"apex://({CLASS_PART})/ACTION\$([A-Za-z0-9_]+)")
AURA_CLASS_RE = re.compile(
    rf"apex://({CLASS_PART})(?![A-Za-z0-9_/:.])")

STANDARD_VIEWS = {"home", "login", "register", "forgotPassword",
                  "checkPasswordResetEmail", "error", "newsDetail",
                  "scopedHeaderAndFooter"}


ROUTE_RE = re.compile(r'"path"\s*:\s*"/([A-Za-z0-9][A-Za-z0-9_.-]{0,60})"')


def enumerate_all(f: Fetcher, host: str, prefix: str, out: PrefixInfo,
                  defs: list[str] | None = None,
                  components: list[str] | None = None) -> None:
    if out.tech == "lwr":
        _lwr(f, host, prefix, out)
    elif out.tech == "aura":
        _aura_descriptors(f, host, prefix, out)
        _aura_components(f, prefix, out)
        if defs:
            from_defs(f, host, prefix, out, defs)
        if components:
            from_components(f, host, prefix, out, components)
        if not defs and not components:
            acquire_via_pageloader(f, host, prefix, out)
    elif out.tech == "vf":
        # Visualforce is classified but descriptor enumeration is not
        # implemented; say so instead of silently reporting methods=0.
        out.access["methods_unimplemented"] = (
            "vf: controller/RemoteAction enumeration is not implemented")


def _aura_components(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Ask the component controller for the router/app tree and mine it."""
    routes: set[str] = set()
    for name in ("markup://siteforce:routerInitializer",
                 "markup://siteforce:communityApp"):
        try:
            resp = f.aura(prefix, "aura://ComponentController/ACTION$getComponent",
                          {"name": name})
            body = getattr(resp, "body", "") or ""
        except Exception as exc:  # noqa: BLE001
            out.errors.append(f"cmpdef {name}: {type(exc).__name__}")
            continue
        if not is_success(body) and "returnValue" not in body:
            out.access.setdefault("components", {})[name] = short(body, 120)
            continue
        routes |= {m.group(1) for m in ROUTE_RE.finditer(body)}
        for cls, meth in AURA_APEX_RE.findall(body):
            out.methods.append(MethodInfo(
                cls=cls, method=meth, classification=classify_method(meth),
                source="cmpdef"))
        for cls in AURA_CLASS_RE.findall(body):
            out.methods.append(MethodInfo(
                cls=cls, method="", classification="unknown", source="cmpdef"))
        out.access.setdefault("components", {})[name] = "ok"

    if routes:
        out.access["routes"] = sorted(routes)
    out.methods = _dedupe(out.methods)


def _lwr(f: Fetcher, host: str, prefix: str, out: PrefixInfo) -> None:
    body = ""
    try:
        r = f.get(f.url(prefix + "/"))
        body = r.body or ""
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"lwr page: {type(exc).__name__}")
        return

    views = lwr_views(body)
    wanted = {n: u for n, u in views.items()
              if n == "home" or n not in STANDARD_VIEWS}
    for name, url in list(wanted.items())[:6]:
        try:
            r = f.get(f.url(url),
                      save=f"lwr-{host.split('.')[0]}-{prefix.strip('/')}-{name}.js")
            js = r.body or ""
        except Exception as exc:  # noqa: BLE001
            out.errors.append(f"lwr view {name}: {type(exc).__name__}")
            continue
        for cls, meth in APEX_RE.findall(js):
            out.methods.append(MethodInfo(
                cls=cls, method=meth, classification=classify_method(meth),
                source="lwr-view", detail=name))
    out.methods = _dedupe(out.methods)


def _aura_descriptors(f: Fetcher, host: str, prefix: str, out: PrefixInfo) -> None:
    texts = []
    page = f.page(prefix)
    if page.body:
        texts.append(page.body)
    paths = [site_root(prefix) + "bootstrap.js"] + list(f.app_js_urls)
    for path in paths:
        url = path if path.startswith(("http://", "https://")) else f.url(path)
        try:
            r = f.get(url)
            if r.status == 200 and r.body:
                texts.append(r.body)
        except Exception:  # noqa: BLE001
            continue
    seen = set()
    for txt in texts:
        for cls, meth in AURA_APEX_RE.findall(txt):
            key = (cls, meth)
            if key in seen:
                continue
            seen.add(key)
            out.methods.append(MethodInfo(
                cls=cls, method=meth, classification=classify_method(meth),
                source="page-html"))
        for cls in AURA_CLASS_RE.findall(txt):
            key = (cls, "")
            if key in seen:
                continue
            seen.add(key)
            out.methods.append(MethodInfo(
                cls=cls, method="", classification="unknown",
                source="page-html"))
    out.methods = _dedupe(out.methods)


def _dedupe(methods: list[MethodInfo]) -> list[MethodInfo]:
    seen, out = set(), []
    for m in methods:
        k = (m.cls, m.method)
        if k in seen:
            continue
        seen.add(k)
        out.append(m)
    return out


ORACLE_KNOWN_STATES = frozenset({
    "class_granted", "class_exists_denied", "feature_disabled", "out_of_sync",
    "not_found", "exists",
})


def oracle_state(body: str) -> str:
    """Map an Apex execution error body to a stable oracle state.

    Kept as a pure function so the expected Salesforce wording is covered by
    offline fixtures; an unrecognised reply becomes `unknown` rather than an
    opaque snippet, and `outputs.findings` raises it as a finding.
    """
    text = body or ""
    if "No apex action available for" in text:
        return "class_granted"          # resolved, method does not exist
    if "do not have access to the Apex class" in text:
        return "class_exists_denied"    # exists, guest blocked
    if "This feature is not currently enabled" in text:
        return "feature_disabled"       # ApexActionController gated for this user
    if "clientOutOfSync" in text:
        return "out_of_sync"
    if "not found" in text.lower() or "invalid" in text.lower():
        return "not_found"
    if is_success(text):
        return "exists"
    return "unknown"


def class_oracle(f: Fetcher, prefix: str, out: PrefixInfo,
                 max_classes: int = 5) -> None:
    """Probe class existence WITHOUT executing a real method."""
    framework = {"Function", "List", "Map", "Number", "SObject", "String",
                 "Boolean", "Integer", "Id", "Object", "Date", "Datetime",
                 "Decimal", "void", "Set"}
    classes = [c for c in sorted({m.cls for m in out.methods})
               if c not in framework][:max_classes]
    if not classes:
        return
    # Probe every class in ONE batched POST (was one POST per class). Each
    # action is an ApexActionController execute of a method that cannot exist,
    # so the error shape reveals whether the CLASS resolves - without running
    # any real method. oracle_state reads the per-action error, so we ask for
    # the full action dicts (full=True) and wrap each in a single-action
    # envelope for oracle_state, preserving the exact behaviour of the old
    # per-class parse.
    actions = []
    for cls in classes:
        namespace, classname = split_apex_class(cls)
        actions.append(
            ("aura://ApexActionController/ACTION$execute",
             {"namespace": namespace, "classname": classname,
              "method": "autoprobe_probe_no_such_method",
              "params": {}, "cacheable": False, "isContinuation": False}))
    try:
        acts = f.aura_batch(prefix, actions, full=True)
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        for cls in classes:
            out.access.setdefault("class_oracle", {})[cls] = type(exc).__name__
        return
    for cls, act in zip(classes, acts):
        if act is None:
            out.access.setdefault("class_oracle", {})[cls] = "no_reply"
            continue
        body = json.dumps({"actions": [act]})
        state = oracle_state(body)
        out.access.setdefault("class_oracle", {})[cls] = state
        if state == "unknown":
            out.access.setdefault("class_oracle_detail", {})[cls] = short(
                body, 160)


def probe_state(message: str) -> str:
    """Classify an Aura/LWR probe error message.

    Aura answers HTTP 200 even when the action failed, so the meaningful
    signal lives in `actions[0].error[].message`.
    """
    low = (message or "").lower()
    if "value provided is invalid for action parameter" in low:
        return "exists_params_required"   # method resolved; shape was wrong
    if "do not have access" in low:
        return "denied"
    if "this feature is not currently enabled" in low:
        return "feature_disabled"
    if "no apex action available" in low:
        return "not_found"
    return "error"


def probe_outcome(resp) -> dict:
    """Summarise a probe response: HTTP status plus Aura action state/error."""
    body = getattr(resp, "body", "") or ""
    out: dict = {"status": getattr(resp, "status", 0), "head": short(body, 160)}
    try:
        payload = json.loads(body)
    except Exception:  # noqa: BLE001
        return out
    if not isinstance(payload, dict):
        return out
    acts = payload.get("actions")
    if isinstance(acts, list) and acts and isinstance(acts[0], dict):
        act = acts[0]
        if act.get("state"):
            out["state"] = act["state"]
        errs = act.get("error") or []
        if isinstance(errs, list) and errs and isinstance(errs[0], dict):
            msg = str(errs[0].get("message", ""))
            if msg:
                out["error"] = msg[:200]
                out["outcome"] = probe_state(msg)
            if errs[0].get("exceptionType"):
                out["exception_type"] = errs[0]["exceptionType"]
            if "isUserDefinedException" in errs[0]:
                out["user_defined"] = bool(errs[0]["isUserDefinedException"])
        elif act.get("state") == "SUCCESS":
            out["outcome"] = "invoked"
    elif "returnValue" in payload:
        out["outcome"] = "invoked"          # LWR bridge shape
    return out


def probe_reads(f: Fetcher, host: str, prefix: str, out: PrefixInfo,
                allow: set[str], max_probes: int = 20) -> None:
    """Invoke ONLY allow-listed, read-classified methods with params {}.

    Aura and LWR have different transports but share the same gate: the method
    must classify as `read` and appear verbatim in the operator's allow-list.
    """
    if out.tech not in ("lwr", "aura"):
        out.access["probe_skipped"] = (
            f"tech={out.tech}: probes support lwr/aura only")
        return
    done = 0
    for m in out.methods:
        if done >= max_probes:
            break
        if m.classification != "read" or m.method not in allow:
            continue
        namespace, classname = split_apex_class(m.cls)
        payload = {"namespace": namespace, "classname": classname,
                   "method": m.method, "params": {}, "cacheable": False,
                   "isContinuation": False}
        key = f"{m.cls}.{m.method}"
        try:
            if out.tech == "lwr":
                resp = f.t.post_json(f.url(prefix + LWR_BRIDGE), payload)
            else:
                resp = f.aura(prefix,
                              "aura://ApexActionController/ACTION$execute",
                              payload)
            out.access.setdefault("read_probes", {})[key] = {
                "tech": out.tech, **probe_outcome(resp)}
            done += 1
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            out.access.setdefault("read_probes", {})[key] = {
                "tech": out.tech, "error": type(exc).__name__}
