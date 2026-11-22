"""Core models and the standalone fetcher."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .http import Transport
# Re-exported for classify/apex/objects/cli, which import them `from .client`.
# Named in __all__ so linters see the re-export as intentional, not dead.
from .http import BudgetExceeded, HostNotAllowed, scope_matches

__all__ = ["Fetcher", "PrefixInfo", "Run", "Verdict", "MethodInfo",
           "site_root", "Transport", "BudgetExceeded", "HostNotAllowed",
           "scope_matches"]

AURA_PATH = "/s/sfsites/aura"
# Aura endpoint candidates, tried in order until one answers (matches the set
# aura-inspector probes). The resolved one is cached per prefix.
AURA_PATHS = ("/s/sfsites/aura", "/s/aura", "/aura", "/sfsites/aura")
CONFIG_DESC = ("serviceComponent://ui.force.components.controllers.hostConfig."
               "HostConfigController/ACTION$getConfigData")
COMMUNITY_APP = "siteforce:communityApp"

# run.json shape version. Bump only on a breaking change to the structure that
# consumers read (prefix/object/method/access shape); additive fields do not
# bump. `Run.from_dict` validates it so a `render`/`--compare` consumer fails
# clearly on an incompatible file rather than crashing obscurely.
SCHEMA_VERSION = 1

AURA_FW_RE = re.compile(r"/s/sfsites/auraFW/javascript/([A-Za-z0-9_.-]{10,})/")
APP_JS_RE = re.compile(r"/s/sfsites/l/[^\"'<>;\s]+/(?:app|appcore)\.js[^\"'<>;\s]*")
CONTEXT_URL_RE = re.compile(
    r"/s/sfsites/l/([^\"'<>;\s]+)/app(?:core)?\.js")


def site_root(prefix: str) -> str:
    """Experience-site root for a prefix: `/Foo` -> `/Foo/s/`, `` -> `/s/`."""
    p = (prefix or "").rstrip("/")
    if not p:
        return "/s/"
    if p.endswith("/s"):
        return p + "/"
    return p + "/s/"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Verdict:
    object: str
    verdict: str            # one of the VERDICT_* constants in objects.py
    count: int | None = None    # totalCount, when the server reported it
    edges: int | None = None    # rows returned by the same count read
    note: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Verdict":
        return cls(object=d.get("object", ""), verdict=d.get("verdict", ""),
                   count=d.get("count"), edges=d.get("edges"),
                   note=d.get("note", ""))


@dataclass
class MethodInfo:
    cls: str
    method: str
    classification: str
    source: str
    detail: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "MethodInfo":
        return cls(cls=d.get("cls", ""), method=d.get("method", ""),
                   classification=d.get("classification", ""),
                   source=d.get("source", ""), detail=d.get("detail", ""))


@dataclass
class PrefixInfo:
    host: str
    prefix: str
    tech: str = "unknown"
    status: int | None = None
    title: str = ""
    org: str = ""
    network: str = ""
    site_prefix: str = ""
    map_source: str = ""
    objects: dict[str, Verdict] = field(default_factory=dict)
    methods: list[MethodInfo] = field(default_factory=list)
    access: dict[str, Any] = field(default_factory=dict)
    files: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.host}{self.prefix}"

    @classmethod
    def from_dict(cls, d: dict) -> "PrefixInfo":
        """Rebuild a PrefixInfo from its asdict() form. `access`/`files` are
        free-form and kept as-loaded (JSON already coerced them); only the
        typed objects/methods lists are reconstructed into dataclasses."""
        p = cls(host=d.get("host", ""), prefix=d.get("prefix", ""))
        p.tech = d.get("tech", "unknown")
        p.status = d.get("status")
        p.title = d.get("title", "")
        p.org = d.get("org", "")
        p.network = d.get("network", "")
        p.site_prefix = d.get("site_prefix", "")
        p.map_source = d.get("map_source", "")
        p.objects = {k: Verdict.from_dict(v)
                     for k, v in (d.get("objects") or {}).items()}
        p.methods = [MethodInfo.from_dict(m) for m in (d.get("methods") or [])]
        p.access = dict(d.get("access") or {})
        p.files = dict(d.get("files") or {})
        p.errors = list(d.get("errors") or [])
        return p


@dataclass
class Run:
    seed: str
    started: str = field(default_factory=now)
    prefixes: list[PrefixInfo] = field(default_factory=list)
    leads: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    requests: int = 0
    findings: list[dict] = field(default_factory=list)
    # The exact (secret-redacted) invocation and start time, folded into the
    # canonical record so summary.json / command.txt / a future `render` all
    # read one source instead of recomputing from sys.argv.
    command: str = ""
    started_at: str = ""

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "seed": self.seed, "started": self.started, "finished": now(),
            "requests": self.requests,
            "command": self.command, "started_at": self.started_at,
            "prefixes": [asdict(p) for p in self.prefixes],
            "leads": self.leads, "notes": self.notes,
            "findings": self.findings,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Run":
        """Inverse of to_dict: rebuild a Run so the derived writers (CSV, HTML,
        graph, diff) can run off a loaded run.json, making it the single source
        of truth. Raises ValueError on an incompatible schema_version."""
        ver = d.get("schema_version")
        if ver is not None and ver != SCHEMA_VERSION:
            raise ValueError(
                f"run.json schema_version {ver!r} != supported "
                f"{SCHEMA_VERSION}; regenerate with a matching tool version")
        r = cls(seed=d.get("seed", ""))
        r.started = d.get("started", "")
        r.requests = d.get("requests", 0)
        r.command = d.get("command", "")
        r.started_at = d.get("started_at", "")
        r.prefixes = [PrefixInfo.from_dict(p) for p in (d.get("prefixes") or [])]
        r.leads = list(d.get("leads") or [])
        r.notes = list(d.get("notes") or [])
        r.findings = list(d.get("findings") or [])
        return r


def aura_context(fwuid: str = "x", loaded: dict | None = None) -> dict:
    return {"mode": "PROD", "fwuid": fwuid, "app": COMMUNITY_APP,
            "loaded": dict(loaded or {}), "dn": [], "globals": {},
            "uad": False}


class Fetcher:
    """Thin wrapper over Transport that knows the Aura/LWR shapes."""

    def __init__(self, out: Path, scheme: str = "https", *,
                 token: str = "null", sid: str = "", **transport_kw):
        self.out = out
        self.token = token or "null"
        # Bare session id (no `sid=` prefix), for callers that need it in a
        # body rather than the cookie - e.g. the SOAP <sessionId> header.
        self.sid = sid[4:] if sid.startswith("sid=") else sid
        cookie = ""
        if sid:
            cookie = sid if sid.startswith("sid=") else f"sid={sid}"
        self.t = Transport(out=out, cookie=cookie or None, **transport_kw)
        self.scheme = scheme
        self._reset_state()

    def _reset_state(self) -> None:
        """Per-prefix mutable state. Kept separate from the shared Transport so
        a cloned Fetcher (one per worker) starts clean without touching the
        other workers' fwuid/context/caches."""
        self.host = ""
        self.fwuid = "x"
        self.loaded: dict = {}
        self.app_js_urls: list[str] = []
        self._config: dict[str, Any] = {}
        self._get_cache: dict[str, Any] = {}
        # Whether executeGraphQL is live on a prefix (None = not yet probed).
        # Drives the getItems count fallback on GraphQL-disabled sites.
        self._gql_live: dict[str, bool] = {}
        # Resolved Aura endpoint path per prefix (filled on first successful
        # call), so the candidate chain runs once, not on every request.
        self._aura_endpoint: dict[str, str] = {}

    def clone(self) -> "Fetcher":
        """A sibling Fetcher that SHARES the Transport (one rate limiter, one
        budget counter, one cookie jar, one evidence log) but has its own
        per-prefix state. Used to scan prefixes in parallel without the
        fwuid/context of one prefix clobbering another."""
        sib = object.__new__(Fetcher)
        sib.out = self.out
        sib.token = self.token
        sib.sid = self.sid
        sib.t = self.t              # shared, thread-safe
        sib.scheme = self.scheme
        sib._reset_state()
        return sib

    def bind(self, host: str) -> None:
        self.host = host

    def url(self, path: str) -> str:
        return f"{self.scheme}://{self.host}{path}"

    # -- raw ---------------------------------------------------------------
    def get(self, url: str, *, save: str = "", follow: bool = False,
            cache: bool = True):
        if cache and url in self._get_cache:
            resp = self._get_cache[url]
        else:
            resp = self.t.get(url)
            if cache:
                self._get_cache[url] = resp
        if save:
            self.t.save(save, resp.body)
        return resp

    def page(self, prefix: str):
        """Fetch the site page, falling back to `/prefix/` for non-LWR sites."""
        root = site_root(prefix)
        resp = self.get(self.url(root))
        if resp.status in (404, 410):
            alt = self.get(self.url((prefix.rstrip("/") or "") + "/"))
            if alt.status < 400:
                resp = alt
        self.note_page(prefix, resp)
        return resp

    def note_page(self, prefix: str, resp) -> None:
        """Harvest fwuid, app.js URLs and the loaded-app context from a page."""
        body = getattr(resp, "body", "") or ""
        headers = getattr(resp, "headers", {}) or {}
        link = ""
        for k, v in headers.items():
            if str(k).lower() == "link" and isinstance(v, str):
                link = v
                break
        text = link + "\n" + body
        m = AURA_FW_RE.search(text)
        if m:
            self.fwuid = m.group(1)
        urls: list[str] = []
        for m in APP_JS_RE.finditer(text):
            u = m.group(0)
            if u not in urls:
                urls.append(u)
        for m in CONTEXT_URL_RE.finditer(text):
            try:
                ctx = json.loads(unquote(m.group(1)))
            except Exception:  # noqa: BLE001
                continue
            if isinstance(ctx, dict):
                if isinstance(ctx.get("fwuid"), str) and ctx["fwuid"]:
                    self.fwuid = ctx["fwuid"]
                if isinstance(ctx.get("loaded"), dict):
                    self.loaded = ctx["loaded"]
        m = re.search(r'"fwuid"\s*:\s*"([A-Za-z0-9_.-]{10,})"', body)
        if m:
            self.fwuid = m.group(1)
        m = re.search(r'"loaded"\s*:\s*(\{[^{}]{0,500}\})', body)
        if m:
            try:
                loaded = json.loads(m.group(1))
                if isinstance(loaded, dict):
                    self.loaded = loaded
            except Exception:  # noqa: BLE001
                pass
        self.app_js_urls = urls[:10]

    def post_form(self, url: str, fields: dict[str, str], *, save: str = ""):
        resp = self.t.post_form(url, fields)
        if save:
            self.t.save(save, resp.body)
        return resp

    # -- aura --------------------------------------------------------------
    def harvest_fwuid(self, prefix: str) -> str:
        """Find the real fwuid from the page, Link header or app bundle."""
        pat = re.compile(r'fwuid["\']?\s*[:=]\s*["\']([A-Za-z0-9_-]{15,})')
        self.page(prefix)   # side effect: harvests fwuid/app_js into self
        if self.fwuid != "x":
            return self.fwuid
        for path in ([site_root(prefix) + "bootstrap.js"]
                     + list(self.app_js_urls)):
            try:
                r = self.get(path if path.startswith("http") else self.url(path))
            except Exception:  # noqa: BLE001
                continue
            self.note_page(prefix, r)
            body = r.body or ""
            m = AURA_FW_RE.search(body) or pat.search(body)
            if m:
                self.fwuid = m.group(1)
                return self.fwuid
        return "" if self.fwuid == "x" else self.fwuid

    def _aura_post(self, url: str, message: dict, fwuid: str) -> Any:
        return self.post_form(url, {
            "message": json.dumps(message),
            "aura.context": json.dumps(aura_context(fwuid, self.loaded)),
            "aura.pageURI": self._page_uri(url),
            "aura.token": self.token,
        })

    def _page_uri(self, aura_url: str) -> str:
        """The site page the POST claims to come from, e.g. /Foo/s/.

        Derived from the request path by dropping the Aura endpoint suffix;
        some sites validate aura.pageURI, so a real value beats a placeholder.
        """
        path = urlparse(aura_url).path or "/"
        for ep in AURA_PATHS:
            if path.endswith(ep):
                return site_root(path[: -len(ep)])
        return site_root(path)

    @staticmethod
    def _aura_ok(resp) -> bool:
        """A usable Aura response: 200 with a non-HTML (JSON) body."""
        body = getattr(resp, "body", "") or ""
        return getattr(resp, "status", 0) == 200 and bool(body) \
            and not body.lstrip().startswith("<")

    def aura(self, prefix: str, descriptor: str, params: dict,
             *, fwuid: str | None = None) -> Any:
        message = {"actions": [{
            "id": "1;a", "descriptor": descriptor,
            "callingDescriptor": "UNKNOWN", "params": params}]}
        use_fwuid = fwuid or self.fwuid

        resp = self._aura_send(prefix, message, use_fwuid)
        body = getattr(resp, "body", "") or ""
        # stale/placeholder fwuid -> harvest and retry once
        if fwuid is None and "clientOutOfSync" in body:
            real = self.harvest_fwuid(prefix)
            if real and real != self.fwuid:
                self.fwuid = real
                resp = self._aura_send(prefix, message, real)
        return resp

    def aura_batch(self, prefix: str, actions: list[tuple[str, dict]],
                   *, chunk: int = 100, full: bool = False,
                   fwuid: str | None = None) -> list[Any]:
        """Send many Aura actions with as few POSTs as possible: up to `chunk`
        actions per request (aura-inspector batches up to 100), instead of one
        POST each. Results align 1:1 with `actions` (None where an action had no
        reply), so an N-object describe or oracle sweep costs ~N/100 requests,
        not N.

        `actions` is a list of (descriptor, params). Each gets a unique id so
        responses are matched back by id, not position (Aura may reorder/drop).
        With full=False each result is the action's returnValue; with full=True
        it is the whole action dict (state/error/returnValue), for callers like
        the oracle that read the per-action error, not the returnValue.
        """
        results: list[Any] = [None] * len(actions)
        if not actions:
            return results
        use_fwuid = fwuid or self.fwuid
        for start in range(0, len(actions), max(1, chunk)):
            group = actions[start:start + max(1, chunk)]
            # id "<global-index>;a" keeps ids unique across the whole batch and
            # lets us index straight back into results.
            msg = {"actions": [
                {"id": f"{start + j};a", "descriptor": desc,
                 "callingDescriptor": "UNKNOWN", "params": params}
                for j, (desc, params) in enumerate(group)]}
            resp = self._aura_send(prefix, msg, use_fwuid)
            body = getattr(resp, "body", "") or ""
            if fwuid is None and "clientOutOfSync" in body:
                real = self.harvest_fwuid(prefix)
                if real and real != self.fwuid:
                    self.fwuid = use_fwuid = real
                    resp = self._aura_send(prefix, msg, real)
                    body = getattr(resp, "body", "") or ""
            try:
                payload = json.loads(body or "{}")
            except Exception:  # noqa: BLE001
                payload = {}
            filled = 0
            for act in (payload.get("actions") or []):
                if not isinstance(act, dict):
                    continue
                try:
                    idx = int(str(act.get("id", "")).split(";", 1)[0])
                except (ValueError, TypeError):
                    continue
                if 0 <= idx < len(results):
                    results[idx] = act if full else act.get("returnValue")
                    filled += 1
            # Fallback: a batch POST that yielded NOTHING usable (non-JSON, an
            # error/HTML page, or a server that rejected the multi-action POST
            # outright) would otherwise drop the whole chunk. Resend this chunk
            # one action per POST via the single-action path, which has its own
            # endpoint/fwuid handling - recovering correctness at serial cost,
            # but only for the chunk that failed.
            if filled == 0:
                self._aura_fallback(prefix, group, results, start, full)
        return results

    def _aura_fallback(self, prefix: str, group: list, results: list,
                       start: int, full: bool) -> None:
        """Serial retry for a batch chunk that returned no usable actions.
        Uses the single-action aura() path (fwuid=None lets it self-heal a
        stale fwuid), so each action gets the same treatment as an unbatched
        call."""
        for j, (desc, params) in enumerate(group):
            resp = self.aura(prefix, desc, params)
            try:
                acts = json.loads(getattr(resp, "body", "") or "{}").get(
                    "actions") or []
            except Exception:  # noqa: BLE001
                acts = []
            if acts and isinstance(acts[0], dict):
                results[start + j] = (acts[0] if full
                                      else acts[0].get("returnValue"))

    def _aura_send(self, prefix: str, message: dict, fwuid: str) -> Any:
        """POST a (possibly multi-action) Aura message, resolving/caching the
        endpoint for this prefix the same way aura() does."""
        cached = self._aura_endpoint.get(prefix)
        if cached:
            return self._aura_post(self.url(prefix + cached), message, fwuid)
        resp = None
        for path in AURA_PATHS:
            attempt = self._aura_post(self.url(prefix + path), message, fwuid)
            if resp is None:
                resp = attempt
            if self._aura_ok(attempt):
                self._aura_endpoint[prefix] = path
                return attempt
        return resp

    def config(self, prefix: str) -> Any:
        """getConfigData, cached per prefix (the response is multi-MB)."""
        if prefix not in self._config:
            if self.fwuid == "x" and not self.loaded:
                self.page(prefix)
            self._config[prefix] = self.aura(prefix, CONFIG_DESC, {})
        return self._config[prefix]

    def gql(self, prefix: str, query: str, *, fwuid: str | None = None) -> dict:
        """executeGraphQL; returns {'data':..., 'errors':[...]} or {}."""
        resp = self.aura(
            prefix, "aura://RecordUiController/ACTION$executeGraphQL",
            {"queryInput": {"operationName": "q", "query": query,
                            "variables": {}},
             "version": "64.0", "storable": True}, fwuid=fwuid)
        try:
            payload = json.loads(resp.body or "{}")
        except Exception:  # noqa: BLE001
            return {}
        acts = payload.get("actions") or [{}]
        val = acts[0].get("returnValue") if isinstance(acts[0], dict) else None
        return val if isinstance(val, dict) else {}

    def gql_live(self, prefix: str) -> bool:
        """Whether executeGraphQL actually runs on this prefix, cached.

        A site can classify as Aura yet have the uiapi GraphQL bridge disabled;
        there the count matrix must fall back to the classic getItems path
        rather than reporting every object as a dropped transport. A single
        `User { totalCount }` probe decides it: a dict with a `data.uiapi`
        envelope means GraphQL executed (even if the user can read nothing),
        an empty/absent envelope means the action itself did not run.
        """
        if prefix in self._gql_live:
            return self._gql_live[prefix]
        live = False
        try:
            value = self.gql(
                prefix, "query q { uiapi { query { User { totalCount } } } }")
            live = isinstance((value or {}).get("data"), dict) \
                and "uiapi" in value["data"]
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            live = False
        self._gql_live[prefix] = live
        return live

    @property
    def requests(self) -> int:
        return self.t.sent


DENY_TOKENS = frozenset({
    "save", "create", "delete", "update", "remove", "insert", "upsert",
    "merge", "send", "trigger", "generate", "submit", "upload", "replace",
    "set", "assign", "close", "cancel", "process", "initiate", "call", "add",
    "edit", "commit", "run", "execute", "resend", "verify", "confirm",
    "reject", "activate", "deactivate", "apply", "post", "put", "notify",
    "schedule",
})
ALLOW_TOKENS = frozenset({
    "get", "is", "has", "can", "fetch", "list", "check", "find", "calculate",
    "count",
})

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_ACRONYM_BOUNDARY_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")


def _name_tokens(name: str) -> list[str]:
    """Split `getAndDeleteFile` / `get_and_delete_file` into lowercase words."""
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", name)
    spaced = _ACRONYM_BOUNDARY_RE.sub(r"\1 \2", spaced)
    return [t.lower() for t in _TOKEN_SPLIT_RE.split(spaced) if t]


def split_apex_class(cls: str) -> tuple[str, str]:
    """Split `pkg.MyController` into `("pkg", "MyController")`."""
    if "." in cls:
        namespace, _, name = cls.partition(".")
        return namespace, name
    return "", cls


def classify_method(name: str) -> str:
    """Classify an Apex method name as `read` / `write` / `unknown`.

    Deny always wins. Words are compared whole, so `getUpdatedRecords` stays a
    read while `getAndDeleteFile` and `isUpdateAllowed` are writes; that avoids
    substring false positives such as `getSenderInfo` / `getSetting`.
    Ambiguous names fail closed to `unknown`.
    """
    tokens = _name_tokens(name)
    if not tokens:
        return "unknown"

    # A mutating verb anywhere in the name wins, not just at the front.
    if any(t in DENY_TOKENS for t in tokens):
        return "write"

    first = tokens[0]
    if len(tokens) == 1:
        # No word boundaries to inspect ("getdeletedfile"): fail closed when a
        # deny stem is embedded, otherwise allow a known read prefix.
        if first in ALLOW_TOKENS:
            return "read"
        for verb in ALLOW_TOKENS:
            if first.startswith(verb):
                if any(d in first for d in DENY_TOKENS if len(d) >= 3):
                    return "unknown"
                return "read"
        if any(first.startswith(d) for d in DENY_TOKENS):
            return "write"
        return "unknown"

    if first in ALLOW_TOKENS:
        return "read"
    if any(first.startswith(d) for d in DENY_TOKENS):
        return "write"
    if any(first.startswith(a) for a in ALLOW_TOKENS):
        return "read"
    return "unknown"


def short(body: str, n: int = 240) -> str:
    return (body or "").replace("\n", " ")[:n]
