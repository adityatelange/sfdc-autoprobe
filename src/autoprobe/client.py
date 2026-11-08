"""Core models and the standalone fetcher."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .http import HostNotAllowed, Transport, BudgetExceeded  # re-export

AURA_PATH = "/s/sfsites/aura"
CONFIG_DESC = ("serviceComponent://ui.force.components.controllers.hostConfig."
               "HostConfigController/ACTION$getConfigData")
COMMUNITY_APP = "siteforce:communityApp"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Verdict:
    object: str
    verdict: str            # n | 0 | not_in_schema | no_access | error
    count: int | None = None
    note: str = ""


@dataclass
class MethodInfo:
    cls: str
    method: str
    classification: str
    source: str
    detail: str = ""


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


@dataclass
class Run:
    seed: str
    started: str = field(default_factory=now)
    prefixes: list[PrefixInfo] = field(default_factory=list)
    leads: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    requests: int = 0
    findings: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "seed": self.seed, "started": self.started, "finished": now(),
            "requests": self.requests,
            "prefixes": [asdict(p) for p in self.prefixes],
            "leads": self.leads, "notes": self.notes,
            "findings": self.findings,
        }


def aura_context(fwuid: str = "x") -> dict:
    return {"mode": "PROD", "fwuid": fwuid, "app": COMMUNITY_APP,
            "loaded": {}, "dn": [], "globals": {}, "uad": False}


class Fetcher:
    """Thin wrapper over Transport that knows the Aura/LWR shapes."""

    def __init__(self, out: Path, scheme: str = "https", *,
                 token: str = "null", sid: str = "", **transport_kw):
        self.out = out
        self.token = token or "null"
        cookie = ""
        if sid:
            cookie = sid if sid.startswith("sid=") else f"sid={sid}"
        self.t = Transport(out=out, cookie=cookie or None, **transport_kw)
        self.scheme = scheme
        self.host = ""
        self.fwuid = "x"
        self._config: dict[str, Any] = {}

    def bind(self, host: str) -> None:
        self.host = host

    def url(self, path: str) -> str:
        return f"{self.scheme}://{self.host}{path}"

    # -- raw ---------------------------------------------------------------
    def get(self, url: str, *, save: str = "", follow: bool = False):
        resp = self.t.get(url)
        if save:
            self.t.save(save, resp.body)
        return resp

    def post_form(self, url: str, fields: dict[str, str], *, save: str = ""):
        resp = self.t.post_form(url, fields)
        if save:
            self.t.save(save, resp.body)
        return resp

    # -- aura --------------------------------------------------------------
    def harvest_fwuid(self, prefix: str) -> str:
        """Find the real fwuid in the page or its bootstrap bundle."""
        pat = re.compile(r'fwuid["\']?\s*[:=]\s*["\']([A-Za-z0-9_-]{15,})')
        fw_path = re.compile(r'/s/sfsites/auraFW/javascript/([A-Za-z0-9_.-]{15,})/')
        for path in (prefix + "/", f"{prefix}/s/bootstrap.js",
                     f"{prefix}/s/sfsites/l/x/app.js"):
            try:
                r = self.get(self.url(path))
            except Exception:
                continue
            body = r.body or ""
            m = fw_path.search(body) or pat.search(body)
            if m:
                return m.group(1)
        return ""

    def _aura_post(self, url: str, message: dict, fwuid: str) -> Any:
        return self.post_form(url, {
            "message": json.dumps(message),
            "aura.context": json.dumps(aura_context(fwuid)),
            "aura.token": self.token,
        })

    def aura(self, prefix: str, descriptor: str, params: dict,
             *, fwuid: str | None = None) -> Any:
        message = {"actions": [{
            "id": "1;a", "descriptor": descriptor,
            "callingDescriptor": "UNKNOWN", "params": params}]}
        url = self.url(f"{prefix}{AURA_PATH}")
        resp = self._aura_post(url, message, fwuid or self.fwuid)

        body = getattr(resp, "body", "") or ""
        # wrong endpoint -> try the short /aura route once
        if getattr(resp, "status", 0) in (404, 405) or body.lstrip().startswith("<"):
            alt = self._aura_post(self.url(prefix + "/aura"), message,
                                  fwuid or self.fwuid)
            if getattr(alt, "status", 0) == 200 and alt.body:
                resp = alt
                body = alt.body

        # stale/placeholder fwuid -> harvest and retry once
        if fwuid is None and "clientOutOfSync" in body:
            real = self.harvest_fwuid(prefix)
            if real and real != self.fwuid:
                self.fwuid = real
                resp = self._aura_post(url, message, real)
        return resp

    def config(self, prefix: str) -> Any:
        """getConfigData, cached per prefix (the response is multi-MB)."""
        if prefix not in self._config:
            self._config[prefix] = self.aura(prefix, CONFIG_DESC, {})
        return self._config[prefix]

    def gql(self, prefix: str, query: str, *, fwuid: str = "x") -> dict:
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
