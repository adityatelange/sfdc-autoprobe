"""Standalone HTTP transport, stdlib only.

Features: proxy, TLS-verify toggle, timeout, token-bucket rate limit, hard
request budget, optional host allow-list, evidence JSONL, dry-run.
"""
from __future__ import annotations

import hashlib
import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


class BudgetExceeded(RuntimeError):
    pass


class HostNotAllowed(RuntimeError):
    pass


@dataclass
class Resp:
    status: int
    headers: dict
    body: str
    url: str
    error: str = ""
    raw: bytes = b""



def scope_matches(host: str, scopes) -> bool:
    """One scope entry matches a hostname.

    Rules (documented in --help):
      host.tld     the host itself plus every subdomain of it
      *.host.tld   every subdomain; "*" is a wildcard with fnmatch semantics
      =host.tld    exact host only, no subdomains
    Case-insensitive; trailing dots ignored.
    """
    import fnmatch as _fm
    h = (host or "").lower().rstrip(".")
    for raw in scopes or ():
        pat = (raw or "").strip().lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("="):
            if h == pat[1:].strip():
                return True
        elif "*." in pat:
            if _fm.fnmatch(h, pat):
                return True
        else:
            if h == pat or h.endswith("." + pat):
                return True
    return False


class Transport:

    def __init__(self, *, proxy: str | None = None, insecure: bool = False,
                 timeout: int = 20, rate: float = 5.0, budget: int = 0,
                 dry_run: bool = False, out: Path | None = None,
                 allow_hosts: set[str] | None = None,
                 user_agent: str = "sfdc-autoprobe/1.0",
                 cookie: str | None = None):
        self.timeout = timeout
        self.rate = rate
        self.budget = budget
        self.dry_run = dry_run
        self.out = out
        self.allow_hosts = allow_hosts
        self.ua = user_agent
        self.cookie = cookie
        self.cookies: dict[str, str] = {}
        self.sent = 0
        self._last = 0.0
        self.log: list[dict] = []
        # One Transport is shared across per-prefix Fetchers when --workers > 1,
        # so the request gate (budget + throttle + counter), cookie jar, log and
        # evidence file are touched from several threads. A single lock guards
        # every one of those short critical sections; the slow network I/O in
        # request() stays OUTSIDE the lock so workers actually overlap.
        self._lock = threading.Lock()

        handlers = []
        if proxy:
            handlers.append(urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)
        if out:
            (out / "raw").mkdir(parents=True, exist_ok=True)

    # -- guards -----------------------------------------------------------
    def _check_host(self, url: str) -> None:
        host = urlparse(url).hostname or ""
        if self.allow_hosts and not scope_matches(host, self.allow_hosts):
            raise HostNotAllowed(f"{host} not in --scope allow-list")

    def _throttle(self) -> None:
        # Caller holds self._lock. Reserve this request's slot by advancing
        # _last to now+gap, then sleep until it (releasing the lock while
        # sleeping so other workers can queue behind us in order). This keeps
        # the global rate correct no matter how many workers call in.
        if self.rate > 0:
            gap = 1.0 / self.rate
            now = time.monotonic()
            start = max(now, self._last)
            self._last = start + gap
            wait = start - now
        else:
            self._last = time.monotonic()
            wait = 0.0
        if wait > 0:
            self._lock.release()
            try:
                time.sleep(wait)
            finally:
                self._lock.acquire()

    def _gate(self, url: str) -> None:
        self._check_host(url)
        # Budget check, throttle and counter increment are one atomic section so
        # concurrent workers can't oversend past the cap or skew the rate.
        with self._lock:
            # 0 or negative budget = no cap: the tool runs until the
            # operator stops it (SIGINT keeps partial results).
            if 0 < self.budget <= self.sent:
                raise BudgetExceeded(f"budget {self.budget} exhausted")
            self._throttle()
            self.sent += 1

    def _cookie_header(self) -> str:
        with self._lock:
            parts = [f"{k}={v}" for k, v in self.cookies.items()]
        for part in (self.cookie or "").split(";"):
            part = part.strip()
            if "=" in part:
                name = part.split("=", 1)[0]
                parts = [p for p in parts if not p.startswith(name + "=")]
                parts.append(part)
        return "; ".join(parts)

    def _store_cookies(self, headers) -> None:
        if not headers:
            return
        try:
            values = headers.get_all("Set-Cookie") or []
        except Exception:  # noqa: BLE001
            values = []
        with self._lock:
            for value in values:
                first = value.split(";", 1)[0].strip()
                if "=" in first:
                    name, val = first.split("=", 1)
                    if name:
                        self.cookies[name] = val

    def _headers(self, headers: dict | None = None) -> dict:
        hdrs = {"User-Agent": self.ua, "Accept": "*/*"}
        cookie = self._cookie_header()
        if cookie:
            hdrs["Cookie"] = cookie
        hdrs.update(headers or {})
        return hdrs

    # -- requests ---------------------------------------------------------
    def request(self, method: str, url: str, *, data: bytes | None = None,
                headers: dict | None = None, follow: bool = False) -> Resp:
        self._gate(url)
        hdrs = self._headers(headers)

        if self.dry_run:
            resp = Resp(0, {}, "", url, "dry-run")
            self._record(method, url, resp)
            return resp

        req = urllib.request.Request(url, data=data, headers=hdrs,
                                     method=method)
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                raw = r.read(8_000_000)
                self._store_cookies(r.headers)
                body = raw.decode("utf-8", errors="replace")
                # r.url is the FINAL url after any redirects urllib followed;
                # keep it (not the request url) so callers can see a redirect
                # to e.g. a Salesforce login/app without re-deriving it.
                final = getattr(r, "url", None) or url
                resp = Resp(r.status, dict(r.headers), body, final)
        except urllib.error.HTTPError as exc:
            raw = exc.read(8_000_000)
            self._store_cookies(exc.headers)
            resp = Resp(exc.code, dict(exc.headers or {}),
                        raw.decode("utf-8", errors="replace"), url)
        except Exception as exc:  # noqa: BLE001
            resp = Resp(0, {}, "", url, f"{type(exc).__name__}: {exc}")
        self._record(method, url, resp)
        return resp

    def get(self, url: str, **kw) -> Resp:
        return self.request("GET", url, **kw)

    def get_bytes(self, url: str, *, max_bytes: int = 8_000_000) -> Resp:
        """GET that preserves binary bodies (documents, attachments)."""
        self._gate(url)
        hdrs = self._headers()
        if self.dry_run:
            resp = Resp(0, {}, "", url, "dry-run")
            self._record("GET", url, resp)
            return resp
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                raw = r.read(max_bytes)
                self._store_cookies(r.headers)
                resp = Resp(r.status, dict(r.headers), "", url, raw=raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read(max_bytes)
            self._store_cookies(exc.headers)
            resp = Resp(exc.code, dict(exc.headers or {}), "", url, raw=raw)
        except Exception as exc:  # noqa: BLE001
            resp = Resp(0, {}, "", url, f"{type(exc).__name__}: {exc}")
        self._record("GET", url, resp)
        return resp

    def post_form(self, url: str, fields: dict[str, str]) -> Resp:
        from urllib.parse import urlencode
        return self.request(
            "POST", url, data=urlencode(fields).encode(),
            headers={"Content-Type":
                     "application/x-www-form-urlencoded; charset=UTF-8"})

    def post_json(self, url: str, payload: dict) -> Resp:
        return self.request(
            "POST", url, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json",
                     "Accept": "application/json"})

    # -- evidence ---------------------------------------------------------
    def _record(self, method: str, url: str, resp: Resp) -> None:
        payload = resp.raw or (resp.body or "").encode()
        sha1 = hashlib.sha1(payload).hexdigest() if payload else ""
        with self._lock:
            rec = {
                "n": self.sent, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                    time.gmtime()),
                "method": method, "url": url, "status": resp.status,
                "bytes": len(payload), "sha1": sha1, "error": resp.error,
            }
            self.log.append(rec)
            if self.out:
                with (self.out / "evidence.jsonl").open(
                        "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")

    def save(self, name: str, body: str) -> None:
        if self.out and body:
            (self.out / "raw" / name).write_text(body, encoding="utf-8",
                                                 errors="replace")

    def save_bytes(self, name: str, data: bytes) -> None:
        if self.out and data:
            (self.out / "raw" / name).write_bytes(data)
