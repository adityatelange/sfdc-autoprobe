#!/usr/bin/env python3
"""Focused unit checks for classification and layer-support signals.

    uv run python tests/test_units.py
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from autoprobe.apex import (enumerate_all, oracle_state, probe_outcome,  # noqa: E402
                            probe_reads)
from autoprobe.aura import (acquire_via_pageloader,  # noqa: E402
                            parse as parse_defs)
from autoprobe.classify import parse_aura  # noqa: E402
from autoprobe.cli import (non_negative_float, non_negative_int,  # noqa: E402
                           parse_scope, positive_int)
from autoprobe.client import (Fetcher, MethodInfo, PrefixInfo, Run,  # noqa: E402
                              Verdict, classify_method, site_root,
                              split_apex_class)
from autoprobe.classify import classify  # noqa: E402
from autoprobe.http import Resp, Transport, scope_matches  # noqa: E402
from autoprobe.objects import (_count_via_getitems,  # noqa: E402
                               _errors_for_object, _fields_from_graphql_infos,
                               _is_denial_marker, _save_one_body, apex_rest,
                               classic_controllers, classify_cell, counts,
                               data_api, debug_mode, document_path, fields,
                               set_debug_mode, site_map, soap_api)
from autoprobe.outputs import findings, _report_html  # noqa: E402
from autoprobe.client import Run as _Run, SCHEMA_VERSION  # noqa: E402


def test_classify_method() -> int:
    """A mutating verb anywhere wins; reads with benign substrings stay read."""
    checks = {
        "getThing": "read",
        "findRecords": "read",
        "countRows": "read",
        "getUpdatedRecords": "read",
        "getDeletedRecords": "read",
        "getSenderInfo": "read",
        "getSetting": "read",
        "getAddress": "read",
        "getAndDeleteFile": "write",
        "findAndUpdate": "write",
        "isUpdateAllowed": "write",
        "getAndSend": "write",
        "deleteThing": "write",
        "updateRecord": "write",
        "setDefault": "write",
        "processPayment": "write",
        "doThing": "unknown",
        # no camel-case boundary to inspect -> fail closed
        "getdeletedfile": "unknown",
        "getsenderinfo": "unknown",
    }
    for name, want in checks.items():
        got = classify_method(name)
        assert got == want, f"{name}: {got} != {want}"
    return len(checks)


def test_oracle_state() -> int:
    """Salesforce error wording maps to stable states; novel wording is visible."""
    checks = {
        '{"actions":[{"state":"ERROR","message":'
        '"No apex action available for Foo.bar"}]}': "class_granted",
        "You do not have access to the Apex class Foo": "class_exists_denied",
        "This feature is not currently enabled for this user type or org: [Wave]":
            "feature_disabled",
        '{"state":"ERROR","message":"clientOutOfSync"}': "out_of_sync",
        "Apex class Foo was not found": "not_found",
        '{"actions":[{"state":"SUCCESS"}]}': "exists",
        "Something the API changed to": "unknown",
        "No se encontró la acción de Apex": "unknown",
    }
    for body, want in checks.items():
        got = oracle_state(body)
        assert got == want, f"{body!r}: {got} != {want}"
    return len(checks)


def test_unsupported_layers() -> int:
    """VF probes explain the skip; Aura is now a supported probe transport."""
    vf = PrefixInfo(host="h", prefix="/vf", tech="vf")
    enumerate_all(None, "h", "/vf", vf)  # type: ignore[arg-type]
    assert "methods_unimplemented" in vf.access, vf.access
    assert vf.access["methods_unimplemented"].startswith("vf:"), vf.access

    probe_reads(None, "h", "/vf", vf, {"getThing"})  # type: ignore[arg-type]
    assert "probe_skipped" in vf.access, vf.access
    assert "lwr/aura" in vf.access["probe_skipped"], vf.access

    aura = PrefixInfo(host="h", prefix="/a", tech="aura")
    probe_reads(None, "h", "/a", aura, {"getThing"})  # type: ignore[arg-type]
    assert "probe_skipped" not in aura.access, aura.access
    return 3


def test_probe_outcome() -> int:
    """Aura returns HTTP 200 on failure; the action state/error is the signal."""
    success = Resp(200, {}, json.dumps({"actions": [
        {"state": "SUCCESS", "returnValue": {"ok": True}}]}), "u")
    got = probe_outcome(success)
    assert got["outcome"] == "invoked" and got["state"] == "SUCCESS", got

    wrong_params = Resp(200, {}, json.dumps({"actions": [{
        "state": "ERROR",
        "error": [{"exceptionType": "System.StringException",
                   "message": "Value provided is invalid for action parameter "
                              "'x' of type 'String'"}]}]}), "u")
    got = probe_outcome(wrong_params)
    assert got["outcome"] == "exists_params_required", got
    assert got["exception_type"] == "System.StringException", got

    denied = Resp(200, {}, json.dumps({"actions": [{
        "state": "ERROR",
        "error": [{"message": "You do not have access to the Apex class X"}]}]}),
        "u")
    assert probe_outcome(denied)["outcome"] == "denied"

    lwr = Resp(200, {}, json.dumps({"returnValue": {"ok": True}}), "u")
    assert probe_outcome(lwr)["outcome"] == "invoked"
    assert "outcome" not in probe_outcome(Resp(500, {}, "not json", "u"))
    return 5


def test_apex_namespaces() -> int:
    """Managed-package `ns.Class` descriptors and LWC imports parse intact."""
    assert split_apex_class("Local") == ("", "Local")
    assert split_apex_class("pkg.MyController") == ("pkg", "MyController")
    got = {(m.cls, m.method) for m in parse_defs(
        "apex://pkg.MyController/ACTION$getThing;"
        "@salesforce/apex/pkg2.Other.getTwo;"
        "apex://Local/ACTION$getLocal")}
    assert ("pkg.MyController", "getThing") in got, got
    assert ("pkg2.Other", "getTwo") in got, got
    assert ("Local", "getLocal") in got, got
    return 5


def test_probe_namespace() -> int:
    """A namespaced class is split into namespace/classname for the probe."""
    class Fake:
        def __init__(self) -> None:
            self.params: list[dict] = []

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            self.params.append(params)
            return Resp(200, {}, json.dumps({"actions": [{
                "state": "SUCCESS", "returnValue": {}}]}), "u")

    f = Fake()
    out = PrefixInfo(host="h", prefix="/a", tech="aura")
    out.methods = [MethodInfo(cls="pkg.ProbeController", method="getThing",
                              classification="read", source="test")]
    probe_reads(f, "h", "/a", out, {"getThing"})  # type: ignore[arg-type]
    assert f.params[0]["namespace"] == "pkg", f.params
    assert f.params[0]["classname"] == "ProbeController", f.params
    assert out.access["read_probes"][
        "pkg.ProbeController.getThing"]["outcome"] == "invoked"
    return 3


def test_pageloader_attrs() -> int:
    """pageLoader needs the route id as viewId and the UUID in params.viewid."""
    class Fake:
        def __init__(self) -> None:
            self.calls: list[dict] = []

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            self.calls.append(params)
            if params.get("name") == "markup://siteforce:routerInitializer":
                rv = {"model": {"routes": {"/": {
                    "id": "route-id", "view_uuid": "view-uuid",
                    "view_uddid": "uddid", "event": "home",
                    "themeLayoutType": "Inner"}}}}
                return Resp(200, {}, json.dumps(
                    {"actions": [{"returnValue": rv}]}), "u")
            return Resp(200, {}, json.dumps({"actions": [{
                "state": "SUCCESS",
                "returnValue": "apex://DemoController/ACTION$getThing"}]}), "u")

    f = Fake()
    out = PrefixInfo(host="h", prefix="/a", tech="aura")
    acquire_via_pageloader(f, "h", "/a", out, max_routes=1)  # type: ignore[arg-type]
    attrs = f.calls[1]["attributes"]
    assert attrs["viewId"] == "route-id", attrs
    assert attrs["params"]["viewid"] == "view-uuid", attrs
    assert attrs["hasAttrVaringCmps"] is False, attrs
    assert attrs["priority"] == "0", attrs
    assert "DemoController" in {m.cls for m in out.methods}, out.methods
    return 6


def test_data_api() -> int:
    """Services Data API discovery reads versions and the sobjects index."""
    class Fake:
        def __init__(self, first: str, second: str) -> None:
            self.first, self.second = first, second

        def url(self, path: str) -> str:
            return "http://example.test" + path

        def get(self, url: str):
            body = self.first if url.endswith("/services/data/") else self.second
            return Resp(200, {}, body, url)

    out = PrefixInfo(host="h", prefix="/p")
    data_api(Fake(json.dumps([{"version": "59.0"}, {"version": "64.0"}]),
                  json.dumps({"sobjects": [{"name": "Account"}]})),
             "/p", out)  # type: ignore[arg-type]
    assert out.access["data_api_version"] == "64.0", out.access
    assert out.access["data_api_objects"] == 1, out.access
    assert out.access["data_api_names"] == ["Account"], out.access
    assert out.access["data_api_sample"] == ["Account"], out.access

    junk = PrefixInfo(host="h", prefix="/p")
    data_api(Fake("<html>", "{}"), "/p", junk)  # type: ignore[arg-type]
    assert "versions" not in junk.access, junk.access
    assert junk.access["data_api"].startswith("status=200"), junk.access
    return 3


def test_site_map_sources() -> int:
    """All four type sources merge: REST, config, current app, schema, file."""
    class Fake:
        def url(self, path: str) -> str:
            return "http://example.test" + path

        def get(self, url: str):
            if url.endswith("/services/data/"):
                return Resp(200, {}, json.dumps(
                    [{"version": "64.0"}]), url)
            return Resp(200, {}, json.dumps({"sobjects": [
                {"name": "Account"}, {"name": "Case"}]}), url)

        def config(self, prefix: str):
            rv = {"apiNamesToKeyPrefixes": {"Lead": "00Q"}}
            return Resp(200, {}, json.dumps(
                {"actions": [{"returnValue": rv}]}), "u")

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            rv = {"rootLayoutConfig": {"attributes": {"values": {
                "appMetadata": {"supportedEntities": ["Order", "Product2"]}}}}}
            return Resp(200, {}, json.dumps(
                {"actions": [{"returnValue": rv}]}), "u")

        def gql(self, prefix: str, query: str):
            return {"data": {"uiapi": {"query": {"EntityDefinition": {
                "edges": [
                    {"node": {"QualifiedApiName": {"value": "User"}}},
                    {"node": {"QualifiedApiName": {"value": "Contract"}}}],
                "totalCount": 2,
                "pageInfo": {"hasNextPage": False}}}}}}

    out = PrefixInfo(host="h", prefix="/p", tech="aura")
    names = site_map(Fake(), "/p", out,  # type: ignore[arg-type]
                     extra_names=["Extra__c", "Lead"])
    for n in ("Account", "Case", "Order", "Product2", "User", "Contract",
              "Extra__c", "Lead"):
        assert n in names, (n, names)
    for src in ("DataAPI+", "getConfigData+", "getCurrentApp+",
                "EntityDefinition+", "types-file+"):
        assert src in out.map_source, (src, out.map_source)
    return 8


def test_auth_wiring() -> int:
    """--sid becomes a Cookie header; --token reaches aura.token."""
    with tempfile.TemporaryDirectory() as td:
        f = Fetcher(Path(td), scheme="http", budget=5, rate=0,
                    sid="SID1", token="TOK1")
        assert f.t.cookie == "sid=SID1", f.t.cookie
        assert f.token == "TOK1", f.token
        seen: dict = {}

        def post_form(url: str, fields: dict, *, save: str = ""):
            seen.update(fields)
            return Resp(200, {}, "{}", url)

        f.post_form = post_form  # type: ignore[method-assign]
        f.aura("/p", "desc", {})
        assert seen["aura.token"] == "TOK1", seen
        f2 = Fetcher(Path(td), scheme="http", budget=5, rate=0, sid="sid=ABC")
        assert f2.t.cookie == "sid=ABC", f2.t.cookie
    return 4


def test_access_paths_extras() -> int:
    """Apex REST, classic controllers, and getPageComponent are all probed."""
    class Fake:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def url(self, path: str) -> str:
            return "http://example.test" + path

        def get(self, url: str):
            return Resp(200, {}, '{"ok":true}', url)

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            self.calls.append(descriptor)
            if descriptor.endswith("getPageComponent"):
                rv = {"Generic_DocumentDownloadPathUrl":
                      "/sfc/servlet.shepherd/version/download/{id}"}
                return Resp(200, {}, json.dumps(
                    {"actions": [{"state": "SUCCESS", "returnValue": rv}]}), "u")
            rv = {"records": [{"Id": "001000000000001"}]}
            return Resp(200, {}, json.dumps(
                {"actions": [{"state": "SUCCESS", "returnValue": rv}]}), "u")

    out = PrefixInfo(host="h", prefix="/p", tech="aura")
    out.objects["Account"] = Verdict("Account", "n", count=1)
    f = Fake()
    apex_rest(f, "/p", out)  # type: ignore[arg-type]
    classic_controllers(f, "/p", out)  # type: ignore[arg-type]
    document_path(f, "/p", out)  # type: ignore[arg-type]
    assert out.access["path/services/apexrest/"].startswith("status=200")
    assert out.access["path/apex/"].startswith("status=200")
    classic = out.access["classic_controllers"]
    assert classic["SelectableListDataProvider.getItems"]["items"] == 1, classic
    assert classic["ScopedResults.getLookupItems"]["items"] == 1, classic
    assert out.access["document_download_path"].endswith("{id}"), out.access
    return 5


def test_document_download_fallback() -> int:
    """When GraphQL has no VersionData, fetch the body via the servlet."""
    class FakeT:
        def __init__(self) -> None:
            self.urls: list[str] = []
            self.saved: tuple[str, bytes] | None = None

        def get_bytes(self, url: str, max_bytes: int = 8_000_000):
            self.urls.append(url)
            return Resp(200, {}, "", url, raw=b"%PDF-1.7 body")

        def save_bytes(self, name: str, data: bytes) -> None:
            self.saved = (name, data)

    class Fake:
        def __init__(self) -> None:
            self.t = FakeT()

        def url(self, path: str) -> str:
            return "http://example.test" + path

        def gql(self, prefix: str, query: str):
            return {}

    out = PrefixInfo(host="h", prefix="/p", tech="aura")
    out.access["document_download_path"] = (
        "/sfc/servlet.shepherd/version/download/{id}")
    f = Fake()
    _save_one_body(f, "/p", out,  # type: ignore[arg-type]
                   {"Id": "068000000000001",
                    "PathOnClient": {"value": "statement.pdf"}})
    assert out.files["source"] == "servlet", out.files
    assert out.files["kind"] == "pdf", out.files
    assert out.files["bodies_saved"][0]["source"] == "servlet", out.files
    assert f.t.urls and f.t.urls[0].endswith("068000000000001"), f.t.urls
    assert f.t.saved and f.t.saved[1].startswith(b"%PDF"), f.t.saved
    return 5


def test_denied_body_not_unbound() -> int:
    """A file body that comes back as a refusal is recorded in denied_bodies
    with its name - and must NOT raise UnboundLocalError (regression: `name`
    was referenced in the denial branch before it was assigned, aborting the
    whole objects layer on protected sites)."""
    class FakeT:
        def get_bytes(self, url: str, max_bytes: int = 8_000_000):
            return Resp(200, {}, "", url, raw=b"Access Denied\n")
        def save_bytes(self, name: str, data: bytes) -> None:
            raise AssertionError("a denied body must never be saved")

    class Fake:
        def __init__(self) -> None:
            self.t = FakeT()
        def url(self, path: str) -> str:
            return "http://example.test" + path
        def gql(self, prefix: str, query: str):
            return {}            # no VersionData → servlet path → denial

    out = PrefixInfo(host="h", prefix="/p", tech="aura")
    out.access["document_download_path"] = (
        "/sfc/servlet.shepherd/version/download/{id}")
    _save_one_body(Fake(), "/p", out,  # type: ignore[arg-type]
                   {"Id": "068000000000009",
                    "PathOnClient": {"value": "secret.pdf"}})
    denied = out.files.get("denied_bodies") or []
    assert denied and denied[0]["name"] == "secret.pdf", out.files
    assert denied[0]["id"] == "068000000000009", out.files
    assert "bodies_saved" not in out.files, out.files
    return 3


def test_site_root_and_context() -> int:
    """Site roots normalize and Link/HTML context is harvested correctly."""
    assert site_root("") == "/s/"
    assert site_root("/Alpha") == "/Alpha/s/"
    assert site_root("/Alpha/s") == "/Alpha/s/"

    ctx = quote(json.dumps({
        "mode": "PROD", "fwuid": "FW1234567890",
        "loaded": {"APPLICATION@markup://siteforce:communityApp": "abc"}}))
    link = (f"</s/sfsites/auraFW/javascript/FW1234567890/aura_prod.js>;"
            f"rel=preload, </s/sfsites/l/{ctx}/app.js?3=>;rel=preload")
    body = f'<script src="/s/sfsites/l/{ctx}/app.js?3="></script>'
    with tempfile.TemporaryDirectory() as td:
        f = Fetcher(Path(td), scheme="http", budget=5, rate=0)
        f.note_page("/Alpha", Resp(200, {"Link": link}, body, "u"))
        assert f.fwuid == "FW1234567890", f.fwuid
        assert f.loaded.get(
            "APPLICATION@markup://siteforce:communityApp") == "abc"
        assert any("app.js" in u for u in f.app_js_urls), f.app_js_urls
    return 6


def test_cookie_jar() -> int:
    """Set-Cookie values are replayed; an explicit --sid still wins."""
    class H:
        def get_all(self, name: str):
            return ["renderCtx=abc; path=/s; secure",
                    "CookieConsentPolicy=0:1; path=/"]

    t = Transport(budget=5, rate=0)
    t._store_cookies(H())
    assert t.cookies["renderCtx"] == "abc"
    assert "renderCtx=abc" in t._cookie_header()
    t.cookie = "sid=SID"
    header = t._cookie_header()
    assert "sid=SID" in header and "renderCtx=abc" in header, header
    return 3


def test_login_gate() -> int:
    """A login redirect is classified denied without calling Aura."""
    class Fake:
        class T:
            def save(self, *a, **k):
                return None

        t = T()

        def url(self, path: str) -> str:
            return "http://example.test" + path

        def page(self, prefix: str):
            return Resp(200, {}, "<html><script>redirectOnLoad();"
                                 "CommunityLoginPage</script></html>", "u")

        def config(self, prefix: str):
            raise AssertionError("config must not run for a login gate")

    out = PrefixInfo(host="h", prefix="/a")
    classify(Fake(), "h", "/a", out)  # type: ignore[arg-type]
    assert out.tech == "denied", out.tech
    assert out.access.get("login_gate") == "true", out.access
    return 2


def test_salesforce_signal_detection() -> int:
    """A response that fingerprints as Salesforce by its HEADERS (X-SFDC-*,
    sfdc edge server, SF cookies/CSP, or a redirect to a Salesforce host) is
    recorded as denied, never non_sf - even with a blank body and no SF markers
    and regardless of the host domain. The detection keys off observed signals,
    not a hardcoded domain list. (Models the real *.lightning.force.com case:
    status 200, Lightning JS shell, X-SFDC-Request-Id + Server: sfdcedge.)"""
    from autoprobe.classify import salesforce_signal

    # unit: each real signal is recognised; a plain response is not
    assert salesforce_signal(Resp(200, {"X-SFDC-Request-Id": "abc"}, "", "u"))
    assert salesforce_signal(Resp(200, {"Server": "sfdcedge"}, "", "u"))
    assert salesforce_signal(Resp(200, {"Set-Cookie": "BrowserId=x"}, "", "u"))
    assert salesforce_signal(
        Resp(200, {"Content-Security-Policy": "script-src *.salesforce.com"},
             "", "u"))
    assert salesforce_signal(      # redirect landed on a Salesforce host
        Resp(200, {}, "", "https://x.my.salesforce.com/"))
    assert not salesforce_signal(Resp(200, {"Server": "nginx"}, "", "u"))

    # integration: the real shape - SF headers, markerless body - on a host
    # whose NAME is not force.com, to prove the domain is irrelevant now.
    sf_headers = {"Server": "sfdcedge", "X-SFDC-Request-Id": "6bcd",
                  "Set-Cookie": "BrowserId=redacted"}

    class Fake:
        class T:
            def save(self, *a, **k):
                return None
            def get(self, *a, **k):
                return Resp(200, {}, "", "u")
        t = T()
        def __init__(self, headers):
            self._h = headers
        def url(self, path: str) -> str:
            return "http://example.test" + path
        def page(self, prefix: str):
            return Resp(200, self._h, "<html><body>hi</body></html>", "u")
        def get(self, *a, **k):
            return Resp(200, {}, "", "u")
        def config(self, prefix: str):
            raise AssertionError("config must not run without --probe-denied")

    out = PrefixInfo(host="vanity.example.net", prefix="/")
    classify(Fake(sf_headers), "vanity.example.net", "/", out)  # type: ignore[arg-type]
    assert out.tech == "denied", out.tech
    assert "sf_signal" in out.access, out.access

    # a genuinely non-SF response (no SF headers) stays non_sf
    out2 = PrefixInfo(host="plain.example.com", prefix="/")
    classify(Fake({"Server": "nginx"}), "plain.example.com", "/",  # type: ignore[arg-type]
             out2)
    assert out2.tech == "non_sf", out2.tech
    return 8


def test_debug_mode() -> int:
    """Read the guest debug-mode flag; never issue the enabling write."""
    class Fake:
        def __init__(self, value) -> None:
            self.value = value
            self.queries: list[str] = []

        def gql(self, prefix: str, query: str):
            self.queries.append(query)
            return {"data": {"uiapi": {"query": {"User": {"edges": [
                {"node": {"UserPreferencesUserDebugModePref":
                          {"value": self.value}}}]}}}}}

    on = PrefixInfo(host="h", prefix="/a")
    on.access["guest_user"] = ["005000000000001"]
    debug_mode(Fake(True), "/a", on)  # type: ignore[arg-type]
    assert on.access["debug_mode"] == "enabled", on.access

    off = PrefixInfo(host="h", prefix="/a")
    off.access["guest_user"] = "005000000000001"
    debug_mode(Fake(False), "/a", off)  # type: ignore[arg-type]
    assert off.access["debug_mode"] == "disabled", off.access

    unknown = PrefixInfo(host="h", prefix="/a")
    unknown.access["guest_user"] = "005000000000001"
    debug_mode(Fake(None), "/a", unknown)  # type: ignore[arg-type]
    assert unknown.access["debug_mode"] == "unknown", unknown.access

    no_id = PrefixInfo(host="h", prefix="/a")
    debug_mode(Fake(True), "/a", no_id)  # type: ignore[arg-type]
    assert no_id.access["debug_mode"] == "no_guest_id", no_id.access
    return 4


def test_set_debug_mode() -> int:
    """The write targets one User field, respects state, and records errors."""
    class Fake:
        def __init__(self, body: dict) -> None:
            self.body = body
            self.calls: list[tuple[str, dict]] = []

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            self.calls.append((descriptor, params))
            return Resp(200, {}, json.dumps(self.body), "u")

    ok = {"actions": [{"state": "SUCCESS", "returnValue": {}}]}

    out = PrefixInfo(host="h", prefix="/a", tech="aura")
    out.access["guest_user"] = ["005000000000001"]
    out.access["debug_mode"] = "disabled"
    f = Fake(ok)
    set_debug_mode(f, "/a", out, True)  # type: ignore[arg-type]
    desc, params = f.calls[0]
    assert desc.endswith("RecordUiController/ACTION$updateRecord"), desc
    assert params["apiName"] == "User" and params["recordId"] == "005000000000001"
    assert params["recordInput"]["fields"][
        "UserPreferencesUserDebugModePref"] is True
    assert out.access["debug_mode"] == "enabled"
    assert out.access["debug_mode_write"]["result"] == "enabled"

    already = PrefixInfo(host="h", prefix="/a", tech="aura")
    already.access["guest_user"] = "005000000000001"
    already.access["debug_mode"] = "enabled"
    f2 = Fake(ok)
    set_debug_mode(f2, "/a", already, True)  # type: ignore[arg-type]
    assert f2.calls == []
    assert "already" in already.access["debug_mode_write"]

    off = PrefixInfo(host="h", prefix="/a", tech="aura")
    off.access["guest_user"] = "005000000000001"
    off.access["debug_mode"] = "unknown"
    f3 = Fake(ok)
    set_debug_mode(f3, "/a", off, False)  # type: ignore[arg-type]
    assert f3.calls[0][1]["recordInput"]["fields"][
        "UserPreferencesUserDebugModePref"] is False
    assert off.access["debug_mode"] == "disabled"

    err = PrefixInfo(host="h", prefix="/a", tech="aura")
    err.access["guest_user"] = "005000000000001"
    err.access["debug_mode"] = "disabled"
    f4 = Fake({"actions": [{"state": "ERROR", "error": [
        {"message": "denied"}]}]})
    set_debug_mode(f4, "/a", err, True)  # type: ignore[arg-type]
    assert err.access["debug_mode_write"]["result"] == "error"
    assert err.access["debug_mode"] == "disabled"

    no_id = PrefixInfo(host="h", prefix="/a", tech="aura")
    f5 = Fake(ok)
    set_debug_mode(f5, "/a", no_id, True)  # type: ignore[arg-type]
    assert f5.calls == []
    assert "no guest" in no_id.access["debug_mode_write"]
    return 5


def test_debug_finding() -> int:
    """An enabled guest debug mode is reported as a finding."""
    run = Run(seed="https://example.test/")
    p = PrefixInfo(host="example.test", prefix="/a", tech="aura")
    p.access["debug_mode"] = "enabled"
    run.prefixes.append(p)
    out = findings(run)
    assert any(f["rule"] == "DEBUG_MODE_ENABLED" for f in out), out
    return 1


def test_oracle_finding() -> int:
    """An unrecognised oracle reply is reported, not silently swallowed."""
    run = Run(seed="https://example.test/")
    p = PrefixInfo(host="example.test", prefix="/a", tech="aura")
    p.access["class_oracle"] = {"Good": "class_granted",
                                "Odd": "unknown",
                                "Transport": "TimeoutError"}
    run.prefixes.append(p)
    out = findings(run)
    match = [f for f in out if f["rule"] == "ORACLE_UNKNOWN_RESPONSE"]
    assert len(match) == 1, out
    assert match[0]["count"] == 2, match[0]
    return 1


def test_probe_denied() -> int:
    """Opt-in: one getConfigData on a login gate that actually answers."""
    class Fake:
        class T:
            def save(self, *a, **k):
                return None

        t = T()

        def url(self, path: str) -> str:
            return "http://example.test" + path

        def page(self, prefix: str):
            return Resp(200, {}, "<html>CommunityLoginPage"
                                 "<script>redirectOnLoad()</script></html>",
                        "u")

        def config(self, prefix: str):
            import json as _json
            body = _json.dumps({"actions": [{"id": "1;a", "state": "SUCCESS",
                                             "returnValue": {
                                                 "siteURLPrefix": "/Gate",
                                                 "currentNetworkId":
                                                     "0DB900000000001",
                                                 "defaultOrgDomain": "x"}}]})
            return Resp(200, {}, body, "u")

    # default stays refused: no budget spent on a dead gate
    out = PrefixInfo(host="h", prefix="/gate")
    classify(Fake(), "h", "/gate", out)  # type: ignore[arg-type]
    assert out.tech == "denied" and out.access.get("login_gate_aura") is None

    # with the flag: one probe, promotion, and a High finding
    out2 = PrefixInfo(host="h", prefix="/gate")
    classify(Fake(), "h", "/gate", out2,  # type: ignore[arg-type]
             probe_denied=True)
    assert out2.tech == "aura", out2.tech
    assert str(out2.access.get("login_gate_aura", "")).startswith("executes")
    run = Run(seed="https://h/")
    run.prefixes.append(out2)
    out3 = findings(run)
    assert any(f["rule"] == "LOGIN_GATED_AURA" for f in out3), out3
    return 6


def test_cli_bounds() -> int:
    """Numeric flags reject negative/zero/non-finite values at parse time."""
    cases = [
        (non_negative_int, "0", True),
        (non_negative_int, "-1", False),
        (non_negative_int, "x", False),
        (positive_int, "3", True),
        (positive_int, "0", False),
        (positive_int, "-1", False),
        (non_negative_float, "0", True),
        (non_negative_float, "-0.5", False),
        (non_negative_float, "nan", False),
        (non_negative_float, "inf", False),
        (non_negative_float, "x", False),
    ]
    for fn, value, should_pass in cases:
        try:
            fn(value)
        except argparse.ArgumentTypeError:
            assert not should_pass, f"{fn.__name__} rejected {value!r}"
        else:
            assert should_pass, f"{fn.__name__} accepted {value!r}"
    return len(cases)


def test_verdict_typing() -> int:
    """One verdict per failure shape; edges decide countable vs readable."""
    v = classify_cell("A", {"totalCount": 5, "edges": []}, [])
    assert v.verdict == "countable_not_readable" and v.count == 5 and v.edges == 0
    v = classify_cell("A", {"totalCount": 5,
                            "edges": [{"node": {"Id": "x"}}]}, [])
    assert v.verdict == "n" and v.count == 5 and v.edges == 1
    v = classify_cell("A", {"totalCount": 0, "edges": []}, [])
    assert v.verdict == "0" and v.edges == 0
    v = classify_cell("A", {"totalCount": 3}, [])
    assert v.verdict == "n" and v.edges is None
    v = classify_cell("A", {"edges": [{"node": {"Id": "x"}}]}, [])
    assert v.verdict == "n" and v.count is None
    v = classify_cell(
        "A", None,
        ["Validation error (FieldUndefined@[uiapi/query/A]) : "
         "Field 'A' in type 'RecordQuery' is undefined"])
    assert v.verdict == "not_in_schema"
    v = classify_cell(
        "A", None,
        ["OPERATION_TOO_LARGE: exceeded 100000 distinct ids"])
    assert v.verdict == "cost_guardrail"
    v = classify_cell(
        "A", None,
        ["ui.services.exceptions.SObjectException: We couldn't find the "
         "record you're trying to access."])
    assert v.verdict == "context_required"
    v = classify_cell(
        "A", None,
        ["InvalidFieldException: field 'Description' can not be filtered"])
    assert v.verdict == "no_access"
    v = classify_cell("A", None, [])
    assert v.verdict == "error"
    return 10


def _aura_act(state: str, return_value=None, message: str = "") -> str:
    """Build a one-action Aura response body like the mock/server returns."""
    act: dict = {"id": "1;a", "state": state}
    if state == "SUCCESS":
        act["returnValue"] = return_value if return_value is not None else {}
    if message:
        act["message"] = message
    return json.dumps({"actions": [act]})


def test_count_via_getitems() -> int:
    """The classic getItems fallback maps onto the same typed verdict model."""
    class Fake:
        def __init__(self, body: str, boom: bool = False) -> None:
            self.body, self.boom = body, boom
            self.seen: dict = {}

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            self.seen = {"descriptor": descriptor, "params": params}
            if self.boom:
                raise RuntimeError("drop")
            return Resp(200, {}, self.body, "u")

    # totalCount with a readable page row -> n, count carried, provenance noted.
    f = Fake(_aura_act("SUCCESS", {"totalCount": 4,
                                   "records": [{"Id": "001"}]}))
    v = _count_via_getitems(f, "/p", "Obj__c")  # type: ignore[arg-type]
    assert v.verdict == "n" and v.count == 4 and v.edges == 1, v
    assert "via getItems" in v.note, v.note
    # It really asked for the count via the Selectable list provider.
    assert f.seen["params"].get("getCount") is True, f.seen
    assert "SelectableListDataProvider" in f.seen["descriptor"], f.seen

    # Count present but no rows returned -> countable_not_readable.
    f = Fake(_aura_act("SUCCESS", {"totalCount": 9, "records": []}))
    v = _count_via_getitems(f, "/p", "Obj__c")  # type: ignore[arg-type]
    assert v.verdict == "countable_not_readable" and v.count == 9, v

    # Zero count -> 0.
    f = Fake(_aura_act("SUCCESS", {"totalCount": 0, "records": []}))
    v = _count_via_getitems(f, "/p", "Obj__c")  # type: ignore[arg-type]
    assert v.verdict == "0", v

    # Action ERROR carrying a FieldUndefined message routes through classify_cell.
    f = Fake(_aura_act("ERROR", message="Validation error (FieldUndefined@"
                                        "[uiapi/query/Obj__c])"))
    v = _count_via_getitems(f, "/p", "Obj__c")  # type: ignore[arg-type]
    assert v.verdict == "not_in_schema" and "via getItems" in v.note, v

    # Transport failure stays transient (so the retry loop can re-try it).
    f = Fake("", boom=True)
    v = _count_via_getitems(f, "/p", "Obj__c")  # type: ignore[arg-type]
    assert v.verdict == "transport_dropped", v
    return 6


def test_counts_getitems_fallback() -> int:
    """GraphQL-disabled prefix: the matrix falls back to getItems, not drops."""
    class Fake:
        """GraphQL always returns an empty envelope (disabled); getItems works."""
        def gql(self, prefix: str, query: str, **kw):
            return {}  # no data.uiapi -> gql_live() is False, cells drop

        def gql_live(self, prefix: str) -> bool:
            return False

        def aura(self, prefix: str, descriptor: str, params: dict, **kw):
            obj = params.get("entityNameOrId") or params.get("scope") or ""
            table = {"Acct__c": 4, "Empty__c": 0}
            if obj in table:
                n = table[obj]
                rv = {"totalCount": n,
                      "records": [{"Id": "001"}] if n else []}
                return Resp(200, {}, _aura_act("SUCCESS", rv), "u")
            return Resp(200, {}, _aura_act(
                "ERROR", message="Validation error (FieldUndefined@"
                                 f"[uiapi/query/{obj}])"), "u")

    out = PrefixInfo(host="h", prefix="/NoGql")
    counts(Fake(), "/NoGql", ["Acct__c", "Empty__c", "Ghost__c"],  # type: ignore[arg-type]
           out, retries=1)
    assert out.objects["Acct__c"].verdict == "n", out.objects["Acct__c"]
    assert out.objects["Acct__c"].count == 4, out.objects["Acct__c"]
    assert out.objects["Empty__c"].verdict == "0", out.objects["Empty__c"]
    assert out.objects["Ghost__c"].verdict == "not_in_schema", \
        out.objects["Ghost__c"]
    # None of them was left as a dropped transport, and provenance is recorded.
    assert all(v.verdict != "transport_dropped"
               for v in out.objects.values()), out.objects
    assert "getItems" in out.access.get("count_fallback", ""), out.access
    assert all("via getItems" in (out.objects[o].note or "")
               for o in ("Acct__c", "Empty__c", "Ghost__c")), out.objects
    return 7


def test_soap_api() -> int:
    """SOAP probe: reachability is never a finding; a live SID is the signal."""
    class FakeT:
        def __init__(self, status: int, body: str, ctype: str) -> None:
            self.status, self.body, self.ctype = status, body, ctype
            self.sent: dict = {}

        def request(self, method: str, url: str, *, data=None,
                    headers=None, follow=False):
            self.sent = {"method": method, "url": url,
                         "data": (data or b"").decode(errors="replace"),
                         "headers": headers or {}}
            return Resp(self.status, {"Content-Type": self.ctype},
                        self.body, url)

    class FakeF:
        def __init__(self, t, sid: str = "") -> None:
            self.t, self.sid = t, sid

        def url(self, path: str) -> str:
            return "http://example.test" + path

    fault = ("<soapenv:Envelope><soapenv:Body><soapenv:Fault>"
             "<faultcode>INVALID_SESSION_ID</faultcode>"
             "</soapenv:Fault></soapenv:Body></soapenv:Envelope>")
    userinfo = ("<soapenv:Envelope><soapenv:Body><getUserInfoResponse>"
                "<result><userId>005x</userId></result>"
                "</getUserInfoResponse></soapenv:Body></soapenv:Envelope>")

    # No SID: endpoint faults (500 XML) -> reachable, never a finding.
    t = FakeT(500, fault, "text/xml")
    out = PrefixInfo(host="h", prefix="/p")
    soap_api(FakeF(t), "/p", out, version="59.0")
    assert out.access["soap_api"] == "reachable (auth required)", out.access
    assert out.access["soap_api_detail"]["authenticated"] is False, out.access
    assert "/services/Soap/u/59.0" in t.sent["url"], t.sent
    assert "getServerTimestamp" in t.sent["data"], t.sent

    # Valid SID that transacts -> session_valid (the real signal).
    t = FakeT(200, userinfo, "text/xml; charset=utf-8")
    out = PrefixInfo(host="h", prefix="/p")
    soap_api(FakeF(t, sid="VALIDSID"), "/p", out)
    assert out.access["soap_api"] == "session_valid", out.access
    assert "<urn:sessionId>VALIDSID</urn:sessionId>" in t.sent["data"], t.sent
    assert "getUserInfo" in t.sent["data"], t.sent

    # SID present but session rejected -> reachable, not session_valid.
    t = FakeT(500, fault, "text/xml")
    out = PrefixInfo(host="h", prefix="/p")
    soap_api(FakeF(t, sid="STALE"), "/p", out)
    assert out.access["soap_api"] == "reachable (auth required)", out.access

    # Not a SOAP endpoint (404 HTML) -> not_soap, no finding.
    t = FakeT(404, "<html>nope</html>", "text/html")
    out = PrefixInfo(host="h", prefix="/p")
    soap_api(FakeF(t), "/p", out)
    assert out.access["soap_api"].endswith("not_soap"), out.access
    assert "soap_api_detail" not in out.access, out.access
    return 11


def test_fields_graphql_extractor() -> int:
    """objectInfos extraction keeps only the queried object's safe-typed fields."""
    block = [
        {"ApiName": "Acct__c", "fields": [
            {"ApiName": "Name", "dataType": "String"},
            {"ApiName": "Email__c", "dataType": "Email"},
            {"ApiName": "OwnerId", "dataType": "Reference"},   # dropped
            {"ApiName": "Loc__c", "dataType": "ADDRESS"}]},     # dropped
        {"ApiName": "Other__c", "fields": [
            {"ApiName": "Secret__c", "dataType": "String"}]},   # wrong object
    ]
    got = _fields_from_graphql_infos(block, "Acct__c")
    assert got == ["Name", "Email__c"], got
    assert _fields_from_graphql_infos(block, "Missing__c") == []
    assert _fields_from_graphql_infos(None, "Acct__c") == []
    return 3


def test_fields_graphql_fallback() -> int:
    """Aura describe empty + GraphQL live -> field names recovered via objectInfos."""
    class Fake:
        def __init__(self) -> None:
            self.gql_queries: list = []

        def aura_batch(self, prefix: str, actions, **kw):
            # Aura getObjectInfo refused for every target: no fields.
            return [{} for _ in actions]

        def gql_live(self, prefix: str) -> bool:
            return True

        def gql(self, prefix: str, query: str, **kw):
            self.gql_queries.append(query)
            import re as _re
            asked = _re.findall(r'"([A-Za-z][A-Za-z0-9_]*)"', query)
            infos = [{"ApiName": o, "fields": [
                {"ApiName": "Name", "dataType": "String"},
                {"ApiName": f"{o}_Email__c", "dataType": "Email"},
                {"ApiName": "CreatedById", "dataType": "Reference"}]}
                for o in asked]
            return {"data": {"uiapi": {"objectInfos": infos}}, "errors": []}

    out = PrefixInfo(host="h", prefix="/p")
    out.objects["Acct__c"] = Verdict("Acct__c", "n", count=3)
    f = Fake()
    fields(f, "/p", out, max_describe=5)  # type: ignore[arg-type]
    assert out.access["fields"]["Acct__c"] == ["Name", "Acct__c_Email__c"], \
        out.access.get("fields")
    assert out.access.get("field_fallback", "").startswith("objectInfos"), \
        out.access
    assert any("objectInfos(apiNames:" in q for q in f.gql_queries), \
        f.gql_queries

    # Control: when GraphQL is NOT live, no fallback and no fields recovered.
    class FakeDead(Fake):
        def gql_live(self, prefix: str) -> bool:
            return False

    out2 = PrefixInfo(host="h", prefix="/p")
    out2.objects["Acct__c"] = Verdict("Acct__c", "n", count=3)
    fields(FakeDead(), "/p", out2, max_describe=5)  # type: ignore[arg-type]
    assert "fields" not in out2.access, out2.access
    assert "field_fallback" not in out2.access, out2.access
    return 4


def test_sample_records_getitems_fallback() -> int:
    """GraphQL-disabled prefix: record samples fall back to the classic getItems
    provider, normalized to the GraphQL node shape, references dropped."""
    from autoprobe.objects import (_normalize_getitems_row,
                                   _records_via_getitems, sample_records)

    # normalization: Id stays bare, scalars wrap in {value}, nested refs dropped
    row = _normalize_getitems_row({
        "Id": "a01", "Name": {"value": "Acme"}, "Age__c": 7,
        "OwnerId": {"value": {"ref": "x"}}, "Links__r": ["a", "b"]})
    assert row == {"Id": "a01", "Name": {"value": "Acme"},
                   "Age__c": {"value": 7}}, row
    # columns[] shape also parses
    cols = _normalize_getitems_row(
        {"columns": [{"fieldName": "Email__c", "value": "a@b.com"},
                     {"fieldName": "Id", "value": "x"}]})
    assert cols == {"Email__c": {"value": "a@b.com"}, "Id": "x"}, cols

    class Fake:
        """GraphQL dead; getItems returns rows for the record-fetch call."""
        def __init__(self) -> None:
            self.t = self
            self.saved: dict = {}

        def gql(self, prefix, query, **kw):
            return {}

        def gql_live(self, prefix):
            return False

        def aura(self, prefix, descriptor, params, **kw):
            assert "SelectableListDataProvider" in descriptor
            assert params.get("getCount") is False, params
            take = params.get("pageSize", 1)
            rv = {"records": [
                {"Id": f"a0{i}", "Name": {"value": f"n{i}"},
                 "OwnerId": {"value": {"ref": 1}}} for i in range(take)]}
            return Resp(200, {}, _aura_act("SUCCESS", rv), "u")

        def save(self, name, body):
            self.saved[name] = body

    f = Fake()
    # direct helper
    recs = _records_via_getitems(f, "/p", "Acct__c", 2)
    assert len(recs) == 2 and recs[0]["Id"] == "a00"
    assert "OwnerId" not in recs[0], "reference should be dropped"

    # full sample_records wiring
    out = PrefixInfo(host="h", prefix="/p")
    out.objects["Acct__c"] = Verdict("Acct__c", "n", count=5)
    sample_records(f, "/p", out, n=3, max_objects=5)
    assert "samples-Acct__c.json" in f.saved, f.saved
    assert out.access["samples"]["Acct__c"]["via"] == "getItems"
    assert out.access.get("samples_fallback", "").startswith("getItems")

    # --dump-all: max_objects=None samples every readable object AND includes
    # the file objects normally excluded.
    f2 = Fake()
    out2 = PrefixInfo(host="h", prefix="/p")
    for i in range(15):
        out2.objects[f"Obj{i}__c"] = Verdict(f"Obj{i}__c", "n", count=2)
    out2.objects["ContentVersion"] = Verdict("ContentVersion", "n", count=2)
    sample_records(f2, "/p", out2, n=2, max_objects=None, include_files=True)
    saved_objs = set(out2.access["samples"].keys())
    assert len(saved_objs) == 16, saved_objs          # 15 data + 1 file, no cap
    assert "ContentVersion" in saved_objs, "file object should be included"

    # default (max_objects=10, exclude files) caps and drops file objects
    f3 = Fake()
    out3 = PrefixInfo(host="h", prefix="/p")
    for i in range(15):
        out3.objects[f"Obj{i}__c"] = Verdict(f"Obj{i}__c", "n", count=2)
    out3.objects["ContentVersion"] = Verdict("ContentVersion", "n", count=2)
    sample_records(f3, "/p", out3, n=2, max_objects=10)
    saved3 = set(out3.access["samples"].keys())
    assert len(saved3) == 10, saved3
    assert "ContentVersion" not in saved3, "file object excluded by default"
    return 9


def test_dump_all_pages_all_rows() -> int:
    """--dump-all without --samples pages through every readable row: getItems
    honors currentPage and stops on the first short page; n=None means no row
    cap (the old n<=0 disable semantics still apply)."""
    from autoprobe.objects import sample_records

    class Fake:
        """getItems serves `total` rows across pages of `page_size`."""
        def __init__(self, total: int, page_size: int) -> None:
            self.t = self
            self.saved: dict = {}
            self.calls: list = []
            self.total = total
            self.page_size = page_size

        def gql(self, prefix, query, **kw):
            return {}

        def gql_live(self, prefix):
            return False

        def aura(self, prefix, descriptor, params, **kw):
            self.calls.append(params)
            size = min(int(params.get("pageSize") or 1), self.page_size)
            cur = int(params.get("currentPage") or 1)
            start = (cur - 1) * self.page_size
            rv = {"result": [
                {"record": {"Id": f"a0{i:02d}", "Name": f"n{i}"}}
                for i in range(start, min(start + size, self.total))]}
            return Resp(200, {}, _aura_act("SUCCESS", rv), "u")

        def save(self, name, body):
            self.saved[name] = body

    # 7 rows, page size 2 → 4 requests (2+2+2+1), all rows saved
    f = Fake(7, 2)
    out = PrefixInfo(host="h", prefix="/p")
    out.objects["Acct__c"] = Verdict("Acct__c", "n", count=7)
    sample_records(f, "/p", out, n=None, max_objects=None)
    rows = json.loads(f.saved["samples-Acct__c.json"])
    assert len(rows) == 7, len(rows)
    assert [r["Id"] for r in rows] == [f"a0{i:02d}" for i in range(7)]
    assert [c["currentPage"] for c in f.calls] == [1, 2, 3, 4], f.calls
    assert out.access["samples"]["Acct__c"]["records"] == 7

    # big page size, one short final page terminates the loop
    f2 = Fake(7, 200)
    out2 = PrefixInfo(host="h", prefix="/p")
    out2.objects["Acct__c"] = Verdict("Acct__c", "n", count=7)
    sample_records(f2, "/p", out2, n=None, max_objects=None)
    assert len(json.loads(f2.saved["samples-Acct__c.json"])) == 7
    assert len(f2.calls) == 1, f2.calls

    # provider ignoring currentPage (same page forever) must not loop: the
    # repeated first row breaks the loop after one duplicate check
    class Stuck(Fake):
        def aura(self, prefix, descriptor, params, **kw):
            self.calls.append(params)
            rv = {"result": [{"record": {"Id": "a00", "Name": "n0"}}
                             for _ in range(2)]}
            return Resp(200, {}, _aura_act("SUCCESS", rv), "u")

    fs = Stuck(99, 2)
    outs = PrefixInfo(host="h", prefix="/p")
    outs.objects["Acct__c"] = Verdict("Acct__c", "n", count=99)
    sample_records(fs, "/p", outs, n=None, max_objects=None)
    assert len(fs.calls) <= 3, fs.calls       # first page + one duplicate probe
    assert len(json.loads(fs.saved["samples-Acct__c.json"])) == 2

    # explicit --samples still caps rows under --dump-all semantics
    f4 = Fake(7, 2)
    out4 = PrefixInfo(host="h", prefix="/p")
    out4.objects["Acct__c"] = Verdict("Acct__c", "n", count=7)
    sample_records(f4, "/p", out4, n=3, max_objects=None)
    assert len(json.loads(f4.saved["samples-Acct__c.json"])) == 3

    # n=0 keeps its disable semantics
    f5 = Fake(7, 2)
    out5 = PrefixInfo(host="h", prefix="/p")
    out5.objects["Acct__c"] = Verdict("Acct__c", "n", count=7)
    sample_records(f5, "/p", out5, n=0, max_objects=None)
    assert "samples" not in out5.access and not f5.saved
    return 8


def test_run_roundtrip() -> int:
    """Run.from_dict(to_dict()) reconstructs the model so derived writers can run
    off a loaded run.json - the single-source-of-truth guarantee."""
    p = PrefixInfo(host="h", prefix="/p")
    p.tech = "aura"
    p.org = "Org"
    p.objects["Acct__c"] = Verdict("Acct__c", "n", count=5, edges=1, note="x")
    p.methods.append(MethodInfo("C", "m", "read", "src", "d"))
    p.access = {"self_registration": {"enabled": True}, "samples": {"Acct__c":
                {"records": 3, "fields": 2}}}
    p.files = {"kind": "pdf"}
    run = Run(seed="s", command="cmd --redacted", started_at="2026-01-01")
    run.prefixes = [p]
    run.findings = [{"rule": "GUEST_ROWS", "severity": "High"}]
    d = run.to_dict()
    assert d["schema_version"] == SCHEMA_VERSION, d.get("schema_version")
    assert d["command"] == "cmd --redacted"
    rebuilt = Run.from_dict(d)
    # Re-serializing the rebuilt run must equal the original dict (modulo the
    # `finished` timestamp, which is stamped fresh each to_dict()).
    d2 = rebuilt.to_dict()
    d.pop("finished"), d2.pop("finished")
    assert d == d2, "round-trip changed the canonical dict"
    # typed objects came back as dataclasses, not raw dicts
    assert rebuilt.prefixes[0].objects["Acct__c"].count == 5
    assert rebuilt.prefixes[0].methods[0].classification == "read"
    # schema mismatch is rejected cleanly
    bad = dict(d, schema_version=999)
    try:
        Run.from_dict(bad)
        raise AssertionError("expected ValueError on schema mismatch")
    except ValueError:
        pass
    return 6


def test_report_samples_masked() -> int:
    """Sample values render collapsed/masked: the real value is only inside a
    <details>, never in the always-visible flow; field names stay visible."""
    import re as _re
    import tempfile as _tf
    from pathlib import Path as _P
    d = _P(_tf.mkdtemp())
    (d / "raw").mkdir()
    (d / "raw" / "samples-Acct__c.json").write_text(json.dumps([
        {"Id": "a01", "Email__c": {"value": "secret@example.com"}}]))
    p = PrefixInfo(host="h", prefix="/p")
    p.access = {"samples": {"Acct__c": {"records": 1, "fields": 1}}}
    run = Run(seed="s")
    run.prefixes = [p]
    html = _report_html(run, [], d)
    assert "record samples" in html, "samples section missing"
    assert 'class="mask"' in html, "no mask bullets"
    assert "Email__c" in html, "field name should be visible"
    # the sensitive value must not survive once <details> blocks are stripped
    stripped = _re.sub(r'<details class="ev">.*?</details>', "", html,
                       flags=_re.S)
    assert "secret@example.com" in html, "value should be present (collapsed)"
    assert "secret@example.com" not in stripped, "value leaked outside details"
    assert "<script" not in html, "report must stay script-free"
    return 6


def test_denial_marker() -> int:
    """Short printable refusal text is a denial, never a tiny file."""
    assert _is_denial_marker(b"There was an error.")
    assert _is_denial_marker(b"Access Denied\n")
    assert not _is_denial_marker(b"%PDF-1.4 tiny")
    assert not _is_denial_marker(b"error" * 50)
    assert not _is_denial_marker(b"")
    return 5

def test_scope_text_and_wildcards() -> int:
    """--scope text: comma entries, wildcards, exact-only form."""
    scopes = parse_scope(
        "example.com, #farm note\n"
        "*.portals.example.net, =exact.example.org")
    assert scopes == {"example.com", "*.portals.example.net",
                      "=exact.example.org"}
    # bare domain covers itself and every subdomain
    assert scope_matches("example.com", scopes)
    assert scope_matches("www.example.com", scopes)
    assert not scope_matches("badexample.com", scopes)
    # wildcard reaches only under portals.example.net
    assert scope_matches("shop.portals.example.net", scopes)
    assert not scope_matches("example.net", scopes)
    # '=' entry is exact only
    assert scope_matches("exact.example.org", scopes)
    assert not scope_matches("sub.exact.example.org", scopes)
    return 7


def test_default_scope_seed_host() -> int:
    """Without --scope, traffic binds to exactly the seed host."""
    import tempfile
    from autoprobe.http import HostNotAllowed, Transport
    with tempfile.TemporaryDirectory() as td:
        t = Transport(out=Path(td), allow_hosts={"seed.example.com"})
        try:
            t._check_host("https://other.example.org/x")
            raise AssertionError("off-host probe not blocked by default scope")
        except HostNotAllowed:
            pass
        t._check_host("https://seed.example.com/x")
    return 2


def test_budgetless_transport() -> int:
    """budget 0 (or negative) disables the cap entirely; positives still gate."""
    import tempfile
    from autoprobe.http import BudgetExceeded, Transport
    with tempfile.TemporaryDirectory() as td:
        # budgetless: many gates, never raises, counter still increments
        t = Transport(out=Path(td), budget=0, rate=0)
        for _ in range(50):
            t._gate("http://127.0.0.1/x")
        assert t.sent == 50
        # negative behaves the same as 0
        t2 = Transport(out=Path(td), budget=-3, rate=0)
        for _ in range(5):
            t2._gate("http://127.0.0.1/x")
        assert t2.sent == 5
        # positive cap still raises, and stops the counter exactly at cap
        t3 = Transport(out=Path(td), budget=2, rate=0)
        t3._gate("http://127.0.0.1/x"); t3._gate("http://127.0.0.1/x")
        assert t3.sent == 2
        try:
            t3._gate("http://127.0.0.1/x")
            raise AssertionError("positive budget did not raise")
        except BudgetExceeded:
            pass
        assert t3.sent == 2
    return 5


def test_concurrent_budget_gate() -> int:
    """Under many threads hammering the gate, the cap is never oversent: the
    check-and-increment is atomic, so exactly `budget` gates succeed and the
    rest raise BudgetExceeded."""
    import tempfile
    import threading
    from autoprobe.http import BudgetExceeded, Transport
    with tempfile.TemporaryDirectory() as td:
        t = Transport(out=Path(td), budget=100, rate=0)
        ok = [0]
        ok_lock = threading.Lock()

        def hammer() -> None:
            for _ in range(50):
                try:
                    t._gate("http://127.0.0.1/x")
                    with ok_lock:
                        ok[0] += 1
                except BudgetExceeded:
                    pass

        threads = [threading.Thread(target=hammer) for _ in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        # 8*50 = 400 attempts, cap 100: exactly 100 succeed, counter == cap.
        assert ok[0] == 100, ok[0]
        assert t.sent == 100, t.sent
    return 2


def test_fetcher_clone_isolation() -> int:
    """clone() shares the Transport (one budget counter, one cookie jar) but
    isolates per-prefix state so parallel prefixes don't clobber each other."""
    import tempfile
    from autoprobe.client import Fetcher
    with tempfile.TemporaryDirectory() as td:
        f = Fetcher(Path(td), budget=0, rate=0)
        sib = f.clone()
        # shared transport: same object, so one budget/log/cookie jar
        assert sib.t is f.t
        # isolated per-prefix state: distinct dicts, not shared references
        assert sib._get_cache is not f._get_cache
        assert sib._aura_endpoint is not f._aura_endpoint
        assert sib.loaded is not f.loaded
        # mutating one side's state does not leak to the other
        f.fwuid = "AAA"
        sib.fwuid = "BBB"
        assert f.fwuid == "AAA" and sib.fwuid == "BBB"
        f.bind("a.example"); sib.bind("b.example")
        assert f.host == "a.example" and sib.host == "b.example"
        # requests counter is the shared Transport's
        assert f.requests == sib.requests
    return 6


def test_error_attribution() -> int:
    """Structured paths beat text, and text matches whole tokens only."""
    errs = [
        {"message": "boom on ContentNote",
         "paths": ["uiapi", "query", "ContentNote"]},
        {"message": "boom on Note"},
        {"message": "OPERATION_TOO_LARGE: Attachment ..."},
        {"message": "bad", "paths": [["uiatpi", "query", "Attachment"]]},
    ]
    assert len(_errors_for_object(errs, "ContentNote")) == 1
    assert len(_errors_for_object(errs, "Note")) == 1
    assert len(_errors_for_object(errs, "Attachment")) == 1
    assert _errors_for_object(errs, "Attach") == []
    return 5


def test_malformed_aura() -> int:
    """Non-JSON Aura bodies degrade to empty results instead of raising."""
    rv, raw = parse_aura(Resp(200, {}, "not json", "u"))
    assert rv == {} and raw == "not json"
    rv2, _ = parse_aura(Resp(
        200, {}, '{"actions":[{"returnValue":{"a":1}}]}', "u"))
    assert rv2 == {"a": 1}
    with tempfile.TemporaryDirectory() as td:
        f = Fetcher(Path(td), scheme="http", budget=5, rate=0)
        f.aura = lambda *a, **k: Resp(200, {}, "<html>junk", "u")  # type: ignore[method-assign]
        assert f.gql("/x", "query q { uiapi { query { X(first:1) "
                          "{ totalCount } } } }") == {}
    return 3


def test_proxy_wiring() -> int:
    """--proxy installs a ProxyHandler for both schemes; absence clears it."""
    t = Transport(proxy="http://127.0.0.1:8080", budget=1, rate=0)
    handlers = [h for h in t.opener.handlers
                if isinstance(h, urllib.request.ProxyHandler)]
    assert len(handlers) == 1, handlers
    assert handlers[0].proxies.get("http") == "http://127.0.0.1:8080"
    assert handlers[0].proxies.get("https") == "http://127.0.0.1:8080"
    # An empty ProxyHandler registers no *_open methods, so urllib drops it.
    t2 = Transport(budget=1, rate=0)
    h2 = [h for h in t2.opener.handlers
          if isinstance(h, urllib.request.ProxyHandler)]
    assert h2 == [], h2
    assert Transport(budget=1, rate=0, user_agent="custom/2").ua == "custom/2"
    return 4


def test_aura_endpoint_resolution() -> int:
    """aura() walks the candidate endpoints, resolves a working one, caches it.

    No 301 following: it just tries each path until one returns JSON.
    """
    import tempfile as _tmp
    from autoprobe.client import AURA_PATHS

    with _tmp.TemporaryDirectory() as td:
        f = Fetcher(Path(td), scheme="http", budget=50, rate=0)
        f.bind("h")
        tried: list[str] = []

        # Only "/aura" answers with JSON; the others 404 with HTML.
        def fake_post(url, message, fwuid):
            path = url.split("/p", 1)[1]
            tried.append(path)
            if path == "/aura":
                return Resp(200, {}, '{"actions":[{"state":"SUCCESS"}]}', url)
            return Resp(404, {}, "<html>not found</html>", url)

        f._aura_post = fake_post  # type: ignore[assignment]
        resp = f.aura("/p", "aura://X/ACTION$y", {})
        assert resp.status == 200, resp
        # it reached "/aura" and stopped there
        assert "/aura" in tried, tried
        assert f._aura_endpoint["/p"] == "/aura", f._aura_endpoint
        # candidates before "/aura" were tried in declared order
        idx = AURA_PATHS.index("/aura")
        assert tried[:idx + 1] == list(AURA_PATHS[:idx + 1]), tried

        # a second call reuses the cached endpoint, no re-walking
        tried.clear()
        f.aura("/p", "aura://X/ACTION$z", {})
        assert tried == ["/aura"], tried
    return 3


def test_aura_batch() -> int:
    """aura_batch sends up to `chunk` actions per POST and maps each response
    back to its action by the echoed id - out of order and with gaps - instead
    of one POST per action."""
    import json as _json
    import tempfile as _tmp
    with _tmp.TemporaryDirectory() as td:
        f = Fetcher(Path(td), scheme="http", budget=0, rate=0)
        f.bind("h")
        f._aura_endpoint["/p"] = "/aura"   # pre-resolve, skip the walk
        posts: list[list[int]] = []

        def fake_post(url, message, fwuid):
            ids = [int(a["id"].split(";")[0]) for a in message["actions"]]
            posts.append(ids)
            # Echo each id with a returnValue of its index, but SHUFFLE order
            # and DROP id 1 to prove mapping is by id, not position.
            acts = [{"id": f"{i};a", "state": "SUCCESS", "returnValue": i * 10}
                    for i in reversed(ids) if i != 1]
            return Resp(200, {}, _json.dumps({"actions": acts}), url)

        f._aura_post = fake_post  # type: ignore[assignment]

        # 5 actions, chunk 2 -> 3 POSTs (2+2+1)
        actions = [("aura://X/ACTION$y", {"i": i}) for i in range(5)]
        res = f.aura_batch("/p", actions, chunk=2)
        assert len(res) == 5, res
        assert len(posts) == 3, posts            # 3 POSTs, not 5
        assert posts == [[0, 1], [2, 3], [4]], posts
        # id 1 was dropped by the server -> None; others mapped by id
        assert res[0] == 0 and res[1] is None, res
        assert res[2] == 20 and res[3] == 30 and res[4] == 40, res

        # default chunk packs 100 actions into ONE POST
        posts.clear()
        big = [("aura://X/ACTION$y", {}) for _ in range(100)]
        f.aura_batch("/p", big)
        assert len(posts) == 1 and len(posts[0]) == 100, len(posts)

        # empty input -> no POST, empty result
        posts.clear()
        assert f.aura_batch("/p", []) == []
        assert posts == [], posts
    return 7


def test_aura_batch_fallback() -> int:
    """When a batch POST returns NOTHING usable (error page / rejected batch),
    the chunk is resent one action per POST via the single-action path, so
    results are still recovered. A chunk that returns something does NOT fall
    back."""
    import json as _json
    import tempfile as _tmp
    with _tmp.TemporaryDirectory() as td:
        f = Fetcher(Path(td), scheme="http", budget=0, rate=0)
        f.bind("h")
        f._aura_endpoint["/p"] = "/aura"
        calls = {"multi": 0, "single": 0}

        def fake_post(url, message, fwuid):
            acts = message["actions"]
            if len(acts) > 1:
                # the server rejects multi-action POSTs: HTML error, no actions
                calls["multi"] += 1
                return Resp(500, {}, "<html>batch rejected</html>", url)
            # single-action path works; key the value off the PARAMS (as a real
            # server would), since aura() always sends a fixed id "1;a".
            calls["single"] += 1
            i = acts[0]["params"]["i"]
            return Resp(200, {}, _json.dumps(
                {"actions": [{"id": acts[0]["id"], "state": "SUCCESS",
                              "returnValue": i * 100}]}), url)

        f._aura_post = fake_post  # type: ignore[assignment]

        actions = [("aura://X/ACTION$y", {"i": i}) for i in range(3)]
        res = f.aura_batch("/p", actions)        # one 3-action batch
        # batch POST failed -> fell back to 3 single POSTs, all recovered
        assert calls["multi"] == 1, calls
        assert calls["single"] == 3, calls
        assert res == [0, 100, 200], res
    return 3


def main() -> int:
    total = 0
    for fn in (test_classify_method, test_oracle_state,
               test_unsupported_layers, test_oracle_finding,               test_cli_bounds, test_verdict_typing,
               test_count_via_getitems, test_counts_getitems_fallback,
               test_soap_api, test_fields_graphql_extractor,
               test_fields_graphql_fallback,
               test_sample_records_getitems_fallback, test_dump_all_pages_all_rows,
               test_run_roundtrip,
               test_report_samples_masked, test_budgetless_transport,
               test_default_scope_seed_host, test_scope_text_and_wildcards,
               test_denial_marker, test_error_attribution,
               test_malformed_aura, test_proxy_wiring,
               test_probe_outcome, test_pageloader_attrs,
               test_apex_namespaces, test_probe_namespace, test_data_api,
               test_site_map_sources, test_auth_wiring,
               test_access_paths_extras, test_document_download_fallback,
               test_denied_body_not_unbound,
               test_site_root_and_context, test_cookie_jar, test_login_gate,
               test_salesforce_signal_detection,
               test_debug_mode, test_set_debug_mode, test_debug_finding,
               test_probe_denied,
               test_concurrent_budget_gate, test_fetcher_clone_isolation,
               test_aura_endpoint_resolution, test_aura_batch,
               test_aura_batch_fallback):
        n = fn()
        print(f"PASS {fn.__name__} ({n})")
        total += n
    print(f"{total} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
