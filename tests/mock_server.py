#!/usr/bin/env python3
"""Mock Experience Cloud site for offline tests. Not for target use.

    uv run python tests/mock_server.py [port]
"""
from __future__ import annotations

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765

# Fictional names only: nothing in this mock carries real org identifiers.
MAP = {
    "Cardamom_Customer__c": "a0I", "Cardamom_Document__c": "a0V",
    "Cardamom_Document__History": "017", "Attachment": "00P",
    "Cardamom_Application__c": "a0k", "Cardamom_Customer__History": "017",
    "ContentVersion": "068", "Document": "015",
    "CountableOnly__c": "a1B", "CtxOnly__c": "a1C",
}
COUNTS = {"Cardamom_Customer__c": 4, "Cardamom_Document__c": 100,
          "Cardamom_Document__History": 7,
          "Cardamom_Application__c": 0, "Cardamom_Customer__History": 0,
          "ContentVersion": 2, "Document": 1,
          "CountableOnly__c": 9, "CtxOnly__c": 5}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, body: str, ctype="application/json"):
        self._send_raw(code, body.encode(), ctype)

    def _send_raw(self, code: int, b: bytes, ctype="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/robots.txt":
            return self._send(200, f"Sitemap: http://127.0.0.1:{self.server.server_port}/sitemap.xml",
                              "text/plain")
        if p.endswith("/services/data/"):
            return self._send(200, json.dumps([
                {"label": "Winter '24", "url": "/services/data/v59.0",
                 "version": "59.0"},
                {"label": "Spring '25", "url": "/services/data/v64.0",
                 "version": "64.0"}]))
        if "/services/data/v" in p and p.endswith("/sobjects/"):
            return self._send(200, json.dumps({"sobjects": [
                {"name": "Account"}, {"name": "Case"},
                {"name": "Cardamom_Document__c"}]}))
        if p.endswith("/services/apexrest/"):
            return self._send(200, '{"ok":true}', "application/json")
        if p.endswith("/apex/"):
            return self._send(200, "<html>apex</html>", "text/html")
        if ("/sfc/servlet.shepherd/version/download/" in p
                or "/sfc/servlet.shepherd/document/download/" in p):
            return self._send_raw(200, b"%PDF-1.4 mock document",
                                  "application/pdf")
        if p.startswith("/servlet/servlet.FileDownload"):
            return self._send_raw(200, b"%PDF-1.4 mock attachment",
                                  "application/pdf")
        if p == "/sitemap.xml":
            return self._send(200, (
                '<?xml version="1.0"?><urlset>'
                f"<url><loc>http://127.0.0.1:{self.server.server_port}/Alpha/s/</loc></url>"
                f"<url><loc>http://127.0.0.1:{self.server.server_port}/Beta/s/</loc></url>"
                "</urlset>"), "application/xml")
        if p.endswith("/webruntime/api/apex/execute"):
            if p.startswith("/Junk"):
                return self._send(404, "not found", "text/plain")
            return self._send(400, json.dumps(
                {"returnValue": 'JSONObject["classname"] not found.',
                 "cacheable": False}))
        if "/s/sfsites/l/" in p:
            return self._send(200, 'var x={"auraCmpDefBaseURI":"/auraCmpDef?'
                              'aura.app=markup://siteforce:communityApp'
                              '&aura.mode=PROD"};', "application/javascript")
        if p.endswith("/auraCmpDef") or "/auraCmpDef?" in self.path:
            return self._send(200,
                'Aura.componentDefs=[{"descriptor":"markup://c:MockCmp",'
                '"ac":[{"n":"doThing","descriptor":"apex://MockWriteController/ACTION$saveThing"},'
                '{"n":"getThing","descriptor":"apex://MockReadController/ACTION$getThing"},'
                '{"n":"getPkgThing","descriptor":"apex://pkg.MockPkgController/ACTION$getPkgThing"}]}];'
                'var m=["@salesforce/apex/MockReadController.getThing"];',
                "application/javascript")
        if "/webruntime/view/" in p:
            return self._send(
                200,
                'import {x} from "@salesforce/apex/ProbeReadController.getThing";'
                'var y="@salesforce/apex/ProbeWriteController.saveThing";',
                "application/javascript")
        if "/webruntime/api/data/" in p:
            return self._send(200, "{}", "application/json")
        if p == "/Lwr/":
            return self._send(200, (
                "<html><head><title>Lwr</title></head><body>"
                '<script src="/Lwr/webruntime/view/abcdef/prod/en-US/home_view">'
                "</script></body></html>"), "text/html")
        if re.match(r"^/[^/]+/$", p):
            prefix = p.strip("/")
            return self._send(200, f"""<html><head><title>{prefix}</title></head>
<body><script src="/{prefix}/s/sfsites/l/x/app.js"></script>
<script>var a="/{prefix}/s/sfsites/aura";</script></body></html>""",
                              "text/html")
        return self._send(404, "not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode()
        path = self.path.split("?")[0]

        # LWR Apex bridge - records what probe_reads actually invoked.
        if path.endswith("/webruntime/api/apex/execute"):
            try:
                payload = json.loads(raw)
            except Exception:  # noqa: BLE001
                payload = {}
            getattr(self.server, "probes", []).append({
                "namespace": payload.get("namespace"),
                "class": payload.get("classname"),
                "method": payload.get("method"),
                "params": payload.get("params"),
                "transport": "lwr",
            })
            return self._send(200, json.dumps(
                {"returnValue": {"ok": True,
                                 "method": payload.get("method")}}))

        # SOAP partner API: XML body, not form-encoded. A session header with
        # the magic valid id transacts (getUserInfoResponse); anything else
        # faults like a real credential-less call.
        if "/services/Soap/u/" in path:
            if "<urn:sessionId>VALIDSID</urn:sessionId>" in raw \
                    and "getUserInfo" in raw:
                body = ('<?xml version="1.0"?><soapenv:Envelope '
                        'xmlns:soapenv="http://schemas.xmlsoap.org/soap/'
                        'envelope/"><soapenv:Body><getUserInfoResponse>'
                        "<result><userId>005000000000001</userId></result>"
                        "</getUserInfoResponse></soapenv:Body>"
                        "</soapenv:Envelope>")
                return self._send(200, body, "text/xml; charset=utf-8")
            fault = ('<?xml version="1.0"?><soapenv:Envelope '
                     'xmlns:soapenv="http://schemas.xmlsoap.org/soap/'
                     'envelope/"><soapenv:Body><soapenv:Fault>'
                     "<faultcode>INVALID_SESSION_ID</faultcode>"
                     "<faultstring>Invalid Session ID</faultstring>"
                     "</soapenv:Fault></soapenv:Body></soapenv:Envelope>")
            return self._send(500, fault, "text/xml; charset=utf-8")

        form = parse_qs(raw)
        if "message" in form:
            getattr(self.server, "aura_tokens", []).append(
                form.get("aura.token", ["null"])[0])
            getattr(self.server, "page_uris", []).append(
                form.get("aura.pageURI", [None])[0])
        getattr(self.server, "cookies", []).append(
            self.headers.get("Cookie", ""))
        msg = form.get("message", ["{}"])[0]
        try:
            all_actions = json.loads(msg)["actions"]
            action = all_actions[0]
        except Exception:  # noqa: BLE001
            return self._send(400, '{"error":"bad message"}')
        desc = action.get("descriptor", "")
        params = action.get("params", {})

        # getObjectInfo is sent as a real batch (one action per object) and the
        # client matches responses back by action id. Honour every action and
        # echo its id so the batch aligns 1:1 instead of collapsing to one.
        if desc.endswith("getObjectInfo") and len(all_actions) > 1:
            acts = []
            for a in all_actions:
                if not isinstance(a, dict):
                    continue
                obj = (a.get("params") or {}).get("objectApiName", "X")
                if self.path.split("?")[0].startswith("/NoDescribe"):
                    acts.append({"id": a.get("id"), "state": "ERROR",
                                 "message": "FORBIDDEN"})
                else:
                    acts.append({"id": a.get("id"), "state": "SUCCESS",
                                 "returnValue": {"fields": [
                                     {"apiName": "Id", "dataType": "String"},
                                     {"apiName": "Name", "dataType": "String"},
                                     {"apiName": f"{obj}_Field__c",
                                      "dataType": "String"}]}})
            return self._send(200, json.dumps({"actions": acts}))

        if desc.endswith("getConfigData"):
            if path.startswith("/Junk"):
                return self._send(200, "not json", "text/plain")
            if path.startswith("/Lwr"):
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "ERROR",
                                  "message": "not a community"}]}))
            rv = {"siteURLPrefix": "/" + self.path.strip("/").split("/")[0],
                  "currentNetworkId": "0DB000000000001",
                  "defaultOrgDomain": "mock.my.salesforce.com",
                  "apiNamesToKeyPrefixes": MAP,
                  "rootLayoutConfig": {"attributes": {"values": {
                      "appMetadata": {"supportedEntities":
                                      ["Order", "Product2"]}}}}}
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": rv}]}))

        if desc.endswith("getProfileMenuResponse"):
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"user": {
                                  "id": "005000000000001"}}}]}))

        if desc.endswith("getCurrentApp"):
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"ok": True}}]}))

        if desc.endswith("CMCAppController/ACTION$getAppBootstrapData"):
            return self._send(200, json.dumps({"actions": [{
                "id": "17;a", "state": "SUCCESS",
                "returnValue": {},
                "components": [{"model": {"apiNameToObjectHomeUrls": {
                    "Account": "/Alpha/s/account/Account/Default",
                    "Cardamom_Customer__c":
                        "/Alpha/s/cardamom_customer__c/Cardamom_Customer__c"
                        "/Default"
                }}}]}]}))

        if desc.endswith("getIsSelfRegistrationEnabled"):
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": True}]}))

        if desc.endswith("getSelfRegistrationUrl"):
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": "/Alpha/s/login/SelfRegister"}]}))

        if desc.endswith("getObjectInfo"):
            obj = params.get("objectApiName", "X")
            # On /NoDescribe the Aura describe is refused (empty), forcing the
            # field layer onto the GraphQL objectInfos fallback.
            if path.startswith("/NoDescribe"):
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "ERROR",
                                  "message": "FORBIDDEN"}]}))
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"fields": [
                                  {"apiName": "Id"},
                                  {"apiName": "Name"},
                                  {"apiName": f"{obj}_Field__c"}]}}]}))
        if desc.endswith(
                "ListViewPickerDataProviderController/ACTION$getInitialListViews"):
            return self._send(200, json.dumps({"actions": [{
                "id": "1;a", "state": "SUCCESS",
                "returnValue": {"listViews": [
                    {"label": "All", "id": "00B000000000001"},
                    {"label": "Recently Viewed", "id": "00B000000000002"}]}}]}))

        if desc.endswith(
                "ListViewDataManagerController/ACTION$getItems"):
            name = params.get("filterName", "")
            rows = ([{"recordId": "001000000000001"}]
                    if name == "All" else [])
            return self._send(200, json.dumps({"actions": [{
                "id": "1;a", "state": "SUCCESS",
                "returnValue": {"recordIdActionsList": rows,
                                "totalCount": len(rows)}}]}))

        if (desc.endswith("SelectableListDataProviderController/ACTION$getItems")
                or desc.endswith(
                    "ScopedResultsDataProviderController/ACTION$getLookupItems")):
            getattr(self.server, "classic", []).append(
                {"descriptor": desc, "params": params})
            obj = params.get("entityNameOrId") or params.get("scope") or ""
            # Honour getCount:true like the real provider, and reuse the same
            # per-object COUNTS the GraphQL path uses, so the getItems fallback
            # is exercised against known values. A positive count returns one
            # page row (pageSize:1); CountableOnly__c reports a count but no
            # readable rows (the countable_not_readable shape).
            rv: dict = {}
            if params.get("getCount"):
                if obj == "CountableOnly__c":
                    rv = {"totalCount": COUNTS[obj], "records": []}
                elif obj in COUNTS:
                    n = COUNTS[obj]
                    rv = {"totalCount": n,
                          "records": ([{"Id": "001000000000001"}] if n else [])}
                else:
                    return self._send(200, json.dumps({"actions": [{
                        "id": "1;a", "state": "ERROR",
                        "message": "Validation error (FieldUndefined@"
                                   f"[uiapi/query/{obj}])"}]}))
            else:
                # Record-fetch (getCount:false, pageSize:N): return up to N rows
                # carrying scalar field values, so the getItems sample fallback
                # has data. Mixes nested {value:} and flat fields + a reference
                # (dropped by normalization) to exercise the parser.
                take = params.get("pageSize") or 1
                try:
                    take = max(1, min(int(take), 3))
                except (TypeError, ValueError):
                    take = 1
                rv = {"result": [
                    # Live SelectableListDataProvider shape: fields nested under
                    # `record`, references as nested dicts (dropped by
                    # normalization). Exercises the record-wrapper unwrap.
                    {"record": {
                        "Id": f"{obj[:3]}00000000000{i}",
                        "Name": f"{obj}-name-{i}",
                        f"{obj}_Field__c": f"flat-{i}",
                        "OwnerId": {"Id": "005000000000001",
                                    "Name": "Site Guest User",
                                    "sobjectType": "Name"},
                        "sobjectType": obj}}
                    for i in range(take)]}
            return self._send(200, json.dumps({"actions": [{
                "id": "1;a", "state": "SUCCESS", "returnValue": rv}]}))

        if desc.endswith(
                "PubliclyCacheableComponentLoaderController/ACTION$getPageComponent"):
            return self._send(200, json.dumps({"actions": [{
                "id": "1;a", "state": "SUCCESS",
                "returnValue": {"Generic_DocumentDownloadPathUrl":
                                "/sfc/servlet.shepherd/version/download/{id}"}}]}))

        if desc.endswith("RecordUiController/ACTION$updateRecord"):
            getattr(self.server, "writes", []).append({"params": params})
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"id": params.get("recordId")}}]}))

        if desc.endswith("ApexActionController/ACTION$execute"):
            getattr(self.server, "probes", []).append({
                "namespace": params.get("namespace"),
                "class": params.get("classname"),
                "method": params.get("method"),
                "params": params.get("params"),
                "transport": "aura",
            })
            if params.get("method") == "autoprobe_probe_no_such_method":
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "ERROR",
                                  "message": "No apex action available for "
                                             f"{params.get('classname')}"}]}))
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"ok": True,
                                              "method": params.get("method")}}]}))

        if desc.endswith("executeGraphQL"):
            # GraphQL-disabled site: the uiapi bridge refuses at the action
            # level, so no data.uiapi envelope ever comes back. Forces the
            # count matrix onto the classic getItems fallback.
            if path.startswith("/NoGql"):
                return self._send(200, json.dumps({"actions": [{
                    "id": "1;a", "state": "ERROR",
                    "message": "No service named executeGraphQL"}]}))
            q = params.get("query") or (params.get("queryInput") or {}).get("query", "")
            if "objectInfos(apiNames:" in q:
                # Field-layer fallback: return safe-typed fields for each named
                # object so the describe can recover names when Aura refuses.
                asked = re.findall(r'"([A-Za-z][A-Za-z0-9_]*)"', q)
                infos = [{"ApiName": o, "fields": [
                    {"ApiName": "Name", "dataType": "String"},
                    {"ApiName": f"{o}_Email__c", "dataType": "Email"},
                    {"ApiName": "CreatedById", "dataType": "Reference"}]}
                    for o in asked]
                rv = {"data": {"uiapi": {"objectInfos": infos}}, "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            if "ContentDocument(first:" in q and "Title {" in q:
                rv = {"data": {"uiapi": {"query": {"ContentDocument": {
                    "edges": [
                        {"node": {"Id": "069000000000001",
                                  "Title": {"value": "statement.pdf"}}},
                        {"node": {"Id": "069000000000002",
                                  "Title": {"value": "id_card.png"}}},
                        {"node": {"Id": "069000000000003",
                                  "Title": {"value": "loan_brochure.pdf"}}}
                    ]}}}},
                    "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            for mo, rows in (
                ("Network",
                 [{"Id": "0DB000000000001",
                   "Name": {"value": "Mock Community"},
                   "UrlPathPrefix": {"value": "alpha"}}]),
                ("ProcessDefinition",
                 [{"DeveloperName": {"value": "MockApprovals"},
                   "Type": {"value": "Approval"}},
                  {"DeveloperName": {"value": "MockFlowWork"},
                   "Type": {"value": "State"}}]),
                ("BusinessHours",
                 [{"Name": {"value": "Mock Hours"}}]),
                ("AppMenuItem",
                 [{"Id": "09A000000000001", "Name": {"value": "Mock App"}}]),
                ("Profile",
                 [{"Id": "00e000000000001",
                   "Name": {"value": "Mock Profile"}}]),
                ("User", [{"Id": "005000000000001",
                           "Name": {"value": "Mock Guest User"}}]),
            ):
                if f"{mo}(first:" in q and not (
                        mo == "User" and "UserPreferences" in q):
                    rv = {"data": {"uiapi": {"query": {mo: {"edges": [
                        {"node": r} for r in rows]}}}}, "errors": []}
                    return self._send(200, json.dumps(
                        {"actions": [{"id": "1;a", "state": "SUCCESS",
                                      "returnValue": rv}]}))
            if "RecordType(first:" in q and "DeveloperName" in q:
                rv = {"data": {"uiapi": {"query": {"RecordType": {"edges": [
                    {"node": {"DeveloperName": {"value": "MockType"},
                              "SobjectType": {"value": "Account"}}}]}}}},
                    "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            if "ContentVersion(first:" in q and "VersionData" in q:
                rv = {"data": {"uiapi": {"query": {"ContentVersion": {"edges": [
                    {"node": {"Id": "068000000000001",
                              "VersionData": {"value": None}}}]}}}},
                    "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            if "ContentVersion(first:" in q and "PathOnClient" in q:
                rv = {"data": {"uiapi": {"query": {"ContentVersion": {"edges": [
                    {"node": {"Id": "068000000000001",
                              "PathOnClient": {"value": "statement.pdf"},
                              "FileExtension": {"value": "pdf"},
                              "ContentSize": {"value": 1234}}}]}}}},
                    "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            if re.search(r"[{ ]Document\(first:", q) and "BodyLength" in q:
                rv = {"data": {"uiapi": {"query": {"Document": {"edges": [
                    {"node": {"Id": "015000000000001",
                              "Name": "legacy.pdf",
                              "ContentType": "application/pdf",
                              "BodyLength": 1234}}]}}}}, "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            if "EntityDefinition(first:" in q:
                rv = {"data": {"uiapi": {"query": {"EntityDefinition": {
                    "edges": [
                        {"node": {"QualifiedApiName": {"value": "User"}}},
                        {"node": {"QualifiedApiName": {"value": "Contract"}}},
                        {"node": {"QualifiedApiName":
                                  {"value": "Cardamom_Application__c"}}}],
                    "totalCount": 3,
                    "pageInfo": {"endCursor": "c1", "hasNextPage": False}}}}},
                    "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            if "UserPreferencesUserDebugModePref" in q:
                value = getattr(self.server, "debug_mode_value", True)
                rv = {"data": {"uiapi": {"query": {"User": {"edges": [
                    {"node": {"UserPreferencesUserDebugModePref":
                              {"value": value}}}]}}}}, "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            # Record-sample fetch: {obj(first:N){edges{node{Id Field {value}...}}}}
            # - a first:N (N can be >1) selecting scalar value-fields in node.
            # Distinct from the first:1 count query (Id-only node). Return rows
            # with fabricated values so the samples section has data to render.
            m_rec = re.search(r"([A-Za-z][A-Za-z0-9_]*)\(first:(\d+)\)\s*\{"
                              r"\s*edges\s*\{\s*node\s*\{([^}]*\{[^}]*\}[^}]*)\}",
                              q)
            if m_rec:
                obj, take = m_rec.group(1), int(m_rec.group(2))
                inner = m_rec.group(3)
                fnames = re.findall(r"([A-Za-z][A-Za-z0-9_]*)\s*\{\s*value",
                                    inner)
                take = max(1, min(take, 3))
                recs = []
                for i in range(take):
                    node = {"Id": f"{obj[:3]}00000000000{i}"}
                    for fn in fnames:
                        node[fn] = {"value": f"{fn}-val-{i}"}
                    recs.append({"node": node})
                rv = {"data": {"uiapi": {"query": {obj: {"edges": recs}}}},
                      "errors": []}
                return self._send(200, json.dumps(
                    {"actions": [{"id": "1;a", "state": "SUCCESS",
                                  "returnValue": rv}]}))
            names = re.findall(r"([A-Za-z][A-Za-z0-9_]*)\s*\(\s*first:1", q)
            block = {}
            errors = []
            for o in names:
                if o == "Attachment":
                    block[o] = None
                    errors.append({"message":
                                   "Exception while fetching data (/uiapi/query"
                                   "/Attachment) : OPERATION_TOO_LARGE: "
                                   "exceeded 100000 distinct ids"})
                elif o == "CtxOnly__c":
                    block[o] = None
                    errors.append({"message":
                                   "Exception while fetching data (/uiapi/query"
                                   "/CtxOnly__c) : ui.services.exceptions."
                                   "SObjectException: We couldn't find the "
                                   "record you're trying to access."})
                elif o == "CountableOnly__c":
                    block[o] = {"totalCount": 9, "edges": []}
                elif o in COUNTS:
                    node = {"totalCount": COUNTS[o]}
                    if "edges" in q:
                        node["edges"] = (
                            [{"node": {"Id": f"{o[:2]}000000000001"}}]
                            if COUNTS[o] else [])
                    block[o] = node
                else:
                    block[o] = None
                    errors.append({"message":
                                   f"Validation error "
                                   f"(FieldUndefined@[uiapi/query/{o}/edges])",
                                   "paths": []})
            rv = {"data": {"uiapi": {"query": block}}, "errors": errors}
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": rv}]}))

        return self._send(200, json.dumps(
            {"actions": [{"id": "1;a", "state": "SUCCESS",
                          "returnValue": {}}]}))


def make_server(port: int = 0) -> ThreadingHTTPServer:
    """Bind a mock server; port 0 picks a free port."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.probes = []  # type: ignore[attr-defined]
    srv.writes = []  # type: ignore[attr-defined]
    srv.classic = []  # type: ignore[attr-defined]
    srv.aura_tokens = []  # type: ignore[attr-defined]
    srv.page_uris = []  # type: ignore[attr-defined]
    srv.cookies = []  # type: ignore[attr-defined]
    srv.debug_mode_value = True  # type: ignore[attr-defined]
    return srv


if __name__ == "__main__":
    srv = make_server(PORT)
    print(f"mock on http://127.0.0.1:{srv.server_port}", flush=True)
    srv.serve_forever()
