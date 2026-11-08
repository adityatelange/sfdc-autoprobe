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

MAP = {
    "Cardamom_Customer__c": "a0I", "Cardamom_Document__c": "a0V",
    "Cardamom_Document__History": "017", "Attachment": "00P",
    "Cardamom_Application__c": "a0k", "Cardamom_Customer__History": "017",
}
COUNTS = {"Cardamom_Customer__c": 4, "Cardamom_Document__c": 100,
          "Cardamom_Document_History": 7, "Cardamom_Document__History": 7,
          "Cardamom_Application__c": 0, "Cardamom_Customer__History": 0}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, body: str, ctype="application/json"):
        b = body.encode()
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
        if p == "/sitemap.xml":
            return self._send(200, (
                '<?xml version="1.0"?><urlset>'
                f"<url><loc>http://127.0.0.1:{self.server.server_port}/Alpha/s/</loc></url>"
                f"<url><loc>http://127.0.0.1:{self.server.server_port}/Beta/s/</loc></url>"
                "</urlset>"), "application/xml")
        if p.endswith("/webruntime/api/apex/execute"):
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
                '{"n":"getThing","descriptor":"apex://MockReadController/ACTION$getThing"}]}];'
                'var m=["@salesforce/apex/MockReadController.getThing"];',
                "application/javascript")
        if p.endswith("/webruntime/view/x"):
            return self._send(200, "LWR.define('x');", "application/javascript")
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
        form = parse_qs(raw)
        msg = form.get("message", ["{}"])[0]
        try:
            action = json.loads(msg)["actions"][0]
        except Exception:  # noqa: BLE001
            return self._send(400, '{"error":"bad message"}')
        desc = action.get("descriptor", "")
        params = action.get("params", {})

        if desc.endswith("getConfigData"):
            rv = {"siteURLPrefix": "/" + self.path.strip("/").split("/")[0],
                  "currentNetworkId": "0DB000000000001",
                  "defaultOrgDomain": "mock.my.salesforce.com",
                  "apiNamesToKeyPrefixes": MAP}
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": rv}]}))

        if desc.endswith("getCurrentApp"):
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"ok": True}}]}))

        if desc.endswith("getObjectInfo"):
            obj = params.get("objectApiName", "X")
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": {"fields": [
                                  {"apiName": "Id"},
                                  {"apiName": "Name"},
                                  {"apiName": f"{obj}_Field__c"}]}}]}))
        if desc.endswith("executeGraphQL"):
            q = params.get("query") or (params.get("queryInput") or {}).get("query", "")
            names = re.findall(r"([A-Za-z][A-Za-z0-9_]*)\s*\(\s*first:1", q)
            block = {}
            errors = []
            for o in names:
                if o in COUNTS:
                    block[o] = {"totalCount": COUNTS[o]}
                elif o == "Attachment":
                    block[o] = None
                    errors.append({"message": "OPERATION_TOO_LARGE: exceeded "
                                   "100000 distinct ids while querying Attachment",
                                   "paths": ["uiatpi", "query", "Attachment"]})
                else:
                    block[o] = None
                    errors.append({"message":
                                   f"Validation error (FieldUndefined@[uiapi/query/{o}/edges])",
                                   "paths": []})
            if any(o == "Attachment" for o in names):
                block["Attachment"] = None
                errors.append({"message":
                               "Exception while fetching data (/uiapi/query/Attachment) : "
                               "OPERATION_TOO_LARGE: exceeded 100000 distinct ids",
                               "paths": ["uiapi", "query", "Attachment"]
                               if False else []})
            rv = {"data": {"uiapi": {"query": block}}, "errors": errors}
            return self._send(200, json.dumps(
                {"actions": [{"id": "1;a", "state": "SUCCESS",
                              "returnValue": rv}]}))

        return self._send(200, json.dumps(
            {"actions": [{"id": "1;a", "state": "SUCCESS",
                          "returnValue": {}}]}))


def make_server(port: int = 0) -> ThreadingHTTPServer:
    """Bind a mock server; port 0 picks a free port."""
    return ThreadingHTTPServer(("127.0.0.1", port), H)


if __name__ == "__main__":
    srv = make_server(PORT)
    print(f"mock on http://127.0.0.1:{srv.server_port}", flush=True)
    srv.serve_forever()
