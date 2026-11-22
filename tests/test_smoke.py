#!/usr/bin/env python3
"""End-to-end smoke test against a local mock. No external traffic.

    uv run python tests/test_smoke.py
"""
from __future__ import annotations

import csv
import json
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mock_server import make_server  # noqa: E402

from autoprobe import cli  # noqa: E402


def run_dir(base: Path) -> Path:
    cands = sorted(base.parent.glob(base.name + "_*"))
    return cands[-1] if cands else base


def run(seed: str, out: Path, *extra: str, no_files: bool = True) -> int:
    argv = ["sfdc-autoprobe", "--seed", seed, "--authorized",
            "--max-prefixes", "2", "--max-objects", "8", "--budget", "60",
            "--rate", "100", *(["--no-files"] if no_files else []),
            "--out", str(out), *extra]
    old = sys.argv
    sys.argv = argv
    try:
        return cli.main()
    finally:
        sys.argv = old


def main() -> int:
    srv = make_server(0)
    port = srv.server_port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"mock on 127.0.0.1:{port}")

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "run"
        defs = Path(td) / "defs.txt"
        defs.write_text("sitelayout://siteforce-generatedpage-mock.c1\n")
        types_file = Path(td) / "types.txt"
        types_file.write_text("# extra types\nExtra_Type__c\n", encoding="utf-8")
        rc = run(f"http://127.0.0.1:{port}/Alpha", out, "--discover",
                 "--defs", str(defs), "--types", str(types_file),
                 "--max-objects", "30", "--budget", "260",
                 "--doc-titles", "5",
                 "--sid", "SID123", "--token", "TOK123")
        out = run_dir(out)
        print("exit", rc, "out", out.name)

        matrix = {r["object"]: r for r in
                  csv.DictReader((out / "matrix.csv").open())}
        checks = {
            "prefix counted": len(matrix) >= 5,
            "custom rows": matrix["Cardamom_Document__c"]["verdict"] == "n"
            and matrix["Cardamom_Document__c"]["total_count"] == "100",
            "history rows": matrix["Cardamom_Document__History"]["verdict"]
            == "n",
            "zero rows": matrix["Cardamom_Application__c"]["verdict"] == "0",
            "cost guardrail":
            matrix["Attachment"]["verdict"] == "cost_guardrail",
            "count only": (
                matrix["CountableOnly__c"]["verdict"]
                == "countable_not_readable"
                and matrix["CountableOnly__c"]["total_count"] == "9"),
            "context required":
            matrix["CtxOnly__c"]["verdict"] == "context_required",
            "supportedEntities merged": ("Order" in matrix
                                         and "Product2" in matrix),
            "REST types merged": "Account" in matrix and "Case" in matrix,
            "EntityDefinition standards": ("User" in matrix
                                           and "Contract" in matrix),
            "types file merged": "Extra_Type__c" in matrix,
        }
        run_json = json.load((out / "run.json").open())
        checks["doc titles"] = any(
            len(px.get("files", {}).get("doc_titles") or []) > 0
            for px in run_json["prefixes"])
        checks["model layer"] = any(
            (((px.get("access") or {}).get("model") or {})
             .get("Network") or {}).get("rows")
            for px in run_json["prefixes"])

        methods = list(csv.DictReader((out / "methods.csv").open()))
        names = {(m["class"], m["method"]) for m in methods}
        checks["cmpdef methods"] = (
            ("MockWriteController", "saveThing") in names
            and ("MockReadController", "getThing") in names)
        checks["cmpdef classification"] = any(
            m["method"] == "saveThing" and m["classification"] == "write"
            for m in methods)

        # registry round-trip: learn once, then run with no capture flags
        bundle = Path(td) / "bundle.js"
        bundle.write_text("apex://MockRegController/ACTION$getReg;"
                          "@salesforce/apex/MockReg2.getTwo", encoding="utf-8")
        state = Path(td) / "state.json"
        out2 = Path(td) / "run-reg-learn"
        run(f"http://127.0.0.1:{port}/Alpha", out2,
            "--learn", f"127.0.0.1:{port}:/Alpha:{bundle}",
            "--state", str(state))
        out3 = Path(td) / "run-reg-reuse"
        run(f"http://127.0.0.1:{port}/Alpha", out3, "--state", str(state))
        out3 = run_dir(out3)
        reg_methods = list(csv.DictReader((out3 / "methods.csv").open()))
        checks["registry reuse"] = any(
            m["class"] == "MockRegController" and m["method"] == "getReg"
            for m in reg_methods)
        checks["registry classification"] = any(
            m["class"] == "MockReg2" and m["classification"] == "read"
            for m in reg_methods)

        # LWR + --probe-read: only allow-listed reads reach the bridge
        srv.probes = []
        allow = Path(td) / "allow.txt"
        allow.write_text("ProbeReadController.getThing\n"
                         "ProbeWriteController.saveThing\n", encoding="utf-8")
        out4 = Path(td) / "run-probe"
        rc4 = run(f"http://127.0.0.1:{port}/Lwr", out4, "--no-oracle",
                  "--probe-read", "--allow-list", str(allow))
        out4 = run_dir(out4)
        probes = list(getattr(srv, "probes", []))
        checks["probe read invoked"] = any(
            x["class"] == "ProbeReadController" and x["method"] == "getThing"
            for x in probes)
        checks["probe write blocked"] = not any(
            x["method"] == "saveThing" for x in probes)
        run4 = json.load((out4 / "run.json").open())
        checks["probe recorded"] = any(
            (p.get("access") or {}).get("read_probes", {}).get(
                "ProbeReadController.getThing")
            for p in run4["prefixes"])
        checks["lwr classified"] = rc4 == 0 and any(
            p["tech"] == "lwr" for p in run4["prefixes"])

        # Aura parity: same gate, ApexActionController transport
        srv.probes = []
        allow_aura = Path(td) / "allow-aura.txt"
        allow_aura.write_text("MockReadController.getThing\n"
                              "MockWriteController.saveThing\n"
                              "MockPkgController.getPkgThing\n",
                              encoding="utf-8")
        out7 = Path(td) / "run-probe-aura"
        rc7 = run(f"http://127.0.0.1:{port}/Alpha", out7,
                  "--defs", str(defs), "--no-oracle",
                  "--probe-read", "--allow-list", str(allow_aura),
                  "--budget", "120")
        out7 = run_dir(out7)
        aura_probes = [p for p in srv.probes if p.get("transport") == "aura"]
        checks["aura probe invoked"] = any(
            p["class"] == "MockReadController" and p["method"] == "getThing"
            for p in aura_probes)
        checks["aura probe write blocked"] = not any(
            p["method"] == "saveThing" for p in aura_probes)
        checks["aura namespace split"] = any(
            p["namespace"] == "pkg" and p["class"] == "MockPkgController"
            and p["method"] == "getPkgThing" for p in aura_probes)
        run7 = json.load((out7 / "run.json").open())
        checks["aura probe recorded"] = any(
            (p.get("access") or {}).get("read_probes", {}).get(
                "MockReadController.getThing", {}).get("tech") == "aura"
            and (p.get("access") or {}).get("read_probes", {}).get(
                "MockReadController.getThing", {}).get("outcome") == "invoked"
            for p in run7["prefixes"])

        # budget exhaustion keeps the partial prefix and records why
        out5 = Path(td) / "run-budget"
        rc5 = run(f"http://127.0.0.1:{port}/Alpha", out5, "--budget", "2")
        out5 = run_dir(out5)
        run5 = json.load((out5 / "run.json").open())
        checks["budget partial"] = (
            rc5 == 3 and len(run5["prefixes"]) == 1
            and any("budget exhausted" in n for n in run5["notes"]))

        # a non-JSON Aura reply must not crash classification
        out6 = Path(td) / "run-junk"
        rc6 = run(f"http://127.0.0.1:{port}/Junk", out6)
        out6 = run_dir(out6)
        run6 = json.load((out6 / "run.json").open())
        checks["malformed aura"] = (
            rc6 == 0 and run6["prefixes"][0]["tech"] == "non_sf")

        # file bodies: GraphQL VersionData is empty, servlet fallback works
        out10 = Path(td) / "run-files"
        rc10 = run(f"http://127.0.0.1:{port}/Alpha", out10,
                   "--no-oracle", "--budget", "120", no_files=False)
        out10 = run_dir(out10)
        run10 = json.load((out10 / "run.json").open())
        files10 = (run10["prefixes"][0].get("files") or {})
        checks["servlet file fallback"] = (
            rc10 == 0 and bool(files10.get("bodies_saved"))
            and files10["bodies_saved"][0].get("source") == "servlet")
        checks["legacy document body"] = bool(
            files10.get("document_bodies"))

        # the only write: explicit, scoped, single User field
        srv.writes = []
        srv.debug_mode_value = False
        scope = "127.0.0.1"
        out8 = Path(td) / "run-debug-write"
        rc8 = run(f"http://127.0.0.1:{port}/Alpha", out8,
                  "--set-debug-mode", "on", "--scope", scope,
                  "--no-oracle", "--budget", "120")
        out8 = run_dir(out8)
        writes = list(getattr(srv, "writes", []))
        checks["debug write payload"] = any(
            w["params"].get("apiName") == "User"
            and w["params"].get("recordId") == "005000000000001"
            and w["params"].get("recordInput", {}).get("fields", {}).get(
                "UserPreferencesUserDebugModePref") is True
            for w in writes)
        run8 = json.load((out8 / "run.json").open())
        checks["debug write recorded"] = any(
            p["access"].get("debug_mode") == "enabled"
            and (p["access"].get("debug_mode_write") or {}
                 ).get("result") == "enabled"
            for p in run8["prefixes"])
        checks["debug write finding"] = any(
            f["rule"] == "DEBUG_MODE_ENABLED" for f in run8["findings"])

        # no --scope -> refuse before any traffic
        rc9 = run(f"http://127.0.0.1:{port}/Alpha",
                  Path(td) / "run-debug-refuse", "--set-debug-mode", "on")
        checks["debug write needs scope"] = rc9 == 2

        findings = json.load((out / "findings.json").open())
        checks["findings"] = any(f["rule"] == "GUEST_ROWS" for f in findings)
        checks["debug mode finding"] = any(
            f["rule"] == "DEBUG_MODE_ENABLED" for f in findings)

        # HTML report: self-contained, parses, carries findings + a verdict
        report = (out / "report.html").read_text(encoding="utf-8")
        from html.parser import HTMLParser
        HTMLParser().feed(report)              # raises on malformed markup
        checks["report written"] = report.startswith("<!doctype html>")
        checks["report findings"] = ("GUEST_ROWS" in report
                                     and "badge b-Critical" in report)
        # no external resources: inline <style>, no remote link/script
        checks["report self-contained"] = (
            "<style>" in report
            and "<script" not in report
            and 'rel="stylesheet"' not in report)
        run_main = json.load((out / "run.json").open())
        checks["data api"] = any(
            (p.get("access") or {}).get("data_api_objects") == 3
            for p in run_main["prefixes"])
        checks["data api finding"] = any(
            f["rule"] == "DATA_API_OPEN" for f in findings)
        checks["aura token sent"] = "TOK123" in srv.aura_tokens
        # aura.pageURI is always sent, as a real site-root path
        checks["aura pageURI sent"] = (
            bool(srv.page_uris)
            and all(u for u in srv.page_uris)
            and any(u.endswith("/s/") for u in srv.page_uris))
        checks["sid cookie sent"] = any(
            "sid=SID123" in c for c in srv.cookies)
        checks["apexrest probed"] = any(
            str((p.get("access") or {}).get("path/services/apexrest/", ""))
            .startswith("status=200") for p in run_main["prefixes"])
        checks["classic controllers"] = any(
            bool((p.get("access") or {}).get("classic_controllers"))
            for p in run_main["prefixes"])
        checks["document path"] = any(
            (p.get("access") or {}).get("document_download_path")
            for p in run_main["prefixes"])
        checks["self-reg detected"] = any(
            ((p.get("access") or {}).get("self_registration") or {})
            .get("enabled") is True for p in run_main["prefixes"])

        home_urls = {}
        for p in run_main["prefixes"]:
            home_urls.update((p.get("access") or {}).get(
                "object_home_urls") or {})
        checks["home urls mapped"] = (
            home_urls.get("Account", "").endswith("/Default")
            and "Cardamom_Customer__c" in home_urls)
        report_main = (out / "report.html").read_text(encoding="utf-8")
        checks["home urls in report"] = "object home URLs" in report_main
        checks["self-reg finding"] = any(
            f["rule"] == "SELF_REGISTRATION_ENABLED" for f in findings)

        # list-view discovery: validated two-stage flow finds an accessible view
        lv = {}
        for p in run_main["prefixes"]:
            lv.update((p.get("access") or {}).get("list_views") or {})
        accessible_view = any(
            v.get("records") is True
            for entry in lv.values()
            for v in (entry.get("views") or []) if isinstance(entry, dict))
        checks["list-view validated"] = accessible_view
        checks["list-view finding"] = any(
            f["rule"] == "LIST_VIEW_RECORDS" for f in findings)
        checks["no gaps"] = json.load((out / "summary.json").open())["gaps"] == []
        checks["discovery"] = any(
            p["key"].endswith("/Beta")
            for p in json.load((out / "summary.json").open())["prefixes"])

        # canonical record: schema_version + folded invocation/time metadata
        checks["schema version"] = run_main.get("schema_version") == 1
        checks["command in run.json"] = bool(run_main.get("command"))
        summ = json.load((out / "summary.json").open())
        checks["summary command matches"] = (
            summ.get("command") == run_main.get("command"))

        # graph.* is opt-in: the default run must not write it
        checks["no graph by default"] = (
            not (out / "graph.json").exists()
            and not (out / "graph.dot").exists())

        # report completeness: the new evidence sections render when present.
        # (access paths + fields are collected even with --no-files/budget caps)
        checks["report access paths"] = "access paths" in report_main
        checks["report fields section"] = (
            "fields exposed" in report_main
            or "no objects mapped" in report_main)
        # report stays script-free with the new <details> collapses
        checks["report still no script"] = "<script" not in report_main

        # second run: --graph writes graph.*; --compare writes diff.csv but NOT
        # the dropped diff-summary.json (its tally lives in summary.json["diff"])
        out2 = Path(td) / "run2"
        run(f"http://127.0.0.1:{port}/Alpha", out2, "--graph",
            "--compare", str(run_dir(out) / "matrix.csv"),
            "--max-objects", "30", "--budget", "260")
        out2 = run_dir(out2)
        checks["--graph writes graph.json"] = (out2 / "graph.json").exists()
        checks["--graph writes graph.dot"] = (out2 / "graph.dot").exists()
        checks["diff.csv written"] = (out2 / "diff.csv").exists()
        checks["no diff-summary.json"] = not (
            out2 / "diff-summary.json").exists()
        summ2 = json.load((out2 / "summary.json").open())
        checks["diff tally in summary"] = isinstance(summ2.get("diff"), dict)

        for name, ok in checks.items():
            print(("PASS " if ok else "FAIL ") + name)
        return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
