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
    return cands[-1]


def run(seed: str, out: Path, *extra: str) -> int:
    argv = ["sfdc-autoprobe", "--seed", seed, "--authorized",
            "--max-prefixes", "2", "--max-objects", "8", "--budget", "60",
            "--rate", "100", "--no-files", "--out", str(out), *extra]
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
        rc = run(f"http://127.0.0.1:{port}/Alpha", out, "--discover",
                 "--defs", str(defs))
        out = run_dir(out)
        print("exit", rc, "out", out.name)

        matrix = {r["object"]: r for r in
                  csv.DictReader((out / "matrix.csv").open())}
        checks = {
            "prefix counted": len(matrix) >= 5,
            "custom rows": matrix["Cardamom_Document__c"]["verdict"] == "n"
            and matrix["Cardamom_Document__c"]["total_count"] == "100",
            "history rows": matrix["Cardamom_Document__History"]["verdict"] == "n",
            "zero rows": matrix["Cardamom_Application__c"]["verdict"] == "0",
            "too large": matrix["Attachment"]["verdict"] == "no_access",
        }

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

        findings = json.load((out / "findings.json").open())
        checks["findings"] = any(f["rule"] == "GUEST_ROWS" for f in findings)
        checks["no gaps"] = json.load((out / "summary.json").open())["gaps"] == []
        checks["discovery"] = any(
            p["key"].endswith("/Beta")
            for p in json.load((out / "summary.json").open())["prefixes"])

        for name, ok in checks.items():
            print(("PASS " if ok else "FAIL ") + name)
        return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
