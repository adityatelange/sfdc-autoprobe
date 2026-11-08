#!/usr/bin/env python3
"""Focused unit checks for classification and layer-support signals.

    uv run python tests/test_units.py
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from autoprobe.apex import enumerate_all, oracle_state, probe_reads  # noqa: E402
from autoprobe.classify import parse_aura  # noqa: E402
from autoprobe.cli import (non_negative_float, non_negative_int,  # noqa: E402
                           positive_int)
from autoprobe.client import (Fetcher, PrefixInfo, Run,  # noqa: E402
                              classify_method)
from autoprobe.http import Resp, Transport  # noqa: E402
from autoprobe.objects import _errors_for_object  # noqa: E402
from autoprobe.outputs import findings  # noqa: E402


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
    """VF and non-LWR probes must explain why nothing was enumerated."""
    vf = PrefixInfo(host="h", prefix="/vf", tech="vf")
    enumerate_all(None, "h", "/vf", vf)  # type: ignore[arg-type]
    assert "methods_unimplemented" in vf.access, vf.access
    assert vf.access["methods_unimplemented"].startswith("vf:"), vf.access

    aura = PrefixInfo(host="h", prefix="/a", tech="aura")
    probe_reads(None, "h", "/a", aura, {"getThing"})  # type: ignore[arg-type]
    assert "probe_skipped" in aura.access, aura.access
    assert "LWR-only" in aura.access["probe_skipped"], aura.access
    return 2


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
    return 3


def main() -> int:
    total = 0
    for fn in (test_classify_method, test_oracle_state,
               test_unsupported_layers, test_oracle_finding,
               test_cli_bounds, test_error_attribution,
               test_malformed_aura, test_proxy_wiring):
        n = fn()
        print(f"PASS {fn.__name__} ({n})")
        total += n
    print(f"{total} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
