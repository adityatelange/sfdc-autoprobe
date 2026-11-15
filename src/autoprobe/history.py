"""History sampling (typed OldvalString/NewvalString fields)."""
from __future__ import annotations

from .client import Fetcher, PrefixInfo


def history_samples(f: Fetcher, prefix: str, out: PrefixInfo,
                    max_objects: int = 3, rows: int = 3) -> None:
    """Read a few history rows using the typed value fields (OldvalString)."""
    hist = [o for o, v in out.objects.items()
            if o.endswith("__History") and v.verdict == "n"
            and (v.count or 0) > 0][:max_objects]
    for obj in hist:
        q = ("query q { uiapi { query { %s(first:%d) { edges { node { Id "
             "ParentId { value } Field { value } DataType { value } "
             "OldvalString { value } NewvalString { value } "
             "CreatedDate { value } } } } } } }" % (obj, rows))
        try:
            value = f.gql(prefix, q)
            data = (value or {}).get("data") or {}
            qblock = (data.get("uiapi") or {}).get("query") or {}
            node = qblock.get(obj) or {}
            recs = [e.get("node") for e in (node.get("edges") or [])]
            out.access.setdefault("history_samples", {})[obj] = recs
        except Exception as exc:  # noqa: BLE001
            out.errors.append(f"history/{obj}: {type(exc).__name__}")


