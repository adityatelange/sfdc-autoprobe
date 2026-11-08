"""Per-site capture registry: reuse _def ids and bundles without flags.

Layout (JSON):
  {
    "service.example.com/Portal": {
      "defs": ["sitelayout://siteforce-generatedpage-...c17"],
      "bundles": ["/abs/path/cmpdef.js"],
      "learned": "2026-11-08T..."
    }
  }
"""
from __future__ import annotations

import json
import time
from pathlib import Path

DEFAULT_STATE = Path.home() / ".local" / "state" / "sfdc-autoprobe" / "defs.json"


def load(path: Path | None) -> dict:
    if not path or not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:  # noqa: BLE001
        return {}


def save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def key(host: str, prefix: str) -> str:
    return f"{host}{prefix}"


def record(state: dict, host: str, prefix: str, *,
           defs: list[str] | None = None,
           bundles: list[str] | None = None) -> None:
    k = key(host, prefix)
    ent = state.setdefault(k, {"defs": [], "bundles": []})
    for d in defs or []:
        if d and d not in ent["defs"]:
            ent["defs"].append(d)
    for b in bundles or []:
        if b:
            b = str(Path(b).resolve())
            if b not in ent["bundles"]:
                ent["bundles"].append(b)
    ent["learned"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def lookup(state: dict, host: str, prefix: str) -> tuple[list[str], list[str]]:
    ent = state.get(key(host, prefix)) or {}
    return list(ent.get("defs") or []), list(ent.get("bundles") or [])
