"""Object map, count matrix, field layer, file layer (standalone)."""
from __future__ import annotations

import base64
import json
import re

from .core import Fetcher, PrefixInfo, Verdict, short
from .probe import CONFIG_DESC, parse_aura

STANDARD_OBJECTS = [
    "Note", "Attachment", "ContentNote", "ContentDocument", "ContentVersion",
    "Task", "Event", "Case", "Contact", "Account", "Lead", "Opportunity",
    "EmailMessage", "Document", "Individual", "AuthorizationFormConsent",
    "DigitalSignature", "VerificationHistory", "Invoice", "Payment", "Quote",
    "Contract", "Asset",
]
DATA_SUFFIXES = ("__c", "__History", "__Share", "__ChangeEvent", "__Feed")
BATCH = 10  # Salesforce data-fetcher limit

MAGIC = {
    b"\xff\xd8\xff": "jpeg", b"\x89PNG\r\n\x1a\n": "png",
    b"%PDF-": "pdf", b"PK\x03\x04": "zip/docx", b"GIF89a": "gif",
    b"BM": "bmp", b"RIFF": "webp/wav",
}


def site_map(f: Fetcher, prefix: str, out: PrefixInfo) -> list[str]:
    names: set[str] = set()
    sources: list[str] = []

    try:
        resp = f.config(prefix)
        val, _ = parse_aura(resp)
        for k in (val.get("apiNamesToKeyPrefixes") or {}):
            names.add(k)
        if names:
            sources.append("getConfigData")
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"map/getConfigData: {type(exc).__name__}")

    try:
        resp = f.aura(prefix, "aura://OneController/ACTION$getCurrentApp", {})
        body = getattr(resp, "body", "") or ""
        for m in re.finditer(r'"([A-Za-z][A-Za-z0-9_]*(?:__c|__mdt))"', body):
            names.add(m.group(1))
        if "returnValue" in body and "getCurrentApp" not in sources:
            sources.append("getCurrentApp")
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"map/getCurrentApp: {type(exc).__name__}")

    # EntityDefinition - catches objects a site map never advertises
    try:
        q = ("query q { uiapi { query { EntityDefinition(first:200) { "
             "edges { node { QualifiedApiName { value } } } totalCount } } } }")
        value = f.gql(prefix, q)
        data = (value or {}).get("data") or {}
        qblock = (data.get("uiapi") or {}).get("query") or {}
        block = qblock.get("EntityDefinition") or {}
        ents = [((e.get("node") or {}).get("QualifiedApiName") or {}).get("value")
                for e in (block.get("edges") or [])]
        added = 0
        for n in ents:
            if isinstance(n, str) and n.endswith(DATA_SUFFIXES) and n not in names:
                names.add(n)
                added += 1
        if added:
            sources.append(f"EntityDefinition+{added}")
        out.access["entitydefinition_total"] = block.get("totalCount")
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"map/EntityDefinition: {type(exc).__name__}")

    out.map_source = "+".join(sources) or "none"

    def rank(n: str) -> tuple:
        if n in ("ContentDocument", "ContentVersion", "Attachment",
                 "EmailMessage", "Document", "Note"):
            return (1, 0, n)
        if n.endswith("__History"):
            return (1, 1, n)
        if n.endswith("__c"):
            return (0, n)
        if n.endswith(("__Share", "__ChangeEvent", "__Feed")):
            return (2, n)
        return (3, n)

    ordered = [n for n in names
               if n.endswith(DATA_SUFFIXES) or n in STANDARD_OBJECTS]
    return sorted(ordered, key=rank)


def counts(f: Fetcher, prefix: str, objects: list[str], out: PrefixInfo,
           max_objects: int = 60) -> None:
    priority = [o for o in ("ContentDocument", "ContentVersion", "Attachment")
                if o in objects]
    rest = [o for o in objects if o not in priority]
    todo = (priority + rest)[:max_objects]
    whole_fail = False

    for chunk in [todo[i:i + BATCH] for i in range(0, len(todo), BATCH)]:
        q = ("query q { uiapi { query { "
             + " ".join(f"{o}(first:1) {{ totalCount }}" for o in chunk)
             + " } } }")
        value = f.gql(prefix, q)
        block = (((value or {}).get("data") or {}).get("uiapi") or {}).get("query") or {}
        errs = (value or {}).get("errors") or []
        if not block and not errs:
            for o in chunk:
                out.objects[o] = Verdict(o, "error", note="no response")
            continue
        for o in chunk:
            node = block.get(o)
            if isinstance(node, dict) and isinstance(node.get("totalCount"), int):
                c = node["totalCount"]
                out.objects[o] = Verdict(o, "n" if c > 0 else "0", count=c)
                continue
            obj_errs = [e for e in errs
                        if o in str(e.get("message", ""))]
            msg = " ".join(str(e.get("message", "")) for e in obj_errs)
            if obj_errs and "FieldUndefined" in msg:
                out.objects[o] = Verdict(o, "not_in_schema", note="FieldUndefined")
            elif obj_errs and "OPERATION_TOO_LARGE" in msg:
                out.objects[o] = Verdict(o, "no_access", note="OPERATION_TOO_LARGE")
            elif not obj_errs and errs:
                out.objects[o] = Verdict(o, "error", note="batch failed")
                whole_fail = True
            else:
                out.objects[o] = Verdict(o, "no_access", note=short(msg, 90))

    if whole_fail:
        for o, v in list(out.objects.items()):
            if v.verdict != "error":
                continue
            q = f"query q {{ uiapi {{ query {{ {o}(first:1) {{ totalCount }} }} }} }}"
            value = f.gql(prefix, q)
            node = ((((value or {}).get("data") or {}).get("uiapi") or {})
                    .get("query") or {}).get(o) or {}
            c = node.get("totalCount")
            if isinstance(c, int):
                out.objects[o] = Verdict(o, "n" if c > 0 else "0", count=c)
            else:
                out.objects[o] = Verdict(o, "no_access", note="no count")


def fields(f: Fetcher, prefix: str, out: PrefixInfo,
           max_describe: int = 5) -> None:
    pii = re.compile(r"(?i)(applicant|contact|customer|account|address|bank|"
                     r"document|kyc|pan|aadhaar|email|mobile|phone|dob|salary|"
                     r"income|loan|payment|invoice|nominee|consent)")
    targets = [o for o, v in out.objects.items()
               if (v.count or 0) > 0 or pii.search(o)]
    for o in targets[:max_describe]:
        try:
            resp = f.aura(prefix,
                          "aura://RecordUiController/ACTION$getObjectInfo",
                          {"objectApiName": o})
            body = getattr(resp, "body", "") or ""
            names = re.findall(r'"apiName"\s*:\s*"([A-Za-z0-9_]+)"', body)
            if names:
                out.access.setdefault("fields", {})[o] = sorted(set(names))[:200]
        except Exception as exc:  # noqa: BLE001
            out.errors.append(f"describe/{o}: {type(exc).__name__}")


def files(f: Fetcher, prefix: str, out: PrefixInfo,
          max_store: int = 1_000_000, sample: int = 5,
          force: bool = False, body: bool = True) -> None:
    """Count both file objects, inventory `sample` versions, read one body."""
    info: dict = {}
    for o in ("ContentDocument", "ContentVersion"):
        v = out.objects.get(o)
        info[o] = (v.count if v and v.count is not None
                   else (v.verdict if v else "unqueried"))
    out.files = info

    cv = info.get("ContentVersion")
    if not isinstance(cv, int) or cv <= 0:
        if not force:
            return
        out.files["forced"] = True

    # 1. metadata inventory (no bodies)
    q = ("query q { uiapi { query { ContentVersion(first:%d) { edges { node { "
         "Id PathOnClient { value } FileExtension { value } "
         "ContentSize { value } } } } } } }" % max(1, sample))
    value = f.gql(prefix, q)
    node = ((((value or {}).get("data") or {}).get("uiapi") or {})
            .get("query") or {}).get("ContentVersion", {})
    inv = [e.get("node") or {} for e in (node.get("edges") or [])]
    out.files["inventory"] = [
        {"id": n.get("Id"),
         "name": ((n.get("PathOnClient") or {}).get("value")),
         "ext": ((n.get("FileExtension") or {}).get("value")),
         "bytes": ((n.get("ContentSize") or {}).get("value"))}
        for n in inv]

    if not body:
        out.files["body_skipped"] = True
        return

    # 2. smallest entry that fits the store cap
    pick = None
    for n in inv:
        size = (n.get("ContentSize") or {}).get("value") or 0
        if size and size <= max_store:
            if pick is None or size < ((pick.get("ContentSize") or {}).get("value") or 0):
                pick = n
    if not pick:
        return

    q2 = ('query q { uiapi { query { ContentVersion(first:1, where: { Id: { eq: "'
          + str(pick.get("Id")) + '" } }) { edges { node { Id VersionData '
          '{ value } } } } } } }')
    value = f.gql(prefix, q2)
    node = ((((value or {}).get("data") or {}).get("uiapi") or {})
            .get("query") or {}).get("ContentVersion", {})
    edge = (node.get("edges") or [{}])[0].get("node", {})
    b64 = ((edge.get("VersionData") or {}).get("value")) or ""
    raw = base64.b64decode(b64) if b64 else b""
    kind = next((v for k, v in MAGIC.items() if raw.startswith(k)), "unknown")
    if kind == "unknown" and raw and raw[:64].decode("latin-1").isprintable() \
            and b"," in raw[:256]:
        kind = "csv/text"
    name = ((pick.get("PathOnClient") or {}).get("value"))
    out.files.update({
        "sampled_id": pick.get("Id"),
        "sampled_name": name,
        "sampled_bytes": len(raw),
        "kind": kind,
        "stored": len(raw) <= max_store,
        "magic_hex": raw[:8].hex(),
    })
    if raw and len(raw) <= max_store and name:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        f.t.save_bytes(f"file-{pick.get('Id')}-{safe}", raw)


def history_samples(f: Fetcher, prefix: str, out: PrefixInfo,
                    max_objects: int = 3, rows: int = 3) -> None:
    """Read a few history rows using the typed value fields (OldvalString)."""
    hist = [o for o, v in out.objects.items()
            if o.endswith("__History") and (v.count or 0) > 0][:max_objects]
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


def access_paths(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Guest identity, list views, self-registration."""
    try:
        resp = f.aura(prefix,
                      "aura://CollectionUiController/ACTION$getProfileMenuResponse",
                      {})
        body = getattr(resp, "body", "") or ""
        ids = re.findall(r'"(005[A-Za-z0-9]{12})"', body)
        out.access["guest_user"] = ids[:1] or ("ok" if "returnValue" in body else "none")
    except Exception as exc:  # noqa: BLE001
        out.access["guest_user"] = type(exc).__name__

    objs = [o for o, v in out.objects.items() if (v.count or 0) > 0][:3]
    for obj in objs:
        try:
            resp = f.aura(prefix,
                          "aura://ListUiController/ACTION$getListsByObjectName",
                          {"objectApiName": obj})
            body = getattr(resp, "body", "") or ""
            names = re.findall(r'"name"\s*:\s*"([^"]{2,60})"', body)
            ids = re.findall(r'"id"\s*:\s*"(00B[A-Za-z0-9]{12})"', body)
            out.access.setdefault("list_views", {})[obj] = {
                "names": names[:5], "ids": ids[:5]}
        except Exception as exc:  # noqa: BLE001
            out.access.setdefault("list_views", {})[obj] = type(exc).__name__
