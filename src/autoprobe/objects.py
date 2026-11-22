"""Object map, count matrix, field layer, file layer (standalone)."""
from __future__ import annotations

import base64
import json
import re
import time

from .client import (BudgetExceeded, Fetcher, HostNotAllowed, PrefixInfo,
                     Verdict, short)
from .classify import parse_aura

STANDARD_OBJECTS = [
    "Note", "Attachment", "ContentNote", "ContentDocument", "ContentVersion",
    "Task", "Event", "Case", "Contact", "Account", "Lead", "Opportunity",
    "EmailMessage", "Document", "Individual", "AuthorizationFormConsent",
    "DigitalSignature", "VerificationHistory", "Invoice", "Payment", "Quote",
    "Contract", "Asset",
]
DATA_SUFFIXES = ("__c", "__History", "__Share", "__ChangeEvent", "__Feed")
BATCH = 10  # Salesforce data-fetcher limit

# Verdict model: one class per observed failure shape, so nothing gets
# conflated under a single `no_access`:
#   not_in_schema             FieldUndefined: object absent from RecordQuery
#   cost_guardrail            OPERATION_TOO_LARGE / exceeded-100000 cost limit
#   context_required          SObjectException "couldn't find the record"
#   countable_not_readable    totalCount > 0 while the same read returns no edges
#   transport_dropped         empty/unparseable response (Aura action dropped)
#   no_access                 a true refusal none of the above names explains
V_N = "n"
V_ZERO = "0"
V_NOT_IN_SCHEMA = "not_in_schema"
V_NO_ACCESS = "no_access"
V_ERROR = "error"
V_COST_GUARDRAIL = "cost_guardrail"
V_CONTEXT_REQUIRED = "context_required"
V_TRANSPORT_DROPPED = "transport_dropped"
V_COUNT_ONLY = "countable_not_readable"
TRANSIENT_VERDICTS = frozenset({V_ERROR, V_TRANSPORT_DROPPED})


def _count_query(obj: str) -> str:
    """Count and, in the same read, prove rows are actually readable."""
    return ("query q { uiapi { query { %s(first:1) { totalCount "
            "edges { node { Id } } } } } }" % obj)


def classify_cell(obj: str, node, err_msgs: list) -> Verdict:
    """Turn one object's count response into a typed verdict.

    The server's own words decide first; shape reasoning comes after, because a
    count alone never proves readability. Without an `edges` key in the node
    (older server shapes) the count-based verdict is kept as before.
    """
    msg = " ".join(str(x) for x in err_msgs).strip()
    if msg:
        if "FieldUndefined" in msg:
            return Verdict(obj, V_NOT_IN_SCHEMA, note="FieldUndefined")
        if ("OPERATION_TOO_LARGE" in msg
                or "exceeded 100000" in msg.replace(",", "")):
            return Verdict(obj, V_COST_GUARDRAIL, note=short(msg, 90))
        if "couldn't find the record" in msg:
            return Verdict(obj, V_CONTEXT_REQUIRED,
                           note="record not addressable without a parent")
    if isinstance(node, dict):
        tc = node.get("totalCount")
        raw = node.get("edges")
        readable = len(raw) if isinstance(raw, list) else None
        if isinstance(tc, int):
            if readable == 0:
                if tc > 0:
                    return Verdict(obj, V_COUNT_ONLY, count=tc, edges=0,
                                   note="totalCount present, rows refused")
                return Verdict(obj, V_ZERO, count=tc, edges=0)
            if readable is None:
                return Verdict(obj, V_N if tc > 0 else V_ZERO, count=tc)
            return Verdict(obj, V_N, count=tc, edges=readable)
        if readable:
            return Verdict(obj, V_N, edges=readable)
        if readable == 0:
            return Verdict(obj, V_ZERO, edges=0)
    if msg:
        return Verdict(obj, V_NO_ACCESS, note=short(msg, 90))
    return Verdict(obj, V_ERROR, note="no count in response")


_DENIED_HINTS = (b"error", b"denied", b"forbidden")


def _is_denial_marker(raw: bytes) -> bool:
    """A `VersionData` body that is an access refusal, not a file.

    Site behavior observed live: a denied body decodes to a short printable
    ASCII marker rather than failing, e.g. `There was an error.` (28 base64
    chars / 19 bytes). Anything short, printable and mentioning a refusal is
    recorded as `denied_body`, never saved as a file.
    """
    if not raw or len(raw) > 128:
        return False
    text = raw.strip().lower()
    if not text:
        return False
    if not all(32 <= b < 127 for b in text):
        return False
    return any(h in text for h in _DENIED_HINTS)


def model_layer(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Six cheap reads that expose site and workflow configuration.

    `Network` (site record), `ProcessDefinition` (approval/flow catalogue),
    `RecordType` developer names, `BusinessHours`, `AppMenuItem`, `Profile`
    and the guest `User`. Metadata only: names and ids, no records.
    """
    reads = (
        ("Network",
         "Network(first:3) { edges { node { Id Name { value } "
         "UrlPathPrefix { value } } } }"),
        ("ProcessDefinition",
         "ProcessDefinition(first:50) { edges { node { DeveloperName "
         "{ value } Type { value } } } }"),
        ("RecordType",
         "RecordType(first:50) { edges { node { DeveloperName { value } "
         "SobjectType { value } } } }"),
        ("BusinessHours",
         "BusinessHours(first:5) { edges { node { Name { value } } } }"),
        ("AppMenuItem",
         "AppMenuItem(first:10) { edges { node { Id Name { value } } } }"),
        ("Profile",
         "Profile(first:3) { edges { node { Id Name { value } } } }"),
        ("User",
         "User(first:1) { edges { node { Id Name { value } } } }"),
    )
    model: dict = {}
    for obj, sel in reads:
        q = "query q { uiapi { query { %s } } }" % sel
        value = f.gql(prefix, q)
        block = ((((value or {}).get("data") or {}).get("uiapi") or {})
                 .get("query") or {}).get(obj) or {}
        errs = (value or {}).get("errors") or []
        msg = " ".join(str(e.get("message", ""))
                       for e in _errors_for_object(errs, obj))
        rows = [e.get("node") for e in (block.get("edges") or [])
                if isinstance(e, dict) and e.get("node")]
        if rows:
            model[obj] = {"rows": rows}
        elif msg:
            model[obj] = {"verdict":
                          "absent" if "FieldUndefined" in msg
                          else short(msg, 80)}
        else:
            model[obj] = {"rows": []}
    out.access["model"] = model


def doc_titles(f: Fetcher, prefix: str, out: PrefixInfo, n: int = 0) -> None:
    """Enumerate `ContentDocument` titles up to n (metadata only, one read)."""
    if n <= 0:
        return
    n = min(n, 500)
    q = ("query q { uiapi { query { ContentDocument(first:%d) { edges "
         "{ node { Id Title { value } } } } } } }" % n)
    value = f.gql(prefix, q)
    node = ((((value or {}).get("data") or {}).get("uiapi") or {})
            .get("query") or {}).get("ContentDocument") or {}
    titles = [{"id": e.get("Id"),
               "title": (e.get("Title") or {}).get("value")}
              for e in [x.get("node") or {} for x in
                        (node.get("edges") or [])]]
    titles = [t for t in titles if t.get("title")]
    if titles:
        out.files["doc_titles"] = titles
        f.t.save("doc-titles.txt",
                 "\n".join(t["title"] for t in titles) + "\n")


def _single_count(f: Fetcher, prefix: str, obj: str) -> Verdict:
    """Count one object alone; also the retry path for transient verdicts."""
    value = f.gql(prefix, _count_query(obj))
    block = ((((value or {}).get("data") or {}).get("uiapi") or {})
             .get("query") or {})
    errs = (value or {}).get("errors") or []
    obj_errs = _errors_for_object(errs, obj)
    msgs = [str(e.get("message", "")) for e in obj_errs]
    return classify_cell(obj, block.get(obj), msgs)


# Classic (pre-GraphQL) count path. Salesforce exposes the same guest-reachable
# counts through the Aura list data provider that backs record lists; aura-
# inspector uses it as its primary count path. We use it only as a fallback for
# GraphQL-disabled prefixes, mapping its result back onto the same typed Verdict
# model so provenance (via getItems) is the only thing that changes.
_GETITEMS_DESC = (
    "serviceComponent://ui.force.components.controllers.lists."
    "selectableListDataProvider.SelectableListDataProviderController/"
    "ACTION$getItems")

# Page size for record reads (GraphQL first:/getItems pageSize) when dumping
# without a per-object row cap. Both APIs accept 200; servers may clamp lower,
# in which case paging just takes more requests.
_PAGE = 200


def _getitems_params(obj: str) -> dict:
    return {"entityNameOrId": obj, "layoutType": "COMPACT", "pageSize": 1,
            "currentPage": 1, "useTimeout": False, "getCount": True,
            "enableRowActions": False}


def _count_via_getitems(f: Fetcher, prefix: str, obj: str) -> Verdict:
    """Count one object via the classic getItems provider, typed like GraphQL.

    `getCount:true` returns `totalCount`; the single requested page proves
    readability the way `edges` does in the GraphQL path. A SUCCESS with a
    count but no rows is `countable_not_readable`; an action error is routed
    through `classify_cell` so FieldUndefined / OPERATION_TOO_LARGE / the
    SObjectException context shape keep their own verdicts. The note records
    the provenance so the matrix shows the count did not come from GraphQL.
    """
    try:
        resp = f.aura(prefix, _GETITEMS_DESC, _getitems_params(obj))
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        return Verdict(obj, V_TRANSPORT_DROPPED,
                       note=f"getItems {type(exc).__name__}")
    body = getattr(resp, "body", "") or ""
    try:
        act = (json.loads(body).get("actions") or [{}])[0]
    except Exception:  # noqa: BLE001
        return Verdict(obj, V_TRANSPORT_DROPPED, note="getItems unparsed")
    if not isinstance(act, dict):
        return Verdict(obj, V_TRANSPORT_DROPPED, note="getItems unparsed")
    if act.get("state") == "ERROR":
        errs = act.get("error") or []
        msg = ""
        if isinstance(errs, list) and errs and isinstance(errs[0], dict):
            msg = str(errs[0].get("message", ""))
        elif isinstance(act.get("message"), str):
            msg = act["message"]
        v = classify_cell(obj, None, [msg] if msg else [])
        v.note = (v.note + " " if v.note else "") + "via getItems"
        return v
    rv = act.get("returnValue")
    if not isinstance(rv, dict):
        return Verdict(obj, V_TRANSPORT_DROPPED, note="getItems no returnValue")
    tc = rv.get("totalCount")
    rows = None
    for key in ("records", "result", "items", "lists"):
        if isinstance(rv.get(key), list):
            rows = rv[key]
            break
    node: dict = {}
    if isinstance(tc, int):
        node["totalCount"] = tc
    if rows is not None:
        # Mirror the GraphQL `edges` shape so classify_cell derives the same
        # countable-vs-readable distinction from the returned page.
        node["edges"] = [{"node": r} for r in rows]
    v = classify_cell(obj, node if node else None, [])
    v.note = (v.note + " " if v.note else "") + "via getItems"
    return v

MAGIC = {
    b"\xff\xd8\xff": "jpeg", b"\x89PNG\r\n\x1a\n": "png",
    b"%PDF-": "pdf", b"PK\x03\x04": "zip/docx", b"GIF89a": "gif",
    b"BM": "bmp", b"RIFF": "webp/wav",
}

# Object names that hint at customer data. Drives which counted objects get a
# field describe and which are rated Critical in findings (custom objects with
# rows whose names suggest PII), instead of hardcoding real org object names.
PII_NAME_RE = re.compile(r"(?i)(applicant|contact|customer|account|address|bank|"
                         "document|kyc|pan|aadhaar|email|mobile|phone|dob|"
                         "salary|income|loan|payment|invoice|nominee|consent)")


def _entity_names(value: dict) -> set[str]:
    """Object names advertised by a getConfigData/getCurrentApp response.

    Salesforce uses two shapes: an `apiNamesToKeyPrefixes` map, and/or
    `rootLayoutConfig.attributes.values.appMetadata.supportedEntities`.
    """
    out: set[str] = set()
    if not isinstance(value, dict):
        return out
    for key in ("apiNamesToKeyPrefixes", "supportedEntityNamesToKeyPrefixes"):
        block = value.get(key)
        if isinstance(block, dict):
            out.update(k for k in block if isinstance(k, str) and k)
    for key in ("supportedEntities",):
        block = value.get(key)
        if isinstance(block, list):
            out.update(x for x in block if isinstance(x, str) and x)
    root = value.get("rootLayoutConfig")
    if isinstance(root, dict):
        attrs = root.get("attributes")
        values = attrs.get("values") if isinstance(attrs, dict) else None
        app = values.get("appMetadata") if isinstance(values, dict) else None
        ents = app.get("supportedEntities") if isinstance(app, dict) else None
        if isinstance(ents, list):
            out.update(x for x in ents if isinstance(x, str) and x)
    return out


def _entity_definitions(f: Fetcher, prefix: str, out: PrefixInfo,
                        page_size: int = 200, max_pages: int = 5) -> set[str]:
    """All EntityDefinition names, paginated (best-effort)."""
    names: set[str] = set()
    cursor = ""
    total = None
    for page in range(max_pages):
        after = f', after: "{cursor}"' if cursor else ""
        q = ("query q { uiapi { query { EntityDefinition(first:%d%s) { "
             "edges { node { QualifiedApiName { value } } } totalCount "
             "pageInfo { endCursor hasNextPage } } } } }"
             % (page_size, after))
        value = f.gql(prefix, q)
        block = ((((value or {}).get("data") or {}).get("uiapi") or {})
                 .get("query") or {}).get("EntityDefinition") or {}
        if not block and page == 0:
            # Some UI API versions reject pageInfo; retry the flat query.
            q = ("query q { uiapi { query { EntityDefinition(first:%d) { "
                 "edges { node { QualifiedApiName { value } } } totalCount "
                 "} } } }" % page_size)
            value = f.gql(prefix, q)
            block = ((((value or {}).get("data") or {}).get("uiapi") or {})
                     .get("query") or {}).get("EntityDefinition") or {}
        if not block:
            break
        for e in (block.get("edges") or []):
            n = ((e.get("node") or {}).get("QualifiedApiName") or {}).get("value")
            if isinstance(n, str) and n:
                names.add(n)
        total = block.get("totalCount", total)
        info = block.get("pageInfo") or {}
        if not isinstance(info, dict) or not info.get("hasNextPage"):
            break
        cursor = info.get("endCursor") or ""
        if not cursor:
            break
    out.access["entitydefinition_total"] = total
    return names


def site_map(f: Fetcher, prefix: str, out: PrefixInfo,
             extra_names: list[str] | None = None) -> list[str]:
    names: set[str] = set()
    sources: list[str] = []

    # Target-derived REST types: /services/data/vXX/sobjects
    data_api(f, prefix, out)
    rest = [n for n in (out.access.get("data_api_names") or [])
            if isinstance(n, str) and n]
    if rest:
        names.update(rest)
        sources.append(f"DataAPI+{len(rest)}")

    try:
        resp = f.config(prefix)
        val, _ = parse_aura(resp)
        cfg = _entity_names(val)
        names |= cfg
        if cfg:
            sources.append(f"getConfigData+{len(cfg)}")
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"map/getConfigData: {type(exc).__name__}")

    try:
        resp = f.aura(prefix, "aura://OneController/ACTION$getCurrentApp", {})
        body = getattr(resp, "body", "") or ""
        cur: set[str] = set()
        try:
            payload = json.loads(body)
            rv = (payload.get("actions") or [{}])[0].get("returnValue") or {}
            cur |= _entity_names(rv)
        except Exception:  # noqa: BLE001
            pass
        # Fallback for custom names embedded anywhere in the response.
        cur |= {m.group(1) for m in
                re.finditer(r'"([A-Za-z][A-Za-z0-9_]*(?:__c|__mdt))"', body)}
        names |= cur
        if cur:
            sources.append(f"getCurrentApp+{len(cur)}")
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"map/getCurrentApp: {type(exc).__name__}")

    # EntityDefinition - the schema-wide list, not just custom suffixes.
    try:
        ents = _entity_definitions(f, prefix, out)
        added = ents - names
        names |= ents
        if added:
            sources.append(f"EntityDefinition+{len(added)}")
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"map/EntityDefinition: {type(exc).__name__}")

    extra = {n for n in (extra_names or []) if isinstance(n, str) and n}
    added = extra - names
    names |= extra
    if added:
        sources.append(f"types-file+{len(added)}")

    if not names:
        names.update(STANDARD_OBJECTS)
        sources.append("standard-list")

    out.map_source = "+".join(sources) or "none"

    def rank(n: str) -> tuple:
        if n in ("ContentDocument", "ContentVersion", "Attachment",
                 "EmailMessage", "Document", "Note"):
            return (1, 0, n)
        if n.endswith("__History"):
            return (1, 1, n)
        if n.endswith(("__c", "__mdt")):
            return (0, n)
        if n.endswith(("__Share", "__ChangeEvent", "__Feed")):
            return (2, n)
        return (3, n)

    ordered = [n for n in names
               if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", n)]
    return sorted(ordered, key=rank)


def _error_target(err: dict) -> str:
    """Object named by a GraphQL error's structured `paths`, if any."""
    paths = err.get("paths") or []
    if isinstance(paths, str):
        paths = [paths]
    if (isinstance(paths, (list, tuple)) and paths
            and all(isinstance(p, str) for p in paths)):
        paths = [paths]          # a single path, not a list of paths
    for path in paths:
        if isinstance(path, (list, tuple)):
            parts = [str(p) for p in path]
        elif isinstance(path, str):
            parts = [p for p in re.split(r"[./]", path) if p]
        else:
            continue
        if "query" in parts:
            i = parts.index("query")
            if i + 1 < len(parts):
                return parts[i + 1]
    return ""


def _errors_for_object(errs: list, obj: str) -> list:
    """Attribute errors by `paths` first, then by a word-boundary text match.

    Substring matching alone confuses `Note` with `ContentNote` and `Case` with
    `CaseComment`; a structured path always wins over message text.
    """
    structured: list = []
    textual: list = []
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_]){re.escape(obj)}(?![A-Za-z0-9_])")
    for err in errs:
        if not isinstance(err, dict):
            continue
        target = _error_target(err)
        if target:
            if target == obj:
                structured.append(err)
            continue
        if pattern.search(str(err.get("message", ""))):
            textual.append(err)
    return structured or textual


def counts(f: Fetcher, prefix: str, objects: list[str], out: PrefixInfo,
           max_objects: int = 60, retries: int = 3,
           tick=None) -> None:
    """Verdict per object: typed, edges-aware, with solo retries.

    The batch read carries `edges` next to `totalCount`, so a count with no
    readable rows is visible as `countable_not_readable` instead of looking
    like exposure. Anything transient is retried alone up to `retries` times;
    a deterministic drop keeps `transport_dropped` rather than an error.

    `tick(done, total, label)` is called as objects resolve, for progress UI.
    """
    priority = [o for o in ("ContentDocument", "ContentVersion", "Attachment")
                if o in objects]
    rest = [o for o in objects if o not in priority]
    todo = (priority + rest)[:max_objects]

    def _tick() -> None:
        if not tick:
            return
        try:
            resolved = sum(1 for o in todo if o in out.objects
                           and out.objects[o].verdict not in TRANSIENT_VERDICTS)
            tick(resolved, len(todo), "counts")
        except Exception:  # noqa: BLE001
            pass

    for chunk in [todo[i:i + BATCH] for i in range(0, len(todo), BATCH)]:
        q = ("query q { uiapi { query { "
             + " ".join(_count_query(o) for o in chunk) + " } } }")
        value = f.gql(prefix, q)
        block = ((((value or {}).get("data") or {}).get("uiapi") or {})
                 .get("query") or {})
        errs = (value or {}).get("errors") or []
        if not block and not errs:
            for o in chunk:
                out.objects[o] = Verdict(o, V_TRANSPORT_DROPPED,
                                         note="empty batch response")
            continue
        for o in chunk:
            obj_errs = _errors_for_object(errs, o)
            msgs = [str(e.get("message", "")) for e in obj_errs]
            out.objects[o] = classify_cell(o, block.get(o), msgs)
        _tick()

    # A prefix can be Aura yet have the uiapi GraphQL bridge disabled; there the
    # whole batch comes back transient (empty responses -> transport_dropped).
    # Probe GraphQL liveness once, and when it is dead fall back to the classic
    # getItems count path so these cells get a real verdict instead of looking
    # like dropped transport. Checked only when something is actually transient,
    # so GraphQL-healthy sites pay nothing.
    transient = [o for o, v in out.objects.items()
                 if v.verdict in TRANSIENT_VERDICTS]
    gql_dead = False
    if transient:
        try:
            gql_dead = not f.gql_live(prefix)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            gql_dead = False
        if gql_dead:
            out.access["count_fallback"] = "getItems (GraphQL disabled)"
    for o in transient:
        best: Verdict | None = None
        for attempt in range(max(1, retries)):
            try:
                got = (_count_via_getitems(f, prefix, o) if gql_dead
                       else _single_count(f, prefix, o))
            except (BudgetExceeded, HostNotAllowed):
                raise
            except Exception as exc:  # noqa: BLE001
                got = Verdict(o, V_ERROR, note=type(exc).__name__)
            if got.verdict not in TRANSIENT_VERDICTS:
                best = got
                break
            best = got
            if attempt + 1 < max(1, retries):
                time.sleep(0.4 * (attempt + 1))
        if best is not None:
            out.objects[o] = best
        _tick()

    # Adapter-hinted retries: the error text tells how to ask properly.
    # TopicAssignment refuses LIMIT<=1000-or-EntityId-filtered security
    # evaluation; a first:1000 read satisfies it.
    for o, v in list(out.objects.items()):
        if v.verdict != V_NO_ACCESS or o != "TopicAssignment":
            continue
        if "TopicAssignment" not in (v.note or "") \
                and "MALFORMED_QUERY" not in (v.note or ""):
            continue
        try:
            retry = _single_count(f, prefix, "TopicAssignment")
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            continue
        if retry.verdict not in TRANSIENT_VERDICTS \
                and retry.verdict != V_NO_ACCESS:
            out.objects[o] = retry


SKIP_FIELDS = ("VersionData", "Body", "ContentBody", "Geolocation",
               "Address", "BillingAddress", "ShippingAddress")
SAFE_TYPES = {"String", "TextArea", "Picklist", "DateTime", "Date", "Boolean",
              "Currency", "Double", "Int", "Long", "Percent", "Email", "Phone",
              "Url", "Time", "AutoNumber"}


_OBJECT_INFO_DESC = "aura://RecordUiController/ACTION$getObjectInfo"


def _fields_from_object_info(rv, obj: str, raw: str = "") -> list[str]:
    """Extract safe, non-compound field API names from a getObjectInfo
    returnValue (falling back to a regex over the raw body)."""
    names: list[str] = []
    fields = (rv or {}).get("fields") if isinstance(rv, dict) else None
    fields = fields or {}
    items = (list(fields.values()) if isinstance(fields, dict)
             else [x for x in fields if isinstance(x, dict)])
    for meta in items:
        if not isinstance(meta, dict):
            continue
        if meta.get("compound"):
            continue
        if meta.get("dataType") not in SAFE_TYPES:
            continue
        if meta.get("apiName"):
            names.append(meta["apiName"])
    if not names and raw:
        names = re.findall(r'"apiName"\s*:\s*"([A-Za-z0-9_]+)"', raw)
    return [n for n in dict.fromkeys(names)
            if n and n != obj and n != "Id"
            and not any(k.lower() in n.lower() for k in SKIP_FIELDS)][:90]


def describe(f: Fetcher, prefix: str, out: PrefixInfo, obj: str) -> list[str]:
    """Field API names for an object, cached in out.access['field_cache']."""
    cache = out.access.setdefault("field_cache", {})
    if obj in cache:
        return cache[obj]
    try:
        resp = f.aura(prefix, _OBJECT_INFO_DESC, {"objectApiName": obj})
        raw = getattr(resp, "body", "") or ""
        rv = (json.loads(raw or "{}").get("actions") or [{}])[0].get(
            "returnValue") or {}
    except Exception:  # noqa: BLE001
        rv, raw = {}, ""
    cache[obj] = _fields_from_object_info(rv, obj, raw)
    return cache[obj]


def _fields_from_graphql_infos(block, obj: str) -> list[str]:
    """Safe field names for one object from a GraphQL objectInfos response.

    The uiapi shape is `{ApiName, fields:[{ApiName, dataType}]}` - distinct
    from Aura getObjectInfo (`{apiName, dataType, compound}`), so it gets its
    own extractor. Only SAFE_TYPES survive, matching the Aura path.
    """
    if not isinstance(block, list):
        return []
    names: list[str] = []
    for info in block:
        if not isinstance(info, dict):
            continue
        if (info.get("ApiName") or info.get("apiName")) != obj:
            continue
        for fld in info.get("fields") or []:
            if not isinstance(fld, dict):
                continue
            if fld.get("dataType") not in SAFE_TYPES:
                continue
            api = fld.get("ApiName") or fld.get("apiName")
            if api:
                names.append(api)
    return names


def _fields_via_graphql(f: Fetcher, prefix: str, objs: list[str]) -> dict:
    """Recover field names for objects via GraphQL objectInfos (≤100/call).

    Fallback only: used when Aura getObjectInfo returned nothing and GraphQL is
    live. It carries NO access signal (that stays the count matrix's job); it is
    purely a last-resort name source, so the documented 403-ambiguity reason to
    keep getObjectInfo as the primary describe is untouched.
    """
    out_map: dict[str, list[str]] = {}
    for i in range(0, len(objs), 100):
        batch = objs[i:i + 100]
        api_list = json.dumps(batch, separators=(",", ":"))
        q = ("query q { uiapi { objectInfos(apiNames:%s) "
             "{ ApiName fields { ApiName dataType } } } }" % api_list)
        try:
            value = f.gql(prefix, q)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            continue
        block = (((value or {}).get("data") or {}).get("uiapi") or {}) \
            .get("objectInfos")
        if not isinstance(block, list):
            continue
        for o in batch:
            got = _fields_from_graphql_infos(block, o)
            if got:
                out_map[o] = got
    return out_map


def fields(f: Fetcher, prefix: str, out: PrefixInfo,
           max_describe: int = 5) -> None:
    targets = [o for o, v in out.objects.items()
               if (v.count or 0) > 0 or PII_NAME_RE.search(o)][:max_describe]
    cache = out.access.setdefault("field_cache", {})
    # Describe all targets in ONE batched POST (was one POST per object).
    # NOTE: the plural GraphQL objectInfos(apiNames:[...]) is NOT the primary
    # describe. Against a live org, a denied real object and a nonexistent one
    # return byte-identical 403 FORBIDDEN, so it yields no access signal beyond
    # 200-vs-403 (which singular Aura getObjectInfo already gives) and no
    # reliable not-in-schema code - only new parsing and an 8MB-truncation risk
    # at large batch sizes. aura_batch already collapses the N singular
    # describes into ~1 POST, so getObjectInfo stays primary. objectInfos is
    # kept ONLY as a name-recovery fallback below, for the inverse of the count
    # matrix's getItems case: a prefix where the Aura describe is refused but
    # the GraphQL bridge is live. It never carries access signal.
    todo = [o for o in targets if o not in cache]
    # Objects whose Aura describe returned nothing at all (dropped/refused
    # action: a None/empty returnValue) - distinct from one that returned a
    # real describe that simply held no safe-typed fields. Only the former is
    # a candidate for the GraphQL fallback; the latter is a genuine empty.
    refused: list[str] = []
    if todo:
        rvs = f.aura_batch(
            prefix,
            [(_OBJECT_INFO_DESC, {"objectApiName": o}) for o in todo])
        for o, rv in zip(todo, rvs):
            cache[o] = _fields_from_object_info(rv, o)
            if not (isinstance(rv, dict) and rv.get("fields")):
                refused.append(o)
    # Fallback: Aura describe was refused for some targets (no returnValue). If
    # GraphQL is live, recover their field names via objectInfos in one call.
    # This never fires when Aura returned a real (even field-poor) describe.
    if refused:
        try:
            live = f.gql_live(prefix)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            live = False
        if live:
            recovered = _fields_via_graphql(f, prefix, refused)
            for o, names in recovered.items():
                cache[o] = names
            if recovered:
                out.access["field_fallback"] = "objectInfos (getObjectInfo refused)"
    for o in targets:
        names = cache.get(o) or []
        if names:
            out.access.setdefault("fields", {})[o] = names


def files(f: Fetcher, prefix: str, out: PrefixInfo,
          max_store: int = 1_000_000, sample: int = 5,
          force: bool = False, body: bool = True,
          bodies: int = 5) -> None:
    """Count both file objects, inventory samples, save up to `bodies` bodies."""
    info: dict = {}
    for o in ("ContentDocument", "ContentVersion"):
        v = out.objects.get(o)
        info[o] = (v.count if v and v.count is not None
                   else (v.verdict if v else "unqueried"))
    out.files = info
    if body:
        _legacy_files(f, prefix, out, sample, bodies, max_store)

    cv = info.get("ContentVersion")
    if not isinstance(cv, int) or cv <= 0:
        if not force:
            return
        out.files["forced"] = True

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

    picks = []
    for n in sorted(inv, key=lambda x: ((x.get("ContentSize") or {}).get("value") or 0)):
        size = (n.get("ContentSize") or {}).get("value") or 0
        if size and size <= max_store:
            picks.append(n)
    picks = picks[:max(0, bodies)]
    if not picks:
        return
    out.files["bodies_saved"] = []
    for pick in picks:
        _save_one_body(f, prefix, out, pick, max_store)


def _magic(raw: bytes) -> str:
    if not raw:
        return "unknown"
    kind = next((v for k, v in MAGIC.items() if raw.startswith(k)), "unknown")
    if kind == "unknown" and raw[:64].decode("latin-1").isprintable() \
            and b"," in raw[:256]:
        kind = "csv/text"
    return kind


def _url(f: Fetcher, path: str) -> str:
    return path if path.startswith(("http://", "https://")) else f.url(path)


def _download_servlet(f: Fetcher, prefix: str, out: PrefixInfo, cid: str,
                      max_store: int = 1_000_000,
                      kind: str = "ContentVersion") -> bytes:
    """Fetch a file body by ID without GraphQL (servlet fallback)."""
    if not cid:
        return b""
    paths: list[str] = []
    template = out.access.get("document_download_path")
    if isinstance(template, str) and template:
        for placeholder in ("{id}", "<id>", "%s"):
            if placeholder in template:
                paths.append(template.replace(placeholder, cid))
                break
    if kind in ("Attachment", "Document"):
        paths.append("/servlet/servlet.FileDownload?file=" + cid)
    else:
        paths.append(f"{prefix}/sfc/servlet.shepherd/version/download/{cid}")
        paths.append(f"{prefix}/sfc/servlet.shepherd/document/download/{cid}")
    for path in paths:
        try:
            r = f.t.get_bytes(_url(f, path), max_bytes=max_store)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            continue
        if r.status in (200, 206) and r.raw:
            return r.raw
    return b""


def _legacy_files(f: Fetcher, prefix: str, out: PrefixInfo, sample: int,
                  bodies: int, max_store: int) -> None:
    """Inventory and optionally download Attachment / Document bodies."""
    for kind in ("Attachment", "Document"):
        v = out.objects.get(kind)
        if not isinstance(getattr(v, "count", None), int) or (v.count or 0) <= 0:
            continue
        q = ("query q { uiapi { query { %s(first:%d) { edges { node { Id "
             "Name ContentType BodyLength } } } } } }"
             % (kind, max(1, sample)))
        try:
            value = f.gql(prefix, q)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            out.errors.append(f"files/{kind}: {type(exc).__name__}")
            continue
        node = ((((value or {}).get("data") or {}).get("uiapi") or {})
                .get("query") or {}).get(kind, {})
        inv = [e.get("node") or {} for e in (node.get("edges") or [])]
        out.files[f"{kind.lower()}_inventory"] = [
            {"id": n.get("Id"), "name": n.get("Name"),
             "type": n.get("ContentType"), "bytes": n.get("BodyLength")}
            for n in inv]
        saved = []
        for n in inv[:max(0, bodies)]:
            cid = str(n.get("Id") or "")
            raw = _download_servlet(f, prefix, out, cid, max_store, kind)
            if not raw:
                continue
            name = n.get("Name")
            saved.append({"id": cid, "name": name, "bytes": len(raw),
                          "kind": _magic(raw), "source": "servlet"})
            if name and len(raw) <= max_store:
                safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))
                f.t.save_bytes(f"{kind.lower()}-{cid}-{safe}", raw)
        if saved:
            out.files[f"{kind.lower()}_bodies"] = saved


def _save_one_body(f: Fetcher, prefix: str, out: PrefixInfo,
                   pick: dict, max_store: int = 1_000_000) -> None:
    q2 = ('query q { uiapi { query { ContentVersion(first:1, where: { Id: { eq: "'
          + str(pick.get("Id")) + '" } }) { edges { node { Id VersionData '
          '{ value } } } } } } }')
    value = f.gql(prefix, q2)
    node = ((((value or {}).get("data") or {}).get("uiapi") or {})
            .get("query") or {}).get("ContentVersion", {})
    edge = (node.get("edges") or [{}])[0].get("node", {})
    b64 = ((edge.get("VersionData") or {}).get("value")) or ""
    raw = base64.b64decode(b64) if b64 else b""
    source = "graphql"
    if not raw:
        raw = _download_servlet(f, prefix, out, str(pick.get("Id")),
                                max_store, "ContentVersion")
        source = "servlet"
    # Resolve the file name once, before the denial check below also needs it
    # (it referenced `name` before this assignment → UnboundLocalError whenever
    # a body came back as a refusal, aborting the whole objects layer).
    name = ((pick.get("PathOnClient") or {}).get("value"))
    if _is_denial_marker(raw):
        # A refusal, not a file: record it, never save it.
        out.files.setdefault("denied_bodies", []).append(
            {"id": pick.get("Id"), "name": name,
             "marker": raw.decode("latin-1", "replace").strip()[:60],
             "bytes": len(raw), "source": source})
        return
    kind = _magic(raw)
    out.files.setdefault("bodies_saved", []).append(
        {"id": pick.get("Id"), "name": name, "bytes": len(raw), "kind": kind,
         "source": source})
    if "sampled_id" not in out.files:
        out.files.update({
            "sampled_id": pick.get("Id"),
            "sampled_name": name,
            "sampled_bytes": len(raw),
            "kind": kind,
            "source": source,
            "stored": len(raw) <= max_store,
            "magic_hex": raw[:8].hex(),
        })
    if raw and len(raw) <= max_store and name:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        f.t.save_bytes(f"file-{pick.get('Id')}-{safe}", raw)


def sample_records(f: Fetcher, prefix: str, out: PrefixInfo,
                   n: int | None = 5, max_objects: int | None = 10,
                   include_files: bool = False, tick=None,
                   page=None) -> None:
    """Save readable records per accessible object as evidence.

    `n` caps rows per object (`--samples`); `None` = every row, paged through
    (the `--dump-all` default when `--samples` is not given). `n <= 0` disables
    sampling. `max_objects` caps how many readable objects are sampled; `None`
    means no cap (the `--dump-all` path - every readable object). File objects
    are excluded by default (the file layer handles their bodies);
    `include_files` lifts that so a full dump also samples them as records.
    Even then only safe scalar fields are read - `describe()`/SKIP_FIELDS keep
    VersionData and other body blobs out, so this never pulls file contents
    here.

    `tick(i, total, label)` fires per sampled object; `page(rows, total, obj)`
    fires per fetched page inside a dump, for progress UI. Neither may raise."""
    if n is not None and n <= 0:
        return
    skip = ("__History", "__Share", "__ChangeEvent", "__Feed")
    file_objs = () if include_files else ("ContentDocument", "ContentVersion",
                                          "Attachment", "Document")
    targets = [o for o, v in out.objects.items()
               if v.verdict == "n" and (v.count or 0) > 0
               and not o.endswith(skip)
               and o not in file_objs]
    if max_objects is not None:
        targets = targets[:max_objects]
    # On GraphQL-disabled prefixes the GraphQL record reads below return nothing,
    # so sampling falls back to the classic getItems provider (the same
    # inversion the count matrix and field describe already make). Probe once.
    try:
        gql_dead = not f.gql_live(prefix)
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception:  # noqa: BLE001
        gql_dead = False
    saved = {}
    used_fallback = False
    for idx, obj in enumerate(targets, 1):
        count = out.objects[obj].count or 0
        want = None if n is None else min(n, count or n)
        if tick:
            try:
                tick(idx, len(targets), f"samples {obj}")
            except Exception:  # noqa: BLE001
                pass
        via = ""
        recs: list = []
        if not gql_dead:
            cols = list(describe(f, prefix, out, obj))
            for _ in range(10):
                recs, bad = _records_all(f, prefix, obj, want, cols,
                                         on_page=page)
                if recs:
                    break
                if not bad:
                    break
                cols = [c for c in cols if c not in bad]
            if not recs:
                recs, _ = _records_all(f, prefix, obj, want,
                                       ["Id", "Name { value }"])
            if not recs:
                recs, _ = _records_all(f, prefix, obj, want, ["Id"])
        # GraphQL dead, or live but this object returned nothing: classic path.
        if not recs:
            recs = _records_via_getitems(f, prefix, obj, want,
                                         total=count or None, on_page=page)
            if recs:
                via = "getItems"
                used_fallback = True
        if not recs:
            continue
        f.t.save(f"samples-{obj}.json", json.dumps(recs, indent=1))
        entry = {"records": len(recs),
                 "fields": max(0, len(recs[0]) - 1)}
        if via:
            entry["via"] = via
        saved[obj] = entry
    if saved:
        out.access["samples"] = saved
        if used_fallback:
            out.access["samples_fallback"] = "getItems (GraphQL disabled)"


def _records_all(f: Fetcher, prefix: str, obj: str, want: int | None,
                 cols: list[str], on_page=None) -> tuple[list, set[str]]:
    """All guest-readable rows (up to `want`, None = uncapped) via the uiapi
    GraphQL connection, paged with the `after` cursor. A prefix whose schema
    refuses `pageInfo` falls back to a single `first:200` page, same as the
    old one-shot read. Returns (rows, bad-cols) - `bad` feeds the caller's
    column-stripping retry, exactly like the old single-page read."""
    bad: set[str] = set()
    sel = " ".join(cols)

    def query(take: int, after: str, with_page: bool) -> tuple[list, dict, list]:
        q = ("query q { uiapi { query { %s(first:%d%s) { edges { node { %s } } "
             "%s} } } }" % (obj, take,
                            f', after: "{after}"' if after else "",
                            sel,
                            "pageInfo { endCursor hasNext } " if with_page
                            else ""))
        value = f.gql(prefix, q)
        data = (value or {}).get("data") or {}
        qblock = (data.get("uiapi") or {}).get("query") or {}
        node = qblock.get(obj) or {}
        page = [e.get("node") for e in (node.get("edges") or [])]
        errs = (value or {}).get("errors") or []
        for e in errs:
            msg = str(e.get("message", ""))
            bad |= set(re.findall(r"/node/([A-Za-z][A-Za-z0-9_]*)\)", msg))
            bad |= set(re.findall(
                r"Field 'value' in type '([A-Za-z][A-Za-z0-9_]*)'", msg))
        return page, node, errs

    take = _PAGE if want is None else max(1, min(_PAGE, want))
    page_rows, node, errs = query(take, "", True)
    if not page_rows and any("pageInfo" in str(e.get("message", ""))
                             for e in errs):
        # Schema predates pageInfo: single page, no cursor, capped at _PAGE.
        page_rows, node, errs = query(take, "", False)
    recs: list = list(page_rows)
    info = node.get("pageInfo") or {}
    nxt = info.get("endCursor")
    while (nxt and info.get("hasNext") and page_rows
           and (want is None or len(recs) < want)):
        take = _PAGE if want is None else max(1, min(_PAGE, want - len(recs)))
        page_rows, node, _ = query(take, nxt, True)
        if not page_rows:
            break
        recs.extend(page_rows)
        if on_page:
            try:
                on_page(len(recs), want, obj)
            except Exception:  # noqa: BLE001
                pass
        info = node.get("pageInfo") or {}
        nxt = info.get("endCursor")
    return (recs[:want] if want is not None else recs), bad


def _records_via_getitems(f: Fetcher, prefix: str, obj: str,
                          take: int | None, total: int | None = None,
                          on_page=None) -> list[dict]:
    """Classic SelectableListDataProvider records - the fallback for
    GraphQL-disabled prefixes, mirroring the count matrix's getItems fallback.
    `take` caps rows; None pages through every row with `currentPage` (page
    size 200). Paging stops on: `total` rows reached (the count matrix's
    number - servers may clamp pageSize below the request, so short pages are
    not proof of the end), an empty page, a repeated first row (provider
    ignoring currentPage), or the 500-page guard. Returns normalized rows or
    [] if the provider refused or returned none. Read-only; no count query."""
    page_size = _PAGE if (take is None or take > _PAGE) else max(1, take)
    rows: list = []
    seen_first: set[str] = set()
    for current in range(1, 501):        # hard page guard; budget also bounds
        params = {"entityNameOrId": obj, "layoutType": "FULL",
                  "pageSize": page_size, "currentPage": current,
                  "useTimeout": False, "getCount": False,
                  "enableRowActions": False}
        try:
            resp = f.aura(prefix, _GETITEMS_DESC, params)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception:  # noqa: BLE001
            return []
        try:
            act = (json.loads(getattr(resp, "body", "") or "").get("actions")
                   or [{}])[0]
        except Exception:  # noqa: BLE001
            return []
        if not isinstance(act, dict) or act.get("state") == "ERROR":
            return []
        rv = act.get("returnValue")
        if not isinstance(rv, dict):
            return []
        page = None
        for key in ("records", "result", "items", "lists"):
            if isinstance(rv.get(key), list):
                page = rv[key]
                break
        if not page:
            break
        # currentPage ignored by the provider → same page forever: stop.
        marker = json.dumps(page[0], sort_keys=True)[:300]
        if marker in seen_first:
            break
        seen_first.add(marker)
        rows.extend(r for r in page if isinstance(r, dict))
        if take is not None and len(rows) >= take:
            break
        if total is not None and len(rows) >= total:
            break
        if on_page:
            try:
                on_page(len(rows), total, obj)
            except Exception:  # noqa: BLE001
                pass
    if not rows:
        return []
    norm = [_normalize_getitems_row(r) for r in
            (rows[:take] if take is not None else rows)
            if isinstance(r, dict)]
    return [r for r in norm if r]


def _normalize_getitems_row(row: dict) -> dict:
    """Shape one classic getItems record like a GraphQL node so the report and
    raw/samples-*.json look identical regardless of transport: `Id` stays a bare
    string, every other scalar becomes `{ "value": ... }` (what _scalar unwraps).

    The list provider returns rows in a few shapes: `{"record": {...}}` (the
    live SelectableListDataProvider wrapper), a flat `{field: value}`, or
    `{"columns": [{"fieldName","value"}...]}`. We
    keep only JSON scalars (str/int/float/bool) - no nested objects/arrays, which
    are references/compounds the GraphQL path also excludes."""
    out: dict = {}
    # Real-world SelectableListDataProvider rows wrap the fields in a `record`
    # object ({"record": {"Id": ..., "Name": ..., ...}}); unwrap it so the
    # field scans below see the record's own keys. columns[] and flat shapes
    # are unchanged.
    rec = row.get("record") if isinstance(row, dict) else None
    if isinstance(rec, dict):
        merged = {k: v for k, v in row.items() if k != "record"}
        merged.update(rec)
        row = merged
    cols = row.get("columns") if isinstance(row, dict) else None
    if isinstance(cols, list):
        for c in cols:
            if not isinstance(c, dict):
                continue
            name = c.get("fieldName") or c.get("name")
            val = c.get("value")
            if name and isinstance(val, (str, int, float, bool)):
                out[name] = val if name == "Id" else {"value": val}
    for k, v in (row.items() if isinstance(row, dict) else []):
        if k == "columns":
            continue
        if isinstance(v, dict) and "value" in v:
            v = v["value"]
        if not isinstance(v, (str, int, float, bool)):
            continue
        out[k] = v if k == "Id" else {"value": v}
    return out


def debug_mode(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Read (never enable) the guest user's Lightning debug-mode preference.

    The public technique for turning debug mode on is a RecordUiController
    updateRecord write; this tool only reads the existing flag, because a
    guest with debug mode enabled can leak stack traces and source extracts.
    """
    uid = out.access.get("guest_user")
    if isinstance(uid, list):
        uid = uid[0] if uid else ""
    if not isinstance(uid, str) or not uid.startswith("005"):
        out.access["debug_mode"] = "no_guest_id"
        return
    q = ('query q { uiapi { query { User(first:1, where: { Id: { eq: "%s" } }) '
         '{ edges { node { UserPreferencesUserDebugModePref { value } } } } } '
         '} }' % uid)
    try:
        value = f.gql(prefix, q)
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["debug_mode"] = type(exc).__name__
        return
    node = ((((value or {}).get("data") or {}).get("uiapi") or {})
            .get("query") or {}).get("User") or {}
    edge = (node.get("edges") or [{}])[0].get("node") or {}
    pref = (edge.get("UserPreferencesUserDebugModePref") or {}).get("value")
    if isinstance(pref, bool):
        out.access["debug_mode"] = "enabled" if pref else "disabled"
    else:
        out.access["debug_mode"] = "unknown"


def set_debug_mode(f: Fetcher, prefix: str, out: PrefixInfo,
                   enabled: bool) -> None:
    """Gated write: set ONLY the guest's UserPreferencesUserDebugModePref.

    This is the one write in the tool. It is never automatic, requires
    --scope, targets only the guest user resolved from the site, and changes
    a single User field. `off` exists so an operator can restore the setting.
    """
    if out.tech != "aura":
        out.access["debug_mode_write"] = f"skipped: tech={out.tech}"
        return
    uid = out.access.get("guest_user")
    if isinstance(uid, list):
        uid = uid[0] if uid else ""
    if not isinstance(uid, str) or not uid.startswith("005"):
        out.access["debug_mode_write"] = "skipped: no guest user id"
        return
    want = "enabled" if enabled else "disabled"
    if out.access.get("debug_mode") == want:
        out.access["debug_mode_write"] = f"skipped: already {want}"
        return

    params = {
        "apiName": "User",
        "recordId": uid,
        "recordInput": {"fields": {
            "UserPreferencesUserDebugModePref": bool(enabled)}},
    }
    try:
        resp = f.aura(prefix, "aura://RecordUiController/ACTION$updateRecord",
                      params)
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["debug_mode_write"] = {
            "requested": want, "result": type(exc).__name__}
        return

    body = getattr(resp, "body", "") or ""
    result: dict = {"requested": want,
                    "status": getattr(resp, "status", 0)}
    try:
        payload = json.loads(body)
        act = (payload.get("actions") or [{}])[0]
        if isinstance(act, dict):
            result["state"] = act.get("state")
            errs = act.get("error") or []
            if isinstance(errs, list) and errs and isinstance(errs[0], dict):
                result["error"] = str(errs[0].get("message", ""))[:200]
                result["result"] = "error"
            elif act.get("state") == "SUCCESS":
                result["result"] = want
                out.access["debug_mode"] = want
            else:
                result["result"] = "unknown"
    except Exception:  # noqa: BLE001
        result["result"] = "unparsed"
    out.access["debug_mode_write"] = result


def data_api(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Read the classic Services Data API version and sobjects index."""
    if "data_api" in out.access:
        return
    base = prefix.rstrip("/")
    try:
        r = f.get(f.url(base + "/services/data/"))
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["data_api"] = type(exc).__name__
        return
    body = r.body or ""
    out.access["data_api"] = f"status={r.status}"
    if r.status != 200 or not body.lstrip().startswith("["):
        out.access["data_api"] = f"status={r.status} {short(body, 60)}"
        return
    try:
        versions = json.loads(body)
        latest = max(
            (v.get("version") for v in versions
             if isinstance(v, dict) and isinstance(v.get("version"), str)),
            key=lambda s: tuple(int(x) for x in s.split(".") if x.isdigit()))
    except Exception:  # noqa: BLE001
        out.access["data_api"] = "versions_unparsed"
        return
    out.access["data_api_version"] = latest
    try:
        r2 = f.get(f.url(f"{base}/services/data/v{latest}/sobjects/"))
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["data_api_sobjects"] = type(exc).__name__
        return
    out.access["data_api_sobjects"] = f"status={r2.status}"
    if r2.status == 200:
        try:
            payload = json.loads(r2.body or "{}")
            objs = [o for o in (payload.get("sobjects") or [])
                    if isinstance(o, dict)]
            names = [o.get("name") for o in objs
                     if isinstance(o.get("name"), str)][:5000]
            out.access["data_api_objects"] = len(objs)
            out.access["data_api_names"] = names
            out.access["data_api_sample"] = names[:10]
        except Exception:  # noqa: BLE001
            pass


_SOAP_ENV = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<soapenv:Envelope '
    'xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
    'xmlns:urn="urn:partner.soap.sforce.com">'
    "{header}<soapenv:Body>{body}</soapenv:Body>"
    "</soapenv:Envelope>")


def soap_api(f: Fetcher, prefix: str, out: PrefixInfo,
             version: str = "59.0") -> None:
    """Probe the SOAP partner API, reported honestly by context.

    The SOAP login endpoint answers on essentially every org, so mere
    reachability is a near-constant, not an exposure - we record it as
    `reachable (auth required)`, never as a finding. The real signal is
    whether a supplied `--sid` actually transacts over SOAP: a `getUserInfo`
    call (a pure read) carrying the session header that returns a parsed
    `getUserInfoResponse` means the session is live on this API, parallel to
    the REST-with-SID check. Without a SID only the reachability bit is set.
    """
    base = prefix.rstrip("/")
    endpoint = f"{base}/services/Soap/u/{version}"
    url = f.url(endpoint)
    sid = getattr(f, "sid", "") or ""

    if sid:
        header = (f"<soapenv:Header><urn:SessionHeader>"
                  f"<urn:sessionId>{sid}</urn:sessionId>"
                  f"</urn:SessionHeader></soapenv:Header>")
        body = _SOAP_ENV.format(header=header,
                                body="<urn:getUserInfo/>")
        action = "getUserInfo"
    else:
        # No credentials: a minimal getServerTimestamp just to observe that
        # the SOAP endpoint is wired up. It will fault (no session), which is
        # the expected, non-exploitable reachability signal.
        body = _SOAP_ENV.format(header="",
                                body="<urn:getServerTimestamp/>")
        action = "getServerTimestamp"

    try:
        r = f.t.request("POST", url, data=body.encode(),
                        headers={"Content-Type": "text/xml; charset=UTF-8",
                                 "SOAPAction": '""'})
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["soap_api"] = type(exc).__name__
        return

    ctype = ""
    for k, v in (getattr(r, "headers", {}) or {}).items():
        if str(k).lower() == "content-type":
            ctype = str(v)
            break
    rbody = getattr(r, "body", "") or ""
    # A real SOAP endpoint answers with an XML content-type, or at least a
    # SOAP envelope/fault in the body. A plain HTML 404 (body starts with
    # "<html>") is not SOAP, so a bare leading "<" is not enough.
    is_soap = "xml" in ctype.lower() or any(
        marker in rbody for marker in ("soapenv:", "Envelope", "Fault",
                                       "getUserInfoResponse",
                                       "getServerTimestampResponse"))
    out.access["soap_api"] = f"status={r.status}"

    if not is_soap:
        # Not a SOAP endpoint (404/HTML/redirect): nothing wired up here.
        out.access["soap_api"] = f"status={r.status} not_soap"
        return

    if sid and r.status == 200 and "getUserInfoResponse" in rbody:
        # The session genuinely transacts over SOAP - a real signal.
        out.access["soap_api"] = "session_valid"
        out.access["soap_api_detail"] = {
            "endpoint": endpoint, "action": action,
            "authenticated": True}
        return

    # Reachable but credential-gated: the common, non-exploitable case.
    out.access["soap_api"] = "reachable (auth required)"
    out.access["soap_api_detail"] = {
        "endpoint": endpoint, "action": action,
        "status": r.status, "authenticated": bool(sid)}


def apex_rest(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Probe the Apex REST/servlet bases (Aura prefixes skip classify)."""
    for path in ("/services/apexrest/", "/apex/"):
        try:
            r = f.get(f.url(prefix + path))
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            out.access[f"path{path}"] = type(exc).__name__
            continue
        out.access[f"path{path}"] = (
            f"status={r.status} {short(r.body or '', 60)}")


def classic_controllers(f: Fetcher, prefix: str, out: PrefixInfo,
                        include_records: bool = True) -> None:
    """Curated read-only Aura controllers with safe, capped parameters."""
    if not include_records:
        return
    targets = [o for o, v in out.objects.items() if (v.count or 0) > 0]
    if not targets:
        return
    obj = targets[0]
    reads = (
        ("SelectableListDataProvider.getItems",
         "serviceComponent://ui.force.components.controllers.lists."
         "selectableListDataProvider.SelectableListDataProviderController/"
         "ACTION$getItems",
         {"entityNameOrId": obj, "layoutType": "FULL", "pageSize": 10,
          "currentPage": 0, "useTimeout": False, "getCount": True,
          "enableRowActions": False}),
        ("ScopedResults.getLookupItems",
         "serviceComponent://ui.search.components.forcesearch."
         "scopedresultsdataprovider.ScopedResultsDataProviderController/"
         "ACTION$getLookupItems",
         {"scope": obj, "term": "test", "pageSize": 10, "currentPage": 1,
          "enableRowActions": False, "additionalFields": [], "useADS": False}),
    )
    for label, descriptor, params in reads:
        try:
            resp = f.aura(prefix, descriptor, params)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            out.access.setdefault("classic_controllers", {})[label] = {
                "object": obj, "error": type(exc).__name__}
            continue
        body = getattr(resp, "body", "") or ""
        result: dict = {"object": obj,
                        "status": getattr(resp, "status", 0)}
        try:
            payload = json.loads(body)
            act = (payload.get("actions") or [{}])[0]
            if isinstance(act, dict):
                result["state"] = act.get("state", "")
                errs = act.get("error") or []
                if isinstance(errs, list) and errs and isinstance(errs[0], dict):
                    result["error"] = str(errs[0].get("message", ""))[:200]
                rv = act.get("returnValue")
                if isinstance(rv, dict):
                    for key in ("records", "result", "items", "lists"):
                        if isinstance(rv.get(key), list):
                            result["items"] = len(rv[key])
                            break
        except Exception:  # noqa: BLE001
            result["state"] = "unparsed"
        out.access.setdefault("classic_controllers", {})[label] = result


_CMC_BOOTSTRAP_DESC = (
    "serviceComponent://ui.communities.components.aura.components."
    "communitySetup.cmc.CMCAppController/ACTION$getAppBootstrapData")


def object_home_urls(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Map object API names to their Experience Cloud home URLs - read-only.

    Calls CMCAppController.getAppBootstrapData (same as aura-inspector) and
    reads `apiNameToObjectHomeUrls` out of the component model. The mapping
    reveals which objects have a browsable list/home page in the site.
    """
    try:
        resp = f.aura(prefix, _CMC_BOOTSTRAP_DESC, {})
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["object_home_urls"] = {"error": type(exc).__name__}
        return

    body = getattr(resp, "body", "") or ""
    urls = _parse_home_urls(body)
    if urls:
        out.access["object_home_urls"] = urls
    else:
        out.access["object_home_urls"] = {
            "status": getattr(resp, "status", 0), "found": 0}


def _parse_home_urls(body: str) -> dict:
    """Pull apiNameToObjectHomeUrls from the getAppBootstrapData response.

    Salesforce nests `components[].model` either at the top of the payload or
    under the action, so check both; keep only string->string entries.
    """
    try:
        payload = json.loads(body)
    except Exception:  # noqa: BLE001
        return {}
    candidates = []
    if isinstance(payload.get("components"), list):
        candidates += payload["components"]
    for act in payload.get("actions") or []:
        if isinstance(act, dict) and isinstance(act.get("components"), list):
            candidates += act["components"]
        rv = act.get("returnValue") if isinstance(act, dict) else None
        if isinstance(rv, dict) and isinstance(
                rv.get("apiNameToObjectHomeUrls"), dict):
            candidates.append({"model": rv})
    for comp in candidates:
        model = comp.get("model") if isinstance(comp, dict) else None
        mapping = model.get("apiNameToObjectHomeUrls") \
            if isinstance(model, dict) else None
        if isinstance(mapping, dict):
            return {str(k): short(str(v), 200)
                    for k, v in mapping.items()
                    if isinstance(k, str) and isinstance(v, str)}
    return {}


def self_registration(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Check whether guest self-registration is enabled - read-only.

    Probes `applauncher.LoginFormController` for the two self-registration
    config getters (same descriptors aura-inspector uses). This reads config
    only; it never submits a registration.
    """
    base = "apex://applauncher.LoginFormController/ACTION$"
    result: dict = {}
    try:
        resp = f.aura(prefix, base + "getIsSelfRegistrationEnabled", {})
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["self_registration"] = {"error": type(exc).__name__}
        return

    body = getattr(resp, "body", "") or ""
    try:
        act = ((json.loads(body).get("actions") or [{}])[0]) or {}
    except Exception:  # noqa: BLE001
        act = {}
    state = act.get("state", "")
    enabled = bool(act.get("returnValue")) if state == "SUCCESS" else None
    result["state"] = state or "unparsed"
    result["enabled"] = enabled

    if enabled:
        try:
            r2 = f.aura(prefix, base + "getSelfRegistrationUrl", {})
            b2 = getattr(r2, "body", "") or ""
            a2 = ((json.loads(b2).get("actions") or [{}])[0]) or {}
            url = a2.get("returnValue")
            if isinstance(url, str) and url:
                result["url"] = short(url, 200)
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            result["url_error"] = type(exc).__name__

    out.access["self_registration"] = result


def document_path(f: Fetcher, prefix: str, out: PrefixInfo) -> None:
    """Discover Generic_DocumentDownloadPathUrl via getPageComponent."""
    descriptor = ("serviceComponent://ui.comm.runtime.components.aura."
                  "components.siteforce.controller."
                  "PubliclyCacheableComponentLoaderController/"
                  "ACTION$getPageComponent")
    try:
        resp = f.aura(prefix, descriptor, {})
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        out.access["getPageComponent"] = type(exc).__name__
        return
    body = getattr(resp, "body", "") or ""
    out.access["getPageComponent"] = f"status={getattr(resp, 'status', 0)}"
    m = re.search(r'"Generic_DocumentDownloadPathUrl"\s*:\s*"([^"]+)"', body)
    if m:
        out.access["document_download_path"] = m.group(1)


def access_paths(f: Fetcher, prefix: str, out: PrefixInfo,
                 include_records: bool = True) -> None:
    """Guest identity, list views, self-registration, Apex REST, controllers."""
    try:
        resp = f.aura(prefix,
                      "aura://CollectionUiController/ACTION$getProfileMenuResponse",
                      {})
        body = getattr(resp, "body", "") or ""
        ids = re.findall(r'"(005[A-Za-z0-9]{12})"', body)
        out.access["guest_user"] = ids[:1] or ("ok" if "returnValue" in body else "none")
    except Exception as exc:  # noqa: BLE001
        out.access["guest_user"] = type(exc).__name__

    debug_mode(f, prefix, out)
    self_registration(f, prefix, out)
    object_home_urls(f, prefix, out)
    apex_rest(f, prefix, out)
    soap_api(f, prefix, out,
             version=str(out.access.get("data_api_version") or "59.0"))
    classic_controllers(f, prefix, out, include_records=include_records)
    document_path(f, prefix, out)
    list_views(f, prefix, out, include_records=include_records)


_LVPICKER_DESC = (
    "serviceComponent://ui.force.components.controllers.lists."
    "listViewPickerDataProvider.ListViewPickerDataProviderController/"
    "ACTION$getInitialListViews")
_LVDATA_DESC = (
    "serviceComponent://ui.force.components.controllers.lists."
    "listViewDataManager.ListViewDataManagerController/ACTION$getItems")


def list_views(f: Fetcher, prefix: str, out: PrefixInfo,
               include_records: bool = True, max_objects: int = 3,
               max_views: int = 5) -> None:
    """Enumerate UI list views and validate which actually return records.

    Two stages, matching aura-inspector: `getInitialListViews` lists the views
    for an object, then `getItems` per view checks whether the guest actually
    gets records back (`recordIdActionsList` non-empty) and its `totalCount`.
    Stage two reads record data, so it is skipped under `--counts-only`.

    Serial by design - NOT batched like describe/class_oracle. At the current
    caps (3 objects x 5 views) batching would save ~16 requests, which is noise
    on a real run; keeping it serial preserves per-view interrupt granularity
    and keeps each getItems record-read response discrete (stage two returns
    recordIdActionsList per view). Revisit only if max_objects/max_views are
    raised significantly or list_views becomes a measured bottleneck; the
    pragmatic middle ground then is to batch stage one only (getInitialListViews
    is pure metadata) and keep stage two serial.
    """
    objs = [o for o, v in out.objects.items() if (v.count or 0) > 0][:max_objects]
    for obj in objs:
        entry: dict = {"views": []}
        try:
            resp = f.aura(prefix, _LVPICKER_DESC,
                          {"scope": obj, "maxMruResults": 10,
                           "maxAllResults": 20})
        except (BudgetExceeded, HostNotAllowed):
            raise
        except Exception as exc:  # noqa: BLE001
            out.access.setdefault("list_views", {})[obj] = {
                "error": type(exc).__name__}
            continue

        views = _parse_list_views(getattr(resp, "body", "") or "")
        for v in views[:max_views]:
            vrec: dict = {"name": v.get("name"), "id": v.get("id")}
            if include_records and v.get("name"):
                vrec.update(_validate_list_view(f, prefix, obj, v["name"]))
            entry["views"].append(vrec)
        accessible = [v for v in entry["views"] if v.get("records")]
        if accessible:
            entry["accessible"] = len(accessible)
        out.access.setdefault("list_views", {})[obj] = entry


def _list_views_from_rv(rv) -> list[dict]:
    """Pull {name, id} from a getInitialListViews returnValue.listViews."""
    views = (rv or {}).get("listViews") if isinstance(rv, dict) else None
    if isinstance(views, list):
        return [{"name": v.get("label") or v.get("name"), "id": v.get("id")}
                for v in views if isinstance(v, dict)
                and (v.get("label") or v.get("name"))]
    return []


def _parse_list_views(body: str) -> list[dict]:
    """Pull {name, id} from a getInitialListViews response BODY."""
    try:
        act = ((json.loads(body).get("actions") or [{}])[0]) or {}
        views = _list_views_from_rv(act.get("returnValue"))
        if views:
            return views
    except Exception:  # noqa: BLE001
        pass
    # Fallback: scrape names/ids from an unexpected shape.
    names = re.findall(r'"(?:label|name)"\s*:\s*"([^"]{2,60})"', body)
    ids = re.findall(r'"(00B[A-Za-z0-9]{12})"', body)
    return [{"name": n, "id": None} for n in names[:10]] or \
           [{"name": None, "id": i} for i in ids[:10]]


def _lv_items_params(obj: str, filter_name: str) -> dict:
    """getItems params for one (object, view)."""
    return {"filterName": filter_name, "entityName": obj,
            "pageSize": 50, "layoutType": "LIST",
            "getCount": True, "enableRowActions": False, "offset": 0}


def _parse_list_view_items(act: dict | None) -> dict:
    """Interpret a getItems action dict: does the guest get records, how many?
    `act` is a full action dict (state/returnValue), None if the call had no
    reply. Shared by the batched and single-call paths."""
    if act is None:
        return {"records": False, "state": "no_reply"}
    if not isinstance(act, dict):
        return {"records": False, "state": "unparsed"}
    if act.get("state") != "SUCCESS":
        return {"records": False, "state": act.get("state", "")}
    rv = act.get("returnValue") or {}
    rows = rv.get("recordIdActionsList")
    n = len(rows) if isinstance(rows, list) else 0
    return {"records": n > 0, "returned": n, "total": rv.get("totalCount")}


def _validate_list_view(f: Fetcher, prefix: str, obj: str,
                        filter_name: str) -> dict:
    """getItems for one view: does the guest get records, and how many?"""
    try:
        resp = f.aura(prefix, _LVDATA_DESC, _lv_items_params(obj, filter_name))
    except (BudgetExceeded, HostNotAllowed):
        raise
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}
    try:
        act = ((json.loads(getattr(resp, "body", "") or "").get("actions")
                or [{}])[0]) or {}
    except Exception:  # noqa: BLE001
        return {"records": False, "state": "unparsed"}
    return _parse_list_view_items(act)
