"""Identity Security Insights' paths to privilege, tied to the rows of the Privileged access page.

Each section of that page reads one cloud's own grants. Insights finds the paths that do
not show there (who can edit a trust policy, pass a role, reach admin through SSO) and
explains each with its AI. This module ties the two: for a section's rows it finds each
row's Insights **node**, then the **paths to it**. Design:
``docs/design/identity-and-platform-gaps.md`` §3.6 ("Next").

Read-only, through ``insights_service.get``:

* ``GET /v1/node-providers``: the site's provider ids, matched to a section by name;
* ``GET /v1/nodes?provider[eq]=``: the provider's nodes, paged, as an index by display name;
* ``GET /v1/paths?destination_id[in]=``: the paths to the matched nodes, a batch at a time;
* ``GET /v1/nodes?id[in]=``: the names of path sources and steps outside the index.

**Rows match nodes by name.** A path's nodes carry only an Insights id, provider and type,
and the reference does not say which node property holds an ARN, a GCP member or an Entra
object id. So a row matches the node of its section's provider with the same display name
(ignoring case); several such nodes are narrowed to the one whose workspace scope or
properties name the section's scope (the AWS account, the GCP project, the Entra tenant),
and are **ambiguous** otherwise. Ambiguous and unmatched rows are listed, never read as
"no paths". Every answer says it matched by name.

The AI explanation (:func:`explain`) is the one POST. It spends the user's Insights AI
budget, so it is made only when a person asks for one path, and cached by the path's id and
version so that a repeat costs nothing until the path changes.
"""
import json
import logging
import re
import time
from collections import OrderedDict

from . import insights_service as ins

logger = logging.getLogger(__name__)

SECTIONS = ("aws", "gcp", "entra")
# A provider id matches a section when it contains one of these (ids are not documented).
PROVIDER_HINTS = {"aws": ("aws", "amazon"), "gcp": ("gcp", "google_cloud", "googlecloud"),
                  "entra": ("entra", "azure", "aad")}
_MEMBER_PREFIX = re.compile(r"^(user|group|serviceaccount|domain|principal):", re.I)

MAX_NAMES = 300
MAX_NODE_PAGES = 20          # 2,000 nodes per provider
BATCH = 50                   # destination ids per paths call
MAX_PATH_PAGES = 5
PATHS_PER_ROW = 20
STEPS_PER_PATH = 12
PRIMITIVES = 5
_ID = re.compile(r"^[0-9a-f]{32}$")
# Paths into the scope that are not a row: how high, and how many.
OUTSIDE_MIN_PRIVILEGE = 8
OUTSIDE_SHOWN = 50
CROSS_DOMAIN = "cross_domain"


def _obj(v) -> dict:
    return v if isinstance(v, dict) else {}


def row_key(name: str) -> str:
    """How a row's name is compared with a node's display name."""
    return _MEMBER_PREFIX.sub("", str(name or "").strip()).lower()


def provider_for(section: str, providers: list) -> str:
    hints = PROVIDER_HINTS[section]
    for p in providers:
        pid = str(p.get("id") or "") if isinstance(p, dict) else ""
        if pid and any(h in pid.lower() for h in hints):
            return pid
    return ""


def _scoped(node: dict, scope: str) -> bool:
    if not scope:
        return False
    s = scope.lower()
    if s in (str(node.get("workspace_scope") or "").lower(),
             str(node.get("workspace_environment") or "").lower()):
        return True
    return any(s in str(v).lower() for v in _obj(node.get("properties")).values())


def match(names: list, nodes: list, scope: str) -> tuple:
    """``(matched {key: node}, unmatched [name], ambiguous [name])`` for the rows' names."""
    by_name: dict = {}
    for n in nodes:
        if isinstance(n, dict) and n.get("id"):
            by_name.setdefault(row_key(n.get("display_name") or ""), []).append(n)
    matched, unmatched, ambiguous = {}, [], []
    for name in names:
        key = row_key(name)
        found = by_name.get(key, [])
        if len(found) > 1:
            found = [n for n in found if _scoped(n, scope)]
            if len(found) != 1:
                ambiguous.append(name)
                continue
        if not found:
            unmatched.append(name)
            continue
        matched[key] = found[0]
    return matched, unmatched, ambiguous


async def _paged(get, path: str, params: list, max_pages: int) -> tuple:
    items, token = [], ""
    for _ in range(max_pages):
        page = await get(path, params + ([("page_token", token)] if token else []))
        page = page if isinstance(page, dict) else {}
        items += [i for i in page.get("items") or [] if isinstance(i, dict)]
        token = page.get("next_page_token") or ""
        if not token:
            return items, False
    return items, True


def _step(edge: dict, names: dict) -> dict:
    raw = edge.get("top_primitives")
    prim: list = raw if isinstance(raw, list) else []
    return {"from": names.get(edge.get("source_id"), ""), "to": names.get(edge.get("destination_id"), ""),
            "edge": str(edge.get("display_name") or edge.get("type") or ""),
            "role": str(edge.get("role_name") or ""),
            "permissions": [str(p) for p in prim[:PRIMITIVES]],
            "crosses_boundary": edge.get("crosses_security_boundary") is True}


def path_row(p: dict, names: dict) -> dict:
    edges = [e for e in _obj(p.get("subgraph")).get("edges") or [] if isinstance(e, dict)]
    return {"id": str(p.get("id") or ""), "version": str(p.get("current_version_timestamp") or ""),
            "source": names.get(p.get("source_id"), "") or str(p.get("source_id") or ""),
            "destination": names.get(p.get("destination_id"), "") or str(p.get("destination_id") or ""),
            "privilege": p.get("privilege"), "category": str(p.get("privilege_category") or ""),
            "type": str(p.get("type") or ""), "provider": str(p.get("provider") or ""),
            "escalation": p.get("privilege_escalation") is True,
            "lateral": p.get("lateral_movement") is True,
            "cross_provider": p.get("cross_provider") is True,
            "truncated": p.get("truncated") is True,
            "steps": [_step(e, names) for e in edges[:STEPS_PER_PATH]],
            "more_steps": max(0, len(edges) - STEPS_PER_PATH)}


def _order(p: dict) -> tuple:
    return (-(p["privilege"] if isinstance(p["privilege"], (int, float)) else -1),
            not p["escalation"], p["source"].lower())


def outside_part(state="ok", detail="", items=None, count=0, capped=False,
                 unconfirmed=0) -> dict:
    """Insights' paths into the section's scope whose destination is not one of its rows."""
    return {"state": state, "detail": detail, "items": items or [], "count": count,
            "capped": capped, "unconfirmed": unconfirmed,
            "min_privilege": OUTSIDE_MIN_PRIVILEGE}


def result(state="ok", detail="", provider="", rows=None, unmatched=None, ambiguous=None,
           capped=False, asked=0, outside=None) -> dict:
    rows = rows or {}
    if outside is None:
        outside = outside_part("unchecked" if state == "ok" else state, detail)
    return {"state": state, "detail": detail, "provider": provider, "matched_by": "name",
            "asked": asked, "matched": len(rows), "rows": rows,
            "unmatched": unmatched or [], "ambiguous": ambiguous or [], "capped": capped,
            "outside": outside}


def in_scope(node: dict, scope: str, scopes: set) -> bool:
    """Whether a destination node is in the section's scope: its scope or properties name
    it, or every node of the provider is in one workspace scope (so there is no other)."""
    return _scoped(node, scope) or len(scopes) <= 1


async def _outside(get, section: str, scope: str, index: dict, rows: set) -> tuple:
    """``(raw paths, capped, unconfirmed)``: escalation, lateral or cross-provider paths of
    privilege OUTSIDE_MIN_PRIVILEGE or more in the section's own provider and across
    providers, whose destination is a node of the section's scope and not a row."""
    providers, _ = await _paged(get, "/v1/path-providers", [("page_size", "100")], 5)
    ids = [p for p in (provider_for(section, providers),) if p]
    if any(_obj(p).get("id") == CROSS_DOMAIN for p in providers):
        ids.append(CROSS_DOMAIN)
    scopes = {str(n.get("workspace_scope") or "") for n in index.values()} - {""}
    kept, capped, unconfirmed, seen = [], False, 0, set()
    for pid in ids:
        got, more = await _paged(get, "/v1/paths", [
            ("provider[eq]", pid), ("privilege[gte]", str(OUTSIDE_MIN_PRIVILEGE)),
            ("sort", "privilege"), ("sort_direction", "desc"), ("page_size", "100")],
            MAX_PATH_PAGES)
        capped = capped or more
        for p in got:
            dest = index.get(p.get("destination_id"))
            if p.get("id") in seen or dest is None or dest["id"] in rows:
                continue
            if not (p.get("privilege_escalation") is True or p.get("lateral_movement") is True
                    or p.get("cross_provider") is True):
                continue
            if not in_scope(dest, scope, scopes):
                unconfirmed += 1
                continue
            seen.add(p.get("id"))
            kept.append(p)
    return kept, capped, unconfirmed


async def read(section: str, scope: str, names: list, *, get=None) -> dict:
    """The paths Insights found to each of ``names`` (a section's rows), keyed by
    :func:`row_key`. A failure is a state, never "no paths"."""
    if section not in SECTIONS:
        raise ValueError(f"section must be one of {', '.join(SECTIONS)}")
    names = list(dict.fromkeys(n for n in (str(x).strip() for x in names) if n))[:MAX_NAMES]
    if get is None:
        if not ins.configured():
            return result("not_configured", "Insights is not configured (Settings → "
                          "Integrations → Insights), so no path was read.", asked=len(names))
        get = ins.get
    try:
        providers, _ = await _paged(get, "/v1/node-providers", [("page_size", "100")], 5)
        provider = provider_for(section, providers)
        if not provider:
            return result("no_provider", "Insights has no " + {"aws": "AWS", "gcp": "GCP",
                          "entra": "Entra ID"}[section] + " provider on this site, so nothing "
                          "here can be matched.", asked=len(names))
        nodes, capped = await _paged(get, "/v1/nodes", [("provider[eq]", provider),
                                                        ("page_size", "100")], MAX_NODE_PAGES)
        matched, unmatched, ambiguous = match(names, nodes, scope)
        names_by_id = {n["id"]: str(n.get("display_name") or "") for n in nodes}
        by_dest: dict = {}
        ids = [n["id"] for n in matched.values()]
        for i in range(0, len(ids), BATCH):
            got, more = await _paged(get, "/v1/paths", [
                ("destination_id[in]", ",".join(ids[i:i + BATCH])),
                ("sort", "privilege"), ("sort_direction", "desc"), ("page_size", "100")],
                MAX_PATH_PAGES)
            capped = capped or more
            for p in got:
                by_dest.setdefault(p.get("destination_id"), []).append(p)
        # Paths into the scope that are not a row are their own part: a failure there
        # leaves the rows' paths.
        index = {n["id"]: n for n in nodes if n.get("id")}
        try:
            raw_out, out_capped, unconfirmed = await _outside(
                get, section, scope, index, {n["id"] for n in matched.values()})
            out_state, out_detail = "ok", ""
        except ins.InsightsError as exc:
            logger.info("Insights paths into the %s scope failed: %s", section, exc)
            raw_out, out_capped, unconfirmed, out_state, out_detail = [], False, 0, "error", str(exc)
        # Name the sources and steps that are not in this provider's index (cross-provider).
        unknown: set = set()
        for paths in list(by_dest.values()) + [raw_out]:
            for p in paths:
                unknown.add(p.get("source_id"))
                for e in _obj(p.get("subgraph")).get("edges") or []:
                    if isinstance(e, dict):
                        unknown.update((e.get("source_id"), e.get("destination_id")))
        missing = sorted(i for i in unknown if isinstance(i, str) and _ID.match(i)
                         and i not in names_by_id)
        for i in range(0, min(len(missing), 300), 100):
            got, _ = await _paged(get, "/v1/nodes", [("id[in]", ",".join(missing[i:i + 100])),
                                                     ("page_size", "100")], 1)
            names_by_id.update({n["id"]: str(n.get("display_name") or "") for n in got
                                if n.get("id")})
    except ins.InsightsError as exc:
        logger.info("Insights paths for %s failed: %s", section, exc)
        return result("error", str(exc), asked=len(names))
    rows = {}
    for key, node in matched.items():
        paths = sorted((path_row(p, names_by_id) for p in by_dest.get(node["id"], [])), key=_order)
        privs = [p["privilege"] for p in paths if isinstance(p["privilege"], (int, float))]
        rows[key] = {"node_id": node["id"], "node": str(node.get("display_name") or ""),
                     "true_privilege": node.get("true_privilege"),
                     "risk_score": node.get("risk_score"), "count": len(paths),
                     "max_privilege": max(privs) if privs else None,
                     "escalation": any(p["escalation"] for p in paths),
                     "lateral": any(p["lateral"] for p in paths),
                     "cross_provider": any(p["cross_provider"] for p in paths),
                     "paths": paths[:PATHS_PER_ROW]}
    items = sorted((path_row(p, names_by_id) for p in raw_out), key=_order)
    outside = outside_part(out_state, out_detail, items[:OUTSIDE_SHOWN], len(items), out_capped,
                           unconfirmed)
    return result("ok", "", provider, rows, unmatched, ambiguous, capped, len(names), outside)


# ── the AI explanation of one path, on request ─────────────────────────────────

_EXPLAINED: "OrderedDict[tuple, dict]" = OrderedDict()
EXPLAIN_CACHE = 500
EXPLAIN_TTL = 24 * 3600


async def explain(path_id: str, version: str = "", *, stream=None) -> dict:
    """``{text, cut, cached}`` for one path, from Insights' AI. Cached by ``(path_id,
    version)``: a changed path is explained again, an unchanged one costs nothing."""
    if not _ID.match(path_id or ""):
        raise ins.InsightsError("path_id must be a 32-character lowercase hex id")
    key = (path_id, str(version or "")[:64])
    hit = _EXPLAINED.get(key)
    if hit and time.monotonic() - hit["at"] < EXPLAIN_TTL:
        _EXPLAINED.move_to_end(key)
        return {"text": hit["text"], "cut": hit["cut"], "cached": True}
    text, cut = [], False
    async for line in (stream or ins.stream_explanation)("path_id", path_id):
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        if ev.get("type") == "text":
            text.append(str(ev.get("text") or ""))
        elif ev.get("type") == "end":
            cut = ev.get("stop_reason") == "max_tokens"
        elif ev.get("type") == "error":
            err = _obj(ev.get("error"))
            raise ins.InsightsError(str(err.get("message") or "The explanation failed."))
    body = "".join(text).strip()
    if not body:
        raise ins.InsightsError("Insights returned an empty explanation.")
    _EXPLAINED[key] = {"text": body, "cut": cut, "at": time.monotonic()}
    while len(_EXPLAINED) > EXPLAIN_CACHE:
        _EXPLAINED.popitem(last=False)
    return {"text": body, "cut": cut, "cached": False}
