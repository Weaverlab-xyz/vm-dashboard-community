"""Standing paths into admin that Entitle could make just-in-time (preview).

Joins two reads the Privileged access page already makes: Insights' paths into admin in
one section's scope (``insights_privileged.read``), and the privileged roles Entitle offers
on request (``entitle_privileged.read``). Each path is standing access that exists now; each
role is a way to get the same scope's admin for a while, with an approval. Where both exist,
the access can move to Entitle and the standing grant can go.

**Matched by scope, not by role.** Insights' destination is an identity that holds admin,
and Entitle's role is a grant on a resource; neither says which of the other it is. So a
role counts for a section's scope when its resource, external id or integration names the
scope (the AWS account, GCP project or Entra tenant). When the cloud has exactly one Entitle
integration and nothing names the scope, its roles are taken as this scope's and the card
says it assumed so.

**Standing only.** A row the page already marks *via Entitle* holds admin through an
Entitle grant, so its paths are not counted.

No call of its own: it reads only what the two sections read.
"""
from . import insights_privileged as ip

CLOUD = {"aws": "aws", "gcp": "gcp", "entra": "azure"}
SHOWN_ROLES = 10
SHOWN_PATHS = 50


def _low(v) -> str:
    return str(v or "").strip().lower()


def roles_for(section: str, scope: str, catalogue: dict) -> tuple:
    """``(roles, assumed)``: Entitle's requestable privileged roles for this scope."""
    cloud = CLOUD[section]
    roles = [r for r in catalogue.get("roles") or [] if r.get("cloud") == cloud
             and r.get("privileged") and r.get("requestable")]
    s = _low(scope)
    named = [r for r in roles if s and any(s in _low(r.get(k)) for k in
                                           ("resource", "external_id", "integration"))]
    if named:
        return named, False
    integrations = {i.get("name") for i in catalogue.get("integrations") or []
                    if i.get("cloud") == cloud}
    if len(integrations) == 1 and roles:
        return roles, True
    return [], False


def standing_paths(ins: dict, granted: set) -> list:
    """Insights' paths into admin in this scope, not through a row Entitle granted."""
    seen, out = set(), []
    for key, row in (ins.get("rows") or {}).items():
        if key in granted:
            continue
        for p in row.get("paths") or []:
            priv = p.get("privilege")
            if isinstance(priv, (int, float)) and priv >= ip.OUTSIDE_MIN_PRIVILEGE \
                    and p.get("id") not in seen:
                seen.add(p.get("id"))
                out.append({**p, "destination": p.get("destination") or row.get("node", "")})
    outside = ins.get("outside") or {}
    if outside.get("state") == "ok":
        for p in outside.get("items") or []:
            if p.get("id") not in seen:
                seen.add(p.get("id"))
                out.append(p)
    return sorted(out, key=ip._order)


def jit(section: str, scope: str, ins: dict, catalogue: dict, granted=()) -> dict:
    """The card's part: a state, the standing paths, and the roles Entitle offers here."""
    base = {"state": "ok", "detail": "", "paths": [], "count": 0, "roles": [],
            "role_count": 0, "assumed": False, "auto_approved": 0}
    if ins.get("state") != "ok":
        return {**base, "state": "unchecked", "detail": "Insights was not read."}
    if catalogue.get("state") != "ok":
        return {**base, "state": catalogue.get("state") or "error",
                "detail": catalogue.get("detail") or "Entitle was not read."}
    roles, assumed = roles_for(section, scope, catalogue)
    paths = standing_paths(ins, {ip.row_key(n) for n in granted})
    roles = sorted(roles, key=lambda r: (not r.get("auto_approves"), _low(r.get("name"))))
    return {**base, "paths": paths[:SHOWN_PATHS], "count": len(paths),
            "roles": [{k: r.get(k) for k in ("name", "resource", "integration", "workflow",
                                              "auto_approves")} for r in roles[:SHOWN_ROLES]],
            "role_count": len(roles), "assumed": assumed,
            "auto_approved": sum(1 for r in roles if r.get("auto_approves"))}
