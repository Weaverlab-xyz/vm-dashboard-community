"""Privileged access that can be requested through Entitle, on AWS, Azure and GCP.

The fourth section of the Privileged access page, and the *via Entitle* labels on the AWS
and GCP sections. Read-only, from Entitle's public API (each endpoint is documented as
administrator-only):

* ``GET /public/v1/integrations``: each integration, its application, whether it is
  requestable and its default workflow. The application name places it on a cloud;
* ``GET /public/v1/roles?integrationId=``: the roles in it, each ``requestable`` with the
  ``workflow`` that approves a request (``null`` means the integration's applies);
* ``GET /public/v1/policies`` then ``/policies/{id}``: what Entitle grants automatically, to
  which groups (``inGroups``), as ``roles`` and ``bundles``;
* ``GET /public/v1/permissions?integrationId=``: what is granted now, through
  ``entra_entitle.read``'s reading of it;
* ``GET /public/v1/users``: each user's ``risk`` and ``sensitivity``, which Entitle takes
  from Identity Security Insights (1 to 4; ``null`` is none or not assessed). Joined to who
  holds a privileged role now, by email.

**Two judgements are by name, and say so.** Entitle does not say which role is privileged,
so a role counts when its name or external id looks like an admin role
(:func:`is_privileged`). Its API does not return a workflow's steps either, so a workflow is
treated as *auto-approving* only when its name says so (:func:`auto_approves`). The page
shows every name, so a person can judge both.
"""
import logging
import re

from . import entitle_public_api as api
from . import entra_entitle

logger = logging.getLogger(__name__)

CLOUD_HINTS = (
    ("aws", ("aws", "amazon")),
    ("gcp", ("gcp", "google cloud")),
    ("azure", ("azure", "entra", "microsoft 365", "office 365")),
)
# A role whose external id is one of these is privileged whatever it is called.
PRIVILEGED_IDS = {"roles/owner", "roles/editor", "roles/resourcemanager.projectiamadmin",
                  "roles/iam.securityadmin",
                  "arn:aws:iam::aws:policy/administratoraccess",
                  "arn:aws:iam::aws:policy/iamfullaccess",
                  # Entra: Global Administrator and Privileged Role Administrator templates.
                  "62e90394-69f5-4237-9190-012177145e10",
                  "e8611ab8-c189-46e8-94e1-60213ab1f814"}
_PRIVILEGED_NAME = re.compile(
    r"admin|owner|^editor$|iamfullaccess|superuser|root", re.I)
_AUTO = re.compile(r"auto[\s_-]*approv|no[\s_-]*approv|automatic|self[\s_-]*approv", re.I)

MAX_ROLE_PAGES = 20
MAX_POLICIES = 50
MAX_USER_PAGES = 50          # 5,000 users
# Entitle's own bands: risk 3 to 4 is "Risky" (red), sensitivity 3 to 4 is "High".
RISKY = 3
SHOWN_RISKY = 50
_EXAMPLES = 5


def cloud_of(application: str) -> str:
    app = (application or "").lower()
    for cloud, hints in CLOUD_HINTS:
        if any(h in app for h in hints):
            return cloud
    return ""


def is_privileged(name: str, external_id: str = "") -> bool:
    return (external_id or "").strip().lower() in PRIVILEGED_IDS or \
        bool(_PRIVILEGED_NAME.search(name or ""))


def auto_approves(workflow: str) -> bool:
    return bool(_AUTO.search(workflow or ""))


def _obj(v) -> dict:
    return v if isinstance(v, dict) else {}


def _name(obj) -> str:
    return str(obj.get("name") or "") if isinstance(obj, dict) else ""


def _role_row(item: dict, integration: dict) -> dict:
    res = _obj(item.get("resource"))
    workflow = _name(item.get("workflow")) or integration["workflow"]
    name, ext = _name(item), str(item.get("externalId") or "")
    return {"id": str(item.get("id") or ""), "name": name, "external_id": ext,
            "resource": _name(res), "resource_type": str(res.get("type") or ""),
            "integration": integration["name"], "cloud": integration["cloud"],
            "requestable": item.get("requestable") is not False and integration["requestable"],
            "workflow": workflow, "workflow_inherited": not _name(item.get("workflow")),
            "auto_approves": auto_approves(workflow), "privileged": is_privileged(name, ext),
            "held_now": 0}


def _policy_row(body: dict, clouds: dict) -> dict:
    p = _obj(body.get("result")) or body
    roles = []
    for r in p.get("roles") or []:
        if not isinstance(r, dict):
            continue
        res = _obj(r.get("resource"))
        integ = _obj(res.get("integration"))
        cloud = clouds.get(str(integ.get("id") or "")) or cloud_of(_name(integ.get("application")))
        if cloud:
            roles.append({"name": _name(r), "resource": _name(res), "integration": _name(integ),
                          "cloud": cloud, "privileged": is_privileged(_name(r))})
    return {"id": str(p.get("id") or ""), "number": p.get("number"),
            "groups": [_name(g) for g in p.get("inGroups") or [] if isinstance(g, dict)],
            "roles": roles,
            "bundles": [_name(b) for b in p.get("bundles") or [] if isinstance(b, dict)]}


def reach_names(body: dict) -> list:
    """The groups Entitle's policies grant a privileged cloud role to, sorted."""
    if body.get("state") != "ok" or body.get("policies_state") != "ok":
        return []
    return sorted({g for p in body.get("policies") or [] if any(r["privileged"] for r in p["roles"])
                   for g in p["groups"] if g}, key=lambda g: (g.lower(), g))


# Directory providers that can count a group's people (``group_reach``), in the order
# they are asked.
REACH_PROVIDERS = ("entra_id", "okta", "google_workspace")


async def reach(body: dict, directories: list, call) -> dict:
    """How many people each of those groups reaches, counted in the registered Entra ID,
    Okta and Google Workspace directories (``call(row, "group_reach", names)``). The first
    directory that finds a group counts it. A directory's failure is reported, never a
    zero."""
    from .directory_service import DirectoryError
    names = reach_names(body)
    if not names:
        return {"state": "ok", "detail": "", "groups": {}, "errors": []}
    if not directories:
        return {"state": "unchecked", "groups": {}, "errors": [],
                "detail": "No Entra ID, Okta or Google Workspace directory is registered, so "
                          "the people these policies reach were not counted."}
    groups: dict = {}
    errors = []
    for row in directories:
        left = [n for n in names if groups.get(n, {}).get("state") != "ok"]
        if not left:
            break
        try:
            got = await call(row, "group_reach", left)
        except DirectoryError as exc:     # reported per directory, never a zero
            errors.append(f"{row.name}: {exc}")
            continue
        for n, g in got.items():
            if n not in left or not isinstance(g, dict):
                continue    # only what was asked, still uncounted
            if g.get("state") == "ok" or n not in groups:
                groups[n] = {**g, "directory": row.name}
    for n in names:
        groups.setdefault(n, {"state": "error" if errors else "not_found", "directory": ""})
    return {"state": "ok", "detail": "", "groups": groups, "errors": errors,
            "policy_examples": policy_examples(body, groups)}


def _people(g: dict) -> str:
    n = g["count"]
    return f"{'at least ' if g.get('at_least') else ''}{n} {'person' if n == 1 else 'people'}"


def policy_examples(body: dict, groups: dict) -> list:
    """The ``policy_privileged`` finding's examples with each group's count, widest first.
    A grant with no counted group goes last: unknown is not small."""
    rows = []
    for p in body.get("policies") or []:
        named = [g for g in p["groups"] if g]
        counted = [groups[g]["count"] for g in named
                   if (groups.get(g) or {}).get("state") == "ok"]
        names = ", ".join(f"{g} ({_people(groups[g])})"
                          if (groups.get(g) or {}).get("state") == "ok" else g
                          for g in named) or "no group named"
        for r in p["roles"]:
            if r["privileged"]:
                rows.append((-sum(counted) if counted else 1,
                             f"{r['integration']}: {r['name']} → {names}"))
    rows.sort(key=lambda x: x[0])     # stable: equal reach keeps the catalogue's order
    return [text for _, text in rows][:_EXAMPLES]


def users_part(state="unchecked", detail="", risky=None, count=0, assessed=0, users=0,
               truncated=False, ratings=None) -> dict:
    """Users Insights rates risky, each with the privileged roles they hold through Entitle.

    ``risky`` is the table (holders first, capped); ``ratings`` is every risky user by
    lowercased email, uncapped, for the risk badges on the other sections' rows."""
    return {"state": state, "detail": detail, "risky": risky or [], "count": count,
            "assessed": assessed, "users": users, "truncated": truncated,
            "threshold": RISKY, "ratings": ratings or {}}


def _rating(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 4 else None


def risky_users(users: list, held: list) -> dict:
    """Join Entitle's users (with Insights' ratings) to the privileged roles held now.

    ``held``: ``(email, integration, role, types)`` for each privileged role granted through
    Entitle (``jit`` or ``policy``). A user counts when their risk is RISKY or more."""
    holds: dict = {}
    for email, integration, role, types in held:
        holds.setdefault(_low(email), []).append(
            {"integration": integration, "role": role, "types": types})
    rows, assessed = [], 0
    for u in users:
        risk, sens = _rating(u.get("risk")), _rating(u.get("sensitivity"))
        if risk is not None or sens is not None:
            assessed += 1
        if risk is None or risk < RISKY:
            continue
        email = str(u.get("email") or "")
        name = " ".join(str(u.get(k) or "") for k in ("givenName", "familyName")).strip()
        rows.append({"email": email, "name": name or email, "risk": risk,
                     "sensitivity": sens, "holds": holds.get(_low(email), [])})
    rows.sort(key=lambda r: (not r["holds"], -r["risk"], -(r["sensitivity"] or 0),
                             r["email"].lower()))
    if users and not assessed:
        return users_part("unassessed", "Entitle returned no Insights rating for any of its "
                          f"{len(users)} users. Its Insights integration may be off for this "
                          "organization: it needs both on the same Pathfinder organization, and "
                          "a feature flag Entitle turns on.", users=len(users))
    ratings = {_low(r["email"]): {"risk": r["risk"], "sensitivity": r["sensitivity"]}
               for r in rows if r["email"]}
    return users_part("ok", "", rows[:SHOWN_RISKY], len(rows), assessed, len(users),
                      ratings=ratings)


def result(state="ok", detail="", integrations=None, roles=None, policies=None,
           policies_state="ok", truncated=False, users=None) -> dict:
    body = {"state": state, "detail": detail, "integrations": integrations or [],
            "roles": roles or [], "policies": policies or [],
            "policies_state": policies_state, "truncated": truncated,
            "users": users or users_part(state if state != "ok" else "unchecked", detail)}
    body["findings"], body["unchecked"] = findings(body)
    return body


async def read(*, cfg=None, tp=None) -> dict:
    """The catalogue: cloud integrations, their requestable roles, automatic policies, and
    how many of each role are held now. A failure is a state, never an empty catalogue."""
    if not api.configured(cfg):
        return result("not_configured", "Entitle is not configured (Settings → Integrations → "
                      "Entitle), so nothing requestable through it was read.")
    try:
        listed = await api.get_paged("/public/v1/integrations", what="integrations",
                                     cfg=cfg, tp=tp)
        integrations = []
        for i in listed:
            cloud = cloud_of(_name(i.get("application")))
            if cloud and i.get("id"):
                integrations.append({"id": str(i["id"]), "name": _name(i), "cloud": cloud,
                                     "application": _name(i.get("application")),
                                     "requestable": i.get("requestable") is not False,
                                     "workflow": _name(i.get("workflow"))})
        roles, truncated, held_privileged = [], False, []
        for integ in integrations:
            items = await api.get_paged("/public/v1/roles", {"integrationId": integ["id"]},
                                        what="roles", cfg=cfg, tp=tp, max_pages=MAX_ROLE_PAGES)
            truncated = truncated or len(items) >= MAX_ROLE_PAGES * api.PER_PAGE
            rows = [_role_row(r, integ) for r in items if r.get("id")]
            roles += rows
            held = await api.get_paged(entra_entitle.PATH, {"integrationId": integ["id"]},
                                       what="permissions", cfg=cfg, tp=tp,
                                       max_pages=entra_entitle.MAX_PAGES)
            counts: dict = {}
            privileged = {r["id"] for r in rows if r["privileged"]}
            for p in held:
                role = _obj(p.get("role"))
                rid = str(role.get("id") or "")
                counts[rid] = counts.get(rid, 0) + 1
                s = entra_entitle.summarize(p)
                managed = [t for t in s["types"] if t in entra_entitle.MANAGED]
                if (rid in privileged or is_privileged(s["role"], s["role_external_id"])) \
                        and managed and s["account_email"]:
                    held_privileged.append((s["account_email"], integ["name"], s["role"],
                                            managed))
            for r in rows:
                r["held_now"] = counts.get(r["id"], 0)
    except api.EntitleApiError as exc:
        logger.info("Entitle catalogue read failed: %s", exc)
        return result("error", str(exc))
    # Policies are their own part: a refusal there leaves the catalogue.
    policies, pstate = [], "ok"
    try:
        clouds = {i["id"]: i["cloud"] for i in integrations}
        index = await api.get_paged("/public/v1/policies", what="policies", cfg=cfg, tp=tp)
        for p in index[:MAX_POLICIES]:
            if p.get("id"):
                row = _policy_row(await api.get_one(f"/public/v1/policies/{p['id']}",
                                                    what="policy", cfg=cfg, tp=tp), clouds)
                if row["roles"]:
                    policies.append(row)
        truncated = truncated or len(index) > MAX_POLICIES
    except api.EntitleApiError as exc:
        logger.info("Entitle policies read failed: %s", exc)
        pstate = "error"
    # Users are their own part too: Insights' ratings are an extra, not the catalogue.
    try:
        users = await api.get_paged("/public/v1/users", what="users", cfg=cfg, tp=tp,
                                    max_pages=MAX_USER_PAGES)
        upart = risky_users(users, held_privileged)
        upart["truncated"] = len(users) >= MAX_USER_PAGES * api.PER_PAGE
    except api.EntitleApiError as exc:
        logger.info("Entitle users read failed: %s", exc)
        upart = users_part("error", str(exc))
    roles.sort(key=lambda r: (not r["privileged"], r["cloud"], r["integration"].lower(),
                              r["name"].lower()))
    return result("ok", "", integrations, roles, policies, pstate, truncated, upart)


# ── findings ───────────────────────────────────────────────────────────────────

FINDINGS = (
    ("auto_approved_privileged", "roles", "high",
     "Privileged roles that can be requested with an auto-approving workflow",
     "Judged by the workflow's name, because Entitle's API does not return its steps. Give "
     "each a workflow with an approver, or confirm in Entitle that this one has one."),
    ("policy_privileged", "policies", "high",
     "Privileged roles Entitle grants automatically, by policy",
     "A policy grant is standing privilege delivered through Entitle. Make the role "
     "requestable instead, unless the group is small and meant to hold it."),
    ("risky_privileged", "users", "high",
     "Risky users holding privileged access through Entitle",
     "Insights has an open detection of high or critical severity on each of these users, "
     "and Entitle has granted them a privileged role now. Review the detection in Insights, "
     "and revoke the grant in Entitle until it is resolved."),
    ("privileged_requestable", "roles", "info",
     "Privileged roles that can be requested",
     "The eligible side: each is approved by the workflow shown. Remove any no one should "
     "be able to ask for."),
)


def _hits(fid: str, body: dict) -> list:
    if fid == "auto_approved_privileged":
        return [f"{r['integration']}: {r['name']} — {r['workflow']}" for r in body["roles"]
                if r["privileged"] and r["requestable"] and r["auto_approves"]]
    if fid == "risky_privileged":
        return [f"{u['name']} (risk {u['risk']}): "
                + ", ".join(f"{h['integration']}: {h['role']}" for h in u["holds"])
                for u in body["users"]["risky"] if u["holds"]]
    if fid == "policy_privileged":
        return [f"{r['integration']}: {r['name']} → {', '.join(p['groups']) or 'no group named'}"
                for p in body["policies"] for r in p["roles"] if r["privileged"]]
    return [f"{r['integration']}: {r['name']}" for r in body["roles"]
            if r["privileged"] and r["requestable"]]


def findings(body: dict) -> tuple:
    found, unchecked = [], []
    for fid, need, severity, label, hint in FINDINGS:
        state = body["state"] if body["state"] != "ok" else (
            body["policies_state"] if need == "policies" else
            (body.get("users") or {}).get("state", "unchecked") if need == "users" else "ok")
        if state != "ok":
            unchecked.append({"id": fid, "label": label, "state": state})
            continue
        hit = _hits(fid, body)
        if hit:
            found.append({"id": fid, "label": label, "severity": severity, "hint": hint,
                          "count": len(hit), "examples": hit[:_EXAMPLES]})
    return found, unchecked


# ── via Entitle on the AWS and GCP sections ────────────────────────────────────

async def live(cloud: str, *, cfg=None, tp=None) -> dict:
    """Entitle's jit and policy grants in every integration on ``cloud``, as an
    ``entra_entitle.check`` dict: the same matching as the Entra cross-check."""
    if not api.configured(cfg):
        return entra_entitle.check("not_configured", "Entitle is not configured.")
    names, perms, truncated = [], [], False
    try:
        listed = await api.get_paged("/public/v1/integrations", what="integrations",
                                     cfg=cfg, tp=tp)
        for i in listed:
            if cloud_of(_name(i.get("application"))) != cloud or not i.get("id"):
                continue
            names.append(_name(i))
            items = await api.get_paged(entra_entitle.PATH, {"integrationId": str(i["id"])},
                                        what="permissions", cfg=cfg, tp=tp,
                                        max_pages=entra_entitle.MAX_PAGES)
            truncated = truncated or len(items) >= entra_entitle.MAX_PAGES * api.PER_PAGE
            perms += [r for r in map(entra_entitle.summarize, items)
                      if any(t in entra_entitle.MANAGED for t in r["types"])]
    except api.EntitleApiError as exc:
        logger.info("Entitle %s grants read failed: %s", cloud, exc)
        return entra_entitle.check("error", str(exc), names)
    return entra_entitle.check("ok", "", names, perms, truncated)


def _low(v) -> str:
    return str(v or "").strip().lower()


def _types(perms: list, people: set, roles: set) -> list:
    out: set = set()
    for p in perms:
        if {_low(p["account_email"]), _low(p["account"]), _low(p["account_euid"])} & people \
                and {_low(p["role"]), _low(p["role_external_id"])} & roles:
            out.update(t for t in p["types"] if t in entra_entitle.MANAGED)
    return sorted(out)


def annotate_gcp(body: dict, entitle: dict) -> dict:
    """A copy of a GCP body with each privileged grant Entitle made marked ``entitle``
    (same person by email, same role by id or title), and the findings redone."""
    import copy
    from . import gcp_privileged_access as gpa
    out, entitle = copy.deepcopy(body), dict(entitle)
    if entitle["state"] == "ok" and out.get("state") == "ok":
        for m in out["members"]["items"]:
            person = {_low(m["member"].split(":", 1)[-1])} - {""}
            for g in m["grants"]:
                title = gpa.PRIVILEGED.get(g["role"], "").split(" (")[0]
                types = _types(entitle["permissions"], person, {_low(g["role"]), _low(title)})
                if types:
                    g["entitle"] = types
                    entitle["matched"] += 1
            m["standing"] = any(not g["until"] and not g.get("entitle") for g in m["grants"])
        out["findings"], out["unchecked"] = gpa.findings(out)
    entitle.pop("permissions", None)
    out["entitle"] = entitle
    return out


def annotate_aws(body: dict, entitle: dict) -> dict:
    """A copy of an AWS body with each admin IAM user whose admin Entitle granted marked
    ``entitle``: same user (name or email) and a role named as one of the user's groups or
    admin policies. Narrow on purpose: an unmatched user stays a finding."""
    import copy
    from . import aws_privileged_access as apa
    out, entitle = copy.deepcopy(body), dict(entitle)
    if entitle["state"] == "ok" and out.get("state") == "ok":
        for u in out["users"]:
            names = {_low(g) for g in u.get("groups") or []}
            names |= {_low(why.split(" (")[0]) for why in u["admin"]}
            types = _types(entitle["permissions"], {_low(u["name"])} - {""}, names - {""})
            if types:
                u["entitle"] = types
                entitle["matched"] += 1
        out["findings"], out["unchecked"] = apa.findings(out)
    entitle.pop("permissions", None)
    out["entitle"] = entitle
    return out
