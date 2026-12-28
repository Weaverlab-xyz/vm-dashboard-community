"""Entra ID privileged access, read-only: PIM role assignments and Conditional Access.

For one registered Entra directory (``ManagedDirectory`` with provider ``entra_id``),
through the directory's own Graph sign-in (``directory_idp.entra.auth_header``):

* **Active** role assignments — ``roleAssignmentScheduleInstances``: who holds a
  directory role now, whether it was assigned or activated through PIM, directly or
  through a group, and until when (no end is permanent).
* **Eligible** role assignments — ``roleEligibilityScheduleInstances``: who may
  activate a role through PIM, and until when.
* **Conditional Access** policies — name, state (on, off, report-only) and a summary of
  who and what each covers and what it requires.
* **Graph permissions that can grant privilege** — the service principals holding a
  Microsoft Graph *application* permission that lets them give themselves any role
  (:data:`SELF_GRANT`), from the Graph service principal's ``appRoleAssignedTo``.

Graph application permissions, admin-consented on the directory's app (or on the
dashboard's Azure identity for ``dashboard_azure``): ``RoleManagement.Read.Directory``
for the two role reads and the role names, ``Policy.Read.All`` for the policies,
``Application.Read.All`` for the Graph permission holders. The
names of the users and groups a policy includes or excludes come from ``User.Read.All``
and ``Group.Read.All``, which a registered directory already has. Nothing here writes:
every call is a GET.

**A refusal is never an empty list.** Each part has its own state:

* ``ok`` — listed;
* ``no_permission`` — Graph refused (HTTP 403) and the detail names the permission;
* ``unlicensed`` — the tenant has no licence for the feature: PIM needs Entra ID P2
  (or Governance), Conditional Access needs P1;
* ``error`` — anything else, with Graph's own short message.

A 401 is not a state: it propagates so ``directory_idp.call`` signs in again once.
Design: ``docs/design/identity-and-platform-gaps.md`` §3.6.
"""
import re

from .directory_idp.base import IdPError, checked_next, request

GRAPH_V1 = "https://graph.microsoft.com/v1.0"
_RM = f"{GRAPH_V1}/roleManagement/directory"
_CA = f"{GRAPH_V1}/identity/conditionalAccess/policies"

ROLE_PERMISSION = "RoleManagement.Read.Directory"
POLICY_PERMISSION = "Policy.Read.All"
APP_PERMISSION = "Application.Read.All"

# Microsoft Graph's own app id, the same in every tenant.
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
# Graph application permissions that let the app holding them make itself (or anything)
# privileged without a person: each is a documented path to Global Administrator.
SELF_GRANT = {
    "RoleManagement.ReadWrite.Directory":
        "assigns any directory role, Global Administrator included",
    "AppRoleAssignment.ReadWrite.All":
        "grants any app any Graph permission, the ones on this list included",
    "Application.ReadWrite.All":
        "adds a credential to any app, then signs in as it",
    "RoleAssignmentSchedule.ReadWrite.Directory":
        "creates active PIM role assignments, Global Administrator included",
    "RoleEligibilitySchedule.ReadWrite.Directory":
        "makes any principal eligible for any role in PIM",
}

# Rows per part. Graph pages at 100 or so; a tenant past this is told the list was cut.
MAX_ROWS = 2000
# Users and groups named in policies, looked up one by one. Past this, ids stay ids.
MAX_NAME_LOOKUPS = 100

_DEF_SELECT = "id,displayName,isBuiltIn,isPrivileged,templateId"
_PRINCIPAL_KINDS = {"user": "user", "group": "group", "servicePrincipal": "service principal"}

STATES = ("ok", "no_permission", "unlicensed", "error")


def _part(state="ok", detail="", items=None, truncated=False) -> dict:
    return {"state": state, "detail": detail, "items": items or [], "truncated": truncated}


def _graph_error(resp) -> tuple:
    """``(code, message)`` from a Graph error body, both possibly empty."""
    try:
        body = resp.json()
    except ValueError:          # not JSON (a gateway's HTML page): no code, no message
        return "", ""
    err = (body.get("error") if isinstance(body, dict) else None) or {}
    if not isinstance(err, dict):
        return "", ""
    return str(err.get("code") or ""), " ".join(str(err.get("message") or "").split())[:200]


def _licence(code: str, message: str) -> bool:
    text = f"{code} {message}".lower()
    return "licen" in text or "premium" in text


async def _list(header: str, url: str, params: dict, *, label: str, permission: str,
                licence: str) -> dict:
    """Every page of a Graph list, as one part. Raises only on a 401."""
    items, nxt, first = [], "", True
    while first or nxt:
        try:
            if first:
                resp = await request(f"Entra ID {label}", "GET", url,
                                     headers={"Authorization": header}, params=params,
                                     ok=(200, 400, 403))
            else:
                resp = await request(f"Entra ID {label}", "GET", checked_next(nxt, GRAPH_V1),
                                     headers={"Authorization": header}, ok=(200, 400, 403))
        except IdPError as exc:
            if "(HTTP 401)" in str(exc):
                raise
            return _part("error", str(exc), items)
        first = False
        if resp.status_code != 200:
            code, message = _graph_error(resp)
            if _licence(code, message):
                return _part("unlicensed",
                             f"This tenant is not licensed for {licence}"
                             + (f" — {message}" if message else "."))
            if resp.status_code == 403:
                return _part("no_permission",
                             f"Graph refused the {label} read. The directory's app needs the "
                             f"Graph application permission {permission}, admin-consented."
                             + (f" ({message})" if message else ""))
            return _part("error", f"Graph refused the {label} read (HTTP "
                                  f"{resp.status_code})" + (f" — {message}" if message else ""))
        body = resp.json() or {}
        items.extend(body.get("value") or [])
        nxt = body.get("@odata.nextLink") or ""
        if len(items) >= MAX_ROWS:
            return _part("ok", "", items[:MAX_ROWS], truncated=True)
    return _part("ok", "", items)


# ── role assignments ───────────────────────────────────────────────────────────

def _principal(p: dict) -> dict:
    p = p or {}
    kind = (p.get("@odata.type") or "").rsplit(".", 1)[-1]
    return {"principal_id": p.get("id") or "",
            "principal": p.get("displayName") or p.get("id") or "",
            "principal_login": p.get("userPrincipalName") or p.get("appId") or "",
            # A user's mail, which Graph returns on the expanded principal by default. It
            # differs from the UPN for guests (alice_example.com#EXT#@tenant) and wherever
            # sign-in names are not addresses; Entitle and Insights know people by email.
            "principal_mail": p.get("mail") or "",
            "principal_type": _PRINCIPAL_KINDS.get(kind, kind or "unknown")}


def _role_row(inst: dict, roles: dict, kind: str) -> dict:
    role = roles.get(inst.get("roleDefinitionId") or "") or {}
    end = inst.get("endDateTime") or ""
    row = {
        "kind": kind,
        "role_id": inst.get("roleDefinitionId") or "",
        "role": role.get("displayName") or inst.get("roleDefinitionId") or "",
        # None: Graph has no classification for this role, not "not privileged".
        "privileged": role.get("isPrivileged"),
        "built_in": bool(role.get("isBuiltIn")),
        "scope": inst.get("directoryScopeId") or "/",
        "member_type": inst.get("memberType") or "",
        "assignment_type": inst.get("assignmentType") or ("Eligible" if kind == "eligible" else ""),
        "start": inst.get("startDateTime") or "",
        "end": end,
        "permanent": not end,
    }
    row.update(_principal(inst.get("principal")))
    return row


def _role_order(row: dict) -> tuple:
    return (row["privileged"] is not True, not row["permanent"], row["role"].lower(),
            row["principal"].lower())


def _role_map(definitions: list) -> dict:
    """Role definition id → definition. Built-in roles' ids are their template ids, and
    Conditional Access names roles by template id, so both keys point at the role."""
    out = {}
    for d in definitions:
        for key in (d.get("id"), d.get("templateId")):
            if key:
                out[key] = d
    return out


async def read_roles(header: str) -> tuple:
    """``(active, eligible, role_map)``: two parts and the role names for policies."""
    defs = await _list(header, f"{_RM}/roleDefinitions", {"$select": _DEF_SELECT},
                       label="role definitions", permission=ROLE_PERMISSION,
                       licence="directory roles")
    if defs["state"] != "ok":
        # Without the definitions the rows have no role names, and the same permission
        # covers the schedule reads: say so once, on both.
        return defs, dict(defs), {}
    roles = _role_map(defs["items"])
    parts = []
    for kind, path in (("active", "roleAssignmentScheduleInstances"),
                       ("eligible", "roleEligibilityScheduleInstances")):
        part = await _list(header, f"{_RM}/{path}", {"$expand": "principal"},
                           label=f"{kind} role assignments", permission=ROLE_PERMISSION,
                           licence="Privileged Identity Management (Entra ID P2)")
        if part["state"] == "ok":
            part["items"] = sorted((_role_row(i, roles, kind) for i in part["items"]),
                                   key=_role_order)
        parts.append(part)
    return parts[0], parts[1], roles


# ── Conditional Access ────────────────────────────────────────────────────────

_STATE = {"enabled": "on", "disabled": "off", "enabledForReportingButNotEnforced": "report_only"}
_SPECIAL_USERS = {"All": "All users", "None": "No users",
                  "GuestsOrExternalUsers": "Guests and external users"}
_SPECIAL_APPS = {"All": "All cloud apps", "None": "No apps", "Office365": "Office 365",
                 "MicrosoftAdminPortals": "Microsoft admin portals"}
_GRANTS = {"mfa": "Require MFA", "block": "Block access",
           "compliantDevice": "Require a compliant device",
           "domainJoinedDevice": "Require a hybrid joined device",
           "approvedApplication": "Require an approved client app",
           "compliantApplication": "Require an app protection policy",
           "passwordChange": "Require a password change"}


def _ids(conditions: dict, *path) -> list:
    node = conditions or {}
    for key in path:
        node = (node or {}).get(key) or {}
    return list(node) if isinstance(node, list) else []


def _names(ids: list, names: dict, roles: dict, kind: str) -> list:
    out = []
    for i in ids:
        if kind == "user" and i in _SPECIAL_USERS:
            out.append(_SPECIAL_USERS[i])
        elif kind == "role":
            out.append((roles.get(i) or {}).get("displayName") or i)
        else:
            out.append(names.get(i) or i)
    return out


def _who(include: list, exclude: list) -> str:
    text = ", ".join(include) if include else "No one"
    return text + (f"; except {', '.join(exclude)}" if exclude else "")


def summarize(policy: dict, names: dict, roles: dict) -> dict:
    """One policy as rows the page shows, plus the ids a finding needs."""
    c = policy.get("conditions") or {}
    users = c.get("users") or {}
    inc = (_names(users.get("includeUsers") or [], names, roles, "user")
           + _names(users.get("includeGroups") or [], names, roles, "group")
           + _names(users.get("includeRoles") or [], names, roles, "role"))
    if users.get("includeGuestsOrExternalUsers"):
        inc.append("Guests and external users")
    exc = (_names(users.get("excludeUsers") or [], names, roles, "user")
           + _names(users.get("excludeGroups") or [], names, roles, "group")
           + _names(users.get("excludeRoles") or [], names, roles, "role"))
    if users.get("excludeGuestsOrExternalUsers"):
        exc.append("Guests and external users")

    apps = c.get("applications") or {}
    app_in = [_SPECIAL_APPS.get(a, a) for a in apps.get("includeApplications") or []]
    app_in += [f"user action: {a}" for a in apps.get("includeUserActions") or []]
    app_in += [f"authentication context: {a}"
               for a in apps.get("includeAuthenticationContextClassReferences") or []]
    app_out = [_SPECIAL_APPS.get(a, a) for a in apps.get("excludeApplications") or []]

    when = []
    client = [t for t in c.get("clientAppTypes") or [] if t != "all"]
    if client:
        when.append("client apps: " + ", ".join(client))
    platforms = _ids(c, "platforms", "includePlatforms")
    if platforms and platforms != ["all"]:
        when.append("platforms: " + ", ".join(platforms))
    locations = _ids(c, "locations", "includeLocations")
    if locations:
        loc_out = _ids(c, "locations", "excludeLocations")
        when.append("locations: " + ", ".join(locations)
                    + (f" except {len(loc_out)}" if loc_out else ""))
    for key, label in (("signInRiskLevels", "sign-in risk"), ("userRiskLevels", "user risk"),
                       ("servicePrincipalRiskLevels", "service principal risk")):
        if c.get(key):
            when.append(f"{label}: " + ", ".join(c[key]))

    g = policy.get("grantControls") or {}
    grants: list = [str(_GRANTS.get(x, x)) for x in g.get("builtInControls") or []]
    strength = (g.get("authenticationStrength") or {}).get("displayName")
    if strength:
        grants.append(f"Require authentication strength: {strength}")
    if g.get("termsOfUse"):
        grants.append("Require terms of use")
    joiner = " or " if (g.get("operator") or "").upper() == "OR" else " and "

    s = policy.get("sessionControls") or {}
    session = []
    freq = s.get("signInFrequency") or {}
    if freq.get("isEnabled"):
        session.append("sign-in frequency: " + (
            "every time" if freq.get("frequencyInterval") == "everyTime"
            else f"{freq.get('value')} {freq.get('type') or ''}".strip()))
    browser = s.get("persistentBrowser") or {}
    if browser.get("isEnabled"):
        session.append(f"persistent browser: {browser.get('mode')}")
    if (s.get("applicationEnforcedRestrictions") or {}).get("isEnabled"):
        session.append("app enforced restrictions")
    if (s.get("cloudAppSecurity") or {}).get("isEnabled"):
        session.append("app control")

    raw_state = policy.get("state") or ""
    return {
        "id": policy.get("id") or "",
        "name": policy.get("displayName") or policy.get("id") or "",
        "state": _STATE.get(raw_state, raw_state or "unknown"),
        "modified": policy.get("modifiedDateTime") or policy.get("createdDateTime") or "",
        "users": _who(inc, exc),
        "apps": _who(app_in, app_out),
        "conditions": "; ".join(when),
        "grant": joiner.join(grants) if grants else "",
        "session": "; ".join(session),
        "exclude_users": list(users.get("excludeUsers") or []),
        "exclude_groups": list(users.get("excludeGroups") or []),
        "include_roles": list(users.get("includeRoles") or []),
        "exclude_names": exc,
    }


def _name_ids(policies: list) -> list:
    """Users and groups named in any policy, specials and duplicates dropped."""
    seen, out = set(), []
    for p in policies:
        users = (p.get("conditions") or {}).get("users") or {}
        for kind, keys in (("users", ("includeUsers", "excludeUsers")),
                           ("groups", ("includeGroups", "excludeGroups"))):
            for key in keys:
                for i in users.get(key) or []:
                    if i in _SPECIAL_USERS or (kind, i) in seen:
                        continue
                    seen.add((kind, i))
                    out.append((kind, i))
    return out


async def _lookup_names(header: str, wanted: list) -> tuple:
    """``(names, note)``: display names for the first MAX_NAME_LOOKUPS ids. A refused or
    missing lookup leaves the id as it is; it is a label, not a finding."""
    names, missing = {}, 0
    for kind, oid in wanted[:MAX_NAME_LOOKUPS]:
        try:
            resp = await request("Entra ID name", "GET", f"{GRAPH_V1}/{kind}/{oid}",
                                 headers={"Authorization": header},
                                 params={"$select": "id,displayName"}, ok=(200, 403, 404))
        except IdPError as exc:
            if "(HTTP 401)" in str(exc):
                raise
            missing += 1
            continue
        if resp.status_code != 200:
            missing += 1
            continue
        names[oid] = (resp.json() or {}).get("displayName") or oid
    notes = []
    if len(wanted) > MAX_NAME_LOOKUPS:
        notes.append(f"{len(wanted) - MAX_NAME_LOOKUPS} users and groups in policies are "
                     "shown by id: past the lookup cap.")
    if missing:
        notes.append(f"{missing} users or groups in policies are shown by id: the lookup "
                     "was refused or they no longer exist.")
    return names, " ".join(notes)


async def read_policies(header: str, roles: dict) -> dict:
    part = await _list(header, _CA, {}, label="Conditional Access policies",
                       permission=POLICY_PERMISSION,
                       licence="Conditional Access (Entra ID P1)")
    if part["state"] != "ok":
        return part
    names, note = await _lookup_names(header, _name_ids(part["items"]))
    order = {"on": 0, "report_only": 1, "off": 2}
    part["items"] = sorted((summarize(p, names, roles) for p in part["items"]),
                           key=lambda p: (order.get(p["state"], 3), p["name"].lower()))
    part["detail"] = note
    return part


# ── Graph permissions that can grant privilege ─────────────────────────────────

async def read_graph_grants(header: str) -> dict:
    """The service principals holding a :data:`SELF_GRANT` Graph application permission,
    one row per principal and permission. Delegated grants act only with a signed-in
    user's own rights, so they are not listed."""
    kw = {"label": "Microsoft Graph app permissions", "permission": APP_PERMISSION,
          "licence": "service principals"}
    sp = await _list(header, f"{GRAPH_V1}/servicePrincipals",
                     {"$filter": f"appId eq '{GRAPH_APP_ID}'", "$select": "id,appRoles"}, **kw)
    if sp["state"] != "ok":
        return sp
    if not sp["items"]:
        return _part("error", "Graph has no Microsoft Graph service principal in this "
                              "tenant, so its permission holders cannot be listed.")
    graph = sp["items"][0]
    wanted = {r.get("id"): r.get("value") for r in graph.get("appRoles") or []
              if r.get("value") in SELF_GRANT}
    part = await _list(header, f"{GRAPH_V1}/servicePrincipals/{graph.get('id')}/appRoleAssignedTo",
                       {"$select": "principalId,principalDisplayName,principalType,appRoleId,"
                                   "createdDateTime"}, **kw)
    if part["state"] != "ok":
        return part
    rows = []
    for a in part["items"]:
        value = wanted.get(a.get("appRoleId"))
        if not value:
            continue
        rows.append({"principal_id": a.get("principalId") or "",
                     "principal": a.get("principalDisplayName") or a.get("principalId") or "",
                     # appRoleAssignment says "ServicePrincipal", "User", "Group".
                     "principal_type": {k.lower(): v for k, v in _PRINCIPAL_KINDS.items()}.get(
                         (a.get("principalType") or "").lower(),
                         a.get("principalType") or "unknown"),
                     "permission": value, "why": SELF_GRANT[value],
                     "since": a.get("createdDateTime") or ""})
    part["items"] = sorted(rows, key=lambda r: (r["principal"].lower(), r["permission"]))
    return part


# ── findings ───────────────────────────────────────────────────────────────────

# An emergency ("break-glass") account, by its name: there is no Graph property for it.
# Microsoft's guidance is that these hold Global Administrator permanently and are left out
# of Conditional Access, so the permanent-role finding skips them and the exclusion finding
# lists them for a person to confirm, rather than counting them as a fault.
BREAK_GLASS_RE = re.compile(r"break[\s_.-]*glass|emergency[\s_.-]*(access|admin|account)", re.I)
_EXAMPLES = 5

# (id, part it needs, severity, label, what to do)
FINDINGS = (
    ("permanent_privileged", "active", "high",
     "Privileged roles held permanently, not through PIM",
     "Make each an eligible assignment, so the role is activated when needed and expires. "
     "Break-glass accounts are left out of this count, and so is a role Entitle granted "
     "when the directory is linked to its Entitle integration. Unlinked, a live Entitle "
     "grant is counted here until Entitle removes it, because Entitle assigns the role "
     "directly."),
    ("report_only", "policies", "medium",
     "Conditional Access policies in report-only mode",
     "Report-only logs what the policy would do and enforces nothing. Turn it on, or "
     "delete it if it is no longer wanted."),
    ("self_grant", "graph_grants", "high",
     "Apps that can grant themselves any role",
     "Each holds a Microsoft Graph application permission that makes any principal "
     "privileged without a person, Global Administrator included, so a leaked secret or "
     "certificate of that app is a tenant takeover. Remove the permission, or replace it "
     "with a narrower one, and check who can manage the app's credentials."),
    ("break_glass_excluded", "policies", "info",
     "Enforced policies that exclude a break-glass account",
     "Expected for emergency access accounts. Confirm each is one, that it is monitored, "
     "and that nothing else is excluded under the same name."),
)


def is_break_glass(*names) -> bool:
    return any(BREAK_GLASS_RE.search(n or "") for n in names)


def _hits(fid: str, body: dict) -> list:
    if fid == "permanent_privileged":
        return [f"{r['role']} — {r['principal']}" for r in body["active"]["items"]
                if r["privileged"] is True and r["permanent"]
                and r["assignment_type"] != "Activated" and not r.get("entitle")
                and not is_break_glass(r["principal"], r["principal_login"])]
    if fid == "self_grant":
        return sorted({f"{r['principal']} — {r['permission']}"
                       for r in body["graph_grants"]["items"]})
    if fid == "report_only":
        return [p["name"] for p in body["policies"]["items"] if p["state"] == "report_only"]
    out = []
    for p in body["policies"]["items"]:
        named = [n for n in p["exclude_names"] if is_break_glass(n)]
        if p["state"] == "on" and named:
            out.append(f"{p['name']}: {', '.join(named)}")
    return out


def findings(body: dict) -> tuple:
    """``(findings, unchecked)``. A finding is counted only when the part it reads was
    listed; a refused or unlicensed part makes it *unchecked*, never zero."""
    found, unchecked = [], []
    for fid, part, severity, label, hint in FINDINGS:
        # A body from before a part existed (a cached read) leaves its finding unchecked.
        state = (body.get(part) or {}).get("state", "unchecked")
        if state != "ok":
            unchecked.append({"id": fid, "label": label, "state": state})
            continue
        hit = _hits(fid, body)
        if hit:
            found.append({"id": fid, "label": label, "severity": severity, "hint": hint,
                          "count": len(hit), "examples": hit[:_EXAMPLES]})
    return found, unchecked


async def read(header: str) -> dict:
    active, eligible, roles = await read_roles(header)
    policies = await read_policies(header, roles)
    graph_grants = await read_graph_grants(header)
    body = {"active": active, "eligible": eligible, "policies": policies,
            "graph_grants": graph_grants,
            "counts": {"active": len(active["items"]), "eligible": len(eligible["items"]),
                       "policies": len(policies["items"]),
                       "graph_grants": len(graph_grants["items"])}}
    body["findings"], body["unchecked"] = findings(body)
    return body
