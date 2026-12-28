"""Which active Entra role assignments Entitle granted, read-only.

Entitle's Microsoft 365 integration assigns an Entra role directly when a request is
approved and removes it when the grant ends, so Graph shows an ordinary *Assigned* role
with no end, which the permanent-privilege finding would count as standing access.
Entitle knows better, so this asks it.

Which integrations: the directory's pinned one (``ManagedDirectory.entitle_integration_id``,
usually Entitle's *Entra ID* integration) and, from ``GET /public/v1/integrations``, any whose
application looks like Entra or Microsoft 365. The roles are granted by Entitle's separate
*Microsoft 365 admin center* integration, so the pin alone would miss them. Then, for each,
``GET /public/v1/permissions?integrationId=<id>``, documented as administrator-only. Each permission names an ``account`` (``email``,
``euid``), a ``role`` (``name``, ``externalId``) and its ``types``:

  * ``jit``: granted through an access request;
  * ``policy``: granted by an automated policy;
  * ``external``: synced from Entra, which Entitle did not grant.

An assignment counts as Entitle's only for ``jit`` or ``policy``. ``external`` alone is
Entitle reporting what Entra already has, and stays a finding.

Entitle's permission carries no end date, so none is shown. An unpinned directory is not
checked: the pin is what says this directory is Entitle's. Nothing here sends anything but
a GET.
"""
import copy
import logging

from . import entitle_public_api as api

logger = logging.getLogger(__name__)

PATH = "/public/v1/permissions"
INTEGRATIONS = "/public/v1/integrations"
MANAGED = ("jit", "policy")
MAX_PAGES = 20
MAX_INTEGRATIONS = 5
# Application names (lowercased) of integrations that can hold an Entra role: the
# directory link's own hints, and Microsoft 365, whose admin center integration assigns
# directory roles.
APPLICATION_HINTS = ("azure active directory", "azure ad", "entra", "microsoft 365",
                     "office 365")


def _low(v) -> str:
    return str(v or "").strip().lower()


def summarize(p: dict) -> dict:
    account, role, types = p.get("account"), p.get("role"), p.get("types")
    account = account if isinstance(account, dict) else {}
    role = role if isinstance(role, dict) else {}
    types = types if isinstance(types, list) else []
    return {"id": p.get("permissionId") or "", "created": p.get("createdAt") or "",
            "account_email": account.get("email") or "", "account_euid": account.get("euid") or "",
            "account": account.get("name") or "", "role": role.get("name") or "",
            "role_external_id": role.get("externalId") or "",
            "types": sorted({str(t) for t in types}), "path": p.get("path") or ""}


def check(state: str, detail: str = "", integrations=None, permissions=None,
          truncated: bool = False) -> dict:
    return {"state": state, "detail": detail, "integrations": list(integrations or []),
            "permissions": permissions or [], "truncated": truncated, "matched": 0}


def _app(item: dict) -> str:
    app = item.get("application")
    return str((app.get("name") if isinstance(app, dict) else app) or "").lower()


def pick(integrations: list, pinned: str, pinned_name: str = "") -> list:
    """``[(id, name)]``: the pinned integration, then any that look like Entra or M365."""
    out = [(pinned, pinned_name or pinned)]
    for i in integrations:
        iid = str(i.get("id") or "")
        if iid and iid != pinned and any(h in _app(i) for h in APPLICATION_HINTS):
            out.append((iid, str(i.get("name") or iid)))
    return out[:MAX_INTEGRATIONS]


async def read(integration_id: str, integration_name: str = "", *, cfg=None, tp=None) -> dict:
    """Entitle-granted permissions in the integrations that can hold this directory's
    roles, or why there are none.

    States: ``not_linked`` (no integration pinned), ``not_configured`` (no Entitle API
    access set up), ``error`` (Entitle refused or failed: fixed text), ``ok``.
    """
    if not integration_id:
        return check("not_linked", "This directory is not linked to an Entitle integration "
                     "(Directories → the directory → Entitle).")
    if not api.configured(cfg):
        return check("not_configured", "Entitle is not configured, so its grants were not "
                     "checked.")
    names: list = []
    managed: list = []
    truncated = False
    try:
        listed = await api.get_paged(INTEGRATIONS, what="integrations", cfg=cfg, tp=tp)
        chosen = pick(listed, integration_id, integration_name)
        for iid, name in chosen:
            names.append(name)
            items = await api.get_paged(PATH, {"integrationId": iid}, what="permissions",
                                        cfg=cfg, tp=tp, max_pages=MAX_PAGES)
            truncated = truncated or len(items) >= MAX_PAGES * api.PER_PAGE
            for p in items:
                row = summarize(p)
                if any(t in MANAGED for t in row["types"]):
                    managed.append(row)
    except api.EntitleApiError as exc:
        logger.info("Entitle permissions read for %s failed: %s", integration_id, exc)
        return check("error", str(exc), names)
    return check("ok", "", names, managed, truncated=truncated)


def _match(row: dict, perms: list) -> list:
    """The Entitle types granting this assignment: same person and same role."""
    who = {_low(row.get("principal_id")), _low(row.get("principal_login")),
           _low(row.get("principal_mail"))} - {""}
    role = {_low(row.get("role_id")), _low(row.get("role"))} - {""}
    types: set = set()
    for p in perms:
        if ({_low(p["account_euid"]), _low(p["account_email"])} & who
                and {_low(p["role_external_id"]), _low(p["role"])} & role):
            types.update(t for t in p["types"] if t in MANAGED)
    return sorted(types)


def annotate(body: dict, entitle: dict) -> dict:
    """A copy of a governance body with Entitle's grants marked and the findings redone.

    A matched active row gets ``entitle`` (its managing types), and the permanent-
    privilege finding stops counting it. Unless the check is ``ok``, rows are left as
    they are, so nothing leaves the finding on a failed read.
    """
    from . import entra_governance
    out = copy.deepcopy(body)
    entitle = dict(entitle)
    active = out.get("active") or {}
    if entitle["state"] == "ok" and isinstance(active.get("items"), list):
        for row in active["items"]:
            types = _match(row, entitle["permissions"])
            if types:
                row["entitle"] = types
                entitle["matched"] += 1
        if all(isinstance(out.get(k), dict) and "state" in out[k]
               for k in ("active", "eligible", "policies")):
            out["findings"], out["unchecked"] = entra_governance.findings(out)
    # The page shows the outcome, not Entitle's whole list.
    entitle.pop("permissions", None)
    out["entitle"] = entitle
    return out
