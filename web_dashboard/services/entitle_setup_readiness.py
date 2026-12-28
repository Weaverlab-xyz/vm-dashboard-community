"""A read-only check of the Entitle side of setup: is each integration the dashboard
relies on pinned, present in the tenant, and the kind of application we expect.

The dashboard pins an Entitle integration per cloud (``entitle_cloud_integration_<cloud>``)
and per managed directory, but the integrations themselves are made in Entitle by the
operator (the permissions involved are standing and high-privilege, so it is guided, never
automatic: docs/beyondtrust/entitle/guided-setup.md). This reads the tenant's integration
list and reports, for each pin, one of:

  ``ok``                 pinned, found in the tenant, application name looks right
  ``not_pinned``         nothing pinned (a cloud you do not use stays here, harmlessly)
  ``missing_in_tenant``  pinned, but the id is not in the tenant's list (deleted or wrong tenant)
  ``app_mismatch``       found, but its application name is not what that target usually is

``app_mismatch`` is a hint, not an error: the application name match is a substring hint and an
operator may pin anything. **No sync or health status is reported**: whether the list returns
one is unconfirmed, so nothing here claims an integration has synced.

Creates and changes nothing, in Entitle or the dashboard.
"""
import logging

from . import entitle_directory_link as link
from . import entitle_persona_bundles as bundles

logger = logging.getLogger(__name__)

# Application-name fragments that plausibly govern each cloud (ordering hints elsewhere).
CLOUD_HINTS = {"aws": ("aws", "amazon"), "azure": ("azure",),
               "gcp": ("gcp", "google"), "oci": ("oci", "oracle cloud")}

OK, NOT_PINNED, MISSING, MISMATCH = "ok", "not_pinned", "missing_in_tenant", "app_mismatch"


def _judge(pinned_id: str, by_id: dict, hints: tuple) -> dict:
    if not pinned_id:
        return {"status": NOT_PINNED, "integration_name": "", "application": ""}
    found = by_id.get(pinned_id)
    if not found:
        return {"status": MISSING, "integration_name": "", "application": ""}
    app = (found.get("application") or "")
    status = OK if any(h in app.lower() for h in hints) else MISMATCH
    return {"status": status, "integration_name": found.get("name") or "", "application": app}


def evaluate(*, cloud_pins: dict, directories: list, integrations: list) -> dict:
    """Pure: ``cloud_pins`` = {cloud: integration_id}; ``directories`` = [{id, name,
    provider, integration_id}]; ``integrations`` = [{id, name, application}]."""
    by_id = {i["id"]: i for i in integrations}
    clouds = []
    for cloud in bundles.CLOUDS:
        row = _judge((cloud_pins.get(cloud) or "").strip(), by_id, CLOUD_HINTS[cloud])
        clouds.append({"cloud": cloud, "integration_id": (cloud_pins.get(cloud) or "").strip(), **row})
    dirs = []
    for d in directories:
        hints = link.APPLICATION_HINTS.get(d["provider"], ())
        row = _judge((d.get("integration_id") or "").strip(), by_id, hints)
        dirs.append({"directory_id": d["id"], "name": d["name"], "provider": d["provider"],
                     "integration_id": (d.get("integration_id") or "").strip(), **row})
    problems = [r for r in clouds + dirs if r["status"] in (MISSING, MISMATCH)]
    return {"clouds": clouds, "directories": dirs, "attention": len(problems)}


def _directory_rows(db) -> list:
    from ..database import ManagedDirectory
    rows = db.query(ManagedDirectory).filter(ManagedDirectory.status != "deleted").all()
    return [{"id": r.id, "name": r.name, "provider": r.provider,
             "integration_id": r.entitle_integration_id or ""} for r in rows]


async def readiness(db) -> dict:
    """The check against the live tenant. Entitle unreadable is reported, not raised."""
    if not link.configured():
        return {"configured": False, "error": "", "clouds": [], "directories": [], "attention": 0}
    try:
        integrations = await link.list_integrations("")
    except link.EntitleLinkError as exc:
        return {"configured": True, "error": str(exc), "clouds": [], "directories": [],
                "attention": 0}
    out = evaluate(cloud_pins={c: v["integration_id"] for c, v in bundles.cloud_settings().items()},
                   directories=_directory_rows(db), integrations=integrations)
    return {"configured": True, "error": "", **out}
