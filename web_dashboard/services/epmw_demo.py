"""EPM for Windows on the DEMO profile: this install's own ``epmw_*`` settings.

``epmw_service`` is deliberately blind to the install's settings, so that a POV can never
reach anyone's instance but its own tenant's. The demo profile is the one place that does want
"the instance this install is configured for", and this module is the only bridge: it reads
the three ``epmw_*`` settings, shapes them like a registry tenant and hands that to
``epmw_service.target_from_tenant``. Every call after that is the same code a POV runs.

Nothing here is reachable from a POV instance: the ``epmw_enabled`` flag is demo-only
(``feature_flags._DEMO_ONLY``), so the router that imports this is not mounted there.
"""
from __future__ import annotations

from types import SimpleNamespace

from ..config import settings
from . import config_service, epmw_service


def _cfg(key: str) -> str:
    val = config_service.get(key)
    if val not in (None, ""):
        return str(val)
    return str(getattr(settings, key, "") or "")


def target() -> epmw_service.Target:
    """The configured instance's ``Target``, or an :class:`EpmwError` naming what is missing."""
    tenant = SimpleNamespace(name="this install", base_url=_cfg("epmw_base_url"),
                             client_id=_cfg("epmw_client_id"),
                             secret=_cfg("epmw_client_secret"))
    return epmw_service.target_from_tenant(tenant)


def describe() -> dict:
    """What an operator needs to see, with no secret in it."""
    out = {"configured": False, "base": "", "problem": ""}
    try:
        out["base"] = target().base
        out["configured"] = True
    except epmw_service.EpmwError as exc:
        out["problem"] = str(exc)
    return out
