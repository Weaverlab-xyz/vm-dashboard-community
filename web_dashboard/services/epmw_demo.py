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

from ..config import settings
from . import config_service, epmw_service


def _cfg(key: str) -> str:
    val = config_service.get(key)
    if val not in (None, ""):
        return str(val)
    return str(getattr(settings, key, "") or "")


class _Tenant:
    """This install's settings shaped like a registry tenant, so ``epmw_service`` and
    ``pov_epmw_policy`` run the same code a POV runs. ``option`` reads ``epmw_<key>``."""
    name = "this install"

    def __init__(self):
        self.base_url = _cfg("epmw_base_url")
        self.client_id = _cfg("epmw_client_id")
        self.secret = _cfg("epmw_client_secret")
        self.install_key = _cfg("epmw_install_key")

    def option(self, key: str) -> str:
        return _cfg(f"epmw_{key}")


def tenant() -> _Tenant:
    return _Tenant()


def target() -> epmw_service.Target:
    """The configured instance's ``Target``, or an :class:`EpmwError` naming what is missing."""
    return epmw_service.target_from_tenant(tenant())


def enrollment() -> tuple[str, str]:
    """``(msiexec arguments, installation key)`` from this install's settings, or an
    :class:`EpmwError`. Called only at bundle assembly, so the key is never in a request,
    a response or a job row."""
    return epmw_service.enrollment_arguments(tenant())


def describe() -> dict:
    """What an operator needs to see, with no secret in it."""
    out = {"configured": False, "base": "", "problem": "", "install_ready": False,
           "write_ready": False}
    try:
        out["base"] = target().base
        out["configured"] = True
    except epmw_service.EpmwError as exc:
        out["problem"] = str(exc)
    t = tenant()
    try:
        epmw_service.enrollment_arguments(t)
        out["install_ready"] = True
    except epmw_service.EpmwError:
        pass
    out["write_ready"] = bool(t.option("policy_id").strip()
                              and t.option("assignable_groups").strip())
    return out
