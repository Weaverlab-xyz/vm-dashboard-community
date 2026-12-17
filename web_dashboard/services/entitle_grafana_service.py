"""A self-hosted Grafana that Entitle governs (plan item E10).

Deploys Grafana as a compose stack on a Portainer environment, then registers it as an
Entitle **Grafana** integration so access to it is requested and approved in Entitle.
It is the first application the dashboard stands up *for* Entitle to govern, rather than
registering something it built for another reason.

The stack's admin login is minted here and handed to Entitle as the integration's
credential (Entitle needs Grafana Admin + Organization Admin). It is shown nowhere and
stored nowhere but the stack's own environment; the registration's Terraform state
holds it for ``deregister``, like every other integration state.

Reachability is the operator's call and is NOT inferred: Entitle's cloud dials the
registered host:port directly unless ``private`` is set (then the Entitle agent does,
which is Kubernetes-only and needs ``entitle_agent_token_name``). A directly dialled
Grafana therefore needs its port open to Entitle's egress ranges
(:mod:`entitle_egress`); that firewall is the Portainer host's, not ours to edit here.
"""

import logging
import re
import secrets
from typing import Optional

from . import config_service
from . import entitle_registration_service as ent
from . import portainer_service

logger = logging.getLogger(__name__)

STACK_NAME_DEFAULT = "grafana-entitle"
GRAFANA_PORT_DEFAULT = 3000
GRAFANA_IMAGE = "grafana/grafana-oss:latest"

# A stack name Portainer and Docker both accept, and a host Entitle's connector wants.
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


class GrafanaEntitleError(RuntimeError):
    """A refusal the operator can act on; the message is shown as the job's error."""


def compose_content(port: int = GRAFANA_PORT_DEFAULT) -> str:
    """The stack. The admin password comes from the stack's environment, never the file."""
    return (
        "services:\n"
        "  grafana:\n"
        f"    image: {GRAFANA_IMAGE}\n"
        "    restart: unless-stopped\n"
        "    ports:\n"
        f"      - \"{int(port)}:3000\"\n"
        "    environment:\n"
        "      GF_SECURITY_ADMIN_USER: admin\n"
        "      GF_SECURITY_ADMIN_PASSWORD: ${GF_SECURITY_ADMIN_PASSWORD}\n"
        "      GF_USERS_ALLOW_SIGN_UP: \"false\"\n"
        "    volumes:\n"
        "      - grafana-data:/var/lib/grafana\n"
        "volumes:\n"
        "  grafana-data: {}\n"
    )


def validate(*, stack_name: str, public_host: str, port: int) -> None:
    if not _NAME_RE.match(stack_name or ""):
        raise GrafanaEntitleError(
            "Stack name must be lowercase letters, digits, '-' or '_' (max 63).")
    host = (public_host or "").strip()
    if not host or "://" in host or not _HOST_RE.match(host):
        raise GrafanaEntitleError(
            "Host must be the bare hostname or IP Entitle will dial (no scheme, port or path).")
    if not (1 <= int(port) <= 65535):
        raise GrafanaEntitleError("Port must be between 1 and 65535.")


def already_registered() -> Optional[str]:
    """The existing integration id, if any. A second deploy would overwrite the stored
    Terraform state and orphan the first integration, so it is refused instead."""
    return config_service.get("entitle_grafana_integration_id") or None


async def deploy_and_register(*, endpoint_id: int, stack_name: str, public_host: str,
                              port: int, private: bool, progress=None) -> dict:
    """Deploy the stack, then register it. If registration fails the stack is left
    running and the error says so, so the operator can fix reachability or the slug and
    retry registration rather than lose a working Grafana."""
    validate(stack_name=stack_name, public_host=public_host, port=port)
    existing = already_registered()
    if existing:
        raise GrafanaEntitleError(
            f"A Grafana is already registered in Entitle (integration {existing}). "
            f"Retire it first; registering again would orphan that integration.")

    def _p(pct: int, msg: str) -> None:
        if progress:
            progress(pct, msg)

    password = secrets.token_urlsafe(24)
    _p(15, f"Deploying Grafana stack '{stack_name}' to Portainer…")
    stack = await portainer_service.deploy_stack(
        endpoint_id=endpoint_id, name=stack_name, compose_content=compose_content(port),
        env=[{"key": "GF_SECURITY_ADMIN_PASSWORD", "value": password}])
    config_service.set("entitle_grafana_stack_name", stack_name)
    config_service.set("entitle_grafana_endpoint_id", str(endpoint_id))

    _p(60, "Registering Grafana in Entitle…")
    try:
        result = await ent.register_grafana(
            name=f"Grafana {stack_name}"[:50], host=public_host, port=port,
            username="admin", password=password, private=private)
    except ent.EntitleRegistrationError as exc:
        raise GrafanaEntitleError(
            f"Grafana stack '{stack_name}' is running, but registering it in Entitle "
            f"failed: {exc}") from exc
    config_service.set("entitle_grafana_integration_id", result.get("integration_id") or "")
    config_service.set("entitle_grafana_tfstate", result.get("tf_state_json") or "")
    return {
        "stack_id": stack.get("Id"),
        "stack_name": stack_name,
        "integration_id": result.get("integration_id") or "",
        "entitle_host": public_host,
        "entitle_port": port,
        "private": bool(private),
        "reachability": (
            "Registered through the Entitle agent." if private else
            f"Entitle's cloud dials {public_host}:{port} directly: that port must admit "
            f"Entitle's egress ranges (Settings → Entitle)."),
    }


async def retire(*, progress=None) -> dict:
    """Deregister the integration, then remove the stack. Both best-effort and reported:
    a half-removed Grafana must not look removed."""
    out: dict = {}
    state = config_service.get("entitle_grafana_tfstate")
    if state:
        try:
            await ent.deregister(state)
            out["integration"] = "removed"
        except Exception as exc:  # noqa: BLE001
            out["integration"] = f"NOT removed: {exc}"
    name = config_service.get("entitle_grafana_stack_name")
    eid = config_service.get("entitle_grafana_endpoint_id")
    if name and eid:
        try:
            for st in await portainer_service.list_stacks(int(eid)):
                if st.get("Name") == name:
                    await portainer_service.delete_stack(int(st["Id"]), int(eid))
                    out["stack"] = "removed"
                    break
            else:
                out["stack"] = "not found (already gone)"
        except Exception as exc:  # noqa: BLE001
            out["stack"] = f"NOT removed: {exc}"
    if "NOT removed" not in str(out):
        for k in ("entitle_grafana_tfstate", "entitle_grafana_integration_id",
                  "entitle_grafana_stack_name", "entitle_grafana_endpoint_id"):
            config_service.set(k, "")
    return out
