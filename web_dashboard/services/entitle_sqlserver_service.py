"""A self-hosted SQL Server that Entitle governs (plan item E4).

Entitle's Microsoft SQL Server connector mints ephemeral logins, which needs a server-level
login that can grant ``sysadmin``. Every managed flavour (RDS, Azure SQL, Cloud SQL) refuses
that, so the connector is gated off for them (``clouddb_entitle``). A SQL Server the
dashboard runs itself has no such limit, so this deploys one as a Portainer stack and
registers it through the existing ``register_database(engine="sqlserver")``.

**Licence.** The image starts only with ``ACCEPT_EULA=Y``. That is Microsoft's licence
agreement, and this module never sets it for the operator: ``eula_accepted`` must be passed
true (the form's checkbox) or nothing is deployed. It uses the **Developer** edition,
licensed for non-production use, so this is a lab or demo pattern, not a place for real data.

The connector supports SQL Server 2017 and 2019 only, so the image is pinned to 2019.
The ``sa`` password is minted here, lives only in the stack's environment, and is held by the
registration's Terraform state for ``deregister``. SQL Server wants about 2 GB of memory.

Reachability is the operator's call, exactly as for :mod:`entitle_grafana_service`.
"""
import logging
import secrets
from typing import Optional

from . import config_service
from . import entitle_grafana_service as _grafana
from . import entitle_registration_service as ent
from . import portainer_service

logger = logging.getLogger(__name__)

STACK_NAME_DEFAULT = "sqlserver-entitle"
PORT_DEFAULT = 1433
IMAGE = "mcr.microsoft.com/mssql/server:2019-latest"
VERSION = "2019"


class SqlServerEntitleError(RuntimeError):
    """A refusal the operator can act on; the message is shown as the job's error."""


def compose_content(port: int = PORT_DEFAULT) -> str:
    """The stack. ``ACCEPT_EULA`` is the caller's explicit acceptance, passed as stack
    environment; the file itself accepts nothing."""
    return (
        "services:\n"
        "  mssql:\n"
        f"    image: {IMAGE}\n"
        "    restart: unless-stopped\n"
        "    ports:\n"
        f"      - \"{int(port)}:1433\"\n"
        "    environment:\n"
        "      ACCEPT_EULA: ${ACCEPT_EULA}\n"
        "      MSSQL_PID: Developer\n"
        "      MSSQL_SA_PASSWORD: ${MSSQL_SA_PASSWORD}\n"
        "    volumes:\n"
        "      - mssql-data:/var/opt/mssql\n"
        "volumes:\n"
        "  mssql-data: {}\n"
    )


def mint_password() -> str:
    """SQL Server refuses a weak ``sa`` password and then the container exits, so the
    complexity rule (8+ characters, three of four classes) is guaranteed, not hoped for."""
    return "Aa1-" + secrets.token_urlsafe(24)


def validate(*, stack_name: str, public_host: str, port: int, eula_accepted: bool) -> None:
    if not eula_accepted:
        raise SqlServerEntitleError(
            "The Microsoft SQL Server licence terms must be accepted before the container "
            "will start. Tick the box to accept them; nothing was deployed.")
    try:
        _grafana.validate(stack_name=stack_name, public_host=public_host, port=port)
    except _grafana.GrafanaEntitleError as exc:
        raise SqlServerEntitleError(str(exc)) from exc


def already_registered() -> Optional[str]:
    """A second deploy would overwrite the stored state and orphan the first integration."""
    return config_service.get("entitle_sqlserver_integration_id") or None


async def deploy_and_register(*, endpoint_id: int, stack_name: str, public_host: str,
                              port: int, private: bool, eula_accepted: bool,
                              progress=None) -> dict:
    """Deploy the stack, then register it. If registration fails the stack is left running
    and the error says so."""
    validate(stack_name=stack_name, public_host=public_host, port=port,
             eula_accepted=eula_accepted)
    existing = already_registered()
    if existing:
        raise SqlServerEntitleError(
            f"A SQL Server is already registered in Entitle (integration {existing}). "
            f"Retire it first; registering again would orphan that integration.")

    def _p(pct: int, msg: str) -> None:
        if progress:
            progress(pct, msg)

    password = mint_password()
    _p(15, f"Deploying SQL Server stack '{stack_name}' to Portainer…")
    stack = await portainer_service.deploy_stack(
        endpoint_id=endpoint_id, name=stack_name, compose_content=compose_content(port),
        env=[{"key": "ACCEPT_EULA", "value": "Y"},
             {"key": "MSSQL_SA_PASSWORD", "value": password}])
    config_service.set("entitle_sqlserver_stack_name", stack_name)
    config_service.set("entitle_sqlserver_endpoint_id", str(endpoint_id))

    _p(60, "Registering SQL Server in Entitle…")
    try:
        result = await ent.register_database(
            engine="sqlserver", name=f"SQL Server {stack_name}"[:50], host=public_host,
            port=port, username="sa", password=password, version=VERSION, private=private)
    except ent.EntitleRegistrationError as exc:
        raise SqlServerEntitleError(
            f"SQL Server stack '{stack_name}' is running, but registering it in Entitle "
            f"failed: {exc}") from exc
    config_service.set("entitle_sqlserver_integration_id", result.get("integration_id") or "")
    config_service.set("entitle_sqlserver_tfstate", result.get("tf_state_json") or "")
    return {
        "stack_id": stack.get("Id"),
        "stack_name": stack_name,
        "integration_id": result.get("integration_id") or "",
        "entitle_host": public_host,
        "entitle_port": port,
        "private": bool(private),
        "version": VERSION,
        "reachability": (
            "Registered through the Entitle agent." if private else
            f"Entitle's cloud dials {public_host}:{port} directly: that port must admit "
            f"Entitle's egress ranges (Settings → Entitle)."),
    }


async def retire(*, progress=None) -> dict:
    """Deregister the integration, then remove the stack; both reported, state kept if
    either half fails so the retry has its handle."""
    out: dict = {}
    state = config_service.get("entitle_sqlserver_tfstate")
    if state:
        try:
            await ent.deregister(state)
            out["integration"] = "removed"
        except Exception as exc:  # noqa: BLE001
            out["integration"] = f"NOT removed: {exc}"
    name = config_service.get("entitle_sqlserver_stack_name")
    eid = config_service.get("entitle_sqlserver_endpoint_id")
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
        for k in ("entitle_sqlserver_tfstate", "entitle_sqlserver_integration_id",
                  "entitle_sqlserver_stack_name", "entitle_sqlserver_endpoint_id"):
            config_service.set(k, "")
    return out
