"""
Azure service wrapper.
All blocking SDK calls are run via _to_thread() — Azure's OWN bounded pool, not the
event loop's shared default executor — to keep the FastAPI event loop free AND stop a
slow Azure starving the other providers. Same pattern as services/aws_service.py; see
services/cloud_executor.py.

Azure credentials (Client ID, Client Secret, Tenant ID, Subscription ID) are
fetched from BeyondTrust Password Safe at runtime via btapi_service.get_ps_secret().
Credentials are cached in memory after the first successful fetch so Password
Safe is only called once per server lifetime. Call invalidate_credentials() to
force a refresh (e.g. after credential rotation).
"""
import asyncio
import hashlib
import json
import logging
import re
import time
import uuid
from typing import Optional

from . import cloud_executor, region_catalog

logger = logging.getLogger(__name__)

try:
    # Unused here, but part of the availability check: no azure-identity means no Azure.
    from azure.identity import ClientSecretCredential  # noqa: F401
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.compute.models import (
        VirtualMachine, HardwareProfile, StorageProfile, ImageReference,
        OSDisk, DiskCreateOptionTypes, OSProfile, LinuxConfiguration,
        SshConfiguration, SshPublicKey, NetworkProfile, NetworkInterfaceReference,
        WindowsConfiguration, SecurityProfile, UefiSettings, RunCommandInput,
    )
    from azure.mgmt.network import NetworkManagementClient
    from azure.mgmt.network.models import (
        NetworkInterface, NetworkInterfaceIPConfiguration,
        PublicIPAddress, PublicIPAddressSku,
    )
    from azure.mgmt.containerinstance import ContainerInstanceManagementClient
    from azure.mgmt.containerinstance.models import (
        ContainerGroup, Container, ResourceRequirements,
        ResourceRequests, OperatingSystemTypes,
        EnvironmentVariable, AzureFileVolume, Volume, VolumeMount,
    )
    from azure.mgmt.storage import StorageManagementClient
    # Import from the .resources submodule, not the top-level namespace: azure-mgmt-resource
    # 26.0.0 dropped the convenience re-export of ResourceManagementClient from
    # `azure.mgmt.resource`, so the bare import fails (ImportError) on any build that floats
    # to 26.x — which silently disabled the *entire* Azure SDK here. The .resources path has
    # existed across all supported versions, so this works on old and new alike.
    from azure.mgmt.resource.resources import ResourceManagementClient
    from azure.core.exceptions import ResourceNotFoundError
    from azure.keyvault.secrets import SecretClient
    _azure_available = True
except ImportError as e:
    logger.error("Failed to import Azure SDK: %s", e, exc_info=True)
    _azure_available = False


class AzureError(Exception):
    """Raised when an Azure operation fails."""


async def _to_thread(fn, /, *args, **kwargs):
    """Run a blocking Azure SDK call on Azure's own thread pool.

    Translates the executor's refusals into AzureError so every existing ``except
    AzureError`` — which is what turns a failure into a 503 or an unavailable tile —
    keeps working unchanged. Anything the SDK itself raises propagates untouched.
    """
    try:
        return await cloud_executor.run("azure", fn, *args, **kwargs)
    except cloud_executor.CloudCallError as exc:
        raise AzureError(str(exc)) from exc


def vnet_of_subnet(subnet_id: str) -> str:
    """The VNet ARM id a subnet ARM id belongs to, lower-cased, or "".

    ``/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/
    subnets/x`` → ``/subscriptions/s/resourcegroups/rg/providers/microsoft.network/
    virtualnetworks/v``. ARM ids are case-insensitive, so the stored form is lower-case."""
    sid = (subnet_id or "").strip().lower()
    cut = sid.find("/subnets/")
    head = sid[:cut] if cut > 0 else ""
    return head if "/virtualnetworks/" in head else ""


def _os_type_str(val) -> str:
    """Normalize Azure SDK os_type — newer SDK versions return plain strings, older return enums."""
    if val is None:
        return "Linux"
    return val.value if hasattr(val, "value") else str(val)


def _require_azure():
    if not _azure_available:
        raise AzureError(
            "Azure SDK not installed. Run: pip install azure-identity "
            "azure-mgmt-compute azure-mgmt-network azure-mgmt-resource "
            "azure-mgmt-containerinstance"
        )


# ── Credential cache ──────────────────────────────────────────────────────────

# Credentials by the material they were built from: (client_id, secret, tenant, sub).
# A dict, not one slot: with wlc_azure_everyday_source = federation the request path and
# a job in the same process use different credentials, and a single slot would rebuild
# each on every alternation and drop its token cache. Bounded, oldest out.
_cred_cache: dict = {}
_CRED_CACHE_MAX = 4


def _resolve_azure_credentials_sync() -> tuple:
    """(client_id, client_secret, tenant_id, subscription_id, source), or the dynamic tier.

    Split out of :func:`_ensure_creds` and synchronous so the Workload Credentials rung —
    which may block on an HTTP mint — can be pushed off the event loop by the caller.
    Returns ``(None, ..., None)`` when Azure is not on the dynamic tier, and the caller
    falls through to the static ladder.
    """
    from . import workload_credential_lease as leases
    if (leases.dynamic_enabled("azure") and leases.everyday_from_federation("azure")
            and leases.default_purpose("azure") != leases.PURPOSE_PROVISION):
        return _everyday_federation()
    try:
        quad = leases.azure_credentials()
    except leases.LeaseUnavailable as exc:
        # Mirrors aws_service._aws_kwargs, which has wrapped this since the dynamic tier
        # landed. Unwrapped, LeaseUnavailable is not an AzureError, so it escapes every
        # route's `except AzureError` as a bare 500 — no 503, and therefore no credential
        # banner on the Azure page at all. A deployment that had deliberately retired its
        # static key would look generically broken, with the one sentence explaining why
        # visible only in the container log.
        raise AzureError(
            "Azure is configured to use BeyondTrust Workload Credentials, but no "
            "credential could be issued: %s" % exc) from exc
    if not quad:
        return (None, None, None, None, "")
    return (quad["client_id"], quad["client_secret"], quad["tenant_id"],
            quad["subscription_id"], "Workload Credentials")


def _everyday_federation() -> tuple:
    """The everyday credential when it is the dashboard's SPIFFE identity.

    **Fails closed.** If federation is not usable this raises rather than falling back to
    the lease: the lease is the privileged credential, and handing it to the request path
    because the everyday one broke is exactly what this mode exists to stop.
    """
    from ..config import settings
    from . import cloud_federation, config_service
    why = cloud_federation.reason("azure")
    if why:
        raise AzureError(
            "Azure's everyday credential is the dashboard's SPIFFE identity "
            "(wlc_azure_everyday_source = federation), but federation is not usable: "
            f"{why}. Workload Credentials is used only inside jobs.")
    return ((config_service.get("azure_client_id") or settings.azure_client_id),
            None,
            (config_service.get("azure_tenant_id") or settings.azure_tenant_id),
            (config_service.get("azure_subscription_id") or settings.azure_subscription_id),
            cloud_federation.SOURCE)


async def _ensure_creds() -> tuple:
    """Return (ClientSecretCredential, subscription_id).

    Priority: Workload Credentials lease → config_service (DB / wizard) → env vars →
    BeyondTrust Password Safe.

    **The cache is keyed on the credential material, not merely on being populated.**
    It used to rebuild only when explicitly invalidated, which was survivable while every
    source was long-lived but is wrong for a minted credential that expires in 1–24 hours:
    the process would pin a dead secret until restart, and `invalidate_credentials()` is
    process-local so a sibling gunicorn worker would keep its own dead copy regardless.
    Comparing the material means a rotated or re-minted credential is picked up on the
    next call, and it fixes wizard rotation for free.
    """
    _require_azure()

    # Off the event loop, on AZURE's pool rather than the shared default executor: the
    # dynamic rung is a memo hit in the common case, but a cold start mints over HTTP, and
    # saturating the shared 8-slot pool is the outage test_cloud_executor exists to
    # prevent.
    from ..config import settings
    from . import config_service
    client_id, client_secret, tenant_id, sub_id, source = await _to_thread(
        _resolve_azure_credentials_sync)

    if not client_id:
        # Config_service (DB) takes precedence; fall back to env vars via settings.
        client_id     = config_service.get("azure_client_id")     or settings.azure_client_id
        client_secret = config_service.get("azure_client_secret") or settings.azure_client_secret
        tenant_id     = config_service.get("azure_tenant_id")     or settings.azure_tenant_id
        sub_id        = config_service.get("azure_subscription_id") or settings.azure_subscription_id

        from . import cloud_federation
        if client_id and client_secret and tenant_id and sub_id:
            source = "config store / env vars"
        elif client_id and tenant_id and sub_id and cloud_federation.active("azure"):
            # No secret: the dashboard's own SPIFFE identity, presented as a client
            # assertion against the app registration's federated credential.
            source = cloud_federation.SOURCE
        elif settings.password_safe_enabled:
            from . import btapi_service
            try:
                client_id     = await btapi_service.get_ps_secret(settings.azure_client_id_secret_title)
                client_secret = await btapi_service.get_ps_secret(settings.azure_client_secret_secret_title)
                tenant_id     = await btapi_service.get_ps_secret(settings.azure_tenant_id_secret_title)
                sub_id        = await btapi_service.get_ps_secret(settings.azure_subscription_id_secret_title)
            except Exception as e:
                raise AzureError(
                    "Azure credentials not configured. Complete the setup wizard, "
                    "set AZURE_CLIENT_ID/SECRET/TENANT_ID/SUBSCRIPTION_ID in .env, "
                    f"or configure BeyondTrust Password Safe lookup (error: {e})."
                ) from e
            source = "Password Safe"
        else:
            raise AzureError(
                "Azure credentials not configured. Complete the setup wizard or "
                "set AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_TENANT_ID, and "
                "AZURE_SUBSCRIPTION_ID in your .env file."
            )

    key = (client_id, client_secret, tenant_id, sub_id)
    cred = _cred_cache.get(key)
    if cred is None:
        from . import cloud_federation
        try:
            cred = cloud_federation.azure_credential(tenant_id, client_id, client_secret)
        except cloud_federation.FederationError as exc:
            raise AzureError(str(exc)) from exc
        while len(_cred_cache) >= _CRED_CACHE_MAX:
            _cred_cache.pop(next(iter(_cred_cache)))
        _cred_cache[key] = cred
        logger.info("Azure credentials loaded from %s.", source)
    return cred, sub_id


def invalidate_credentials() -> None:
    """Force re-fetch of Azure credentials on next call (use after credential rotation).

    Still called from the setup wizard. Largely redundant now that _ensure_creds compares
    the material — and it always was process-local, so it never reached a sibling worker.
    Kept because clearing on an explicit save is cheap and makes the intent obvious.
    """
    _cred_cache.clear()
    logger.info("Azure credential cache cleared.")


# The well-known AAD server application that AKS AAD-integration tokens target;
# kubelogin requests a token for `<server-id>/.default`. This is the default when
# the kubeconfig's exec block doesn't carry an explicit --server-id.
AKS_AAD_SERVER_APP_ID = "6dae42f8-4368-4678-94ff-3960e28e3630"

# The well-known AAD *client* application kubelogin uses for interactive (device-code
# / browser) AKS sign-in as a real person. First-party and present in every tenant —
# `az aks get-credentials` writes this same id into the exec block.
AKS_AAD_CLIENT_APP_ID = "80faf920-1908-4b52-b5ef-a8e7bedfc67a"


def aks_get_token(server_id: str = AKS_AAD_SERVER_APP_ID) -> str:
    """Mint a short-lived AAD bearer token for an AKS cluster — the server-side
    equivalent of ``kubelogin get-token`` (which an AAD-integrated AKS kubeconfig
    invokes via an exec block). Lets a transient kubectl/helm container authenticate
    to AKS without ``kubelogin``/``az`` in the container, mirroring
    :func:`aws_service.eks_get_token`. Synchronous (called from the sync runner
    kubeconfig prep): builds the credential straight from config/env. Falls back to
    the cached async-loaded credential if the config path is incomplete."""
    _require_azure()
    from ..config import settings
    from . import config_service
    # The dynamic tier first. Already synchronous here, so no thread hop is needed — and
    # missing this rung is how the k8s runner path would silently keep using a static
    # credential the operator had retired, since this function deliberately does not go
    # through _ensure_creds.
    client_id, client_secret, tenant_id, _sub, _src = _resolve_azure_credentials_sync()
    if not client_id:
        client_id     = config_service.get("azure_client_id")     or settings.azure_client_id
        client_secret = config_service.get("azure_client_secret") or settings.azure_client_secret
        tenant_id     = config_service.get("azure_tenant_id")     or settings.azure_tenant_id
    from . import cloud_federation
    if client_id and tenant_id and (client_secret or cloud_federation.active("azure")):
        cred = cloud_federation.azure_credential(tenant_id, client_id, client_secret)
    elif _cred_cache:
        cred = next(reversed(_cred_cache.values()))
    else:
        raise AzureError("Azure credentials not configured for AKS token minting")
    return cred.get_token(f"{server_id}/.default").token


# ── AKS data-plane authorisation (Azure RBAC for Kubernetes) ──────────────────
# Every cluster this dashboard builds sets ``azure_rbac_enabled``, which hands
# Kubernetes API *authorisation* for a Microsoft Entra principal to Azure role
# assignments. Two things follow, and both read as something else:
#
#   * "Azure Kubernetes Service Cluster User Role" is a CONTROL-plane role — it lets
#     an identity fetch a kubeconfig and nothing more. An identity holding only that
#     authenticates to the API server perfectly and is then refused every verb.
#   * the refusal quotes Azure, not Kubernetes: "User does not have access to the
#     resource in Azure. Update role assignment to allow access."
#
# The four data-plane roles below are the ones that grant Kubernetes verbs. Reader
# and Writer may be assigned at ``<cluster id>/namespaces/<name>`` scope, which is
# how a single-namespace consumer (the Password Safe token rotator) gets exactly the
# namespace it works in. GUIDs are well-known and identical in every tenant.
AKS_RBAC_ROLE_IDS = {
    # read-only, and deliberately NOT Secrets
    "reader": "7f6c6a51-bcf8-42ba-9220-52d62157d7db",
    # read/write most objects incl. secrets/* and serviceaccounts/*, no roles/bindings
    "writer": "a7ffa36f-339b-4b5c-8bdf-e2c188b2c0eb",
    # writer + roles/rolebindings within the scope
    "admin": "3498e952-d568-435e-9b2c-8d77e338d7f7",
    # cluster-wide super-user
    "clusteradmin": "b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b",
}

_ARM = "https://management.azure.com"


def aks_cluster_resource_id(subscription_id: str, resource_group: str,
                            cluster_name: str) -> str:
    """The ARM id of an AKS cluster — the scope every data-plane role assignment
    hangs off (append ``/namespaces/<name>`` to narrow one to a namespace)."""
    if not (subscription_id and resource_group and cluster_name):
        raise AzureError(
            "an AKS resource id needs a subscription id, a resource group and the "
            "cluster name")
    return (f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}"
            f"/providers/Microsoft.ContainerService/managedClusters/{cluster_name}")


async def _arm_token(credential) -> str:
    # get_token blocks on the sync azure-identity credential, so it goes through
    # _to_thread onto Azure's own pool. The shared default executor is what this
    # module's shim exists to keep off — test_cloud_executor enforces it by source.
    return (await _to_thread(credential.get_token, f"{_ARM}/.default")).token


async def aks_azure_rbac_enabled(resource_group: str, cluster_name: str) -> Optional[bool]:
    """Whether the cluster delegates Kubernetes authorisation to Azure RBAC.

    ``None`` when it could not be determined — callers must not read that as False.
    The property is spelled ``enableAzureRBAC`` over ARM and ``enableAzureRbac`` by
    the CLI, so both spellings are accepted; keying on one would quietly report every
    cluster as not using Azure RBAC.
    """
    import httpx
    credential, subscription = await _ensure_creds()
    token = await _arm_token(credential)
    url = (f"{_ARM}{aks_cluster_resource_id(subscription, resource_group, cluster_name)}"
           f"?api-version=2023-10-01")
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
    if resp.status_code != 200:
        logger.warning("AKS %s: could not read aadProfile (%s): %s",
                       cluster_name, resp.status_code, resp.text[:300])
        return None
    aad = ((resp.json().get("properties") or {}).get("aadProfile") or {})
    for key in ("enableAzureRBAC", "enableAzureRbac"):
        if key in aad:
            return bool(aad[key])
    return False


# ── Consumption budgets (services/provider_budget.py decides WHAT) ────────────
# Subscription-scoped, and create-or-update in one verb: a PUT is the whole write surface,
# so there is no separate create call and no "does it exist" race between checking and
# writing. The GET exists only so the caller can DESCRIBE the change before making it.
_BUDGETS_API_VERSION = "2023-05-01"


def _budget_url(sub_id: str, name: str) -> str:
    return (f"{_ARM}/subscriptions/{sub_id}/providers/Microsoft.Consumption"
            f"/budgets/{name}?api-version={_BUDGETS_API_VERSION}")


def _notification_key(threshold) -> str:
    """Azure keys notifications by name inside the budget, so the name has to be derived
    rather than invented: pushing a changed threshold under a new key would leave the old
    notification in place and the budget would alert twice."""
    return f"Actual_GreaterThan_{int(threshold)}_Percent"


def _from_azure(props: dict, name: str) -> dict:
    """An Azure budget in the provider-neutral shape ``provider_budget.diff`` compares."""
    notes = list((props.get("notifications") or {}).values())
    first = notes[0] if notes else {}
    return {
        "name": name,
        "limit": float(props.get("amount") or 0),
        # Consumption budgets are denominated in the subscription's billing currency and
        # the API does not echo it. Reported as the caller's own value rather than
        # guessed, so `diff` never shows a currency change that is not real.
        "currency": props.get("currency") or "",
        "time_unit": (props.get("timeGrain") or "Monthly").upper(),
        "threshold_percent": int(float(first.get("threshold") or 0)),
        "emails": sorted(first.get("contactEmails") or []),
    }


async def get_budget(name: str, currency_hint: str = ""):
    """The named subscription budget in the neutral shape, or ``None`` when absent.

    Absent is an ANSWER — the caller is deciding between create and update — so a 404 is
    not an error here, exactly as on the AWS side.

    ``currency_hint`` fills a field Azure does not return. A Consumption budget is
    denominated in the subscription's own billing currency: the dashboard cannot set it
    and the API does not echo it, so it is not a field this manages. Reporting the
    caller's value keeps ``provider_budget.diff`` from showing a currency change on every
    single read — a phantom edit that would make an unchanged budget look like it needed
    pushing.
    """
    import httpx
    cred, sub_id = await _ensure_creds()
    token = (await _to_thread(cred.get_token, f"{_ARM}/.default")).token
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(_budget_url(sub_id, name),
                                    headers={"Authorization": f"Bearer {token}"})
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
    except httpx.HTTPError as e:
        raise AzureError(f"Could not read Azure budget '{name}': {e}") from e
    body = resp.json() or {}
    out = _from_azure(body.get("properties") or {}, name)
    if not out["currency"]:
        out["currency"] = currency_hint or ""
    return out


def _budget_body(want: dict, start_date: str = "") -> dict:
    """The Consumption budget document.

    Notifications take **contactEmails** — a plain list of addresses. `contactGroups`
    (action group resource ids) and `contactRoles` are alternatives, not requirements;
    an earlier note in this tree claimed action groups were the only option and sent the
    reader looking for plumbing they do not need.
    """
    props = {
        "category": "Cost",
        "amount": want["limit"],
        "timeGrain": (want.get("time_unit") or "MONTHLY").capitalize(),
        "notifications": {
            _notification_key(want["threshold_percent"]): {
                "enabled": True,
                "operator": "GreaterThan",
                "threshold": want["threshold_percent"],
                "contactEmails": list(want["emails"]),
                "thresholdType": "Actual",
            }
        },
    }
    if start_date:
        # Only on CREATE. Azure requires a start date and refuses one in the past, but a
        # monthly budget that reset in a prior month must not be re-dated on every push —
        # doing so would restart its accumulated period and silence an alert that had
        # already fired.
        props["timePeriod"] = {"startDate": start_date}
    return {"properties": props}


async def put_budget(want: dict, start_date: str = "") -> None:
    """Create or update the subscription budget. One PUT; the API is create-or-update."""
    import httpx
    cred, sub_id = await _ensure_creds()
    token = (await _to_thread(cred.get_token, f"{_ARM}/.default")).token
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.put(
                _budget_url(sub_id, want["name"]),
                json=_budget_body(want, start_date),
                headers={"Authorization": f"Bearer {token}",
                         "Content-Type": "application/json"})
        resp.raise_for_status()
    except httpx.HTTPError as e:
        raise AzureError(f"Could not write Azure budget '{want.get('name')}': {e}") from e


async def subscription_id() -> str:
    """The subscription these credentials belong to — the budget's scope."""
    _cred, sub_id = await _ensure_creds()
    return sub_id


_GRAPH = "https://graph.microsoft.com"


def _jwt_claims(token: str) -> dict:
    """The claims of a JWT, unverified. Returns {} rather than raising.

    The missing signature check is not a shortcut: the only tokens passed here are ones
    this process has just obtained from Microsoft's own token endpoint, over TLS, with
    its own client secret. Reading a claim out of that is not a trust decision about a
    caller, and there is no caller. Never use this on a token that arrived from outside.
    """
    import base64
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)     # JWT strips base64url padding
        return json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
    except Exception:  # noqa: BLE001 — a malformed token is "unknown", never fatal
        return {}


async def own_identity() -> dict:
    """``{"oid", "appid", "tid"}`` for the credential this dashboard authenticates with.

    ``oid`` is the SERVICE PRINCIPAL's object id in this tenant. That is the value an
    Azure role assignment binds to, and it is a **different GUID from ``appid``** — the
    application (client) id that gets configured and that appears as a Password Safe
    functional account's username. Going from appid to oid normally means a Microsoft
    Graph lookup, but a token issued TO a principal states its oid outright, so for our
    OWN identity the answer costs nothing and needs no directory permission at all.

    Empty strings when the claim is absent; callers treat that as "could not tell".
    """
    credential, _sub = await _ensure_creds()
    claims = _jwt_claims(await _arm_token(credential))
    return {"oid": str(claims.get("oid") or ""),
            "appid": str(claims.get("appid") or claims.get("azp") or ""),
            "tid": str(claims.get("tid") or "")}


async def service_principal_object_id(app_id: str) -> str:
    """The object id for an application (client) id, via Microsoft Graph. "" if unknown.

    Best-effort on purpose. This needs an *application* permission with admin consent
    (``Application.Read.All`` or ``Directory.Read.All``); the dashboard's registration is
    ARM-scoped and does not have it unless somebody granted it. A 403/401 here is a
    missing consent rather than a defect, and every caller has another route to the same
    answer, so this degrades to "" instead of raising — otherwise adding it would turn a
    working path into a broken one for every tenant without Graph consent.
    """
    import httpx
    app_id = (app_id or "").strip()
    if not app_id:
        return ""
    credential, _sub = await _ensure_creds()
    try:
        token = (await _to_thread(credential.get_token, f"{_GRAPH}/.default")).token
        url = (f"{_GRAPH}/v1.0/servicePrincipals(appId='{app_id}')"
               "?$select=id,appId,displayName")
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code == 200:
            return str(resp.json().get("id") or "")
        logger.info("Graph lookup for appId %s returned %s — no directory permission, "
                    "most likely", app_id, resp.status_code)
    except Exception as exc:  # noqa: BLE001
        logger.info("Graph lookup for appId %s failed: %s", app_id, exc)
    return ""


async def ensure_role_assignment(*, scope: str, role: str, principal_id: str,
                                 principal_type: str = "ServicePrincipal") -> dict:
    """Idempotently assign ``role`` on ``scope`` to ``principal_id``.

    ``role`` is a key of :data:`AKS_RBAC_ROLE_IDS` or any built-in/custom role
    definition GUID. The assignment name is derived from (scope, principal, role), so
    the PUT is an upsert and a repeat is free — no listing, no search.

    Returns ``{"created": bool, "name": str, "scope": str}``. Needs
    ``Microsoft.Authorization/roleAssignments/write`` (User Access Administrator or
    RBAC Administrator) on the scope; a 403 here is the dashboard's own credential
    being unable to delegate, which is worth saying rather than retrying.
    """
    import httpx
    from . import azure_role_rules as rules
    key = (role or "").strip().lower().replace(" ", "")
    role_id = AKS_RBAC_ROLE_IDS.get(key, (role or "").strip())
    if not rules.is_guid(role_id):
        raise AzureError(
            f"unknown role {role!r} — expected a role definition GUID or one of "
            f"{', '.join(sorted(AKS_RBAC_ROLE_IDS))}")
    if not scope:
        raise AzureError("a role assignment needs a scope")
    try:
        # An application (client) id here is accepted by ARM and grants NOTHING — the
        # assignment binds to the object id. Same trap as the rotator's oid config.
        principal_id = rules.check_principal(principal_id)
    except rules.AzureRoleRuleError as exc:
        raise AzureError(str(exc)) from exc
    credential, subscription = await _ensure_creds()
    token = await _arm_token(credential)
    name = rules.assignment_name(scope, principal_id, role_id)
    url = f"{_ARM}{rules.assignment_path(scope, name)}?api-version=2022-04-01"
    # A role definition id is subscription-qualified, and it must be the subscription
    # the SCOPE lives in — not necessarily the credential's default one.
    parts = scope.strip("/").split("/")
    if len(parts) > 1 and parts[0].lower() == "subscriptions":
        subscription = parts[1]
    body = {"properties": {
        "roleDefinitionId": rules.role_definition_id(subscription, role_id),
        "principalId": principal_id,
        # Stated explicitly: without it ARM resolves the principal through Graph and a
        # service principal it cannot read 400s with "principal not found".
        "principalType": principal_type,
    }}
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.put(url, json=body,
                                headers={"Authorization": f"Bearer {token}"})
    if resp.status_code in (200, 201):
        return {"created": True, "name": name, "scope": scope, "role_id": role_id}
    if resp.status_code == 409 and "RoleAssignmentExists" in resp.text:
        # An equivalent assignment exists under a different name (someone made it by
        # hand, or at a wider scope). Nothing to do, and not a failure.
        return {"created": False, "name": name, "scope": scope, "role_id": role_id}
    raise AzureError(
        f"role assignment failed ({resp.status_code}): {resp.text[:400]}")


def _get_compute(cred, sub_id):
    return ComputeManagementClient(cred, sub_id)


def _get_network(cred, sub_id):
    return NetworkManagementClient(cred, sub_id)


def _get_aci(cred, sub_id):
    return ContainerInstanceManagementClient(cred, sub_id)


def _get_resource(cred, sub_id):
    return ResourceManagementClient(cred, sub_id)


# ── Key Vault ─────────────────────────────────────────────────────────────────

def _normalize_pem(value: str) -> str:
    """Normalize line endings; reflow single-line PEM blobs from KV portal copy/paste."""
    value = (value or "").replace("\\n", "\n").replace("\r\n", "\n").replace("\r", "\n").strip()
    if "\n" not in value and value.startswith("-----BEGIN"):
        header_end = value.index("-----", 5) + 5
        footer_start = value.rindex("-----END")
        header = value[:header_end]
        body_raw = value[header_end:footer_start].strip()
        footer = value[footer_start:].strip()
        body_b64 = "".join(body_raw.split())
        body = "\n".join(body_b64[i:i + 64] for i in range(0, len(body_b64), 64))
        value = f"{header}\n{body}\n{footer}\n"
    return value


def _clean_ssh_public_key(value: str) -> str:
    """Flatten an SSH public key to a single line. Azure's `key_data` accepts
    one OpenSSH public-key entry (`algorithm blob [comment]`); embedded CR/LF
    or stray whitespace can cause the VM agent to reject the key."""
    if not value:
        return ""
    flat = value.replace("\r", "").replace("\n", "").strip()
    return " ".join(flat.split())


def _ssh_key_breadcrumbs(value: str) -> dict:
    """Non-sensitive structured info about an SSH public key for log lines.
    Identifies the algorithm + comment + a sha256 prefix so two log lines
    can be cross-referenced ("did the same key reach the cloud API as was
    fetched from the secret?") without writing the key blob to disk."""
    if not value:
        return {"algo": "(empty)", "len": 0, "comment": "(none)", "sha256_12": "—"}
    parts = value.split(None, 2)
    return {
        "algo": parts[0] if parts else "(empty)",
        "len": len(value),
        "comment": parts[2] if len(parts) >= 3 else "(none)",
        "sha256_12": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12],
    }


def _get_ssh_key_from_vault_sync(cred, vault_url: str, secret_name: str) -> str:
    """Fetch a secret value from Azure Key Vault (blocking)."""
    client = SecretClient(vault_url=vault_url, credential=cred)
    raw = client.get_secret(secret_name).value or ""
    value = _normalize_pem(raw)
    lines = value.splitlines()
    logger.info(
        "SSH key from Key Vault '%s': total_chars=%d, lines=%d, first_line=%r, last_line=%r",
        secret_name, len(value), len(lines),
        lines[0] if lines else "", lines[-1] if lines else "",
    )
    return value


async def get_ssh_key_from_vault(vault_url: str, secret_name: str) -> str:
    """Retrieve the SSH public key from Azure Key Vault using the cached credential."""
    try:
        cred, _ = await _ensure_creds()
        return await _to_thread(
            _get_ssh_key_from_vault_sync, cred, vault_url, secret_name
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(
            f"Failed to retrieve '{secret_name}' from Key Vault: {e}"
        ) from e


def _list_kv_secret_names_sync(cred, vault_url: str) -> list:
    client = SecretClient(vault_url=vault_url, credential=cred)
    return sorted(p.name for p in client.list_properties_of_secrets())


async def list_kv_secret_names(vault_url: str) -> list:
    """Return every Key Vault secret name — candidate set for the per-launch
    SSH-key-secret override picker."""
    try:
        cred, _ = await _ensure_creds()
        return await _to_thread(_list_kv_secret_names_sync, cred, vault_url)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to list Key Vault secrets: {e}") from e


def _get_ssh_keypair_from_vault_sync(cred, vault_url: str, secret_name: str) -> dict:
    """Fetch a unified keypair secret expected to be JSON `{public_key, private_key}`.

    Returns `{'public_key': str|None, 'private_key': str|None}`. On parse failure or
    non-JSON content, returns `{None, None}` — callers must NEVER receive raw secret
    material when the structure is unrecognized (would leak the private key to the
    public-key consumer). Uses `strict=False` so unescaped control chars (real newlines
    in PEM bodies) are tolerated.
    """
    client = SecretClient(vault_url=vault_url, credential=cred)
    raw = (client.get_secret(secret_name).value or "").strip()
    if not raw.startswith("{"):
        logger.warning(
            "SSH keypair secret '%s' is not a JSON object — ignoring. "
            "Use legacy single-purpose secret names if you intend to store a raw key.",
            secret_name,
        )
        return {"public_key": None, "private_key": None}
    try:
        data = json.JSONDecoder(strict=False).decode(raw)
    except json.JSONDecodeError as e:
        logger.warning(
            "SSH keypair secret '%s' looks like JSON but failed to parse (%s). "
            "Store the value as JSON with `public_key` and `private_key` string fields.",
            secret_name, e,
        )
        return {"public_key": None, "private_key": None}
    if not isinstance(data, dict):
        logger.warning(
            "SSH keypair secret '%s' parsed as %s, not an object — ignoring.",
            secret_name, type(data).__name__,
        )
        return {"public_key": None, "private_key": None}
    pub = _clean_ssh_public_key(data.get("public_key") or "")
    priv = _normalize_pem(data.get("private_key") or "")
    pub_crumbs = _ssh_key_breadcrumbs(pub)
    logger.info(
        "SSH keypair from Key Vault '%s': pub algo=%s len=%d sha256_12=%s comment=%r, priv_chars=%d",
        secret_name, pub_crumbs["algo"], pub_crumbs["len"], pub_crumbs["sha256_12"],
        pub_crumbs["comment"], len(priv),
    )
    return {"public_key": pub or None, "private_key": priv or None}


async def get_ssh_keypair_from_vault(vault_url: str, secret_name: str) -> dict:
    """Retrieve the unified SSH keypair JSON secret from Azure Key Vault.

    Returns dict with keys 'public_key' and 'private_key' (either may be None).
    """
    try:
        cred, _ = await _ensure_creds()
        return await _to_thread(
            _get_ssh_keypair_from_vault_sync, cred, vault_url, secret_name
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(
            f"Failed to retrieve keypair '{secret_name}' from Key Vault: {e}"
        ) from e


async def _resolve_azure_ssh_key(
    vault_url: str,
    unified_secret_name: str,
    legacy_secret_name: str,
    *,
    field: str,
) -> str:
    """Resolution: if unified keypair secret is configured, use it exclusively.
    Otherwise fall back to legacy single-purpose secret. Never silently fall
    through from unified → legacy when both reference the same vault, since the
    legacy raw-string fetcher would expose the entire JSON value (including the
    private key) to a public-key consumer.
    `field` is 'public_key' or 'private_key'."""
    if not vault_url:
        raise AzureError("Azure Key Vault URL not configured.")
    if unified_secret_name:
        keypair = await get_ssh_keypair_from_vault(vault_url, unified_secret_name)
        value = keypair.get(field)
        if value:
            return value
        raise AzureError(
            f"Unified keypair secret '{unified_secret_name}' is missing the "
            f"'{field}' field, or its value is not valid JSON. Update the secret "
            f'to JSON like {{"public_key": "ssh-rsa ...", "private_key": "-----BEGIN ..."}}, '
            f"or clear AZURE_SSH_KEYPAIR_SECRET_NAME to use the legacy "
            f"single-purpose secret name."
        )
    if legacy_secret_name:
        return await get_ssh_key_from_vault(vault_url, legacy_secret_name)
    legacy_var = (
        "AZURE_SSH_KEY_SECRET_NAME" if field == "public_key"
        else "AZURE_SSH_PRIVATE_KEY_SECRET_NAME"
    )
    raise AzureError(
        "Azure SSH keypair not configured. Set AZURE_SSH_KEYPAIR_SECRET_NAME "
        f"(preferred, JSON with public_key/private_key fields) or legacy {legacy_var}."
    )


async def resolve_azure_ssh_public_key(
    vault_url: str, unified_secret_name: str, legacy_secret_name: str = ""
) -> str:
    """Return the SSH public key, preferring the unified keypair secret."""
    return await _resolve_azure_ssh_key(
        vault_url, unified_secret_name, legacy_secret_name, field="public_key"
    )


async def resolve_azure_ssh_private_key(
    vault_url: str, unified_secret_name: str, legacy_secret_name: str = ""
) -> str:
    """Return the SSH private key, preferring the unified keypair secret."""
    return await _resolve_azure_ssh_key(
        vault_url, unified_secret_name, legacy_secret_name, field="private_key"
    )


def verify_ssh_keypair(public_key: str, private_key: str) -> dict:
    """Verify that an SSH public key matches an SSH/PEM private key.

    Returns ``{"matches": bool, "derived_public_key": str|None, "error": str|None}``.
    `derived_public_key` is the OpenSSH public-key string derived from the
    private key — surfaced so callers can show the operator both keys
    side-by-side when a mismatch is detected. Issue #7: deploys had no way to
    catch a stale-pair unified KV secret (operator updated the private_key
    field but forgot to refresh public_key), so SSH silently failed because
    Azure was provisioning the OLD public key while the operator had the NEW
    private key locally.

    Returns matches=False with a populated `error` string for any load /
    decode failure (encrypted private key without a passphrase, malformed
    PEM, unsupported algorithm, etc.) — the caller treats those as "can't
    verify" rather than crashing the request.
    """
    if not public_key or not private_key:
        return {"matches": False, "derived_public_key": None,
                "error": "public_key or private_key is empty"}
    try:
        from cryptography.hazmat.primitives import serialization
        priv_bytes = private_key.encode("utf-8")
        # Try OpenSSH format first (modern ssh-keygen default), then PEM
        # (RSA / EC). load_ssh_private_key accepts both since cryptography
        # 35.0+ but we keep the fallback for older releases.
        try:
            priv = serialization.load_ssh_private_key(priv_bytes, password=None)
        except (ValueError, Exception):  # noqa: BLE001 — cryptography raises various types
            priv = serialization.load_pem_private_key(priv_bytes, password=None)
        derived = priv.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode("utf-8")
        # Compare just the `<algorithm> <blob>` portion — comments differ.
        # E.g. "ssh-rsa AAAA... user@host" ≡ "ssh-rsa AAAA..." for matching.
        def _strip_comment(k: str) -> str:
            parts = k.strip().split(None, 2)
            return f"{parts[0]} {parts[1]}" if len(parts) >= 2 else k.strip()
        return {
            "matches": _strip_comment(derived) == _strip_comment(public_key),
            "derived_public_key": derived,
            "error": None,
        }
    except Exception as e:  # noqa: BLE001
        # Log the real parse error server-side; return a sanitized reason to the
        # caller (this dict is surfaced in an API response, so a raw exception
        # string would leak internal detail — CodeQL py/stack-trace-exposure).
        logger.warning("verify_ssh_keypair: could not parse private key: %s", e)
        return {"matches": False, "derived_public_key": None,
                "error": "could not parse the private key (unsupported format, or it needs a passphrase)"}


# ── Marketplace image sources ─────────────────────────────────────────────────

_MARKETPLACE_SOURCES = {
    "ubuntu": [
        {"publisher": "Canonical", "offer": "0001-com-ubuntu-server-jammy", "sku": "22_04-lts-gen2"},
        {"publisher": "Canonical", "offer": "ubuntu-24_04-lts",             "sku": "server"},
    ],
    "rhel": [
        {"publisher": "RedHat", "offer": "RHEL", "sku": "9-lvm-gen2"},
        {"publisher": "RedHat", "offer": "RHEL", "sku": "8-lvm-gen2"},
    ],
    "debian": [
        {"publisher": "Debian", "offer": "debian-12", "sku": "12-gen2"},
        {"publisher": "Debian", "offer": "debian-11", "sku": "11-gen2"},
    ],
    "windows": [
        {"publisher": "MicrosoftWindowsServer", "offer": "WindowsServer", "sku": "2022-datacenter-azure-edition"},
        {"publisher": "MicrosoftWindowsServer", "offer": "WindowsServer", "sku": "2022-datacenter-azure-edition-core"},
    ],
}


# ── Image operations ──────────────────────────────────────────────────────────

def _list_private_images_sync(cred, sub_id: str, gallery: str, gallery_rg: str, rg: str) -> dict:
    compute = _get_compute(cred, sub_id)
    results = []
    warnings: list[str] = []

    # Shared Image Gallery images
    if gallery and gallery_rg:
        try:
            for img_def in compute.gallery_images.list_by_gallery(gallery_rg, gallery):
                versions = list(compute.gallery_image_versions.list_by_gallery_image(
                    gallery_rg, gallery, img_def.name
                ))
                versions.sort(key=lambda v: v.name, reverse=True)
                latest = versions[0] if versions else None
                published = None
                regions: list[str] = []
                if latest is not None:
                    pub_profile = getattr(latest, "publishing_profile", None)
                    published = getattr(pub_profile, "published_date", None) if pub_profile else None
                    if published is None:
                        # Some SDK versions expose this directly on the version
                        published = getattr(latest, "time_created", None)
                    # Regions the latest version is replicated to — the image is only
                    # deployable in these regions (drives the picker's region filter).
                    tregions = getattr(pub_profile, "target_regions", None) if pub_profile else None
                    regions = [_normalize_region(getattr(tr, "name", "")) for tr in (tregions or []) if getattr(tr, "name", "")]
                results.append({
                    "resource_id": img_def.id,
                    "name": img_def.name,
                    "description": img_def.description or "",
                    "state": latest.provisioning_state if latest else "Unknown",
                    "creation_date": published.isoformat() if published else "",
                    "os_type": _os_type_str(img_def.os_type),
                    "source": "gallery",
                    "gallery_name": gallery,
                    "sku": img_def.identifier.sku if img_def.identifier else "",
                    "location": img_def.location or "",
                    "regions": regions,
                })
        except Exception as e:
            logger.warning("Failed to list gallery images from %s/%s: %s", gallery_rg, gallery, e)
            status = getattr(e, "status_code", None) or getattr(getattr(e, "response", None), "status_code", None)
            if status in (401, 403):
                warnings.append(
                    f"Shared Image Gallery '{gallery}' in resource group '{gallery_rg}' is "
                    f"configured but inaccessible: {e}. Grant the dashboard service principal "
                    f"Reader on that resource group."
                )
            else:
                warnings.append(
                    f"Shared Image Gallery '{gallery}' in resource group '{gallery_rg}' "
                    f"could not be listed: {e}."
                )

    # Standalone managed images. When a gallery RG is configured we scan BOTH
    # the gallery RG and the VM RG so Packer builds (which land in the VM RG
    # via build_resource_group_name) show up alongside gallery-resident
    # artefacts. Dedup by resource_id in case both keys point at the same RG.
    rgs_to_scan: list[tuple[str, str]] = []
    if gallery_rg:
        rgs_to_scan.append(("gallery", gallery_rg))
    if rg and rg != gallery_rg:
        rgs_to_scan.append(("vm", rg))

    seen_image_ids: set[str] = set()
    for label, scan_rg in rgs_to_scan:
        try:
            for img in compute.images.list_by_resource_group(scan_rg):
                if img.id in seen_image_ids:
                    continue
                seen_image_ids.add(img.id)
                results.append({
                    "resource_id": img.id,
                    "name": img.name,
                    "description": (img.tags or {}).get("Description", ""),
                    "state": img.provisioning_state or "",
                    "creation_date": "",
                    "os_type": (_os_type_str(img.storage_profile.os_disk.os_type)
                               if img.storage_profile and img.storage_profile.os_disk else "Linux"),
                    "source": "managed",
                    "gallery_name": "",
                    "sku": "",
                    "location": img.location or "",
                    "resource_group": scan_rg,
                    "regions": [_normalize_region(img.location)] if img.location else [],
                })
        except Exception as e:
            logger.warning("Failed to list managed images from rg=%s (%s): %s", scan_rg, label, e)
            status = (getattr(e, "status_code", None)
                      or getattr(getattr(e, "response", None), "status_code", None))
            if status in (401, 403):
                warnings.append(
                    f"Managed images in resource group '{scan_rg}' are inaccessible: {e}. "
                    f"Grant the dashboard service principal Reader on that resource group."
                )
            else:
                warnings.append(
                    f"Managed images in resource group '{scan_rg}' could not be listed: {e}."
                )

    return {"images": results, "warnings": warnings}


async def list_private_images(gallery: str, gallery_rg: str, rg: str) -> dict:
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_list_private_images_sync, cred, sub_id, gallery, gallery_rg, rg)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to list private images: {e}") from e


def _list_marketplace_images_sync(cred, sub_id: str, location: str, os_filter: str) -> list:
    compute = _get_compute(cred, sub_id)
    results = []
    sources = _MARKETPLACE_SOURCES.get(os_filter, []) if os_filter != "all" else [
        item for items in _MARKETPLACE_SOURCES.values() for item in items
    ]
    logger.info("Marketplace: fetching images for location=%s, sources=%s", location, [s["offer"] for s in sources])
    for src in sources:
        try:
            sku_name = src.get("sku", "")
            logger.info("Marketplace: fetching versions for %s/%s/%s", src["publisher"], src["offer"], sku_name)
            if not sku_name:
                logger.warning("Marketplace: SKU name missing for %s/%s", src["publisher"], src["offer"])
                continue
            
            try:
                versions = list(compute.virtual_machine_images.list(
                    location, src["publisher"], src["offer"], sku_name
                ))
                logger.info("Marketplace: found %d versions for %s/%s/%s", len(versions), src["publisher"], src["offer"], sku_name)
                if not versions:
                    continue
                latest_ver = max(versions, key=lambda v: v.name)
                results.append({
                    "resource_id": latest_ver.id,
                    "name": f"{src['publisher']} {src['offer']} {sku_name}",
                    "description": f"{src['publisher']} — {src['offer']}:{sku_name}",
                    "state": "Available",
                    "creation_date": "",
                    "os_type": "Windows" if "windows" in src["offer"].lower() else "Linux",
                    "source": "marketplace",
                    "gallery_name": "",
                    "sku": sku_name,
                    "location": location,
                    # Marketplace deployment fields
                    "publisher": src["publisher"],
                    "offer": src["offer"],
                    "version": latest_ver.name,
                })
            except Exception as e:
                logger.warning("Marketplace: failed to fetch versions for %s/%s/%s: %s", src["publisher"], src["offer"], sku_name, e, exc_info=True)
        except Exception as e:
            logger.warning("Marketplace lookup failed for %s/%s: %s", src["publisher"], src["offer"], e, exc_info=True)
    logger.info("Marketplace: total images found: %d", len(results))
    return results


async def list_marketplace_images(location: str, os_filter: str = "all") -> list:
    try:
        logger.info("Fetching marketplace images for location=%s, filter=%s", location, os_filter)
        cred, sub_id = await _ensure_creds()
        logger.info("Credentials loaded, calling _list_marketplace_images_sync")
        result = await _to_thread(_list_marketplace_images_sync, cred, sub_id, location, os_filter)
        logger.info("Successfully fetched %d marketplace images", len(result))
        return result
    except AzureError as e:
        logger.error("AzureError in list_marketplace_images: %s", e, exc_info=True)
        raise
    except Exception as e:
        logger.error("Unexpected error in list_marketplace_images: %s", e, exc_info=True)
        raise AzureError(f"Failed to list marketplace images: {e}") from e


def _delete_image_sync(cred, sub_id: str, rg: str, image_name: str) -> None:
    compute = _get_compute(cred, sub_id)
    compute.images.begin_delete(rg, image_name).result()


async def delete_image(rg: str, image_name: str) -> None:
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_delete_image_sync, cred, sub_id, rg, image_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to delete image {image_name}: {e}") from e


def _delete_gallery_image_sync(cred, sub_id: str, gallery_rg: str, gallery: str,
                               image_def: str) -> None:
    """Delete a gallery image DEFINITION. Azure refuses to delete a definition that
    still has versions (409), so every version goes first — started together and then
    awaited, since each one un-replicates from every target region."""
    compute = _get_compute(cred, sub_id)
    pollers = [
        compute.gallery_image_versions.begin_delete(gallery_rg, gallery, image_def, v.name)
        for v in compute.gallery_image_versions.list_by_gallery_image(gallery_rg, gallery, image_def)
    ]
    for p in pollers:
        p.result()
    compute.gallery_images.begin_delete(gallery_rg, gallery, image_def).result()


async def delete_gallery_image(gallery_rg: str, gallery: str, image_def: str) -> None:
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_delete_gallery_image_sync, cred, sub_id, gallery_rg, gallery, image_def)
    except AzureError:
        raise
    except Exception as e:
        status = (getattr(e, "status_code", None)
                  or getattr(getattr(e, "response", None), "status_code", None))
        if status == 403:
            raise AzureError(
                f"Not authorised to delete gallery image {image_def} in gallery '{gallery}' "
                f"(resource group '{gallery_rg}'). The dashboard service principal needs "
                f"Contributor on that resource group, not just Reader: {e}"
            ) from e
        raise AzureError(f"Failed to delete gallery image {image_def}: {e}") from e


# ── VM quota check ────────────────────────────────────────────────────────────

def _check_quota_sync(cred, sub_id: str, location: str, vm_size: str) -> None:
    """Raise AzureError if regional core quota is insufficient for vm_size."""
    compute = _get_compute(cred, sub_id)

    # Get core count for the requested VM size
    sizes = {s.name: s.number_of_cores for s in compute.virtual_machine_sizes.list(location)}
    required_cores = sizes.get(vm_size)
    if required_cores is None:
        raise AzureError(f"VM size '{vm_size}' is not available in {location}.")

    # Get current regional core usage
    for item in compute.usage.list(location):
        if item.name.value == "cores":
            current = item.current_value
            limit = item.limit
            if current + required_cores > limit:
                raise AzureError(
                    f"Quota exceeded in {location}: {current}/{limit} cores used. "
                    f"'{vm_size}' requires {required_cores} cores "
                    f"(would need {current + required_cores}, limit {limit}). "
                    f"Choose a smaller VM size or request a quota increase."
                )
            return


async def check_vm_quota(location: str, vm_size: str) -> None:
    """Async wrapper — raises AzureError if quota would be exceeded."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_check_quota_sync, cred, sub_id, location, vm_size)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to check quota: {e}") from e


# ── VM operations ─────────────────────────────────────────────────────────────

_PASSWORD_SYMBOLS = "!@#$%^&*()-_=+"


def generate_windows_admin_password(length: int = 20) -> str:
    """Random password satisfying Azure's Windows rules (12–123 chars, 3 of 4
    character classes) — always includes all four classes for margin."""
    import random
    import secrets
    import string
    length = max(length, 12)
    chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(_PASSWORD_SYMBOLS),
    ]
    alphabet = string.ascii_letters + string.digits + _PASSWORD_SYMBOLS
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    random.SystemRandom().shuffle(chars)
    return "".join(chars)


def _azure_compliant_password() -> str:
    """A random password meeting Azure's VM complexity rules (3 of 4 categories).

    Azure refuses to create a Linux VM given neither a password nor an SSH key, so the
    Gateway VM and both managed nodes pass one purely to satisfy the API — none of them
    is ever logged into over it. It lives here, with the rest of the Azure VM
    primitives, because all three callers reach it through this module.
    """
    import secrets
    import string
    symbols = "!@#%^*-_"
    alphabet = string.ascii_letters + string.digits + symbols
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(24))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in symbols for c in pw)):
            return pw


def store_windows_admin_password(vm_name: str, key_suffix: str, password: str) -> tuple[str, str]:
    """Store a generated Windows admin password in an external secret manager
    (see ``windows_admin_secret.resolve_backend`` — never the dashboard
    database). Returns ``(backend, ref)`` for job metadata — job records carry
    the reference, never the plaintext. Raises AzureError when the write
    fails: a Windows VM whose password can't be retrieved later is useless,
    so callers must store before deploying."""
    from . import windows_admin_secret
    try:
        return windows_admin_secret.store("azure", vm_name, key_suffix, password)
    except windows_admin_secret.WindowsSecretError as e:
        raise AzureError(str(e)) from e


# Deploy bounded-wait timeout: a VM that never leaves "Creating" (e.g. an
# unsupported size/image combo) must fail the job rather than hang it forever.
_VM_DEPLOY_TIMEOUT_S = 1200  # 20 min — generous for any normal deploy

# Managed-image-from-blob bounded-wait timeout: an image-create that never
# reaches "Succeeded" (unreadable/malformed source blob) must fail the promote
# rather than hang the in-app background task forever.
_IMAGE_CREATE_TIMEOUT_S = 1800  # 30 min — generous for a multi-GB VHD import


def _best_effort_cleanup(compute, network, rg, vm_name, nic_name, pip_name=None) -> None:
    """Remove a half-created VM + NIC (+ optional PIP) after a failed deploy so a
    partial deployment doesn't leave billable orphans (the seat row may not yet
    hold vm_resource_id for teardown to find). Best-effort + ordered: VM first
    (frees the NIC; its OS disk has delete_option=Delete), then NIC, then PIP."""
    try:
        compute.virtual_machines.begin_delete(rg, vm_name).wait()
    except Exception as e:
        logger.warning("deploy cleanup: VM %s delete failed: %s", vm_name, e)
    try:
        network.network_interfaces.begin_delete(rg, nic_name).wait()
    except Exception as e:
        logger.warning("deploy cleanup: NIC %s delete failed: %s", nic_name, e)
    if pip_name:
        try:
            network.public_ip_addresses.begin_delete(rg, pip_name).wait()
        except Exception as e:
            logger.warning("deploy cleanup: PIP %s delete failed: %s", pip_name, e)


def _stuck_vm_diagnosis(compute, rg: str, vm_name: str) -> str:
    """What ARM says about a VM still 'Creating' at the deploy deadline, as prose.

    Read BEFORE ``_best_effort_cleanup``, which is the only chance: cleanup deletes
    the VM, and with it every trace of why it never came up. Without this the
    timeout could only guess, and it guessed the same guess every time — "Trusted
    Launch needs a Gen2 size" — on deploys that never asked for Trusted Launch,
    which sends the operator to audit a setting that was never involved.

    The two states worth telling apart both read as "stuck" from the poller:
    ARM never finished ALLOCATING the VM (a capacity/size/image-generation
    problem, provisioningState stays Creating with no statuses), versus the VM
    allocated and the guest never reported in (provisioningState Creating with
    ProvisioningState/creating on the OS, i.e. the image does not boot here or
    waagent is absent — the shape a VHD imported from another cloud fails in).

    Best-effort by construction: this runs while a deploy is already failing, so
    any error here is swallowed and the caller keeps its generic message.
    """
    bits = []
    try:
        vm = compute.virtual_machines.get(rg, vm_name)
        state = getattr(vm, "provisioning_state", None)
        if state:
            bits.append(f"ARM provisioningState={state}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("stuck-VM diagnosis: get %s failed: %s", vm_name, exc)
    try:
        iv = compute.virtual_machines.instance_view(rg, vm_name)
        for s in (getattr(iv, "statuses", None) or []):
            code = getattr(s, "code", "") or ""
            msg = (getattr(s, "message", "") or "").strip()
            if code:
                bits.append(f"{code}{': ' + msg[:200] if msg else ''}")
        agent = getattr(iv, "vm_agent", None)
        if agent is not None:
            bits.append(f"guest agent={getattr(agent, 'vm_agent_version', None) or 'not reporting'}")
        else:
            # No agent block at all after 20 minutes: the guest never talked to the
            # platform. That is the image, not the size.
            bits.append("guest agent=absent (the OS never reported to the platform — "
                        "the image may not boot on this size/generation, or it has no "
                        "waagent)")
    except Exception as exc:  # noqa: BLE001
        logger.warning("stuck-VM diagnosis: instance_view %s failed: %s", vm_name, exc)
    return "; ".join(bits)


def _normalize_region(r: str) -> str:
    """Azure regions come back as 'centralus' or sometimes 'Central US' — fold to
    a canonical comparable form."""
    return (r or "").replace(" ", "").lower()


def _resource_region_from_id(network, resource_id: str, kind: str):
    """Region of a subnet's VNet (kind='subnet') or an NSG (kind='nsg') by ARM id.
    Returns the region string, or None if it can't be determined (caller fails open)."""
    try:
        parts = resource_id.split("/")
        rg = parts[parts.index("resourceGroups") + 1]
        if kind == "subnet":
            vnet = parts[parts.index("virtualNetworks") + 1]
            return network.virtual_networks.get(rg, vnet).location
        if kind == "nsg":
            nsg = parts[parts.index("networkSecurityGroups") + 1]
            return network.network_security_groups.get(rg, nsg).location
    except Exception as e:
        logger.warning("region lookup failed for %s (%s): %s", resource_id, kind, e)
    return None


def _resource_locations_sync(cred, sub_id: str, resource_ids: list) -> dict:
    network = _get_network(cred, sub_id)
    out: dict[str, str] = {}
    for rid in resource_ids:
        kind = ("subnet" if "/subnets/" in rid
                else "nsg" if "/networkSecurityGroups/" in rid else "")
        out[rid] = (_resource_region_from_id(network, rid, kind) or "") if kind else ""
    return out


async def resource_locations(resource_ids) -> dict:
    """Map each subnet / NSG ARM id to the region it lives in, "" when undeterminable.

    An ARM id carries the VNet's *resource group* but not its region, so this is a
    lookup (the VNet's / NSG's own ``location``) rather than a parse — unlike GCP,
    where the region is a segment of the subnetwork self-link. An id that can't be
    resolved (no creds, no Reader on that resource group, a malformed id) maps to ""
    so callers fail open, exactly as ``_validate_deploy_consistency`` does below.

    Exists so the deploy routes can reject a cross-region pick at REQUEST time. The
    same check already runs in ``_validate_deploy_consistency``, but that is per VM
    inside the runner: on a bulk deploy it fires once all N child job rows exist and
    fails the whole batch.
    """
    ids = [str(r) for r in (resource_ids or []) if r and str(r).strip()]
    if not ids:
        return {}
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_resource_locations_sync, cred, sub_id, ids)
    except Exception as e:
        # Fail open: a lookup we couldn't perform must not block an otherwise valid
        # deploy. The runner-side check still stands behind this.
        logger.warning("region lookup for %d resource(s) failed: %s", len(ids), e)
        return {}


def _sku_trusted_launch_capable(compute, location: str, vm_size: str):
    """True/False when we can determine whether vm_size supports Trusted Launch in
    location (Gen2 + vTPM/Secure Boot, TL not disabled); None when unknown (e.g. the
    SKU list is unavailable or the size isn't listed) so the caller fails open."""
    try:
        for sku in compute.resource_skus.list(filter=f"location eq '{location}'"):
            if sku.resource_type == "virtualMachines" and sku.name == vm_size:
                caps = {c.name: c.value for c in (sku.capabilities or [])}
                gens = caps.get("HyperVGenerations", "") or ""
                tl_disabled = (caps.get("TrustedLaunchDisabled", "False") or "False")
                return ("V2" in gens) and (tl_disabled.lower() != "true")
        return None
    except Exception as e:
        logger.warning("SKU capability lookup failed for %s in %s: %s", vm_size, location, e)
        return None


def _validate_deploy_consistency(compute, network, location, subnet_id, nsg_ids,
                                 vm_size, trusted_launch) -> None:
    """Pre-deploy guards run BEFORE any resource is created: turn the cryptic Azure
    failures (InvalidResourceReference on a cross-region NIC; a Trusted-Launch VM
    stuck forever in 'Creating' on a Gen1 size) into clear, actionable errors. A
    *confirmed* mismatch raises AzureError; a failed check (API hiccup, unknown
    size) is logged and skipped so it never blocks an otherwise valid deploy."""
    want = _normalize_region(location)
    if subnet_id:
        sr = _resource_region_from_id(network, subnet_id, "subnet")
        if sr and _normalize_region(sr) != want:
            raise AzureError(
                f"The selected subnet is in region '{sr}', but the deploy region is "
                f"'{location}'. They must match — pick a subnet in '{location}' or change "
                f"the deploy region."
            )
    for nsg_id in (nsg_ids or []):
        nr = _resource_region_from_id(network, nsg_id, "nsg")
        if nr and _normalize_region(nr) != want:
            raise AzureError(
                f"The selected NSG is in region '{nr}', but the deploy region is "
                f"'{location}'. They must match — pick an NSG in '{location}' or change "
                f"the deploy region."
            )
    if trusted_launch and vm_size:
        cap = _sku_trusted_launch_capable(compute, location, vm_size)
        if cap is False:
            raise AzureError(
                f"VM size '{vm_size}' is not Trusted-Launch capable in '{location}' — it "
                f"must be a Gen2 size with vTPM/Secure Boot (e.g. Standard_D2s_v3). A "
                f"non-Gen2 size would hang in 'Creating' forever."
            )


def _deploy_vm_sync(
    cred, sub_id: str, rg: str, location: str, vm_name: str, vm_size: str,
    image_id: str, subnet_id: str, nsg_ids: list, create_public_ip: bool,
    ssh_username: str, ssh_public_key: str,
    image_publisher: str = None, image_offer: str = None,
    image_sku: str = None, image_version: str = None,
    workgroup: str = "",
    os_type: str = "Linux", admin_password: str = "",
    trusted_launch: bool = False,
    entra_join: bool = False,
) -> dict:
    is_windows = (os_type or "Linux").lower() == "windows"
    if is_windows:
        if not admin_password:
            raise AzureError(f"Windows deploy {vm_name}: admin_password is required.")
        logger.info("Azure deploy %s: Windows VM, admin user=%s (password auth)", vm_name, ssh_username)
    else:
        # Sanitize the public key as a defence-in-depth — callers should already
        # be passing a single-line OpenSSH entry, but a stray CR/LF here will
        # cause waagent to reject the key and SSH auth to silently fail.
        ssh_public_key = _clean_ssh_public_key(ssh_public_key)
        crumbs = _ssh_key_breadcrumbs(ssh_public_key)
        logger.info(
            "Azure deploy %s: injecting SSH key algo=%s len=%d sha256_12=%s comment=%r as user=%s",
            vm_name, crumbs["algo"], crumbs["len"], crumbs["sha256_12"], crumbs["comment"], ssh_username,
        )
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    # Fail fast on region/size mismatches BEFORE creating any resource — turns
    # cryptic Azure errors (InvalidResourceReference, stuck "Creating") into clear
    # messages and avoids orphaned half-deploys.
    _validate_deploy_consistency(compute, network, location, subnet_id, nsg_ids,
                                 vm_size, trusted_launch)
    tags = {"managed-by": "vm-dashboard"}
    if workgroup:
        tags["workgroup"] = workgroup

    public_ip_id = None
    pip_name = f"{vm_name}-pip"

    # Step 1: Create Public IP (optional)
    if create_public_ip:
        pip = network.public_ip_addresses.begin_create_or_update(
            rg, pip_name,
            PublicIPAddress(
                location=location,
                public_ip_allocation_method="Dynamic",
                tags=tags,
            )
        ).result()
        public_ip_id = pip.id

    # Step 2: Create NIC
    #
    # Created Dynamic, then immediately pinned. ARM assigns the private address when the
    # NIC is created — before any VM exists — so pinning here ratifies an allocation
    # ARM has already made rather than choosing one. That is the whole difference from
    # `pov_cloud_azure._next_free_ip`, which scans a resource group for the lowest free
    # address: that is safe when every environment owns its resource group, and a race
    # on an estate, which shares one and deploys in bulk.
    nic_name = f"{vm_name}-nic"
    ip_config = NetworkInterfaceIPConfiguration(
        name="ipconfig1",
        subnet={"id": subnet_id},
        # `private_ip_allocation_method`, NOT `private_ip_address_allocation`: the latter
        # is not an attribute of this model and the SDK discards it with a warning. This
        # line read that way for its whole life and was inert — the address was Dynamic
        # because that is ARM's default. Harmless there, silent breakage in the pin below.
        private_ip_allocation_method="Dynamic",
    )
    if public_ip_id:
        ip_config.public_ip_address = {"id": public_ip_id}

    nic_params = NetworkInterface(
        location=location,
        ip_configurations=[ip_config],
        tags=tags,
    )
    if nsg_ids:
        nic_params.network_security_group = {"id": nsg_ids[0]}

    nic = network.network_interfaces.begin_create_or_update(rg, nic_name, nic_params).result()

    # Pin it, so this VM can carry a suspend schedule. Its own try/except, and NOT inside
    # the block below that calls `_best_effort_cleanup`: a VM that deployed perfectly must
    # never be torn down because an optional follow-up write failed. Unpinned simply means
    # `vm_suspend_policy` refuses a schedule until someone asks for one, at which point
    # `api/suspend.py` retries this same pin.
    private_ip_static = False
    try:
        _pin_nic_private_address_sync(network, rg, nic_name)
        private_ip_static = True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Azure deploy %s: could not pin the private address of %s (%s) — "
                       "the VM is fine, but it cannot carry a suspend schedule until it "
                       "is pinned", vm_name, nic_name, exc)

    # Step 3: Build image reference (marketplace or managed)
    if image_publisher and image_offer and image_sku and image_version:
        # Marketplace image
        image_ref = ImageReference(
            publisher=image_publisher,
            offer=image_offer,
            sku=image_sku,
            version=image_version,
        )
        logger.info("Deploy: using marketplace image %s/%s/%s/%s", image_publisher, image_offer, image_sku, image_version)
    else:
        # Managed or gallery image
        image_ref = ImageReference(id=image_id)
        logger.info("Deploy: using managed image %s", image_id)

    # Step 4: Create VM
    if is_windows:
        os_profile = OSProfile(
            computer_name=vm_name[:15],
            admin_username=ssh_username,
            admin_password=admin_password,
            windows_configuration=WindowsConfiguration(
                provision_vm_agent=True,
                enable_automatic_updates=True,
            ),
        )
    else:
        os_profile = OSProfile(
            computer_name=vm_name[:15],
            admin_username=ssh_username,
            linux_configuration=LinuxConfiguration(
                disable_password_authentication=True,
                ssh=SshConfiguration(
                    public_keys=[
                        SshPublicKey(
                            path=f"/home/{ssh_username}/.ssh/authorized_keys",
                            key_data=ssh_public_key,
                        )
                    ]
                ),
            ),
        )
    vm_params = VirtualMachine(
        location=location,
        tags=tags,
        hardware_profile=HardwareProfile(vm_size=vm_size),
        storage_profile=StorageProfile(
            image_reference=image_ref,
            os_disk=OSDisk(
                create_option=DiskCreateOptionTypes.FROM_IMAGE,
                delete_option="Delete",
            ),
        ),
        os_profile=os_profile,
        network_profile=NetworkProfile(
            network_interfaces=[NetworkInterfaceReference(id=nic.id, primary=True)]
        ),
    )

    # Trusted Launch (Windows 11 / gallery trusted-launch images): the VM must
    # declare the matching security profile, and Windows client images attest
    # multi-tenant hosting eligibility via the Windows_Client license type.
    if trusted_launch:
        vm_params.security_profile = SecurityProfile(
            security_type="TrustedLaunch",
            uefi_settings=UefiSettings(secure_boot_enabled=True, v_tpm_enabled=True),
        )
        if is_windows:
            vm_params.license_type = "Windows_Client"
        logger.info("Azure deploy %s: Trusted Launch (secure boot + vTPM)%s", vm_name,
                    ", Windows_Client license" if is_windows else "")

    # Entra ID join needs the VM's own identity: AADLoginForWindows registers the
    # device with it. Set at create time so the extension (enable_entra_login, run by
    # the caller after this returns) has nothing to wait for.
    if entra_join and is_windows:
        from azure.mgmt.compute.models import VirtualMachineIdentity
        vm_params.identity = VirtualMachineIdentity(type="SystemAssigned")

    # Create the VM with a bounded wait: a stuck "Creating" must fail the job, not
    # hang it forever. On any failure, best-effort remove the NIC/PIP/VM we created
    # so a half-deploy doesn't orphan billable resources.
    try:
        poller = compute.virtual_machines.begin_create_or_update(rg, vm_name, vm_params)
        deadline = time.monotonic() + _VM_DEPLOY_TIMEOUT_S
        while not poller.done():
            if time.monotonic() > deadline:
                # Ask ARM what it thinks before the cleanup below deletes the evidence.
                # The Trusted-Launch hint is conditional now: it is only a candidate
                # cause when this deploy actually requested Trusted Launch, and naming
                # it unconditionally made every stuck deploy look like a size/Gen2
                # mismatch — including the ones (OT cells, any plain Linux deploy) that
                # never set a security profile at all.
                detail = _stuck_vm_diagnosis(compute, rg, vm_name)
                hint = ("Trusted Launch was requested, so the size must be Gen2 with "
                        "vTPM/Secure Boot" if trusted_launch else
                        "the usual causes are an image whose Hyper-V generation the "
                        "size cannot boot, an image version not replicated to this "
                        "region, or an OS image with no Azure guest agent")
                raise AzureError(
                    f"VM {vm_name} did not finish provisioning within "
                    f"{_VM_DEPLOY_TIMEOUT_S // 60} min — provisioning appears stuck. "
                    f"{('Azure reports: ' + detail + '. ') if detail else ''}"
                    f"On a stuck create {hint}."
                )
            poller.wait(15)
        vm = poller.result()

        # Fetch IPs from NIC
        nic_detail = network.network_interfaces.get(rg, nic_name)
        private_ip = None
        public_ip_addr = None
        vnet_id = ""
        if nic_detail.ip_configurations:
            private_ip = nic_detail.ip_configurations[0].private_ip_address
            subnet_ref = getattr(nic_detail.ip_configurations[0], "subnet", None)
            vnet_id = vnet_of_subnet(getattr(subnet_ref, "id", "") or subnet_id)
            pip_ref = nic_detail.ip_configurations[0].public_ip_address
            if pip_ref:
                pip_detail = network.public_ip_addresses.get(rg, pip_name)
                public_ip_addr = pip_detail.ip_address
    except Exception as exc:
        logger.warning("Azure deploy %s failed (%s) — cleaning up partial resources", vm_name, exc)
        _best_effort_cleanup(compute, network, rg, vm_name, nic_name,
                             pip_name if create_public_ip else None)
        raise

    return {
        "vm_id": vm.id,
        "vm_name": vm_name,
        "private_ip": private_ip,
        "public_ip": public_ip_addr,
        # The VNet it landed in: a Config-Management route may be narrowed to one network
        # (config_mgmt_route_service.network_of).
        "vnet_id": vnet_id,
        # Read by `vm_suspend_policy`: an Azure VM may carry a suspend schedule only once
        # its private address survives a deallocate. `azure_vm_service` needs no code for
        # this — it merges this dict straight into the deploy job's metadata.
        "private_ip_static": private_ip_static,
        "nic_name": nic_name,
        "pip_name": pip_name if create_public_ip else None,
        "resource_group": rg,
    }


async def deploy_vm(
    rg: str, location: str, vm_name: str, vm_size: str,
    image_id: str, subnet_id: str, nsg_ids: list, create_public_ip: bool,
    ssh_username: str, ssh_public_key: str,
    image_publisher: str = None, image_offer: str = None,
    image_sku: str = None, image_version: str = None,
    workgroup: str = "",
    os_type: str = "Linux", admin_password: str = "",
    trusted_launch: bool = False,
    entra_join: bool = False,
) -> dict:
    # Before the VM exists, so cloud-init's first package install already has a way out.
    from . import azure_nat_service
    egress = await azure_nat_service.ensure(subnet_id, list(nsg_ids or [])[:1],
                                            azure_nat_service.vm_extra_ports())
    try:
        cred, sub_id = await _ensure_creds()
        result = await _to_thread(
            _deploy_vm_sync,
            cred, sub_id, rg, location, vm_name, vm_size,
            image_id, subnet_id, nsg_ids, create_public_ip,
            ssh_username, ssh_public_key,
            image_publisher, image_offer, image_sku, image_version,
            workgroup,
            os_type=os_type, admin_password=admin_password,
            trusted_launch=trusted_launch, entra_join=entra_join,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to deploy VM {vm_name}: {e}") from e
    if egress and egress.get("status") == "ready" and isinstance(result, dict):
        result["egress_nat_gateway"] = egress.get("nat_gateway", "")
    return result


# ── Entra ID join for Windows VMs ─────────────────────────────────────────────
# Microsoft supports Entra join + Entra RDP sign-in for Windows only on Azure VMs:
# a system-assigned identity (set by _deploy_vm_sync when entra_join=True), the
# AADLoginForWindows extension, and an Azure role granting login on the VM. The
# guest needs outbound HTTPS to login.microsoftonline.com,
# enterpriseregistration.windows.net and pas.windows.net.

AADLOGIN_EXTENSION = "AADLoginForWindows"
# Intune's MDM application id: passing it as mdmId makes the join enrol the device.
INTUNE_MDM_ID = "0000000a-0000-0000-c000-000000000000"
ENTRA_VM_LOGIN_ROLES = {
    "admin": "1c0163c0-47e6-4577-8991-ea5c82e286e4",   # Virtual Machine Administrator Login
    "user":  "fb879df8-f326-4884-b1cf-06f3ad86be52",   # Virtual Machine User Login
}
_EXTENSION_TIMEOUT_S = 900


def _enable_entra_login_sync(cred, sub_id: str, rg: str, vm_name: str, location: str,
                             intune: bool) -> dict:
    from azure.mgmt.compute.models import VirtualMachineExtension
    compute = _get_compute(cred, sub_id)
    # The extension's own type is `type` on the typespec models (38.x, flattened from
    # `properties`) and `type_properties_type` on the msrest ones (<38), where `type` is
    # the read-only ARM resource type. requirements.txt spans both.
    flattened = getattr(VirtualMachineExtension,
                        "_VirtualMachineExtension__flattened_items", None)
    type_kw = "type" if flattened and "type" in flattened else "type_properties_type"
    ext = VirtualMachineExtension(
        location=location,
        publisher="Microsoft.Azure.ActiveDirectory",
        type_handler_version="2.0",
        auto_upgrade_minor_version=True,
        settings={"mdmId": INTUNE_MDM_ID} if intune else None,
        **{type_kw: AADLOGIN_EXTENSION},
    )
    poller = compute.virtual_machine_extensions.begin_create_or_update(
        rg, vm_name, AADLOGIN_EXTENSION, ext)
    deadline = time.monotonic() + _EXTENSION_TIMEOUT_S
    while not poller.done():
        if time.monotonic() > deadline:
            raise AzureError(
                f"{AADLOGIN_EXTENSION} on {vm_name} did not finish within "
                f"{_EXTENSION_TIMEOUT_S // 60} min. The usual cause is the guest having no "
                "outbound route to login.microsoftonline.com / "
                "enterpriseregistration.windows.net.")
        poller.wait(15)
    res = poller.result()
    return {"extension": AADLOGIN_EXTENSION,
            "provisioning_state": getattr(res, "provisioning_state", None),
            "intune": bool(intune)}


async def enable_entra_login(rg: str, vm_name: str, location: str, *,
                             intune: bool = False) -> dict:
    """Install AADLoginForWindows on a VM created with ``entra_join=True``."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_enable_entra_login_sync, cred, sub_id, rg, vm_name,
                                location, intune)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Entra ID join of {vm_name} failed: {e}") from e


# Joins a Windows VM to an Active Directory domain (Entra Domain Services here) from
# inside the guest, then reboots it. The password rides protectedSettings only, which
# Azure encrypts to the VM and never returns on a GET.
DOMAIN_JOIN_EXTENSION = "JsonADDomainExtension"


def domain_join_settings(domain: str, user: str, ou: str = "") -> dict:
    """The extension's public settings. Options 3 = join + create the computer account."""
    settings = {"Name": domain, "User": user, "Restart": "true", "Options": "3"}
    if ou:
        settings["OUPath"] = ou
    return settings


def _join_domain_sync(cred, sub_id: str, rg: str, vm_name: str, location: str,
                      settings: dict, password: str) -> dict:
    from azure.mgmt.compute.models import VirtualMachineExtension
    compute = _get_compute(cred, sub_id)
    flattened = getattr(VirtualMachineExtension,
                        "_VirtualMachineExtension__flattened_items", None)
    type_kw = "type" if flattened and "type" in flattened else "type_properties_type"
    ext = VirtualMachineExtension(
        location=location,
        publisher="Microsoft.Compute",
        type_handler_version="1.3",
        auto_upgrade_minor_version=True,
        settings=settings,
        protected_settings={"Password": password},
        **{type_kw: DOMAIN_JOIN_EXTENSION},
    )
    poller = compute.virtual_machine_extensions.begin_create_or_update(
        rg, vm_name, DOMAIN_JOIN_EXTENSION, ext)
    deadline = time.monotonic() + _EXTENSION_TIMEOUT_S
    while not poller.done():
        if time.monotonic() > deadline:
            raise AzureError(
                f"{DOMAIN_JOIN_EXTENSION} on {vm_name} did not finish within "
                f"{_EXTENSION_TIMEOUT_S // 60} min. The usual cause is the VNet's DNS not "
                "resolving the domain, so the guest cannot find a domain controller.")
        poller.wait(15)
    res = poller.result()
    return {"extension": DOMAIN_JOIN_EXTENSION,
            "provisioning_state": getattr(res, "provisioning_state", None)}


async def join_domain(rg: str, vm_name: str, location: str, *, domain: str, user: str,
                      password: str, ou: str = "") -> dict:
    """Install JsonADDomainExtension so the VM joins ``domain`` as ``user``."""
    settings = domain_join_settings(domain, user, ou)
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_join_domain_sync, cred, sub_id, rg, vm_name, location,
                                settings, password)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"joining {vm_name} to {domain} failed: {type(e).__name__}: "
                         f"{getattr(e, 'message', '') or str(e)}"[:800]) from e


async def delete_role_assignment(scope: str, name: str) -> None:
    """Remove a role assignment made by :func:`ensure_role_assignment`. A 404 (already
    gone, or removed with its scope) is success."""
    import httpx
    from . import azure_role_rules as rules
    credential, _sub = await _ensure_creds()
    token = await _arm_token(credential)
    url = f"{_ARM}{rules.assignment_path(scope, name)}?api-version=2022-04-01"
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.delete(url, headers={"Authorization": f"Bearer {token}"})
    if resp.status_code not in (200, 204, 404):
        raise AzureError(
            f"role assignment delete failed ({resp.status_code}): {resp.text[:400]}")


# ── Compute Gallery (Trusted Launch image publishing for Windows 11) ──────────
# Win 11 requires Trusted Launch, and Azure cannot create a managed image from a
# Trusted Launch VM — so Win-client Packer builds publish a gallery image VERSION
# instead. Packer creates the version; the gallery + image DEFINITION must exist
# first, so these idempotent helpers create-or-update them before the build.

def _ensure_resource_group_sync(cred, sub_id: str, rg: str, location: str, tags: dict):
    return _get_resource(cred, sub_id).resource_groups.create_or_update(
        rg, {"location": location, "tags": tags or {}})


async def ensure_resource_group(rg: str, location: str, tags: dict = None):
    """Create the resource group if missing (idempotent). ARM refuses one that exists in
    another location, so a caller wanting a per-location group puts the location in the
    name (packer_build_service._pov_image_resource_group)."""
    cred, sub_id = await _ensure_creds()
    return await _to_thread(_ensure_resource_group_sync, cred, sub_id, rg, location, tags)


def _ensure_gallery_sync(cred, sub_id: str, rg: str, location: str, gallery_name: str):
    from azure.mgmt.compute.models import Gallery
    compute = _get_compute(cred, sub_id)
    return compute.galleries.begin_create_or_update(
        rg, gallery_name, Gallery(location=location)
    ).result()


async def ensure_gallery(rg: str, location: str, gallery_name: str):
    """Create the Azure Compute Gallery if missing (idempotent)."""
    cred, sub_id = await _ensure_creds()
    return await _to_thread(_ensure_gallery_sync, cred, sub_id, rg, location, gallery_name)


def _ensure_tl_image_def_sync(cred, sub_id: str, rg: str, gallery_name: str,
                              image_def_name: str, location: str):
    from azure.mgmt.compute.models import (
        GalleryImage, GalleryImageIdentifier, GalleryImageFeature,
    )
    compute = _get_compute(cred, sub_id)
    img_def = GalleryImage(
        location=location,
        os_type="Windows",
        os_state="Generalized",          # Packer sysprep /generalize'd the source
        hyper_v_generation="V2",         # Gen2 — required for Trusted Launch
        identifier=GalleryImageIdentifier(
            # Dashboard-owned label namespace — NOT the marketplace source.
            publisher="vm-dashboard", offer="windows-client", sku=image_def_name,
        ),
        features=[GalleryImageFeature(name="SecurityType", value="TrustedLaunch")],
    )
    return compute.gallery_images.begin_create_or_update(
        rg, gallery_name, image_def_name, img_def
    ).result()


async def ensure_trusted_launch_image_definition(rg: str, gallery_name: str,
                                                 image_def_name: str, location: str):
    """Create a Gen2 / TrustedLaunch / Generalized Windows image definition if
    missing (idempotent). Packer publishes a version into it."""
    cred, sub_id = await _ensure_creds()
    return await _to_thread(
        _ensure_tl_image_def_sync, cred, sub_id, rg, gallery_name, image_def_name, location,
    )


def _ensure_linux_image_def_sync(cred, sub_id: str, rg: str, gallery_name: str,
                                 image_def_name: str, location: str,
                                 hyper_v_generation: str = "V2"):
    from azure.mgmt.compute.models import GalleryImage, GalleryImageIdentifier
    compute = _get_compute(cred, sub_id)
    img_def = GalleryImage(
        location=location,
        os_type="Linux",
        os_state="Generalized",          # waagent -deprovision generalized the source
        # Must match the generation of the built VM (which follows the source
        # marketplace SKU). Mismatch makes Packer's gallery publish fail.
        hyper_v_generation=hyper_v_generation,
        identifier=GalleryImageIdentifier(
            # Dashboard-owned label namespace — NOT the marketplace source.
            publisher="vm-dashboard", offer="linux", sku=image_def_name,
        ),
    )
    return compute.gallery_images.begin_create_or_update(
        rg, gallery_name, image_def_name, img_def
    ).result()


async def ensure_linux_image_definition(rg: str, gallery_name: str,
                                        image_def_name: str, location: str,
                                        hyper_v_generation: str = "V2"):
    """Create a Linux / Generalized image definition if missing (idempotent).
    Packer publishes a version into it. ``hyper_v_generation`` (V1/V2) must match
    the built VM's generation, which follows the source marketplace SKU."""
    cred, sub_id = await _ensure_creds()
    return await _to_thread(
        _ensure_linux_image_def_sync, cred, sub_id, rg, gallery_name, image_def_name,
        location, hyper_v_generation,
    )


def _set_workgroup_tag_sync(cred, sub_id: str, rg: str, vm_name: str, workgroup: str) -> None:
    """Merge a `workgroup` tag into the VM's existing tags (preserves others)."""
    compute = _get_compute(cred, sub_id)
    vm = compute.virtual_machines.get(rg, vm_name)
    tags = dict(vm.tags or {})
    tags["workgroup"] = workgroup
    compute.virtual_machines.begin_update(rg, vm_name, {"tags": tags}).result()


async def set_workgroup_tag(rg: str, vm_name: str, workgroup: str) -> None:
    """Rewrite the `workgroup` tag on an Azure VM (preserves other tags). Used
    by the admin reassign endpoint."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_set_workgroup_tag_sync, cred, sub_id, rg, vm_name, workgroup)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to set workgroup tag on {vm_name}: {e}") from e


def _set_tag_sync(cred, sub_id: str, rg: str, vm_name: str, key: str, value: str) -> None:
    """Merge a single tag into the VM's existing tags (preserves others)."""
    compute = _get_compute(cred, sub_id)
    vm = compute.virtual_machines.get(rg, vm_name)
    tags = dict(vm.tags or {})
    tags[key] = value
    compute.virtual_machines.begin_update(rg, vm_name, {"tags": tags}).result()


def _update_tags_sync(cred, sub_id: str, rg: str, vm_name: str,
                      add: dict, remove: list) -> tuple:
    """Apply an operator's tag edit to one VM. Returns ``(before, after)``.

    Read-modify-write, because an Azure VM update replaces the whole tag collection —
    sending only the edited keys would delete every other tag on the resource. Same
    reason ``_set_workgroup_tag_sync`` and ``_set_tag_sync`` above read first.
    """
    compute = _get_compute(cred, sub_id)
    vm = compute.virtual_machines.get(rg, vm_name)
    before = dict(vm.tags or {})
    after = {k: v for k, v in before.items() if k not in set(remove or [])}
    after.update(add or {})
    if after != before:
        compute.virtual_machines.begin_update(rg, vm_name, {"tags": after}).result()
    return before, after


async def update_tags(rg: str, vm_name: str, add: dict, remove: list) -> tuple:
    """Merge an operator's tag edit into an Azure VM. Returns ``(before, after)``."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_update_tags_sync, cred, sub_id, rg, vm_name, add, remove)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to update tags on {vm_name}: {e}") from e


async def set_desktop_pool_tag(rg: str, vm_name: str, pool_name: str) -> None:
    """Tag an Azure VM as a member of a virtual-desktop pool (VDI Phase 1) so the
    pool's live state is recoverable from the cloud. Tag key is
    ``dashboard:desktop_pool``; preserves other tags."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_set_tag_sync, cred, sub_id, rg, vm_name, "dashboard:desktop_pool", pool_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to set desktop_pool tag on {vm_name}: {e}") from e


def _is_dashboard_managed(tags: dict) -> bool:
    """True when a resource carries the dashboard's managed-by tag — the
    canonical ``managed-by=vm-dashboard`` or the legacy
    ``ManagedBy=vm-cli-dashboard`` (kept so resources created before the #194
    tag normalization still show up)."""
    tags = tags or {}
    return (tags.get("managed-by") == "vm-dashboard"
            or tags.get("ManagedBy") == "vm-cli-dashboard")


def _describe_vms_sync(cred, sub_id: str, rg: str, managed_only: bool = True) -> list:
    """VMs in one resource group. ``managed_only=False`` drops the tag filter, which is
    how unmanaged discovery sees VMs this dashboard did not create — everything else about
    the row, including the NIC lookups below, is identical either way."""
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    results = []
    for vm in compute.virtual_machines.list(rg):
        tags = vm.tags or {}
        if managed_only and not _is_dashboard_managed(tags):
            continue
        try:
            iv = compute.virtual_machines.instance_view(rg, vm.name)
            statuses = iv.statuses or []
            power = next(
                (s.display_status for s in statuses if s.code and s.code.startswith("PowerState/")),
                "Unknown"
            )
        except Exception:
            power = "Unknown"

        private_ip = None
        public_ip = None
        if vm.network_profile and vm.network_profile.network_interfaces:
            nic_id = vm.network_profile.network_interfaces[0].id
            nic_name = nic_id.split("/")[-1]
            nic_rg = nic_id.split("/resourceGroups/")[1].split("/")[0]
            try:
                nic = network.network_interfaces.get(nic_rg, nic_name)
                if nic.ip_configurations:
                    private_ip = nic.ip_configurations[0].private_ip_address
                    pip_ref = nic.ip_configurations[0].public_ip_address
                    if pip_ref:
                        pip_name = pip_ref.id.split("/")[-1]
                        pip_rg = pip_ref.id.split("/resourceGroups/")[1].split("/")[0]
                        pip = network.public_ip_addresses.get(pip_rg, pip_name)
                        public_ip = pip.ip_address
            except Exception:
                pass

        results.append({
            "vm_id": vm.id,
            "name": vm.name,
            "state": power,
            "public_ip": public_ip,
            "private_ip": private_ip,
            "location": vm.location or "",
            "size": vm.hardware_profile.vm_size if vm.hardware_profile else "",
            "os_type": (
                _os_type_str(vm.storage_profile.os_disk.os_type)
                if vm.storage_profile and vm.storage_profile.os_disk else ""
            ),
            "workgroup": (tags.get("workgroup") or "").lower() or None,
            # For unmanaged discovery: `tags` is what decides whether a VM is this
            # dashboard's, `resource_group` is what a power call needs to reach it, and
            # `vm_name` is the field the power endpoint's request body takes — so a
            # discovered row can be handed straight back without the caller rebuilding it.
            # `name` stays for every existing consumer of this listing.
            "vm_name": vm.name,
            "resource_group": rg,
            "tags": tags,
        })
    return results


async def describe_vms(rg: str) -> list:
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_describe_vms_sync, cred, sub_id, rg)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to describe VMs in {rg}: {e}") from e


async def list_all_vms(rg: str) -> list:
    """Every VM in one resource group, dashboard-tagged or not."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_describe_vms_sync, cred, sub_id, rg, False)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to list VMs in {rg}: {e}") from e


async def resource_group_permissions(rg: str) -> list:
    """What this identity may do in ``rg``: the ``value`` of ARM's
    ``Microsoft.Authorization/permissions`` list, ``[{actions, notActions, ...}]``.

    Any principal may read its own permissions, so this answers even where it has no
    role at all — which is the case it exists for. A list call there does NOT fail:
    ARM filters the result to what the caller can read and returns 200 with an empty
    ``value``, indistinguishable from a resource group with nothing in it.
    """
    import httpx
    try:
        cred, sub_id = await _ensure_creds()
        token = (await _to_thread(
            cred.get_token, "https://management.azure.com/.default")).token
        url = (f"https://management.azure.com/subscriptions/{sub_id}/resourceGroups/{rg}"
               "/providers/Microsoft.Authorization/permissions?api-version=2022-04-01")
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            resp.raise_for_status()
            return resp.json().get("value") or []
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to read permissions on {rg}: {e}") from e


def _get_vm_sync(cred, sub_id: str, rg: str, vm_name: str) -> Optional[dict]:
    """Fetch a single VM by name, regardless of tags.

    None means Azure said the VM (or its group) does not exist. Any other failure --
    throttling, an expired credential, a network error -- propagates, so a caller probing
    several resource groups can tell "not here" from "could not ask".
    """
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    try:
        vm = compute.virtual_machines.get(rg, vm_name)
    except ResourceNotFoundError:
        return None

    try:
        iv = compute.virtual_machines.instance_view(rg, vm.name)
        statuses = iv.statuses or []
        power = next(
            (s.display_status for s in statuses if s.code and s.code.startswith("PowerState/")),
            "Unknown"
        )
    except Exception:
        power = "Unknown"

    private_ip = None
    public_ip = None
    if vm.network_profile and vm.network_profile.network_interfaces:
        nic_id = vm.network_profile.network_interfaces[0].id
        nic_name = nic_id.split("/")[-1]
        nic_rg = nic_id.split("/resourceGroups/")[1].split("/")[0]
        try:
            nic = network.network_interfaces.get(nic_rg, nic_name)
            if nic.ip_configurations:
                private_ip = nic.ip_configurations[0].private_ip_address
                pip_ref = nic.ip_configurations[0].public_ip_address
                if pip_ref:
                    pip_name = pip_ref.id.split("/")[-1]
                    pip_rg = pip_ref.id.split("/resourceGroups/")[1].split("/")[0]
                    pip = network.public_ip_addresses.get(pip_rg, pip_name)
                    public_ip = pip.ip_address
        except Exception:
            pass

    return {
        "vm_id": vm.id,
        "name": vm.name,
        "state": power,
        "public_ip": public_ip,
        "private_ip": private_ip,
        "location": vm.location or "",
        "size": vm.hardware_profile.vm_size if vm.hardware_profile else "",
        "os_type": (
            _os_type_str(vm.storage_profile.os_disk.os_type)
            if vm.storage_profile and vm.storage_profile.os_disk else ""
        ),
        # This function answers regardless of tags, which is what lets the destroy fan-out
        # find a VDI seat or a VM whose job row was pruned. The caller therefore has to be
        # able to tell those from a VM that was never this dashboard's at all — so the tags
        # come back with it. See api/azure._destroy_without_deploy_job.
        "tags": vm.tags or {},
    }


async def get_vm(rg: str, vm_name: str) -> Optional[dict]:
    """Fetch a single VM by name (no tag filter). Returns None if not found."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_get_vm_sync, cred, sub_id, rg, vm_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to get VM {vm_name}: {e}") from e


def _terminate_vm_sync(cred, sub_id: str, rg: str, vm_name: str) -> None:
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)

    nic_name = None
    pip_name = None
    try:
        vm = compute.virtual_machines.get(rg, vm_name)
        if vm.network_profile and vm.network_profile.network_interfaces:
            nic_id = vm.network_profile.network_interfaces[0].id
            nic_name = nic_id.split("/")[-1]
            nic = network.network_interfaces.get(rg, nic_name)
            if nic.ip_configurations:
                pip_ref = nic.ip_configurations[0].public_ip_address
                if pip_ref:
                    pip_name = pip_ref.id.split("/")[-1]
    except Exception as e:
        logger.warning("Could not get VM NIC/PIP info before delete: %s", e)

    compute.virtual_machines.begin_delete(rg, vm_name).result()

    if nic_name:
        try:
            network.network_interfaces.begin_delete(rg, nic_name).result()
        except Exception as e:
            logger.warning("Failed to delete NIC %s: %s", nic_name, e)

    if pip_name:
        try:
            network.public_ip_addresses.begin_delete(rg, pip_name).result()
        except Exception as e:
            logger.warning("Failed to delete PIP %s: %s", pip_name, e)


async def terminate_vm(rg: str, vm_name: str) -> None:
    from . import azure_nat_service
    subnet_id = await vm_subnet(rg, vm_name) if azure_nat_service.enabled() else ""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_terminate_vm_sync, cred, sub_id, rg, vm_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to terminate VM {vm_name}: {e}") from e
    # After the NIC is gone, so the subnet's own count no longer includes this VM.
    await azure_nat_service.release(subnet_id)



# ── Power (start / suspend) ───────────────────────────────────────────────────
# A cloud VM was deploy-or-destroy until this: every on-prem hypervisor here has had
# /power/* for its whole life, and the only lifecycle lever the four clouds offered was
# the irreversible one. The per-cloud verbs are not interchangeable — each has a wrong
# choice that looks right and costs money, so they are spelled out where they are made.


def _power_vm_sync(cred, sub_id: str, rg: str, vm_name: str, action: str) -> None:
    compute = _get_compute(cred, sub_id)
    if action == "start":
        compute.virtual_machines.begin_start(rg, vm_name).result()
        return
    # DEALLOCATE, never begin_power_off. Power-off leaves the VM "Stopped" and still
    # billing for its compute, so a schedule built on it would pay the full bill every
    # night while every page reported the fleet asleep. Only deallocate reaches
    # "Stopped (deallocated)".
    compute.virtual_machines.begin_deallocate(rg, vm_name).result()


async def power_vm(rg: str, vm_name: str, action: str) -> None:
    """Start or deallocate one Azure VM."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_power_vm_sync, cred, sub_id, rg, vm_name, action)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to {action} VM {vm_name}: {e}") from e


# ── Pinning a private address, so a suspend can be scheduled ──────────────────
# An Azure VM's private address is Dynamic by ARM default, and a Dynamic address is
# RELEASED when the VM is deallocated. The VM can therefore come back on a different one
# — by which point the wire-up has written the old address into a PRA jump item, a
# Password Safe managed system and an Entitle integration, none of which has an update
# path (`terraform_pra_service` exposes provision and remove and nothing between). That
# is why `vm_suspend_policy` refused Azure outright, and this is the refusal's cause.
#
# **Pin the address ARM already chose; never choose one.** `pov_cloud_azure._next_free_ip`
# takes the other route — scan the resource group's NICs, take the lowest address not in
# use — which is correct there because each POV environment owns its resource group. An
# estate shares one (`azure_resource_group`) and ships `azure_bulk_deploy`, so two deploys
# in flight would read the same lowest-free address and the second create would fail with
# an ARM conflict naming nothing useful. Ratifying an allocation ARM has already made
# cannot collide with anything, and a static private address is free on Azure.


def _pin_nic_private_address_sync(network, rg: str, nic_name: str) -> dict:
    """Freeze the private address this NIC already has. ``{"address", "already_static"}``.

    **Read-modify-write.** The NIC is fetched, its one field flipped, and the object that
    came back is PUT as-is. Building a fresh ``NetworkInterface`` here would post a NIC
    without the NSG association, the public IP reference or accelerated networking — ARM
    treats a PUT as the whole desired state, so everything absent is removed.

    The address does not change, so nothing that has been told it is invalidated: this
    only stops ARM reclaiming it on deallocate.

    Idempotent — an already-static NIC is left alone rather than rewritten, so scheduling
    a VM twice issues one write.
    """
    nic = network.network_interfaces.get(rg, nic_name)
    configs = nic.ip_configurations or []
    if not configs:
        raise AzureError(f"NIC {nic_name} has no IP configuration to pin.")
    cfg = configs[0]

    if (cfg.private_ip_allocation_method or "").lower() == "static":
        return {"address": cfg.private_ip_address, "already_static": True}

    address = cfg.private_ip_address
    if not address:
        # A deallocated VM's Dynamic configuration may report no address at all. Pinning
        # nothing is not a thing, and pinning the last address we remember could claim one
        # that now belongs to somebody else's instance — the exact failure this prevents.
        raise AzureError(
            f"NIC {nic_name} has no private address to pin — the VM is deallocated. "
            f"Start it, then set the schedule.")

    cfg.private_ip_allocation_method = "Static"
    network.network_interfaces.begin_create_or_update(rg, nic_name, nic).result()
    logger.info("Azure: pinned %s private address %s (Dynamic -> Static)", nic_name, address)
    return {"address": address, "already_static": False}


def _pin_private_address_sync(cred, sub_id: str, rg: str, nic_name: str) -> dict:
    return _pin_nic_private_address_sync(_get_network(cred, sub_id), rg, nic_name)


async def pin_private_address(rg: str, nic_name: str) -> dict:
    """Pin one NIC's private address so its VM can carry a suspend schedule."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_pin_private_address_sync, cred, sub_id, rg, nic_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to pin the private address of {nic_name}: {e}") from e


# ── Tunnel-capable BeyondTrust Jumpoint on an Azure VM ────────────────────────
# Azure Container Instances (the run_aci_jumpoint_task path) is serverless and
# CANNOT do protocol tunneling — a BT Jumpoint needs NET_ADMIN + NET_RAW +
# IPC_LOCK and /dev/net/tun, which ACI forbids. So for the cloud-database tunnel
# the Jumpoint runs as a PRIVILEGED container on a real Azure VM (cloud-init runs
# `docker run --privileged --device /dev/net/tun …`). One shared, ref-counted VM.

# ── Network-tunnel address pool ───────────────────────────────────────────────
# A PRA **Network Tunnel** leases the operator a real address ON the target network
# for the life of the session. The Gateway asks DHCP for it first, which Azure will
# never answer — Azure's DHCP only serves an address already bound to a NIC — so it
# falls back to the "Managed IP Addresses for Protocol Tunnel" pool configured on the
# Gateway in the Pathfinder console, and then **ARPs to validate the address**. An
# address Azure does not know about gets no ARP reply, and the agent refuses it:
#
#   Timeout: No valid ARP reply received from 10.99.5.202 in 2000ms
#   Allocated IP address [10.99.5.202] not an existing Azure resource?  Is it
#     configured as a secondary IP address on the virtual NIC of the Gateway VM?
#   setup: Exception - Address: 0.0.0.0 not found
#
# So every pool address has to exist as a SECONDARY ipconfig on the Gateway's NIC.
# Registering them makes the fabric answer ARP with the subnet gateway's own MAC, and
# the agent binds the lease as a /32 on eth0 — that bound /32 is the success tell.
# A UDR is NOT the answer here; the product is Azure-aware and asks for ipconfigs.
#
# The pool must MATCH what is configured in the Pathfinder console — the dashboard
# cannot read or write that — so the derived value is logged and returned in the
# ensure metadata for the operator to copy across.

# The arithmetic moved to `tunnel_pool` when AWS and GCP grew the same feature — three
# copies of "which addresses do we take" would drift, and the reserved-address rules
# differ per cloud in ways that are easy to get subtly wrong. These names stay as thin
# Azure-bound delegates: they are the vocabulary the rest of this module and its tests
# already use, and Azure's derived output is unchanged (10.99.5.247-.254 for a /24).
from .tunnel_pool import POOL_MAX as _TUNNEL_POOL_MAX  # noqa: E402,F401  (kept: its tests read it here)
from .tunnel_pool import POOL_SIZE as _TUNNEL_POOL_SIZE  # noqa: E402


def derive_tunnel_pool(subnet_prefix: str, size: int = _TUNNEL_POOL_SIZE) -> list[str]:
    """The last ``size`` usable addresses of ``subnet_prefix``, as dotted strings.

    Taken from the TOP of the subnet on purpose: Azure hands out dynamic addresses
    from the bottom (.4 upward), so the top stays clear of real hosts the longest.
    Azure reserves the first four addresses of every subnet (network, gateway and two
    for DNS) plus the broadcast address. A subnet too small to give ``size`` addresses
    yields however many it can rather than raising; an unparseable prefix yields [].
    """
    from . import tunnel_pool
    return tunnel_pool.derive_pool(subnet_prefix, "azure", size)


def parse_tunnel_pool(spec: str) -> list[str]:
    """Expand an operator-supplied pool into addresses. Accepts ``a.b.c.d-a.b.c.e``
    (inclusive), a CIDR, or a single address. Returns [] for anything unparseable —
    the caller falls back to deriving, because refusing to build the Gateway over a
    malformed optional setting would be the worse failure."""
    from . import tunnel_pool
    return tunnel_pool.parse_pool(spec)


def resolve_tunnel_pool(spec: str, subnet_prefix: str) -> list[str]:
    """The pool to register: an explicit ``spec`` when it parses, else derived from
    the subnet. Keeping both behind one call is what stops the two paths drifting."""
    from . import tunnel_pool
    return tunnel_pool.resolve_pool(spec, subnet_prefix, "azure")


def _subnet_parts(subnet_id: str) -> tuple[str, str, str]:
    """(resource_group, vnet, subnet) from an ARM subnet id; ("","","") if it does
    not look like one."""
    p = [s for s in (subnet_id or "").split("/") if s]
    try:
        return (p[p.index("resourceGroups") + 1],
                p[p.index("virtualNetworks") + 1],
                p[p.index("subnets") + 1])
    except (ValueError, IndexError):
        return ("", "", "")


def _subnet_network_sync(cred, sub_id: str, subnet_id: str) -> dict:
    srg, vnet, sub = _subnet_parts(subnet_id)
    if not (srg and vnet and sub):
        return {}
    network = _get_network(cred, sub_id)
    s = network.subnets.get(srg, vnet, sub)
    v = network.virtual_networks.get(srg, vnet)
    prefixes = list(s.address_prefixes or []) or ([s.address_prefix] if s.address_prefix else [])
    space = list(getattr(v.address_space, "address_prefixes", None) or []) if v.address_space else []
    return {"subnet_cidrs": prefixes, "subnet_name": sub,
            "network_name": vnet, "network_cidrs": space}


async def subnet_network(subnet_id: str) -> dict:
    """A subnet's address prefixes and its VNet's address space, for a form to suggest:
    ``{"subnet_cidrs", "subnet_name", "network_name", "network_cidrs"}``, or ``{}`` when
    ``subnet_id`` is not an ARM subnet id. Raises AzureError when it cannot be read."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_subnet_network_sync, cred, sub_id, subnet_id)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to read subnet {subnet_id}: {e}") from e


def _vm_jumpoint_cloud_init(container_image: str, deploy_key: str,
                            install_db_clients: bool = False) -> str:
    """Base64 cloud-init: install Docker, then run the BT Jumpoint container
    privileged with /dev/net/tun (the caps a protocol tunnel needs) and on the
    HOST network (what a network tunnel needs on top). The deploy key is an
    opaque token, single-quoted for the shell.

    When ``install_db_clients`` is set (for the Password Safe Azure cloud-DB
    onboarding) it also installs the native DB clients the "{engine} Azure Run
    Command Plugin" invokes on this VM at rotation time: psql (/usr/bin/psql),
    mysql (/usr/bin/mysql) and sqlcmd (/opt/mssql-tools18/bin/sqlcmd, from the
    Microsoft apt repo). This is a fresh-VM head start — the onboarding also
    ensures the clients idempotently over Run Command, covering a reused VM."""
    import base64
    packages = ["docker.io"]
    runcmd = ["modprobe tun || true", "systemctl enable --now docker"]
    if install_db_clients:
        packages += ["postgresql-client", "mysql-client", "curl",
                     "gnupg", "apt-transport-https"]
        runcmd += [
            "curl -fsSL https://packages.microsoft.com/keys/microsoft.asc "
            "-o /etc/apt/trusted.gpg.d/microsoft.asc",
            "curl -fsSL https://packages.microsoft.com/config/ubuntu/22.04/prod.list "
            "-o /etc/apt/sources.list.d/mssql-release.list",
            "apt-get update",
            "ACCEPT_EULA=Y apt-get install -y mssql-tools18 unixodbc-dev",
        ]
    # --network host is load-bearing for a NETWORK Tunnel Jump, and invisible to a
    # protocol tunnel — which is why this was missed. On the default bridge the
    # container's only interface is 172.17.0.x/16: a protocol tunnel opens an OUTBOUND
    # TCP socket and Docker masquerades it, so it works, while a network tunnel asks
    # the Jumpoint to route L3 for a subnet that is not on any interface it can see.
    # Both jumpoint-subnet (10.99.5.0/24) and vm-subnet (10.99.2.0/24) fail identically.
    # Host networking costs no inbound exposure here: the VM's public IP is Standard
    # SKU with no NSG attached, which is deny-all inbound by default.
    runcmd.append(
        "docker run -d --restart always --name jumpoint --network host "
        "--privileged --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW "
        f"-e DEPLOY_KEY='{deploy_key}' {container_image}")
    lines = ["#cloud-config", "package_update: true", "packages:"]
    lines += [f"  - {p}" for p in packages]
    lines.append("runcmd:")
    lines += [f"  - [ sh, -c, {json.dumps(c)} ]" for c in runcmd]
    cloud_init = "\n".join(lines) + "\n"
    return base64.b64encode(cloud_init.encode()).decode()


def _subnet_prefix(network, subnet_id: str) -> str:
    """The address prefix of ``subnet_id`` (e.g. "10.99.5.0/24"), or "" — best-effort,
    because a pool we cannot derive must not block the Gateway from coming up."""
    srg, vnet, sub = _subnet_parts(subnet_id)
    if not (srg and vnet and sub):
        return ""
    try:
        s = network.subnets.get(srg, vnet, sub)
        return s.address_prefix or (list(s.address_prefixes or [""]) or [""])[0]
    except Exception as e:
        logger.warning("tunnel-pool: cannot read subnet %s: %s", sub, e)
        return ""


def _ensure_tunnel_ipconfigs(network, rg: str, nic_name: str, subnet_id: str,
                             pool: list[str]) -> list[str]:
    """Register each pool address as a static SECONDARY ipconfig on the NIC. Returns
    the pool actually present afterwards.

    Idempotent and additive: only MISSING addresses are added, and existing ipconfigs
    (including the primary, which carries the public IP) are never rewritten. Runs on
    the reuse path too — an already-built Gateway predating this code has none of
    these, and that is exactly the VM that silently loses network tunnels."""
    if not pool:
        return []
    try:
        nic = network.network_interfaces.get(rg, nic_name)
    except Exception as e:
        logger.warning("tunnel-pool: cannot read NIC %s: %s", nic_name, e)
        return []
    have = {getattr(c, "private_ip_address", None) for c in (nic.ip_configurations or [])}
    missing = [ip for ip in pool if ip not in have]
    if not missing:
        return pool
    for ip in missing:
        nic.ip_configurations.append(NetworkInterfaceIPConfiguration(
            name=f"ipconfig-tnl{ip.split('.')[-1]}", subnet={"id": subnet_id},
            private_ip_allocation_method="Static", private_ip_address=ip,
        ))
    try:
        network.network_interfaces.begin_create_or_update(rg, nic_name, nic).result()
        logger.info("tunnel-pool: registered %d address(es) on %s (%s)",
                    len(missing), nic_name, ", ".join(missing))
        return pool
    except Exception as e:
        # Never fatal: protocol tunnels and every other Gateway function work without
        # the pool. Only NETWORK tunnels need it, and the log says which addresses.
        logger.warning("tunnel-pool: could not register %s on %s: %s",
                       ", ".join(missing), nic_name, e)
        return []


def _run_vm_jumpoint_sync(
    cred, sub_id: str, rg: str, location: str, subnet_id: str, name: str,
    container_image: str, deploy_key: str, vm_size: str,
    admin_username: str, admin_password: str, install_db_clients: bool = False,
    tunnel_pool_spec: str = "",
) -> dict:
    """Find-or-create an Azure VM running the BT Jumpoint container. Idempotent on
    name: returns ``reused=True`` when it already exists. The NIC carries a
    **Standard SKU, Static** public IP used solely for a stable, knowable EGRESS
    address (the dashboard whitelists it in the Rancher node firewall). Standard
    public IPs are *secure by default* — all inbound is blocked unless an NSG
    explicitly allows it, and none is attached — so this adds no ingress path.

    Also registers the network-tunnel address pool as secondary ipconfigs (see the
    section comment above ``derive_tunnel_pool``) and returns it as ``tunnel_pool``
    so the caller can show the operator what to put in the Pathfinder console."""
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    pip_name = f"{name}-pip"
    nic_name = f"{name}-nic"
    pool = resolve_tunnel_pool(tunnel_pool_spec, _subnet_prefix(network, subnet_id))
    try:
        existing = compute.virtual_machines.get(rg, name)
    except Exception:
        existing = None
    if existing is not None:
        # Reuse: surface the existing egress (public) IP so callers can whitelist it.
        public_ip = ""
        try:
            public_ip = network.public_ip_addresses.get(rg, pip_name).ip_address or ""
        except Exception:
            pass  # older jumpoint without a PIP → caller falls back to a manual CIDR
        # A Gateway built before this existed has no pool; add it without touching
        # anything else, so network tunnels start working without a rebuild.
        return {"vm_id": existing.id, "vm_name": name, "resource_group": rg,
                "reused": True, "public_ip": public_ip,
                "tunnel_pool": _ensure_tunnel_ipconfigs(
                    network, rg, nic_name, subnet_id, pool)}

    # "gateway", not the VM's name: VMs, databases and K8s tunnels all share this host.
    # Hosts created before this still carry purpose=clouddb-jumpoint — nothing matches
    # on the value, and api/azure.py's Deployed By column accepts both.
    tags = {"managed-by": "vm-dashboard", "purpose": "gateway"}
    # Standard + Static = secure-by-default (no inbound) egress IP.
    pip = network.public_ip_addresses.begin_create_or_update(
        rg, pip_name,
        PublicIPAddress(location=location, sku=PublicIPAddressSku(name="Standard"),
                        public_ip_allocation_method="Static", tags=tags),
    ).result()
    ip_config = NetworkInterfaceIPConfiguration(
        name="ipconfig1", subnet={"id": subnet_id},
        private_ip_allocation_method="Dynamic",
        public_ip_address={"id": pip.id},
        primary=True,   # required once the pool adds siblings below
    )
    # The pool goes on at CREATE time rather than via a follow-up update: one ARM call,
    # and the Gateway is never briefly live without the addresses its tunnels need.
    ip_configs = [ip_config] + [
        NetworkInterfaceIPConfiguration(
            name=f"ipconfig-tnl{ip.split('.')[-1]}", subnet={"id": subnet_id},
            private_ip_allocation_method="Static", private_ip_address=ip,
        ) for ip in pool
    ]
    # enable_ip_forwarding is the Azure-fabric half of a NETWORK Tunnel Jump. Linux
    # forwards happily (docker sets net.ipv4.ip_forward=1), but Azure drops any frame
    # leaving a NIC whose source IP is not that NIC's own unless this is set — so a
    # tunnel that preserves the console's virtual source address comes up green and
    # carries nothing, with no error on either side. Costs nothing when unused.
    nic = network.network_interfaces.begin_create_or_update(
        rg, nic_name, NetworkInterface(location=location, ip_configurations=ip_configs,
                                       enable_ip_forwarding=True, tags=tags)
    ).result()

    image_ref = ImageReference(
        publisher="Canonical", offer="0001-com-ubuntu-server-jammy",
        sku="22_04-lts", version="latest",
    )
    os_profile = OSProfile(
        computer_name=name[:15],
        admin_username=admin_username,
        admin_password=admin_password,
        linux_configuration=LinuxConfiguration(disable_password_authentication=False),
        custom_data=_vm_jumpoint_cloud_init(container_image, deploy_key, install_db_clients),
    )
    vm_params = VirtualMachine(
        location=location, tags=tags,
        hardware_profile=HardwareProfile(vm_size=vm_size),
        storage_profile=StorageProfile(
            image_reference=image_ref,
            os_disk=OSDisk(create_option=DiskCreateOptionTypes.FROM_IMAGE, delete_option="Delete"),
        ),
        os_profile=os_profile,
        network_profile=NetworkProfile(
            network_interfaces=[NetworkInterfaceReference(id=nic.id, primary=True)]
        ),
    )
    vm = compute.virtual_machines.begin_create_or_update(rg, name, vm_params).result()
    return {"vm_id": vm.id, "vm_name": name, "resource_group": rg, "reused": False,
            "public_ip": (pip.ip_address or ""), "tunnel_pool": pool}


async def run_vm_jumpoint(
    rg: str, location: str, subnet_id: str, name: str,
    container_image: str, deploy_key: str, vm_size: str = "Standard_B1s",
    admin_username: str = "jpadmin", admin_password: str = "",
    install_db_clients: bool = False, tunnel_pool_spec: str = "",
) -> dict:
    """Ensure an Azure VM Jumpoint (idempotent on name). The VM egresses via a
    Standard, secure-by-default (no inbound) public IP on its NIC, returned as
    ``public_ip`` so callers can whitelist that stable egress address; it phones
    home to PRA over egress. ``install_db_clients`` bakes the native DB clients
    into the VM for the Password Safe cloud-DB Run Command plugin (fresh-VM only).

    ``tunnel_pool_spec`` overrides the derived network-tunnel address pool; blank
    derives it from the subnet. Either way the result is returned as ``tunnel_pool``
    — it has to be entered in the Pathfinder console by hand, so the caller needs to
    be able to show it."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _run_vm_jumpoint_sync, cred, sub_id, rg, location, subnet_id, name,
            container_image, deploy_key, vm_size, admin_username, admin_password,
            install_db_clients, tunnel_pool_spec,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to start Azure VM Jumpoint {name}: {e}") from e


async def stop_vm_jumpoint(rg: str, name: str) -> None:
    """Delete the Jumpoint VM (+ its NIC). Best-effort."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_terminate_vm_sync, cred, sub_id, rg, name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to stop Azure VM Jumpoint {name}: {e}") from e


# ── Azure VM Run Command (in-guest shell over the control plane) ──────────────
# The control-plane analog of aws_service.ssm_send_command: run a shell script in
# a VM's guest via the Azure VM agent (waagent) without any inbound path to the
# VM. Used to run the DB client on the shared jump VM for the Password Safe
# cloud-DB onboarding (managed-user creation + plugin key material).

_RUN_CMD_MARKER = "__PSRC__"

# Azure hands back the guest's output in one of two shapes, and which one arrives is
# decided by the GUEST OS rather than by the SDK call:
#
#   Windows (RunPowerShellScript) → two statuses, coded ComponentStatus/StdOut/succeeded
#                                   and ComponentStatus/StdErr/succeeded;
#   Linux   (RunShellScript)      → ONE status, coded ProvisioningState/succeeded (or
#                                   /failed), with BOTH streams packed into its single
#                                   message: "<verdict>\n[stdout]\n…\n[stderr]\n…".
#
# The clouddb jump VM is Ubuntu, so only the second shape ever reaches this module.
# Reading only the first is what made every Azure Password Safe cloud-DB onboarding
# fail identically with "status=Failed, rc=-1" and nothing after the colon: the exit
# marker AND the real error were both sitting in a message nobody parsed, so a run
# that had actually succeeded was indistinguishable from one that never started.
_STDOUT_SECTION = "[stdout]"
_STDERR_SECTION = "[stderr]"


def _split_packed_message(msg: str) -> tuple:
    """Split a Linux Run Command status message into (stdout, stderr).

    The verdict line ahead of ``[stdout]`` is kept on stderr rather than dropped: on a
    failed script it is the only place the guest's exit status appears ("failed to
    execute command: command terminated with exit status=100"), and on an
    extension-level failure — the script never ran at all — it is the entire diagnosis."""
    head, sep, rest = msg.partition(_STDOUT_SECTION)
    verdict = head.strip()
    if verdict.lower().startswith("enable succeeded"):
        verdict = ""          # the happy-path preamble carries no information
    if not sep:
        return "", verdict or msg.strip()
    out, sep2, err = rest.partition(_STDERR_SECTION)
    err = err.strip() if sep2 else ""
    return out.strip(), "\n".join(part for part in (verdict, err) if part)


def _parse_run_command_output(result) -> tuple:
    """Pull (stdout, stderr) out of a RunCommandResult's InstanceViewStatus list.

    Handles both shapes described above; the per-stream one wins when present."""
    stdout = stderr = packed = ""
    for st in (getattr(result, "value", None) or []):
        code = (getattr(st, "code", "") or "").lower()
        msg = getattr(st, "message", "") or ""
        if "stdout" in code:
            stdout = msg
        elif "stderr" in code:
            stderr = msg
        elif msg:
            packed = msg
    if not (stdout or stderr) and packed:
        return _split_packed_message(packed)
    return stdout, stderr


def _run_command_script(commands: list) -> list:
    """Wrap the caller's commands so the in-guest shell surfaces the real exit code
    despite Azure reporting ARM-level success even when the script fails: ``set -e``
    aborts on the first failure, and an EXIT trap prints the marker with that status.

    The marker is printed from a trap rather than as a trailing line precisely so a
    failure still reports a REAL exit code. A trailing ``echo`` only ever runs when
    everything succeeded, which left every in-guest failure sharing one uninformative
    rc of -1. Trap-printed, the marker is also the last thing on stdout either way,
    so it survives Run Command truncating output to the last 4 KB."""
    return (["set -e", f"""trap 'rc=$?; echo "{_RUN_CMD_MARKER}=$rc"' EXIT"""]
            + list(commands))


def _finalize_run_result(stdout: str, stderr: str) -> dict:
    """Turn parsed (stdout, stderr) into the ssm_send_command-shaped result: pull the
    exit-code marker out of stdout so callers get a real {status, response_code} and
    treat both clouds identically.

    Falls back to the exit status in Azure's own verdict line when the marker is
    missing — an older guest without the trap, or output truncated past it — so a
    caller's error message names a cause instead of the catch-all -1."""
    response_code = -1
    m = re.search(rf"{_RUN_CMD_MARKER}=(\d+)", stdout or "")
    if m:
        response_code = int(m.group(1))
        stdout = stdout.replace(m.group(0), "").rstrip()
    else:
        verdict = re.search(r"exit status=(\d+)", stderr or "")
        if verdict:
            response_code = int(verdict.group(1))
    return {
        "status": "Success" if response_code == 0 else "Failed",
        "response_code": response_code,
        "stdout": stdout,
        "stderr": stderr or "",
    }


# Azure serialises Run Command STRICTLY per VM: the action installs the
# RunCommandLinux extension, runs the script and removes it again, and a second
# invocation while that is in flight is rejected outright with HTTP 409 —
# "(Conflict) Run command extension execution is in progress. Please wait for
# completion before invoking a run command." There is no queue on Azure's side.
#
# The jump VM this module drives is SHARED by every cloud-database onboarding in a
# region, and the job runner happily has two `clouddb_ps_register` jobs in flight at
# once, so the collision is ordinary rather than exotic: two registrations claimed two
# seconds apart on 2026-09-02 put two run commands on `clouddb-jumpoint`, and the
# second job died on the 409 at 0s having done nothing. Waiting the other run out is
# the whole fix — it is a lock, not a fault, and the holder finishes in minutes.
#
# Deliberately a retry rather than an in-process lock: a lock is per WORKER PROCESS
# (see the process-local-state trap that has bitten this codebase before), so it would
# still let two replicas — or the app and the worker — collide, while the 409 itself is
# authoritative for every caller in the subscription.
_RUN_CMD_BUSY_MARKER = "run command extension execution is in progress"
_RUN_CMD_BUSY_WAIT = 900       # how long to wait out another run command, seconds
_RUN_CMD_BUSY_POLL = 15        # gap between attempts, seconds


class _RunCommandBusy(Exception):
    """Another run command owns this VM's run-command extension (Azure's 409)."""


def _is_run_command_busy(exc: Exception) -> bool:
    """Whether ``exc`` is Azure refusing a run command because one is already running.

    Matched on the message, not only on the 409 status: a resource group / VM name
    conflict is also a 409 here and must NOT be waited out."""
    return _RUN_CMD_BUSY_MARKER in str(exc).lower()


def _run_vm_command_sync(cred, sub_id: str, rg: str, vm_name: str,
                         commands: list, timeout: int, powershell: bool = False) -> dict:
    compute = _get_compute(cred, sub_id)
    # A Windows guest runs the lines as one PowerShell script, unwrapped: the exit-code
    # trap is bash. Its caller reads its own sentinel off stdout instead.
    run_input = (RunCommandInput(command_id="RunPowerShellScript", script=list(commands))
                 if powershell else
                 RunCommandInput(command_id="RunShellScript",
                                 script=_run_command_script(commands)))
    try:
        poller = compute.virtual_machines.begin_run_command(rg, vm_name, run_input)
    except Exception as e:
        if _is_run_command_busy(e):
            raise _RunCommandBusy(str(e)) from e
        raise
    result = poller.result(timeout=timeout)
    if not poller.done():
        # LROPoller.result(timeout=) does NOT abort the operation — it stops WAITING and
        # hands back whatever was last polled, which here parses into an empty result
        # and so reports the catch-all "Failed, rc=-1, no output". Say what actually
        # happened instead: the script is still running in the guest, which is also why
        # the next call to this VM will be met with the busy 409 above.
        raise AzureError(
            f"Azure VM Run Command on {vm_name} was still running after {timeout}s — "
            f"the guest script has not finished (it keeps running on the VM). Nothing "
            f"was read back; retry once it completes.")
    stdout, stderr = _parse_run_command_output(result)
    return _finalize_run_result(stdout, stderr)


async def vm_run_powershell(rg: str, vm_name: str, script: str, *,
                            timeout: int = 600) -> dict:
    """Run a PowerShell ``script`` in a Windows VM's guest via Run Command and wait.

    Returns ``{status, response_code, stdout, stderr}`` like :func:`vm_run_command`, but
    ``status`` / ``response_code`` carry no in-guest exit code (there is no bash trap on
    Windows), so a caller decides success from what the script prints."""
    return await vm_run_command(rg, vm_name, script.splitlines(), timeout=timeout,
                                powershell=True)


async def vm_run_command(rg: str, vm_name: str, commands: list, *,
                         timeout: int = 300,
                         busy_timeout: int = _RUN_CMD_BUSY_WAIT,
                         powershell: bool = False) -> dict:
    """Run shell ``commands`` in a VM's guest via Azure VM Run Command and wait for
    the result. Returns ``{status, response_code, stdout, stderr}`` — the same shape
    as :func:`aws_service.ssm_send_command`: a non-Success status (or non-zero
    response_code) is surfaced to the caller rather than raised, so callers decide
    whether an in-guest failure is fatal. Only a transport/SDK error raises.

    A run command already executing on ``vm_name`` is waited out for up to
    ``busy_timeout`` seconds rather than raised (see the note above): the VM is shared,
    so "busy" is the normal state of a second concurrent onboarding, not a failure.
    The sleep is on the event loop, not in the SDK thread, so waiting here does not
    hold a slot in Azure's bounded pool."""
    deadline = time.monotonic() + max(0, busy_timeout)
    waited = False
    while True:
        try:
            cred, sub_id = await _ensure_creds()
            result = await _to_thread(
                _run_vm_command_sync, cred, sub_id, rg, vm_name, commands, timeout,
                powershell)
            if waited:
                logger.info("Azure Run Command on %s started after waiting out another "
                            "run command", vm_name)
            return result
        except _RunCommandBusy as busy:
            if time.monotonic() >= deadline:
                raise AzureError(
                    f"Azure VM Run Command on {vm_name} could not start: another run "
                    f"command has been executing on that VM for more than "
                    f"{busy_timeout}s. That VM is shared by every cloud-database "
                    f"onboarding in its region — either another onboarding is still "
                    f"running (retry when it finishes) or a previous one left a hung "
                    f"script behind, which restarting the VM clears.") from busy
            waited = True
            logger.info("Azure Run Command on %s is busy (another run command is "
                        "executing) — retrying in %ss", vm_name, _RUN_CMD_BUSY_POLL)
            await asyncio.sleep(_RUN_CMD_BUSY_POLL)
        except AzureError:
            raise
        except Exception as e:
            raise AzureError(f"Azure VM Run Command on {vm_name} failed: {e}") from e


def _create_image_from_vm_sync(cred, sub_id: str, rg: str, vm_name: str, image_name: str, generalize: bool) -> dict:
    compute = _get_compute(cred, sub_id)

    if generalize:
        compute.virtual_machines.begin_deallocate(rg, vm_name).result()
        compute.virtual_machines.generalize(rg, vm_name)

    vm = compute.virtual_machines.get(rg, vm_name)
    # Models, not a raw dict: azure-mgmt-compute 38.x sends a snake_case dict to ARM
    # verbatim (no snake->camel mapping, no `properties` nesting), which Azure rejects
    # with "Could not find member 'source_virtual_machine' on object of type
    # 'ResourceDefinition'".
    from azure.mgmt.compute.models import Image, SubResource
    image_params = Image(
        location=vm.location,
        source_virtual_machine=SubResource(id=vm.id),
        tags={"managed-by": "vm-dashboard"},
    )

    img = compute.images.begin_create_or_update(rg, image_name, image_params).result()
    return {"image_id": img.id, "name": img.name, "state": img.provisioning_state}


async def create_image_from_vm(rg: str, vm_name: str, image_name: str, generalize: bool) -> dict:
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _create_image_from_vm_sync, cred, sub_id, rg, vm_name, image_name, generalize
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to create image from VM {vm_name}: {e}") from e


# ── Network options ────────────────────────────────────────────────────────────

def _get_ssh_keys_sync(cred, sub_id: str, rg: str) -> list:
    """List SSH public key resources from the resource group."""
    compute = _get_compute(cred, sub_id)
    ssh_keys = []
    try:
        for key_resource in compute.ssh_public_keys.list_by_resource_group(rg):
            ssh_keys.append({
                "id": key_resource.id,
                "name": key_resource.name,
                "public_key": key_resource.public_key,
                "resource_group": rg,
            })
        logger.info("SSH: found %d SSH public keys in RG=%s", len(ssh_keys), rg)
    except Exception as e:
        logger.warning("Failed to list SSH keys from rg=%s: %s", rg, e, exc_info=True)
    return ssh_keys


def _get_network_options_sync(cred, sub_id: str, location: str, vnet_rg: str, rg: str) -> dict:
    network = _get_network(cred, sub_id)
    compute = _get_compute(cred, sub_id)
    warnings: list[str] = []

    def _status_code(exc: Exception):
        return (
            getattr(exc, "status_code", None)
            or getattr(getattr(exc, "response", None), "status_code", None)
        )

    try:
        sizes_raw = sorted(
            [s for s in compute.virtual_machine_sizes.list(location)
             if s.name.startswith(("Standard_B", "Standard_D", "Standard_E", "Standard_F"))],
            key=lambda s: (s.number_of_cores, s.memory_in_mb)
        )
        sizes = [s.name for s in sizes_raw]
    except Exception as e:
        logger.warning("Failed to list VM sizes for location=%s: %s", location, e)
        sizes = []
        warnings.append(f"VM sizes for location '{location}' could not be listed: {e}.")

    # Location dropdown for the Azure deploy form — from the shared region catalog.
    locations = region_catalog.region_ids("azure")

    subnets = []
    search_rg = vnet_rg or rg
    logger.info("Network options: searching for subnets in RG=%s", search_rg)
    try:
        vnets = list(network.virtual_networks.list(search_rg))
        logger.info("Network options: found %d VNets in RG=%s", len(vnets), search_rg)
        for vnet in vnets:
            # Only surface subnets whose VNet is in the requested region — a NIC
            # can't attach to a subnet in another region (the cross-region failure).
            if location and _normalize_region(vnet.location) != _normalize_region(location):
                continue
            logger.info("Network options: VNet %s (%s) has %d subnets", vnet.name, vnet.location, len(vnet.subnets or []))
            for subnet in (vnet.subnets or []):
                subnets.append({
                    "id": subnet.id,
                    "name": subnet.name,
                    "address_prefix": subnet.address_prefix or "",
                    "vnet_name": vnet.name,
                    # Delegated subnets (e.g. aci-subnet → ContainerInstance) can't
                    # host VM NICs; surface this so the Desktops picker can guard.
                    "delegations": [d.service_name for d in (subnet.delegations or [])],
                })
    except Exception as e:
        logger.warning("Failed to list subnets from rg=%s: %s", search_rg, e, exc_info=True)
        if _status_code(e) in (401, 403):
            warnings.append(
                f"Subnets in resource group '{search_rg}' are inaccessible: {e}. "
                f"Grant the dashboard service principal Reader on that resource group."
            )
        else:
            warnings.append(f"Subnets in resource group '{search_rg}' could not be listed: {e}.")

    nsgs = []
    try:
        nsgs_list = list(network.network_security_groups.list(search_rg))
        logger.info("Network options: found %d NSGs in RG=%s", len(nsgs_list), search_rg)
        for nsg in nsgs_list:
            if location and _normalize_region(nsg.location) != _normalize_region(location):
                continue
            nsgs.append({"id": nsg.id, "name": nsg.name, "resource_group": search_rg})
    except Exception as e:
        logger.warning("Failed to list NSGs from rg=%s: %s", search_rg, e, exc_info=True)
        if _status_code(e) in (401, 403):
            warnings.append(
                f"Network Security Groups in resource group '{search_rg}' are inaccessible: {e}. "
                f"Grant the dashboard service principal Reader on that resource group."
            )
        else:
            warnings.append(f"Network Security Groups in resource group '{search_rg}' could not be listed: {e}.")

    ssh_keys = _get_ssh_keys_sync(cred, sub_id, rg)

    logger.info("Network options: returning subnets=%d, nsgs=%d, ssh_keys=%d, locations=%d, sizes=%d",
                len(subnets), len(nsgs), len(ssh_keys), len(locations), len(sizes))
    return {
        "location": location,
        "locations": locations,
        "vm_sizes": sizes[:50],
        "subnets": subnets,
        "nsgs": nsgs,
        "ssh_keys": ssh_keys,
        "warnings": warnings,
    }


async def get_network_options(location: str, vnet_rg: str, rg: str) -> dict:
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_get_network_options_sync, cred, sub_id, location, vnet_rg, rg)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to get network options: {e}") from e


# ── ACI Jumpoint (mirrors ECS Jumpoint in aws_service.py) ─────────────────────

_JUMPOINT_CONTAINER_GROUP_PREFIX = "bt-jumpoint-azure"


def _get_storage_account_key_sync(cred, sub_id: str, rg: str, account_name: str) -> str:
    storage_client = StorageManagementClient(cred, sub_id)
    result = storage_client.storage_accounts.list_keys(rg, account_name)
    # azure-mgmt-storage 25.x models are Mapping-like: attribute access to
    # ``result.keys`` resolves to the dict ``keys()`` METHOD, not the
    # StorageAccountKey list (``keys.keys[0]`` → "'method' object is not
    # subscriptable"). Item access returns the list; each element exposes
    # ``.value`` (also item-accessible on older/newer models).
    first = result["keys"][0]
    return first["value"] if isinstance(first, dict) else first.value


# ── Managed container nodes on Azure VMs (Portainer server / Rancher server) ──
# The dashboard's two managed-container nodes run as ONE container on ONE VM with a
# public, source-restricted IP. GCE gets its container from `gce-container-declaration`
# (konlet); the Azure side runs `docker run` from cloud-init, the same mechanism the
# Gateway VM already uses.
#
# ACI is deliberately NOT used for these. Rancher needs `--privileged`, which a
# container group cannot give it, so ACI could serve at most one of the two features --
# and having two different Azure shapes for two near-identical nodes is worse than
# having one. A VM also means the durable data disk is a plain managed disk.
#
# Two things differ from the AWS side, both in Azure's favour:
#   * The public IP is Standard SKU, and a Standard IP must be Static -- so the node
#     KEEPS ITS ADDRESS across a recreate. Portainer Edge keys and Rancher's server-url
#     survive here where they do not on GCP or AWS.
#   * A data disk can be attached AT CREATE TIME, so cloud-init mounts it before the
#     container starts without needing to poll for it (the AWS path cannot: an existing
#     EBS volume can only be attached after the instance is running).
#
# Ingress is a dedicated NSG on the NIC. A Standard public IP is secure-by-default --
# all inbound is denied unless an NSG allows it -- so fail-closed here is DELETING the
# allow rule, which is the same shape as GCE's "delete the firewall rule" rather than
# AWS's "revoke every permission".

_NODE_MANAGED_TAG = "vm-dashboard"

#: Where a durable data disk is mounted, and the LUN it is attached at. The device path
#: is deterministic on Azure (unlike AWS's Nitro renaming), so cloud-init can mount it
#: without discovery.
NODE_DATA_MOUNT = "/mnt/node-data"
_NODE_DATA_LUN = 0
_NODE_DATA_DEVICE = f"/dev/disk/azure/scsi1/lun{_NODE_DATA_LUN}"

#: One inbound allow rule per node, named after the rule set itself. Priority is low
#: enough to sit under anything an operator adds by hand and high enough to beat the
#: default deny.
_NODE_RULE_NAME = "allow-mgmt"
_NODE_RULE_PRIORITY = 300
# Port 80 from anywhere, for the node's built-in Let's Encrypt HTTP-01 challenge.
# Separate from the rule above so the management ports stay source-restricted.
_NODE_ACME_RULE_NAME = "allow-acme-http01"
_NODE_ACME_RULE_PRIORITY = 310


def container_node_cloud_init(docker_cmd: str, *, data_device: str = "",
                              mount_path: str = NODE_DATA_MOUNT) -> str:
    """Base64 cloud-init that installs Docker and starts one container, mounting the
    node's durable disk first when it has one.

    The mount ordering is the whole point, and it is why this is cloud-init rather than
    a post-boot step: Portainer coming up against an unmounted ``/data`` writes its
    database to the OS disk, which is then lost on the next recreate with nothing in any
    log to say so. konlet gives that ordering for free on GCE; here it is explicit.

    Unlike AWS there is no wait loop, because an Azure data disk is attached at VM
    create time and its device path is deterministic.
    """
    import base64
    packages = ["docker.io"]
    runcmd = ["systemctl enable --now docker"]
    if data_device:
        runcmd = [
            f"mkdir -p {mount_path}",
            # blkid is the "has this ever been formatted?" test. An unconditional mkfs
            # would destroy the only copy of the node's users, environments and settings.
            f"if ! blkid {data_device} >/dev/null 2>&1; then mkfs.ext4 -F {data_device}; fi",
            f"mount {data_device} {mount_path}",
            f"echo '{data_device} {mount_path} ext4 defaults,nofail 0 2' >> /etc/fstab",
        ] + runcmd
    runcmd.append(docker_cmd)
    lines = ["#cloud-config", "package_update: true", "packages:"]
    lines += [f"  - {p}" for p in packages]
    lines.append("runcmd:")
    lines += [f"  - [ sh, -c, {json.dumps(c)} ]" for c in runcmd]
    return base64.b64encode(("\n".join(lines) + "\n").encode()).decode()


def _ensure_node_nsg_sync(cred, sub_id: str, rg: str, location: str, name: str,
                          ports: list, source_cidrs: list,
                          acme_open: bool = False) -> dict:
    """Converge the node's NSG on ``source_cidrs`` for ``ports``.

    Fail-closed is DELETING the allow rule rather than writing an empty one: an NSG
    rule with no source prefixes is rejected by the API, and a Standard public IP with
    no allow rule denies all inbound by default -- so removing it is both valid and
    exactly as closed as GCE deleting its firewall rule.

    The NSG itself is left in place when closed. It is attached to the node's NIC, so
    it could not be deleted anyway, and recreating it on the next open would detach and
    reattach for no gain.
    """
    network = _get_network(cred, sub_id)
    tags = {"managed-by": _NODE_MANAGED_TAG}
    created = False
    try:
        network.network_security_groups.get(rg, name)
    except ResourceNotFoundError:
        # Only a genuinely absent group reaches here. Any other error must propagate: with
        # an empty source set the branch below reports "nothing to close" and returns, so
        # swallowing a throttle or auth failure would leave an open rule open while the
        # caller believes it closed.
        if not source_cidrs and not acme_open:
            # Nothing to open and nothing to close. Creating the group here would leave
            # litter behind on an install that never finishes a deploy.
            return {"name": name, "id": "", "opened": False, "created": False,
                    "acme_open": False}
        network.network_security_groups.begin_create_or_update(
            rg, name, {"location": location, "tags": tags}).result()
        created = True

    if source_cidrs:
        network.security_rules.begin_create_or_update(rg, name, _NODE_RULE_NAME, {
            "protocol": "Tcp",
            "source_address_prefixes": list(source_cidrs),
            "source_port_range": "*",
            "destination_address_prefix": "*",
            "destination_port_ranges": [str(p) for p in ports],
            "access": "Allow",
            "direction": "Inbound",
            "priority": _NODE_RULE_PRIORITY,
            "description": "vm-dashboard managed node: source-restricted ingress",
        }).result()
    else:
        try:
            network.security_rules.begin_delete(rg, name, _NODE_RULE_NAME).result()
        except Exception as exc:  # noqa: BLE001 — already absent is the desired state
            logger.info("node NSG %s: no allow rule to remove (%s)", name, exc)

    # The ACME challenge rule is its own rule at its own priority so that the
    # source-restricted rule above keeps owning 443 unchanged. Priority is BELOW it
    # (higher number = evaluated later); they do not overlap, but keeping the
    # restricted rule first means a future deny never sits between them by accident.
    if acme_open:
        network.security_rules.begin_create_or_update(rg, name, _NODE_ACME_RULE_NAME, {
            "protocol": "Tcp",
            "source_address_prefix": "Internet",
            "source_port_range": "*",
            "destination_address_prefix": "*",
            "destination_port_range": "80",
            "access": "Allow",
            "direction": "Inbound",
            "priority": _NODE_ACME_RULE_PRIORITY,
            "description": "vm-dashboard managed node: Let's Encrypt HTTP-01 challenge",
        }).result()
    else:
        try:
            network.security_rules.begin_delete(rg, name, _NODE_ACME_RULE_NAME).result()
        except Exception as exc:  # noqa: BLE001 — already absent is the desired state
            logger.debug("node NSG %s: no ACME rule to remove (%s)", name, exc)

    nsg = network.network_security_groups.get(rg, name)
    return {"name": name, "id": nsg.id, "opened": bool(source_cidrs), "created": created,
            "acme_open": bool(acme_open)}


async def ensure_node_nsg(rg: str, location: str, *, name: str, ports: list,
                          source_cidrs: list, acme_open: bool = False) -> dict:
    """Converge a managed node's inbound NSG rule. Fail-closed on an empty set.

    ``acme_open`` adds a second rule opening port 80 to the Internet for an ACME
    HTTP-01 challenge, leaving the source-restricted rule's hold on 443 intact.
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_ensure_node_nsg_sync, cred, sub_id, rg, location,
                                name, list(ports), list(source_cidrs), acme_open)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to apply ingress for {name}: {e}") from e


# ── OT demo cell: Purdue zoning, expressed as NSG rules ──────────────────────
# Azure is the closest of the three to the GCP shape: NSGs have priorities and real
# Deny rules, so the zone reads as the same table. What it does NOT share is GCP's
# starting posture. Azure gives every VM "default outbound access" — a platform SNAT
# that works with no public IP and no NAT gateway at all — and the cell's NSG list is
# operator-supplied (`nsg_ids`) with nothing creating one. So until this runs, an Azure
# cell with no public IP can still reach the internet, and the air gap the demo claims
# is not enforced anywhere. The AllowInternetOutBound default sits at 65001, so a Deny
# at any priority below it is what actually closes the plant.
#
# Rules this helper writes are named with a common prefix and reconciled as a set: one
# whose name starts with the prefix and is not in the desired list is drift from an
# earlier destination set, and is deleted. Rules an operator added by hand under their
# own names are left alone.
_OT_ZONE_RULE_PREFIX = "ot-zone-"


def _ot_zone_rule_body(rule: dict) -> dict:
    """One NSG security rule from the zone table's shorthand.

    ``sources``/``destinations`` accept CIDRs and Azure service tags alike
    (``AzurePlatformDNS``, ``VirtualNetwork``, ``Internet``), because the honest
    destination for a cloud VM's DNS is the platform resolver, not a /32 someone
    copied out of resolv.conf.
    """
    body = {
        "protocol": rule.get("protocol") or "Tcp",
        "access": rule.get("access") or "Allow",
        "direction": rule.get("direction") or "Inbound",
        "priority": int(rule["priority"]),
        "source_port_range": "*",
        "description": rule.get("description") or "vm-dashboard OT demo cell: Purdue zone",
    }
    sources = [s for s in (rule.get("sources") or []) if s]
    dests = [d for d in (rule.get("destinations") or []) if d]
    ports = [str(p) for p in (rule.get("ports") or []) if str(p)]
    # The SDK rejects the plural form when it holds one entry on some API versions, so
    # a single value goes in the singular field -- the same shape the node NSG uses.
    if len(sources) == 1:
        body["source_address_prefix"] = sources[0]
    else:
        body["source_address_prefixes"] = sources or ["*"]
    if len(dests) == 1:
        body["destination_address_prefix"] = dests[0]
    else:
        body["destination_address_prefixes"] = dests or ["*"]
    if not ports:
        body["destination_port_range"] = "*"
    elif len(ports) == 1:
        body["destination_port_range"] = ports[0]
    else:
        body["destination_port_ranges"] = ports
    return body


def _ensure_ot_zone_nsg_sync(cred, sub_id: str, rg: str, location: str, name: str,
                             rules: list) -> dict:
    """Create or converge one OT zone's NSG on exactly ``rules``."""
    network = _get_network(cred, sub_id)
    tags = {"managed-by": _NODE_MANAGED_TAG}
    created = False
    try:
        network.network_security_groups.get(rg, name)
    except ResourceNotFoundError:
        network.network_security_groups.begin_create_or_update(
            rg, name, {"location": location, "tags": tags}).result()
        created = True

    wanted = {}
    for rule in rules:
        rule_name = f"{_OT_ZONE_RULE_PREFIX}{rule['name']}"
        wanted[rule_name] = _ot_zone_rule_body(rule)

    for rule_name, body in sorted(wanted.items()):
        network.security_rules.begin_create_or_update(rg, name, rule_name, body).result()

    nsg = network.network_security_groups.get(rg, name)
    for existing in list(nsg.security_rules or []):
        rule_name = existing.name or ""
        if rule_name.startswith(_OT_ZONE_RULE_PREFIX) and rule_name not in wanted:
            try:
                network.security_rules.begin_delete(rg, name, rule_name).result()
            except Exception as exc:  # noqa: BLE001 — drift removal is best-effort
                logger.warning("OT zone NSG %s: could not remove stale rule %s (%s)",
                               name, rule_name, exc)

    nsg = network.network_security_groups.get(rg, name)
    return {"name": name, "id": nsg.id or "", "created": created, "rules": len(wanted)}


def _attach_nsg_to_vm_nics_sync(cred, sub_id: str, rg: str, vm_name: str,
                                nsg_id: str) -> list:
    """Point every NIC on ``vm_name`` at ``nsg_id``. Returns the NIC names touched."""
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    vm = compute.virtual_machines.get(rg, vm_name)
    touched = []
    for ref in (vm.network_profile.network_interfaces if vm.network_profile else []) or []:
        nic_id = ref.id or ""
        if not nic_id:
            continue
        nic_rg = nic_id.split("/resourceGroups/", 1)[1].split("/", 1)[0]
        nic_name = nic_id.rsplit("/", 1)[-1]
        nic = network.network_interfaces.get(nic_rg, nic_name)
        if (nic.network_security_group and nic.network_security_group.id == nsg_id):
            touched.append(nic_name)
            continue
        nic.network_security_group = {"id": nsg_id}
        network.network_interfaces.begin_create_or_update(nic_rg, nic_name, nic).result()
        touched.append(nic_name)
    return touched


async def attach_nsg_to_vm(rg: str, vm_name: str, *, nsg_id: str) -> list:
    """Make ``nsg_id`` the network security group on every NIC of ``vm_name``.

    A NIC carries at most ONE NSG, so this replaces whatever was there -- which is what
    fencing a cell into a zone has to mean. Unlike AWS security groups, Azure NSG rules
    are evaluated by priority with explicit Deny, so the zone can express "deny the rest"
    directly rather than by omission.
    """
    if not nsg_id:
        raise AzureError("refusing to attach an empty NSG id")
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_attach_nsg_to_vm_nics_sync, cred, sub_id, rg,
                                vm_name, nsg_id)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to attach the NSG to {vm_name}: {e}") from e


async def ensure_ot_zone_nsg(rg: str, location: str, *, name: str, rules: list) -> dict:
    """Converge one OT zone's NSG on exactly ``rules``, removing this feature's drift."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_ensure_ot_zone_nsg_sync, cred, sub_id, rg, location,
                                name, list(rules))
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to apply the OT zone {name}: {e}") from e


def _find_node_nsg_id_sync(cred, sub_id: str, rg: str, name: str) -> str:
    network = _get_network(cred, sub_id)
    try:
        return network.network_security_groups.get(rg, name).id or ""
    except ResourceNotFoundError:
        return ""


async def find_node_nsg_id(rg: str, name: str) -> str:
    """The id of the node's NSG, or ``""``.

    A LOOKUP, deliberately, not an ensure: the launcher needs the id to attach the group
    to the node's NIC, and re-ensuring it with an empty source set would delete the very
    allow rule the ingress refresh just created moments earlier.
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_find_node_nsg_id_sync, cred, sub_id, rg, name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to look up the NSG {name}: {e}") from e


def _delete_node_nsg_sync(cred, sub_id: str, rg: str, name: str) -> None:
    network = _get_network(cred, sub_id)
    network.network_security_groups.begin_delete(rg, name).result()


async def delete_node_nsg(rg: str, name: str) -> None:
    """Remove the node's NSG once its NIC is gone. Best-effort by contract: the group
    is harmless on its own, and a teardown must not fail on tidying up."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_delete_node_nsg_sync, cred, sub_id, rg, name)
    except Exception as e:  # noqa: BLE001
        logger.warning("node NSG %s: delete failed (continuing): %s", name, e)


def _find_node_data_disk_sync(cred, sub_id: str, rg: str, name: str) -> dict:
    compute = _get_compute(cred, sub_id)
    try:
        d = compute.disks.get(rg, name)
    except Exception:
        return {}
    return {"disk_id": d.id, "name": name, "zone": d.location,
            "size_gb": d.disk_size_gb or 0, "state": d.disk_state or ""}


async def find_node_data_disk(rg: str, name: str) -> dict:
    """The node's durable managed disk, or ``{}``.

    Read BEFORE a launch: a disk that already holds an initialized Portainer database
    means the stored admin credential -- not a freshly generated one -- is the only one
    that can sign in, and a managed disk cannot cross regions.
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_find_node_data_disk_sync, cred, sub_id, rg, name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to look up the data disk {name}: {e}") from e


def _ensure_node_data_disk_sync(cred, sub_id: str, rg: str, location: str,
                                name: str, size_gb: int) -> dict:
    existing = _find_node_data_disk_sync(cred, sub_id, rg, name)
    if existing:
        return {**existing, "created": False}
    from azure.mgmt.compute.models import CreationData, Disk, DiskSku
    compute = _get_compute(cred, sub_id)
    # Models, not a raw dict — see the note in _run_vm_container_node_sync.
    d = compute.disks.begin_create_or_update(rg, name, Disk(
        location=location,
        sku=DiskSku(name="StandardSSD_LRS"),
        disk_size_gb=int(size_gb),
        creation_data=CreationData(create_option="Empty"),
        tags={"managed-by": _NODE_MANAGED_TAG},
    )).result()
    return {"disk_id": d.id, "name": name, "zone": location,
            "size_gb": int(size_gb), "state": "Unattached", "created": True}


async def ensure_node_data_disk(rg: str, location: str, *, name: str,
                                size_gb: int) -> dict:
    """Find-or-create the node's durable managed disk."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_ensure_node_data_disk_sync, cred, sub_id, rg,
                                location, name, size_gb)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to ensure the data disk {name}: {e}") from e


def _delete_node_data_disk_sync(cred, sub_id: str, rg: str, name: str) -> None:
    compute = _get_compute(cred, sub_id)
    compute.disks.begin_delete(rg, name).result()


async def delete_node_data_disk(rg: str, name: str) -> None:
    """Delete the node's data disk. Only ever called on explicit request -- it is the
    one part of a teardown that cannot be undone."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_delete_node_data_disk_sync, cred, sub_id, rg, name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to delete the data disk {name}: {e}") from e


def _node_public_ip_sync(network, rg: str, name: str) -> str:
    try:
        return network.public_ip_addresses.get(rg, f"{name}-pip").ip_address or ""
    except Exception:
        return ""


def _run_vm_container_node_sync(
    cred, sub_id: str, rg: str, location: str, subnet_id: str, name: str,
    vm_size: str, admin_username: str, admin_password: str, cloud_init_b64: str,
    nsg_id: str, os_disk_gb: int, data_disk_id: str, purpose: str,
    container_image: str, public_ip: bool = True,
) -> dict:
    """Find-or-create the node VM. Idempotent on name: an existing VM is returned with
    ``reused=True`` rather than recreated, matching the GCE launcher -- a redeploy onto
    a live node must not stand up a second management plane."""
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    pip_name = f"{name}-pip"
    tags = {"managed-by": _NODE_MANAGED_TAG, "purpose": purpose,
            "container-image": container_image}

    try:
        existing = compute.virtual_machines.get(rg, name, expand="instanceView")
    except Exception:
        existing = None
    if existing is not None:
        nic_ips = _node_nic_ips_sync(network, existing)
        return {"name": name, "vm_id": existing.id, "reused": True,
                "zone": location, "status": _node_power_state(existing),
                "machine_type": existing.hardware_profile.vm_size,
                "image": container_image,
                "internal_ip": nic_ips.get("private", ""),
                "external_ip": nic_ips.get("public", "")
                or _node_public_ip_sync(network, rg, name),
                "created_at": None}

    # Standard + Static: secure-by-default (no inbound without an NSG rule) AND stable
    # across a recreate, which is what lets Edge keys and a pinned server-url survive.
    # None at all for a node that only dials OUT (a deployed remote agent).
    pip = None
    if public_ip:
        pip = network.public_ip_addresses.begin_create_or_update(
            rg, pip_name,
            PublicIPAddress(location=location, sku=PublicIPAddressSku(name="Standard"),
                            public_ip_allocation_method="Static", tags=tags),
        ).result()
    ip_config = NetworkInterfaceIPConfiguration(
        name="ipconfig1", subnet={"id": subnet_id},
        private_ip_allocation_method="Dynamic",
        **({"public_ip_address": {"id": pip.id}} if pip is not None else {}),
    )
    nic_params = NetworkInterface(location=location, ip_configurations=[ip_config],
                                  tags=tags)
    if nsg_id:
        # Without this the Standard IP denies every inbound packet and the node reads
        # as a firewall problem no allow-list change can fix.
        nic_params.network_security_group = {"id": nsg_id}
    nic = network.network_interfaces.begin_create_or_update(rg, f"{name}-nic",
                                                           nic_params).result()

    # Build the VM request out of SDK MODEL objects, never a raw snake_case dict.
    # azure-mgmt-compute 38.x uses the typespec `azure.core` models, and under that
    # SDK a raw dict is forwarded to ARM verbatim -- no snake_case -> camelCase
    # mapping and no nesting under `properties` -- so Azure rejects the whole create
    # with "(InvalidRequestContent) ... Could not find member 'hardware_profile' on
    # object of type 'ResourceDefinition'". That killed every Azure managed-node
    # deploy (Portainer and Rancher both land here) while the model-built deploy and
    # ACI paths kept working, which is what made it look node-specific.
    from azure.mgmt.compute.models import DataDisk, ManagedDiskParameters
    storage_profile = StorageProfile(
        image_reference=ImageReference(
            publisher="Canonical", offer="0001-com-ubuntu-server-jammy",
            sku="22_04-lts", version="latest",
        ),
        os_disk=OSDisk(
            create_option=DiskCreateOptionTypes.FROM_IMAGE,
            delete_option="Delete",
            **({"disk_size_gb": int(os_disk_gb)} if os_disk_gb else {}),
        ),
    )
    if data_disk_id:
        # Attached AT CREATE, so cloud-init can mount it before starting the container.
        # delete_option=Detach is what "durable" means: the disk outlives the VM.
        storage_profile.data_disks = [DataDisk(
            lun=_NODE_DATA_LUN, create_option="Attach", delete_option="Detach",
            managed_disk=ManagedDiskParameters(id=data_disk_id),
        )]

    vm = compute.virtual_machines.begin_create_or_update(rg, name, VirtualMachine(
        location=location, tags=tags,
        hardware_profile=HardwareProfile(vm_size=vm_size),
        storage_profile=storage_profile,
        os_profile=OSProfile(
            computer_name=name[:15],
            admin_username=admin_username,
            admin_password=admin_password,
            linux_configuration=LinuxConfiguration(
                disable_password_authentication=False),
            custom_data=cloud_init_b64,
        ),
        network_profile=NetworkProfile(
            network_interfaces=[NetworkInterfaceReference(id=nic.id, primary=True)]),
    )).result()
    return {"name": name, "vm_id": vm.id, "reused": False, "zone": location,
            "status": "RUNNING", "machine_type": vm_size, "image": container_image,
            "internal_ip": (nic.ip_configurations[0].private_ip_address
                            if nic.ip_configurations else ""),
            "external_ip": (pip.ip_address or "") if pip is not None else "",
            "created_at": None}


async def run_vm_container_node(
    rg: str, location: str, *, subnet_id: str, name: str, vm_size: str,
    admin_password: str, cloud_init_b64: str, nsg_id: str = "", os_disk_gb: int = 0,
    data_disk_id: str = "", purpose: str = "", container_image: str = "",
    admin_username: str = "nodeadmin", public_ip: bool = True,
    egress_ports: tuple = (),
) -> dict:
    """Ensure the managed node VM (idempotent on name). ``public_ip=False`` gives it none:
    a node that only dials out, like a deployed remote agent. ``egress_ports`` are the
    TCP ports beyond HTTP/HTTPS it must reach on the internet (azure_nat_service)."""
    from . import azure_nat_service
    await azure_nat_service.ensure(subnet_id, [nsg_id] if nsg_id else [], list(egress_ports))
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _run_vm_container_node_sync, cred, sub_id, rg, location, subnet_id, name,
            vm_size, admin_username, admin_password, cloud_init_b64, nsg_id,
            os_disk_gb, data_disk_id, purpose, container_image, public_ip,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to start the {purpose or 'container'} node {name}: {e}") from e


def _node_power_state(vm) -> str:
    """Normalise Azure's power state to the RUNNING/... vocabulary the node tables
    badge on, so no reader has to know which cloud it is looking at."""
    view = getattr(vm, "instance_view", None)
    for st in (getattr(view, "statuses", None) or []):
        code = (st.code or "")
        if code.startswith("PowerState/"):
            return code.split("/", 1)[1].upper()
    return "UNKNOWN"


def _node_nic_ips_sync(network, vm) -> dict:
    """The VM's private + public address, read through its primary NIC."""
    out = {"private": "", "public": ""}
    nics = getattr(getattr(vm, "network_profile", None), "network_interfaces", None) or []
    if not nics:
        return out
    nic_id = nics[0].id or ""
    try:
        parts = nic_id.split("/")
        nic = network.network_interfaces.get(parts[parts.index("resourceGroups") + 1],
                                            parts[-1])
    except Exception:
        return out
    for cfg in (nic.ip_configurations or []):
        out["private"] = out["private"] or (cfg.private_ip_address or "")
        pip_ref = getattr(cfg, "public_ip_address", None)
        if pip_ref is not None and getattr(pip_ref, "id", ""):
            pid = pip_ref.id.split("/")
            try:
                pip = network.public_ip_addresses.get(
                    pid[pid.index("resourceGroups") + 1], pid[-1])
                out["public"] = out["public"] or (pip.ip_address or "")
            except Exception:
                pass
    return out


def _list_vm_container_nodes_sync(cred, sub_id: str, rg: str, purpose: str) -> list:
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    out = []
    for vm in compute.virtual_machines.list(rg):
        tags = vm.tags or {}
        if tags.get("purpose") != purpose or tags.get("managed-by") != _NODE_MANAGED_TAG:
            continue
        try:
            vm = compute.virtual_machines.get(rg, vm.name, expand="instanceView")
        except Exception:
            pass
        ips = _node_nic_ips_sync(network, vm)
        ip = ips.get("public", "") or _node_public_ip_sync(network, rg, vm.name)
        port = {"rancher": 443, "portainer": 9443}.get(purpose, 443)
        out.append({
            "name": vm.name,
            "zone": vm.location,
            "status": _node_power_state(vm),
            "machine_type": getattr(vm.hardware_profile, "vm_size", ""),
            "image": tags.get("container-image", ""),
            "internal_ip": ips.get("private", ""),
            "external_ip": ip,
            "url": (f"https://{ip}" if port == 443 else f"https://{ip}:{port}") if ip else "",
            "created_at": None,
        })
    return out


async def list_vm_container_nodes(rg: str, purpose: str) -> list:
    """Every managed container node of ``purpose`` in ``rg`` (tag query)."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_list_vm_container_nodes_sync, cred, sub_id, rg, purpose)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to list {purpose} nodes: {e}") from e


def _stop_vm_container_node_sync(cred, sub_id: str, rg: str, name: str,
                                 keep_public_ip: bool = False) -> None:
    """Delete the node VM and the per-node resources it owns.

    Order matters: the NIC holds the public IP and the NSG, so both stay undeletable
    until the VM and then the NIC are gone. Each step is independently best-effort so a
    resource that somebody already removed by hand cannot strand the rest.

    ``keep_public_ip`` leaves the Standard/Static public IP behind. The address is a
    property of THAT resource, not of the VM, and the create path is a
    create-or-update on the same deterministic name -- so keeping it means the node
    comes back on the same address after a full delete/recreate, not merely after a
    stop. That matters once DNS points at it: a certificate is issued for a name, the
    name resolves to one address, and an address that moves silently invalidates both.
    The cost is a few dollars a month for a reserved address with nothing attached,
    which is the cheaper half of the trade the moment a DNS record depends on it.
    """
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    steps = [
        ("vm", lambda: compute.virtual_machines.begin_delete(rg, name).result()),
        ("nic", lambda: network.network_interfaces.begin_delete(rg, f"{name}-nic").result()),
    ]
    if keep_public_ip:
        logger.info("node %s: keeping its public IP %s-pip (a DNS record points at it)",
                    name, name)
    else:
        steps.append(
            ("public IP",
             lambda: network.public_ip_addresses.begin_delete(rg, f"{name}-pip").result()))
    for what, fn in steps:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            logger.warning("node %s: deleting its %s failed (continuing): %s",
                           name, what, exc)


async def stop_vm_container_node(rg: str, name: str, *,
                                 keep_public_ip: bool = False) -> None:
    """Delete the node VM plus its NIC, and its public IP unless ``keep_public_ip``."""
    from . import azure_nat_service
    subnet_id = ""
    try:
        cred, sub_id = await _ensure_creds()
        if azure_nat_service.enabled():
            subnet_id = await _to_thread(_subnet_of_nic_sync, _get_network(cred, sub_id),
                                         rg, f"{name}-nic")
        await _to_thread(_stop_vm_container_node_sync, cred, sub_id, rg, name,
                         keep_public_ip)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to delete the node {name}: {e}") from e
    await azure_nat_service.release(subnet_id)


# ── On-demand VM egress: a NAT gateway and an NSG allow, by reference count ────
# The policy (when, and whether at all) is services/azure_nat_service.py. These are the
# ARM halves. Everything here is find-or-create on deterministic names, and every
# resource it creates carries EGRESS_TAGS, so a later pass can find what it owns and
# never mistakes a customer's NAT gateway for one of ours.

EGRESS_TAGS = {"managed-by": "vm-dashboard", "purpose": "vm-egress"}
_EGRESS_ENSURED_TAG = "egress-ensured-at"     # epoch seconds of the last ensure
_EGRESS_NSG_TAG = "egress-nsg-"               # + 8 hex: an NSG we put an allow rule in
_INTERNET_DESTS = {"internet", "*", "0.0.0.0/0", "any"}
# What the allow opens: HTTP and HTTPS, which is what package installs, image pulls and
# playbooks need. Not every port: on the sandbox the deny is deliberate, and SSH, SMTP or
# anything else out stays as closed as it was. DNS and NTP go to Azure's own host, which is
# not "Internet", so they need nothing here.
EGRESS_PORTS = ("80", "443")
# Windows activation: Azure's own KMS servers (azkms.core.windows.net), TCP 1688. They are
# public addresses, so an NSG that denies the internet blocks activation; the allow is
# scoped to exactly these two, not to the internet at large.
# https://learn.microsoft.com/troubleshoot/azure/virtual-machines/windows/custom-routes-enable-kms-activation
AZURE_KMS_ADDRESSES = ("20.118.99.224/32", "40.83.235.53/32")
AZURE_KMS_PORT = "1688"


def _arm_parts(rid: str, kind: str) -> tuple[str, str]:
    """(resource_group, name) of an ARM id whose last type segment is ``kind``."""
    p = [s for s in (rid or "").split("/") if s]
    try:
        return p[p.index("resourceGroups") + 1], p[p.index(kind) + 1]
    except (ValueError, IndexError):
        return "", ""


def egress_nat_name(vnet: str) -> str:
    """One NAT gateway per VNet: Azure attaches a NAT gateway to subnets of ONE VNet."""
    return f"dashboard-vm-nat-{vnet}"[:80]


_EGRESS_RULE_PREFIX = "dashboard-vm-egress-"
# Every NSG rule this feature writes starts with this, so _egress_verdict ignores them all.
_OWN_RULE_PREFIX = "dashboard-vm-"


def egress_rule_name(subnet: str) -> str:
    """One allow rule per subnet, so subnets that share an NSG are released apart."""
    return f"{_EGRESS_RULE_PREFIX}{subnet}"[:80]


def egress_kms_rule_name(subnet: str) -> str:
    """The subnet's Windows-activation allow. A prefix of its own, so no subnet name can
    make it collide with another subnet's web allow."""
    return f"dashboard-vm-kms-{subnet}"[:80]


def egress_port_rule_name(port: int, subnet: str) -> str:
    """One allow per extra port a caller needs (a SPIRE server, a Portainer Edge tunnel),
    so two callers in one subnet never overwrite each other's."""
    return f"dashboard-vm-port{int(port)}-{subnet}"[:80]


def _egress_extra_ports(ports) -> list:
    """The extra TCP ports a caller asked for, validated: whole numbers 1-65535, not the
    web ports the main allow already opens, de-duplicated and sorted."""
    out = set()
    for p in ports or ():
        try:
            n = int(str(p).strip())
        except ValueError:
            n = 0
        if not 1 <= n <= 65535:
            logger.warning("azure-vm-nat: %r is not a TCP port (azure_vm_nat_extra_ports or "
                           "the SPIRE server's address); no allow written for it", p)
            continue
        if str(n) not in EGRESS_PORTS:
            out.add(n)
    return sorted(out)


def _legacy_kms_rule(rule) -> bool:
    """#1232's KMS allow was named dashboard-vm-egress-kms-<subnet>, which a subnet called
    kms-<x> could share; it is recognised by its port before it is removed."""
    return (getattr(rule, "destination_port_range", "") or "") == AZURE_KMS_PORT


def _port_covers(rule, port: int) -> bool:
    ranges = [rule.destination_port_range] + list(rule.destination_port_ranges or [])
    for r in ranges:
        r = (r or "").strip()
        if r == "*":
            return True
        lo, _, hi = r.partition("-")
        try:
            if int(lo) <= port <= int(hi or lo):
                return True
        except ValueError:
            continue
    return False


def _egress_verdict(nsg, port: int = 443) -> tuple[str, Optional[int]]:
    """("deny", priority) when this NSG's winning outbound rule for TCP ``port`` (HTTPS
    unless told otherwise) to the internet is a Deny, else ("allow", None). Every rule this feature wrote is ignored:
    a second ensure must re-assert rather than read its own allow as proof the subnet
    was open, and another subnet's allow is scoped to THAT subnet's range, so it opens
    nothing here. With no matching custom rule Azure's default AllowInternetOutBound
    decides, which is an allow."""
    rules = [r for r in (nsg.security_rules or [])
             if (r.direction or "").lower() == "outbound"
             and not (r.name or "").startswith(_OWN_RULE_PREFIX)]
    for r in sorted(rules, key=lambda r: r.priority or 0):
        dests = [r.destination_address_prefix] + list(r.destination_address_prefixes or [])
        if not any((d or "").strip().lower() in _INTERNET_DESTS for d in dests):
            continue
        if (r.protocol or "*").lower() not in ("*", "tcp") or not _port_covers(r, port):
            continue
        return ("deny", r.priority) if (r.access or "").lower() == "deny" else ("allow", None)
    return "allow", None


def _free_priority_below(nsg, ceiling: int, own: str) -> Optional[int]:
    """The highest free outbound priority under ``ceiling`` (so it outranks that rule
    and as little else as possible), reusing the one our own rule already holds."""
    taken = set()
    for r in (nsg.security_rules or []):
        if (r.direction or "").lower() != "outbound":
            continue
        if r.name == own:
            if (r.priority or 0) < ceiling:
                return r.priority
            continue
        taken.add(r.priority)
    for p in range(ceiling - 1, 99, -1):
        if p not in taken:
            return p
    return None


def _ensure_vm_egress_sync(cred, sub_id: str, subnet_id: str, nic_nsg_ids: list,
                           extra_ports: Optional[list] = None) -> dict:
    """Give ``subnet_id`` a path to the internet if it has none. See azure_nat_service."""
    from azure.mgmt.network.models import (
        NatGateway, NatGatewaySku, SecurityRule, SubResource,
    )
    network = _get_network(cred, sub_id)
    srg, vnet_name, sub_name = _subnet_parts(subnet_id)
    if not (srg and vnet_name and sub_name):
        return {"status": "skipped", "reason": f"'{subnet_id}' is not a subnet id"}
    subnet = network.subnets.get(srg, vnet_name, sub_name)
    nat_name = egress_nat_name(vnet_name)
    rule = egress_rule_name(sub_name)
    current = subnet.nat_gateway.id if subnet.nat_gateway else ""
    if current and _arm_parts(current, "natGateways")[1].lower() != nat_name.lower():
        return {"status": "skipped", "reason": "the subnet already has its own NAT gateway"}

    nsg_ids = []
    for nid in [subnet.network_security_group.id if subnet.network_security_group else ""] \
            + list(nic_nsg_ids or []):
        if nid and nid.lower() not in {n.lower() for n in nsg_ids}:
            nsg_ids.append(nid)
    # Each NSG is judged per port: an NSG that lets HTTPS out but denies everything else
    # still blocks a SPIRE server or an Edge tunnel. [(nsg, web deny or None, {port: deny})]
    ports = _egress_extra_ports(extra_ports)
    closed = []
    for nid in nsg_ids:
        nrg, nname = _arm_parts(nid, "networkSecurityGroups")
        nsg = network.network_security_groups.get(nrg, nname)
        verdict, prio = _egress_verdict(nsg)
        web_deny = prio if verdict == "deny" else None
        port_denies = {}
        for port in ports:
            pv, pp = _egress_verdict(nsg, port)
            if pv == "deny":
                port_denies[port] = pp
        if web_deny is not None or port_denies:
            closed.append((nsg, web_deny, port_denies))
    # An older SDK model has no such field; None there means "Azure's default".
    no_default = getattr(subnet, "default_outbound_access", None) is False
    if not current and not closed and not no_default:
        return {"status": "skipped", "reason": "the subnet already reaches the internet"}

    vnet = network.virtual_networks.get(srg, vnet_name)
    location = vnet.location
    pip = network.public_ip_addresses.begin_create_or_update(srg, f"{nat_name}-pip", PublicIPAddress(
        location=location, sku=PublicIPAddressSku(name="Standard"),
        public_ip_allocation_method="Static", public_ip_address_version="IPv4",
        tags=dict(EGRESS_TAGS))).result()

    try:
        existing = network.nat_gateways.get(srg, nat_name)
        tags = dict(existing.tags or {})
    except ResourceNotFoundError:
        tags = {}
    tags.update(EGRESS_TAGS)
    tags[_EGRESS_ENSURED_TAG] = str(int(time.time()))
    for nsg, _, _ in closed:
        tags[_EGRESS_NSG_TAG + hashlib.sha256(nsg.id.lower().encode()).hexdigest()[:8]] = nsg.id
    nat = network.nat_gateways.begin_create_or_update(srg, nat_name, NatGateway(
        location=location, sku=NatGatewaySku(name="Standard"),
        public_ip_addresses=[SubResource(id=pip.id)], idle_timeout_in_minutes=4,
        tags=tags)).result()
    created_nat = not current
    if created_nat:
        subnet.nat_gateway = SubResource(id=nat.id)
        network.subnets.begin_create_or_update(srg, vnet_name, sub_name, subnet).result()

    prefixes = list(subnet.address_prefixes or []) or [subnet.address_prefix]
    rules, problems = [], []
    src = [p for p in prefixes if p]
    for nsg, web_deny, port_denies in closed:
        nrg, _ = _arm_parts(nsg.id, "networkSecurityGroups")
        # Our rules go just below one another, each above the deny it answers.
        # _free_priority_below cannot see this pass's writes, hence the running floor.
        floor = None
        if web_deny is not None:
            prio = _free_priority_below(nsg, web_deny, rule)
            if prio is None:
                problems.append(f"no free priority below {web_deny} in NSG {nsg.name}")
            else:
                network.security_rules.begin_create_or_update(nrg, nsg.name, rule, SecurityRule(
                    priority=prio, direction="Outbound", access="Allow", protocol="Tcp",
                    source_address_prefixes=src, source_port_range="*",
                    destination_address_prefix="Internet",
                    destination_port_ranges=list(EGRESS_PORTS),
                    description=("vm-dashboard: on-demand VM egress. Removed with the NAT "
                                 "gateway once the subnet's last VM is gone."))).result()
                rules.append(f"{nsg.name}:{prio}")
                floor = prio
                # Just below the web allow, still above the deny.
                kms_rule = egress_kms_rule_name(sub_name)
                kms_prio = _free_priority_below(nsg, prio, kms_rule)
                if kms_prio is None:
                    problems.append(f"no free priority for the KMS allow in NSG {nsg.name}")
                else:
                    network.security_rules.begin_create_or_update(
                        nrg, nsg.name, kms_rule, SecurityRule(
                            priority=kms_prio, direction="Outbound", access="Allow",
                            protocol="Tcp", source_address_prefixes=src,
                            source_port_range="*",
                            destination_address_prefixes=list(AZURE_KMS_ADDRESSES),
                            destination_port_range=AZURE_KMS_PORT,
                            description=("vm-dashboard: Windows activation against Azure's "
                                         "KMS. Removed with the NAT gateway."))).result()
                    rules.append(f"{nsg.name}:{kms_prio}")
                    floor = kms_prio
        # The extra ports a caller named, each its own rule, only where that port is denied.
        for port in sorted(port_denies):
            ceiling = port_denies[port] if floor is None else min(floor, port_denies[port])
            port_rule = egress_port_rule_name(port, sub_name)
            port_prio = _free_priority_below(nsg, ceiling, port_rule)
            if port_prio is None:
                problems.append(f"no free priority for the tcp/{port} allow in NSG {nsg.name}")
                continue
            network.security_rules.begin_create_or_update(nrg, nsg.name, port_rule, SecurityRule(
                priority=port_prio, direction="Outbound", access="Allow", protocol="Tcp",
                source_address_prefixes=src, source_port_range="*",
                destination_address_prefix="Internet", destination_port_range=str(port),
                description=(f"vm-dashboard: tcp/{port} for every VM in subnet {sub_name}, "
                             f"asked for by a deployed agent or a VM deploy. Removed with "
                             f"the NAT gateway."))).result()
            rules.append(f"{nsg.name}:{port_prio}")
            floor = port_prio
    return {"status": "ready", "nat_gateway": nat_name, "public_ip": pip.ip_address or "",
            "nsg_rules": rules, "problems": problems, "attached": created_nat}


async def ensure_vm_egress(subnet_id: str, nic_nsg_ids: Optional[list] = None,
                           extra_ports: Optional[list] = None) -> dict:
    """Find-or-create the VNet's on-demand NAT gateway, attach it to ``subnet_id``, and
    open each NSG whose rules deny the internet, when the subnet has no path out.
    Returns ``{"status": "ready"|"skipped", ...}``. Raises AzureError on ARM errors."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_ensure_vm_egress_sync, cred, sub_id, subnet_id,
                                list(nic_nsg_ids or []), list(extra_ports or []))
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to open VM egress for {subnet_id}: {e}") from e


def _release_vm_egress_sync(cred, sub_id: str, subnet_id: str, grace_s: int) -> str:
    network = _get_network(cred, sub_id)
    srg, vnet_name, sub_name = _subnet_parts(subnet_id)
    if not (srg and vnet_name and sub_name):
        return "not a subnet id"
    try:
        subnet = network.subnets.get(srg, vnet_name, sub_name)
    except ResourceNotFoundError:
        return "subnet gone"
    nat_name = egress_nat_name(vnet_name)
    current = subnet.nat_gateway.id if subnet.nat_gateway else ""
    if not current or _arm_parts(current, "natGateways")[1].lower() != nat_name.lower():
        return "no on-demand NAT on this subnet"
    if subnet.ip_configurations:
        return f"in use ({len(subnet.ip_configurations)} address(es) in the subnet)"
    nat = network.nat_gateways.get(srg, nat_name)
    tags = dict(nat.tags or {})
    if any(tags.get(k) != v for k, v in EGRESS_TAGS.items()):
        return "the NAT gateway is not tagged as ours"
    try:
        ensured = int(tags.get(_EGRESS_ENSURED_TAG) or 0)
    except ValueError:
        ensured = 0
    if grace_s and time.time() - ensured < grace_s:
        # A deploy opened egress moments ago and has not created its NIC yet.
        return "ensured recently; a deploy may be about to use it"

    # Close the NSGs first: a failure after this leaves the subnet with LESS egress.
    rule = egress_rule_name(sub_name)
    nsg_ids = [v for k, v in tags.items() if k.startswith(_EGRESS_NSG_TAG)]
    if subnet.network_security_group:
        nsg_ids.append(subnet.network_security_group.id)
    port_rule = re.compile(r"^dashboard-vm-port(\d+)-")
    legacy_kms = f"{_EGRESS_RULE_PREFIX}kms-{sub_name}"[:80]
    for nid in {n.lower(): n for n in nsg_ids}.values():
        nrg, nname = _arm_parts(nid, "networkSecurityGroups")
        try:
            present = network.network_security_groups.get(nrg, nname).security_rules or []
        except ResourceNotFoundError:
            continue
        names = {rule, egress_kms_rule_name(sub_name)}
        for r in present:
            m = port_rule.match(r.name or "")
            # Compared with the name ensure built, truncation and all, so a long subnet
            # name's rules go too and another subnet's never match.
            if m and r.name == egress_port_rule_name(int(m.group(1)), sub_name):
                names.add(r.name)
            elif r.name == legacy_kms and _legacy_kms_rule(r):
                names.add(r.name)
        for name in names:
            try:
                network.security_rules.begin_delete(nrg, nname, name).result()
            except ResourceNotFoundError:
                pass
    subnet.nat_gateway = None
    network.subnets.begin_create_or_update(srg, vnet_name, sub_name, subnet).result()
    nat = network.nat_gateways.get(srg, nat_name)
    if nat.subnets:
        return "detached; the NAT gateway still serves another subnet"
    network.nat_gateways.begin_delete(srg, nat_name).result()
    try:
        network.public_ip_addresses.begin_delete(srg, f"{nat_name}-pip").result()
    except ResourceNotFoundError:
        pass
    return "released"


async def release_vm_egress(subnet_id: str, grace_s: int = 0) -> str:
    """Undo ensure_vm_egress for ``subnet_id`` once nothing is left in it: remove its
    allow rules, detach the NAT gateway, and delete the gateway and its address when no
    subnet still uses them. Returns what it did, in words. Raises AzureError."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_release_vm_egress_sync, cred, sub_id, subnet_id, grace_s)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to release VM egress for {subnet_id}: {e}") from e


def _list_vm_egress_nats_sync(cred, sub_id: str) -> list:
    network = _get_network(cred, sub_id)
    out = []
    for nat in network.nat_gateways.list_all():
        tags = nat.tags or {}
        if all(tags.get(k) == v for k, v in EGRESS_TAGS.items()):
            out.append({"id": nat.id, "name": nat.name,
                        "subnets": [s.id for s in (nat.subnets or [])]})
    return out


async def list_vm_egress_nats() -> list:
    """Every NAT gateway this feature created: ``[{"id", "name", "subnets"}]``."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_list_vm_egress_nats_sync, cred, sub_id)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to list the on-demand NAT gateways: {e}") from e


def _subnet_of_nic_sync(network, rg: str, nic_name: str) -> str:
    try:
        nic = network.network_interfaces.get(rg, nic_name)
    except Exception:  # noqa: BLE001 - best-effort: the caller only loses the release
        return ""
    for cfg in (nic.ip_configurations or []):
        if cfg.subnet is not None and cfg.subnet.id:
            return cfg.subnet.id
    return ""


async def vm_subnet(rg: str, vm_name: str) -> str:
    """The subnet id of a VM's primary NIC, or "" — read before a delete, so the
    egress it used can be released after."""
    try:
        cred, sub_id = await _ensure_creds()
    except Exception:  # noqa: BLE001
        return ""

    def _sync():
        compute, network = _get_compute(cred, sub_id), _get_network(cred, sub_id)
        try:
            vm = compute.virtual_machines.get(rg, vm_name)
        except Exception:  # noqa: BLE001
            return ""
        nics = getattr(vm.network_profile, "network_interfaces", None) or []
        if not nics:
            return ""
        nrg, nname = _arm_parts(nics[0].id, "networkInterfaces")
        return _subnet_of_nic_sync(network, nrg or rg, nname)
    return await _to_thread(_sync)


def _run_aci_jumpoint_sync(
    cred, sub_id: str, rg: str, location: str, subnet_id: str,
    image: str, cpu: float, memory: float, deploy_key: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
    storage_account: str = "", storage_account_key: str = "", file_share: str = "jpt",
) -> str:
    aci = _get_aci(cred, sub_id)
    group_name = f"{_JUMPOINT_CONTAINER_GROUP_PREFIX}-{uuid.uuid4().hex[:8]}"

    # ACI ImageRegistryCredential matches by server prefix in the image URL.
    # If the image name doesn't already include the ACR server, prepend it so
    # the credential is actually used — otherwise ACI treats it as Docker Hub.
    if acr_server and not image.startswith(acr_server):
        image = f"{acr_server}/{image}"

    env_vars = []
    if deploy_key:
        env_vars.append(EnvironmentVariable(name="DEPLOY_KEY", value=deploy_key))

    volumes = []
    volume_mounts = []
    if storage_account and storage_account_key:
        volumes.append(Volume(
            name="jpt",
            azure_file=AzureFileVolume(
                share_name=file_share,
                storage_account_name=storage_account,
                storage_account_key=storage_account_key,
            ),
        ))
        volume_mounts.append(VolumeMount(name="jpt", mount_path="/jpt"))

    container = Container(
        name="jumpoint",
        image=image,
        resources=ResourceRequirements(
            requests=ResourceRequests(cpu=cpu, memory_in_gb=memory)
        ),
        environment_variables=env_vars,
        volume_mounts=volume_mounts or None,
    )

    group_params = ContainerGroup(
        location=location,
        containers=[container],
        os_type=OperatingSystemTypes.LINUX,
        restart_policy="Always",
        volumes=volumes or None,
        tags={"managed-by": "vm-dashboard"},
    )

    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]

    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()
    return group_name


async def run_aci_jumpoint_task(
    rg: str, location: str, subnet_id: str,
    image: str, cpu: float, memory: float, deploy_key: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
    storage_account: str = "", storage_account_rg: str = "", file_share: str = "jpt",
) -> str:
    """Start ACI Jumpoint container. Returns container group name."""
    try:
        cred, sub_id = await _ensure_creds()
        storage_key = ""
        if storage_account:
            # Storage account may be in a different RG than the ACI container group.
            # The /jpt mount only persists the jumpoint's identity — it must never
            # block the jumpoint itself (the critical Shell Jump broker). Fetch the
            # key best-effort: on failure, log and start without the mount.
            try:
                storage_key = await _to_thread(
                    _get_storage_account_key_sync, cred, sub_id,
                    storage_account_rg or rg, storage_account
                )
            except Exception as e:
                logger.warning(
                    "ACI jumpoint: storage-key fetch for /jpt persistence failed "
                    "(%s) — starting jumpoint without persistence", e)
                storage_account = ""  # skip the mount in _run_aci_jumpoint_sync
        return await _to_thread(
            _run_aci_jumpoint_sync,
            cred, sub_id, rg, location, subnet_id, image, cpu, memory, deploy_key,
            acr_server, acr_username, acr_password,
            storage_account, storage_key, file_share,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to start ACI Jumpoint: {e}") from e


def _stop_aci_jumpoint_sync(cred, sub_id: str, rg: str, group_name: str) -> None:
    aci = _get_aci(cred, sub_id)
    try:
        aci.container_groups.begin_delete(rg, group_name).result()
    except ResourceNotFoundError:
        pass


async def stop_aci_jumpoint_task(rg: str, group_name: str) -> None:
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_stop_aci_jumpoint_sync, cred, sub_id, rg, group_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to stop ACI Jumpoint {group_name}: {e}") from e


def _list_aci_tasks_sync(cred, sub_id: str, rg: str) -> list:
    aci = _get_aci(cred, sub_id)
    results = []
    for group in aci.container_groups.list_by_resource_group(rg):
        tags = group.tags or {}
        if not _is_dashboard_managed(tags):
            continue
        if not group.name.startswith(_JUMPOINT_CONTAINER_GROUP_PREFIX):
            continue
        results.append({
            "group_name": group.name,
            "state": group.provisioning_state or "",
            "location": group.location or "",
        })
    return results


async def list_aci_tasks(rg: str) -> list:
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_list_aci_tasks_sync, cred, sub_id, rg)
    except Exception as e:
        raise AzureError(f"Failed to list ACI tasks: {e}") from e


# ── ACI Ansible runner (mirrors ECS Fargate Ansible in aws_service.py) ────────

_ANSIBLE_RUNNER_PREFIX = "ansible-runner"


def _windows_ssh_args() -> str:
    from . import ansible_vm_cmd
    return ansible_vm_cmd.windows_ssh_args()


def _run_aci_ansible_sync(
    cred, sub_id: str, rg: str, location: str, subnet_id: str,
    image: str, target_ip: str, ansible_user: str,
    playbook_b64: str, ssh_key_b64: str, job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
    secret_entries: list | None = None, manifest_b64: str = "",
    ps_env: dict | None = None, windows: bool = False,
) -> tuple:
    """
    Create an ACI container group that runs a single Ansible playbook, wait for
    it to finish, return (exit_code, log_output), and delete the group.

    Secrets: each ``secret_entries`` item ``{env, value}`` is passed as a
    ``secure_value`` env (hidden from the portal); ``manifest_b64`` maps env→var
    so the task command builds a 0600 vars file consumed via ``-e @file``.
    """
    import time
    from . import cloud_ansible_secrets as _cas

    aci = _get_aci(cred, sub_id)
    group_name = f"{_ANSIBLE_RUNNER_PREFIX}-{job_id[:8]}"

    _secret_prefix = _cas.command_prefix() if manifest_b64 else ""
    _secret_ev = _cas.extra_vars_arg() if manifest_b64 else ""
    cmd = (
        "set -e && "
        "echo \"$PLAYBOOK_B64\" | base64 -d > /tmp/playbook.yml && "
        "echo \"$SSH_KEY_B64\" | base64 -d > /tmp/ssh_key && "
        "chmod 600 /tmp/ssh_key && "
        + _secret_prefix +
        f"ansible-playbook -i '{target_ip},' "
        "--forks 1 "
        f"-u {ansible_user} "
        "--private-key /tmp/ssh_key "
        + (_windows_ssh_args() if windows else "") + _secret_ev +
        "--ssh-extra-args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null' "
        "/tmp/playbook.yml"
    )

    container = Container(
        name="ansible",
        image=image,
        resources=ResourceRequirements(requests=ResourceRequests(cpu=1.0, memory_in_gb=1.0)),
        command=["sh", "-c", cmd],
        environment_variables=(
            [
                EnvironmentVariable(name="PLAYBOOK_B64", value=playbook_b64),
                EnvironmentVariable(name="SSH_KEY_B64", secure_value=ssh_key_b64),
            ]
            + ([EnvironmentVariable(name=_cas.MANIFEST_ENV, value=manifest_b64)]
               if manifest_b64 else [])
            + [EnvironmentVariable(name=e["env"], secure_value=e["value"])
               for e in (secret_entries or [])]
            # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — all
            # passed as secure_value (hidden from the portal); harmless for URL/ID.
            + [EnvironmentVariable(name=k, secure_value=v) for k, v in (ps_env or {}).items()]
        ),
    )

    group_params = ContainerGroup(
        location=location,
        containers=[container],
        os_type=OperatingSystemTypes.LINUX,
        restart_policy="Never",
        tags={"managed-by": "vm-dashboard", "Purpose": "ansible-runner"},
    )

    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]

    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    # Poll until the container exits (max 20 min)
    output = ""
    exit_code = 1
    state = ""
    try:
        logger.info("ACI Ansible: creating container group %s in %s", group_name, rg)
        # Keep create inside the try: when the container can't start, .result()
        # raises and the finally below still deletes the failed group instead
        # of leaking it in the subscription.
        aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()

        for _ in range(120):
            cg = aci.container_groups.get(rg, group_name)
            state = (cg.instance_view.state if cg.instance_view else "") or ""
            if state in ("Succeeded", "Failed", "Stopped"):
                break
            time.sleep(10)

        # Retrieve logs
        try:
            log_resp = aci.containers.list_logs(rg, group_name, "ansible")
            output = log_resp.content or ""
        except Exception as log_err:
            logger.warning("ACI Ansible: could not retrieve logs: %s", log_err)

        # Retrieve exit code from container instance view
        try:
            cg = aci.container_groups.get(rg, group_name)
            for c in (cg.containers or []):
                if c.name == "ansible" and c.instance_view and c.instance_view.current_state:
                    ec = c.instance_view.current_state.exit_code
                    exit_code = ec if ec is not None else (0 if state == "Succeeded" else 1)
                    break
            else:
                exit_code = 0 if state == "Succeeded" else 1
        except Exception as ec_err:
            logger.warning("ACI Ansible: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        # Always delete the runner container group
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            logger.info("ACI Ansible: deleted container group %s", group_name)
        except Exception as del_err:
            logger.warning("ACI Ansible: could not delete group %s: %s", group_name, del_err)

    return exit_code, output


async def run_aci_ansible_task(
    rg: str, location: str, subnet_id: str, image: str,
    target_ip: str, ansible_user: str,
    playbook_b64: str, ssh_key_b64: str, job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
    secret_entries: list | None = None, manifest_b64: str = "",
    ps_env: dict | None = None, windows: bool = False,
) -> tuple:
    """
    Run an Ansible playbook inside the Azure VNet via ACI.
    Returns (exit_code, output_log).
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _run_aci_ansible_sync,
            cred, sub_id, rg, location, subnet_id, image,
            target_ip, ansible_user, playbook_b64, ssh_key_b64, job_id,
            acr_server, acr_username, acr_password,
            secret_entries, manifest_b64, ps_env, windows,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to run ACI Ansible task: {e}") from e


# ── ACI Kubernetes runner ─────────────────────────────────────────────────────

_K8S_RUNNER_PREFIX = "k8s-runner"


def _run_aci_k8s_sync(
    cred, sub_id: str, rg: str, location: str, subnet_id: str,
    image: str, command: str, kubeconfig_b64: str, stdin_b64: str, job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
) -> tuple:
    """
    Create an ACI container group that runs a single kubectl/helm command against
    a cluster's API, wait for it to finish, return (exit_code, log_output), and
    delete the group.

    Modelled on `_run_aci_ansible_sync` — same create / poll / logs / exit-code /
    cleanup shape. The stock kubectl+helm `image`, the generic shell `command`,
    and the kubeconfig (decoded from the ``KUBECONFIG_B64`` secure env into
    ``$KUBECONFIG``) are the only differences.
    """
    import time
    import uuid

    aci = _get_aci(cred, sub_id)
    # Unique per invocation when there is no job to name it after. The previous
    # fixed suffix made this a SHARED resource: two ad-hoc runs at once (a Rancher
    # API call from a job alongside an interactive one) both begin_create_or_update
    # the same group, the second lands on the first's live container, and whichever
    # finishes first deletes it out from under the other in its finally. Nothing
    # serialises these calls, so the name has to do it. (gcp_service does the same
    # for Cloud Run jobs, where the clash surfaced as a 409 instead.)
    group_name = (f"{_K8S_RUNNER_PREFIX}-{job_id[:8]}" if job_id
                  else f"{_K8S_RUNNER_PREFIX}-{uuid.uuid4().hex[:8]}")

    setup = (
        "set -e; "
        'printf %s "$KUBECONFIG_B64" | base64 -d > /tmp/kubeconfig; '
        "export KUBECONFIG=/tmp/kubeconfig; "
    )
    if stdin_b64:
        full_cmd = setup + 'printf %s "$STDIN_B64" | base64 -d | ' + command
    else:
        full_cmd = setup + command

    env_vars = [EnvironmentVariable(name="KUBECONFIG_B64", secure_value=kubeconfig_b64)]
    if stdin_b64:
        env_vars.append(EnvironmentVariable(name="STDIN_B64", secure_value=stdin_b64))

    container = Container(
        name="k8s",
        image=image,
        resources=ResourceRequirements(requests=ResourceRequests(cpu=1.0, memory_in_gb=1.0)),
        command=["sh", "-c", full_cmd],
        environment_variables=env_vars,
    )

    group_params = ContainerGroup(
        location=location,
        containers=[container],
        os_type=OperatingSystemTypes.LINUX,
        restart_policy="Never",
        tags={"managed-by": "vm-dashboard", "Purpose": "k8s-runner"},
    )

    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]

    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    # Poll until the container exits (max 20 min)
    output = ""
    exit_code = 1
    state = ""
    try:
        logger.info("ACI k8s: creating container group %s in %s", group_name, rg)
        # Keep create inside the try: when the container can't start, .result()
        # raises and the finally below still deletes the failed group instead
        # of leaking it in the subscription.
        aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()

        for _ in range(120):
            cg = aci.container_groups.get(rg, group_name)
            state = (cg.instance_view.state if cg.instance_view else "") or ""
            if state in ("Succeeded", "Failed", "Stopped"):
                break
            time.sleep(10)

        # Retrieve logs
        try:
            log_resp = aci.containers.list_logs(rg, group_name, "k8s")
            output = log_resp.content or ""
        except Exception as log_err:
            logger.warning("ACI k8s: could not retrieve logs: %s", log_err)

        # Retrieve exit code from container instance view
        try:
            cg = aci.container_groups.get(rg, group_name)
            for c in (cg.containers or []):
                if c.name == "k8s" and c.instance_view and c.instance_view.current_state:
                    ec = c.instance_view.current_state.exit_code
                    exit_code = ec if ec is not None else (0 if state == "Succeeded" else 1)
                    break
            else:
                exit_code = 0 if state == "Succeeded" else 1
        except Exception as ec_err:
            logger.warning("ACI k8s: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        # Always delete the runner container group
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            logger.info("ACI k8s: deleted container group %s", group_name)
        except Exception as del_err:
            logger.warning("ACI k8s: could not delete group %s: %s", group_name, del_err)

    return exit_code, output


async def run_aci_k8s_task(
    *,
    rg: str, location: str, subnet_id: str, image: str,
    command: str, kubeconfig_b64: str, stdin_b64: str = "", job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
) -> tuple:
    """
    Run a kubectl/helm command against a cluster's API inside the Azure VNet via ACI.
    Returns (exit_code, output_log).
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _run_aci_k8s_sync,
            cred, sub_id, rg, location, subnet_id, image,
            command, kubeconfig_b64, stdin_b64, job_id,
            acr_server, acr_username, acr_password,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to run ACI k8s task: {e}") from e


# ── ACI Ansible localhost runner (Kubernetes-cluster / cloud-database targets) ──

def _run_aci_ansible_local_sync(
    cred, sub_id: str, rg: str, location: str, subnet_id: str,
    image: str, playbook_b64: str, conn_vars_b64: str, kubeconfig_b64: str,
    job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
    ps_env: dict | None = None,
) -> tuple:
    """Create an ACI container group that runs a **localhost** Ansible play (the
    k8s/DB path — Ansible reaches OUT to the cluster API / DB endpoint instead of
    SSHing to a VM), wait for it, return (exit_code, log_output), and delete the
    group. Mirrors ``_run_aci_ansible_sync``; the command is localhost (no SSH key)
    and the connection material rides ``secure_value`` env vars (hidden in the
    portal). Uses the ansible-cloud image (k8s/DB collections + client libs)."""
    import time
    from .ansible_localhost_cmd import build_localhost_command

    aci = _get_aci(cred, sub_id)
    group_name = f"{_ANSIBLE_RUNNER_PREFIX}-{job_id[:8]}" if job_id else f"{_ANSIBLE_RUNNER_PREFIX}-adhoc"

    cmd = build_localhost_command(
        with_conn_vars=bool(conn_vars_b64), with_kubeconfig=bool(kubeconfig_b64))

    env_vars = [EnvironmentVariable(name="PLAYBOOK_B64", value=playbook_b64)]
    if conn_vars_b64:
        env_vars.append(EnvironmentVariable(name="CONN_VARS_B64", secure_value=conn_vars_b64))
    if kubeconfig_b64:
        env_vars.append(EnvironmentVariable(name="KUBECONFIG_B64", secure_value=kubeconfig_b64))
    # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — secure_value.
    for k, v in (ps_env or {}).items():
        env_vars.append(EnvironmentVariable(name=k, secure_value=v))

    container = Container(
        name="ansible",
        image=image,
        resources=ResourceRequirements(requests=ResourceRequests(cpu=1.0, memory_in_gb=1.0)),
        command=["sh", "-c", cmd],
        environment_variables=env_vars,
    )

    group_params = ContainerGroup(
        location=location,
        containers=[container],
        os_type=OperatingSystemTypes.LINUX,
        restart_policy="Never",
        tags={"managed-by": "vm-dashboard", "Purpose": "ansible-runner"},
    )

    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]

    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    output = ""
    exit_code = 1
    state = ""
    try:
        logger.info("ACI ansible-local: creating container group %s in %s", group_name, rg)
        aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()

        for _ in range(120):
            cg = aci.container_groups.get(rg, group_name)
            state = (cg.instance_view.state if cg.instance_view else "") or ""
            if state in ("Succeeded", "Failed", "Stopped"):
                break
            time.sleep(10)

        try:
            log_resp = aci.containers.list_logs(rg, group_name, "ansible")
            output = log_resp.content or ""
        except Exception as log_err:
            logger.warning("ACI ansible-local: could not retrieve logs: %s", log_err)

        try:
            cg = aci.container_groups.get(rg, group_name)
            for c in (cg.containers or []):
                if c.name == "ansible" and c.instance_view and c.instance_view.current_state:
                    ec = c.instance_view.current_state.exit_code
                    exit_code = ec if ec is not None else (0 if state == "Succeeded" else 1)
                    break
            else:
                exit_code = 0 if state == "Succeeded" else 1
        except Exception as ec_err:
            logger.warning("ACI ansible-local: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            logger.info("ACI ansible-local: deleted container group %s", group_name)
        except Exception as del_err:
            logger.warning("ACI ansible-local: could not delete group %s: %s", group_name, del_err)

    return exit_code, output


async def run_aci_ansible_local_task(
    *,
    rg: str, location: str, subnet_id: str, image: str,
    playbook_b64: str, conn_vars_b64: str = "", kubeconfig_b64: str = "", job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
    ps_env: dict | None = None,
) -> tuple:
    """Run a localhost Ansible play (k8s/DB target) inside the Azure VNet via ACI.
    Returns (exit_code, output_log)."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _run_aci_ansible_local_sync,
            cred, sub_id, rg, location, subnet_id, image,
            playbook_b64, conn_vars_b64, kubeconfig_b64, job_id,
            acr_server, acr_username, acr_password, ps_env,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to run ACI ansible-local task: {e}") from e


# ── Generic Docker Compose → ACI container group ─────────────────────────────

# Map compose restart policies onto the single group-level ACI policy.
_ACI_RESTART_MAP = {
    "always": "Always",
    "unless-stopped": "Always",
    "on-failure": "OnFailure",
    "no": "Never",
}


def _deploy_compose_aci_sync(
    cred, sub_id: str, rg: str, location: str, name: str, services: list,
    subnet_id: str = "", acr_server: str = "", acr_username: str = "",
    acr_password: str = "", default_cpu: float = 1.0, default_memory_gb: float = 1.0,
) -> dict:
    """Create an ACI container group from a parsed compose spec — one Container
    per compose service. Returns the created group's info. Unlike the runner
    groups this is a user workload, so it is left running (not deleted)."""
    from azure.mgmt.containerinstance.models import (
        ContainerPort, Port, IpAddress,
    )

    aci = _get_aci(cred, sub_id)

    containers = []
    group_ports = []
    restart_policy = "Always"
    for svc in services:
        cpu = svc.cpu if svc.cpu else default_cpu
        mem_gb = (svc.memory_mb / 1024.0) if svc.memory_mb else default_memory_gb
        env_vars = [EnvironmentVariable(name=k, value=v) for k, v in svc.env]
        container_ports = []
        for _host, container_p, proto in svc.ports:
            container_ports.append(ContainerPort(port=container_p, protocol=proto.upper()))
            group_ports.append(Port(port=container_p, protocol=proto.upper()))
        # ACI's `command` is the full exec form (it replaces the image
        # entrypoint+cmd), so concatenate compose entrypoint + command. Supplying
        # both makes ACI behave identically to ECS/GCE for entrypoint images.
        aci_command = (svc.entrypoint or []) + (svc.command or [])
        containers.append(Container(
            name=svc.name,
            image=svc.image,
            resources=ResourceRequirements(
                requests=ResourceRequests(cpu=cpu, memory_in_gb=round(mem_gb, 2))
            ),
            command=aci_command or None,
            environment_variables=env_vars or None,
            ports=container_ports or None,
        ))
        if svc.restart:
            restart_policy = _ACI_RESTART_MAP.get(svc.restart, restart_policy)

    group_params = ContainerGroup(
        location=location,
        containers=containers,
        os_type=OperatingSystemTypes.LINUX,
        restart_policy=restart_policy,
        tags={"managed-by": "vm-dashboard", "Purpose": "compose"},
    )

    if group_ports:
        # VNet-injected groups get a Private frontend; otherwise expose publicly.
        group_params.ip_address = IpAddress(
            ports=group_ports,
            type="Private" if subnet_id else "Public",
        )

    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]

    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    logger.info("ACI compose: creating container group %s (%d services) in %s", name, len(containers), rg)
    cg = aci.container_groups.begin_create_or_update(rg, name, group_params).result()
    ip = cg.ip_address.ip if cg.ip_address else ""
    return {
        "container_group_name": name,
        "resource_group": rg,
        "state": (cg.instance_view.state if cg.instance_view else "") or "Pending",
        "ip_address": ip,
        "containers": [c.name for c in (cg.containers or [])],
    }


async def deploy_compose_aci(
    rg: str, location: str, name: str, services: list,
    subnet_id: str = "", acr_server: str = "", acr_username: str = "",
    acr_password: str = "", default_cpu: float = 1.0, default_memory_gb: float = 1.0,
) -> dict:
    """Deploy a parsed compose spec to a new ACI container group."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _deploy_compose_aci_sync,
            cred, sub_id, rg, location, name, services,
            subnet_id, acr_server, acr_username, acr_password,
            default_cpu, default_memory_gb,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to deploy compose to ACI: {e}") from e


def _list_aci_container_instances_sync(cred, sub_id: str, rg: str) -> list:
    """List all ACI container instances (not filtered by tag/prefix)."""
    aci = _get_aci(cred, sub_id)
    results = []
    try:
        groups = list(aci.container_groups.list_by_resource_group(rg))
    except Exception as e:
        logger.warning("Failed to list ACI container groups in RG=%s: %s", rg, e, exc_info=True)
        return results
    for group in groups:
        try:
            containers = []
            if group.containers:
                for container in group.containers:
                    img = container.image or "unknown"
                    containers.append(f"{container.name} ({img})")
            cpu = 0.0
            memory = 0.0
            if group.containers and group.containers[0].resources and group.containers[0].resources.requests:
                cpu = float(group.containers[0].resources.requests.cpu or 0)
                memory = float(group.containers[0].resources.requests.memory_in_gb or 0)
            # Use provisioning_state; instance_view requires a separate get() call
            state = group.provisioning_state or "Unknown"
            results.append({
                "id": group.id or "",
                "name": group.name or "",
                "resource_group": rg,
                "state": state,
                "os_type": _os_type_str(group.os_type) if group.os_type else "Linux",
                "cpu": cpu,
                "memory": memory,
                "containers": containers,
                "created_at": None,
                "restart_policy": group.restart_policy if hasattr(group, "restart_policy") else "OnFailure",
            })
        except Exception as e:
            logger.warning("Failed to parse ACI container group %s: %s", getattr(group, "name", "?"), e)
    return results


async def list_aci_container_instances(rg: str) -> list:
    """List all ACI container instances in resource group."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(_list_aci_container_instances_sync, cred, sub_id, rg)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to list ACI container instances: {e}") from e


def _stop_aci_container_group_sync(cred, sub_id: str, rg: str, group_name: str) -> None:
    """Stop a container group by deleting it."""
    aci = _get_aci(cred, sub_id)
    try:
        aci.container_groups.begin_delete(rg, group_name).result()
        logger.info("Stopped ACI container group %s", group_name)
    except Exception as e:
        raise AzureError(f"Failed to stop ACI container {group_name}: {e}") from e


async def stop_aci_container_group(rg: str, container_group_name: str) -> None:
    """Stop (delete) an ACI container group."""
    try:
        cred, sub_id = await _ensure_creds()
        await _to_thread(_stop_aci_container_group_sync, cred, sub_id, rg, container_group_name)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to stop ACI container group: {e}") from e


# ── Export managed image to VHD blob (portable artefact) ──────────────────────

def _export_managed_image_to_vhd_sync(
    cred,
    sub_id: str,
    image_rg: str,
    image_name: str,
    dest_storage_account: str,
    dest_container: str,
    dest_blob_name: str,
    sas_duration_seconds: int,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> dict:
    """Snapshot the image's OS disk, grant SAS access, server-side copy to blob.

    The managed image format is not directly downloadable; the canonical export
    pattern is snapshot → SAS → server-side blob copy → revoke + cleanup. The
    snapshot and SAS access are torn down on success or failure.

    Returns {blob_url, format, snapshot_name}.
    """
    import time
    from azure.mgmt.compute.models import GrantAccessData, Snapshot, CreationData
    from azure.storage.blob import BlobServiceClient

    compute = _get_compute(cred, sub_id)

    image = compute.images.get(image_rg, image_name)
    os_disk = image.storage_profile.os_disk
    location = image.location

    # Identify the underlying source (managed disk, snapshot, or unmanaged blob).
    source_disk_id = None
    if os_disk.managed_disk and os_disk.managed_disk.id:
        source_disk_id = os_disk.managed_disk.id
    elif os_disk.snapshot and os_disk.snapshot.id:
        source_disk_id = os_disk.snapshot.id
    elif os_disk.blob_uri:
        if progress_cb:
            progress_cb(f"Image is unmanaged — copying blob {os_disk.blob_uri} directly")
        return _copy_unmanaged_blob_sync(
            cred, os_disk.blob_uri, dest_storage_account, dest_container,
            dest_blob_name, poll_interval, timeout, progress_cb,
        )
    else:
        raise AzureError(f"Image {image_name} has no recognizable OS disk source for export")

    # 1. Take a snapshot of the source disk (works for both Disk and Snapshot IDs —
    #    snapshots created from snapshots are supported).
    snapshot_name = f"export-{image_name}-{uuid.uuid4().hex[:8]}"
    if progress_cb:
        progress_cb(f"Creating snapshot {snapshot_name} from {source_disk_id}")
    # Use the SDK model objects (not a raw dict) so the request serializes to the
    # ARM REST shape — camelCase keys under `properties`. A raw snake_case dict is
    # sent verbatim by the track2 SDK, which Azure rejects with
    # "Could not find member 'creation_data' on object of type 'ResourceDefinition'".
    snap_params = Snapshot(
        location=location,
        creation_data=CreationData(create_option="Copy", source_resource_id=source_disk_id),
        incremental=False,
    )
    compute.snapshots.begin_create_or_update(image_rg, snapshot_name, snap_params).result()

    sas_url = None
    try:
        # 2. Grant read access to the snapshot — yields a SAS-style URL we can pass
        #    to the destination blob's start_copy_from_url for a fully server-side copy.
        if progress_cb:
            progress_cb(f"Granting SAS access on {snapshot_name}")
        access_op = compute.snapshots.begin_grant_access(
            image_rg, snapshot_name,
            GrantAccessData(access="Read", duration_in_seconds=sas_duration_seconds),
        )
        access = access_op.result()
        sas_url = access.access_sas

        # 3. Kick off server-side copy to the destination blob.
        account_url = f"https://{dest_storage_account}.blob.core.windows.net"
        svc = BlobServiceClient(account_url=account_url, credential=cred)
        container_client = svc.get_container_client(dest_container)
        try:
            container_client.create_container()
        except Exception:
            pass
        blob_client = container_client.get_blob_client(dest_blob_name)

        if progress_cb:
            progress_cb(f"Starting server-side copy → {account_url}/{dest_container}/{dest_blob_name}")
        blob_client.start_copy_from_url(sas_url)

        # 4. Poll copy status.
        started = time.time()
        last_progress = ""
        while True:
            props = blob_client.get_blob_properties()
            status = (props.copy.status or "").lower()
            progress = props.copy.progress or ""
            if progress and progress != last_progress and progress_cb:
                progress_cb(f"Copy {status}: {progress}")
                last_progress = progress

            if status == "success":
                blob_url = f"{account_url}/{dest_container}/{dest_blob_name}"
                if progress_cb:
                    progress_cb(f"Copy complete: {blob_url}")
                return {"blob_url": blob_url, "format": "vhd", "snapshot_name": snapshot_name}
            if status in ("failed", "aborted"):
                raise AzureError(f"Blob copy ended in state '{status}': {props.copy.status_description}")

            if time.time() - started > timeout:
                raise AzureError(f"Blob copy timed out after {timeout}s (last status: {status})")
            time.sleep(poll_interval)

    finally:
        # Best-effort cleanup. Errors here are logged but do not mask the primary outcome.
        try:
            compute.snapshots.begin_revoke_access(image_rg, snapshot_name).wait()
        except Exception as e:
            logger.warning("Failed to revoke SAS on snapshot %s: %s", snapshot_name, e)
        try:
            compute.snapshots.begin_delete(image_rg, snapshot_name).wait()
        except Exception as e:
            logger.warning("Failed to delete snapshot %s: %s", snapshot_name, e)


def _copy_unmanaged_blob_sync(
    cred,
    source_blob_url: str,
    dest_storage_account: str,
    dest_container: str,
    dest_blob_name: str,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> dict:
    """Server-side copy from one Azure blob URL to another (unmanaged image path)."""
    import time
    from azure.storage.blob import BlobServiceClient

    account_url = f"https://{dest_storage_account}.blob.core.windows.net"
    svc = BlobServiceClient(account_url=account_url, credential=cred)
    container_client = svc.get_container_client(dest_container)
    try:
        container_client.create_container()
    except Exception:
        pass
    blob_client = container_client.get_blob_client(dest_blob_name)

    blob_client.start_copy_from_url(source_blob_url)
    started = time.time()
    while True:
        props = blob_client.get_blob_properties()
        status = (props.copy.status or "").lower()
        if status == "success":
            blob_url = f"{account_url}/{dest_container}/{dest_blob_name}"
            return {"blob_url": blob_url, "format": "vhd", "snapshot_name": ""}
        if status in ("failed", "aborted"):
            raise AzureError(f"Blob copy ended in state '{status}': {props.copy.status_description}")
        if time.time() - started > timeout:
            raise AzureError(f"Blob copy timed out after {timeout}s")
        time.sleep(poll_interval)


async def export_managed_image_to_vhd(
    image_rg: str,
    image_name: str,
    dest_storage_account: str,
    dest_container: str,
    dest_blob_name: str,
    sas_duration_seconds: int = 3600,
    poll_interval: int = 15,
    timeout: int = 7200,
    progress_cb=None,
) -> dict:
    """Export a managed image (or unmanaged image) to a VHD blob.

    Returns {blob_url, format, snapshot_name}. progress_cb is an optional sync
    callable taking a single string for streaming status into a Job log.
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _export_managed_image_to_vhd_sync,
            cred, sub_id, image_rg, image_name,
            dest_storage_account, dest_container, dest_blob_name,
            sas_duration_seconds, poll_interval, timeout, progress_cb,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to export image {image_name} to VHD: {e}") from e


# ── Import VHD to managed image (cross-cloud promote target side) ────────────

def _create_image_from_blob_sync(
    cred,
    sub_id: str,
    target_rg: str,
    location: str,
    image_name: str,
    blob_uri: str,
    os_type: str,
    hyper_v_generation: str,
    storage_account_id: str,
    progress_cb,
) -> dict:
    """Create a managed image from a VHD blob URI. Returns
    {resource_id, provisioning_state, name}.

    Mirrors `images.begin_create_or_update` from the Azure compute SDK. The
    blob URI must be reachable from the target subscription — usually it
    lives in `storage_account_id`'s same subscription, which the dashboard's
    AAD credential already has access to. Promotes uses this after the
    promote runner has staged the VHD in the dest container.
    """
    from azure.mgmt.compute.models import (
        Image, ImageStorageProfile, ImageOSDisk, OperatingSystemTypes as ComputeOSType,
        OperatingSystemStateTypes, HyperVGenerationTypes, SubResource,
    )

    if progress_cb:
        progress_cb(f"Creating managed image '{image_name}' in {target_rg} from {blob_uri[:80]}…")

    compute = _get_compute(cred, sub_id)

    os_t = ComputeOSType.LINUX if os_type.lower() == "linux" else ComputeOSType.WINDOWS
    gen = (
        HyperVGenerationTypes.V2
        if (hyper_v_generation or "").upper() in ("V2", "GEN2")
        else HyperVGenerationTypes.V1
    )

    os_disk_kwargs: dict = {
        "os_type": os_t,
        "os_state": OperatingSystemStateTypes.GENERALIZED,
        "blob_uri": blob_uri,
    }
    if storage_account_id:
        os_disk_kwargs["storage_account"] = SubResource(id=storage_account_id)

    img_params = Image(
        location=location,
        hyper_v_generation=gen,
        storage_profile=ImageStorageProfile(
            os_disk=ImageOSDisk(**os_disk_kwargs),
            zone_resilient=False,
        ),
        tags={"managed-by": "vm-dashboard", "Purpose": "promote-target"},
    )

    # Bounded wait: a stuck image-create (unreadable/malformed source blob) must
    # fail the promote, not hang the in-app background task forever.
    poller = compute.images.begin_create_or_update(target_rg, image_name, img_params)
    deadline = time.monotonic() + _IMAGE_CREATE_TIMEOUT_S
    while not poller.done():
        if time.monotonic() > deadline:
            raise AzureError(
                f"Managed image '{image_name}' did not finish creating within "
                f"{_IMAGE_CREATE_TIMEOUT_S // 60} min — the source VHD blob may be "
                f"unreadable by the target subscription or malformed ({blob_uri[:120]})."
            )
        poller.wait(15)
    img = poller.result()
    if progress_cb:
        progress_cb(f"Image create returned: {img.provisioning_state} ({img.id})")
    return {
        "resource_id": img.id,
        "name": img.name,
        "provisioning_state": img.provisioning_state,
    }


async def create_image_from_blob(
    target_rg: str,
    location: str,
    image_name: str,
    blob_uri: str,
    os_type: str = "Linux",
    hyper_v_generation: str = "V2",
    storage_account_id: str = "",
    progress_cb=None,
) -> dict:
    """Create a managed image from a VHD blob. Returns {resource_id, name,
    provisioning_state}. `blob_uri` should be the full HTTPS blob URL (no
    SAS — same-subscription AAD trust is sufficient when the operator's
    dashboard SP has read on the source storage account)."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _create_image_from_blob_sync,
            cred, sub_id, target_rg, location, image_name, blob_uri,
            os_type, hyper_v_generation, storage_account_id, progress_cb,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to create image '{image_name}' from blob: {e}") from e


# ── ACI Promote-runner task ──────────────────────────────────────────────────

_PROMOTE_RUNNER_PREFIX = "promote-runner"

# ACI's `command` is the full exec form — it *replaces* the image's
# ENTRYPOINT+CMD, it does not append to the ENTRYPOINT the way AWS ECS's
# container `command` override does. So we must include the runner's
# entrypoint here ourselves; passing only the argv makes ACI try to exec
# `--source-url` as the binary ("executable file not found in $PATH").
# Must stay in lockstep with ENTRYPOINT in runners/promote/Dockerfile.
_PROMOTE_RUNNER_ENTRYPOINT = ["python", "/entrypoint.py"]


def _run_aci_promote_runner_sync(
    cred,
    sub_id: str,
    rg: str,
    location: str,
    subnet_id: str,
    image: str,
    cpu: float,
    memory_gb: float,
    runner_args: list,
    azure_env: dict,
    job_id: str,
    acr_server: str = "",
    acr_username: str = "",
    acr_password: str = "",
    poll_seconds_max: int = 7200,
) -> tuple:
    """Launch the promote-runner image as an ACI container group, wait for
    it to stop, return (exit_code, log_output), and delete the group.

    Mirrors `_run_aci_ansible_sync`. The runner takes its argv from the
    container `command` field rather than env vars; Azure credentials for
    the dest-side upload are passed as `secure_value` env vars.
    """
    import time
    aci = _get_aci(cred, sub_id)
    group_name = f"{_PROMOTE_RUNNER_PREFIX}-{job_id[:8]}"

    env_vars = []
    for k, v in (azure_env or {}).items():
        # Tenant ID and client ID aren't strictly secret but treating
        # everything uniformly keeps the ACI portal from leaking them.
        env_vars.append(EnvironmentVariable(name=k, secure_value=v))

    container = Container(
        name="promote-runner",
        image=image,
        resources=ResourceRequirements(
            requests=ResourceRequests(cpu=cpu, memory_in_gb=memory_gb),
        ),
        # ACI replaces (not appends to) the image entrypoint, so prepend the
        # runner's entrypoint ourselves — see _PROMOTE_RUNNER_ENTRYPOINT.
        command=_PROMOTE_RUNNER_ENTRYPOINT + list(runner_args),
        environment_variables=env_vars,
    )

    group_params = ContainerGroup(
        location=location,
        containers=[container],
        os_type=OperatingSystemTypes.LINUX,
        restart_policy="Never",
        tags={"managed-by": "vm-dashboard", "Purpose": "promote-runner"},
    )
    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]
    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    output = ""
    exit_code = 1
    state = ""
    try:
        logger.info("ACI promote-runner: creating container group %s in %s/%s", group_name, rg, location)
        # .result() blocks until the create LRO settles. When the container
        # can't start (e.g. a bad entrypoint), this *raises* after ACI's
        # provisioning timeout — keep it inside the try so the finally still
        # deletes the failed group instead of leaking it in the subscription.
        aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()

        waited = 0
        # Default 2 hours — multi-GB transfers + qemu-img convert can take a while.
        while waited < poll_seconds_max:
            cg = aci.container_groups.get(rg, group_name)
            state = (cg.instance_view.state if cg.instance_view else "") or ""
            if state in ("Succeeded", "Failed", "Stopped"):
                break
            time.sleep(10)
            waited += 10

        try:
            log_resp = aci.containers.list_logs(rg, group_name, "promote-runner")
            output = log_resp.content or ""
        except Exception as log_err:
            logger.warning("ACI promote-runner: could not retrieve logs: %s", log_err)
            output = f"(failed to retrieve container logs: {log_err})"

        try:
            cg = aci.container_groups.get(rg, group_name)
            for c in (cg.containers or []):
                if c.name == "promote-runner" and c.instance_view and c.instance_view.current_state:
                    ec = c.instance_view.current_state.exit_code
                    exit_code = ec if ec is not None else (0 if state == "Succeeded" else 1)
                    break
            else:
                exit_code = 0 if state == "Succeeded" else 1
        except Exception as ec_err:
            logger.warning("ACI promote-runner: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        # Always delete the container group — same lifecycle as ACI Ansible
        # and ACI Jumpoint. Promote runs are one-shot.
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            logger.info("ACI promote-runner: deleted container group %s", group_name)
        except Exception as del_err:
            logger.warning("ACI promote-runner: could not delete group %s: %s", group_name, del_err)

    return exit_code, output


async def run_aci_promote_runner_task(
    rg: str,
    location: str,
    subnet_id: str,
    image: str,
    cpu: float,
    memory_gb: float,
    runner_args: list,
    azure_env: dict,
    job_id: str,
    acr_server: str = "",
    acr_username: str = "",
    acr_password: str = "",
    poll_seconds_max: int = 7200,
) -> tuple:
    """Run the promote-runner image as an ACI container group.
    Returns (exit_code, log_output)."""
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _run_aci_promote_runner_sync,
            cred, sub_id, rg, location, subnet_id, image, cpu, memory_gb,
            runner_args, azure_env, job_id, acr_server, acr_username,
            acr_password, poll_seconds_max,
        )
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(f"Failed to run ACI promote-runner task: {e}") from e


def _delete_staged_blob_sync(
    cred,
    storage_account: str,
    container: str,
    blob_name: str,
) -> None:
    """Delete a single blob from an Azure storage account. Used for promote
    cleanup after the cloud-side image-create reaches Succeeded."""
    from azure.storage.blob import BlobServiceClient
    account_url = f"https://{storage_account}.blob.core.windows.net"
    svc = BlobServiceClient(account_url=account_url, credential=cred)
    blob_client = svc.get_blob_client(container=container, blob=blob_name)
    blob_client.delete_blob()


async def delete_staged_blob(storage_account: str, container: str, blob_name: str) -> None:
    """Best-effort cleanup of a staged blob in any Azure storage account
    the dashboard's AAD credential can reach. Unlike
    `storage_service.delete_image_in("azure_blob", ...)` this targets an
    explicit account/container instead of the configured hub container."""
    try:
        cred, _sub_id = await _ensure_creds()
        await _to_thread(
            _delete_staged_blob_sync, cred, storage_account, container, blob_name,
        )
    except Exception as e:
        raise AzureError(f"Failed to delete staged blob {storage_account}/{container}/{blob_name}: {e}") from e


# ── Inbound access to a VM the dashboard already deployed ─────────────────────
# `ensure_node_nsg` above converges a NSG the LAUNCHER then attaches to a new node's
# NIC. This pair is the other case: a VM that already exists, whose NSG we did not
# create and must not replace. It is what the SPIRE lab needs — the runbook's "cloud
# gate" — and it is deliberately a separate rule NAME so opening 8081 for a lab cannot
# disturb `allow-mgmt` on a VM that is also a managed node.

_VM_RULE_PRIORITY = 320          # below _NODE_RULE_PRIORITY (300), above Azure's defaults


def _vm_primary_nic_sync(compute, network, rg: str, vm_name: str):
    """The VM's primary NIC object, its resource group and its name."""
    vm = compute.virtual_machines.get(rg, vm_name)
    nics = (vm.network_profile.network_interfaces or []) if vm.network_profile else []
    if not nics:
        raise AzureError(f"Azure VM {vm_name!r} has no network interface")
    # `primary` is None on a single-NIC VM, which is the common case, so "the one marked
    # primary, else the first" rather than a filter that would find nothing.
    nic_ref = next((n for n in nics if getattr(n, "primary", False)), nics[0])
    nic_id = nic_ref.id
    nic_rg = nic_id.split("/resourceGroups/")[1].split("/")[0]
    nic_name = nic_id.split("/")[-1]
    return network.network_interfaces.get(nic_rg, nic_name), nic_rg, nic_name


def _ensure_vm_inbound_rule_sync(cred, sub_id: str, rg: str, vm_name: str, *,
                                 rule_name: str, ports: list, source_cidrs: list,
                                 location: str = "") -> dict:
    """Converge ONE inbound allow rule on the NSG governing an existing VM.

    Resolution order is NIC first, then the NIC's subnet, because that is Azure's own
    evaluation order and writing the rule anywhere else produces a rule that exists and
    does nothing. When neither carries a NSG the VM has no inbound path at all (a
    Standard public IP denies inbound by default), so one is created and attached to the
    NIC rather than failing — otherwise the operator is told to go and do by hand the
    only thing that could possibly work.

    Fail-closed on an empty ``source_cidrs``: the rule is DELETED, not written with an
    empty prefix list (which the API rejects). Same contract as `ensure_node_nsg`.
    """
    compute = _get_compute(cred, sub_id)
    network = _get_network(cred, sub_id)
    nic, nic_rg, nic_name = _vm_primary_nic_sync(compute, network, rg, vm_name)

    nsg_id = getattr(nic.network_security_group, "id", None) if nic.network_security_group else None
    attached_to = "nic"
    if not nsg_id and nic.ip_configurations:
        subnet_ref = nic.ip_configurations[0].subnet
        if subnet_ref and subnet_ref.id:
            sn_rg = subnet_ref.id.split("/resourceGroups/")[1].split("/")[0]
            vnet_name = subnet_ref.id.split("/virtualNetworks/")[1].split("/")[0]
            sn_name = subnet_ref.id.split("/")[-1]
            try:
                subnet = network.subnets.get(sn_rg, vnet_name, sn_name)
                if subnet.network_security_group and subnet.network_security_group.id:
                    nsg_id, attached_to = subnet.network_security_group.id, "subnet"
            except Exception as exc:  # noqa: BLE001 — a subnet we cannot read is not a NSG
                logger.info("VM %s: subnet NSG lookup failed (%s)", vm_name, exc)

    created = False
    if not nsg_id:
        if not source_cidrs:
            # Nothing to open and nothing to close. Creating a group here would leave
            # litter on a VM that was never opened.
            return {"nsg": "", "rule": rule_name, "opened": False, "created": False,
                    "attached_to": "none"}
        loc = location or compute.virtual_machines.get(rg, vm_name).location
        nsg_name = f"{vm_name}-nsg"
        network.network_security_groups.begin_create_or_update(
            nic_rg, nsg_name, {"location": loc,
                               "tags": {"managed-by": _NODE_MANAGED_TAG}}).result()
        nsg = network.network_security_groups.get(nic_rg, nsg_name)
        nic.network_security_group = nsg
        network.network_interfaces.begin_create_or_update(nic_rg, nic_name, nic).result()
        nsg_id, created, attached_to = nsg.id, True, "nic"
        logger.info("VM %s: created and attached NSG %s (it had none)", vm_name, nsg_name)

    nsg_rg = nsg_id.split("/resourceGroups/")[1].split("/")[0]
    nsg_name = nsg_id.split("/")[-1]

    if source_cidrs:
        network.security_rules.begin_create_or_update(nsg_rg, nsg_name, rule_name, {
            "protocol": "Tcp",
            "source_address_prefixes": list(source_cidrs),
            "source_port_range": "*",
            "destination_address_prefix": "*",
            "destination_port_ranges": [str(p) for p in ports],
            "access": "Allow",
            "direction": "Inbound",
            "priority": _VM_RULE_PRIORITY,
            "description": "vm-dashboard: source-restricted ingress to a lab service",
        }).result()
    else:
        try:
            network.security_rules.begin_delete(nsg_rg, nsg_name, rule_name).result()
        except Exception as exc:  # noqa: BLE001 — already absent is the desired state
            logger.info("NSG %s: no %s rule to remove (%s)", nsg_name, rule_name, exc)

    return {"nsg": nsg_name, "rule": rule_name, "opened": bool(source_cidrs),
            "created": created, "attached_to": attached_to}


async def ensure_vm_inbound_rule(rg: str, vm_name: str, *, rule_name: str, ports: list,
                                 source_cidrs: list, location: str = "") -> dict:
    """Open (or close) ``ports`` inbound to an existing VM from ``source_cidrs``.

    Fail-closed: an empty ``source_cidrs`` removes the rule and returns
    ``opened: False``. Callers key off that rather than off the absence of an error.
    """
    try:
        cred, sub_id = await _ensure_creds()
        return await _to_thread(
            _ensure_vm_inbound_rule_sync, cred, sub_id, rg, vm_name,
            rule_name=rule_name, ports=list(ports), source_cidrs=list(source_cidrs),
            location=location)
    except AzureError:
        raise
    except Exception as e:
        raise AzureError(
            f"Failed to apply inbound rule {rule_name!r} for VM {vm_name}: {e}") from e


async def subnet_prefixes(subnet_id: str) -> Optional[list]:
    """The address prefixes of a subnet ARM id, or None when the subnet no longer exists.
    For Config-Management routes over cloud databases (clouddb_network)."""
    parts = (subnet_id or "").strip().split("/")
    low = [p.lower() for p in parts]
    try:
        rg = parts[low.index("resourcegroups") + 1]
        vnet = parts[low.index("virtualnetworks") + 1]
        name = parts[low.index("subnets") + 1]
    except (ValueError, IndexError):
        raise AzureError(f"{subnet_id!r} is not a subnet id.")
    cred, sub_id = await _ensure_creds()

    def _sync():
        from azure.core.exceptions import ResourceNotFoundError
        try:
            subnet = _get_network(cred, sub_id).subnets.get(rg, vnet, name)
        except ResourceNotFoundError:
            return None
        prefixes = list(getattr(subnet, "address_prefixes", None) or [])
        if getattr(subnet, "address_prefix", None):
            prefixes.append(subnet.address_prefix)
        return sorted(set(prefixes))
    try:
        return await _to_thread(_sync)
    except Exception as e:  # noqa: BLE001 — named for the job's log
        raise AzureError(f"Could not read subnet {name}: {e}") from e


async def nic_vnet(resource_group: str, nic_name: str) -> Optional[str]:
    """The VNet ARM id (lower-cased) a NIC's first IP configuration sits in; "" when it has
    none; None when the NIC no longer exists. For the Config-Management route network
    backfill (route_network_backfill)."""
    cred, sub_id = await _ensure_creds()

    def _sync():
        from azure.core.exceptions import ResourceNotFoundError
        try:
            nic = _get_network(cred, sub_id).network_interfaces.get(resource_group, nic_name)
        except ResourceNotFoundError:
            return None
        cfg = (nic.ip_configurations or [None])[0]
        subnet = getattr(cfg, "subnet", None) if cfg is not None else None
        return vnet_of_subnet(getattr(subnet, "id", "") or "")
    try:
        return await _to_thread(_sync)
    except Exception as e:  # noqa: BLE001 — named for the job's log
        raise AzureError(f"Could not read the network of NIC {nic_name}: {e}") from e
