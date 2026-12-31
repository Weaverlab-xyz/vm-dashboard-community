"""Deploy and run the managed Credential Gateway on Azure Container Apps, ECS or Cloud Run.

The Credential Gateway (github.com/Weaverlab-xyz/Credential-Gateway) is a CCP-compatible
API plus an injecting forward proxy that lets pipelines and automation USE a credential
held in Workload Credentials / Password Safe without ever holding it. This module makes
the dashboard the thing that deploys and configures it.

**The dashboard renders the gateway's configuration; it never edits it in place.** The
gateway runs with its admin console switched off and ``watch_config`` on, and everything
it reads -- ``ccgateway.conf``, one ``conn-*.yaml`` per connector, the token files -- is
an Azure Container Apps secret mounted as a file. So the desired state lives in the
``CredentialGateway.spec`` column (non-secret) plus config_service (secrets), every change
is a terraform apply of freshly rendered files, and there is no writable volume to lose.

**Secrets are never persisted in job metadata.** Unlike the Cloud Functions service this
one keeps no stripped variable snapshot: :func:`tf_variables` rebuilds the full set from
the row and config_service on every apply AND destroy, so a destroy can never be wedged by
a variable that was stripped at deploy time.

**Two apps, one image.** Container Apps gives an app one primary ingress; the gateway has
an HTTP front end (CCP, 8443) and a raw-TCP one (the proxy, 3128). See
terraform/credential_gateway/azure_container_app/main.tf.

**Single tenant by design.** The gateway has one config and one audit chain per process,
so the dashboard models ONE instance and makes no isolation claim beyond that.
"""
from __future__ import annotations

import json
import logging
import os
import re
from urllib.parse import urlparse
import secrets
import shutil
from typing import Optional

import yaml
from sqlalchemy.orm import Session

from ..config import settings
from ..database import CredentialGateway
from ..utils.clock import utcnow
from . import config_service, job_service, terraform, terraform_provider_env

logger = logging.getLogger(__name__)

# The config schema generations this renderer knows how to write. The gateway parses its
# config STRICTLY -- an unknown field stops startup or refuses a reload -- so rendering for
# a version this code has not been taught is how a deploy ends up crash-looping. Teach the
# renderer first, then add the generation here; deploy refuses anything else.
SUPPORTED_SCHEMAS = frozenset({"26.0", "26.1", "26.2", "26.3", "26.4", "26.5"})

# The reverse-proxy listener (the MCP Gateway) arrived in 26.2. An older image would refuse
# the `reverse:` block it does not know, so nothing renders one for it.
MCP_MIN_SCHEMA = (26, 2)

DEFAULT_NAME = "ccgw"           # ccgw-ccp and ccgw-proxy; 32-char Container App name limit
PROVIDER_NAME = "gw"
MOUNT = "/etc/ccgateway"        # where the secret volume lands (matches the module)
_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?$")

TERRAFORM_CLOUD_HOST = "app.terraform.io"

_TF_ROOT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "terraform", "credential_gateway")
_TEMPLATE_DIRS = {
    "azure": os.path.join(_TF_ROOT, "azure_container_app"),
    "gcp": os.path.join(_TF_ROOT, "gcp_cloud_run"),
    "aws": os.path.join(_TF_ROOT, "aws_ecs_fargate"),
}
_TEMPLATE_DIR = _TEMPLATE_DIRS["azure"]            # the default; see template_dir()

# Clouds that can only serve HTTP. Cloud Run has no raw-TCP ingress, so the gateway's
# injecting proxy (3128) cannot be exposed there: only the CCP API is deployed, and the
# integrations that need the proxy are refused rather than configured into nothing.
# Cloud Run also has no per-service source-IP allow-list, so an AppID caller (whose only
# network control IS that allow-list) is refused too.
CCP_ONLY_CLOUDS = frozenset({"gcp"})
CLOUDS = ("azure", "gcp", "aws")
_DEPLOYMENTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "terraform", "deployments")

_PROVIDER_TYPES = ("workloadcreds", "passwordsafe")


class CredentialGatewayError(Exception):
    pass


def _cfg(key: str) -> str:
    return str(config_service.get(key) or getattr(settings, key, "") or "").strip()


def _int_cfg(key: str, default: int) -> int:
    try:
        value = int(str(config_service.get(key) or getattr(settings, key, default)).strip())
    except (TypeError, ValueError):
        return default
    return value if value >= 1 else default


def deploy_cloud() -> str:
    """The cloud a NEW gateway deploys to (``credential_gateway_cloud``)."""
    value = (_cfg("credential_gateway_cloud") or "azure").lower()
    return value if value in CLOUDS else "azure"


def template_dir(cloud: str) -> str:
    return _TEMPLATE_DIRS.get(cloud, _TEMPLATE_DIRS["azure"])


def has_proxy(row: CredentialGateway) -> bool:
    return (row.cloud or "azure") not in CCP_ONLY_CLOUDS


def _require_proxy(row: CredentialGateway, what: str) -> None:
    if not has_proxy(row):
        raise CredentialGatewayError(
            f"{what} goes through the gateway's injecting proxy, and Cloud Run cannot expose "
            "the proxy (it serves HTTP only). Use a secretless CCP integration instead, or "
            "deploy the gateway on Azure Container Apps")


def _gcp_project() -> str:
    return (_cfg("credential_gateway_gcp_project") or _cfg("gcp_project_id")
            or _cfg("gcp_project"))


def _gcp_region() -> str:
    return _cfg("credential_gateway_gcp_region") or _cfg("gcp_region")


def _aws_region() -> str:
    return _cfg("credential_gateway_aws_region") or _cfg("aws_region")


def _deploy_dir(job_id: str) -> str:
    return os.path.join(_DEPLOYMENTS_DIR, job_id)


def terraform_available() -> bool:
    return shutil.which(settings.terraform_executable) is not None


# ── Versions ─────────────────────────────────────────────────────────────────

def schema_problem(version: str) -> Optional[str]:
    """Why this image version cannot be rendered for, or ``None``. A plain return, not an
    exception, so the pre-flight can show the reason without routing it through one."""
    raw = (version or "").strip().lstrip("v")
    parts = raw.split(".")
    if len(parts) < 2 or not all(p.isdigit() for p in parts[:2]):
        return f"image version {version!r} is not a YY.MINOR.PATCH release tag"
    schema = f"{int(parts[0])}.{int(parts[1])}"
    if schema not in SUPPORTED_SCHEMAS:
        return (f"image version {raw} uses config schema {schema}, which this dashboard "
                f"cannot render (it knows {', '.join(sorted(SUPPORTED_SCHEMAS))}). The "
                "gateway rejects unknown config fields, so deploying it would crash-loop")
    return None


def schema_for_version(version: str) -> str:
    """``26.1`` from ``26.1.0``; raises if this renderer was never taught that line."""
    problem = schema_problem(version)
    if problem:
        raise CredentialGatewayError(problem)
    parts = (version or "").strip().lstrip("v").split(".")
    return f"{int(parts[0])}.{int(parts[1])}"


# List-valued ``jwt.claims`` (a group or role claim, a scope in a space-separated list)
# arrived in 26.4. An older image reads a claim as one string, so a rule on a ``groups``
# array would never match and every user would be refused. Nothing renders one for it.
GROUPS_MIN_SCHEMA = (26, 4)


def mcp_schema_problem(what: str = "the MCP Gateway",
                       minimum: tuple = MCP_MIN_SCHEMA) -> Optional[str]:
    """Why the configured image cannot serve a feature that needs ``minimum`` (26.2 for the
    MCP Gateway or token refresh on a 401, 26.4 for group claims), or ``None``."""
    version = _cfg("credential_gateway_image_version")
    if schema_problem(version):
        return schema_problem(version)
    parts = version.strip().lstrip("v").split(".")
    if (int(parts[0]), int(parts[1])) < minimum:
        return (f"{what} needs gateway {minimum[0]}.{minimum[1]}.0 or later, and the configured "
                f"image is {version.strip().lstrip('v')} — raise credential_gateway_image_version first")
    return None


_ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?$")
_DURATION_RE = re.compile(r"^(\d+)(s|m|h)$")


def _duration_seconds(raw: str) -> Optional[int]:
    m = _DURATION_RE.match((raw or "").strip())
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)] if m else None


def mcp_problem() -> Optional[str]:
    """Why the MCP Gateway settings would make the gateway refuse its config, or ``None``.
    Checked in the dashboard because a bad value is a crash-looping revision, not an error."""
    for origin in _csv(_cfg("credential_gateway_mcp_allowed_origins")):
        if not _ORIGIN_RE.match(origin):
            return (f"credential_gateway_mcp_allowed_origins: {origin!r} must look like "
                    "https://app.example.com (scheme and host, nothing more)")
    life = _duration_seconds(_cfg("credential_gateway_mcp_max_stream_life") or "1h")
    if life is None or not 60 <= life <= 86400:
        return "credential_gateway_mcp_max_stream_life must be between 1m and 24h (for example 1h)"
    idle_raw = _cfg("credential_gateway_mcp_stream_idle_timeout")
    if idle_raw:
        idle = _duration_seconds(idle_raw)
        if idle is None or not 30 <= idle <= 86400:
            return ("credential_gateway_mcp_stream_idle_timeout must be between 30s and 24h "
                    "(for example 10m), or blank to turn it off")
    return None


def image_problem() -> Optional[str]:
    version = _cfg("credential_gateway_image_version").lstrip("v")
    if not version or version == "latest":
        return "credential_gateway_image_version must be a pinned release tag, not 'latest'"
    if not _cfg("credential_gateway_image_repo"):
        return "credential_gateway_image_repo is not set"
    return None


def image_ref() -> str:
    problem = image_problem()
    if problem:
        raise CredentialGatewayError(problem)
    return f"{_cfg('credential_gateway_image_repo')}:{_cfg('credential_gateway_image_version').lstrip('v')}"


# ── Row + spec ───────────────────────────────────────────────────────────────

def current(db: Session) -> Optional[CredentialGateway]:
    return (db.query(CredentialGateway)
            .filter(CredentialGateway.status != "deleted")
            .order_by(CredentialGateway.created_at.desc())
            .first())


def load_spec(row: CredentialGateway) -> dict:
    spec = json.loads(row.spec) if row.spec else {}
    spec.setdefault("callers", [])
    spec.setdefault("connectors", [])
    spec.setdefault("accounts", [])
    return spec


def _save_spec(db: Session, row: CredentialGateway, spec: dict) -> None:
    row.spec = json.dumps(spec, sort_keys=True)
    row.updated_at = utcnow()
    db.commit()


def caller_secret_key(gw_id: str, name: str) -> str:
    return f"credential_gateway/{gw_id}/caller/{name}"


def serialize(row: Optional[CredentialGateway]) -> Optional[dict]:
    """The row for the API/UI. Never carries a secret: callers are listed by name and
    network scope only, and their token is shown once, at creation."""
    if row is None:
        return None
    spec = load_spec(row)
    return {
        "id": row.id, "name": row.name, "cloud": row.cloud, "region": row.region,
        "status": row.status, "ccp_url": row.ccp_url or "", "mcp_url": spec.get("mcp_url", ""),
        "proxy_host": row.proxy_host or "", "proxy_port": row.proxy_port or "",
        "image_version": row.image_version or "", "schema_version": row.schema_version or "",
        "callers": [{"name": c["name"], "cidrs": c.get("cidrs", []),
                     "auth": c.get("auth", "token"),
                     "subject": (c.get("jwt") or {}).get("subject")
                     or (c.get("jwt") or {}).get("subject_prefix")
                     or (c.get("spiffe") or {}).get("id")
                     or (c.get("spiffe") or {}).get("id_prefix") or [],
                     "app_id": c.get("app_id", "")} for c in spec["callers"]],
        "accounts": [{"name": a["name"], "safe": a["safe"], "object": a["object"],
                      "callers": a.get("callers", []), "preset": a.get("preset", "")}
                     for a in spec["accounts"]],
        "connectors": [{"name": c["name"], "host": c["host"], "preset": c.get("preset", ""),
                        "callers": c.get("callers", []),
                        "refresh_on_401": bool(c.get("refresh_on_401")),
                        "reverse_path": (c.get("reverse") or {}).get("path", "")}
                       for c in spec["connectors"]],
        "deploy_job_id": row.deploy_job_id, "error": row.error or "",
        "created_by": row.created_by,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


# ── Rendering ────────────────────────────────────────────────────────────────

def provider_problem() -> Optional[str]:
    """Why the gateway's own identity is unusable, or ``None`` (a plain return, see
    :func:`schema_problem`)."""
    value = (_cfg("credential_gateway_provider_type") or "workloadcreds").lower()
    if value not in _PROVIDER_TYPES:
        return (f"credential_gateway_provider_type {value!r} must be one of "
                f"{', '.join(_PROVIDER_TYPES)}")
    if value == "workloadcreds":
        if not (_cfg("credential_gateway_wlc_site_id")
                and config_service.get_fresh("credential_gateway_wlc_token")):
            return ("Workload Credentials provider needs credential_gateway_wlc_site_id and "
                    "credential_gateway_wlc_token")
        return None
    if not (_cfg("credential_gateway_ps_base_url")
            and config_service.get_fresh("credential_gateway_ps_api_key")
            and _cfg("credential_gateway_ps_runas")):
        return ("Password Safe provider needs credential_gateway_ps_base_url, "
                "credential_gateway_ps_api_key and credential_gateway_ps_runas")
    return None


def provider_type() -> str:
    value = (_cfg("credential_gateway_provider_type") or "workloadcreds").lower()
    if value not in _PROVIDER_TYPES:
        raise CredentialGatewayError(provider_problem())
    return value


def render_provider() -> tuple:
    """``(provider dict, secret files, secret env)`` for the gateway's one provider.

    The gateway gets its OWN identity, set on the Credential Gateway panel, rather than
    the dashboard's global bt_* / pscli_* credentials: it should be least-privilege, and
    a compromised gateway should not reach what the dashboard itself can.
    """
    kind = provider_type()
    if kind == "workloadcreds":
        site = _cfg("credential_gateway_wlc_site_id")
        token = config_service.get_fresh("credential_gateway_wlc_token") or ""
        if not site or not token:
            raise CredentialGatewayError(
                "Workload Credentials provider needs credential_gateway_wlc_site_id and "
                "credential_gateway_wlc_token")
        return ({"name": PROVIDER_NAME, "type": "workloadcreds", "site_id": site,
                 "token_file": f"{MOUNT}/provider-token", "cache_ttl": "60s"},
                {"provider-token": token}, {})
    base = _cfg("credential_gateway_ps_base_url")
    key = config_service.get_fresh("credential_gateway_ps_api_key") or ""
    runas = _cfg("credential_gateway_ps_runas")
    if not base or not key or not runas:
        raise CredentialGatewayError(
            "Password Safe provider needs credential_gateway_ps_base_url, "
            "credential_gateway_ps_api_key and credential_gateway_ps_runas")
    # No cache_ttl: a Password Safe check-in may rotate the password, so the gateway's
    # default (never cache) is the safe one.
    return ({"name": PROVIDER_NAME, "type": "passwordsafe", "base_url": base.rstrip("/"),
             "auth": "apikey", "api_key_env": "PS_API_KEY", "runas": runas,
             "duration_minutes": 5},
            {"ps-api-key": key}, {"PS_API_KEY": "ps-api-key"})


def render_connector(connector: dict) -> dict:
    """One connector file's content from a spec entry."""
    body = {
        "name": connector["name"],
        "match": {"host": connector["host"]},
        "provider": PROVIDER_NAME,
        "ref": dict(connector["ref"]),
        "inject": dict(connector["inject"]),
        "callers": list(connector.get("callers", [])),
    }
    if connector.get("path_prefix"):
        body["match"]["path_prefix"] = connector["path_prefix"]
    if connector.get("reverse"):
        body["reverse"] = {"enabled": True, "path": connector["reverse"]["path"]}
        if connector["reverse"].get("upstream_path"):
            body["reverse"]["upstream_path"] = connector["reverse"]["upstream_path"]
    if connector.get("refresh_on_401"):
        body["refresh_on_401"] = True
    return body


def _dump(doc: dict) -> str:
    return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)


def render_config(row: CredentialGateway, role: str, provider: dict) -> str:
    """``ccgateway.conf`` for one of the two apps (``ccp`` or ``proxy``).

    The admin console is left OUT (a missing listen disables it), which is stricter than
    ``admin.read_only``: there is no management surface to reach at all. Callers
    authenticate by shared token only -- behind Container Apps ingress the TCP peer is the
    platform's proxy, so a source CIDR on a CCP caller would never match.
    """
    if role not in ("ccp", "proxy", "mcp"):
        raise CredentialGatewayError(f"unknown role {role!r}")
    spec = load_spec(row)
    callers = []
    for c in spec["callers"]:
        auth = c.get("auth", "token")
        entry = {"name": c["name"]}
        if auth == "jwt":
            entry["jwt"] = dict(c["jwt"])
        elif auth == "spiffe":
            entry["spiffe"] = dict(c["spiffe"])
        elif auth == "app":
            entry["app_id"] = c["app_id"]
        else:
            entry["token_file"] = f"{MOUNT}/caller-{c['name']}.token"
        if c.get("cidrs"):
            entry["cidrs"] = list(c["cidrs"])
        callers.append(entry)
    doc: dict = {
        "audit_file": "stdout",        # the Log Analytics workspace is the audit trail
        "log_format": "json",
        "watch_config": "10s",
        "shutdown_delay": "5s",
        "fleet_size": _max_replicas(),
        "connectors_dir": MOUNT,
        "ops": {"listen": ":8081"},
    }
    if role == "ccp":
        # The platform terminates TLS at the ingress; the gateway speaks plain HTTP behind it.
        doc["ccp"] = {"listen": ":8443", "insecure_http": True}
    elif role == "mcp":
        # The reverse proxy (MCP Gateway): its own app, so it can take 8443 as well. Browsers
        # are refused unless an origin is listed; agent clients send no Origin at all.
        reverse = {"listen": ":8443", "insecure_http": True}
        origins = _csv(_cfg("credential_gateway_mcp_allowed_origins"))
        if origins:
            reverse["allowed_origins"] = origins
        reverse["max_stream_life"] = _cfg("credential_gateway_mcp_max_stream_life") or "1h"
        if _cfg("credential_gateway_mcp_stream_idle_timeout"):
            reverse["stream_idle_timeout"] = _cfg("credential_gateway_mcp_stream_idle_timeout")
        doc["reverse"] = reverse
    else:
        doc["proxy"] = {"listen": ":3128"}
    if any(c.get("auth") == "spiffe" for c in spec["callers"]):
        problem = spiffe_native_problem()
        if problem:
            raise CredentialGatewayError(problem)
        doc["spiffe"] = render_spiffe_section()[0]
    doc["providers"] = [provider]
    doc["callers"] = callers
    doc["ccp_accounts"] = [
        {"safe": a["safe"], "object": a["object"], "provider": PROVIDER_NAME,
         "ref": dict(a["ref"]), "callers": list(a.get("callers", []))}
        for a in spec["accounts"]] if role == "ccp" else []
    return _dump(doc)


def render_files(row: CredentialGateway) -> dict:
    """Everything the two apps mount: ``ccp_config``, ``proxy_config``, ``common_files``
    (connectors + secret files), ``secret_env``. Raises on anything incomplete."""
    schema_for_version(_cfg("credential_gateway_image_version"))
    provider, secret_files, secret_env = render_provider()
    spec = load_spec(row)
    files = dict(secret_files)
    for c in spec["callers"]:
        if c.get("auth", "token") != "token":
            continue            # JWT / AppID callers have no stored secret
        token = config_service.get_fresh(caller_secret_key(row.id, c["name"])) or ""
        if len(token) < 20:
            # The gateway ignores a shorter token, so a caller whose secret went missing
            # would silently stop matching. Refuse the apply instead.
            raise CredentialGatewayError(
                f"caller {c['name']!r} has no stored token (or one under 20 characters) "
                "-- remove and re-add it")
        files[f"caller-{c['name']}.token"] = token
    for c in spec["connectors"]:
        files[f"conn-{c['name']}.yaml"] = _dump(render_connector(c))
    if any(c.get("auth") == "spiffe" for c in spec["callers"]):
        problem = spiffe_native_problem()
        if problem:
            raise CredentialGatewayError(problem)
        files.update(render_spiffe_section()[1])
    if any(c.get("refresh_on_401") for c in spec["connectors"]):
        problem = mcp_schema_problem("Refreshing a rotated token on a 401")
        if problem:
            raise CredentialGatewayError(problem)
    mcp_config = ""
    if any(c.get("reverse") for c in spec["connectors"]):
        problem = mcp_schema_problem() or mcp_problem()
        if problem:
            raise CredentialGatewayError(problem)
        mcp_config = render_config(row, "mcp", provider)
    return {
        "ccp_config": render_config(row, "ccp", provider),
        "proxy_config": render_config(row, "proxy", provider),
        "mcp_config": mcp_config,
        "common_files": files,
        "secret_env": secret_env,
    }


def _max_replicas() -> int:
    return _int_cfg("credential_gateway_max_replicas", 2)


def _min_replicas() -> int:
    """The autoscaling floor: at least 1 (the gateway must not scale to zero) and never
    above the ceiling, so a swapped pair cannot render an invalid range."""
    return min(_int_cfg("credential_gateway_min_replicas", 1), _max_replicas())


def _csv(raw: str) -> list:
    return [p.strip() for p in (raw or "").split(",") if p.strip()]


def tf_variables(row: CredentialGateway) -> dict:
    """The FULL terraform variable set, secrets included, rebuilt from current state."""
    rendered = render_files(row)
    if (row.cloud or "azure") == "gcp":
        return _gcp_variables(row, rendered)
    if row.cloud == "aws":
        return _aws_variables(row, rendered)
    resource_group = (_cfg("credential_gateway_resource_group")
                      or _cfg("azure_resource_group"))
    location = _cfg("credential_gateway_location") or _cfg("azure_location")
    variables = {
        "resource_group_name": resource_group,
        "location": row.region or location,
        "name": row.name,
        "image": image_ref(),
        "ccp_config": rendered["ccp_config"],
        "proxy_config": rendered["proxy_config"],
        "mcp_enabled": bool(rendered["mcp_config"]),
        "mcp_config": rendered["mcp_config"],
        "common_files": rendered["common_files"],
        "secret_env": rendered["secret_env"],
        "min_replicas": _min_replicas(),
        "max_replicas": _max_replicas(),
        "ccp_allowed_cidrs": _csv(_cfg("credential_gateway_allowed_cidrs")),
        "proxy_external": config_service.get_bool(
            "credential_gateway_proxy_external", settings.credential_gateway_proxy_external),
    }
    user = _cfg("credential_gateway_registry_user")
    if user:
        variables["registry_username"] = user
        variables["registry_password"] = (
            config_service.get_fresh("credential_gateway_registry_token") or "")
    return variables


def _aws_variables(row: CredentialGateway, rendered: dict) -> dict:
    """ECS Fargate's variable set: both services, behind an ALB (CCP) and an NLB (proxy)."""
    variables = {
        "region": row.region or _aws_region(),
        "name": row.name,
        "image": image_ref(),
        "ccp_config": rendered["ccp_config"],
        "proxy_config": rendered["proxy_config"],
        "mcp_enabled": bool(rendered["mcp_config"]),
        "mcp_config": rendered["mcp_config"],
        "common_files": rendered["common_files"],
        "secret_env": rendered["secret_env"],
        "min_replicas": _min_replicas(),
        "max_replicas": _max_replicas(),
        "cpu_target": min(max(_int_cfg("credential_gateway_scale_cpu_target", 60), 10), 90),
        "certificate_arn": _cfg("credential_gateway_aws_certificate_arn"),
        "ccp_allowed_cidrs": _csv(_cfg("credential_gateway_allowed_cidrs")),
        "proxy_external": config_service.get_bool(
            "credential_gateway_proxy_external", settings.credential_gateway_proxy_external),
        "vpc_id": _cfg("credential_gateway_aws_vpc_id"),
        "subnet_ids": _csv(_cfg("credential_gateway_aws_subnet_ids")),
    }
    user = _cfg("credential_gateway_registry_user")
    if user:
        variables["registry_username"] = user
        variables["registry_password"] = (
            config_service.get_fresh("credential_gateway_registry_token") or "")
    return variables


def _gcp_variables(row: CredentialGateway, rendered: dict) -> dict:
    """Cloud Run's variable set: the CCP app only, no proxy config."""
    variables = {
        "project": _gcp_project(),
        "region": row.region or _gcp_region(),
        "name": row.name,
        "image": image_ref(),
        "ccp_config": rendered["ccp_config"],
        "mcp_enabled": bool(rendered["mcp_config"]),
        "mcp_config": rendered["mcp_config"],
        "common_files": rendered["common_files"],
        "secret_env": rendered["secret_env"],
        "min_instances": _min_replicas(),
        "max_instances": _max_replicas(),
        "concurrency": _int_cfg("credential_gateway_scale_concurrency", 80),
    }
    user = _cfg("credential_gateway_registry_user")
    if user:
        variables["registry_username"] = user
        variables["registry_password"] = (
            config_service.get_fresh("credential_gateway_registry_token") or "")
    return variables


# ── Eligibility + lifecycle ──────────────────────────────────────────────────

def deploy_ineligible_reason(db: Session) -> Optional[str]:
    """Why a deploy cannot start, or ``None``. One source of truth for the button, the API
    pre-flight and :func:`start_deploy`, so the button never offers what the endpoint
    refuses."""
    if not terraform_available():
        return "terraform is not available in this image, so nothing can be deployed"
    if deploy_cloud() == "gcp":
        if not _gcp_project():
            return "no GCP project configured — set it in Settings → GCP or on the Credential Gateway panel"
        if not _gcp_region():
            return "no GCP region configured for the Credential Gateway"
        if _csv(_cfg("credential_gateway_allowed_cidrs")):
            return ("Cloud Run has no per-service source-IP allow-list, so "
                    "credential_gateway_allowed_cidrs cannot be honoured there — clear it, or "
                    "deploy on Azure Container Apps")
    elif deploy_cloud() == "aws":
        if not _aws_region():
            return "no AWS region configured — set it in Settings → AWS or on the Credential Gateway panel"
        if not _cfg("credential_gateway_aws_certificate_arn"):
            return ("an ACM certificate ARN is required for the CCP load balancer: caller "
                    "tokens must not cross the network in clear")
        if bool(_csv(_cfg("credential_gateway_aws_subnet_ids"))) != bool(
                _cfg("credential_gateway_aws_vpc_id")):
            return "set the VPC and its subnets together, or leave both blank for the default VPC"
    else:
        if not _cfg("azure_subscription_id"):
            return "no Azure subscription configured — set it in Settings → Azure"
        if not (_cfg("credential_gateway_resource_group") or _cfg("azure_resource_group")):
            return "no resource group configured for the Credential Gateway"
        if not (_cfg("credential_gateway_location") or _cfg("azure_location")):
            return "no Azure region configured for the Credential Gateway"
    existing = current(db)
    if existing is not None and existing.status != "failed":
        return (f"a Credential Gateway already exists ({existing.name}, "
                f"{existing.status}) — the gateway is single-tenant, so there is one")
    return (image_problem()
            or schema_problem(_cfg("credential_gateway_image_version"))
            or provider_problem()
            or mcp_problem())


def start_deploy(db: Session, *, created_by: str = "") -> dict:
    reason = deploy_ineligible_reason(db)
    if reason:
        raise CredentialGatewayError(reason)
    row = current(db)            # a failed one is retried in place, state and all
    if row is None:
        cloud = deploy_cloud()
        region = {"gcp": _gcp_region, "aws": _aws_region}.get(
            cloud, lambda: _cfg("credential_gateway_location") or _cfg("azure_location"))()
        row = CredentialGateway(
            name=DEFAULT_NAME, cloud=cloud, region=region,
            status="deploying", spec=json.dumps({"callers": [], "connectors": []}),
            created_by=created_by)
        db.add(row)
        db.flush()
    row.status = "deploying"
    row.error = None
    row.image_version = _cfg("credential_gateway_image_version").lstrip("v")
    row.schema_version = schema_for_version(row.image_version)
    job = job_service.create_job(
        db, job_type="credential_gateway_deploy", created_by=created_by,
        metadata={"gw_id": row.id, "mode": "deploy", "name": row.name})
    if not row.deploy_job_id:
        # Terraform state lives under this job's key; every later apply reuses it.
        row.deploy_job_id = job.id
    db.commit()
    return {"ok": True, "gw_id": row.id, "job_id": job.id}


def ensure_mutable(row: CredentialGateway) -> None:
    """Refuse a change the apply that follows it would refuse -- checked BEFORE the spec
    or a secret is touched, so a refused change leaves nothing half-written."""
    if row.status not in ("available", "failed"):
        raise CredentialGatewayError(
            f"the gateway is {row.status}; wait for it to finish before changing it")


def start_apply(db: Session, row: CredentialGateway, *, created_by: str = "") -> dict:
    """Queue a re-apply of freshly rendered config (a caller or connector changed)."""
    ensure_mutable(row)
    row.status = "updating"
    job = job_service.create_job(
        db, job_type="credential_gateway_deploy", created_by=created_by,
        metadata={"gw_id": row.id, "mode": "apply", "name": row.name})
    db.commit()
    return {"ok": True, "gw_id": row.id, "job_id": job.id}


def _job_stream(job_id: str, start_msg: str):
    from .cloud_function_service import _job_stream as stream
    return stream(job_id, 5, start_msg)


async def run_deploy(db: Session, *, gw_id: str, job_id: str, mode: str = "deploy") -> None:
    row = db.get(CredentialGateway, gw_id)
    if row is None:
        logger.warning("credential gateway apply: row %s vanished", gw_id)
        return
    job_service.set_running(db, job_id)
    try:
        variables = tf_variables(row)
        outputs = await terraform.apply(
            _deploy_dir(row.deploy_job_id or job_id), variables,
            template_dir=template_dir(row.cloud),
            env=terraform_provider_env.provider_env(row.cloud or "azure"),
            on_line=_job_stream(job_id, "Deploying the Credential Gateway…"))
        row.resource_id = str(outputs.get("resource_id") or "")
        row.ccp_url = str(outputs.get("ccp_url") or "")
        row.proxy_host = str(outputs.get("proxy_host") or "")
        row.proxy_port = str(outputs.get("proxy_port") or ("3128" if has_proxy(row) else ""))
        spec = load_spec(row)
        spec["mcp_url"] = str(outputs.get("mcp_url") or "")     # "" once the last MCP connector goes
        row.spec = json.dumps(spec, sort_keys=True)
        row.image_version = _cfg("credential_gateway_image_version").lstrip("v")
        row.schema_version = schema_for_version(row.image_version)
        row.status = "available"
        row.error = None
        row.updated_at = utcnow()
        db.commit()
        job_service.set_completed(db, job_id, result={
            "gw_id": row.id, "ccp_url": row.ccp_url, "proxy_host": row.proxy_host,
            "mode": mode})
    except Exception as exc:
        # A failed UPDATE leaves the previous revision serving; only a failed first
        # deploy is "failed" in the sense that there is nothing running.
        row.status = "available" if (mode == "apply" and row.ccp_url) else "failed"
        row.error = str(exc)[:2000]
        row.updated_at = utcnow()
        db.commit()
        logger.error("credential gateway %s failed for %s: %s", mode, gw_id, exc)
        job_service.set_failed(db, job_id, str(exc))


def start_teardown(db: Session, row: CredentialGateway, *, created_by: str = "") -> dict:
    if row.status in ("deploying", "updating", "deleting"):
        raise CredentialGatewayError(f"the gateway is {row.status}; wait for it to finish")
    row.status = "deleting"
    job = job_service.create_job(
        db, job_type="credential_gateway_teardown", created_by=created_by,
        metadata={"gw_id": row.id, "name": row.name})
    db.commit()
    return {"ok": True, "gw_id": row.id, "job_id": job.id}


async def run_teardown(db: Session, *, gw_id: str, job_id: str) -> None:
    row = db.get(CredentialGateway, gw_id)
    if row is None:
        logger.warning("credential gateway teardown: row %s vanished", gw_id)
        return
    job_service.set_running(db, job_id)
    try:
        if row.deploy_job_id:
            variables = tf_variables(row)
            await terraform.destroy(
                _deploy_dir(row.deploy_job_id), variables=variables,
                template_dir=template_dir(row.cloud),
                env=terraform_provider_env.provider_env(row.cloud or "azure"),
                on_line=_job_stream(job_id, "Destroying the Credential Gateway…"))
        spec = load_spec(row)
        for c in spec["callers"]:
            try:
                config_service.delete(caller_secret_key(row.id, c["name"]))
            except Exception as exc:
                logger.warning("credential gateway: could not delete caller secret %s: %s",
                               c["name"], exc)
        row.status = "deleted"
        row.updated_at = utcnow()
        db.commit()
        job_service.set_completed(db, job_id, result={"gw_id": row.id})
    except Exception as exc:
        row.status = "failed"
        row.error = str(exc)[:2000]
        row.updated_at = utcnow()
        db.commit()
        logger.error("credential gateway teardown failed for %s: %s", gw_id, exc)
        job_service.set_failed(db, job_id, str(exc))


# ── Callers and connectors ───────────────────────────────────────────────────

def _check_name(name: str, what: str) -> str:
    clean = (name or "").strip().lower()
    if not _NAME_RE.match(clean):
        raise CredentialGatewayError(
            f"{what} name {name!r} must be 3-32 lowercase letters, digits or '-', "
            "starting with a letter")
    return clean


def _normalise_cidrs(cidrs) -> list:
    import ipaddress
    out = []
    for raw in cidrs or []:
        try:
            out.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
        except ValueError:
            raise CredentialGatewayError(f"{raw!r} is not a CIDR block")
    return out


def add_caller(db: Session, row: CredentialGateway, *, name: str, cidrs=None) -> dict:
    """Register a caller and mint its shared token. The token is returned ONCE here and
    is only ever readable by the gateway afterwards (it is stored encrypted)."""
    clean = _check_name(name, "caller")
    spec = load_spec(row)
    if any(c["name"] == clean for c in spec["callers"]):
        raise CredentialGatewayError(f"caller {clean!r} already exists")
    token = secrets.token_urlsafe(32)          # 43 chars, well over the gateway's 20 floor
    config_service.set(caller_secret_key(row.id, clean), token)
    spec["callers"].append({"name": clean, "cidrs": _normalise_cidrs(cidrs)})
    _save_spec(db, row, spec)
    return {"name": clean, "token": token}


def remove_caller(db: Session, row: CredentialGateway, name: str) -> None:
    spec = load_spec(row)
    if not any(c["name"] == name for c in spec["callers"]):
        raise CredentialGatewayError(f"no caller named {name!r}")
    using = [c["name"] for c in spec["connectors"] + spec["accounts"]
             if name in c.get("callers", [])]
    if using:
        raise CredentialGatewayError(
            f"caller {name!r} is still used by connector(s) {', '.join(using)}")
    spec["callers"] = [c for c in spec["callers"] if c["name"] != name]
    _save_spec(db, row, spec)
    try:
        config_service.delete(caller_secret_key(row.id, name))   # no-op for JWT / AppID
    except Exception as exc:
        logger.warning("credential gateway: could not delete caller secret %s: %s", name, exc)


def remove_connector(db: Session, row: CredentialGateway, name: str) -> None:
    spec = load_spec(row)
    if not any(c["name"] == name for c in spec["connectors"]):
        raise CredentialGatewayError(f"no connector named {name!r}")
    spec["connectors"] = [c for c in spec["connectors"] if c["name"] != name]
    _save_spec(db, row, spec)


def secret_ref(secret_path: str = "", system: str = "", account: str = "",
               what: str = "the credential") -> dict:
    """The provider reference that locates a stored secret, shaped for the gateway's
    configured provider."""
    if provider_type() == "workloadcreds":
        path = (secret_path or "").strip().strip("/")
        if not path:
            raise CredentialGatewayError(
                f"the secret path in Workload Credentials holding {what} is required "
                "(for example prod/terraform/api-token)")
        return {"path": path}
    if not (system or "").strip() or not (account or "").strip():
        raise CredentialGatewayError(
            f"the Password Safe system and account holding {what} are required")
    return {"system": system.strip(), "account": account.strip()}


def terraform_cloud_ref(secret_path: str = "", system: str = "", account: str = "") -> dict:
    """The provider reference that locates the Terraform API token."""
    return secret_ref(secret_path, system, account, "the Terraform API token")


def connect_terraform_cloud(db: Session, row: CredentialGateway, *, host: str = "",
                            secret_path: str = "", system: str = "", account: str = "",
                            caller_name: str = "terraform", cidrs=None,
                            refresh_on_401: bool = False) -> dict:
    """The one-click Terraform Cloud connector.

    Adds (1) a caller for the automation that will call the Terraform API and (2) a
    proxy connector that injects the stored API token as a bearer credential for the
    host. The caller never sees the token.

    **What this is, and is not.** It is API-token injection: a script or pipeline calling
    the HCP Terraform / Terraform Enterprise API through the gateway's proxy gets the
    token added on the way out. It is NOT a Terraform provider and NOT dynamic
    credentials -- those need a different mechanism and are not claimed here.
    """
    return _connect_proxy(
        db, row, preset="terraform-cloud", prefix="tfc", host=host or TERRAFORM_CLOUD_HOST,
        ref=terraform_cloud_ref(secret_path, system, account),
        inject={"type": "bearer"}, caller_name=caller_name, cidrs=cidrs,
        refresh_on_401=refresh_on_401)


def _connect_proxy(db, row, *, preset, prefix, host, ref, inject, caller_name, cidrs,
                   refresh_on_401=False) -> dict:
    """A caller plus one injecting proxy connector. Shared by the proxy-pattern presets."""
    _require_proxy(row, f"The {preset} integration")
    if refresh_on_401:
        problem = mcp_schema_problem("Refreshing a rotated token on a 401")
        if problem:
            raise CredentialGatewayError(problem)
    target = (host or "").strip().lower()
    if not _HOST_RE.match(target):
        raise CredentialGatewayError(f"{host!r} is not a valid host name")
    clean_caller = _check_name(caller_name, "caller")
    spec = load_spec(row)
    name = prefix + "-" + re.sub(r"[^a-z0-9]+", "-", target).strip("-")[:26]
    if any(c["name"] == name for c in spec["connectors"]):
        raise CredentialGatewayError(
            f"a {preset} connector for {target} already exists ({name}); remove it first")
    minted = None
    if not any(c["name"] == clean_caller for c in spec["callers"]):
        minted = add_caller(db, row, name=clean_caller, cidrs=cidrs)
        spec = load_spec(row)
    entry = {"name": name, "host": target, "preset": preset,
             "ref": ref, "inject": inject, "callers": [clean_caller]}
    if refresh_on_401:
        entry["refresh_on_401"] = True
    spec["connectors"].append(entry)
    _save_spec(db, row, spec)
    return {"connector": name, "host": target, "caller": clean_caller,
            "token": minted["token"] if minted else None}


def terraform_cloud_usage(row: CredentialGateway, *, host: str = "", caller: str = "terraform",
                          token: str = "<caller-token>") -> dict:
    """Copy-paste usage for a connected Terraform host, pointed at THIS instance.

    The proxy URL carries the caller's token as proxy credentials (any username, token as
    password); the gateway strips it before the request leaves. HTTP, not HTTPS, to the
    proxy hop is deliberate: the gateway forwards to the destination over HTTPS itself,
    which is what lets it add the header.
    """
    target = host or TERRAFORM_CLOUD_HOST
    proxy = f"http://{caller}:{token}@{row.proxy_host or '<proxy-host>'}:{row.proxy_port or '3128'}"
    return {
        "proxy_url": proxy,
        "curl": f"curl -x {proxy} http://{target}/api/v2/account/details",
        "env": [f"HTTP_PROXY={proxy}", "NO_PROXY=localhost,127.0.0.1"],
        "note": ("API-token injection only: this is not a Terraform provider and does not "
                 "issue dynamic credentials. The proxy is reachable from inside the "
                 "Container Apps environment unless credential_gateway_proxy_external is "
                 "set, and it must never be exposed to the internet."),
        "status": "from-docs",
    }


# ── Curated integrations ─────────────────────────────────────────────────────
# A short, hand-picked list for building and configuring cloud infrastructure. The
# gateway's own catalog is larger on purpose and is NOT mirrored here.
#
# Two patterns. "proxy": a shared-token caller plus an injecting connector (the
# pipeline calls an API through the proxy and the token is added on the way out).
# "ccp": a caller that needs no stored secret (a verified JWT, or an AppID behind an
# ingress allow-list) plus a CCP account mapping the credential the caller may fetch.

INTEGRATIONS = {
    "terraform-cloud": {
        "title": "Terraform Cloud", "pattern": "proxy", "status": "from-docs", "clouds": ["azure"],
        "summary": "Inject a Terraform API token for automation that drives runs and workspaces."},
    "github": {
        "title": "GitHub API", "pattern": "proxy", "status": "from-docs", "clouds": ["azure"],
        "summary": "Let automation open PRs and read repositories without a PAT in the pipeline."},
    "github-actions": {
        "title": "GitHub Actions (OIDC)", "pattern": "ccp", "status": "from-docs",
        "summary": "A workflow job proves who it is with GitHub's OIDC token and fetches a credential. No stored secret."},
    "kubernetes": {
        "title": "Kubernetes pod", "pattern": "ccp", "status": "from-docs",
        "summary": "A pod proves who it is with a projected service-account token and fetches a credential."},
    "spiffe": {
        "title": "SPIFFE / SPIRE workload", "pattern": "ccp", "status": "from-docs",
        "summary": "A workload proves who it is with a SPIRE JWT-SVID and fetches a credential. No stored secret."},
    "mcp-gateway": {
        "title": "MCP Gateway", "pattern": "reverse", "status": "from-docs",
        "summary": "An MCP client given a URL and a header reaches an MCP server that takes only a bearer token, without holding that token."},
    "ansible": {
        "title": "Ansible", "pattern": "ccp", "status": "from-docs", "clouds": ["azure"],
        "summary": "Playbooks fetch a credential through cyberark.pas.cyberark_credential."},
}

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")
_K8S_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
_APPID_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
_ACCT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
OIDC_AUDIENCE = "ccgateway"


def spiffe_caller_block(issuer: str, trust_domain: str, audience: str = "", spiffe_id="",
                        spiffe_prefix="", jwks_url: str = "") -> dict:
    """The ``jwt:`` block for a workload that signs in with a SPIRE JWT-SVID.

    A JWT-SVID is an identity token whose ``sub`` is the workload's SPIFFE ID, so this is the
    OIDC caller with SPIFFE-shaped rules. The issuer is the SPIRE OIDC discovery provider's
    URL as it appears in the token's ``iss``; the gateway fetches the signing keys from there,
    or from ``jwks_url`` when the provider is not reachable under that name.

    Every rule must sit inside ONE trust domain. A prefix must end in ``/`` so
    ``spiffe://td/agents/`` cannot match ``spiffe://td/agents-admin/...``, and a prefix that is
    only the trust-domain root is refused: that would let every workload in the domain in.
    """
    ids, prefixes = _spiffe_rules(trust_domain, spiffe_id, spiffe_prefix)
    block = oidc_caller_block(issuer, audience, subject=ids, subject_prefix=prefixes)
    keys = (jwks_url or "").strip()
    if keys:
        parsed = urlparse(keys)
        if parsed.scheme != "https" or not parsed.netloc or parsed.fragment or re.search(r"\s", keys):
            raise CredentialGatewayError("the key set URL must be an https:// address")
        block["jwks_url"] = keys
    return block


# ── SPIFFE, native (gateway 26.5) ────────────────────────────────────────────
# A caller named by SPIFFE ID. The gateway follows the trust domain's bundle (so SPIRE's key
# rotation needs no change here) and verifies a JWT-SVID against it. That is the only route
# that works for a DEFAULT SPIRE JWT-SVID: it carries no ``iss`` claim, which the ``jwt:``
# rule needs, so the issuer route above cannot verify one.
SPIFFE_MIN_SCHEMA = (26, 5)


def spiffe_settings() -> dict:
    return {"trust_domain": (_cfg("credential_gateway_spiffe_trust_domain") or "").strip().lower(),
            "endpoint": (_cfg("credential_gateway_spiffe_bundle_endpoint") or "").strip(),
            "bootstrap": (_cfg("credential_gateway_spiffe_bootstrap_bundle") or "").strip(),
            "endpoint_id": (_cfg("credential_gateway_spiffe_endpoint_id") or "").strip(),
            "audience": (_cfg("credential_gateway_spiffe_audience") or OIDC_AUDIENCE).strip()}


def spiffe_native_configured() -> bool:
    """True once a trust domain and bundle endpoint are set in Settings. From then on a
    SPIFFE caller is matched natively, or refused: it never quietly falls back to the
    issuer route, which cannot verify a default SPIRE token."""
    s = spiffe_settings()
    return bool(s["trust_domain"] and s["endpoint"])


def spiffe_native_problem() -> Optional[str]:
    """Why callers cannot be matched by SPIFFE ID right now, or ``None``."""
    s = spiffe_settings()
    if not (s["trust_domain"] and s["endpoint"]):
        return ("set the SPIFFE trust domain and bundle endpoint in Settings first "
                "(Credential Gateway)")
    problem = mcp_schema_problem("Matching a caller by SPIFFE ID", SPIFFE_MIN_SCHEMA)
    if problem:
        return problem
    if not _TRUST_DOMAIN_RE.match(s["trust_domain"]):
        return (f"credential_gateway_spiffe_trust_domain {s['trust_domain']!r} must be a "
                "DNS-style name such as example.org")
    endpoint = urlparse(s["endpoint"])
    if (endpoint.scheme != "https" or not endpoint.netloc or endpoint.fragment
            or re.search(r"\s", s["endpoint"])):
        return "credential_gateway_spiffe_bundle_endpoint must be an https:// URL"
    if not _AUDIENCE_RE.match(s["audience"]):
        return "credential_gateway_spiffe_audience must be 1-200 letters, digits or . _ : / @ -"
    if s["bootstrap"]:
        try:
            doc = json.loads(s["bootstrap"])
        except ValueError:
            return "credential_gateway_spiffe_bootstrap_bundle must be the bundle JSON"
        if not isinstance(doc, dict) or not doc.get("keys"):
            return "credential_gateway_spiffe_bootstrap_bundle must be a bundle with keys"
    if s["endpoint_id"]:
        if not s["bootstrap"]:
            return "credential_gateway_spiffe_endpoint_id needs a bootstrap bundle"
        if not s["endpoint_id"].startswith("spiffe://"):
            return "credential_gateway_spiffe_endpoint_id must be a spiffe:// ID"
    return None


def render_spiffe_section() -> tuple:
    """The gateway's top-level ``spiffe:`` block, plus the files it points at."""
    s = spiffe_settings()
    domain: dict = {"name": s["trust_domain"], "bundle_endpoint": s["endpoint"]}
    files: dict = {}
    if s["bootstrap"]:
        # The https_spiffe profile (SPIRE's default): a bundle that authenticates the endpoint.
        # It is public trust material, not a secret.
        domain["bootstrap_bundle"] = f"{MOUNT}/spiffe-bootstrap.json"
        files["spiffe-bootstrap.json"] = s["bootstrap"] + "\n"
        if s["endpoint_id"]:
            domain["endpoint_id"] = s["endpoint_id"]
    return {"jwt_audience": s["audience"], "trust_domains": [domain]}, files


def _spiffe_rules(trust_domain: str, spiffe_id="", spiffe_prefix="") -> tuple:
    """Validated ``(ids, prefixes)`` inside ONE trust domain, refused unless they name who.

    A prefix must end in ``/`` so ``spiffe://td/agents/`` cannot match
    ``spiffe://td/agents-admin/...``, and a prefix that is only the trust-domain root is
    refused: that would let every workload in the domain in.
    """
    td = (trust_domain or "").strip().lower()
    if not _TRUST_DOMAIN_RE.match(td):
        raise CredentialGatewayError(
            f"trust domain {trust_domain!r} must be a DNS-style name such as example.org")
    root = f"spiffe://{td}/"
    ids = _split_rules(spiffe_id, "SPIFFE ID")
    prefixes = _split_rules(spiffe_prefix, "SPIFFE ID prefix")
    for sid in ids:
        if not sid.startswith(root) or len(sid) == len(root) or sid.endswith("/"):
            raise CredentialGatewayError(
                f"SPIFFE ID {sid!r} must look like {root}workload and sit in the trust domain")
    for pre in prefixes:
        if not pre.startswith(root) or not pre.endswith("/") or pre == root:
            raise CredentialGatewayError(
                f"SPIFFE ID prefix {pre!r} must start with {root}, name a path below the root "
                f"and end in / (for example {root}agents/)")
    if not ids and not prefixes:
        raise CredentialGatewayError(
            "name who may sign in: give a SPIFFE ID or a prefix such as "
            f"{root}agents/. Without one, every workload in the trust domain would match")
    return ids, prefixes


def spiffe_native_block(trust_domain: str = "", spiffe_id="", spiffe_prefix="") -> dict:
    """The ``spiffe:`` rule for a caller. The trust domain is the one set in Settings."""
    problem = spiffe_native_problem()
    if problem:
        raise CredentialGatewayError(problem)
    configured = spiffe_settings()["trust_domain"]
    given = (trust_domain or "").strip().lower()
    if given and given != configured:
        raise CredentialGatewayError(
            f"the gateway trusts {configured} (Settings), not {given}; leave the trust domain "
            "blank or change the setting")
    ids, prefixes = _spiffe_rules(configured, spiffe_id, spiffe_prefix)
    block: dict = {}
    if ids:
        block["id"] = ids
    if prefixes:
        block["id_prefix"] = prefixes
    return block


def connect_github(db: Session, row: CredentialGateway, *, secret_path: str = "",
                   system: str = "", account: str = "", caller_name: str = "github",
                   cidrs=None, refresh_on_401: bool = False) -> dict:
    """GitHub API token injection for api.github.com (bearer). Same shape and same
    limits as the Terraform connector: it injects a stored token; nothing more."""
    return _connect_proxy(
        db, row, preset="github", prefix="gh", host="api.github.com",
        ref=secret_ref(secret_path, system, account, "the GitHub token"),
        inject={"type": "bearer"}, caller_name=caller_name, cidrs=cidrs,
        refresh_on_401=refresh_on_401)


_REVERSE_PATH_RE = re.compile(r"^(/[A-Za-z0-9._~-]+)+$")
_AUDIENCE_RE = re.compile(r"^[A-Za-z0-9_.:/@-]{1,200}$")
_CLAIM_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
MCP_AUTH_MODES = ("oidc", "spiffe", "token")
_TRUST_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?$")


def _split_rules(value, label: str) -> list:
    """A comma/space separated string (or a list) of exact subject rules, never a wildcard."""
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value]
    else:
        items = [p for p in re.split(r"[,\s]+", (value or "").strip()) if p]
    for item in items:
        if not item or "*" in item or len(item) > 256:
            raise CredentialGatewayError(
                f"{label} {item!r} must be an exact value of at most 256 characters, with no *")
    return items


MAX_GROUPS = 64          # the gateway allows at most 64 alternatives for one claim


def _split_groups(value) -> list:
    """Group names or object ids, comma separated (a name may hold spaces), never a wildcard."""
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value]
    else:
        items = [p.strip() for p in re.split(r"[,\n]", value or "")]
    items = [i for i in items if i]
    if len(items) > MAX_GROUPS:
        raise CredentialGatewayError(f"give at most {MAX_GROUPS} groups")
    for item in items:
        if "*" in item or len(item) > 256:
            raise CredentialGatewayError(
                f"group {item!r} must be an exact name or id of at most 256 characters, with no *")
    return items


def oidc_caller_block(issuer: str, audience: str = "", subject="", subject_prefix="",
                      claim: str = "", groups="") -> dict:
    """The ``jwt:`` block for an identity-token caller, refused unless it pins WHO.

    The gateway refuses a ``jwt`` block with no subject, prefix or claim rule, because every
    token the issuer signed would then match. The check is repeated here so the mistake shows
    as a 400 on the form rather than as a gateway that will not start. The issuer is kept
    EXACTLY as typed: it is compared to the token's ``iss`` as a string, so a trailing slash
    matters (Auth0 has one, Entra has none).
    """
    iss = (issuer or "").strip()
    parsed = urlparse(iss)
    if (parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment
            or re.search(r"\s", iss)):
        raise CredentialGatewayError(
            "the issuer must be an https:// URL exactly as it appears in the token's iss claim")
    aud = (audience or OIDC_AUDIENCE).strip()
    if not _AUDIENCE_RE.match(aud):
        raise CredentialGatewayError(
            f"audience {audience!r} must be 1-200 letters, digits or . _ : / @ -")
    block: dict = {"issuer": iss, "audience": aud}
    subjects = _split_rules(subject, "subject")
    prefixes = _split_rules(subject_prefix, "subject prefix")
    if subjects:
        block["subject"] = subjects
    if prefixes:
        block["subject_prefix"] = prefixes
    if (claim or "").strip():
        name, sep, value = claim.strip().partition("=")
        name, value = name.strip(), value.strip()
        if not sep or not _CLAIM_NAME_RE.match(name) or not value or "*" in value or len(value) > 256:
            raise CredentialGatewayError(
                "a claim rule is written name=value, with an exact value and no * "
                "(for example oid=0f3c...)")
        block["claims"] = {name: value}
    members = _split_groups(groups)
    if members:
        if "groups" in block.get("claims", {}):
            raise CredentialGatewayError(
                "the claim rule is already on groups: use the groups field for it")
        block.setdefault("claims", {})["groups"] = members
    if not any(k in block for k in ("subject", "subject_prefix", "claims")):
        raise CredentialGatewayError(
            "name who may call: give a subject, a subject prefix, a claim rule or groups. An issuer "
            "with no rule would let every identity it signs use this server's credential")
    return block
_UPSTREAM_PATH_RE = re.compile(r"^(/[A-Za-z0-9._~%!$&'()*+,;=:@-]+)*$")


def _has_dot_segment(path: str) -> bool:
    return any(seg in (".", "..") for seg in path.split("/"))


def connect_mcp_gateway(db: Session, row: CredentialGateway, *, host: str, path: str,
                        upstream_path: str = "", secret_path: str = "", system: str = "",
                        account: str = "", caller_name: str = "mcp-agent",
                        refresh_on_401: bool = False, cidrs=None, auth: str = "oidc",
                        issuer: str = "", audience: str = "", subject="",
                        subject_prefix="", claim: str = "", groups="", trust_domain: str = "",
                        spiffe_id="", spiffe_prefix="", jwks_url: str = "") -> dict:
    """Expose one MCP server on the gateway's reverse-proxy listener.

    The client calls ``<mcp_url><path>`` with ITS OWN gateway credential; the gateway checks
    it, replaces it with the upstream's bearer token from the vault, and streams the answer
    back. The upstream host always comes from this connector, never from the client.

    ``auth="oidc"`` (the default, and the recommended one) identifies the client by a
    short-lived identity token from an OpenID Connect issuer, pinned to a subject or claim:
    nothing long-lived is minted or shown. ``auth="token"`` mints a shared secret instead,
    for a client that cannot obtain an identity token. ``auth="spiffe"`` is the OIDC caller
    for a workload that holds a SPIRE JWT-SVID: its rules are SPIFFE IDs in one trust domain.

    The gateway carries the traffic and adds the credential. It does not read MCP messages
    or decide which tools an agent may use -- the dashboard makes no claim that it does.
    """
    problem = (mcp_schema_problem()
               or (refresh_on_401 and mcp_schema_problem("Refreshing a rotated token on a 401"))
               or mcp_problem())
    if problem:
        raise CredentialGatewayError(problem)
    target = (host or "").strip().lower()
    if not _HOST_RE.match(target):
        raise CredentialGatewayError(f"{host!r} is not a valid host name")
    public = (path or "").strip().rstrip("/")
    if not _REVERSE_PATH_RE.match(public) or _has_dot_segment(public):
        raise CredentialGatewayError(
            f"path {path!r} must start with / and use letters, digits and . _ ~ - only, with "
            "no . or .. segment (for example /pathfinder)")
    upstream = (upstream_path or "").strip().rstrip("/")
    if not _UPSTREAM_PATH_RE.match(upstream) or _has_dot_segment(upstream):
        raise CredentialGatewayError(
            f"upstream path {upstream_path!r} must start with / and be a plain path (for "
            "example /mcp), or be left blank")
    clean_caller = _check_name(caller_name, "caller")
    if auth not in MCP_AUTH_MODES:
        raise CredentialGatewayError(f"auth must be one of {', '.join(MCP_AUTH_MODES)}")
    if auth == "oidc" and _split_groups(groups):
        problem = mcp_schema_problem("Matching on groups", GROUPS_MIN_SCHEMA)
        if problem:
            raise CredentialGatewayError(problem)
    if auth == "oidc":
        jwt = oidc_caller_block(issuer, audience, subject, subject_prefix, claim, groups)
    elif auth == "spiffe" and not spiffe_native_configured():
        jwt = spiffe_caller_block(issuer, trust_domain, audience, spiffe_id, spiffe_prefix,
                                  jwks_url)
    else:
        jwt = None
    spiffe = (spiffe_native_block(trust_domain, spiffe_id, spiffe_prefix)
              if auth == "spiffe" and spiffe_native_configured() else None)
    spec = load_spec(row)
    if any((c.get("reverse") or {}).get("path") == public for c in spec["connectors"]):
        raise CredentialGatewayError(f"the path {public} is already exposed; remove it first")
    name = "mcp-" + re.sub(r"[^a-z0-9]+", "-", public.lower()).strip("-")[:26]
    if any(c["name"] == name for c in spec["connectors"]):
        raise CredentialGatewayError(f"a connector named {name} already exists; remove it first")
    ref = secret_ref(secret_path, system, account, "the MCP access token")
    existing = next((c for c in spec["callers"] if c["name"] == clean_caller), None)
    minted = None
    if existing is not None:
        # Reusing a caller must not silently change HOW it is identified: an OIDC request
        # that finds a shared-token caller (or a different subject rule) would otherwise
        # expose the server to the wrong identity.
        same = ((jwt is not None and existing.get("auth") == "jwt" and existing.get("jwt") == jwt)
                or (spiffe is not None and existing.get("auth") == "spiffe"
                    and existing.get("spiffe") == spiffe)
                or (auth == "token" and existing.get("auth", "token") == "token"))
        if not same:
            raise CredentialGatewayError(
                f"caller {clean_caller!r} already exists with different sign-in settings; "
                "use another caller name, or remove it first")
    elif jwt is not None:
        _add_secretless_caller(db, row, name=clean_caller, auth="jwt", extra={"jwt": jwt})
        spec = load_spec(row)
    elif spiffe is not None:
        _add_secretless_caller(db, row, name=clean_caller, auth="spiffe", extra={"spiffe": spiffe})
        spec = load_spec(row)
    else:
        minted = add_caller(db, row, name=clean_caller, cidrs=cidrs)
        spec = load_spec(row)
    entry = {"name": name, "host": target, "preset": "mcp-gateway", "ref": ref,
             "inject": {"type": "bearer"}, "callers": [clean_caller],
             "reverse": {"path": public, "upstream_path": upstream}}
    if refresh_on_401:
        entry["refresh_on_401"] = True
    spec["connectors"].append(entry)
    _save_spec(db, row, spec)
    return {"connector": name, "host": target, "caller": clean_caller, "path": public,
            "token": minted["token"] if minted else None, "auth": auth,
            "native": spiffe is not None,
            "issuer": jwt["issuer"] if jwt else "",
            "audience": (jwt["audience"] if jwt else
                         spiffe_settings()["audience"] if spiffe is not None else "")}


def _add_secretless_caller(db, row, *, name, auth, extra) -> str:
    clean = _check_name(name, "caller")
    spec = load_spec(row)
    if any(c["name"] == clean for c in spec["callers"]):
        raise CredentialGatewayError(f"caller {clean!r} already exists")
    spec["callers"].append({"name": clean, "auth": auth, "cidrs": [], **extra})
    _save_spec(db, row, spec)
    return clean


def _add_account(db, row, *, preset, caller, safe, obj, ref) -> dict:
    for label, value in (("safe", safe), ("object", obj)):
        if not _ACCT_RE.match((value or "").strip()):
            raise CredentialGatewayError(
                f"{label} {value!r} must be 1-64 letters, digits, '.', '_' or '-'")
    spec = load_spec(row)
    safe, obj = safe.strip(), obj.strip()
    if any(a["safe"] == safe and a["object"] == obj for a in spec["accounts"]):
        raise CredentialGatewayError(f"an account for Safe={safe} Object={obj} already exists")
    name = re.sub(r"[^a-z0-9]+", "-", f"{preset}-{safe}-{obj}".lower()).strip("-")[:48]
    spec["accounts"].append({"name": name, "safe": safe, "object": obj, "ref": ref,
                             "callers": [caller], "preset": preset})
    _save_spec(db, row, spec)
    return {"account": name, "safe": safe, "object": obj}


def connect_github_actions(db: Session, row: CredentialGateway, *, repo: str, branch: str = "main",
                           safe: str, obj: str, secret_path: str = "", system: str = "",
                           account: str = "", caller_name: str = "github-actions") -> dict:
    """A secretless caller for ONE repository and branch, plus the account it may fetch.

    The subject is always pinned to an exact repo and branch: an issuer with no subject
    rule would let every GitHub repository fetch the credential, so there is no way to
    leave it blank or use a wildcard here.
    """
    if not _REPO_RE.match((repo or "").strip()):
        raise CredentialGatewayError("repository must look like owner/name")
    if not _BRANCH_RE.match((branch or "").strip()) or "*" in branch:
        raise CredentialGatewayError("branch must be an exact branch name (no wildcards)")
    ref = secret_ref(secret_path, system, account, "the credential")
    subject = f"repo:{repo.strip()}:ref:refs/heads/{branch.strip()}"
    caller = _add_secretless_caller(
        db, row, name=caller_name, auth="jwt",
        extra={"jwt": {"issuer": GITHUB_OIDC_ISSUER, "audience": OIDC_AUDIENCE,
                       "subject": [subject]}})
    out = _add_account(db, row, preset="github-actions", caller=caller, safe=safe, obj=obj, ref=ref)
    return {**out, "caller": caller, "subject": subject}


def connect_kubernetes(db: Session, row: CredentialGateway, *, issuer: str, namespace: str,
                       service_account: str = "", safe: str, obj: str, secret_path: str = "",
                       system: str = "", account: str = "",
                       caller_name: str = "k8s-pods") -> dict:
    """A secretless caller for pods in one namespace (optionally one service account)."""
    iss = (issuer or "").strip().rstrip("/")
    if not iss.startswith("https://") or len(iss) < 12:
        raise CredentialGatewayError("the cluster issuer must be an https:// URL")
    ns = (namespace or "").strip()
    sa = (service_account or "").strip()
    if not _K8S_NAME_RE.match(ns) or (sa and not _K8S_NAME_RE.match(sa)):
        raise CredentialGatewayError("namespace and service account must be Kubernetes names")
    ref = secret_ref(secret_path, system, account, "the credential")
    jwt = {"issuer": iss, "audience": OIDC_AUDIENCE}
    if sa:
        jwt["subject"] = [f"system:serviceaccount:{ns}:{sa}"]
    else:
        jwt["subject_prefix"] = [f"system:serviceaccount:{ns}:"]
    caller = _add_secretless_caller(db, row, name=caller_name, auth="jwt", extra={"jwt": jwt})
    out = _add_account(db, row, preset="kubernetes", caller=caller, safe=safe, obj=obj, ref=ref)
    return {**out, "caller": caller, "subject": (jwt.get("subject") or jwt["subject_prefix"])[0]}


def connect_spiffe(db: Session, row: CredentialGateway, *, issuer: str = "", trust_domain: str = "",
                   audience: str = "", spiffe_id="", spiffe_prefix="", jwks_url: str = "",
                   safe: str, obj: str, secret_path: str = "", system: str = "",
                   account: str = "", caller_name: str = "spiffe-workloads") -> dict:
    """A secretless caller for SPIRE workloads, plus the CCP account they may fetch."""
    if spiffe_native_configured():
        rule = spiffe_native_block(trust_domain, spiffe_id, spiffe_prefix)
        ref = secret_ref(secret_path, system, account, "the credential")
        caller = _add_secretless_caller(db, row, name=caller_name, auth="spiffe",
                                        extra={"spiffe": rule})
        out = _add_account(db, row, preset="spiffe", caller=caller, safe=safe, obj=obj, ref=ref)
        return {**out, "caller": caller, "native": True, "issuer": "",
                "audience": spiffe_settings()["audience"],
                "subject": (rule.get("id") or rule["id_prefix"])[0]}
    jwt = spiffe_caller_block(issuer, trust_domain, audience, spiffe_id, spiffe_prefix, jwks_url)
    ref = secret_ref(secret_path, system, account, "the credential")
    caller = _add_secretless_caller(db, row, name=caller_name, auth="jwt", extra={"jwt": jwt})
    out = _add_account(db, row, preset="spiffe", caller=caller, safe=safe, obj=obj, ref=ref)
    return {**out, "caller": caller, "native": False, "issuer": jwt["issuer"],
            "audience": jwt["audience"],
            "subject": (jwt.get("subject") or jwt["subject_prefix"])[0]}


def connect_ansible(db: Session, row: CredentialGateway, *, app_id: str, safe: str, obj: str,
                    secret_path: str = "", system: str = "", account: str = "",
                    caller_name: str = "ansible") -> dict:
    """An AppID caller for the cyberark.pas module, plus the account it may fetch.

    The module cannot send a bearer token, and behind Container Apps ingress the gateway
    never sees the client's address, so an AppID is only a LABEL here. The network control
    is the ingress allow-list, so this refuses to run without one rather than leave the
    credential open to anything that can reach the endpoint.
    """
    if not has_proxy(row):
        raise CredentialGatewayError(
            "Ansible identifies itself by AppID only, and its only network control is a "
            "source-IP allow-list on the CCP ingress. Cloud Run has none, so it is refused "
            "there. Deploy on Azure Container Apps, or use a JWT integration")
    if not _csv(_cfg("credential_gateway_allowed_cidrs")):
        raise CredentialGatewayError(
            "Ansible identifies itself by AppID only, which is a label, not a secret. Set a "
            "CCP ingress allow-list (credential_gateway_allowed_cidrs) to the controller's "
            "address range first")
    if not _APPID_RE.match((app_id or "").strip()):
        raise CredentialGatewayError("AppID must be 2-64 letters, digits, '.', '_' or '-'")
    ref = secret_ref(secret_path, system, account, "the credential")
    caller = _add_secretless_caller(db, row, name=caller_name, auth="app",
                                    extra={"app_id": app_id.strip()})
    out = _add_account(db, row, preset="ansible", caller=caller, safe=safe, obj=obj, ref=ref)
    return {**out, "caller": caller, "app_id": app_id.strip()}


def remove_account(db: Session, row: CredentialGateway, name: str) -> None:
    spec = load_spec(row)
    if not any(a["name"] == name for a in spec["accounts"]):
        raise CredentialGatewayError(f"no account named {name!r}")
    spec["accounts"] = [a for a in spec["accounts"] if a["name"] != name]
    _save_spec(db, row, spec)


def integration_usage(row: CredentialGateway, integration: str, **p) -> dict:
    """Copy-paste usage for an integration, pointed at THIS instance. Never a token."""
    base = row.ccp_url or "https://<ccp-host>"
    if integration == "terraform-cloud":
        return terraform_cloud_usage(row, host=p.get("host", ""),
                                     caller=p.get("caller", "terraform"))
    if integration == "github":
        caller = p.get("caller", "github")
        proxy = (f"http://{caller}:<caller-token>@{row.proxy_host or '<proxy-host>'}:"
                 f"{row.proxy_port or '3128'}")
        return {"curl": f"curl -x {proxy} http://api.github.com/user", "status": "from-docs"}
    if integration == "mcp-gateway":
        base = load_spec(row).get("mcp_url") or "https://<mcp-host>"
        public = p.get("path") or "/pathfinder"
        url = f"{base}{public}"
        who = p.get("caller") or "mcp-agent"
        if p.get("auth") == "spiffe" and p.get("native"):
            aud = p.get("audience") or OIDC_AUDIENCE
            return {"url": url, "header": "Authorization: Bearer <jwt-svid>",
                    "claude": (f"claude mcp add --transport http {who} {url} "
                               '--header "Authorization: Bearer $GATEWAY_JWT_SVID"'),
                    "note": (f"The workload gets a JWT-SVID from its local SPIRE agent "
                             f"(spire-agent api fetch jwt -audience {aud}) and sends it as the "
                             "bearer token. The gateway verifies it against the trust bundle it "
                             "follows, so there is no issuer or key set to configure and SPIRE "
                             "key rotation needs no change. It checks the audience, the expiry "
                             "and your SPIFFE ID rule, then replaces the token with the MCP "
                             "server's own; it is never forwarded. A JWT-SVID is short-lived, so "
                             "the client must fetch a fresh one before it expires. It does not "
                             "read MCP messages or restrict tools. Not run against a real SPIRE "
                             "server."),
                    "status": "from-docs"}
        if p.get("auth") == "spiffe":
            aud = p.get("audience") or OIDC_AUDIENCE
            return {"url": url, "header": "Authorization: Bearer <jwt-svid>",
                    "claude": (f"claude mcp add --transport http {who} {url} "
                               '--header "Authorization: Bearer $GATEWAY_JWT_SVID"'),
                    "note": (f"The workload gets a JWT-SVID from its local SPIRE agent "
                             f"(spire-agent api fetch jwt -audience {aud}) and sends it as the "
                             "bearer token. Nothing long-lived is issued. The gateway checks the "
                             "signature, issuer, audience, expiry and the SPIFFE ID rule, then "
                             "replaces it with the MCP server's own token; it is never forwarded. "
                             "A JWT-SVID is short-lived, so the client must fetch a fresh one "
                             "before it expires. The gateway must reach the SPIRE OIDC discovery "
                             "provider, or the key set URL you gave. It does not read MCP "
                             "messages or restrict tools. Not run against a real SPIRE server."),
                    "status": "from-docs"}
        if p.get("auth", "oidc") == "oidc":
            aud = p.get("audience") or OIDC_AUDIENCE
            iss = p.get("issuer") or "<issuer>"
            return {"url": url, "header": "Authorization: Bearer <identity-token>",
                    "claude": (f"claude mcp add --transport http {who} {url} "
                               '--header "Authorization: Bearer $GATEWAY_IDENTITY_TOKEN"'),
                    "note": (f"Recommended. Nothing long-lived is issued: the client gets an "
                             f"identity token from {iss} whose audience is {aud} and sends it "
                             "as the bearer token. The gateway checks the signature, issuer, "
                             "audience, expiry and the subject rule, then replaces it with the "
                             "MCP server's own token. It is never forwarded. The token is "
                             "short-lived, so the client must fetch a fresh one before it "
                             "expires; a header typed once into the client goes stale. The "
                             "gateway must be able to reach the issuer's discovery document "
                             "(a private issuer is not supported from this page). It does not "
                             "read MCP messages or restrict tools. Behind Azure Container Apps "
                             "a request ends after about four minutes, so a long stream "
                             "reconnects."),
                    "status": "from-docs"}
        return {"url": url, "header": "Authorization: Bearer <caller-token>",
                "claude": (f"claude mcp add --transport http {who} {url} "
                           '--header "Authorization: Bearer <caller-token>"'),
                "note": ("A shared secret: whoever holds this token is this caller until it is "
                         "rotated, so prefer an OIDC identity where the client can get one. "
                         "The token is the one issued to THIS client by the gateway; it is "
                         "checked and replaced, never forwarded. The gateway does not read MCP "
                         "messages or restrict tools. Behind Azure Container Apps a request "
                         "ends after about four minutes, so a long stream reconnects."),
                "status": "from-docs"}
    safe, obj = p.get("safe", "Prod"), p.get("object", "deploy-key")
    query = f"AppID=ci&Safe={safe}&Object={obj}"
    if integration == "github-actions":
        return {"snippet": "\n".join([
            "permissions:", "  id-token: write", "  contents: read", "steps:", "  - run: |",
            '      TOKEN=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" '
            f'"$ACTIONS_ID_TOKEN_REQUEST_URL&audience={OIDC_AUDIENCE}" | jq -r .value)',
            '      SECRET=$(curl -s -H "Authorization: Bearer $TOKEN" '
            f'"{base}/AIMWebService/api/Accounts?{query}&Reason=$GITHUB_RUN_ID" | jq -r .Content)',
            '      echo "::add-mask::$SECRET"']),
            "note": "GitHub-hosted runners come from the public internet: the CCP app needs a "
                    "public ingress they are allowed through, or use a self-hosted runner.",
            "status": "from-docs"}
    if integration == "kubernetes":
        return {"snippet": "\n".join([
            "volumes:", "  - name: gw-token", "    projected:", "      sources:",
            f"        - serviceAccountToken: {{audience: {OIDC_AUDIENCE}, "
            "expirationSeconds: 600, path: token}",
            '# then: curl -H "Authorization: Bearer $(cat /var/run/secrets/gateway/token)" '
            f'"{base}/AIMWebService/api/Accounts?{query}"']),
            "note": "The gateway must reach the cluster's OIDC issuer; a private cluster needs "
                    "its key set supplied to the gateway.",
            "status": "from-docs"}
    if integration == "spiffe":
        aud = p.get("audience") or OIDC_AUDIENCE
        return {"snippet": "\n".join([
            "# a JWT-SVID for the gateway's audience, from the workload's local SPIRE agent",
            f"TOKEN=$(spire-agent api fetch jwt -audience {aud} -output json "
            "| jq -r '.[0].svids[0].svid')",
            'curl -H "Authorization: Bearer $TOKEN" '
            f'"{base}/AIMWebService/api/Accounts?{query}"']),
            "note": (("A JWT-SVID is short-lived: fetch one per call, or let the SPIRE agent "
                      "cache it. The gateway verifies it against the trust bundle it follows "
                      "(audience, expiry, signature, and your SPIFFE ID rule), so no issuer or "
                      "key set is needed and SPIRE key rotation needs no change here. Check the "
                      "output format of spire-agent on your version: this command has not been "
                      "run.") if p.get("native") else
                     "A JWT-SVID is short-lived: fetch one per call, or let the SPIRE agent "
                    "cache it. The gateway checks the signature, the issuer, the audience, the "
                    "expiry and the SPIFFE ID rule, and must reach the SPIRE OIDC discovery "
                    "provider (or the key set URL you gave). Check the output format of "
                    "spire-agent on your version: this command has not been run."),
            "status": "from-docs"}
    if integration == "ansible":
        return {"snippet": "\n".join([
            "- name: Get the credential from the gateway",
            "  cyberark.pas.cyberark_credential:",
            f'    api_base_url: "{base}"',
            f'    app_id: "{p.get("app_id", "ansible")}"',
            f'    query: "Safe={safe};Object={obj}"',
            "    validate_certs: true", "  register: cred", "  no_log: true"]),
            "note": "ansible-galaxy collection install cyberark.pas. The AppID is a label; the "
                    "CCP ingress allow-list is what restricts who can call.",
            "status": "from-docs"}
    raise CredentialGatewayError(f"unknown integration {integration!r}")
