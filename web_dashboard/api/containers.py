"""
Portainer CE container management endpoints.

  GET  /api/containers/endpoints         — list Portainer environments
  GET  /api/containers                   — list containers on an endpoint
  POST /api/containers/{cid}/start       — start a container (direct, no job)
  POST /api/containers/{cid}/stop        — stop a container (direct, no job)
  DELETE /api/containers/{cid}           — remove a container (direct, no job)
  POST /api/containers/deploy            — create + start container via job
  GET  /api/containers/stacks            — list stacks on an endpoint
  POST /api/containers/stacks            — deploy a compose stack via job
  POST /api/containers/deploy-compose    — deploy a stored compose file to
                                           ECS / ACI / GCE via job
  GET  /api/containers/gce-compose       — list GCE compose COS instances
  POST /api/containers/gce-compose/{name}/stop — delete a GCE compose instance
  POST /api/containers/portainer/import  — merge a migration bundle via job
  POST /api/containers/portainer/edge-endpoint — register an Edge agent env
  GET  /api/containers/portainer/adapter — the Entitle JIT adapter's state
  POST /api/containers/portainer/adapter-pair   — deploy + register it via job
  POST /api/containers/portainer/adapter-retire — remove it via job
  POST /api/containers/portainer/token          — mint an API token + stage it
  POST /api/containers/portainer/token/stage    — push the stored one to the adapter
  GET  /api/containers/portainer/node/firewall  — the node's merged allow-list
  POST /api/containers/portainer/node/firewall  — re-detect the dashboard's egress
                                           address and re-apply that allow-list
"""
import base64
import binascii
import json
import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..config import settings
from ..database import ContainerStateCache, User, get_db  # noqa: F401
from ..models.containers import (
    GrafanaEntitleRequest,
    SqlServerEntitleRequest,
    ACIContainerInstanceInfo,
    ACIContainerListResponse,
    CloudRunJobInfo,
    CloudRunJobListResponse,
    ContainerActionResponse,
    ContainerInfo,
    ContainerListResponse,
    DeployComposeRequest,
    DeployContainerRequest,
    DeployContainerResponse,
    DeployStackRequest,
    DeployStackResponse,
    ECSTaskInfo,
    ECSTaskListResponse,
    GCEJumpointInfo,
    GCEJumpointListResponse,
    PortainerAdapterPairRequest,
    PortainerAdapterResponse,
    PortainerDeployRequest,
    PortainerEdgeRequest,
    PortainerEdgeResponse,
    PortainerEndpoint,
    PortainerEndpointList,
    PortainerImportRequest,
    PortainerNodeInfo,
    PortainerNodeResponse,
    PortainerTokenRequest,
    PortainerTokenResponse,
    RancherDeployRequest,
    RancherImportRequest,
    RancherImportResponse,
    RancherNodeInfo,
    RancherNodeResponse,
    StackInfo,
    StackListResponse,
)
from ..services import (
    aws_service,
    azure_service,
    compose_service,
    config_service,
    container_inventory_service,
    job_service,
    portainer_edge_service,
    portainer_import_service,
    portainer_service,
    region_catalog,
    region_config,
    storage_service,
)
from ..scripts.portainer_migrate import bundle as portainer_bundle
from ..services.aws_service import AWSError
from ..services.azure_service import AzureError
from ..services.compose_service import ComposeError
from ..services.portainer_service import PortainerError, PortainerNotConfigured
from ..services.storage_service import StorageError
from .auth import has_permission, require_permission

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/containers", tags=["containers"])


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_db_session():
    from ..database import SessionLocal
    return SessionLocal()


def _fmt_ports(port_bindings: list[dict]) -> list[str]:
    """Convert Docker port binding objects to readable strings."""
    result = []
    for p in port_bindings or []:
        ip = p.get("IP", "0.0.0.0") or "0.0.0.0"
        host = p.get("PublicPort", "")
        container = p.get("PrivatePort", "")
        proto = p.get("Type", "tcp")
        if host:
            result.append(f"{ip}:{host}->{container}/{proto}")
        else:
            result.append(f"{container}/{proto}")
    return result


def _map_container(raw: dict) -> ContainerInfo:
    """Map a raw Docker container JSON object to ContainerInfo."""
    cid = raw.get("Id", "")
    names = [n.lstrip("/") for n in raw.get("Names", [])]
    ports = _fmt_ports(raw.get("Ports", []))
    return ContainerInfo(
        id=cid,
        short_id=cid[:12],
        names=names,
        image=raw.get("Image", ""),
        status=raw.get("Status", ""),
        state=raw.get("State", ""),
        ports=ports,
        created=raw.get("Created", 0),
    )


def _map_endpoint(raw: dict) -> PortainerEndpoint:
    return PortainerEndpoint(
        id=raw.get("Id", 0),
        name=raw.get("Name", ""),
        url=raw.get("URL", "") or raw.get("PublicURL", ""),
        status=raw.get("Status", 2),
    )


def _map_ecs_task(raw: dict) -> ECSTaskInfo:
    arn = raw.get("taskArn", "")
    task_id = arn.split("/")[-1] if "/" in arn else arn
    cluster_arn = raw.get("clusterArn", "")
    cluster = cluster_arn.split("/")[-1] if "/" in cluster_arn else cluster_arn
    task_def = raw.get("taskDefinitionArn", "")
    if "/" in task_def:
        task_def = task_def.split("/")[-1]
    containers = [
        f"{c.get('name', '')} ({c.get('image', '').split('/')[-1] or '?'})"
        for c in raw.get("containers", [])
    ]
    started = raw.get("startedAt")
    stopped = raw.get("stoppedAt")
    return ECSTaskInfo(
        task_arn=arn,
        task_id=task_id,
        cluster=cluster,
        task_definition=task_def,
        last_status=raw.get("lastStatus", "UNKNOWN"),
        desired_status=raw.get("desiredStatus", ""),
        containers=containers,
        started_at=started.isoformat() if started else None,
        stopped_at=stopped.isoformat() if stopped else None,
        cpu=raw.get("cpu", ""),
        memory=raw.get("memory", ""),
    )


def _map_stack(raw: dict) -> StackInfo:
    return StackInfo(
        id=raw.get("Id", 0),
        name=raw.get("Name", ""),
        status=raw.get("Status", 0),
        type=raw.get("Type", 2),
        endpoint_id=raw.get("EndpointId", 0),
    )


# ── Environments ──────────────────────────────────────────────────────────────

@router.get("/endpoints", response_model=PortainerEndpointList)
async def list_endpoints(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """Return all Portainer environments/endpoints."""
    try:
        raw = await portainer_service.list_endpoints()
        return PortainerEndpointList(endpoints=[_map_endpoint(e) for e in raw])
    except PortainerNotConfigured as exc:
        # Structured detail so the page can render a setup card instead of an error
        raise HTTPException(
            status_code=503,
            detail={"code": "portainer_not_configured", "message": str(exc)},
        )
    except PortainerError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


# ── Containers ────────────────────────────────────────────────────────────────

@router.get("", response_model=ContainerListResponse)
async def list_containers(
    background_tasks: BackgroundTasks,
    endpoint_id: int = Query(..., description="Portainer endpoint/environment ID"),
    all_containers: bool = Query(True, description="Include stopped containers"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "read")),
):
    """
    List containers on the given Portainer endpoint.
    Cold start (empty DB for this endpoint): blocks and populates from Portainer.
    Warm path: returns DB rows instantly, queues a background Portainer sync.
    """
    count = container_inventory_service.count_containers_in_db(db, endpoint_id)
    if count == 0:
        # Cold start — block until DB is populated
        await container_inventory_service.sync_from_portainer(db, endpoint_id)
    else:
        # Warm path — return immediately, sync in background
        background_tasks.add_task(_bg_sync_containers, endpoint_id)

    items = container_inventory_service.get_containers_from_db(db, endpoint_id, all_containers)
    return ContainerListResponse(containers=items, count=len(items))


async def _bg_sync_containers(endpoint_id: int) -> None:
    """Background task: refresh container state for one endpoint from Portainer."""
    db = container_inventory_service.get_fresh_db()
    try:
        await container_inventory_service.sync_from_portainer(db, endpoint_id)
    except Exception as exc:
        logger.warning("bg container sync failed (ep=%d): %s", endpoint_id, exc)
    finally:
        db.close()


@router.post("/{container_id}/start", response_model=ContainerActionResponse)
async def start_container(
    container_id: str,
    endpoint_id: int = Query(...),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Start a container. Fast operation — returns immediately."""
    try:
        await portainer_service.start_container(endpoint_id, container_id)
        return ContainerActionResponse(ok=True, message="Container started")
    except PortainerError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/{container_id}/stop", response_model=ContainerActionResponse)
async def stop_container(
    container_id: str,
    endpoint_id: int = Query(...),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Stop a container. Fast operation — returns immediately."""
    try:
        await portainer_service.stop_container(endpoint_id, container_id)
        return ContainerActionResponse(ok=True, message="Container stopped")
    except PortainerError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.delete("/{container_id}", response_model=ContainerActionResponse)
async def remove_container(
    container_id: str,
    endpoint_id: int = Query(...),
    force: bool = Query(True),
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Remove a container."""
    try:
        await portainer_service.remove_container(endpoint_id, container_id, force)
        return ContainerActionResponse(ok=True, message="Container removed")
    except PortainerError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


# ── Deploy container (async job) ──────────────────────────────────────────────

@router.post("/deploy", response_model=DeployContainerResponse)
def deploy_container(
    req: DeployContainerRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """
    Deploy a container from an image. Creates a background job and returns immediately.
    Image pulls can take several minutes — follow progress at /jobs/{job_id}.
    """
    job = job_service.create_job(
        db,
        job_type="container_deploy",
        created_by=current_user.username,
        metadata={
            "endpoint_id": req.endpoint_id,
            "container_name": req.name,
            "image": req.image,
        },
    )
    background_tasks.add_task(
        _run_deploy_container,
        job.id,
        req.endpoint_id,
        req.name,
        req.image,
        [p.model_dump() for p in req.ports],
        [e.model_dump() for e in req.env],
        req.restart_policy,
    )
    return DeployContainerResponse(
        job_id=job.id,
        status="pending",
        message=f"Deploying container '{req.name}' from {req.image}…",
    )


async def _run_deploy_container(
    job_id: str,
    endpoint_id: int,
    name: str,
    image: str,
    ports: list[dict],
    env: list[dict],
    restart_policy: str,
):
    db = _get_db_session()
    try:
        job_service.set_running(db, job_id)
        job_service.update_progress(db, job_id, 10, f"Pulling image {image}…")

        result = await portainer_service.deploy_container(
            endpoint_id=endpoint_id,
            name=name,
            image=image,
            ports=ports,
            env=env,
            restart_policy=restart_policy,
        )

        job_service.update_progress(db, job_id, 90, f"Container created ({result['container_id'][:12]}), starting…")
        job_service.set_completed(db, job_id, {
            "container_id": result["container_id"],
            "container_name": name,
            "image": image,
        })
    except PortainerError as exc:
        job_service.set_failed(db, job_id, str(exc))
    except Exception as exc:
        logger.exception("Unexpected error deploying container %s", name)
        job_service.set_failed(db, job_id, f"Unexpected error: {exc}")
    finally:
        db.close()


# ── Stacks ────────────────────────────────────────────────────────────────────

@router.get("/stacks", response_model=StackListResponse)
async def list_stacks(
    endpoint_id: int = Query(...),
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List Portainer stacks on the given endpoint."""
    try:
        raw = await portainer_service.list_stacks(endpoint_id)
        items = [_map_stack(s) for s in raw]
        return StackListResponse(stacks=items, count=len(items))
    except PortainerError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/stacks", response_model=DeployStackResponse)
def deploy_stack(
    req: DeployStackRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """
    Deploy a Docker Compose stack via Portainer. Creates a background job.
    """
    job = job_service.create_job(
        db,
        job_type="stack_deploy",
        created_by=current_user.username,
        metadata={
            "endpoint_id": req.endpoint_id,
            "stack_name": req.name,
        },
    )
    background_tasks.add_task(
        _run_deploy_stack,
        job.id,
        req.endpoint_id,
        req.name,
        req.compose_content,
        [e.model_dump() for e in req.env],
    )
    return DeployStackResponse(
        job_id=job.id,
        status="pending",
        message=f"Deploying stack '{req.name}'…",
    )


async def _run_deploy_stack(
    job_id: str,
    endpoint_id: int,
    name: str,
    compose_content: str,
    env: list[dict],
):
    db = _get_db_session()
    try:
        job_service.set_running(db, job_id)
        job_service.update_progress(db, job_id, 20, f"Deploying stack '{name}' to Portainer…")

        stack = await portainer_service.deploy_stack(
            endpoint_id=endpoint_id,
            name=name,
            compose_content=compose_content,
            env=env,
        )

        stack_id = stack.get("Id", "?")
        job_service.update_progress(db, job_id, 90, f"Stack created (ID: {stack_id}), pulling images…")
        job_service.set_completed(db, job_id, {
            "stack_id": stack_id,
            "stack_name": name,
        })
    except PortainerError as exc:
        job_service.set_failed(db, job_id, str(exc))
    except Exception as exc:
        logger.exception("Unexpected error deploying stack %s", name)
        job_service.set_failed(db, job_id, f"Unexpected error: {exc}")
    finally:
        db.close()


# ── Self-hosted Grafana governed by Entitle (plan item E10) ─────────────────

@router.post("/portainer/grafana-entitle", response_model=DeployStackResponse)
def deploy_grafana_for_entitle(
    req: GrafanaEntitleRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deploy Grafana as a Portainer stack and register it as an Entitle integration.
    Background job; follow it at /jobs/{job_id}. Refused when Entitle registration is
    off, or a Grafana is already registered (a second would orphan the first)."""
    from ..services import entitle_grafana_service as eg

    if not config_service.get_bool("entitle_registration_enabled", False):
        raise HTTPException(
            status_code=400,
            detail="Entitle registration is off. Enable it in Settings → Entitle first.")
    if eg.already_registered():
        raise HTTPException(
            status_code=409,
            detail="A Grafana is already registered in Entitle. Retire it before deploying another.")
    try:
        eg.validate(stack_name=req.stack_name, public_host=req.public_host, port=req.port)
    except eg.GrafanaEntitleError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    job = job_service.create_job(
        db, job_type="grafana_entitle_deploy", created_by=current_user.username,
        metadata={"endpoint_id": req.endpoint_id, "stack_name": req.stack_name,
                  "host": req.public_host, "port": req.port, "private": req.private})
    background_tasks.add_task(_run_grafana_entitle, job.id, "deploy", req.model_dump())
    return DeployStackResponse(
        job_id=job.id, status="pending",
        message=f"Deploying Grafana '{req.stack_name}' and registering it in Entitle…")


@router.post("/portainer/grafana-entitle/retire", response_model=DeployStackResponse)
def retire_grafana_for_entitle(
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deregister the Grafana integration and remove its stack."""
    job = job_service.create_job(
        db, job_type="grafana_entitle_retire", created_by=current_user.username, metadata={})
    background_tasks.add_task(_run_grafana_entitle, job.id, "retire", {})
    return DeployStackResponse(
        job_id=job.id, status="pending", message="Retiring the Entitle-governed Grafana…")


@router.post("/portainer/sqlserver-entitle", response_model=DeployStackResponse)
def deploy_sqlserver_for_entitle(
    req: SqlServerEntitleRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deploy SQL Server 2019 (Developer edition) as a Portainer stack and register it as an
    Entitle SQL Server integration. Refused until the licence terms are accepted, when Entitle
    registration is off, or when one is already registered."""
    from ..services import entitle_sqlserver_service as es

    if not config_service.get_bool("entitle_registration_enabled", False):
        raise HTTPException(
            status_code=400,
            detail="Entitle registration is off. Enable it in Settings → Entitle first.")
    if es.already_registered():
        raise HTTPException(
            status_code=409,
            detail="A SQL Server is already registered in Entitle. Retire it before deploying another.")
    try:
        es.validate(stack_name=req.stack_name, public_host=req.public_host, port=req.port,
                    eula_accepted=req.eula_accepted)
    except es.SqlServerEntitleError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    job = job_service.create_job(
        db, job_type="sqlserver_entitle_deploy", created_by=current_user.username,
        metadata={"endpoint_id": req.endpoint_id, "stack_name": req.stack_name,
                  "host": req.public_host, "port": req.port, "private": req.private,
                  "eula_accepted": True})
    background_tasks.add_task(_run_sqlserver_entitle, job.id, "deploy", req.model_dump())
    return DeployStackResponse(
        job_id=job.id, status="pending",
        message=f"Deploying SQL Server '{req.stack_name}' and registering it in Entitle…")


@router.post("/portainer/sqlserver-entitle/retire", response_model=DeployStackResponse)
def retire_sqlserver_for_entitle(
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deregister the SQL Server integration and remove its stack."""
    job = job_service.create_job(
        db, job_type="sqlserver_entitle_retire", created_by=current_user.username, metadata={})
    background_tasks.add_task(_run_sqlserver_entitle, job.id, "retire", {})
    return DeployStackResponse(
        job_id=job.id, status="pending", message="Retiring the Entitle-governed SQL Server…")


async def _run_sqlserver_entitle(job_id: str, action: str, params: dict):
    from ..services import entitle_sqlserver_service as es

    db = _get_db_session()
    try:
        job_service.set_running(db, job_id)

        def _progress(pct, msg):
            job_service.update_progress(db, job_id, pct, msg)

        if action == "retire":
            result = await es.retire(progress=_progress)
            if "NOT removed" in str(result):
                job_service.set_failed(db, job_id, f"Retire incomplete: {result}")
                return
        else:
            result = await es.deploy_and_register(
                endpoint_id=int(params["endpoint_id"]), stack_name=params["stack_name"],
                public_host=params["public_host"], port=int(params["port"]),
                private=bool(params.get("private")),
                eula_accepted=bool(params.get("eula_accepted")), progress=_progress)
        job_service.set_completed(db, job_id, result)
    except (es.SqlServerEntitleError, PortainerError) as exc:
        job_service.set_failed(db, job_id, str(exc))
    except Exception as exc:
        logger.exception("Unexpected error in sqlserver entitle %s", action)
        job_service.set_failed(db, job_id, f"Unexpected error: {exc}")
    finally:
        db.close()


async def _run_grafana_entitle(job_id: str, action: str, params: dict):
    from ..services import entitle_grafana_service as eg

    db = _get_db_session()
    try:
        job_service.set_running(db, job_id)

        def _progress(pct, msg):
            job_service.update_progress(db, job_id, pct, msg)

        if action == "retire":
            result = await eg.retire(progress=_progress)
            if "NOT removed" in str(result):
                job_service.set_failed(db, job_id, f"Retire incomplete: {result}")
                return
        else:
            result = await eg.deploy_and_register(
                endpoint_id=int(params["endpoint_id"]), stack_name=params["stack_name"],
                public_host=params["public_host"], port=int(params["port"]),
                private=bool(params.get("private")), progress=_progress)
        job_service.set_completed(db, job_id, result)
    except (eg.GrafanaEntitleError, PortainerError) as exc:
        job_service.set_failed(db, job_id, str(exc))
    except Exception as exc:
        logger.exception("Unexpected error in grafana entitle %s", action)
        job_service.set_failed(db, job_id, f"Unexpected error: {exc}")
    finally:
        db.close()


# ── Generic Compose → cloud (ECS / ACI / GCE) ───────────────────────────────

@router.post("/deploy-compose", response_model=DeployStackResponse)
def deploy_compose(
    req: DeployComposeRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deploy a Docker Compose file from the storage backend to ECS, ACI, or GCE.

    The compose file is fetched and translated to the chosen provider's native
    multi-container unit in a background job (see _run_deploy_compose)."""
    provider = (req.provider or "").lower()
    if provider not in ("ecs", "aci", "gce"):
        raise HTTPException(status_code=400, detail="provider must be one of: ecs, aci, gce")
    if not req.compose_backend or not req.compose_file:
        raise HTTPException(status_code=400, detail="compose_backend and compose_file are required")
    from ..services import asset_scope_service
    try:
        asset_scope_service.check(db, current_user, req.compose_backend, req.compose_file)
    except asset_scope_service.AssetScopeDenied as e:
        raise HTTPException(status_code=404, detail=str(e))

    job = job_service.create_job(
        db,
        job_type="compose_deploy",
        created_by=current_user.username,
        metadata={
            "provider": provider,
            "name": req.name,
            "compose_backend": req.compose_backend,
            "compose_file": req.compose_file,
        },
    )
    background_tasks.add_task(_run_deploy_compose, job.id, req.model_dump())
    return DeployStackResponse(
        job_id=job.id,
        status="pending",
        message=f"Deploying compose '{req.compose_file}' to {provider.upper()}…",
    )


def _split_csv(value: str) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


async def _run_deploy_compose(job_id: str, req: dict):
    from ..services import config_service, gcp_service
    from ..services.gcp_service import GCPError

    db = _get_db_session()
    try:
        job_service.set_running(db, job_id)
        provider = req["provider"].lower()
        name = req["name"]
        overrides = req.get("overrides") or {}

        job_service.update_progress(db, job_id, 10, f"Fetching '{req['compose_file']}'…")
        raw = await storage_service.fetch_asset_in(req["compose_backend"], req["compose_file"])
        spec = compose_service.parse_and_validate(raw.decode("utf-8", errors="replace"))

        job_service.update_progress(db, job_id, 40, f"Deploying {len(spec.services)} service(s) to {provider.upper()}…")

        if provider == "ecs":
            cpu = str(req.get("cpu") and int(req["cpu"] * 1024) or settings.ansible_ecs_cpu)
            memory = str(req.get("memory_mb") or settings.ansible_ecs_memory)
            result = await aws_service.deploy_compose_ecs(
                region=config_service.get("aws_region") or settings.aws_region,
                cluster=overrides.get("cluster") or settings.bt_ecs_cluster,
                family=name,
                services=spec.services,
                cpu=cpu,
                memory=memory,
                subnet_id=overrides.get("subnet_id") or settings.ansible_ecs_subnet_id,
                security_group_ids=overrides.get("security_group_ids")
                    or _split_csv(settings.ansible_ecs_security_group_ids),
                execution_role_arn=overrides.get("execution_role_arn")
                    or settings.ansible_ecs_execution_role_arn,
                assign_public_ip=overrides.get("assign_public_ip", True),
            )
        elif provider == "aci":
            rg = overrides.get("resource_group") or _aci_rg()
            result = await azure_service.deploy_compose_aci(
                rg=rg,
                location=overrides.get("location") or settings.azure_location,
                name=name,
                services=spec.services,
                subnet_id=overrides.get("subnet_id") or settings.azure_aci_subnet_id,
                acr_server=settings.azure_acr_server,
                acr_username=settings.azure_acr_username,
                acr_password=settings.azure_acr_password,
                default_cpu=req.get("cpu") or settings.azure_aci_cpu,
                default_memory_gb=(req["memory_mb"] / 1024.0) if req.get("memory_mb") else settings.azure_aci_memory,
            )
        else:  # gce
            project_id = config_service.get("gcp_project_id") or settings.gcp_project_id
            if not project_id:
                job_service.set_failed(db, job_id, "GCP project not configured.")
                return
            result = await gcp_service.deploy_compose_gce(
                project_id=project_id,
                zone=overrides.get("zone") or config_service.get("gcp_zone") or settings.gcp_zone,
                name=name,
                services=spec.services,
                machine_type=overrides.get("machine_type") or "e2-small",
                subnetwork=overrides.get("subnetwork") or settings.gcp_subnetwork,
                create_external_ip=overrides.get("create_external_ip", False),
            )

        job_service.update_progress(db, job_id, 95, "Deployed, finalizing…")
        job_service.set_completed(db, job_id, {"provider": provider, **result})
    except (StorageError, ComposeError) as exc:
        job_service.set_failed(db, job_id, str(exc))
    except (AWSError, AzureError, GCPError) as exc:
        job_service.set_failed(db, job_id, str(exc))
    except Exception as exc:
        logger.exception("Unexpected error deploying compose %s", req.get("name"))
        job_service.set_failed(db, job_id, f"Unexpected error: {exc}")
    finally:
        db.close()


# ── ECS Tasks ─────────────────────────────────────────────────────────────────

@router.get("/ecs-tasks", response_model=ECSTaskListResponse)
async def list_ecs_tasks(
    include_stopped: bool = Query(False, description="Include STOPPED tasks"),
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List ECS Fargate tasks in the configured cluster."""
    try:
        raw = await aws_service.list_ecs_tasks(
            settings.aws_region, settings.bt_ecs_cluster, include_stopped
        )
        tasks = [_map_ecs_task(t) for t in raw]
        return ECSTaskListResponse(
            tasks=tasks,
            cluster=settings.bt_ecs_cluster,
            count=len(tasks),
        )
    except AWSError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/ecs-tasks/{task_id}/stop", response_model=ContainerActionResponse)
async def stop_ecs_task(
    task_id: str,
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Stop a running ECS Fargate task by its short ID or ARN."""
    try:
        await aws_service.stop_ecs_jumpoint_task(
            settings.aws_region, settings.bt_ecs_cluster, task_id
        )
        return ContainerActionResponse(ok=True, message="ECS task stopped")
    except AWSError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


def _aci_rg() -> str:
    """ACI resource group: wizard/Settings (config_service) first, env fallback.
    ACI-specific RG, else the general Azure RG. Mirrors azure.py:_aci_rg."""
    from ..services import config_service
    return (config_service.get("azure_aci_resource_group")
            or config_service.get("azure_resource_group")
            or settings.azure_aci_resource_group
            or settings.azure_resource_group)


# ── ACI Container Instances ────────────────────────────────────────────────────

@router.get("/aci-containers", response_model=ACIContainerListResponse)
async def list_aci_containers(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List Azure Container Instances (ACI) in the configured resource group."""
    try:
        raw = await azure_service.list_aci_container_instances(
            _aci_rg(),
        )
        containers = [
            ACIContainerInstanceInfo(
                container_group_id=c.get("id", ""),
                container_group_name=c.get("name", ""),
                resource_group=c.get("resource_group", ""),
                state=c.get("state", "Unknown"),
                os_type=c.get("os_type", "Linux"),
                cpu=float(c.get("cpu", 0.0)),
                memory=float(c.get("memory", 0.0)),
                containers=c.get("containers", []),
                created_at=c.get("created_at"),
                started_at=c.get("started_at"),
                restart_policy=c.get("restart_policy", "OnFailure"),
            )
            for c in raw
        ]
        rg = _aci_rg()
        return ACIContainerListResponse(
            containers=containers,
            resource_group=rg,
            count=len(containers),
        )
    except AzureError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/aci-containers/{container_group_name}/stop", response_model=ContainerActionResponse)
async def stop_aci_container(
    container_group_name: str,
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Stop a running ACI container group."""
    try:
        await azure_service.stop_aci_container_group(
            _aci_rg(),
            container_group_name,
        )
        return ContainerActionResponse(ok=True, message="ACI container stopped")
    except AzureError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


# ── GCP Jumpoint container instances (COS on GCE) ────────────────────────────
# The BT SRA Jumpoint is an outbound-only daemon, so it runs as a container on
# a Container-Optimised-OS GCE instance — not Cloud Run (which requires an HTTP
# server on $PORT). See gcp_service.run_gce_jumpoint.

def _gcp_project_id() -> str:
    """GCP project, wizard/Settings (config_service) first, env fallback."""
    from ..services import config_service
    return config_service.get("gcp_project_id") or settings.gcp_project_id


def _node_cloud(spec, requested: str = "") -> str:
    """The cloud a managed-node request targets: the operator's pick, else where the
    node already lives.

    Validated here rather than in the job so a bad value is a 400 the form can show,
    not a failed job the operator has to go read.
    """
    from ..services import managed_node_service
    cloud = (requested or "").strip().lower()
    if not cloud:
        return managed_node_service.node_cloud(spec)
    if cloud not in managed_node_service.CLOUDS:
        raise HTTPException(
            status_code=400,
            detail=(f"Invalid cloud {cloud!r} — choose one of "
                    f"{', '.join(managed_node_service.CLOUDS)}."))
    return cloud


def _safe_placement(cloud: str, spec) -> dict:
    """Resolve a node's placement, or ``{}`` if that can't be done yet.

    The READ routes must render on a bare install: a cloud with no credentials, or one
    whose node support hasn't landed, has to produce the "not configured" card rather
    than a 500 on every request. Only the deploy/teardown routes are allowed to be
    strict about it.
    """
    from ..services import managed_node_service
    try:
        return managed_node_service.resolve_placement(cloud, spec)
    except Exception:  # noqa: BLE001 — an unusable cloud reads as "nothing deployed"
        return {}


def _require_node_cloud(spec, requested: str = "") -> str:
    """As :func:`_node_cloud`, but 503s when that cloud has no credentials.

    Uses the same credential check as the dashboard tiles
    (``feature_flags.cloud_configured``) so the deploy form and the tiles cannot
    disagree about whether a cloud is usable.
    """
    from ..services import feature_flags
    cloud = _node_cloud(spec, requested)
    if not feature_flags.cloud_configured(cloud):
        raise HTTPException(
            status_code=503,
            detail=(f"{cloud.upper()} is not configured, so the node has nowhere to go. "
                    f"Add its credentials under Settings, or pick another cloud."))
    return cloud


@router.get("/gce-jumpoints", response_model=GCEJumpointListResponse)
async def list_gce_jumpoints_endpoint(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List BT Jumpoint container instances (labels.purpose=bt-jumpoint) across zones."""
    from ..services import gcp_service
    from ..services.gcp_service import GCPError

    project_id = _gcp_project_id()
    if not project_id:
        raise HTTPException(status_code=503, detail="GCP project not configured.")
    try:
        raw = await gcp_service.list_gce_jumpoints(project_id)
        instances = [
            GCEJumpointInfo(
                name=i.get("name", ""),
                zone=i.get("zone", ""),
                status=i.get("status", "UNKNOWN"),
                machine_type=i.get("machine_type", ""),
                image=i.get("image", ""),
                internal_ip=i.get("internal_ip", ""),
                external_ip=i.get("external_ip", ""),
                created_at=i.get("created_at"),
            )
            for i in raw
        ]
        return GCEJumpointListResponse(
            instances=instances,
            project_id=project_id,
            count=len(instances),
        )
    except GCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/gce-jumpoints/{name}/stop", response_model=ContainerActionResponse)
async def stop_gce_jumpoint_endpoint(
    name: str,
    zone: str = Query(..., description="GCE zone the instance lives in"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Stop (delete) a Jumpoint instance. It is recreated on the next VM deploy."""
    from ..services import gateway_service, gcp_service
    from ..services.gcp_service import GCPError

    project_id = _gcp_project_id()
    if not project_id:
        raise HTTPException(status_code=503, detail="GCP project not configured.")
    try:
        await gcp_service.stop_gce_jumpoint(project_id, zone, name)
        # This button deletes a gateway host, so the Gateways tab has to hear about it.
        # That tab reads the registry, and a row nobody updated goes on reporting the
        # gateway as running while this very page shows the instance gone — with its dead
        # /32 still in every node firewall. Best-effort inside gateway_service.
        gateway_service.mark_deleted(db, "gcp", name)
        return ContainerActionResponse(ok=True, message="Jumpoint instance deleted")
    except GCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.get("/gce-compose", response_model=GCEJumpointListResponse)
async def list_gce_compose_endpoint(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List compose container instances (labels.purpose=compose) across zones."""
    from ..services import gcp_service
    from ..services.gcp_service import GCPError

    project_id = _gcp_project_id()
    if not project_id:
        raise HTTPException(status_code=503, detail="GCP project not configured.")
    try:
        raw = await gcp_service.list_gce_compose(project_id)
        instances = [
            GCEJumpointInfo(
                name=i.get("name", ""),
                zone=i.get("zone", ""),
                status=i.get("status", "UNKNOWN"),
                machine_type=i.get("machine_type", ""),
                image=i.get("image", ""),
                internal_ip=i.get("internal_ip", ""),
                external_ip=i.get("external_ip", ""),
                created_at=i.get("created_at"),
            )
            for i in raw
        ]
        return GCEJumpointListResponse(
            instances=instances,
            project_id=project_id,
            count=len(instances),
        )
    except GCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/gce-compose/{name}/stop", response_model=ContainerActionResponse)
async def stop_gce_compose_endpoint(
    name: str,
    zone: str = Query(..., description="GCE zone the instance lives in"),
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Delete a compose COS instance (reuses the instance-delete path)."""
    from ..services import gcp_service
    from ..services.gcp_service import GCPError

    project_id = _gcp_project_id()
    if not project_id:
        raise HTTPException(status_code=503, detail="GCP project not configured.")
    try:
        await gcp_service.stop_gce_jumpoint(project_id, zone, name)
        return ContainerActionResponse(ok=True, message="Compose instance deleted")
    except GCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


# ── GCP Cloud Run runner jobs (Ansible / promote / k8s) ──────────────────────
# An IN-FLIGHT view — the GCP analogue of the ECS-tasks / ACI panels. Runners whose
# execution has finished are filtered out in the service (their self-delete is
# best-effort, so finished jobs linger in the project). Hiding them is not reclaiming
# them, so the reap action below deletes the strays the listing hides.

@router.get("/gce-cloud-run-jobs", response_model=CloudRunJobListResponse)
async def list_gce_cloud_run_jobs_endpoint(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List the dashboard-managed Cloud Run runner jobs (Ansible / promote / k8s)
    currently in flight, newest first. Finished runners are excluded, so this is
    also what the dashboard's Cloud Run Jobs tile counts."""
    from ..services import gcp_service
    from ..services.gcp_service import GCPError

    project_id = _gcp_project_id()
    if not project_id:
        raise HTTPException(status_code=503, detail="GCP project not configured.")
    try:
        raw = await gcp_service.list_cloud_run_jobs(project_id, limit=20)
        jobs = [
            CloudRunJobInfo(
                name=j.get("name", ""),
                region=j.get("region", ""),
                purpose=j.get("purpose", ""),
                image=j.get("image", ""),
                status=j.get("status", ""),
                created_at=j.get("created_at"),
            )
            for j in raw
        ]
        return CloudRunJobListResponse(jobs=jobs, project_id=project_id, count=len(jobs))
    except GCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.post("/gce-cloud-run-jobs/reap", response_model=ContainerActionResponse)
async def reap_gce_cloud_run_jobs_endpoint(
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Delete runner jobs stranded in the project by a self-delete that never landed.

    Maintenance action. The listing above already reaps opportunistically; this is
    the explicit form, for clearing a backlog on demand (and the only form when
    `gcp_cloud_run_job_reap_enabled` is off). Only finished, dashboard-managed jobs
    past the age guard are touched — a pending or running runner is never reaped."""
    from ..services import gcp_service
    from ..services.gcp_service import GCPError

    project_id = _gcp_project_id()
    if not project_id:
        raise HTTPException(status_code=503, detail="GCP project not configured.")
    try:
        outcome = await gcp_service.reap_stranded_cloud_run_jobs(project_id)
    except GCPError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    reaped = outcome.get("reaped") or []
    failed = outcome.get("failed") or 0
    if not reaped and not failed:
        return ContainerActionResponse(ok=True, message="No stranded runner jobs to reap")
    detail = ", ".join(f"{j['name']} ({j['region']})" for j in reaped)
    message = f"Reaped {len(reaped)} stranded runner job(s)"
    if detail:
        message += f": {detail}"
    if failed:
        message += f" — {failed} could not be deleted (see logs)"
    return ContainerActionResponse(ok=True, message=message)


# ── Rancher management node (privileged container on GCE COS) ────────────────

@router.get("/rancher", response_model=RancherNodeResponse)
async def get_rancher_node(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List the Rancher management-node COS instance(s) (labels.purpose=rancher)
    and report whether the integration is configured + its pinned server URL, plus
    the node's Entitle registration state for the row's Register / Deregister
    actions (which POST to the k8s router's ``/rancher/entitle-register``)."""
    from ..services import config_service, entitle_egress, managed_node_service
    from ..services.gcp_service import GCPError

    spec = managed_node_service.RANCHER
    cloud = managed_node_service.node_cloud(spec)
    placement = _safe_placement(cloud, spec)
    account = placement.get("account", "")
    bootstrap = config_service.get("rancher_bootstrap_password")
    configured = bool(account and bootstrap)
    server_url = config_service.get("rancher_server_url") or ""
    # How to log in — shown once the node is bootstrapped. An AUTO-GENERATED admin
    # password is echoed (the operator has no other way to learn it — accepted
    # trade-off); an operator-set or bootstrap password is only named, never echoed.
    login_hint = ""
    if config_service.get("rancher_api_token"):
        if config_service.get("rancher_ui_vault_account_id"):
            grp = config_service.get("rancher_ui_vault_account_group_id") or ""
            grp_txt = f" (account group {grp})" if grp else ""
            login_hint = (f"admin credential is stored in the PRA Vault{grp_txt} — open the "
                          f"'rancher-ui' Web Jump for injected login.")
        elif config_service.get_bool("rancher_admin_password_generated", False):
            pw = config_service.get("rancher_admin_password") or ""
            login_hint = (f"Log in as admin / {pw}  (auto-generated — "
                          f"change it in Rancher after first login).")
        elif config_service.get("rancher_admin_password"):
            login_hint = "Log in as admin with your configured Rancher admin password."
        else:
            login_hint = "Log in as admin with your Rancher bootstrap password."
    # Entitle registration state for the node row's Register / Deregister actions.
    # Two config reads and one permission predicate — no cloud call, so the tab's
    # existing poll stays as cheap as it was. Resolved BEFORE the early return below
    # so both exits carry the same answer: a half-configured install that fell through
    # to the shell would otherwise report "not registered" from the field default even
    # when an integration exists.
    entitle = {
        "entitle_enabled": config_service.get_bool("entitle_registration_enabled", False),
        "entitle_integration_id": config_service.get("entitle_rancher_integration_id") or "",
        # has_permission, not a hand-rolled effective_permissions_dict check: it is
        # deliberately the ONE implementation of this rule (see its docstring), and the
        # register route gates on exactly this scope.
        "entitle_can_register": has_permission(current_user, "k8s", "write"),
        # What the firewall is (or would be) opened to for Entitle's cloud, and
        # whether that even applies. Read from the resolver rather than from the
        # config key directly, so the card shows the same answer the firewall merge
        # uses — including the per-region published fallback.
        "entitle_source_cidrs": entitle_egress.cidrs(),
        "entitle_private": config_service.get_bool("entitle_rancher_private", False),
    }
    if not account:
        # Not configured yet — return an empty, not-configured shell (no 503, so
        # the tab can render the setup card like Portainer does).
        return RancherNodeResponse(nodes=[], cloud=cloud, account="", project_id="",
                                   count=0, configured=False, server_url=server_url,
                                   **entitle)
    try:
        raw = await managed_node_service.list_nodes(cloud, spec, placement)
    except (GCPError, managed_node_service.ManagedNodeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    nodes = [
        RancherNodeInfo(
            name=i.get("name", ""), cloud=cloud, zone=i.get("zone", ""),
            status=i.get("status", "UNKNOWN"), machine_type=i.get("machine_type", ""),
            image=i.get("image", ""), internal_ip=i.get("internal_ip", ""),
            external_ip=i.get("external_ip", ""), url=i.get("url", ""),
            created_at=i.get("created_at"),
        )
        for i in raw
    ]
    return RancherNodeResponse(nodes=nodes, cloud=cloud, account=account,
                               project_id=account if cloud == "gcp" else "",
                               count=len(nodes),
                               configured=configured, server_url=server_url,
                               login_hint=login_hint, **entitle)


@router.get("/rancher/firewall")
def get_rancher_firewall(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "read")),
):
    """Read-only breakdown of the Rancher node's firewall source set: the manual
    CIDRs, the auto-discovered provisioned-cluster egress IPs, the dashboard-managed
    Web-Jump Jumpoint IP, and the effective merged allow-list — so the operator can
    see exactly which sources reach the node and why."""
    from ..services import rancher_node_service
    return rancher_node_service.firewall_status(db)


@router.post("/rancher/firewall")
async def reapply_rancher_firewall(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Re-detect the dashboard's egress address and re-apply the node's ingress rule.

    The GET above reports the set that WOULD be applied — it is computed from config,
    not read back from the cloud — so an operator who adds their browser's public IP
    to ``rancher_allowed_source_cidrs`` sees it listed there immediately and still
    can't reach the node: saving a setting writes config, and nothing recomputes the
    rule. The other things that re-apply it are a redeploy, an unrelated cluster
    event, and the Entitle ``reachability`` action (hidden unless an integration
    exists). This is the repair on its own, and the direct-access path for humans and
    for Entitle grantees who aren't coming through the PRA Web Jump.

    Safe to click on a healthy node: the per-cloud apply is idempotent, and
    fail-closed is preserved — an empty merged set still removes the rule rather than
    leaving a stale one behind. Returns the new breakdown plus what changed."""
    from ..services import rancher_node_service

    try:
        return await rancher_node_service.reapply_firewall(db)
    except Exception as exc:  # noqa: BLE001 — every cloud raises its own type here
        logger.exception("Re-applying the Rancher node's ingress failed")
        raise HTTPException(
            status_code=502,
            detail=f"Could not re-apply the Rancher node's ingress rule: {exc}")


@router.get("/rancher/pra-options")
async def get_rancher_pra_options(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """Deploy-form options for the Rancher node: selectable GCP regions plus the PRA
    pickers (Asset Groups, Jumpoints, Vault account groups; best-effort). ``configured``
    is false when PRA OAuth isn't set, so the form shows a note instead of empty
    dropdowns. Mirrors ``/api/k8s/clusters/pra-options``.

    ``web_jump_enabled`` is the CONFIGURED default for the per-deploy checkbox. Without
    it the form had nothing to seed from and the request model defaults to False, so a
    deploy launched from the Containers page silently opted OUT of Web Jump
    registration even with the feature switched on in Settings — leaving whatever stale
    jump item already existed in place."""
    from ..services import config_service, managed_node_service, pra_api_service
    pickers = await pra_api_service.list_pickers()
    cloud = managed_node_service.node_cloud(managed_node_service.RANCHER)
    return {
        "configured": pra_api_service.configured(),
        "cloud": cloud,
        "clouds": list(managed_node_service.CLOUDS),
        "regions": _node_deploy_regions(cloud),
        "regions_by_cloud": _node_regions_by_cloud(),
        "web_jump_enabled": config_service.get_bool("rancher_ui_web_jump_enabled", False),
        **pickers,
    }


def _node_deploy_regions(cloud: str) -> list[str]:
    """Regions a managed node can be deployed into on ``cloud``: the configured default
    region plus every region that has a per-region config set, default first.
    Restricting to configured regions keeps the operator from picking a region with no
    subnet (the node needs a public subnet, and a subnet is regional on every cloud)."""
    return region_config.deployable_regions(cloud)


def _node_regions_by_cloud() -> dict:
    """Deployable regions for every cloud at once, so the deploy form can repopulate
    its region list the instant the cloud dropdown changes — without a round trip that
    would leave the previous cloud's regions selectable in the meantime."""
    from ..services import managed_node_service
    out = {}
    for c in managed_node_service.CLOUDS:
        try:
            out[c] = region_config.deployable_regions(c)
        except Exception:  # noqa: BLE001 — a cloud with no config contributes nothing
            out[c] = []
    return out


@router.post("/rancher/deploy", response_model=DeployContainerResponse)
def deploy_rancher_node(
    req: RancherDeployRequest = RancherDeployRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deploy (or reuse) the Rancher management node. Enqueues a durable
    `rancher_node_deploy` job (VM boot + Rancher bootstrap can take minutes);
    follow progress at /jobs/{job_id}. Deploy-time PRA choices (Web Jump + Jump
    Group / Jumpoint / Vault Account Group) ride the job metadata; anything omitted
    falls back to Settings."""
    from ..services import config_service, managed_node_service

    cloud = _require_node_cloud(managed_node_service.RANCHER, req.cloud or "")
    if not config_service.get("rancher_bootstrap_password"):
        raise HTTPException(
            status_code=400,
            detail="Set a Rancher bootstrap password in Settings → Kubernetes before deploying.")
    # Only carry fields the operator actually set, so blanks fall back to config.
    meta: dict = {"cloud": cloud, "web_jump_enabled": bool(req.web_jump_enabled),
                  "recreate": bool(req.recreate)}
    if req.region:
        if not region_catalog.validate(cloud, req.region):
            raise HTTPException(
                status_code=400, detail=f"Invalid {cloud.upper()} region: {req.region!r}")
        meta["region"] = region_catalog.normalize(cloud, req.region)
    if req.zone:
        # Zones are a GCP concept in this shape: on AWS the subnet pins the AZ, and
        # Azure has none. Rejecting rather than ignoring it keeps a stale form field
        # from looking like it took effect.
        if cloud != "gcp":
            raise HTTPException(
                status_code=400,
                detail=f"A zone can only be chosen on GCP, not on {cloud.upper()}.")
        if not region_catalog.validate_zone(req.zone):
            raise HTTPException(status_code=400, detail=f"Invalid GCP zone: {req.zone!r}")
        zone = region_catalog.normalize("gcp", req.zone)
        # A zone must sit inside the chosen region (when a region was also given).
        if meta.get("region") and not region_config.zone_in_region(zone, meta["region"]):
            raise HTTPException(
                status_code=400,
                detail=f"Zone {zone!r} is not in region {meta['region']!r}.")
        meta["zone"] = zone
    if req.jump_group:
        meta["jump_group"] = req.jump_group.strip()
    if req.jumpoint_name:
        meta["jumpoint_name"] = req.jumpoint_name.strip()
    if req.vault_account_group_id:
        meta["vault_account_group_id"] = int(req.vault_account_group_id)
    job = job_service.create_job(
        db, job_type="rancher_node_deploy", created_by=current_user.username, metadata=meta)
    return DeployContainerResponse(
        job_id=job.id, status="pending", message="Deploying the Rancher management node…")


@router.post("/rancher/{name}/stop", response_model=DeployContainerResponse)
def stop_rancher_node(
    name: str,
    zone: str = Query("", description="GCE zone / AZ (blank → the node's recorded zone)"),
    cloud: str = Query("", description="Cloud the node is in (blank → the recorded one)"),
    force: bool = Query(False, description="Tear down even if clusters are still imported"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Tear down the Rancher node (VM + ingress rule) and clean up Entitle / PRA /
    config. Enqueues a durable `rancher_node_teardown` job. Refuses (unless
    `force`) while clusters are still imported."""
    from ..services import managed_node_service
    node_cloud = _require_node_cloud(managed_node_service.RANCHER, cloud)
    job = job_service.create_job(
        db, job_type="rancher_node_teardown", created_by=current_user.username,
        metadata={"name": name, "zone": zone, "cloud": node_cloud, "force": force})
    return DeployContainerResponse(
        job_id=job.id, status="pending", message=f"Tearing down Rancher node '{name}'…")


@router.post("/rancher/import", response_model=RancherImportResponse)
async def import_cluster_into_rancher(
    req: RancherImportRequest,
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Create an imported cluster in Rancher and return the registration manifest
    URL + the `kubectl apply` command to run against the target cluster. The
    cattle-cluster-agent dials OUT to the public node, so private clusters on any
    cloud / on-prem work as long as they have egress."""
    from ..services import rancher_service
    from ..services.rancher_service import RancherError, RancherNotConfigured

    try:
        cluster_id, manifest_url = await rancher_service.create_import_cluster_direct(name=req.name)
    except RancherNotConfigured as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except RancherError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return RancherImportResponse(
        cluster_id=cluster_id, manifest_url=manifest_url,
        apply_command=f"kubectl apply -f {manifest_url}")


# ── Managed Portainer node (Portainer CE container on GCE COS) ───────────────
# These are the DEPLOY-side routes for a dashboard-managed Portainer server. The
# /endpoints, /{container_id} and /stacks routes above talk to whatever Portainer
# is configured — a managed node once deployed, or the operator's own server.
# Paths are nested under /portainer/node/ so they can't collide with those.

@router.get("/portainer/node", response_model=PortainerNodeResponse)
async def get_portainer_node(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """List the managed Portainer server instance(s) (purpose=portainer, in whichever
    cloud hosts the node) and report whether a deploy is possible + the pinned URL."""
    from ..services import config_service, managed_node_service
    from ..services.gcp_service import GCPError

    spec = managed_node_service.PORTAINER
    cloud = managed_node_service.node_cloud(spec)
    placement = _safe_placement(cloud, spec)
    account = placement.get("account", "")
    # A deploy needs nothing but a configured cloud — unlike Rancher there's no
    # bootstrap password to pre-set; the admin credential is generated at first-run.
    configured = bool(account)
    server_url = config_service.get("portainer_url") or ""
    token_configured = bool(config_service.get("portainer_pat"))
    # How to log in. An AUTO-GENERATED admin password is echoed (the operator has no
    # other way to learn it — accepted trade-off, same as Rancher); an operator-set
    # one is only named, never echoed.
    login_hint = ""
    if token_configured:
        if config_service.get_bool("portainer_admin_password_generated", False):
            pw = config_service.get("portainer_admin_password") or ""
            login_hint = (f"Log in as admin / {pw}  (auto-generated — "
                          f"change it in Portainer after first login).")
        elif config_service.get("portainer_admin_password"):
            login_hint = "Log in as admin with your configured Portainer admin password."
    if not account:
        # Not configured yet — return an empty, not-configured shell (no 503, so the
        # tab can render the setup card).
        return PortainerNodeResponse(nodes=[], cloud=cloud, account="", project_id="",
                                     count=0, configured=False,
                                     server_url=server_url, token_configured=token_configured)
    try:
        raw = await managed_node_service.list_nodes(cloud, spec, placement)
    except (GCPError, managed_node_service.ManagedNodeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    nodes = [
        PortainerNodeInfo(
            name=i.get("name", ""), cloud=cloud, zone=i.get("zone", ""),
            status=i.get("status", "UNKNOWN"), machine_type=i.get("machine_type", ""),
            image=i.get("image", ""), internal_ip=i.get("internal_ip", ""),
            external_ip=i.get("external_ip", ""), url=i.get("url", ""),
            created_at=i.get("created_at"),
        )
        for i in raw
    ]
    data_disk_enabled = config_service.get_bool("portainer_data_disk_enabled", False)
    node_name = placement.get("name", "")
    return PortainerNodeResponse(
        nodes=nodes, cloud=cloud, account=account,
        project_id=account if cloud == "gcp" else "",
        count=len(nodes), configured=configured,
        server_url=server_url, token_configured=token_configured, login_hint=login_hint,
        data_disk_enabled=data_disk_enabled,
        data_disk_name=f"{node_name}-data" if data_disk_enabled else "",
        stale_edge_keys=portainer_edge_service.stale_keys_warning(raw))


@router.get("/portainer/node/firewall")
async def get_portainer_node_firewall(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """Read-only breakdown of the Portainer node's firewall source set: the manual
    CIDRs, the auto-discovered dashboard egress IP, and the effective merged
    allow-list (tcp 9443/8000) — so the operator can see which sources reach it."""
    from ..services import portainer_node_service
    return portainer_node_service.firewall_status()


@router.post("/portainer/node/firewall")
async def reapply_portainer_node_firewall(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Re-detect the dashboard's egress address and re-apply the node's ingress rule.

    The deploy configures the firewall from ONE egress detection and never revisits
    it, so the rule ages out from under a node that is running perfectly well: the
    worker is rescheduled behind a different SNAT address, a proxy pool picks another
    one, a gateway comes back with a new IP, or the rule is deleted by hand. Every
    caller then renders the same unhelpful thing — "unreachable" — and the only cure
    used to be a redeploy.

    Minting a token repairs this on its own way past, but that only helps when the
    thing failing is a mint. This is the repair on its own, for the Containers tab
    listing environments, an Edge registration, or a Web Jump.

    Safe to click on a healthy node: the per-cloud apply is idempotent, and
    fail-closed is preserved — an empty merged set still removes the rule rather than
    leaving a stale one behind. Returns the new breakdown plus what changed."""
    from ..services import portainer_node_service

    try:
        return await portainer_node_service.reapply_firewall(db)
    except Exception as exc:  # noqa: BLE001 — every cloud raises its own type here
        logger.exception("Re-applying the Portainer node's ingress failed")
        raise HTTPException(
            status_code=502,
            detail=f"Could not re-apply the Portainer node's ingress rule: {exc}")


@router.get("/portainer/node/deploy-options")
async def get_portainer_node_deploy_options(
    current_user: User = Depends(require_permission("containers", "read")),
):
    """Deploy-form options for the Portainer node: the clouds it can be hosted on and
    the regions available in each (the default plus every region with a configured
    subnet — the node needs a public subnet, which is regional on every cloud), plus
    the PRA pickers (Asset Groups, Jumpoints, Vault account groups; best-effort).
    ``configured`` is false when PRA OAuth isn't set, so the form shows a note instead
    of empty dropdowns. Same payload shape as /api/containers/rancher/pra-options.

    ``web_jump_enabled`` is the CONFIGURED default for the per-deploy checkbox — see
    that endpoint for why a form with nothing to seed from silently opted out."""
    from ..services import config_service, managed_node_service, pra_api_service
    pickers = await pra_api_service.list_pickers()
    cloud = managed_node_service.node_cloud(managed_node_service.PORTAINER)
    return {
        "configured": pra_api_service.configured(),
        "cloud": cloud,
        "clouds": list(managed_node_service.CLOUDS),
        "regions": _node_deploy_regions(cloud),
        "regions_by_cloud": _node_regions_by_cloud(),
        "web_jump_enabled": config_service.get_bool("portainer_ui_web_jump_enabled", False),
        **pickers,
    }


@router.post("/portainer/node/deploy", response_model=DeployContainerResponse)
def deploy_portainer_node(
    req: PortainerDeployRequest = PortainerDeployRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deploy (or reuse) the managed Portainer server. Enqueues a durable
    `portainer_node_deploy` job (VM boot + first-run bootstrap can take minutes);
    follow progress at /jobs/{job_id}. On success the job writes portainer_url +
    portainer_pat, so the Containers tab starts working with no manual setup."""
    from ..services import managed_node_service

    cloud = _require_node_cloud(managed_node_service.PORTAINER, req.cloud or "")
    # Only carry fields the operator actually set, so blanks fall back to config.
    meta: dict = {"cloud": cloud, "web_jump_enabled": bool(req.web_jump_enabled)}
    if req.region:
        if not region_catalog.validate(cloud, req.region):
            raise HTTPException(
                status_code=400, detail=f"Invalid {cloud.upper()} region: {req.region!r}")
        meta["region"] = region_catalog.normalize(cloud, req.region)
    if req.zone:
        # Zones are a GCP concept in this shape: on AWS the subnet pins the AZ, and
        # Azure has none. Rejecting rather than ignoring it keeps a stale form field
        # from looking like it took effect.
        if cloud != "gcp":
            raise HTTPException(
                status_code=400,
                detail=f"A zone can only be chosen on GCP, not on {cloud.upper()}.")
        if not region_catalog.validate_zone(req.zone):
            raise HTTPException(status_code=400, detail=f"Invalid GCP zone: {req.zone!r}")
        zone = region_catalog.normalize("gcp", req.zone)
        # A zone must sit inside the chosen region (when a region was also given).
        if meta.get("region") and not region_config.zone_in_region(zone, meta["region"]):
            raise HTTPException(
                status_code=400,
                detail=f"Zone {zone!r} is not in region {meta['region']!r}.")
        meta["zone"] = zone
    if req.jump_group:
        meta["jump_group"] = req.jump_group.strip()
    if req.jumpoint_name:
        meta["jumpoint_name"] = req.jumpoint_name.strip()
    if req.vault_account_group_id:
        meta["vault_account_group_id"] = int(req.vault_account_group_id)
    job = job_service.create_job(
        db, job_type="portainer_node_deploy", created_by=current_user.username, metadata=meta)
    return DeployContainerResponse(
        job_id=job.id, status="pending", message="Deploying the managed Portainer server…")


@router.post("/portainer/node/{name}/stop", response_model=DeployContainerResponse)
def stop_portainer_node(
    name: str,
    zone: str = Query("", description="GCE zone / AZ (blank → the node's recorded zone)"),
    cloud: str = Query("", description="Cloud the node is in (blank → the recorded one)"),
    delete_data_disk: bool = Query(
        False, description="Also delete the persistent data disk (irreversible)"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Tear down the Portainer node (VM + ingress rule) and clear the URL config.
    Enqueues a durable `portainer_node_teardown` job.

    Without a persistent data disk the node is EPHEMERAL and this discards all
    Portainer state (users, environments, settings). With one, the state survives and
    the next deploy reattaches it — unless `delete_data_disk` is set, which is the one
    irreversible part of a teardown."""
    from ..services import managed_node_service
    node_cloud = _require_node_cloud(managed_node_service.PORTAINER, cloud)
    job = job_service.create_job(
        db, job_type="portainer_node_teardown", created_by=current_user.username,
        metadata={"name": name, "zone": zone, "cloud": node_cloud,
                  "delete_data_disk": bool(delete_data_disk)})
    return DeployContainerResponse(
        job_id=job.id, status="pending", message=f"Tearing down Portainer node '{name}'…")


# ── Just-in-time Portainer access (the Entitle adapter) ──────────────────────
# Portainer has no Entitle connector at all, so the portainer_access Cloud Function is
# the only route to JIT access for it. These three routes are the supported way to get
# one: the adapter reads its target from its own environment, so a hand-deploy from the
# Cloud Functions form that named the wrong Portainer cannot be corrected afterwards.
# See services/portainer_adapter_service.py.


def _require_function_write(user: User) -> None:
    """Deploying the portainer_access adapter is the ``cloud_function:write`` grant.

    The pairing writes a ``cloud_functions`` row and runs a real Terraform apply — the
    same thing ``POST /api/functions`` does, and that route requires this scope.
    Without this check a holder of ``containers:write`` alone would have a way around
    it. Same shape and reasoning as ``cloud_databases._require_function_write``: admins
    pass.
    """
    if getattr(user, "is_effective_admin", False):
        return
    perms = user.effective_permissions_dict or {}   # an empty map grants nothing
    if "write" not in perms.get("cloud_function", []):
        raise HTTPException(
            status_code=403,
            detail="The 'cloud_function:write' permission is required — the adapter is "
                   "a Cloud Function.")


@router.get("/portainer/adapter", response_model=PortainerAdapterResponse)
def get_portainer_adapter(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "read")),
):
    """State of the Portainer page's just-in-time access card: whether an adapter can
    be deployed (and if not, why), and the deployed one's endpoint, target and Entitle
    integration id.

    Deliberately cloud-free so the card can poll it — ``viable`` comes from the same
    ``ineligible_reason`` the pair endpoint checks, so the button can never offer what
    the endpoint refuses."""
    from ..services import portainer_adapter_service
    return PortainerAdapterResponse(**portainer_adapter_service.status(db))


@router.post("/portainer/adapter-pair", response_model=DeployContainerResponse,
             status_code=202)
async def pair_portainer_adapter(
    req: PortainerAdapterPairRequest = PortainerAdapterPairRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Deploy the ``portainer_access`` adapter beside the configured Portainer and
    register it in Entitle, so Portainer team access becomes requestable.

    Async — enqueues a ``portainer_adapter_pair`` job that stages the API token in the
    cloud's own secret store, deploys the function, opens the node firewall to it and
    registers it; open the job for status/error.

    The adapter is deployed **ARMED** (``FN_PORTAINER_DRY_RUN=0``): an Entitle grant
    against it creates and deletes real Portainer accounts. That is the point of the
    button, and a silently no-op adapter is the worse surprise.

    Pre-flighted here rather than in the job so an impossible pairing fails at the
    click. Mirrors the ``adapter-pair`` endpoint on the Databases page."""
    from ..services import portainer_adapter_service as adapter

    _require_function_write(current_user)
    try:
        await adapter.preflight(cloud=req.cloud or "", region=req.region or "",
                                network_mode=req.network_mode or "")
    except adapter.AdapterPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    # Refuse rather than redeploy: cloud_function_service.deploy does not look the name
    # up and every deploy starts from an empty Terraform directory, so a second pairing
    # leaves a duplicate row wedged in 'deploying' behind an "already exists" apply
    # failure. Checked again in the job, which is minutes later.
    existing = adapter.find_adapter(db)
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=f"Portainer already has the adapter function "
                   f"{adapter.adapter_name()!r} ({existing.status}) — remove it first, "
                   f"or delete it on the Cloud Functions page.")
    try:
        result = adapter.start_pairing(
            db, created_by=current_user.username, cloud=req.cloud or "",
            region=req.region or "", network_mode=req.network_mode or "",
            dry_run=bool(req.dry_run))
    except adapter.AdapterPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return DeployContainerResponse(
        job_id=result["job_id"], status="pending",
        message="Deploying the Portainer Entitle adapter…")


@router.post("/portainer/adapter-retire", response_model=DeployContainerResponse,
             status_code=202)
def retire_portainer_adapter(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "delete")),
):
    """Remove the Portainer Entitle adapter: deregister the integration, destroy the
    function, retire its staged API token and drop its range from the node firewall.

    Async — enqueues a ``portainer_adapter_pair`` job in the retire direction.
    Unconditional by design: an adapter that should not have been deployed is exactly
    the one that most needs removing."""
    from ..services import portainer_adapter_service as adapter

    _require_function_write(current_user)
    result = adapter.start_retire(db, created_by=current_user.username)
    return DeployContainerResponse(
        job_id=result["job_id"], status="pending",
        message="Removing the Portainer Entitle adapter…")


# ── The stored API token ─────────────────────────────────────────────────────
# Everything that talks to Portainer from here — the Containers tab, the Edge
# registration, the JIT adapter — authenticates with the one API token in
# `portainer_pat`, and Portainer shows a token's value exactly once. These two routes
# are the supported ways to put a working one in place without a node redeploy:
# mint a new one, or push the one already stored to the deployed adapter.


@router.post("/portainer/token", response_model=PortainerTokenResponse)
async def mint_portainer_token(
    req: PortainerTokenRequest = PortainerTokenRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Mint a Portainer API token and store it, then hand it to the paired adapter.

    The dashboard signs in to Portainer as the admin (which yields a short-lived JWT)
    and uses that session to mint a non-expiring API token. The JWT is a means and is
    never stored: it expires in hours, and neither this dashboard nor the adapter can
    refresh one on an integration's behalf, so an integration holding a JWT would
    work today and 401 tomorrow.

    Re-staging is part of the same click on purpose. A minted token that only reached
    ``app_config`` fixes the Containers tab and leaves the adapter — the caller most
    likely to be failing — holding the old one, with no sign anything is out of step.
    A re-stage failure does not lose the token: it is stored first and the response
    says which half did not happen.

    On a MANAGED node the ingress is managed here as well: a dropped connect (the
    node's allow-list still naming an egress address the dashboard has since moved
    off) re-admits the current one and mints again, rather than reporting a
    ConnectTimeout whose only cure used to be redeploying the node.
    """
    from ..services import portainer_adapter_service as adapter
    from ..services import portainer_node_service, portainer_service

    try:
        minted = await portainer_node_service.mint_api_token(
            username=req.username or "", password=req.password or "",
            description=req.description or "", db=db)
    except portainer_service.PortainerNotConfigured as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except portainer_service.PortainerError as exc:
        raise HTTPException(status_code=502, detail=str(exc))

    staged: dict = {"restaged": False, "note": ""}
    try:
        staged = await adapter.restage_pat(db)
    except Exception as exc:  # noqa: BLE001 — the token IS minted and stored
        logger.warning("Portainer token minted but not staged to the adapter: %s", exc)
        staged = {"restaged": False, "note": (
            f"The token is stored, but the adapter's copy was not updated: {exc}")}
    return PortainerTokenResponse(
        token_configured=True, url=minted["url"], username=minted["username"],
        description=minted["description"], restaged=bool(staged.get("restaged")),
        restarted=bool(staged.get("restarted")), note=staged.get("note") or "")


@router.post("/portainer/token/stage", response_model=PortainerTokenResponse)
async def stage_portainer_token(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Push the token already in ``portainer_pat`` to the deployed adapter's copy.

    For the case where the dashboard's own token is fine — the Containers tab lists
    environments — and only the function's staged copy is stale. Minting a new token
    would work too, but it invalidates nothing and leaves an extra live token behind
    in Portainer for no reason.
    """
    from ..services import config_service
    from ..services import portainer_adapter_service as adapter

    if not (config_service.get("portainer_pat") or "").strip():
        raise HTTPException(
            status_code=400,
            detail="No Portainer API token is stored, so there is nothing to stage. "
                   "Mint one first.")
    try:
        staged = await adapter.restage_pat(db)
    except adapter.AdapterPairingError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return PortainerTokenResponse(
        token_configured=True, restaged=bool(staged.get("restaged")),
        restarted=bool(staged.get("restarted")), note=staged.get("note") or "")


# ── Bundle import ────────────────────────────────────────────────────────────
# The bundle is produced by `python -m web_dashboard.scripts.portainer_migrate` on
# the operator's machine. It arrives as base64-in-JSON rather than multipart because
# that is the one file-upload shape this app already has (see api/storage.py) — and
# unlike a Portainer .tar.gz, a bundle is small, structured and free of credentials.

#: Hard cap on a decoded bundle. This app has no request-body limit anywhere and its
#: rate limiter is inert, so an unbounded base64 body would be held in RAM twice and
#: then written into a job row. A real bundle is tens of KB; 5 MiB is generous.
_MAX_BUNDLE_BYTES = 5 * 1024 * 1024


@router.post("/portainer/import", response_model=DeployContainerResponse)
def import_portainer_bundle(
    req: PortainerImportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Merge a Portainer migration bundle into the configured Portainer.

    Validates the bundle synchronously — a bad file should be a 400 the operator sees
    immediately, not a failed job — then enqueues a durable `portainer_import`.

    This never creates environment connections: the bundle records them for reference
    only, because they address a local Docker socket or a LAN host this deployment
    cannot route to. Pass `endpoint_id` to also deploy the bundle's stacks onto an
    environment that already exists.
    """
    if not config_service.get("portainer_url"):
        raise HTTPException(
            status_code=503,
            detail="No Portainer server is configured. Deploy a managed node, or set "
                   "the URL and API token in Settings → Containers.")
    try:
        raw = base64.b64decode(req.content_b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="content_b64 is not valid base64.")
    if len(raw) > _MAX_BUNDLE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"That bundle is {len(raw) // 1024} KiB; the limit is "
                   f"{_MAX_BUNDLE_BYTES // 1024} KiB. A migration bundle should be far "
                   f"smaller — check you did not upload a Portainer .tar.gz backup, "
                   f"which cannot be imported directly.")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=400,
            detail="That file is not a JSON migration bundle. A Portainer .tar.gz "
                   "backup cannot be imported directly — open it with a throwaway "
                   "Portainer and export a bundle first (see the Portainer docs page).")
    problems = portainer_bundle.validate(doc)
    if problems:
        raise HTTPException(status_code=400,
                            detail="This bundle cannot be imported: " + "; ".join(problems))

    meta: dict = {"bundle": doc}
    if req.endpoint_id:
        meta["endpoint_id"] = int(req.endpoint_id)
    job = job_service.create_job(
        db, job_type="portainer_import", created_by=current_user.username, metadata=meta)
    summary = portainer_import_service.summarize(doc)
    return DeployContainerResponse(
        job_id=job.id, status="pending",
        message=f"Importing {summary['total']} object(s) into Portainer…")


# ── Edge agent registration ──────────────────────────────────────────────────

@router.post("/portainer/edge-endpoint", response_model=PortainerEdgeResponse)
async def register_portainer_edge_endpoint(
    req: PortainerEdgeRequest,
    current_user: User = Depends(require_permission("containers", "write")),
):
    """Register an Edge-agent environment and return the command that joins it.

    This is how a Docker host the dashboard cannot reach becomes a managed
    environment: the agent runs ON that host and polls OUT to the node's tunnel port
    (8000, already open in the node's firewall), so nothing inbound is needed.

    Inline rather than a job — two HTTP calls against a node we already hold a token
    for, with nothing to poll. The Edge key is shown ONCE, in this response: it is
    derived from the node's current URL, so it is never cached and a node whose
    external IP changes invalidates every key issued before the change.
    """
    try:
        return PortainerEdgeResponse(
            **await portainer_edge_service.register(
                req.name, image=req.agent_image or "",
                checkin_interval=req.checkin_interval
                or portainer_edge_service.DEFAULT_CHECKIN_INTERVAL))
    except PortainerNotConfigured as exc:
        raise HTTPException(
            status_code=503,
            detail={"code": "portainer_not_configured", "message": str(exc)})
    except PortainerError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
