"""
Pydantic models for the Containers (Portainer CE) section.
"""
from typing import Optional
from pydantic import BaseModel


class PortainerEndpoint(BaseModel):
    id: int
    name: str
    url: str
    status: int  # 1=up, 2=down


class PortainerEndpointList(BaseModel):
    endpoints: list[PortainerEndpoint]


class ContainerInfo(BaseModel):
    id: str           # full 64-char container ID
    short_id: str     # first 12 chars
    names: list[str]  # Docker names (usually ["/name"])
    image: str
    status: str       # human-readable e.g. "Up 2 hours", "Exited (0) 3 minutes ago"
    state: str        # "running" | "exited" | "paused" | "created" | ...
    ports: list[str]  # formatted "0.0.0.0:8080->80/tcp"
    created: int      # unix timestamp


class ContainerListResponse(BaseModel):
    containers: list[ContainerInfo]
    count: int


class PortMapping(BaseModel):
    host: int
    container: int
    protocol: str = "tcp"


class EnvVar(BaseModel):
    key: str
    value: str


class DeployContainerRequest(BaseModel):
    endpoint_id: int
    name: str
    image: str                          # "nginx:latest" or "registry.example.com/app:v1"
    ports: list[PortMapping] = []
    env: list[EnvVar] = []
    restart_policy: str = "unless-stopped"


class DeployContainerResponse(BaseModel):
    job_id: str
    status: str
    message: str


class StackInfo(BaseModel):
    id: int
    name: str
    status: int      # 1=active, 2=inactive
    type: int        # 1=swarm, 2=standalone compose
    endpoint_id: int


class StackListResponse(BaseModel):
    stacks: list[StackInfo]
    count: int


class DeployStackRequest(BaseModel):
    endpoint_id: int
    name: str
    compose_content: str
    env: list[EnvVar] = []


class GrafanaEntitleRequest(BaseModel):
    """Deploy a Grafana stack on a Portainer environment and register it in Entitle."""
    endpoint_id: int
    public_host: str            # bare hostname/IP Entitle dials (or the agent reaches)
    stack_name: str = "grafana-entitle"
    port: int = 3000
    private: bool = False       # True = through the Entitle agent, no direct dial


class SqlServerEntitleRequest(BaseModel):
    """Deploy a SQL Server stack on a Portainer environment and register it in Entitle."""
    endpoint_id: int
    public_host: str
    stack_name: str = "sqlserver-entitle"
    port: int = 1433
    private: bool = False
    eula_accepted: bool = False   # the operator's own acceptance; never defaulted true


class DeployStackResponse(BaseModel):
    job_id: str
    status: str
    message: str


class DeployComposeRequest(BaseModel):
    """Deploy a Docker Compose file (referenced from the storage backend) to a
    cloud container runtime — ECS Fargate, ACI container group, or GCE COS."""
    provider: str                       # "ecs" | "aci" | "gce"
    name: str                           # deployment name (task family / group / instance)
    compose_backend: str                # storage backend the compose file lives in
    compose_file: str                   # filename within that backend (.yml/.yaml)
    cpu: Optional[float] = None         # optional task/container CPU override (vCPU)
    memory_mb: Optional[int] = None     # optional task/container memory override (MiB)
    overrides: dict = {}                # optional target overrides (cluster/subnet/zone/…)


class ContainerActionResponse(BaseModel):
    ok: bool
    message: str


class ECSTaskInfo(BaseModel):
    task_arn: str
    task_id: str           # short UUID at end of ARN
    cluster: str
    task_definition: str   # "family:revision"
    last_status: str       # RUNNING | STOPPED | PENDING | DEPROVISIONING
    desired_status: str
    containers: list[str]  # "name (image)" strings
    started_at: Optional[str] = None
    stopped_at: Optional[str] = None
    cpu: str = ""
    memory: str = ""


class ECSTaskListResponse(BaseModel):
    tasks: list[ECSTaskInfo]
    cluster: str
    count: int


class ACIContainerInstanceInfo(BaseModel):
    container_group_id: str
    container_group_name: str
    resource_group: str
    state: str                    # Running, Stopped, Succeeded, Failed, etc.
    os_type: str = "Linux"        # Linux | Windows
    cpu: float = 0.0
    memory: float = 0.0
    containers: list[str] = []    # "name (image)" strings
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    restart_policy: str = "OnFailure"


class ACIContainerListResponse(BaseModel):
    containers: list[ACIContainerInstanceInfo]
    resource_group: str
    count: int


# ── GCP Jumpoint container instances (COS on GCE) ───────────────────────────

class GCEJumpointInfo(BaseModel):
    name: str
    zone: str
    status: str  # RUNNING | TERMINATED | STOPPING | PROVISIONING | ...
    machine_type: str = ""
    image: str = ""
    internal_ip: str = ""
    external_ip: str = ""
    created_at: Optional[str] = None


class GCEJumpointListResponse(BaseModel):
    instances: list[GCEJumpointInfo]
    project_id: str
    count: int


# ── GCP Cloud Run runner jobs (Ansible / promote / k8s) ─────────────────────

class CloudRunJobInfo(BaseModel):
    name: str
    region: str
    purpose: str = ""       # ansible-runner | promote-runner | k8s-runner
    image: str = ""
    status: str = ""        # RUNNING | PENDING (finished jobs are not listed)
    created_at: Optional[str] = None


class CloudRunJobListResponse(BaseModel):
    jobs: list[CloudRunJobInfo]
    project_id: str
    count: int


# ── GCP Rancher management node (COS on GCE) ────────────────────────────────

class RancherNodeInfo(BaseModel):
    name: str
    cloud: str = "gcp"     # which cloud the node is in (aws|azure|gcp)
    zone: str              # GCE zone / AWS AZ / Azure location the node landed in
    status: str  # RUNNING | TERMINATED | STOPPING | PROVISIONING | ...
    machine_type: str = ""
    image: str = ""
    internal_ip: str = ""
    external_ip: str = ""
    url: str = ""          # https://<external_ip>
    created_at: Optional[str] = None


class RancherNodeResponse(BaseModel):
    nodes: list[RancherNodeInfo]
    cloud: str = "gcp"     # the cloud the node is hosted on
    account: str = ""      # cloud-neutral "where": GCP project / AWS account region scope / Azure subscription
    # Legacy alias for `account`, kept because the Containers page still reads it.
    # Blank on a non-GCP node rather than misreporting a project that doesn't exist.
    project_id: str
    count: int
    configured: bool       # node cloud credentials + bootstrap password present
    server_url: str = ""   # the pinned rancher_server_url (if the node is bootstrapped)
    login_hint: str = ""   # how to log in (username + which configured password); never the secret itself
    # Entitle registration state, for the node row's Register / Deregister actions.
    # Rancher has a NATIVE Entitle connector, so unlike Portainer there is no Cloud
    # Function in the picture -- these three describe an integration the dashboard
    # creates directly. Same pair of names PortainerAdapterResponse uses, so the two
    # Entitle controls on this page read alike.
    entitle_enabled: bool = False        # entitle_registration_enabled
    # entitle_rancher_integration_id. Blank = not registered, and the Register action
    # is gated on that blank: register_rancher_in_entitle is NOT idempotent -- a second
    # register overwrites entitle_rancher_tfstate and leaves the first integration
    # alive in Entitle, where deregister can no longer reach it.
    entitle_integration_id: str = ""
    # Whether the CALLER may act. The register route lives on the k8s router and wants
    # `k8s:write`, while every other control on this tab is `containers:*` -- so this
    # is computed server-side rather than letting a containers-only user click a button
    # that can only 403.
    entitle_can_register: bool = False
    # Entitle's own egress ranges, which the node firewall is opened to while a
    # directly-registered integration exists. Empty means UNKNOWN, not "none needed":
    # registration talks to Entitle's API rather than to the node, so it succeeds
    # either way and an empty list is a grant that will time out.
    entitle_source_cidrs: list[str] = []
    # Agent-brokered mode. Entitle reaches the node from inside instead, so the ranges
    # above are neither needed nor added — which makes an empty list fine here and a
    # problem otherwise, and the card has to tell those apart.
    entitle_private: bool = False


class RancherDeployRequest(BaseModel):
    # Deploy-time cloud pick. Blank → the persisted node cloud (gcp for installs that
    # predate this field). Rancher is a SINGLE management plane, so choosing a
    # different cloud RELOCATES the node rather than adding a second one.
    cloud: Optional[str] = None              # aws | azure | gcp
    # Deploy-time region pick (multi-region). Blank → the persisted node region, else
    # the configured default. zone is optional within the region (blank → the region's
    # first available zone, with same-region capacity fallback) and is GCP-only —
    # on AWS the subnet pins the AZ and Azure has no zone in this shape.
    region: Optional[str] = None             # region for the Rancher node
    zone: Optional[str] = None               # optional GCP zone within `region`
    # Deploy-time PRA choices (parity with DB/VM deploys). All optional — omitted
    # fields fall back to Settings/config. jump_group + jumpoint by NAME, vault
    # account group by numeric id (the list_pickers() contract).
    web_jump_enabled: bool = False           # broker the Rancher UI via a PRA Web Jump
    jump_group: Optional[str] = None         # PRA Asset Group name
    jumpoint_name: Optional[str] = None      # PRA Jumpoint name
    vault_account_group_id: Optional[int] = None  # PRA Vault account group for the admin credential
    # Replace a live node whose container was launched with different arguments (the
    # certificate domain is the one that changes them today). A deploy REUSES a
    # running node, and the container's arguments are fixed at first boot, so without
    # this such a change cannot take effect. Off by default because the replacement
    # wipes Rancher's state -- it lives inside the container, with no volume -- so
    # imported clusters must be re-imported. The deploy refuses and says so rather
    # than assuming consent; this is that consent.
    recreate: bool = False                   # replace the node if its container arguments changed


class RancherImportRequest(BaseModel):
    name: str              # cluster name to create in Rancher


class RancherImportResponse(BaseModel):
    cluster_id: str
    manifest_url: str
    apply_command: str     # kubectl apply -f <manifest_url> (run against the target cluster)


# ── Managed Portainer CE server (COS on GCE) ────────────────────────────────

class PortainerNodeInfo(BaseModel):
    name: str
    cloud: str = "gcp"     # which cloud the node is in (aws|azure|gcp)
    zone: str              # GCE zone / AWS AZ / Azure location the node landed in
    status: str  # RUNNING | TERMINATED | STOPPING | PROVISIONING | ...
    machine_type: str = ""
    image: str = ""
    internal_ip: str = ""
    external_ip: str = ""
    url: str = ""          # https://<external_ip>:9443
    created_at: Optional[str] = None


class PortainerNodeResponse(BaseModel):
    nodes: list[PortainerNodeInfo]
    cloud: str = "gcp"     # the cloud the node is hosted on
    account: str = ""      # cloud-neutral "where": GCP project / AWS account / Azure subscription
    # Legacy alias for `account`, kept because the Containers page still reads it.
    project_id: str
    count: int
    configured: bool       # node cloud credentials present (all a deploy needs — no pre-set secret)
    server_url: str = ""   # the pinned portainer_url (if a node is deployed)
    token_configured: bool = False  # a portainer_pat is stored, so the Containers tab can talk to it
    login_hint: str = ""   # how to log in; the auto-generated password is echoed, an operator-set one never is
    # Durable state. The teardown confirmation has to differ on this: with a data disk
    # the users/environments/settings SURVIVE, without one they are gone for good.
    data_disk_enabled: bool = False  # /data is on a persistent disk that outlives the VM
    data_disk_name: str = ""         # that disk's name (blank when durable state is off)
    # Set when the stored URL no longer matches the running node: Edge keys are derived
    # from the node URL, so every agent joined before the change has stopped checking in.
    stale_edge_keys: str = ""


class PortainerDeployRequest(BaseModel):
    # Deploy-time cloud pick. Blank → the persisted node cloud (gcp for installs that
    # predate this field). One Portainer server manages many Docker hosts, so choosing
    # a different cloud RELOCATES the node rather than adding a second one.
    cloud: Optional[str] = None              # aws | azure | gcp
    # Deploy-time region pick (multi-region). Blank → the persisted node region, else
    # the configured default. zone is optional within the region (blank → the region's
    # first available zone, with same-region capacity fallback) and is GCP-only.
    region: Optional[str] = None             # region for the Portainer node
    zone: Optional[str] = None               # optional GCP zone within `region`
    # Deploy-time PRA choices (parity with the Rancher node). All optional — omitted
    # fields fall back to Settings/config. jump_group + jumpoint by NAME, vault
    # account group by numeric id (the list_pickers() contract).
    web_jump_enabled: bool = False           # broker the Portainer UI via a PRA Web Jump
    jump_group: Optional[str] = None         # PRA Asset Group name
    jumpoint_name: Optional[str] = None      # PRA Jumpoint name
    vault_account_group_id: Optional[int] = None  # PRA Vault account group for the admin credential


class PortainerAdapterPairRequest(BaseModel):
    """Deploy the ``portainer_access`` Entitle adapter beside the configured Portainer.

    All three fields are for the case where the dashboard did NOT deploy the Portainer
    it is pointed at: there is no node to take a placement from, and no way to know
    whether a VPC-attached function could reach it. For a managed node every field is
    ignored — the adapter has to sit in the node's own cloud and region to reach it
    over the VPC, and a picker that let an operator choose otherwise would only offer
    a deploy that fails every grant.
    """
    cloud: Optional[str] = None          # aws | azure | gcp
    region: Optional[str] = None         # region the adapter function runs in
    network_mode: Optional[str] = None   # public | vpc
    # Armed by default, deliberately: the button exists to make Portainer requestable,
    # and a silently no-op adapter is the worse surprise. Same call the Databases page
    # makes for db_grant.
    dry_run: bool = False


class PortainerAdapterResponse(BaseModel):
    """State of the Portainer page's just-in-time access card."""
    name: str = ""                       # the adapter's deterministic function name
    workload: str = ""
    viable: bool = False                 # the Deploy button's enabled state
    ineligible_reason: str = ""          # why it is not, in the operator's terms
    entitle_enabled: bool = False        # entitle_registration_enabled
    fn_id: str = ""                      # blank when no adapter is deployed
    status: str = ""                     # the CloudFunction row's status
    cloud: str = ""
    region: str = ""
    network_mode: str = ""
    invoke_url: str = ""                 # the endpoint Entitle calls
    entitle_integration_id: str = ""     # blank when the Entitle leg was skipped
    target_url: str = ""                 # the Portainer the adapter was told about
    dry_run: bool = True                 # unset FN_PORTAINER_DRY_RUN means dry run
    source_cidrs: list[str] = []         # ranges added to the node firewall for it
    # The node was relocated and the adapter was not: it is VPC-attached beside the
    # node, so it is left on a network the node has moved off. Its own field because
    # every other one here still reads healthy — see stranded_reason.
    stranded: bool = False
    stranded_reason: str = ""


class PortainerTokenRequest(BaseModel):
    """Mint a Portainer API token from the dashboard.

    Both credentials are optional and exist for a Portainer this dashboard did not
    deploy: a managed node's admin username is fixed and its password is already
    stored, so the normal call carries no body at all. A password sent here is used
    for the sign-in and is never written anywhere.
    """
    username: Optional[str] = None      # blank -> the managed node's "admin"
    password: Optional[str] = None      # blank -> the stored portainer_admin_password
    description: Optional[str] = None   # blank -> vm-dashboard-<unix>; must be unique


class PortainerTokenResponse(BaseModel):
    """What a mint / re-stage did. Never carries the token: Portainer shows it once
    and this dashboard is where it is kept, not something that hands it back out."""
    token_configured: bool = False
    url: str = ""
    username: str = ""
    description: str = ""               # the label the token carries in Portainer
    restaged: bool = False              # the adapter's own copy was updated too
    restarted: bool = False             # ...and the function was restarted to see it
    note: str = ""                      # when the new value takes effect, or why not


class PortainerEdgeRequest(BaseModel):
    """Register an Edge-agent environment on the configured Portainer."""
    name: str                                # environment name shown in Portainer
    agent_image: Optional[str] = None        # blank -> portainer/agent:latest
    checkin_interval: Optional[int] = None   # seconds; blank -> Portainer's default (5)


class PortainerEdgeResponse(BaseModel):
    """Everything needed to join the host, including the one-time Edge key.

    The key is derived from the node's CURRENT url and is never stored — a node whose
    external IP changes invalidates every key issued before the change.
    """
    endpoint_id: int
    name: str
    edge_id: str
    edge_key: str                            # shown once; not persisted anywhere
    server_url: str                          # the address the agent will dial
    tunnel_port: int                         # 8000, already open in the node firewall
    join_command: str                        # docker run ... to paste on the host


class PortainerImportRequest(BaseModel):
    """A Portainer migration bundle, produced by
    ``python -m web_dashboard.scripts.portainer_migrate export``.

    base64-in-JSON rather than multipart, matching the one upload shape this app
    already has (``api/storage.py``). The route enforces a size cap and validates the
    decoded document before queuing anything.
    """
    filename: str = ""                       # for the job result only; not trusted as a path
    content_b64: str                         # the bundle JSON, base64-encoded
    # Stacks are DEPLOYED, not stored — Portainer has no save-without-running call —
    # so they are skipped unless the operator names an environment that already
    # exists. Environment connections themselves are never imported.
    endpoint_id: Optional[int] = None        # target environment for the bundle's stacks
