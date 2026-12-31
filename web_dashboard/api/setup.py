"""
Setup wizard API.

POST /api/setup/complete   — initial setup, needs the one-time X-Setup-Token, errors if already done
PUT  /api/setup/config     — reconfigure, admin JWT required
GET  /api/setup/status     — {complete: bool, configured_keys: list (admin bearer only)}
GET  /api/setup/config     — current config with secrets redacted (admin JWT if setup done)
"""
import logging

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from pydantic import BaseModel, ValidationInfo, field_validator, model_validator

from ..services import notify_policy

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/setup", tags=["setup"])


# ── Pydantic models ───────────────────────────────────────────────────────────

class AdminSetup(BaseModel):
    username: str
    password: str


class AWSSetup(BaseModel):
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_region: str = "us-east-2"
    ec2_ssh_key_secret: str = ""
    ec2_ssm_instance_profile: str = ""
    # BeyondTrust Jumpoint Docker deploy key (used by ECS Jumpoint task launches).
    # Stored encrypted; resolved through whichever secrets backend the user picks.
    aws_ecs_docker_deploy_key: str = ""
    # Packer template archive (optional)
    packer_aws_s3_bucket: str = ""


class AzureSetup(BaseModel):
    azure_client_id: str = ""
    azure_client_secret: str = ""
    azure_tenant_id: str = ""
    azure_subscription_id: str = ""
    azure_resource_group: str = "dashboard-rg"
    azure_location: str = "centralus"
    # VNet/NSG lookup (defaults to azure_resource_group if blank)
    azure_vnet_resource_group: str = ""
    # Shared Image Gallery for private images (optional)
    azure_shared_image_gallery: str = ""
    azure_gallery_resource_group: str = ""
    # Key Vault for SSH key retrieval (optional)
    azure_key_vault_url: str = ""
    azure_ssh_keypair_secret_name: str = "azureVM-ssh-keypair"
    # Legacy single-purpose secret names (used as fallback if keypair secret unset)
    azure_ssh_key_secret_name: str = ""
    azure_ssh_private_key_secret_name: str = ""
    # Container Registry (optional) — for ACI Ansible / Jumpoint runner pulls.
    # Credentials are stored encrypted via config_service and resolved through
    # whichever secrets backend the user picked on /secrets.
    azure_acr_server: str = ""                                # e.g. myregistry.azurecr.io
    azure_ansible_aci_image: str = "chrweav/ansible-winrm:latest"
    azure_aci_jumpoint_image: str = "beyondtrust/sra-jumpoint:latest"
    azure_acr_username: str = ""
    azure_acr_password: str = ""
    # BeyondTrust Jumpoint Docker deploy key (used by ACI Jumpoint task launches).
    # Stored encrypted; resolved through whichever secrets backend the user picks.
    azure_aci_docker_deploy_key: str = ""
    # Optional: separate app registration for "Sign in with Microsoft"
    azure_oauth_client_id: str = ""
    azure_oauth_client_secret: str = ""
    azure_oauth_tenant_id: str = ""
    # Packer template archive (optional)
    packer_azure_storage_account: str = ""
    packer_azure_archive_container: str = "packer-templates"
    # Windows server builds: Entra ID join defaults + login groups (object ids, comma-separated)
    azure_windows_entra_join: bool = False
    azure_windows_entra_intune_enroll: bool = False
    azure_entra_vm_admin_group_ids: str = ""
    azure_entra_vm_user_group_ids: str = ""
    # AWS/GCP Windows servers: Entra join through Azure Arc
    windows_arc_entra_default: bool = False
    arc_resource_group: str = ""
    arc_location: str = ""


class AzureRegionConfig(BaseModel):
    """One region's Azure resource defaults (multi-region support, Follow-on 6 PR3).

    Stored as a value inside the ``azure_region_configs`` JSON map (keyed by
    location) via config_service — see services/region_config.py. Every field is
    optional; a blank field falls back to the matching flat key
    (``resource_group`` → ``azure_resource_group``, ``desktops_subnet_id`` →
    ``azure_desktops_subnet_id``, ``gallery_name`` → ``azure_shared_image_gallery``,
    …). The flat keys remain the source of truth for the default region
    (``azure_location``), so single-region installs are unchanged.
    """
    resource_group: str = ""
    vnet_resource_group: str = ""
    default_subnet_id: str = ""
    desktops_subnet_id: str = ""
    db_subnet_id: str = ""
    db_mysql_subnet_id: str = ""
    db_private_dns_zone_id: str = ""
    db_mysql_private_dns_zone_id: str = ""
    db_sqlserver_subnet_id: str = ""
    db_sqlserver_private_dns_zone_id: str = ""
    jumpoint_subnet_id: str = ""
    # Network-tunnel lease pool, carved out of jumpoint_subnet_id above — per-region
    # for the same reason that subnet is. Blank derives it from the subnet.
    jumpoint_tunnel_pool: str = ""
    aci_subnet_id: str = ""
    gallery_name: str = ""
    gallery_resource_group: str = ""
    default_vm_size: str = ""
    functions_subnet_id: str = ""


class AwsRegionConfig(BaseModel):
    """One region's AWS resource defaults (multi-region support). Stored inside the
    ``aws_region_configs`` JSON map; blank fields fall back to the flat keys
    (``default_subnet_id`` → ``aws_default_subnet_id``, ``ssh_key_secret`` →
    ``ec2_ssh_key_secret``, …). Fields mirror region_config._SPECS['aws']."""
    default_subnet_id: str = ""
    default_security_group_id: str = ""
    ssh_key_secret: str = ""
    ssm_instance_profile: str = ""
    db_subnet_group_name: str = ""
    vpc_id: str = ""
    vpc_cidr: str = ""
    private_route_table_id: str = ""
    db_security_group_id: str = ""
    db_parameter_group_name: str = ""
    db_mysql_parameter_group_name: str = ""
    nat_security_group_id: str = ""
    ecs_subnet_id: str = ""
    ecs_security_group_ids: str = ""
    ecs_cluster: str = ""
    jumpoint_subnet_id: str = ""
    jumpoint_security_group_id: str = ""
    # Network-tunnel lease pool, carved out of jumpoint_subnet_id — per-region for the
    # same reason that subnet is. Blank derives it from the subnet.
    jumpoint_tunnel_pool: str = ""
    functions_subnet_ids: str = ""
    functions_security_group_ids: str = ""
    desktops_subnet_id: str = ""
    desktops_instance_type: str = ""


class GcpRegionConfig(BaseModel):
    """One region's GCP resource defaults (multi-region support). Stored inside the
    ``gcp_region_configs`` JSON map; blank fields fall back to the flat keys
    (``subnetwork`` → ``gcp_subnetwork``, ``ssh_key_secret`` →
    ``gcp_ssh_key_secret_name``, …). Fields mirror region_config._SPECS['gcp']."""
    zone: str = ""
    network: str = ""
    subnetwork: str = ""
    jumpoint_subnetwork: str = ""
    # Network-tunnel alias range (a CIDR), carved out of jumpoint_subnetwork.
    jumpoint_tunnel_pool: str = ""
    db_network: str = ""
    ssh_key_secret: str = ""
    default_network_tag: str = ""
    ecs_subnetwork: str = ""
    router_name: str = ""
    nat_name: str = ""
    k8s_subnetwork: str = ""
    k8s_pods_range: str = ""
    k8s_services_range: str = ""
    k8s_node_tag: str = ""
    functions_network: str = ""
    functions_subnetwork: str = ""
    desktops_subnetwork: str = ""
    desktops_machine_type: str = ""


# Cloud → per-region-config model. Drives the /import parser and the /regions/{cloud}
# editor endpoints. Only these clouds have per-region resource sets (OCI has none).
_REGION_CONFIG_MODELS: dict[str, type[BaseModel]] = {
    "azure": AzureRegionConfig,
    "aws":   AwsRegionConfig,
    "gcp":   GcpRegionConfig,
}


def _region_config_cloud(key: str) -> "str | None":
    """Return the cloud for a ``<cloud>_region.<region>.<field>`` import key, else
    None. Matches only the dotted region-config namespace — flat keys like
    ``aws_region`` or ``azure_region_configs`` do not match (no trailing dot)."""
    for c in _REGION_CONFIG_MODELS:
        if key.startswith(f"{c}_region."):
            return c
    return None


class GCPSetup(BaseModel):
    gcp_project_id: str = ""
    gcp_region: str = "us-central1"
    gcp_zone: str = "us-central1-a"
    gcp_service_account_json: str = ""   # Full SA JSON key — stored encrypted
    gcp_network: str = "default"
    gcp_subnetwork: str = ""
    # Cloud-NAT subnet the BeyondTrust Jumpoint COS instance lands in — it needs
    # egress to reach PRA, unlike the user-VM subnet (gcp_subnetwork) above. Falls
    # back to gcp_subnetwork when blank. Emitted by setup-gcp.sh as
    # gcp_jumpoint_subnetwork.
    gcp_jumpoint_subnetwork: str = ""
    gcp_ssh_key_secret_name: str = ""
    gcp_ssh_username: str = "gcp-user"
    # BeyondTrust Jumpoint Docker deploy key — the deploy key the GCE COS Jumpoint
    # container registers with. Stored encrypted; resolved through whichever
    # secrets backend the user picks. Consumed by jumpoint_host_service when
    # provisioning the GCP cloud-database tunnel jumpoint.
    gcp_cloud_run_docker_deploy_key: str = ""
    # Gateway VM size. Declared here so it can be changed without an env change and a
    # container redeploy — it was previously readable only from config.py/env, which is
    # a bad place for the one value that decides whether a Web Jump survives (see the
    # OOM note on `gcp_jumpoint_machine_type` in config.py). Blank keeps the default.
    gcp_jumpoint_machine_type: str = ""
    # Packer template archive (optional)
    packer_gcs_bucket: str = ""


class OCISetup(BaseModel):
    oci_tenancy_ocid: str = ""
    oci_user_ocid: str = ""
    oci_fingerprint: str = ""
    oci_private_key: str = ""             # API signing private key PEM — stored encrypted
    oci_private_key_passphrase: str = ""  # optional passphrase — stored encrypted
    oci_region: str = "us-ashburn-1"
    oci_compartment_ocid: str = ""        # blank → tenancy root
    oci_vcn_ocid: str = ""
    oci_default_subnet_ocid: str = ""
    oci_ssh_key_secret: str = ""          # OCI Vault secret (OCID/name) holding the SSH keypair
    oci_vault_ocid: str = ""


class FeaturesSetup(BaseModel):
    vmware_enabled: bool = False
    password_safe_enabled: bool = False
    pra_enabled: bool = False
    epml_enabled: bool = False
    portainer_enabled: bool = False
    ansible_enabled: bool = False
    entitle_enabled: bool = False
    proxmox_enabled: bool = False
    vsphere_enabled: bool = False
    hyperv_enabled: bool = False
    nutanix_enabled: bool = False
    xcpng_enabled: bool = False
    cost_explorer_enabled: bool = False
    admission_control_enabled: bool = False
    cloud_database_enabled: bool = False
    k8s_management_enabled: bool = False
    cloud_functions_enabled: bool = False
    remote_agents_enabled: bool = False
    mcp_server_enabled: bool = False
    cloud_unmanaged_discovery_enabled: bool = False
    cloud_identity_discovery_enabled: bool = False
    vm_spend_cap_enabled: bool = False


class ProfileSetup(BaseModel):
    """Which kind of instance this is. See services/feature_flags.enabled()."""
    install_profile: str = "demo"

    @field_validator("install_profile")
    @classmethod
    def _known_profile(cls, v: str) -> str:
        # Imported here, not at module scope: several test files stub
        # `web_dashboard.services` in sys.modules, and a top-level sibling import turns
        # those suites into a SKIP rather than a failure. _apply_config does the same.
        from ..services import feature_flags
        v = (v or "demo").strip().lower()
        if v not in feature_flags.VALID_PROFILES:
            raise ValueError(
                f"install_profile must be one of {', '.join(feature_flags.VALID_PROFILES)}")
        return v


class SsoSetup(BaseModel):
    """Generic OIDC single sign-on, the default SSO path, offered in the wizard so an
    operator need not finish setup and then find the Settings panel to turn it on.

    The same four keys the Settings → OIDC panel writes (``OidcFeatureConfig``); the rest
    of that panel (scopes, groups claim, workload issuers) keeps its defaults here and stays
    in Settings. There is no enable flag: SSO is live once an issuer and client id are set,
    which is what ``oidc_service.is_configured()`` checks.
    """
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    # Optional: blank for a public client. Never read back into the wizard -- on a
    # reconfigure, blank means "keep the stored one", as for the other wizard secrets.
    oidc_client_secret: str = ""
    oidc_provider_name: str = ""


class PersonaSetup(BaseModel):
    """Which role's material this instance leads with. A DISPLAY DEFAULT, not a gate.

    Orthogonal to ``install_profile`` in every way that matters: a persona only reorders
    and surfaces, an empty value is a legitimate answer meaning "show everything", and any
    user can change it later from the nav lens. See services/personas.
    """
    default_persona: str = ""

    @field_validator("default_persona")
    @classmethod
    def _known_persona(cls, v: str) -> str:
        # Imported here rather than at module scope for the same reason
        # ProfileSetup._known_profile does it: several test files stub
        # `web_dashboard.services` in sys.modules, and a top-level sibling import turns
        # those suites into a SKIP rather than a failure.
        from ..services import personas
        v = (v or "").strip().lower()
        # ONE deliberate divergence from _known_profile, which raises: an unrecognised
        # persona COERCES to neutral. Getting install_profile wrong is a cross-tenant
        # hazard and deserves a 422; a display preference does not, and failing a whole
        # wizard save over one is the wrong trade.
        return v if v in personas.VALID_PERSONAS else ""


# What a POV instance may write per storage provider, and nothing else. Three lists
# rather than "the whole cloud block" because the block carries deploy-shaped defaults
# (aws_region, azure_resource_group, azure_location, gcp_region) whose presence is what
# makes a cloud read as half-configured — see _apply_config.
#
# `aws_region` is deliberately absent: `storage_s3_region` covers the bucket, and
# aws_service._aws_kwargs falls back to its region ARGUMENT when aws_region is unset, so
# leaving it empty keeps the generic key honest about this being storage-only.
_POV_STORAGE_SPEC = {
    "aws": {
        "backend":     "s3",
        "credentials": ("aws_access_key_id", "aws_secret_access_key"),
        "settings":    ("storage_s3_bucket", "storage_s3_region", "storage_s3_prefix"),
    },
    "azure": {
        "backend":     "azure_blob",
        # No azure_subscription_id: the blob client does not read one, and withholding it
        # keeps feature_flags.cloud_configured("azure") answering False on a POV that has
        # only a storage credential.
        "credentials": ("azure_tenant_id", "azure_client_id", "azure_client_secret"),
        "settings":    ("storage_azure_account", "storage_azure_container",
                        "storage_azure_prefix"),
    },
    "gcp": {
        "backend":     "gcs",
        "credentials": ("gcp_project_id", "gcp_service_account_json"),
        "settings":    ("storage_gcs_bucket", "storage_gcs_prefix"),
    },
}


class PovStorageSetup(BaseModel):
    """Object storage for a POV instance — the one route by which one writes cloud
    credentials.

    A POV skips the four cloud steps because it has no use for a cloud CONSOLE, and
    _apply_config skips their writes so that clicking past a step cannot leave a cloud
    looking half-configured. Neither of those arguments applies to a bucket: it is asked
    for explicitly, one provider at a time, and nothing is written unless `provider` names
    one. That is the difference between "we never ask" and "we ask and you declined".

    Holding a cloud credential is already an anticipated POV state — see the `consoles`
    guard in feature_flags.feature_map, added when a POV gained a lab-platform cloud. The
    consoles stay 404 and the tiles stay hidden regardless of what lands here.
    """
    provider: str = ""            # "" | "aws" | "azure" | "gcp"
    storage_s3_bucket: str = ""
    storage_s3_region: str = ""
    storage_s3_prefix: str = ""
    storage_azure_account: str = ""
    storage_azure_container: str = ""
    storage_azure_prefix: str = ""
    storage_gcs_bucket: str = ""
    storage_gcs_prefix: str = ""

    @field_validator("provider")
    @classmethod
    def _known_provider(cls, v: str) -> str:
        v = (v or "").strip().lower()
        # Empty is the legitimate "no cloud storage on this POV" answer, and stays the
        # default. An unrecognised name RAISES rather than coercing to empty, unlike
        # PersonaSetup: silently dropping it would report a successful save for a bucket
        # that was never wired up, and the operator would find out at upload time.
        if v and v not in _POV_STORAGE_SPEC:
            raise ValueError(
                f"pov_storage.provider must be one of {', '.join(_POV_STORAGE_SPEC)}, or empty")
        return v


class SetupPayload(BaseModel):
    admin: AdminSetup
    # `None`, not a default ProfileSetup(): absent must mean "leave the profile alone",
    # never "demo". A reconfigure from any client that omits this block -- an older UI, a
    # script -- would otherwise reset a POV instance to demo and unmask every demo
    # feature, which is exactly the silent cross-tenant hazard the profile exists to
    # prevent. _apply_config only writes the key when a value was actually sent.
    profile: ProfileSetup | None = None
    # `None` for the same reason as `profile` above, with a milder consequence: absent must
    # mean "leave the instance default alone", never "reset it to neutral". An older UI or a
    # script that omits this block would otherwise silently clear a chosen focus on every
    # reconfigure. _apply_config only writes the key when a value was actually sent.
    persona: PersonaSetup | None = None
    aws: AWSSetup
    azure: AzureSetup
    gcp: GCPSetup = GCPSetup()
    oci: OCISetup = OCISetup()
    # Defaulted, so an older UI or a script that omits it leaves a POV's storage alone
    # rather than clearing it — the same reasoning as `profile` and `persona` above.
    pov_storage: PovStorageSetup = PovStorageSetup()
    # `None` for the same reason as `profile`: absent must mean "leave SSO alone", so an
    # older UI or a script that omits the block can never switch a working login off.
    # Written on either profile -- signing in to the dashboard is not a demo-only concern.
    sso: SsoSetup | None = None
    features: FeaturesSetup


# ── Internal helpers ──────────────────────────────────────────────────────────

def _require_admin(request: Request) -> str:
    """Raise 401/403 unless the request carries an administrator's credential.

    Returns the username, for the handful of callers that record who acted. Every other
    call site ignores the return value. See ``auth.admin_username_from_request``.
    """
    from .auth import admin_username_from_request
    return admin_username_from_request(request)


def _upsert_admin(username: str, password: str) -> None:
    from ..database import SessionLocal, User, get_password_hash, password_length_error
    # Every caller runs this before writing any config, so a refusal here leaves nothing
    # half-saved.
    if password_length_error(password):
        raise HTTPException(status_code=400, detail=password_length_error(password))
    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.username == username).first()
        if existing:
            existing.hashed_password = get_password_hash(password)
            existing.is_admin = True
            existing.is_active = True
        else:
            user = User(
                username=username,
                hashed_password=get_password_hash(password),
                full_name="Administrator",
                is_admin=True,
                is_active=True,
            )
            user.workgroups_list = []
            db.add(user)
        db.commit()
    finally:
        db.close()


# The wizard treats a blank secret as "keep what is stored". The app-wide list, so a
# secret the reconfigure form shows masked can never be erased by an untouched field.
from ..services.secret_hygiene import SECRET_KEYS as _WIZARD_SECRET_FIELDS  # noqa: E402


def _keep_stored(field: str, value) -> bool:
    """True when a wizard field must leave the stored secret alone: it was left blank, or
    it still holds the mask GET /api/setup/config showed. Writing the mask back would store
    the literal bullets, which look configured in the UI and fail at cloud-call time."""
    return field in _WIZARD_SECRET_FIELDS and (
        not value or (isinstance(value, str) and value.startswith("••")))


def _pov_storage_pairs(payload: SetupPayload) -> dict:
    """The config a POV instance's storage choice writes. Empty when none was made.

    Empty VALUES are skipped rather than written, which is what keeps "clicked past it"
    from landing a partial bucket config — the same hazard the demo-only guard above
    exists for, arriving through the one door a POV now has.
    """
    provider = payload.pov_storage.provider
    if not provider:
        return {}
    spec = _POV_STORAGE_SPEC[provider]
    creds = {"aws": payload.aws, "azure": payload.azure,
             "gcp": payload.gcp}[provider].model_dump()
    chosen = payload.pov_storage.model_dump()

    pairs: dict = {}
    for field in spec["credentials"]:
        value = creds.get(field, "")
        # Same reconfigure rule as the demo branch: a blank secret means "keep what is
        # already stored", not "erase it".
        if _keep_stored(field, value):
            continue
        pairs[field] = value
    for field in spec["settings"]:
        value = chosen.get(field, "")
        if value:
            pairs[field] = value
    # Selecting it as active is the point of the step. Without this the operator finishes
    # the wizard with a configured backend that nothing reads, and Config Management still
    # reports no active storage.
    pairs["storage_active_backend"] = spec["backend"]
    return pairs


def _apply_config(payload: SetupPayload) -> None:
    """Write all wizard values to the config store and invalidate service caches."""
    from ..services import config_service

    pairs: dict = {}
    if payload.profile is not None:
        pairs["install_profile"] = payload.profile.install_profile
    # A POV instance skips the cloud steps, and must therefore skip the cloud WRITES —
    # not merely the screens. The loops below persist every NON-secret field whether or
    # not it was filled in, so "clicked past it" would still land aws_region="us-east-2",
    # azure_resource_group="dashboard-rg", gcp_region="us-central1" and friends. Since
    # "is this cloud usable?" is inferred from credential presence
    # (feature_flags.cloud_configured) rather than from a flag, those defaults are not
    # harmless noise: they are the difference between a cloud that reads as deliberately
    # unconfigured and one that reads as half-configured.
    # The effective profile: what was just sent, else what is already stored. A
    # reconfigure that omits the block must still honour the instance's real profile
    # rather than defaulting to demo and writing cloud values into a POV instance.
    from ..services import feature_flags
    profile = (payload.profile.install_profile if payload.profile is not None
               else feature_flags.install_profile())

    # The instance's default focus. Note what this does NOT do: it writes no feature flag
    # of its own. A persona's preset only PRE-TICKS the wizard's own toggles in the browser,
    # so what lands in `pairs` below is whatever the operator submitted after seeing them --
    # which is the difference between a starting point and a lock, made visible rather than
    # asserted.
    #
    # Gated on the EFFECTIVE profile above rather than on personas.applies(), and that is
    # the whole reason this block moved down here: applies() reads the STORED profile, and
    # this function is the thing writing it. On a fresh POV install the stored value is
    # still the default, so applies() would answer for the instance this is about to stop
    # being. A non-empty focus is refused rather than dropped, because silently discarding
    # a wizard field is how an operator learns to distrust the whole page; clearing stays
    # allowed, matching api/users.py and the masked-flag rule below.
    if payload.persona is not None:
        want = (payload.persona.default_persona or "").strip()
        if want and profile != "demo":
            raise HTTPException(
                status_code=409,
                detail=f"A focus cannot be set on {feature_flags.profile_noun(profile)}.")
        pairs["default_persona"] = payload.persona.default_persona

    if payload.sso is not None:
        for field, value in payload.sso.model_dump().items():
            value = (value or "").strip()
            if _keep_stored(field, value):
                continue
            pairs[field] = value

    if profile == "demo":
        for cloud in (payload.aws, payload.azure, payload.gcp, payload.oci):
            for field, value in cloud.model_dump().items():
                # Skip empty secret fields on reconfigure so existing DB values aren't
                # blanked.
                if _keep_stored(field, value):
                    continue
                # get_bool's canonical form, as _write_feature stores it.
                pairs[field] = ("1" if value else "0") if isinstance(value, bool) else value
    else:
        # A POV writes cloud credentials for ONE purpose: a bucket to stage assets in, so
        # that Config Management has somewhere to read from that is not capped at the
        # agent job envelope. Narrow on purpose — see _POV_STORAGE_SPEC for what is
        # written and, more importantly, what is not.
        pairs.update(_pov_storage_pairs(payload))

    # Feature flags — always store (explicit true/false is meaningful)
    pairs.update({
        "vmware_enabled":       "1" if payload.features.vmware_enabled else "0",
        "password_safe_enabled": "1" if payload.features.password_safe_enabled else "0",
        "pra_enabled":          "1" if payload.features.pra_enabled else "0",
        "epml_enabled":         "1" if payload.features.epml_enabled else "0",
        "portainer_enabled":    "1" if payload.features.portainer_enabled else "0",
        "ansible_enabled":      "1" if payload.features.ansible_enabled else "0",
        "entitle_enabled":      "1" if payload.features.entitle_enabled else "0",
        "proxmox_enabled":      "1" if payload.features.proxmox_enabled else "0",
        "vsphere_enabled":      "1" if payload.features.vsphere_enabled else "0",
        "hyperv_enabled":       "1" if payload.features.hyperv_enabled else "0",
        "nutanix_enabled":      "1" if payload.features.nutanix_enabled else "0",
        "xcpng_enabled":        "1" if payload.features.xcpng_enabled else "0",
        "cost_explorer_enabled":    "1" if payload.features.cost_explorer_enabled else "0",
        "admission_control_enabled": "1" if payload.features.admission_control_enabled else "0",
        "cloud_database_enabled":   "1" if payload.features.cloud_database_enabled else "0",
        "k8s_management_enabled":   "1" if payload.features.k8s_management_enabled else "0",
        "cloud_functions_enabled":  "1" if payload.features.cloud_functions_enabled else "0",
        "remote_agents_enabled":    "1" if payload.features.remote_agents_enabled else "0",
        "mcp_server_enabled":       "1" if payload.features.mcp_server_enabled else "0",
        "cloud_unmanaged_discovery_enabled":
            "1" if payload.features.cloud_unmanaged_discovery_enabled else "0",
        "cloud_identity_discovery_enabled":
            "1" if payload.features.cloud_identity_discovery_enabled else "0",
        "vm_spend_cap_enabled": "1" if payload.features.vm_spend_cap_enabled else "0",
    })

    config_service.set_many(pairs)
    # Belt-and-suspenders: force the next config_service.get() to reload from DB.
    config_service.invalidate()

    # Invalidate Azure credential cache so the service picks up new values.
    try:
        from ..services import azure_service
        azure_service.invalidate_credentials()
    except Exception:
        pass

    # Discovery and JWKS are cached for an hour, as on the Settings panel's save: a
    # corrected issuer must take effect now, not when the old one's cache expires.
    if payload.sso is not None:
        try:
            from ..services import oidc_service
            oidc_service.clear_cache()
        except Exception:
            pass


# Data caches whose payload is derived from cloud/config values written via the
# setup wizard. Invalidated after every wizard save so the next page load
# rebuilds them against the new config instead of serving stale pre-save data.
#
# SPLIT BY KEY SHAPE, and keep it that way — the two need different deletes and
# picking the wrong one is a silent no-op, not an error:
#   * key_global("x")        -> "vmcli:x"           -> invalidate(key_global(x))
#   * key_param("x", k=v)    -> "vmcli:x:k=v"       -> invalidate_prefix(x)
# invalidate_prefix matches "vmcli:x:" so it never reaches a key_global key, and
# invalidate(key_global(x)) never reaches a key_param family. Before checking a
# name in here, grep for how its readers build the key.
_CONFIG_DEPENDENT_CACHES = (
    # Azure — api/azure.py
    "azure_vms",
    # AWS — api/aws.py
    "aws_instances",
    # Both are dashboard-wide inventories: their fetchers iterate every region a
    # deploy job recorded, so the payload spans regions and the key is genuinely flat.
    # OCI is deliberately absent: api/oci.py::_cache_key scopes every OCI cache by
    # region + compartment, so a wizard change lands on a new key and misses. A
    # scoped key self-heals and needs no entry here — prefer that to listing.
)

# key_param() families — one entry per region/location/project, cleared by prefix.
_CONFIG_DEPENDENT_CACHE_PREFIXES = (
    "aws_amis",               # api/aws.py           key_param(region=...)
    "aws_network_opts",       # api/aws.py           key_param(region=...)
    "azure_images",           # api/azure.py         key_param(location=...)
    "azure_network_opts",     # api/azure.py         key_param(location=...)
    "gcp_custom_images",      # api/gcp.py           key_param(project=...)
    "gcp_instances",          # api/gcp.py           key_param(project=...)
    "gcp_network_opts",       # api/gcp.py           key_param(region=...)
    "portainer_endpoints",    # services/portainer_service.py  key_param() — "vmcli:portainer_endpoints:"
    "portainer_containers",   # services/portainer_service.py  key_param(endpoint_id=, all=)
    "portainer_stacks",       # services/portainer_service.py  key_param(endpoint_id=)
    # The dimension this is keyed on (clouddb_ps_import_workgroup) is edited on the
    # very panel whose save calls _invalidate_data_caches, so it MUST be here rather
    # than in the exact-key tuple — an exact-key invalidate of a scoped key is a
    # silent no-op, which is the whole reason these two tuples are separate.
    "ps_db_candidates",       # api/cloud_databases.py  key_param(workgroup=...)
)


async def _invalidate_data_caches() -> None:
    from ..database import SessionLocal
    from ..services import cache_service, cost_cache
    for name in _CONFIG_DEPENDENT_CACHES:
        await cache_service.invalidate(cache_service.key_global(name))
    for name in _CONFIG_DEPENDENT_CACHE_PREFIXES:
        await cache_service.invalidate_prefix(name)

    # The cost cache is a table, not a cache_service key, so it belongs in NEITHER tuple
    # above — see the comment there about a name living in exactly one of them.
    #
    # Two distinct actions, and the payload survives both. `mark_stale` makes the next
    # read re-query; `clear_cooldowns` drops the throttle/backoff gates, because the
    # operator just changed a credential or a billing export and whatever we were backing
    # off from may be exactly what they fixed. Deleting the payload instead would blank
    # the page from the moment of the save until the requery lands.
    db = SessionLocal()
    try:
        cost_cache.mark_stale(db)
        cost_cache.clear_cooldowns(db)
    except Exception as exc:  # noqa: BLE001 — a wizard save must not fail on a cache detail
        logger.warning("setup: cost cache invalidation failed: %s", exc)
    finally:
        db.close()

    # The POV platform listings, on exactly the same terms.
    #
    # NOT what stops a project change serving the previous project's environments — on a
    # shared lab account those are other customers' POVs, and the thing that prevents it
    # is `project_id` being part of that table's PRIMARY KEY, so a changed id addresses a
    # different row rather than a stale one. This is for the save that does NOT move the
    # key: a corrected username, token or base URL, where the scope is the same and the
    # only question is whether we may ask again yet.
    db = SessionLocal()
    try:
        from ..services import pov_platform_cache
        pov_platform_cache.mark_stale(db)
        pov_platform_cache.clear_cooldowns(db)
    except Exception as exc:  # noqa: BLE001 — a wizard save must not fail on a cache detail
        logger.warning("setup: POV platform cache invalidation failed: %s", exc)
    finally:
        db.close()


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/status")
def setup_status(request: Request):
    """``complete`` for anyone -- the wizard, the onboarding scripts and the login page
    need it before anyone can sign in. ``configured_keys`` (a map of which integrations
    this install has) only with an administrator's bearer; otherwise ``[]``."""
    from ..services import config_service
    complete = config_service.is_setup_complete()
    configured: list = []
    if complete and request.headers.get("Authorization"):
        try:
            _require_admin(request)
            configured = list(config_service.get_all_public().keys())
        except HTTPException:
            pass
    return {"complete": complete, "configured_keys": configured}


@router.get("/config")
def get_config(request: Request):
    """Return current config with secrets redacted. Admin JWT required once setup is done."""
    from ..services import config_service
    if config_service.is_setup_complete():
        _require_admin(request)
    return config_service.get_all_public()


@router.post("/complete", status_code=201)
def complete_setup(payload: SetupPayload, request: Request, background_tasks: BackgroundTasks):
    """
    Initial wizard submission. No login exists yet, so it needs the one-time setup token
    instead (``X-Setup-Token``; services/setup_token).
    Returns 409 if setup has already been completed (use PUT /api/setup/config instead).
    """
    from ..services import config_service, setup_token
    if config_service.is_setup_complete():
        raise HTTPException(
            status_code=409,
            detail="Setup is already complete. Use PUT /api/setup/config to reconfigure.",
        )
    setup_token.require(request)
    _upsert_admin(payload.admin.username, payload.admin.password)
    _apply_config(payload)
    config_service.mark_setup_complete()
    setup_token.discard()
    background_tasks.add_task(_invalidate_data_caches)
    logger.info("Setup wizard completed by first-run submission.")
    return {"ok": True}


@router.put("/config")
def reconfigure(payload: SetupPayload, request: Request, background_tasks: BackgroundTasks):
    """
    Reconfigure credentials and feature flags. Admin JWT required.
    Admin account password is updated only when payload.admin.password is non-empty.
    """
    _require_admin(request)
    if payload.admin.password:
        _upsert_admin(payload.admin.username, payload.admin.password)
    _apply_config(payload)
    background_tasks.add_task(_invalidate_data_caches)
    logger.info("Configuration updated via reconfigure endpoint.")
    return {"ok": True}


class HeadlessImport(BaseModel):
    """Admin credentials + a flat key→value config map for headless onboarding.

    Used by scripts/sandbox/onboard-sandbox.* to push the full sandbox output
    (including non-wizard keys) without going through the /setup UI.
    """
    admin_username: str = ""
    admin_password: str = ""
    config: dict = {}


@router.post("/import")
def import_config(payload: HeadlessImport, request: Request, background_tasks: BackgroundTasks):
    """
    Headless setup/import for the consolidated onboarding script.

    Unlike POST /complete (which filters the payload through the typed wizard
    models), this persists the raw `config` map verbatim via
    config_service.set_many — so it carries the FULL sandbox output
    (aws_default_subnet_id, bt_ecs_*, storage_*, promote_runner_*, …) that the
    wizard models don't declare.

    - First run (setup NOT complete): admin_username/admin_password are required;
      creates the admin, writes config, marks setup complete. Needs the one-time setup
      token (``X-Setup-Token``), like POST /complete.
    - Already complete: admin JWT required (Authorization: Bearer). Merges the
      config map only (admin + setup-complete flag untouched), so you can re-run
      to add another cloud.
    """
    from ..services import config_service, setup_token

    already = config_service.is_setup_complete()
    if already:
        _require_admin(request)
    else:
        setup_token.require(request)
    if not already and (not payload.admin_username or not payload.admin_password):
        raise HTTPException(
            status_code=400,
            detail="admin_username and admin_password are required for first-run import.",
        )

    if not isinstance(payload.config, dict) or not payload.config:
        raise HTTPException(status_code=400, detail="config must be a non-empty object.")

    # The config store is text. Coerce booleans (e.g. feature flags) to "1"/"0";
    # stringify numbers; drop nulls. Strings (incl. embedded JSON like
    # gcp_service_account_json) pass through unchanged.
    #
    # Multi-region: keys shaped ``<cloud>_region.<region>.<field>`` (cloud in
    # aws/gcp/azure) are NOT stored as flat keys — they're collected per cloud and
    # merged into that cloud's ``<cloud>_region_configs`` JSON map below, so running
    # the sandbox in two regions populates BOTH entries without clobbering.
    pairs: dict = {}
    region_updates: dict[str, dict[str, dict]] = {}  # cloud -> region -> field -> val
    for key, value in payload.config.items():
        if value is None:
            continue
        # Skip the redaction sentinel, same as _write_feature. GET /api/setup/config
        # returns bullets for every key in secret_hygiene.SECRET_KEYS, so anything
        # that round-trips a read back into a write arrives holding them. Storing
        # one leaves a key that *looks* configured in the UI and fails at
        # cloud-call time — worse than leaving it unset.
        if isinstance(value, str) and value.startswith("••"):
            continue
        if isinstance(value, bool):
            sval = "1" if value else "0"
        else:
            sval = value if isinstance(value, str) else str(value)

        cloud = _region_config_cloud(key)
        if cloud:
            parts = key.split(".", 2)  # ["<cloud>_region", "<region>", "<field>"]
            model = _REGION_CONFIG_MODELS[cloud]
            if len(parts) == 3 and parts[1] and parts[2] in model.model_fields:
                region_updates.setdefault(cloud, {}).setdefault(parts[1], {})[parts[2]] = sval
                continue
            # Malformed <cloud>_region.* key (bad field / shape) — drop it rather
            # than persist a stray flat key.
            logger.warning("Import: ignoring unrecognized region key %r", key)
            continue
        pairs[key] = sval

    if not already:
        _upsert_admin(payload.admin_username, payload.admin_password)

    if pairs:
        config_service.set_many(pairs)
    if region_updates:
        from ..services.region_config import merge_region_fields
        for cloud, updates in region_updates.items():
            merge_region_fields(cloud, updates)
    config_service.invalidate()
    try:
        from ..services import azure_service
        azure_service.invalidate_credentials()
    except Exception:
        pass

    if not already:
        config_service.mark_setup_complete()
        setup_token.discard()

    # Flat, deduped list of region names merged across every cloud (keeps the
    # response shape a single-cloud import always had).
    merged_regions = sorted({r for regions in region_updates.values() for r in regions})

    background_tasks.add_task(_invalidate_data_caches)
    logger.info(
        "Headless import: %d config keys written [%s]%s%s.",
        len(pairs),
        ", ".join(sorted(pairs.keys())),
        f"; region sets merged: {', '.join(merged_regions)}" if merged_regions else "",
        "" if already else "; admin created + setup marked complete",
    )
    return {
        "ok": True,
        "keys_written": len(pairs),
        "regions_merged": merged_regions,
    }


# ── Per-feature configuration ─────────────────────────────────────────────────
#
# Each feature has its own typed model so the UI can GET current values and
# PATCH only the keys relevant to that integration.  All require admin JWT.

class VMwareFeatureConfig(BaseModel):
    enabled: bool = False

class MCPServerFeatureConfig(BaseModel):
    """The /mcp endpoint for AI clients. Enabled-only — auth is a Personal Access
    Token, so there is nothing else to configure.

    Keyed "mcp_server" so _feature_to_cfg_key derives `mcp_server_enabled`, the key
    config.py and feature_flags.flags() both read. Renaming it would silently point
    the toggle at a key nothing reads.
    """
    enabled: bool = False


class VMSpendCapFeatureConfig(BaseModel):
    """Per-VM spend caps. Enabled-only here — the action (`warn`/`suspend`), the warning
    threshold and the sweep interval are ordinary config keys, not panel fields.

    Keyed "vm_spend_cap" so _feature_to_cfg_key derives `vm_spend_cap_enabled`, the key
    config.py and feature_flags.flags() both read.
    """
    enabled: bool = False


class CloudUnmanagedDiscoveryFeatureConfig(BaseModel):
    """Discovery of cloud VMs this dashboard did not deploy. Enabled-only — the scope
    comes from the cloud credentials and region config that are already set.

    Keyed "cloud_unmanaged_discovery" so _feature_to_cfg_key derives
    `cloud_unmanaged_discovery_enabled`, the key config.py and feature_flags.flags() both
    read. Renaming it would silently point the toggle at a key nothing reads.
    """
    enabled: bool = False


class CloudIdentityDiscoveryFeatureConfig(BaseModel):
    """Read-only discovery of long-lived cloud credentials (AWS IAM access keys first).
    Enabled-only; the scope is whatever the AWS credentials already reach.

    Keyed "cloud_identity_discovery" so _feature_to_cfg_key derives
    `cloud_identity_discovery_enabled`, the key config.py and feature_flags.flags() both
    read. Renaming it would silently point the toggle at a key nothing reads.
    """
    enabled: bool = False


class RemoteAgentsFeatureConfig(BaseModel):
    """Remote on-prem agents.

    ``public_base_url`` lives on this panel rather than somewhere more general because
    it is the single most common way an agent deployment breaks. The signing audience is
    pinned from it, and an audience pinned as ``http://`` makes every agent 401 in a way
    that looks exactly like a revoked agent — see docs/platform/spiffe/remote-agents.md. The operator
    turning this feature on is the operator who needs to set it.

    Both fields are bool/str on purpose: an unset *int* field reads back as ``""`` from
    config_service and then fails model validation on save, 422-ing the whole panel.
    tests/test_setup_feature_roundtrip.py exists because of that.
    """
    enabled: bool = False
    public_base_url: str = ""
    # Opt-in: agents may attest through SPIRE (POST /api/agent/attest) instead of an
    # enrolment code. Off, the route 404s. Ed25519 enrolment works either way.
    spire_attest_enabled: bool = False
    # Opt-in: credentials the dashboard holds are released only to agents that attested
    # through SPIRE (auth_mode "spiffe"). Off, Ed25519 agents receive them as before.
    dashboard_secrets_require_spire: bool = False
    # Opt-in: those credentials are released only under a post-quantum seal, which an agent
    # older than 2.19 cannot open. Off, such an agent gets an X25519 seal as before.
    dashboard_secrets_require_pq: bool = False
    # Agents 2.20+ and the dashboard also sign with ML-DSA-65. Turn off, and wait for the
    # agents, before going back to a release without it (docs/design/post-quantum.md).
    agent_pq_signatures_enabled: bool = False
    # The SPIRE server itself, and the dashboard's own SPIFFE identity, are not about
    # agents: they are on SpiffeFeatureConfig ("spiffe"), the SPIFFE and SPIRE panel.


class SpiffeFeatureConfig(BaseModel):
    """The dashboard's own SPIRE server and SPIFFE identity. Config-only (see
    ``_CONFIG_ONLY_FEATURES``): each feature that uses the server has its own switch —
    agent attestation on Remote Agents, the identity below — so a panel-level toggle
    would be a second source of truth.

    These keys sat on the Remote Agents panel until 2026-10, which put the dashboard's
    cloud credentials under a feature they have nothing to do with. Strings and bools
    only, apart from the one int with a default — see RemoteAgentsFeatureConfig on unset
    ints.
    """
    enabled: bool = False
    # The dashboard's own SPIRE server container (docker-compose.spire.yml), driven with
    # `docker exec` by "Migrate to SPIRE" and the daily trust-bundle re-sync.
    spire_server_container: str = "vmdash-spire-server"
    # Where agents dial it: "host" or "host:port"; blank = the agent audience host, 8081.
    spire_server_address: str = ""
    # Cloud node attestation for the agents the dashboard deploys: tick a cloud once this
    # server enables its NodeAttestor (aws_iid / azure_imds / gcp_iit). A host in that cloud
    # then proves itself with the cloud's instance identity, no join token in its
    # user-data. Unticked, it keeps join tokens. docs/platform/spiffe/remote-agents/deploying.md
    spire_cloud_attest_aws: bool = False
    spire_cloud_attest_azure: bool = False
    spire_cloud_attest_gcp: bool = False
    # The tenant domain the azure_imds plugin is keyed by (both sides), e.g. contoso.com.
    spire_azure_tenant_domain: str = ""
    # The dashboard's own SPIFFE identity: token files for federated cloud access.
    dashboard_spiffe_identity_enabled: bool = False
    dashboard_spiffe_issuer: str = ""
    dashboard_spiffe_aud_aws: bool = False
    dashboard_spiffe_aud_azure: bool = False
    packer_azure_assertion_ttl_minutes: int = 120
    dashboard_spiffe_aud_gcp: str = ""
    dashboard_spiffe_aud_wlc: bool = False
    dashboard_spiffe_aud_vault: bool = False
    # Where those tokens are federated to (services/cloud_federation). Azure reuses its
    # own client and tenant id, with the client secret cleared.
    aws_federation_role_arn: str = ""
    gcp_federation_service_account: str = ""


class PasswordSafeFeatureConfig(BaseModel):
    """Password Safe / Secrets Safe — secret and managed-account checkout, plus
    onboarding of everything the dashboard builds (VMs, cloud databases, Kubernetes
    ServiceAccount tokens) as managed systems + accounts. Driven by ``ps-cli``.

    One of the three products that used to share a single ``BeyondTrustFeatureConfig``
    and a single ``beyondtrust_enabled`` flag; see PRAFeatureConfig and
    EPMLFeatureConfig for the other two. The split is strict — every key lives on
    exactly one model, because patch_feature_config resolves the model from the URL
    path segment, so a key bound inside another panel's drawer would be silently
    dropped on save and read back blank.

    Several keys here name PRA objects (``k8s_ps_pravault_*``,
    ``clouddb_ps_pravault_platform``) and belong on THIS model regardless: they are
    Password Safe platform and functional-account names used by the rotation path, so
    turning PRA off must not blank them.
    """
    enabled: bool = False
    pscli_api_url: str = ""
    pscli_client_id: str = ""
    pscli_client_secret: str = ""   # encrypted at rest
    pscli_api_account_name: str = ""  # run-as user, required by the passwordsafe TF provider (VM registration)
    # REST auth: "oauth" (the client credentials above) or "workload" (the shared
    # BeyondTrust platform identity). ps-cli, the runner and Terraform keep the
    # client credentials either way.
    ps_auth_mode: str = "oauth"
    ps_workload_api_url: str = "https://api.beyondtrust.io/site/{site}/passwordsafe"
    ps_workload_service_name: str = ""
    # Optional Password Safe VM resource registration (per-deploy opt-in).
    passwordsafe_registration_enabled: bool = False
    passwordsafe_workgroup: str = ""                      # workgroup name or id the managed system lands in
    passwordsafe_vm_functional_account_aws: str = ""      # functional account (name or id) per cloud
    passwordsafe_vm_functional_account_azure: str = ""
    passwordsafe_vm_functional_account_gcp: str = ""
    passwordsafe_managed_account_name: str = "adminuser"  # the baked-in account onboarded as managed
    passwordsafe_ssh_key_enforcement_mode: str = "2"      # 0=none, 1=auto, 2=strict (SSH method only)
    # AWS Systems Manager (cloud-native) onboarding — see config.py for details.
    passwordsafe_aws_registration_method: str = "ssm"     # "ssm" (AWS Systems Manager plugin) | "ssh"
    passwordsafe_ssm_account_suffix: str = "local"        # managed-account name suffix; AssumeRole ARN for EC2 mode
    passwordsafe_ssm_change_password_on_register: bool = False  # best-effort initial key mint via Change Password
    # Azure VM SSH Rotation (cloud-native) onboarding — Azure counterpart of the SSM plugin.
    passwordsafe_azure_registration_method: str = "azurevm"  # "azurevm" (Azure VM SSH Rotation plugin) | "ssh"
    passwordsafe_azure_change_password_on_register: bool = True  # mint first key on onboard (adminuser has none baked in)
    # GCP VM SSH Rotation (cloud-native) onboarding — GCP counterpart (writes the key into GCE ssh-keys metadata).
    passwordsafe_gcp_registration_method: str = "gcpvm"   # "gcpvm" (GCP VM SSH Rotation plugin) | "ssh"
    passwordsafe_gcp_change_password_on_register: bool = True  # mint first key on onboard (adminuser has none baked in)
    # Windows VM onboarding (Azure + AWS): password-managed, its own Windows-platform FA.
    passwordsafe_vm_functional_account_windows: str = ""
    passwordsafe_vm_functional_account_windows_azure: str = ""
    passwordsafe_vm_functional_account_windows_aws: str = ""
    passwordsafe_windows_change_password_on_register: bool = True  # rotate at once after seeding
    # OT demo cell → PRA checkout: a synced PRA Vault account per cell (docs/profiles/demo/ot-demo-cell.md).
    # Blank platform/FA fall back to the clouddb_ps_pravault_* pair below at read time.
    ot_ps_pra_checkout_enabled: bool = True
    ot_ps_checkout_converge: bool = True   # one Change through the new link, so PRA holds a real credential now
    ot_ps_pravault_platform: str = ""
    ot_ps_pravault_functional_account: str = ""
    # Cloud VM → PRA Vault key sync: the key the cloud-native SSH plugins rotate, mirrored
    # into a PRA Vault Private Key account via SyncedAccounts (docs/beyondtrust/password-safe.md).
    passwordsafe_vault_sync_enabled: bool = False
    passwordsafe_vault_sync_converge: bool = True   # one Change through the new link, so PRA holds a real key now
    passwordsafe_vault_sync_platform: str = "PRA Vault Private Key"
    passwordsafe_vault_sync_functional_account: str = ""   # no fallback — a Username Password FA writes no key
    # Power-state attributes: AttributeIDs applied on start / stop (services/ps_power_attrs).
    passwordsafe_power_attributes_enabled: bool = False
    passwordsafe_power_attr_online: str = ""
    passwordsafe_power_attr_offline: str = ""

    @field_validator("passwordsafe_power_attr_online", "passwordsafe_power_attr_offline")
    @classmethod
    def _attribute_id(cls, v: str) -> str:
        # An AttributeID, not a label. The panel picks from the tenant's vocabulary; a
        # typed name would save cleanly and then fail on every power op.
        value = str(v or "").strip()
        if value and not value.isdigit():
            raise ValueError(f"{v!r} is not a Password Safe attribute id — pick a value "
                             f"from the list, or leave it blank")
        return value

    # Optional cloud-DATABASE Password Safe onboarding (AWS) — see config.py.
    # The Azure and GCP counterparts follow further down.
    # The two custom plugins + jump-host RSA prep are one-time MANUAL setup.
    clouddb_ps_onboarding_enabled: bool = False
    clouddb_ps_platform_postgres: str = "psql SSM Custom Plugin"
    clouddb_ps_platform_mysql: str = "mysql SSM Custom Plugin"
    clouddb_ps_platform_sqlserver: str = "mssql SSM Custom Plugin"
    clouddb_ps_pravault_platform: str = "PRA Vault Username Password"
    clouddb_ps_workgroup: str = ""                 # blank → falls back to passwordsafe_workgroup
    # Native-platform onboarding (Oracle on RDS): Password Safe's own platform, reached by
    # the Resource Broker serving this workgroup — which must reach the DB listener.
    clouddb_ps_native_workgroup: str = ""          # blank → clouddb_ps_workgroup
    clouddb_ps_platform_native_oracle: str = ""    # blank → "Oracle"
    clouddb_ps_functional_account_native_oracle: str = ""  # reference mode only
    # Functional account source — "create" mints one per database (legacy), "reference"
    # resolves an operator-created account by name and never creates or deletes it
    # (VM/k8s parity). See config.py for the full semantics. One account per engine per
    # cloud, because a functional account belongs to a platform.
    clouddb_ps_functional_account_mode: str = "create"   # "create" | "reference"
    # Per-engine overrides; blank falls back to the global. GCP SQL Server needs
    # "create" (cloud-run carries a per-database login) while postgres/mysql on
    # data-api want "reference" — see config.py.
    clouddb_ps_functional_account_mode_postgres: str = ""
    clouddb_ps_functional_account_mode_mysql: str = ""
    clouddb_ps_functional_account_mode_sqlserver: str = ""
    clouddb_ps_functional_account_mode_aws: str = ""
    clouddb_ps_functional_account_mode_azure: str = ""
    clouddb_ps_functional_account_mode_gcp: str = ""
    # The one cloud+engine rung, above all five keys above. GCP SQL Server is the only
    # cell the coarser rungs cannot say out loud — see config.py for why one is not nine.
    clouddb_ps_functional_account_mode_gcp_sqlserver: str = ""
    clouddb_ps_functional_account_postgres: str = ""
    clouddb_ps_functional_account_mysql: str = ""
    clouddb_ps_functional_account_sqlserver: str = ""
    clouddb_ps_pravault_functional_account: str = ""
    # "Change Password Using Own Credentials" on the DB managed account — see config.py.
    # Required with an unprivileged operator-created functional account.
    clouddb_ps_self_rotation: bool = False
    # Ansible runs connect as the database's OWN Password Safe managed account rather
    # than the stored admin — see config.py for why this defaults off (that account
    # holds no privileges).
    clouddb_ansible_use_ps_account: bool = False
    # Import from Password Safe — see config.py for what each one does.
    # clouddb_ps_import_max_systems MUST stay annotated `int`: _read_feature's
    # int-coercion branch only fires on an int annotation, and an unset int otherwise
    # reads back as "" and 422s the whole panel.
    clouddb_ps_import_workgroup: str = ""
    clouddb_ps_import_default_cloud: str = "local"
    clouddb_ps_import_max_systems: int = 500
    clouddb_ps_import_platform_map: str = ""
    clouddb_db_client_image_postgres: str = "postgres:16"
    clouddb_db_client_image_mysql: str = "mysql:8.4"
    clouddb_db_client_image_sqlserver: str = ""      # blank → native sqlcmd on the jump host
    clouddb_db_client_image_oracle: str = ""         # blank → ghcr.io/oracle/oraclelinux9-instantclient:23
    clouddb_ps_ssm_iam_username: str = ""           # informational; mode = key-pair presence
    clouddb_ps_ssm_access_key_id: str = ""          # both set → IAM mode; either blank → EC2
    clouddb_ps_ssm_secret_access_key: str = ""      # encrypted at rest
    clouddb_ps_ssm_account_suffix: str = "NoAssumeRole"  # assumeRole segment: ≥12 chars (ARN or the placeholder)
    clouddb_ps_ssm_public_key_path: str = ""         # certPath segment: RSA public cert on the PS node/broker
    clouddb_ps_ssm_ssl: bool = True                  # mysql-only trailing segment: sslTRUE | sslFALSE
    # AWS counterpart of clouddb_ps_azure_plugin_* — see config.py. Use a separate key
    # pair from Azure's; the private keys land on different hosts.
    clouddb_ps_ssm_plugin_private_key: str = ""      # PEM, encrypted at rest
    clouddb_ps_ssm_plugin_passphrase: str = ""       # encrypted at rest
    clouddb_ps_ssm_key_directory: str = "/home/ssm-user"
    # Azure cloud-DATABASE Password Safe onboarding (Run Command plugins) — see config.py.
    # The three custom plugins + the RSA keypair are one-time MANUAL setup.
    passwordsafe_azure_db_registration_method: str = "runcommand"  # "runcommand" (Azure Run Command plugins) | "off"
    clouddb_ps_platform_azure_postgres: str = "PostgreSQL Azure Run Command Plugin"
    clouddb_ps_platform_azure_mysql: str = "MySQL Azure Run Command Plugin"
    clouddb_ps_platform_azure_sqlserver: str = "MSSQL Azure Run Command Plugin"
    clouddb_ps_functional_account_azure_postgres: str = ""
    clouddb_ps_functional_account_azure_mysql: str = ""
    clouddb_ps_functional_account_azure_sqlserver: str = ""
    clouddb_ps_azure_auth_mode: str = "SP"          # "SP" (service principal) | "MSI" (managed identity)
    clouddb_ps_azure_cert_path: str = r"C:\BeyondTrust\certs\public_cert.cer"  # public cert path on the Resource Broker
    clouddb_ps_azure_ssl: bool = True               # sslTRUE (Azure flex servers require TLS) | sslFALSE
    clouddb_ps_azure_sp_client_id: str = ""         # blank → reuse azure_client_id
    clouddb_ps_azure_sp_client_secret: str = ""     # encrypted at rest; blank → reuse azure_client_secret
    clouddb_ps_azure_plugin_private_key: str = ""   # PEM, encrypted at rest; dropped on the jump VM
    clouddb_ps_azure_plugin_passphrase: str = ""    # encrypted at rest
    # GCP cloud-DATABASE Password Safe onboarding (Cloud SQL plugins) — see config.py.
    # No jump host, no cert, no key material: the plugins reach a private-IP instance
    # over the Cloud SQL Data API. All three engines; every channel is now implemented
    # plugin-side, but none has been exercised against a live instance, so it still
    # ships "off".
    passwordsafe_gcp_db_registration_method: str = "off"  # "dataapi" (Cloud SQL Data API) | "off"
    clouddb_ps_platform_gcp_postgres: str = "GCP Cloud SQL PostgreSQL"
    clouddb_ps_platform_gcp_mysql: str = "GCP Cloud SQL MySQL"
    clouddb_ps_platform_gcp_sqlserver: str = "GCP Cloud SQL SQL Server"
    clouddb_ps_gcp_channel: str = "auto"            # "auto" | "data-api" | "cloud-run"
    clouddb_ps_functional_account_gcp_postgres: str = ""
    clouddb_ps_functional_account_gcp_mysql: str = ""
    clouddb_ps_functional_account_gcp_sqlserver: str = ""
    clouddb_ps_gcp_auth_mode: str = "ADC"           # "ADC" | "IMP" | "SA"
    clouddb_ps_gcp_impersonate_target: str = ""     # IMP mode: service account to impersonate
    clouddb_ps_gcp_sa_key: str = ""                 # SA mode override: rotator key, JSON or base64; encrypted. Blank = the dashboard mints one
    clouddb_ps_gcp_rotator_service_account: str = ""  # keep short: MySQL caps IAM db usernames at 32
    clouddb_ps_gcp_fa_secret_version: str = ""  # data-api + SQL Server: REGIONAL secret version
    clouddb_ps_gcp_dbops_audience: str = ""   # cloud-run: OVERRIDE; the deployed service's URL wins
    clouddb_ps_gcp_dbops_ssl: bool = True     # cloud-run: address field 5
    clouddb_ps_gcp_dbops_invokers: str = ""   # roles/run.invoker members; named SAs only
    clouddb_ps_gcp_dbops_ingress: str = "all"  # all | internal
    # int-annotated for the same reason as the k8s token keys below: _read_feature only
    # coerces on an int annotation, and an unset int otherwise 422s the whole panel.
    clouddb_ps_gcp_dbops_min_instances: int = 1
    clouddb_ps_gcp_dbops_concurrency: int = 8
    # k8s ServiceAccount token rotation (Password Safe) — see config.py for the key
    # semantics. Every numeric key below MUST stay annotated `int`: _read_feature's
    # int-coercion branch only fires on an int annotation, and an unset int otherwise
    # reads back as "" and 422s the whole panel (same note as clouddb_ps_import_max_systems).
    k8s_ps_token_rotation_enabled: bool = False
    k8s_ps_token_platform: str = "Kubernetes Service Account Token"
    k8s_ps_pravault_token_platform: str = "PRA Vault Token"
    k8s_ps_functional_account_aws: str = ""
    k8s_ps_functional_account_azure: str = ""
    k8s_ps_functional_account_gcp: str = ""
    k8s_ps_functional_account_local: str = ""
    k8s_ps_pravault_functional_account: str = ""
    k8s_ps_workgroup: str = ""
    k8s_ps_token_mode: str = "longlived"
    k8s_ps_token_ttl_seconds: int = 3600
    k8s_ps_token_change_on_register: bool = True
    k8s_ps_token_delete_legacy_secret: bool = True
    k8s_ps_token_register_on_provision: bool = False
    k8s_ps_pravault_mirror_enabled: bool = True
    k8s_ps_token_checkout_duration_min: int = 15
    k8s_ps_token_address_options: str = ""
    k8s_ps_rotator_apply_rbac: bool = True
    k8s_ps_rotator_gke_sa_email: str = ""
    k8s_ps_rotator_aks_sp_object_id: str = ""
    k8s_ps_rotator_aks_assign_role: bool = True
    k8s_ps_rotator_aks_role: str = "writer"
    k8s_ps_rotator_aks_propagation_seconds: int = 240
    k8s_ps_rotator_eks_username: str = "passwordsafe-rotator"
    k8s_ps_rotator_eks_principal_arn: str = ""
    k8s_ps_rotator_eks_create_access_entry: bool = True
    k8s_ps_rotator_bootstrap_namespace: str = "beyondtrust"
    k8s_ps_rotator_bootstrap_sa: str = "password-safe-rotator"

class PRAFeatureConfig(BaseModel):
    """Privileged Remote Access (PRA/SRA) — brokered access to everything the dashboard
    builds. Provisions Shell Jump, Web Jump, Remote RDP and Protocol Tunnel jump items
    plus PRA Vault accounts, and runs the Gateway hosts those jumps are brokered
    through. Driven by the ``sra`` Terraform provider plus a small REST client.

    The Asset Group and Gateway named here must already exist in PRA — the dashboard
    looks them up by name, it does not create them.

    ``pra_k8s_namespace`` / ``pra_k8s_sa_name`` / ``bt_vault_account_group_id`` live
    here rather than on PasswordSafeFeatureConfig even though the Password Safe token
    rotator also reads them: they name the ServiceAccount PRA injects and the vault
    group PRA drops credentials into, and PRA tunnel provisioning needs them with
    Password Safe rotation off entirely.
    """
    enabled: bool = False
    # PRA API credentials (used by the SRA Terraform provider for Shell Jump provisioning)
    bt_api_host: str = ""
    bt_client_id: str = ""
    bt_client_secret: str = ""      # encrypted at rest
    # REST auth: "oauth" (the client credentials above) or "workload" (the shared
    # BeyondTrust platform identity). The sra Terraform provider keeps the client
    # credentials either way.
    pra_auth_mode: str = "oauth"
    pra_workload_api_url: str = "https://api.beyondtrust.io/site/{site}/pra"
    pra_workload_service_name: str = ""
    # Shell Jump provisioning — Asset Group and Jumpoint must pre-exist in PRA
    bt_jump_group_name: str = ""
    bt_jumpoint_name: str = ""
    # Instance type for the managed shared AWS ECS Gateway host — same Web-Jump OOM
    # story as gcp_jumpoint_machine_type below: t3.small minimum, t3.medium preferred.
    # Blank keeps the config.py default (t3.small). Changing it never resizes a live
    # host: terminate the Gateway host instance and the next deploy recreates it.
    bt_ecs_host_instance_type: str = ""
    # Network-tunnel lease pool for the AWS gateway host. Blank DERIVES it from the
    # gateway subnet (last 8 usable); set to pin one, or "off" to disable. Registered
    # as secondary private IPs on the host ENI, alongside clearing SourceDestCheck.
    # Must match "Managed IP Addresses for Protocol Tunnel" in the Pathfinder
    # console. Per-region `jumpoint_tunnel_pool` wins over this flat key.
    bt_ecs_jumpoint_tunnel_pool: str = ""
    # PRA Configuration API account — the few calls the SRA provider can't make
    # (PRA Vault accounts for cloud-DB onboarding). Blank reuses the credentials above.
    pra_config_api_client_id: str = ""              # blank → reuse bt_client_id
    pra_config_api_client_secret: str = ""          # encrypted at rest; blank → reuse bt_client_secret
    # Azure-specific overrides (leave blank to fall back to the AWS values above)
    azure_bt_jump_group_name: str = ""
    azure_jumpoint_name: str = ""
    # "shared" (default) | "aci" — whether a SINGLE Azure VM deploy borrows the
    # ref-counted clouddb-jumpoint VM or starts its own ACI container group. Editable
    # here so the choice is reversible without a redeploy. Batches always share one ACI.
    azure_vm_jumpoint_mode: str = "shared"
    pra_windows_vault_account_group_id: str = ""   # Vault group for Windows server jump credentials
    # Windows server builds: Shell Jump over OpenSSH by default, RDP jump opt-in.
    windows_ssh_enabled: bool = True
    windows_rdp_default: bool = False
    # VM size for the managed shared Azure Gateway VM — same Web-Jump OOM story as
    # gcp_jumpoint_machine_type below: Standard_B1ms minimum, Standard_B2s preferred.
    # Blank keeps the config.py default (Standard_B2s). Changing it never resizes a
    # live Gateway: delete the Gateway VM and the next deploy recreates it.
    azure_jumpoint_vm_size: str = ""
    # Network-tunnel lease pool for the managed Azure Gateway VM. Blank DERIVES it
    # from the gateway subnet (last 8 usable addresses); set to pin one explicitly,
    # e.g. "10.99.5.200-10.99.5.207", a CIDR, or a single address. Must match
    # "Managed IP Addresses for Protocol Tunnel" on the Gateway in the Pathfinder
    # console — the dashboard cannot read that, and a mismatch surfaces only as the
    # Gateway agent failing its ARP check on a lease. Per-region entries win.
    azure_jumpoint_tunnel_pool: str = ""
    # OT demo cell on AWS: refuse a subnet that auto-assigns public IPs (see config.py).
    ot_aws_require_private_subnet: bool = True
    # OT demo cell on GCP: Purdue-zone firewall rules on the cell's tag (see config.py).
    ot_purdue_firewall_enabled: bool = False
    # The DMZ broker's one way out: CIDRs for agent.<region>.entitle.io (blank =
    # resolve at wiring time), the open-ports escape hatch, and the Config-Management
    # runner's source range that may reach the broker on :22. See config.py.
    ot_entitle_egress_cidrs: str = ""
    ot_dmz_egress_open_ports: bool = False
    ot_config_runner_source_cidr: str = ""
    # GCP-specific overrides (leave blank to fall back to the AWS values above)
    gcp_bt_jump_group_name: str = ""
    gcp_jumpoint_name: str = ""
    # "shared" (default) | "paired" — whether a SINGLE GCP VM deploy borrows the
    # ref-counted Jumpoint host or starts its own bt-jumpoint-<vm>. Editable here so
    # the choice is reversible without a redeploy. Batches always share.
    gcp_vm_jumpoint_mode: str = "shared"
    # Machine type for the managed shared GCP Gateway host. A Web Jump renders headless
    # Chromium ON the Gateway and is OOM-killed below 2 GB — e2-small minimum, e2-medium
    # preferred (see the note on `gcp_jumpoint_machine_type` in config.py). Blank keeps
    # the config.py default (e2-medium). Also declared on the wizard's GCPSetup, but that
    # model is reachable only via PUT /api/setup/config — the OT cell's sizing guard
    # sends operators to Settings, so the key has to live on a panel model too. Changing
    # it never resizes a live Gateway: delete the Gateway VM and the next deploy
    # recreates it at the new size.
    gcp_jumpoint_machine_type: str = ""
    # Network-tunnel alias range (a CIDR) for the GCP gateway VM. Blank DERIVES it
    # from the gateway subnetwork (highest aligned block of 8). A range is refused —
    # an alias range is a prefix. "off" disables it. BOTH halves are create-only on
    # GCE, so an existing gateway must be recreated to gain them. Per-region wins.
    gcp_jumpoint_tunnel_pool: str = ""
    # The identity PRA injects into a managed cluster. Previously env-only, promoted
    # alongside the Password Safe rotation feature that makes them operationally
    # load-bearing (the managed account name is <namespace>/<sa>).
    pra_k8s_namespace: str = "pra-access"
    pra_k8s_sa_name: str = "pra-access"
    bt_vault_account_group_id: str = ""

class EPMLFeatureConfig(BaseModel):
    """Endpoint Privilege Management for Linux (EPM-L) — agent package builds, sync to
    asset storage, and installation tokens, via the BeyondTrust Pathfinder public API.

    The site id comes from ``app.beyondtrust.io/api/platform/currentSite``, but the API
    this talks to is ``api.beyondtrust.io`` — a common mix-up. The PAT must be created
    while that site is the active one; PATs are bound to the site, not the user.
    """
    enabled: bool = False
    # EPM for Linux (EPM-L) — Pathfinder public API gateway at api.beyondtrust.io
    epml_site_id: str = ""          # Pathfinder site UUID; PATs are bound to the site active at creation
    epml_pat: str = ""              # encrypted at rest; Bearer token for EPML API
    # "pat" (above) or "workload" (the shared BeyondTrust platform identity).
    epml_auth_mode: str = "pat"
    epml_workload_service_name: str = ""

class InsightsFeatureConfig(BaseModel):
    """Identity Security Insights (preview) -- connection settings for the read-only client.

    Config-only (see ``_CONFIG_ONLY_FEATURES``): the preview toggle owns
    ``insights_enabled``; this panel holds the connection. Workload identity (the shared
    BeyondTrust platform identity) is the default and the PAT is the fallback, as for
    EPM-L. ``insights_pat`` is in ``SECRET_KEYS``, so the panel never returns it and an
    untouched box leaves it alone.
    """
    insights_site_id: str = ""      # blank = the shared bt_platform_site_id
    insights_base_url: str = "https://api.beyondtrust.io"
    insights_pat: str = ""          # fallback only
    # "workload" (default) or "pat".
    insights_auth_mode: str = "workload"
    insights_workload_service_name: str = ""

class EpmwFeatureConfig(BaseModel):
    """EPM for Windows (preview) -- the demo instance's own connection to an EPM-W instance.

    Config-only (see ``_CONFIG_ONLY_FEATURES``): the preview toggle owns ``epmw_enabled``;
    this panel holds the connection. It is an OAuth API account (client id + secret) on the
    instance's own host, not a PAT and not workload identity. ``epmw_client_secret`` is in
    ``SECRET_KEYS``, so the panel never returns it and an untouched box leaves it alone.
    """
    epmw_base_url: str = ""         # https://<tenant>-services.pm.beyondtrustcloud.com
    epmw_client_id: str = ""
    epmw_client_secret: str = ""
    # Agent install and policy write (see docs/preview/epmw.md). The install key is in
    # SECRET_KEYS, so it is never returned and an untouched box leaves it alone.
    epmw_tenant_id: str = ""
    epmw_installation_id: str = ""
    epmw_group_id: str = ""
    epmw_service_uri: str = ""
    epmw_install_key: str = ""
    epmw_policy_id: str = ""
    epmw_assignable_groups: str = ""


class PipelineTrustFeatureConfig(BaseModel):
    """CI/CD workload identity (preview) -- whether the page may create narrow IAM roles.

    Config-only (see ``_CONFIG_ONLY_FEATURES``): the preview toggle owns
    ``pipeline_trust_enabled`` and the page reads with this off. On, an administrator can
    build a role trusting one repository and one branch or environment
    (``services/pipeline_role_service``).
    """
    pipeline_trust_writes_enabled: bool = False


class IdentityCenterFeatureConfig(BaseModel):
    """AWS IAM Identity Center (preview) -- the region its instance lives in.

    Config-only (see ``_CONFIG_ONLY_FEATURES``): the preview toggle owns
    ``identity_center_enabled``. Blank reads the configured ``aws_region``.
    """
    identity_center_region: str = ""


class VaultFeatureConfig(BaseModel):
    """HashiCorp Vault (preview) -- the address and sign-in ``vault://`` references use.

    Config-only (see ``_CONFIG_ONLY_FEATURES``): the preview toggle owns ``vault_enabled``.
    ``vault_token`` and ``vault_approle_secret_id`` are in ``SECRET_KEYS``, so the panel
    never returns them. The save is checked by ``_guard_vault``: an address the dashboard
    would send its token to has to pass ``vault_service.normalize_addr``.
    """
    vault_addr: str = ""
    vault_namespace: str = ""
    vault_ca_cert: str = ""
    vault_auth_mode: str = "token"
    vault_token: str = ""
    vault_approle_mount: str = "approle"
    vault_approle_role_id: str = ""
    vault_approle_secret_id: str = ""
    vault_jwt_mount: str = "jwt"
    vault_jwt_role: str = ""
    vault_jwt_audience: str = ""
    # Dynamic cloud credentials for workload_credential_lease (slice 4).
    vault_aws_dynamic_enabled: bool = False
    vault_aws_mount: str = "aws"
    vault_aws_role: str = ""
    vault_aws_readonly_role: str = ""
    vault_azure_dynamic_enabled: bool = False
    vault_azure_mount: str = "azure"
    vault_azure_role: str = ""
    vault_azure_readonly_role: str = ""


class PovUiRobotFeatureConfig(BaseModel):
    """The one shared login the POV UI robot (a Playwright browser on the control node) signs
    in with, for every POV: a local Pathfinder account that administers the POV tenants.

    Config-only (see ``_CONFIG_ONLY_FEATURES``): the robot is used per POV, on demand, so the
    panel has no enable toggle. All three are in ``SECRET_KEYS``, so the panel never returns
    them and an untouched box leaves them alone. Each may be a typed value or a secret
    reference (``aws_sm://`` ``azure_kv://`` ``gcp_sm://`` ``bt_safe://``), which
    ``config_service.get`` resolves when the job bundle is built.
    """
    enabled: bool = True
    pov_ui_robot_user: str = ""
    pov_ui_robot_password: str = ""
    pov_ui_robot_totp_secret: str = ""
    pov_ui_robot_dashboard_url: str = ""
    pov_ui_robot_egress_ips: str = ""
    tenant_robot_image: str = "chrweav/tenant-robot:latest"

class PortainerFeatureConfig(BaseModel):
    """Portainer CE — both the connection to a server and the knobs for deploying a
    MANAGED one. ``portainer_url`` / ``portainer_pat`` are either typed in (bring your
    own server) or written by a ``portainer_node_deploy`` job, which is why the deploy
    knobs live on the same panel. ``enabled`` owns ``portainer_enabled``."""
    enabled: bool = False
    portainer_url: str = ""
    portainer_pat: str = ""             # encrypted at rest; token or vault ref (bt_safe:// etc.)
    portainer_verify_ssl: bool = True
    # Managed-node deploy knobs. Cloud-neutral first, then one group per cloud -- the
    # node runs on ONE of them (picked on the deploy form), but each keeps its own
    # image / size / name so switching clouds does not mean re-entering everything.
    portainer_allowed_source_cidrs: str = ""   # CSV of manual firewall source ranges (9443/8000)
    portainer_dashboard_egress_cidr: str = ""  # the dashboard's own egress CIDR; auto-detected on deploy
    portainer_admin_password: str = ""         # encrypted at rest; blank → auto-generated on first run
    portainer_ready_timeout_s: int = 300       # readiness poll budget after the VM boots
    gcp_portainer_image: str = "portainer/portainer-ce:latest"
    gcp_portainer_machine_type: str = "e2-small"
    gcp_portainer_zone: str = ""
    gcp_portainer_name: str = "portainer-server"
    gcp_portainer_boot_disk_gb: int = 20
    gcp_portainer_network_tag: str = "portainer"
    gcp_portainer_allow_open: bool = False     # open 0.0.0.0/0 when the CIDR list is empty (fail-open opt-in)
    # AWS: no zone (the subnet pins the AZ) and no network tag (a dedicated security
    # group replaces GCE's target-tag model).
    aws_portainer_image: str = "portainer/portainer-ce:latest"
    aws_portainer_instance_type: str = "t3.small"
    aws_portainer_name: str = "portainer-server"
    aws_portainer_boot_disk_gb: int = 20
    aws_portainer_allow_open: bool = False
    # Azure: same omissions, and the Standard public IP is Static so the node keeps its
    # address across a recreate.
    azure_portainer_image: str = "portainer/portainer-ce:latest"
    azure_portainer_vm_size: str = "Standard_B1s"
    azure_portainer_name: str = "portainer-server"
    azure_portainer_boot_disk_gb: int = 30
    azure_portainer_allow_open: bool = False
    # Durable state: /data on a separate volume that survives a teardown. Off by
    # default — it outlives the node and bills until something deletes it. The size is
    # per cloud because a PD, an EBS volume and a managed disk are three resources.
    portainer_data_disk_enabled: bool = False
    gcp_portainer_data_disk_gb: int = 10
    aws_portainer_data_disk_gb: int = 10
    azure_portainer_data_disk_gb: int = 10
    # Optional PRA Web Jump brokering the node's UI (chosen per-deploy on the form;
    # these are the Settings-level defaults)
    portainer_ui_web_jump_enabled: bool = False
    portainer_ui_verify_certificate: bool = False
    portainer_ui_jump_group: str = ""
    portainer_ui_jumpoint_name: str = ""
    portainer_ui_vault_account_group_id: str = ""
    portainer_ui_jumpoint_cloud: str = "gcp"

class AnsibleFeatureConfig(BaseModel):
    enabled: bool = False
    # Runner selection — global default plus per-target-cloud overrides.
    ansible_runner: str = "local"            # "local" | "ecs" | "aci" | "gcp" (global fallback)
    ansible_runner_aws: str = ""             # "" | "local" | "ecs"  (AWS targets)
    ansible_runner_azure: str = ""           # "" | "local" | "aci"  (Azure targets)
    ansible_runner_gcp: str = ""             # "" | "local" | "gcp"  (GCP targets)
    ansible_runner_portainer: str = ""       # "" | "local" | "ecs" | "aci" | "gcp"
    # Per-cloud SSH user (each cloud ships with its own stock username
    # convention — see config.py for context).
    ansible_aws_user: str = "ec2-user"
    ansible_azure_user: str = "azureuser"
    ansible_gcp_user: str = "gcp-user"
    ansible_default_user: str = "ec2-user"   # fallback for unknown cloud tags
    # NOTE: storage backend config moved to its own /storage page; the
    # Ansible feature requires a configured + active storage backend before
    # `enabled` can be flipped on (UI-enforced; see /api/storage/backends).
    # AWS ECS runner
    ansible_ecs_cluster: str = "bt-jumpoint"
    ansible_ecs_task_family: str = "ansible-config-mgmt"
    ansible_ecs_subnet_id: str = ""
    ansible_ecs_security_group_ids: str = ""
    ansible_ecs_execution_role_arn: str = ""
    ansible_ecs_cpu: str = "256"
    ansible_ecs_memory: str = "512"
    # Give the Fargate runner a public IP: egress through a public subnet's internet
    # gateway. Off for a private subnet whose route table has a NAT gateway.
    ansible_ecs_assign_public_ip: bool = True
    # Azure ACI runner
    ansible_aci_image: str = "chrweav/ansible-winrm:latest"
    ansible_aci_subnet_id: str = ""
    ansible_aci_ssh_key_secret_name: str = ""
    ansible_aci_acr_server: str = ""
    ansible_aci_acr_username: str = ""
    ansible_aci_acr_password: str = ""      # encrypted at rest
    # GCP Cloud Run runner
    gcp_ansible_cloud_run_region: str = ""
    gcp_ansible_image: str = "chrweav/ansible-winrm:latest"
    gcp_ansible_vpc_connector: str = ""
    # Direct VPC egress (preferred over the connector — no standing infra; the
    # Cloud Run job's NIC lands straight in the subnet). Set BOTH; wins over
    # gcp_ansible_vpc_connector. Egress stays private-ranges-only.
    gcp_run_network: str = ""
    gcp_run_subnetwork: str = ""
    gcp_ansible_runner_service_account: str = ""   # SA the Cloud Run job runs as (required for GCP ephemeral secrets)
    # Ephemeral cloud secrets — managed-account checkout on ECS / Cloud Run. OFF by
    # default; copies a PAM credential into the cloud store (RBAC-locked) for the run.
    ansible_cloud_ephemeral_secrets_enabled: bool = False
    ansible_ephemeral_secret_ttl_min: int = 30     # GC safety-net age
    ansible_ephemeral_kms_key_id: str = ""         # AWS CMK for the ephemeral secret (true read-restriction)
    # Collect-from-dashboard instead of the store copy (services/runner_credential).
    ansible_runner_credential_callback: bool = False
    ansible_ecs_task_role_arn: str = ""            # the ECS task's own identity, proven via STS
    ansible_managed_request_duration_min: int = 60  # PS request duration (must outlast the run)
    # Kubernetes (kubectl/helm) runner — reuses the ECS/ACI/Cloud Run network
    # settings above. "local" runs in-process; cloud modes run cluster-API ops
    # as a one-shot stock kubectl+helm task with clean egress.
    k8s_runner: str = "local"                # "local" | "ecs" | "aci" | "gcp" (global fallback)
    k8s_runner_aws: str = ""                 # "" | "local" | "ecs"  (EKS clusters)
    k8s_runner_azure: str = ""               # "" | "local" | "aci"  (AKS clusters)
    k8s_runner_gcp: str = ""                 # "" | "local" | "gcp"  (GKE clusters)
    k8s_runner_image: str = "dtzar/helm-kubectl:latest"  # shared default for all clouds
    k8s_runner_image_aws: str = ""    # per-cloud override; blank → k8s_runner_image
    k8s_runner_image_azure: str = ""  # e.g. an ACR mirror, to avoid Docker Hub pulls
    k8s_runner_image_gcp: str = ""
    # Ansible image for Kubernetes-cluster / cloud-database targets (localhost plays;
    # carries kubernetes.core + community.postgresql/mysql/general + client libs).
    # Used for ALL cloud runners on k8s/DB targets — never the winrm image.
    ansible_cloud_image: str = "chrweav/ansible-cloud:latest"
    # Who signed a CUSTOM ansible_cloud_image, for a dashboard-owned agent's updater to
    # verify before that agent runs Kubernetes work with it (agent_host_service.k8s_signer):
    # a cosign keyless identity (regex) + issuer, or a cosign public key (PEM). Blank: only
    # the project's own image, signed by its release workflow, runs on owned agents.
    k8s_image_signer_identity: str = ""
    k8s_image_signer_issuer: str = ""
    k8s_image_signer_public_key: str = ""
    # Image-promote runner — always runs as a one-shot task in the target cloud
    # (ECS / ACI / Cloud Run / Container Instances); no per-cloud selector.
    # Blank → the public Docker Hub image; set a full registry path to use a
    # private mirror (e.g. an ACR copy that dodges Docker Hub pull limits).
    # Read by promote_runner_service.
    promote_runner_image: str = ""
    # Per-target-cloud promote-runner config. Most keys fall back to the
    # ansible_*/storage_*/<cloud>_* keys already on this model (single-account
    # installs need set almost nothing) — the fallbacks live in
    # promote_runner_service._resolve_*_runner_config, and the panel's hint text
    # names them. Mirrors promote_runner_* in config.py + StorageConfigPatch;
    # both surfaces write the same config_service keys.
    #
    # Numeric knobs are declared str here even where config.py types them as
    # float, to survive the _read_feature round-trip — it only coerces bool/int,
    # so a float field would fail validation on an unset "" PATCH. Same trick
    # StorageConfigPatch uses.
    #
    # AWS target (ECS Fargate). task_role_arn has no fallback: the task needs
    # s3:PutObject on the staging bucket, which the Ansible runner's role lacks.
    promote_runner_ecs_cluster: str = ""
    promote_runner_ecs_task_family: str = "promote-runner"
    promote_runner_ecs_subnet_id: str = ""
    promote_runner_ecs_security_group_ids: str = ""
    promote_runner_ecs_execution_role_arn: str = ""
    promote_runner_ecs_task_role_arn: str = ""
    promote_runner_ecs_cpu: str = "1024"
    promote_runner_ecs_memory: str = "4096"
    promote_runner_ecs_ephemeral_storage_gib: str = "100"
    promote_runner_aws_staging_bucket: str = ""
    promote_runner_aws_staging_prefix: str = "promote-staging"
    # Azure target (ACI container group).
    promote_runner_azure_resource_group: str = ""
    promote_runner_azure_location: str = ""
    promote_runner_azure_subnet_id: str = ""
    promote_runner_azure_cpu: str = "2"
    promote_runner_azure_memory_gb: str = "4"
    promote_runner_azure_staging_account: str = ""
    promote_runner_azure_staging_container: str = ""
    promote_runner_azure_staging_prefix: str = "promote-staging"
    promote_runner_azure_target_resource_group: str = ""
    promote_runner_azure_target_storage_account_id: str = ""
    # GCP target (Cloud Run job).
    promote_runner_gcp_region: str = ""
    promote_runner_gcp_cpu: str = "4"
    promote_runner_gcp_memory: str = "16Gi"
    promote_runner_gcp_vpc_connector: str = ""
    promote_runner_gcp_service_account: str = ""
    promote_runner_gcp_staging_bucket: str = ""
    promote_runner_gcp_staging_prefix: str = "promote-staging"
    promote_runner_gcp_image_family: str = ""
    # OCI target (Container Instances). OCI's only remote-worker task is the
    # image-promote runner (no Ansible/K8s OCI runner), so its staging_bucket is
    # required with no fallback; compartment/subnet fall back to the primary
    # oci_* config. Read by promote_runner_service._resolve_oci_runner_config.
    promote_runner_oci_staging_bucket: str = ""
    promote_runner_oci_staging_prefix: str = "promote-staging"
    promote_runner_oci_compartment: str = ""
    promote_runner_oci_subnet_ocid: str = ""
    promote_runner_oci_availability_domain: str = ""
    promote_runner_oci_ocpus: str = "2"
    promote_runner_oci_memory_gbs: str = "16"

class EntitleFeatureConfig(BaseModel):
    enabled: bool = False
    # Regional, and defaulted to the US region to match config.Settings. Both
    # defaults have to move together or the Settings panel offers one region while
    # the app runs in another.
    entitle_api_url: str = "https://api.us.entitle.io/v1"
    entitle_api_token: str = ""         # encrypted at rest
    # REST auth: "token" (above) or "workload" (the shared BeyondTrust platform
    # identity). The Terraform provider keeps entitle_api_key / the token.
    entitle_auth_mode: str = "token"
    entitle_workload_api_url: str = "https://api.beyondtrust.io/site/{site}/entitle"
    entitle_workload_service_name: str = ""
    # Resource registration — register built VMs/DBs as Entitle integrations.
    entitle_registration_enabled: bool = False
    entitle_api_key: str = ""           # entitleio/entitle TF provider key; encrypted at rest
    entitle_owner_id: str = ""          # REQUIRED for registration: Entitle user UUID owning created integrations
    entitle_workflow_id: str = ""       # REQUIRED for registration: default approval workflow UUID
    # Per-tier workflows for virtual-application roles and persona bundles (services/
    # entitle_tiers). Blank → entitle_workflow_id, which the UI flags as a fallback.
    entitle_workflow_auto_approve_id: str = ""
    entitle_workflow_single_approver_id: str = ""
    entitle_workflow_two_approver_id: str = ""
    entitle_virtual_app_slug: str = ""  # catalog name; blank → "virtual application"
    # The directory integration the dashboard-* groups were adopted from (user-JIT);
    # lets persona bundles find them without a tenant-wide search.
    entitle_dashboard_groups_integration_id: str = ""
    entitle_endpoint: str = ""          # optional provider endpoint override; blank → derived from the API URL host
    # Inbound: the secret Entitle presents to /api/entitle/rest/* for user-identity
    # grants. Unset → that endpoint is closed, not open.
    entitle_rest_secret: str = ""       # encrypted at rest
    entitle_rest_app_slug: str = ""     # catalog slug for REST integrations; blank → "rest api"
    entitle_agent_token_name: str = ""  # read-only display only; auto-set by ensure_agent_token (not edited here)
    # Agent KMS backend (where the agent vaults integration creds). Per-cloud override;
    # blank → entitle_agent_kms_type. AKS needs azure_secret_manager (the azure_aks
    # module provisions the workload-identity MI + Key Vault it requires); EKS/GKE keep
    # kubernetes_secret_manager.
    entitle_agent_kms_type: str = "kubernetes_secret_manager"
    entitle_agent_kms_type_aws: str = ""
    entitle_agent_kms_type_azure: str = "azure_secret_manager"
    entitle_agent_kms_type_gcp: str = ""
    entitle_agent_service_account: str = "entitle-agent-sa"  # agent pod SA; must match the AKS federated subject
    entitle_ssh_sudo_user: str = ""
    entitle_ssh_private_key_ref: str = ""
    # User-JIT (Phase 4) — operator surfaces these via the Settings panel.
    entitle_user_jit_enabled: bool = False
    entitle_request_portal_url: str = ""
    entitle_resource_ids_json: str = "{}"
    # Rancher connector — register the central Rancher as an Entitle integration.
    # Slug + connection field names are tenant/connector-specific; confirm against
    # the entitle_applications catalog (defaults best-effort).
    entitle_rancher_app_slug: str = "rancher"
    entitle_rancher_url_key: str = "url"
    entitle_rancher_token_key: str = "api_token"
    # Atlas MongoDB connector — an Atlas programmatic API key (Organization Owner, per
    # Entitle's docs), distinct from the provisioning service account.
    entitle_atlas_public_key: str = ""
    entitle_atlas_private_key: str = ""   # encrypted at rest
    entitle_atlas_app_slug: str = ""      # catalog slug; blank → "atlas mongodb"

class ProxmoxFeatureConfig(BaseModel):
    enabled: bool = False
    proxmox_host: str = ""
    proxmox_port: int = 8006
    proxmox_user: str = "root@pam"
    proxmox_token_id: str = ""
    proxmox_token_secret: str = ""      # encrypted at rest
    proxmox_password: str = ""          # encrypted at rest
    proxmox_verify_ssl: bool = False

class SkytapFeatureConfig(BaseModel):
    """Skytap — the first POV lab platform. See services/lab_platforms.py.

    `skytap_api_token` is an API SECURITY TOKEN from the Skytap account page, not the
    account password. Getting that wrong is the most common setup mistake, which is why
    both this label and the client's 401 message name it explicitly.
    """
    enabled: bool = False
    skytap_base_url: str = "https://cloud.skytap.com"
    skytap_username: str = ""
    skytap_api_token: str = ""          # encrypted at rest
    skytap_project_id: str = ""


class PovCloudFeatureConfig(BaseModel):
    """The public clouds a POV instance may also run POVs on.

    Its own panel rather than re-opening the wizard's cloud steps, and the reason is the
    guard in ``_apply_config``: those steps persist every non-secret field whether or not
    it was filled in, so letting a POV instance through them would store
    ``aws_region="us-east-2"`` for four clouds and make each read as half-configured. A
    POV ticks the clouds it uses, deliberately, on this panel.

    The credential fields are the SAME config keys the demo wizard writes — ``aws_*``,
    read by ``aws_service._aws_kwargs``. Not a parallel ``pov_aws_*`` namespace: that
    would be a second place for a credential to live and a second thing to forget to
    rotate, and on a POV instance there is no other writer to collide with.

    **Selecting a cloud here does not re-open the cloud consoles.** ``/aws`` and
    ``/api/aws/*`` stay 404 on a POV — their deploys resolve the global BeyondTrust
    tenant singletons. The POV's view of its cloud is ``/pov/cloud``.

    One cloud's fields per built driver; ``pov_cloud_platform`` accepts only the names in
    ``lab_platforms.CLOUD_PLATFORMS``.

    The panel renders only the selected clouds' blocks, but every field stays declared here
    whatever is chosen. A bound-but-undeclared field is silently DISCARDED on save, and a
    model that changed shape with the selection would drop an unticked cloud's
    credentials — which reads as the dashboard having forgotten them.
    """
    enabled: bool = False
    # A comma-separated list ("aws,azure"), or blank. Validated against the registry
    # rather than a literal tuple here, so a name whose adapter does not exist cannot be
    # stored; normalised to registry order so equal selections are equal strings.
    pov_cloud_platform: str = ""
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""     # encrypted at rest
    aws_region: str = "us-east-2"
    # Keyless AWS: the dashboard's own SPIFFE identity, assuming this role through
    # AssumeRoleWithWebIdentity (services/cloud_federation.py). The SAME keys the SPIFFE
    # and SPIRE panel binds — one setting shown in two places, not a POV copy (the other is the SPIFFE and SPIRE panel) — declared
    # here because the panel's "SPIFFE identity" choice writes them, and an undeclared
    # bound field is discarded on save.
    dashboard_spiffe_identity_enabled: bool = False
    dashboard_spiffe_aud_aws: bool = False
    aws_federation_role_arn: str = ""
    # "federation" = the SPIFFE identity is the EVERYDAY credential and Workload
    # Credentials serves only jobs (services/workload_credential_lease). The same key the
    # Workload Credentials panel binds; that panel keeps the rest of WLC's settings.
    wlc_aws_everyday_source: str = "lease"
    # The Azure twins. With the SPIFFE identity, azure_client_id is the app whose
    # federated credential trusts the dashboard, and azure_client_secret stays blank.
    dashboard_spiffe_aud_azure: bool = False
    wlc_azure_everyday_source: str = "lease"
    # GCP: the workload identity provider (a resource name — GCP's "audience") and the
    # service account it acts as, both the SPIFFE and SPIRE panel's keys; and the Entitle
    # just-in-time provision role (services/pov_cloud_gcp._privileged).
    dashboard_spiffe_aud_gcp: str = ""
    gcp_federation_service_account: str = ""
    pov_gcp_provision_source: str = ""
    pov_gcp_entitle_target_type: str = "role"
    pov_gcp_entitle_target_id: str = ""
    pov_gcp_entitle_grant_minutes: int = 60
    entitle_machine_identity_email: str = ""
    azure_client_id: str = ""
    azure_client_secret: str = ""       # encrypted at rest
    azure_tenant_id: str = ""
    azure_subscription_id: str = ""
    azure_location: str = "centralus"
    gcp_project_id: str = ""
    gcp_service_account_json: str = ""  # encrypted at rest
    gcp_region: str = "us-central1"
    oci_tenancy_ocid: str = ""
    oci_user_ocid: str = ""
    oci_fingerprint: str = ""
    oci_private_key: str = ""            # encrypted at rest
    oci_private_key_passphrase: str = ""  # encrypted at rest
    oci_compartment_ocid: str = ""
    oci_region: str = "us-ashburn-1"

    @field_validator("pov_cloud_platform")
    @classmethod
    def _known_cloud(cls, v: str) -> str:
        from ..services import lab_platforms
        names = [p.strip().lower() for p in (v or "").split(",") if p.strip()]
        unknown = [p for p in names if p not in lab_platforms.CLOUD_PLATFORMS]
        if unknown:
            raise ValueError(
                f"{', '.join(unknown)} is not a POV cloud platform this build supports; "
                f"choose from {', '.join(lab_platforms.CLOUD_PLATFORMS)} or leave it blank")
        return ",".join(lab_platforms.parse_clouds(",".join(names)))


class VSphereFeatureConfig(BaseModel):
    enabled: bool = False
    vsphere_host: str = ""
    vsphere_port: int = 443
    vsphere_user: str = "administrator@vsphere.local"
    vsphere_password: str = ""          # encrypted at rest
    vsphere_verify_ssl: bool = False
    vsphere_datacenter: str = ""

class HyperVFeatureConfig(BaseModel):
    enabled: bool = False
    hyperv_host: str = ""
    hyperv_port: int = 5985
    hyperv_username: str = ""
    hyperv_password: str = ""           # encrypted at rest
    hyperv_use_ssl: bool = False
    hyperv_verify_ssl: bool = False
    hyperv_transport: str = "ntlm"

class NutanixFeatureConfig(BaseModel):
    enabled: bool = False
    nutanix_host: str = ""
    nutanix_port: int = 9440
    nutanix_username: str = "admin"
    nutanix_password: str = ""          # encrypted at rest
    nutanix_verify_ssl: bool = False

class XcpNgFeatureConfig(BaseModel):
    enabled: bool = False
    xcpng_host: str = ""
    xcpng_username: str = "root"
    xcpng_password: str = ""            # encrypted at rest
    xcpng_verify_ssl: bool = False


class CloudDatabaseFeatureConfig(BaseModel):
    """Config panel for the Databases feature. Graduated from preview to GA
    once every engine (PostgreSQL / MySQL / SQL Server) was validated end-to-end on
    all three clouds. The toggle owns `cloud_database_enabled` via its own `enabled`
    field (feature name → key through _feature_to_cfg_key, like cost_explorer /
    admission_control); the rest hold the per-cloud Managed-DB network IDs the
    sandbox emits (normally pushed via /api/setup/import)."""
    enabled: bool = False
    # AWS RDS
    aws_db_subnet_group_name: str = ""
    aws_db_parameter_group_name: str = ""            # postgres: rds.force_ssl=0 group
    aws_db_mysql_parameter_group_name: str = ""      # mysql: require_secure_transport=0 group
    aws_db_security_group_id: str = ""
    # Azure Flexible Server
    azure_db_subnet_id: str = ""                      # postgres delegated subnet
    azure_db_private_dns_zone_id: str = ""            # postgres DNS zone
    azure_db_mysql_subnet_id: str = ""                # mysql delegated subnet (own)
    azure_db_mysql_private_dns_zone_id: str = ""      # mysql DNS zone (own)
    azure_db_sqlserver_subnet_id: str = ""            # sqlserver private-endpoint subnet (plain, not delegated)
    azure_db_sqlserver_private_dns_zone_id: str = ""  # sqlserver privatelink.database.windows.net zone
    # GCP Cloud SQL
    gcp_db_network: str = ""
    # MongoDB Atlas — one Atlas project per cluster, created in this organization by a
    # service account (OAuth client credentials) holding Organization Project Creator.
    atlas_org_id: str = ""
    atlas_client_id: str = ""
    atlas_client_secret: str = ""                     # SECRET — see _SECRET_FEATURE_KEYS
    atlas_default_tier: str = ""                      # blank → FLEX; or M10, M20, ...
    atlas_extra_access_cidrs: str = ""                # CSV added to every cluster's access list (e.g. Entitle's IPs)


class K8sManagementFeatureConfig(BaseModel):
    """Config panel for the Kubernetes Management feature. Graduated from preview to
    GA once provision (EKS/AKS/GKE), register, PRA broker/tunnel, and Entitle
    real-identity JIT were validated end-to-end. The toggle owns
    `k8s_management_enabled` via its own `enabled` field (feature name → key through
    _feature_to_cfg_key, like cost_explorer / cloud_database); the rest hold the AWS
    EKS cluster-provisioning defaults the sandbox emits (the two private k8s subnet
    ids) plus optional version / node-size defaults and the Rancher / Entra-RBAC
    knobs. Normally pushed via /api/setup/import. Registering an existing cluster
    needs none of this — it's only for §1.1a provisioning."""
    enabled: bool = False
    # AWS EKS provisioning (§1.1a) — the two private k8s subnets (2 AZs) the
    # cluster + node group land in.
    aws_k8s_subnet_a_id: str = ""
    aws_k8s_subnet_b_id: str = ""
    # Optional defaults (blank → the terraform/k8s_cluster/aws_eks module defaults).
    aws_eks_vpc_cidr: str = ""            # the EKS build's OWN VPC (blank → 10.97.0.0/16); must not overlap the sandbox VPC 10.99.0.0/16
    aws_eks_k8s_version: str = ""
    aws_eks_node_instance_type: str = ""
    # OCI OKE provisioning defaults (blank → the terraform/k8s_cluster/oci_oke
    # module defaults). The provision form overrides the CIDR per-cluster via the
    # shared vpc_cidr request field.
    oci_oke_vcn_cidr: str = ""            # the OKE build's OWN VCN (blank → 10.96.0.0/16); must not overlap the sandbox VCN 10.98.0.0/16
    # Rancher management plane (import model). The central Rancher server runs as
    # a single privileged container on a PUBLIC GCE COS VM (gcp_rancher_* below);
    # runtime ids (rancher_server_url / rancher_api_token) are set by the deploy
    # job, not entered here. Only the bootstrap password + node knobs are input.
    rancher_bootstrap_password: str = ""      # first-run admin bootstrap; encrypted at rest
    rancher_admin_password: str = ""          # admin UI password for auto first-run; blank = auto-generate a distinct one (Rancher forbids reusing the bootstrap password), surfaced in the Containers panel + job result; ≥12 chars; encrypted at rest
    rancher_auto_first_run: bool = True       # auto-complete Rancher's first-run wizard on a fresh deploy (change admin password + accept EULA/telemetry); off = leave the manual Welcome wizard
    rancher_verify_tls: bool = False          # verify the node's TLS cert on API calls (False = self-signed)
    rancher_allowed_source_cidrs: str = ""    # OPTIONAL/ADDITIVE CSV CIDRs for the node's public-IP GCE firewall (tcp 80/443). Provisioned clusters' egress IPs + the dashboard-managed Web-Jump Jumpoint IP are auto-added; use this only for extra operator IPs + pre-existing operator Jumpoints. Fully empty (manual + auto) = NOT opened unless gcp_rancher_allow_open
    rancher_dashboard_egress_cidr: str = ""   # the dashboard's own egress IP/CIDR (auto-detected; a manually-set pool CIDR that contains the detected IP is kept)
    rancher_acme_domain: str = ""             # the node serves a publicly trusted Let's Encrypt certificate for this FQDN instead of its self-signed one, via Rancher's built-in ACME client (auto-renewing). "" = self-signed. REQUIRED when a TLS-inspecting proxy (e.g. Cloudflare Gateway) sits in front of you: such a proxy verifies the ORIGIN cert and kills the handshake on a self-signed one, which no client-side "ignore cert" can bypass. Two preconditions, both enforced at deploy: an A record for this name must already point at the node's external IP, and port 80 is opened to 0.0.0.0/0 for the HTTP-01 challenge (a SEPARATE rule -- 443 stays source-restricted). The node is then addressed BY NAME (server_url follows this), because a cert cannot cover a bare IP and an IP literal sends no SNI. Note Let's Encrypt allows 5 certs per exact name per week and the node does not persist ACME state, so each redeploy re-issues.
    rancher_ready_timeout_s: int = 360        # deploy readiness poll budget
    rancher_api_transport: str = "direct"     # direct | runner (in-cloud Cloud Run curl — for corp networks whose TLS inspection blocks the node's self-signed cert)
    rancher_runner_source_cidr: str = ""      # VPC connector /28 auto-added to the node firewall when transport=runner
    # GCE COS Rancher node deploy knobs (see config.py gcp_rancher_*).
    gcp_rancher_image: str = "rancher/rancher:latest"
    gcp_rancher_machine_type: str = "e2-medium"   # ≥4 GB required
    gcp_rancher_zone: str = ""                # blank → gcp_zone
    gcp_rancher_name: str = "rancher-server"
    gcp_rancher_boot_disk_gb: int = 30
    gcp_rancher_network_tag: str = "rancher"
    gcp_rancher_allow_open: bool = False      # open 0.0.0.0/0 when allowed_source_cidrs is empty
    # AWS: no zone (an EC2 subnet pins the AZ) and no network tag (a dedicated security
    # group replaces GCE's target-tag model).
    aws_rancher_image: str = "rancher/rancher:latest"
    aws_rancher_instance_type: str = "t3.medium"   # ≥4 GB required; t3.small (2 GB) OOMs
    aws_rancher_name: str = "rancher-server"
    aws_rancher_boot_disk_gb: int = 30
    aws_rancher_allow_open: bool = False
    # Azure: same omissions, and the Standard public IP is Static so the node keeps its
    # address across a recreate.
    azure_rancher_image: str = "rancher/rancher:latest"
    azure_rancher_vm_size: str = "Standard_B2s"    # ≥4 GB required; Standard_B1s (1 GB) OOMs
    azure_rancher_name: str = "rancher-server"
    azure_rancher_boot_disk_gb: int = 30
    azure_rancher_allow_open: bool = False
    # Rancher UI PRA web-broker (opt-in zero-trust access without opening CIDRs).
    # Bound in the k8s_management panel, mirroring the Portainer panel's
    # portainer_ui_* group — these are the DEFAULTS the Containers deploy form
    # starts from (asset group / gateway / vault group are also per-deploy picks).
    rancher_ui_web_jump_enabled: bool = False
    rancher_ui_verify_certificate: bool = False  # sra_web_jump verify_certificate — distinct from rancher_verify_tls, which is the dashboard's own httpx verify on Rancher API calls
    rancher_ui_jump_group: str = ""
    rancher_ui_jumpoint_name: str = ""
    # NOT bound in the panel and read by nothing: a Web Jump has no local listen
    # port (that belongs to protocol-tunnel jumps — see k8s_api_tunnel_local_port).
    # Left settable by env only so an existing RANCHER_UI_LOCAL_PORT doesn't break;
    # don't wire an input to it without a consumer. Kept plain `int` regardless, so
    # the unset read-back is 443 and not "" (see CostExplorerFeatureConfig).
    rancher_ui_local_port: int = 443
    rancher_ui_jumpoint_cloud: str = "gcp"    # which dashboard-managed Jumpoint host brokers the Rancher UI (gcp|aws|azure); its egress IP is auto-whitelisted
    rancher_ui_vault_account_group_id: str = ""  # default PRA Vault account group (numeric id) for the vaulted admin credential; usually chosen per-deploy instead
    # Entra/IdP group → cluster RBAC (real-identity JIT demo): default group the
    # per-cluster "Entra group" action binds (overridable in the action). Members get
    # entra_rbac_group_role; Entitle's Entra-ID integration JIT-grants membership.
    entra_rbac_group_id: str = ""             # Entra group Object ID (GUID)
    entra_rbac_group_name: str = ""           # OPTIONAL friendly name (display only)
    entra_rbac_group_role: str = "cluster-admin"  # ClusterRole the group binds to
    # Subject prefix Entitle's Kubernetes integration binds for a JIT grant
    # (<prefix>:<email>) — also what a user passes to `kubectl --as=` when consuming
    # an "Impersonation access" grant. Default "entitle".
    entitle_k8s_user_prefix: str = "entitle"
    # Entra OIDC federation for EKS (the "Entra federation" action's AWS leg): a
    # shared Entra app registration associated as the cluster's OIDC IdP so a user's
    # Entra token authenticates and its group OIDs match the binding above.
    entra_oidc_client_id: str = ""            # shared Entra app client id (OIDC audience); required to federate EKS
    entra_oidc_issuer_url: str = ""           # blank → https://login.microsoftonline.com/<azure_tenant_id>/v2.0
    entra_oidc_username_claim: str = "oid"    # OIDC username claim (portable Entra user Object ID)
    entra_oidc_groups_claim: str = "groups"   # OIDC groups claim (Entra emits group Object IDs)
    # Which IdP managed clusters federate with: entra (the keys above) | okta |
    # pingone | oidc. The non-Entra providers share the k8s_oidc_* keys. See config.py.
    k8s_oidc_provider: str = "entra"
    k8s_oidc_issuer_url: str = ""
    k8s_oidc_client_id: str = ""
    k8s_oidc_username_claim: str = "sub"
    k8s_oidc_groups_claim: str = "groups"
    k8s_oidc_grant_type: str = "device-code"  # device-code | authcode
    k8s_oidc_rbac_group_id: str = ""          # the group as the groups claim carries it
    # Dex — how people reach on-prem clusters (the only way). See config.py.
    dex_issuer_url: str = ""
    dex_k8s_client_id: str = "kubernetes"
    dex_ca_pem: str = ""
    # GKE Workforce Identity Federation (the "Entra federation" action's GCP leg):
    # users reach GKE via Connect Gateway as workforce identities; RBAC subject is
    # principalSet://…/workforcePools/<pool>/group/<entra-oid>. Pool + provider are
    # created once at the org level (gcloud iam workforce-pools).
    gcp_workforce_pool_id: str = ""           # bare workforce pool id (e.g. bt-entra-pool); required to federate GKE
    gcp_workforce_provider_id: str = ""       # OIDC provider id in the pool (for the end-user login config)
    gcp_workforce_location: str = "global"    # workforce pool location (always "global" today)


class VirtualDesktopsFeatureConfig(BaseModel):
    """Config-only panel (no `enabled`) for the Virtual Desktops PREVIEW feature.
    The preview toggle owns `vdesktops_enabled`; this panel holds the per-cloud
    desktop-pool defaults. Only the Azure keys are sandbox-emitted — the AWS and GCP
    ones are set by hand, and both are OPTIONAL because each falls back to that
    cloud's ordinary VM subnet (see region_config secondary_fallbacks). Normally
    pushed via /api/setup/import. See _CONFIG_ONLY_FEATURES."""
    # The dedicated non-delegated desktops subnet (sandbox: desktops-subnet,
    # 10.99.6.0/24). Pools default here. Its NSG allows outbound 443 so the RS
    # jump client can register at first boot. aci-subnet (ACI-delegated) can't
    # host VM NICs — picking it is what broke the first Win 11 pool deploy.
    azure_desktops_subnet_id: str = ""
    # Default pool VM size (blank → the pool form's own default). Win 11 / Trusted
    # Launch needs a Gen2 size (e.g. Standard_D2s_v3) — NOT a B-series.
    azure_desktops_vm_size: str = ""
    # PRA Vault account-group id (numeric) for RDP credential injection on Windows
    # seats (Phase 2). Blank → the account lands in PRA's Default group.
    azure_desktops_vault_account_group_id: str = ""
    # Comma-separated resource groups that "Adopt existing" scans for VMs the
    # dashboard did not build (an existing AVD session host, say). The dashboard's
    # identity needs Reader + Virtual Machine Contributor on each. Adopted seats are
    # never terminated — see vdesktop_service.ADOPTED_KIND.
    azure_desktops_discovery_resource_groups: str = ""
    # AWS. Blank → aws_region.<r>.desktops_subnet_id, then aws_default_subnet_id.
    # Safe to inherit the VM subnet here: no AWS subnet is delegated the way Azure's
    # aci-subnet is, so there is no subnet that silently cannot host a desktop.
    aws_desktops_subnet_id: str = ""
    # Blank → the pool form's own default. AWS pools are Linux-only.
    aws_desktops_instance_type: str = ""
    # GCP. Blank → gcp_region.<r>.desktops_subnetwork, then gcp_subnetwork. Full
    # self-link, matching what /api/gcp/network-options returns.
    gcp_desktops_subnetwork: str = ""
    gcp_desktops_machine_type: str = ""


class CostExplorerFeatureConfig(BaseModel):
    """Cloud cost tracking. The toggle owns `cost_explorer_enabled` (the feature
    name maps to it via _feature_to_cfg_key). `cost_monthly_budget` is the monthly
    spend budget used for the over/approaching alerts (0 = no budget); each
    `cost_budget_<cloud>` is that cloud's own budget, checked in addition to it.

    Every budget field must be BOTH declared here and listed on _blank_to_zero below.
    Miss the field and the value is dropped on save (pydantic ignores unknown extras,
    so patch_feature_config never sees it) while the form input reads back blank
    forever; miss the validator and an unset key reads back "" from config_service —
    _read_feature coerces bool and int only, never float — which then 422s the whole
    panel on save. tests/test_setup_feature_roundtrip.py pins both halves."""
    enabled: bool = False
    cost_monthly_budget: float = 0.0
    cost_budget_aws: float = 0.0
    cost_budget_azure: float = 0.0
    cost_budget_gcp: float = 0.0
    cost_budget_oci: float = 0.0
    gcp_billing_export_table: str = ""
    # Not a bill: the demo hub's list-price estimate per presenter (services/demo_budget).
    demo_monthly_budget_usd: float = 0.0
    # Flat control-plane fees per cluster-hour (services/demo_cell_cost). Blank reads back
    # as the list-price default, not 0: a blank is "not overridden", and a free control
    # plane is entered as 0 on purpose.
    k8s_control_plane_usd_per_hour_aws: float = 0.10
    k8s_control_plane_usd_per_hour_gcp: float = 0.10
    k8s_control_plane_usd_per_hour_azure: float = 0.0

    @field_validator("cost_monthly_budget", "cost_budget_aws", "cost_budget_azure",
                     "cost_budget_gcp", "cost_budget_oci", "demo_monthly_budget_usd",
                     mode="before")
    @classmethod
    def _blank_to_zero(cls, v):
        # An empty/blank input (no budget) round-trips as "" / null — treat as 0.
        return 0.0 if v in (None, "") else v

    @field_validator("k8s_control_plane_usd_per_hour_aws", "k8s_control_plane_usd_per_hour_gcp",
                     "k8s_control_plane_usd_per_hour_azure", mode="before")
    @classmethod
    def _blank_to_list_price(cls, v, info):
        if v not in (None, ""):
            return v
        from ..services.demo_cell_cost import CONTROL_PLANE_DEFAULTS
        return CONTROL_PLANE_DEFAULTS[info.field_name.rsplit("_", 1)[1]]


class AdmissionControlFeatureConfig(BaseModel):
    """Action-level policy guardrails (pre-action admission control). The toggle owns
    `admission_control_enabled` (feature name → key via _feature_to_cfg_key).
    `admission_gated_actions` selects which deploy actions are gated; the rest are
    caps injected into the Rego policies as input.limits. All lists accept JSON
    (["a","b"]) or CSV (a,b)."""
    enabled: bool = False
    admission_gated_actions: str = ""
    admission_allowed_regions: str = ""
    admission_denied_instance_types: str = ""
    admission_prod_window: str = ""
    # Whether a policy's `needs_approval` verdict is acted on or merely logged.
    # FALSE by default, and deliberately so: enforcing it changes the outcome of an
    # action that previously proceeded, and the guardrails doc described the verdict
    # as advisory — so a custom rule may well be relying on that. Plain `bool`, never
    # Optional[bool]: _read_feature keys off the annotation, and an Optional would read
    # back as "" for an unset key and 422 the whole panel on save.
    admission_enforce_needs_approval: bool = False


class ResourceExpiryFeatureConfig(BaseModel):
    """Auto-delete timer. The toggle owns `resource_expiry_enabled` (feature name → key
    via _feature_to_cfg_key) and turns on stamping, display and warning ONLY — deletion
    additionally requires `resource_expiry_enforce`, default off, so enabling the feature
    is observe-only until an operator opts in. `resource_expiry_default_hours` = 0 means
    new deploys aren't stamped either, so an install that enables this without choosing a
    default is inert twice over.

    Every numeric field is annotated plain `int`, never Optional[int]: _read_feature keys
    off `info.annotation is int`, so an Optional would read back as "" for an unset key
    and 422 the whole panel on save — the exact regression
    tests/test_setup_feature_roundtrip.py exists to pin.

    Hard floors (minimum lifetime, reap grace, arming delay, per-pass cap) are module
    constants in services/expiry_policy.py, NOT keys here, so no configuration can reach
    past them. `resource_expiry_armed_at` / `_last_sweep` are runtime state the reaper
    writes and are deliberately absent for the same reason.
    """
    enabled: bool = False
    resource_expiry_enforce: bool = False
    resource_expiry_dry_run: bool = True
    resource_expiry_default_hours: int = 0
    pov_expiry_default_hours: int = 0
    resource_expiry_extend_hours: int = 24
    resource_expiry_max_total_hours: int = 720
    resource_expiry_warn_hours: int = 24
    resource_expiry_grace_minutes: int = 30
    resource_expiry_sweep_interval_minutes: int = 30
    resource_expiry_sweep_retention_days: int = 7
    resource_expiry_max_per_pass: int = 10
    resource_expiry_allow_never: bool = False
    resource_expiry_exempt_workgroups: str = ""


class WorkerFeatureConfig(BaseModel):
    """Background job-worker concurrency. Config-only (see ``_CONFIG_ONLY_FEATURES``):
    the worker is always running, so an enable toggle would be a switch with one
    position. `enabled` is carried only because every panel model has it.

    How many jobs the worker runs at once, tiered because the jobs are not alike —
    ``jobs_worker.HEAVY/MEDIUM/LIGHT_TYPES`` owns which type is which, since that
    partition is only reviewable next to the dispatch table. These caps take effect on
    the worker's next supervisor pass (~5s, bounded by config_service's cache) without a
    restart, which is the whole reason they are here rather than environment-only.

    Every numeric field is annotated plain `int`, never Optional[int]: _read_feature keys
    off `info.annotation is int`, so an Optional would read back as "" for an unset key
    and 422 the whole panel on save — the exact regression
    tests/test_setup_feature_roundtrip.py exists to pin.

    Hard ceilings (how high each cap may go, and the executor/drain bounds) are module
    constants in services/worker_policy.py, NOT keys here, so no configuration can reach
    past them. `worker_runtime_status` is runtime state the worker writes and is
    deliberately absent for the same reason `resource_expiry_last_sweep` is.

    Deliberately absent for a different reason: `db_pool_size` / `db_max_overflow`.
    create_engine runs at import in database.py, before any connection exists, so the
    pool that connects to the database cannot be sized from a value stored in it. They
    are environment-only, and the worker clamps these caps down to what the pool can
    actually serve — reporting that in the status readout.
    """
    enabled: bool = False
    worker_heavy_concurrency: int = 2
    worker_medium_concurrency: int = 1
    worker_light_concurrency: int = 3
    worker_max_concurrency: int = 3
    worker_executor_threads: int = 0
    worker_drain_timeout_s: int = 20


class ChangeWindowsFeatureConfig(BaseModel):
    """Change-window policy. Config-only (see ``_CONFIG_ONLY_FEATURES``): the scheduler
    columns ship on every install and a job with no schedule is unaffected by any of
    this, so an enable toggle would be a switch with one position. `enabled` is carried
    only because every panel model has it.

    The WINDOWS themselves are rows in ``change_windows``, not keys here — a window has
    a name people pick it by, and a set of named records does not fit a flat config
    model. They are managed through ``/api/change-windows``, which the same panel hosts.
    Only the three genuine policy settings live here.

    ``change_window_grace_minutes`` is annotated plain `int`, never Optional[int]:
    _read_feature keys off `info.annotation is int`, so an Optional would read back as
    "" for an unset key and 422 the whole panel on save — the regression
    tests/test_setup_feature_roundtrip.py exists to pin.
    """
    enabled: bool = False
    # Off by default. Turning it on affects only changes booked from that moment: the
    # requirement is STORED on each job at creation, so this can neither freeze changes
    # already queued nor release ones already waiting on an approver.
    change_approval_required: bool = False
    # Off by default, and that default is the point of the gate — an approval the
    # requester can grant themselves is not one. On only makes sense for a single-
    # operator install.
    change_approval_allow_self: bool = False
    # How long a change booked for a bare time (rather than a named window) stays
    # eligible before it counts as missed. Named windows use their own length.
    change_window_grace_minutes: int = 60


class MultiRegionFeatureConfig(BaseModel):
    """Config-only panel that hosts the per-region config-set editors for AWS, GCP
    and Azure. The region maps themselves live under ``<cloud>_region_configs`` and
    are read/written via GET/PUT ``/api/setup/regions/{cloud}`` — this model carries
    no flat keys, it just gives the Settings UI a panel to mount those editors in."""
    enabled: bool = False


class OidcFeatureConfig(BaseModel):
    """Generic OpenID Connect SSO. Config-only: there is no separate enable flag —
    SSO is live once an issuer and client id are set, which is exactly what
    ``oidc_service.is_configured()`` checks, so a second source of truth would
    only be able to disagree with it."""
    enabled: bool = False
    # The browser-facing origin both SSO callbacks are built from — services/public_url
    # ui_configured(). Distinct from public_base_url, which is the agent audience.
    ui_base_url: str = ""
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_provider_name: str = ""
    oidc_scopes: str = ""
    oidc_groups_claim: str = ""
    # Workload tokens from this (or another) IdP, mapped to service accounts. Off until
    # the audience is set -- see services/external_workload for what each one means.
    workload_idp_issuer: str = ""
    workload_idp_audience: str = ""
    workload_idp_extra_issuers: str = ""


class DirectoriesFeatureConfig(BaseModel):
    """Config panel for managed directories (services/directory_service). Config-only:
    the PREVIEW toggle (_PREVIEW_FLAGS) owns `directories_enabled`, so `enabled` here is
    carried only because every panel model has it. The Password Safe keys for the directory
    administrator live here rather than on the Password Safe panel because they only
    mean anything when this feature is on."""
    enabled: bool = False
    directory_aws_default_edition: str = "Standard"
    directory_gcp_reserved_ip_range: str = ""
    directory_join_default_ou: str = ""
    directory_idp_page_size: int = 50
    directory_health_interval_minutes: int = 15
    directory_health_deep_interval_hours: int = 6
    gcp_domain_join_service_account: str = ""
    passwordsafe_directory_functional_account: str = ""
    passwordsafe_directory_change_password_on_register: bool = True


class CloudFunctionsFeatureConfig(BaseModel):
    """Config panel for the Cloud Functions feature. Graduated from preview to GA once
    a dashboard-authored handler was deployed and invoked end-to-end against both a
    MySQL and a SQL Server managed database on GCP. The toggle owns
    `cloud_functions_enabled` via its own `enabled` field (feature name → key through
    _feature_to_cfg_key, like cost_explorer / cloud_database / k8s_management); the
    rest hold the package stores and the optional VPC/VNet attachment ids.

    Azure has no bucket field on purpose: run-from-package needs a blob + SAS on the
    dashboard's own storage account (`storage_azure_account`), so only the container
    name is configurable here."""
    enabled: bool = False
    function_package_s3_bucket: str = ""
    function_package_gcs_bucket: str = ""
    function_package_azure_container: str = "function-packages"
    # B1 supports VNet integration AND run-from-package. Y1 (Consumption) does not
    # do VNet integration — the module rejects Y1 + a subnet at plan time.
    azure_functions_plan_sku: str = "B1"
    # Blank → the function deploys public-only (no VPC/VNet attachment).
    aws_functions_subnet_ids: str = ""
    aws_functions_security_group_ids: str = ""
    azure_functions_subnet_id: str = ""
    gcp_functions_network: str = ""
    gcp_functions_subnetwork: str = ""
    gcp_functions_vpc_connector: str = ""
    gcp_functions_service_account: str = ""


class CredentialGatewayFeatureConfig(BaseModel):
    """Config panel for the managed Credential Gateway (two Azure Container Apps).

    The toggle owns `credential_gateway_enabled` through its own `enabled` field. The
    gateway gets an identity of its OWN here -- the Workload Credentials or Password Safe
    credential it reads from -- rather than the dashboard's global singletons, so it runs
    least-privilege. Three of these are secrets: the ghcr pull token, the WLC token and
    the Password Safe API key (see secret_hygiene.SECRET_KEYS)."""
    enabled: bool = False
    credential_gateway_image_version: str = "26.4.0"
    credential_gateway_image_repo: str = "ghcr.io/weaverlab-xyz/credential-gateway"
    credential_gateway_registry_user: str = ""
    credential_gateway_registry_token: str = ""
    credential_gateway_cloud: str = "azure"
    credential_gateway_gcp_project: str = ""
    credential_gateway_gcp_region: str = ""
    credential_gateway_aws_region: str = ""
    credential_gateway_aws_certificate_arn: str = ""
    credential_gateway_aws_vpc_id: str = ""
    credential_gateway_aws_subnet_ids: str = ""
    credential_gateway_resource_group: str = ""
    credential_gateway_location: str = ""
    credential_gateway_mcp_allowed_origins: str = ""
    credential_gateway_mcp_max_stream_life: str = "1h"
    credential_gateway_mcp_stream_idle_timeout: str = "10m"
    credential_gateway_spiffe_trust_domain: str = ""
    credential_gateway_spiffe_bundle_endpoint: str = ""
    credential_gateway_spiffe_bootstrap_bundle: str = ""
    credential_gateway_spiffe_endpoint_id: str = ""
    credential_gateway_spiffe_audience: str = "ccgateway"
    credential_gateway_min_replicas: int = 1
    credential_gateway_max_replicas: int = 2
    credential_gateway_scale_cpu_target: int = 60
    credential_gateway_scale_concurrency: int = 80
    credential_gateway_allowed_cidrs: str = ""
    credential_gateway_proxy_external: bool = False
    credential_gateway_provider_type: str = "workloadcreds"
    credential_gateway_wlc_site_id: str = ""
    credential_gateway_wlc_token: str = ""
    credential_gateway_ps_base_url: str = ""
    credential_gateway_ps_api_key: str = ""
    credential_gateway_ps_runas: str = ""


class CertLabFeatureConfig(BaseModel):
    """Config-only panel (no `enabled`) for the Certificate Lab PREVIEW feature.
    The preview toggle owns `cert_lab_enabled`; this panel holds the Password Safe
    objects the "Certificate" plugin needs and the certificate-profile defaults.
    See _CONFIG_ONLY_FEATURES.

    TWO of these are secrets: `cert_ps_bi_api_key` and `cert_ps_bi_client_secret`. Both of
    the plugin's credentials — the CA enrollment identity and the BeyondInsight one that
    writes to Secrets Safe — ride ONE Password Safe functional account, which is the
    protected field built for exactly that, and in `reference` mode this panel only NAMES
    that account. In `create` mode the dashboard composes it, and it holds the CA half for
    the moment it takes to POST it (straight out of the build's terraform outputs, never
    stored) — but the BeyondInsight half has to be held here, in one of the two shapes the
    plugin accepts. It prefers OAuth client credentials, which ride the account's own API
    key and secret fields; `cert_ps_bi_client_secret` is that registration's secret, and
    blank falls back to the dashboard's own `pscli_client_secret`, same tenant by
    construction. `cert_ps_bi_api_key` is the older packed form's registration key.

    Nothing secret belongs on the managed system's address or the account name either,
    since neither is protected and both are visible anywhere Password Safe shows the
    object."""
    # TWO platforms: the plugin ships as two .psplugin packages over a shared core, and
    # "Subordinate CA" is a separate platform with separate access control. Both names
    # are declared here because a key bound in the panel but missing from this model is
    # DISCARDED on save.
    cert_ps_platform: str = "Certificate"
    cert_ps_subca_platform: str = "Subordinate CA"
    cert_ps_workgroup: str = ""
    # reference mode only — in create mode the dashboard mints one per CA and records
    # its name on the CertLab row instead. One per PACKAGE, because a functional account
    # is platform-bound and a managed system inherits its platform: the leaf account
    # cannot carry a Subordinate CA managed system. Blank falls back to the leaf one.
    cert_ps_functional_account: str = ""
    cert_ps_subca_functional_account: str = ""
    cert_ps_functional_account_mode: str = "create"   # "create" | "reference"
    # Which BeyondInsight credential a MINTED account carries. "auto" prefers OAuth but
    # lets an explicitly set cert_ps_bi_api_key keep an install on the path it already
    # works on; "apikey" pins that for a console that will not take an API key credential
    # type on a plugin platform, and "oauth" pins the other way.
    cert_ps_bi_auth: str = "auto"                     # "auto" | "oauth" | "apikey"
    cert_ps_bi_client_id: str = ""                    # blank → pscli_client_id
    cert_ps_bi_client_secret: str = ""                # SECRET — see _SECRET_FEATURE_KEYS
    cert_ps_bi_api_key: str = ""                      # SECRET — see _SECRET_FEATURE_KEYS
    cert_ps_bi_run_as_user: str = ""                  # blank → pscli_api_account_name
    # Blank derives the ORIGIN of pscli_api_url, which is the same tenant by construction.
    # The plugin appends its own API path, so the full API URL here yields a doubled path.
    cert_ps_biurl: str = ""
    # "<safe>/<folder>/<folder>". The plugin creates NOTHING and fails when the folder is
    # absent, so the dashboard creates the folder tree — but never the safe, which carries
    # its own ACL. That ACL and the managed account's access policy are both live controls
    # on the certificate; the weaker of the two is the real access boundary.
    cert_ps_folder: str = "Certificates"
    # A Secrets Safe OwnerGroupId. NOT the `secrets_bt_owner` used elsewhere, which is a
    # numeric USER id written with `-ot User`.
    cert_ps_owner_group_id: str = ""
    cert_ps_secret_template: str = ""
    # Profile defaults. Blank means "do not emit the option", which is also what keeps the
    # address inside Password Safe's 255-character column — a fully spelled-out ADCS
    # profile is 269 characters before anyone types a real CA name.
    cert_default_lifetime: str = "24h"
    cert_default_key: str = "ecdsa-p256"
    cert_default_eku: str = "ClientAuth"
    cert_default_warn: str = ""
    cert_default_subject: str = ""
    # A subordinate's lifetime is the exposure window after a key leak, because rotation
    # does not revoke — so it is sized against the ROTATION INTERVAL rather than against
    # a leaf's cadence, and shares nothing with cert_default_lifetime.
    cert_subca_default_lifetime: str = ""
    cert_gcp_cas_location: str = "us-central1"
    cert_gcp_cas_tier: str = "DEVOPS"


class SpireLabFeatureConfig(BaseModel):
    """Config-only panel (no `enabled`) for the SPIRE Lab PREVIEW feature. The preview
    toggle owns `spire_lab_enabled`; this panel holds the lab's defaults and — the one
    that matters — who may reach the SPIRE server API. See _CONFIG_ONLY_FEATURES.

    None of these is a secret. The administrative credential never passes through the
    dashboard at all: the playbook mints it ON the VM and writes it straight into Secrets
    Safe under `no_log`, using the dashboard's existing pscli_* OAuth client. This panel
    only names the safe it lands in.
    """
    # WHO MAY REACH tcp/8081. Blank makes NO cloud ACL change — not "open to the world":
    # 8081 is an API that mints identities. Pin every address the caller actually
    # egresses from; corporate egress commonly rotates between two, and a rule holding
    # one of them fails on about half the connections, which reads as an intermittent
    # credential fault rather than a network one.
    spire_lab_source_cidrs: str = ""
    spire_lab_version: str = "1.16.0"
    # ca_ttl CAPS every SVID the server issues, the admin credential included: a 720h
    # mint against this 168h default yields ~7 days, and SPIRE says so rather than
    # failing. Raise it for a lab that has to outlive a week.
    spire_lab_ca_ttl: str = "168h"
    spire_lab_admin_ttl: str = "720h"
    # The safe must already exist — the playbook creates no safe.
    spire_lab_ps_safe: str = "Automation"
    spire_lab_secret_root: str = "spire"
    spire_lab_asset_backend: str = ""
    # Deployment modes and supply chain (docs/preview/workload-lab/spiffe.md). Blank chart versions
    # fall back to the pins in spire_lab_service (SPIRE_CHART_VERSION, 0.30.2 / 0.6.1),
    # never to "latest"; blank k3s version is whatever get.k3s.io serves (>= 1.34 enforced).
    spire_lab_k3s_version: str = ""
    spire_lab_helm_chart_version: str = ""
    spire_lab_helm_crds_chart_version: str = ""
    spire_lab_helm_values_extra: str = ""
    spire_lab_helm_sha256: str = ""
    # Every SPIRE download is pinned per version and an unpinned one is REFUSED. True takes
    # an unpinned version on TLS alone -- a deliberate opt-out for a version the plays
    # hold no pin for yet.
    spire_lab_allow_unpinned: bool = False


class NotificationsFeatureConfig(BaseModel):
    """Outbound notifications. Two brakes, both deliberate.

    The toggle owns `notifications_enabled`; `notify_dry_run` then defaults ON, so
    turning the feature on records what *would* be sent and sends nothing. Enabling
    this against a live estate can produce hundreds of messages in the first pass, so
    the first thing an operator gets is a delivery log to read rather than an inbox to
    apologise for — the same observe-first rollout `resource_expiry_dry_run` gives the
    reaper.

    The endpoints themselves are NOT here: they are rows in `notification_endpoints`,
    managed through /api/notifications/endpoints, because their URLs and HMAC secrets
    are credentials and there can be several of them. This panel carries only the
    global knobs.

    Every numeric field is annotated plain `int`, never Optional[int]: _read_feature
    keys off `info.annotation is int`, so an Optional would read back as "" for an
    unset key and 422 the whole panel on save — the exact regression
    tests/test_setup_feature_roundtrip.py exists to pin.

    `notify_last_scan_at` is runtime state the scanner writes and is deliberately
    absent, for the same reason `resource_expiry_last_sweep` is.
    """
    enabled: bool = False
    notify_dry_run: bool = True
    notifications_allow_private_targets: bool = False
    # Read from the policy rather than restated here. These two defaults must agree or
    # a fresh install silently drops events depending on which one wins, and restating
    # the list is how they came to disagree — adding `audit.chain_broken` to the policy
    # left this copy behind, which tests/test_notifications_settings_panel.py caught.
    notify_event_types: str = notify_policy.DEFAULT_EVENT_TYPES
    notify_min_severity: str = "warning"
    # Absolute origin (e.g. https://dash.corp.example). The worker has no request
    # context, so without this every message ships with no link at all.
    notify_base_url: str = ""
    notify_http_timeout_s: int = 10
    notify_flush_interval_s: int = 30
    notify_scan_interval_s: int = 3600
    notify_max_attempts: int = 4
    notify_max_per_flush: int = 50
    notify_max_queue: int = 500
    notify_retention_days: int = 30
    notify_audit_forward_prefixes: str = ""


class FeedbackFeatureConfig(BaseModel):
    """In-product feedback: the button, and where a submission goes.

    The toggle owns `feedback_enabled`. What the feature then DOES is derived from the
    two fields below rather than configured, and the derivation is the whole design:

      * repo + token  -> DIRECT. The server files the issue and the submitter gets the
                         number back in the same response.
      * repo, no token -> COMPOSE. The server hands back a prefilled
                         github.com/.../issues/new link and files nothing. No credential
                         exists on the instance, which is the only honest shape for a
                         public release -- a self-hoster files it under their own
                         account.
      * no repo       -> off, whatever the toggle says.

    `feedback_github_repo` is deliberately BLANK by default rather than pointing at the
    upstream repository. A default would be convenient and would also mean that an
    operator who pastes in a token without changing the repo files a prospect's wording
    into a world-readable tracker. Choosing the destination is a decision somebody should
    have to make; the panel shows whether the chosen repo is private.

    `feedback_github_token` is a secret: it is in secret_hygiene.SECRET_KEYS, so
    _read_feature returns "" for it and reports it through `_secrets_set` instead, and
    a blank on save keeps the stored value rather than clearing it.

    Every numeric field is annotated plain `int`, never Optional[int]: _read_feature
    keys off `info.annotation is int`, so an Optional reads back as "" for an unset key
    and 422s the whole panel on save.
    """
    enabled: bool = False
    feedback_github_repo: str = ""
    feedback_github_token: str = ""
    feedback_labels: str = "user-feedback"
    # Whether a POV evaluation guest may submit at all. On by default: they are the
    # audience whose feedback is hardest to get any other way.
    feedback_guest_submissions: bool = True
    # Sliding-window caps counted off the submissions table itself. 0 disables a cap.
    feedback_max_per_user: int = 5
    feedback_max_global: int = 50
    feedback_window_hours: int = 24
    # Issue-state polling, worker-side. 0 = off, which is the shipped default: the row
    # keeps the issue URL and the page links out to GitHub.
    feedback_poll_minutes: int = 0


class WorkloadCredentialsFeatureConfig(BaseModel):
    """Workload Credentials, a BeyondTrust integration (Settings -> Integrations ->
    BeyondTrust).

    A normal toggle panel: `enabled` maps to `workload_credentials_enabled` through
    _feature_to_cfg_key, the same key the preview flag wrote before the product went
    generally available, so a stored install keeps its state. The panel also holds the
    site, the auth mode (a stored PAT, or the BeyondTrust platform identity) and the
    per-cloud dynamic-secret wiring.

    The identity itself — platform, service name, audience, token file, client id —
    is NOT here any more: it authenticates PRA, Password Safe, EPM-L and Entitle as
    well, so it lives on BtPlatformIdentityFeatureConfig, a panel that is not behind
    this feature's own toggle. Same keys, so nothing migrates.

    The static-credential tier stays fully supported alongside it: the master toggle
    alone reroutes nothing, each cloud is opted in separately below.

    GCP is absent on purpose — WC mints AWS and Azure credentials only, so a GCP
    deployment stays on the static tier. A mixed install is the normal case.
    """
    enabled: bool = False
    wlc_api_base_url: str = "https://api.beyondtrust.io"
    wlc_site_id: str = ""
    wlc_pat: str = ""
    # "pat" | "workload". The second authenticates with the BeyondTrust platform
    # identity (BtPlatformIdentityFeatureConfig) and stores no credential at all.
    wlc_auth_mode: str = "pat"
    # Mandatory `bt-secrets-api-version` header value. A wrong version fails in a
    # way that reads like an auth error, so it is explicit, not inferred.
    wlc_api_version: str = "2026-04-28"
    wlc_api_path_version: str = ""
    # Per-cloud opt-in, mirroring cloud_identity_{cloud}_enabled: the master flag
    # being on must not silently reroute a cloud's credentials before its dynamic
    # secret has been proven to work.
    wlc_aws_enabled: bool = False
    wlc_aws_folder: str = ""
    wlc_aws_secret_name: str = ""
    wlc_aws_readonly_secret_name: str = ""
    wlc_azure_enabled: bool = False
    wlc_azure_folder: str = ""
    wlc_azure_secret_name: str = ""
    wlc_azure_everyday_source: str = "lease"
    wlc_aws_everyday_source: str = "lease"
    azure_everyday_principal_id: str = ""
    wlc_refresh_margin_pct: int = 50
    wlc_subprocess_min_remaining_pct: int = 80
    wlc_subprocess_credential_process: bool = True
    # Folder for the `wlc://` static-secret backend on the Secrets page.
    secrets_wlc_folder: str = "dashboard"


class BtPlatformIdentityFeatureConfig(BaseModel):
    """Config-only panel for the BeyondTrust platform identity.

    One workload identity — this container's own cloud identity, or the dashboard's
    SPIFFE SVID — that Pathfinder trusts through a Workload Identity registration,
    and that every BeyondTrust product set to ``workload`` auth presents: Workload
    Credentials, PRA, Password Safe, EPM-L and Entitle. The registration's Product
    Scopes decide which of them it may call.

    The keys keep their ``wlc_`` names because Workload Credentials was the first
    user and installs have them stored. All identifiers, none a secret — which is
    the whole point. See services/bt_platform_identity.py.
    """
    bt_platform_site_id: str = ""
    wlc_identity_platform: str = "azure"
    wlc_service_name: str = ""
    wlc_identity_audience: str = ""
    wlc_identity_token_file: str = ""
    wlc_entra_client_id: str = ""


_FEATURE_MODELS = {
    "vmware":       VMwareFeatureConfig,
    # Lab platform for POV environments. Masked off on a demo instance by
    # feature_flags._POV_ONLY, so the panel there refuses to enable rather than
    # storing a flag nothing reads.
    "skytap":       SkytapFeatureConfig,
    # The public clouds a POV instance may ALSO run POVs on. POV-only for
    # the same reason Skytap is: a demo instance has no use for one, and this
    # panel holds cloud credentials on the instance doing customer work.
    "pov_cloud":    PovCloudFeatureConfig,
    # Keyed "remote_agents" so _feature_to_cfg_key derives the EXISTING flag name
    # `remote_agents_enabled` with no special-casing. Renaming this key would silently
    # start writing a different config key and the toggle would stop doing anything.
    "remote_agents": RemoteAgentsFeatureConfig,
    "spiffe":       SpiffeFeatureConfig,
    "mcp_server":   MCPServerFeatureConfig,
    "cloud_unmanaged_discovery": CloudUnmanagedDiscoveryFeatureConfig,
    "cloud_identity_discovery": CloudIdentityDiscoveryFeatureConfig,
    "vm_spend_cap": VMSpendCapFeatureConfig,
    # The three BeyondTrust products, split out of a single "beyondtrust" panel.
    # These keys must stay exactly as-is: _feature_to_cfg_key suffixes "_enabled" to
    # derive the config key, so renaming one silently repoints its toggle at a key
    # nothing reads.
    "password_safe": PasswordSafeFeatureConfig,
    "pra":          PRAFeatureConfig,
    "epml":         EPMLFeatureConfig,
    "portainer":    PortainerFeatureConfig,
    "ansible":      AnsibleFeatureConfig,
    "entitle":      EntitleFeatureConfig,
    "proxmox":      ProxmoxFeatureConfig,
    "vsphere":      VSphereFeatureConfig,
    "hyperv":       HyperVFeatureConfig,
    "nutanix":      NutanixFeatureConfig,
    "xcpng":        XcpNgFeatureConfig,
    "cloud_database": CloudDatabaseFeatureConfig,
    "directories":    DirectoriesFeatureConfig,
    "k8s_management": K8sManagementFeatureConfig,
    "vdesktops":      VirtualDesktopsFeatureConfig,
    "cost_explorer":  CostExplorerFeatureConfig,
    "admission_control": AdmissionControlFeatureConfig,
    "resource_expiry":   ResourceExpiryFeatureConfig,
    "notifications":  NotificationsFeatureConfig,
    "feedback":       FeedbackFeatureConfig,
    "multi_region":   MultiRegionFeatureConfig,
    "oidc":           OidcFeatureConfig,
    "cloud_functions": CloudFunctionsFeatureConfig,
    "credential_gateway": CredentialGatewayFeatureConfig,
    "cert_lab": CertLabFeatureConfig,
    "spire_lab": SpireLabFeatureConfig,
    "insights": InsightsFeatureConfig,
    "epmw": EpmwFeatureConfig,
    "vault": VaultFeatureConfig,
    "pipeline_trust": PipelineTrustFeatureConfig,
    "identity_center": IdentityCenterFeatureConfig,
    "workload_credentials": WorkloadCredentialsFeatureConfig,
    "bt_platform_identity": BtPlatformIdentityFeatureConfig,
    "pov_ui_robot":   PovUiRobotFeatureConfig,
    "worker":         WorkerFeatureConfig,
    "change_windows": ChangeWindowsFeatureConfig,
}

# Features whose panel carries config but NOT an enable toggle — their on/off
# lives elsewhere (e.g. a preview flag). _read/_write_feature skip the enabled
# key for these, so saving config can't flip the feature's flag.
#
# "worker" is here because the job worker has no off position at all: it is the process
# that runs every queued job, so an enable toggle could only ever mislead.
# "change_windows" is here for the same reason as "worker": the scheduler is always
# present, a job with no schedule behaves exactly as it always did, and an enable toggle
# would be a switch with one position.
_CONFIG_ONLY_FEATURES = {"vdesktops", "multi_region", "oidc", "worker",
                         "cert_lab", "spire_lab", "directories", "insights", "epmw",
                         "vault", "pipeline_trust", "identity_center",
                         "bt_platform_identity", "spiffe",
                         "change_windows", "pov_ui_robot"}

# Never returned by a feature panel's GET. The app-wide list -- see
# secret_hygiene.SECRET_KEYS.
from ..services.secret_hygiene import SECRET_KEYS as _SECRET_FEATURE_KEYS  # noqa: E402


def _feature_to_cfg_key(feature: str) -> str:
    return f"{feature}_enabled"


def _read_feature(feature: str, model_cls) -> dict:
    """Build a response dict for a feature by reading config_service.

    Secrets come back as an empty string — never the stored value, and never a mask
    either. A field pre-filled with ``••••••••`` renders identically to an empty one
    in a ``type=password`` box, so an operator who clicks in and pastes produces
    ``••••••••<secret>``; :func:`_write_feature` then drops it as a placeholder and the
    save returns 200 having changed nothing. That is indistinguishable from success and
    it cost a real debugging session on the Workload Credentials PAT.

    ``_secret_fields`` and ``_secrets_set`` replace what the mask used to convey: which
    fields are secret, and which already hold a value. The panel uses them to render a
    "stored — leave blank to keep" placeholder and to omit untouched secrets from the
    save, matching the notification-endpoint editor's ``has_secret`` contract.
    """
    from ..services import config_service
    enabled_key = _feature_to_cfg_key(feature)
    data = {} if feature in _CONFIG_ONLY_FEATURES else {"enabled": config_service.get_bool(enabled_key)}
    secret_fields: list = []
    secrets_set: list = []
    for field, info in model_cls.model_fields.items():
        if field == "enabled":
            continue
        # Bool fields must round-trip as real booleans: a raw "" would render
        # the toggle wrong AND fail pydantic validation when PATCHed back.
        if info.annotation is bool:
            data[field] = config_service.get_bool(field, bool(info.default))
            continue
        # Int fields have the same problem: an unset key reads back as "" (get's
        # default), which fails int validation on the PATCH round-trip and blocks
        # the whole panel save. Coerce to int, falling back to the model default.
        if info.annotation is int:
            raw = config_service.get(field)
            try:
                data[field] = int(raw)
            except (TypeError, ValueError):
                data[field] = info.default
            continue
        val = config_service.get(field)
        if field in _SECRET_FEATURE_KEYS:
            secret_fields.append(field)
            if val:
                secrets_set.append(field)
            data[field] = ""
            continue
        data[field] = val
    data["_secret_fields"] = secret_fields
    data["_secrets_set"] = secrets_set
    return data


def _write_feature(feature: str, payload_dict: dict, touched: set | None = None) -> None:
    """Persist a feature's config to config_service.

    ``touched`` is the set of secret fields the operator actually typed into, sent by
    the panel as ``_secrets_touched``. Secrets now arrive blank when untouched (see
    :func:`_read_feature`), so a blank box on its own is ambiguous — it could mean
    "unchanged" or "erase this". The touch list is what separates them: a secret is
    written only when it appears there, which keeps "clear the box to remove the value"
    working without letting an untouched panel wipe a credential.

    When ``touched`` is ``None`` the caller is not touch-aware — an older cached panel,
    or the import path — and blank secrets are skipped outright. That errs towards
    keeping a working credential, which is the only safe direction to err in here.
    """
    from ..services import config_service
    pairs: dict = {}
    if feature in _CONFIG_ONLY_FEATURES:
        payload_dict.pop("enabled", None)  # the feature's flag is owned elsewhere
    else:
        enabled_key = _feature_to_cfg_key(feature)
        enabled = payload_dict.pop("enabled", False)
        pairs[enabled_key] = "1" if enabled else "0"
    for key, value in payload_dict.items():
        if key in _SECRET_FEATURE_KEYS:
            if touched is not None:
                if key not in touched:
                    continue
            elif not (value or "").strip():
                continue
        # Legacy sentinel: a cached panel still round-tripping the old bullet mask.
        # _read_feature no longer emits one, but a browser holding the previous page
        # will, and storing it would leave a key that looks configured and fails at
        # cloud-call time.
        if isinstance(value, str) and value.startswith("••"):
            continue
        if isinstance(value, bool):
            pairs[key] = "1" if value else "0"   # get_bool's canonical form
        else:
            pairs[key] = value if isinstance(value, str) else str(value)
    config_service.set_many(pairs)

    if feature == "azure":
        try:
            from ..services import azure_service
            azure_service.invalidate_credentials()
        except Exception:
            pass

    if feature == "workload_credentials":
        # The per-cloud flags and the secret names both live on this panel, so a save can
        # reroute a cloud's credentials. The memo is process-local and short-lived, but
        # clearing it here means the operator sees the effect of their own change
        # immediately rather than up to the TTL later.
        #
        # The backoff has to go too, and for a stronger reason: a failing lease is in
        # cooldown for up to 15 minutes, nothing overrides that, and the PAT saved on this
        # very panel is the most likely thing to have been failing. Without this, fixing
        # the credential and watching the dashboard stay broken is the expected
        # experience.
        try:
            from ..services import workload_credential_lease
            workload_credential_lease.invalidate()
            cleared = workload_credential_lease.clear_backoff()
            if cleared:
                logger.info("Workload Credentials: cleared the retry backoff on %d "
                            "lease row(s) after a configuration change.", cleared)
        except Exception:
            pass
        # And the identity token, for the same reason: in `entra` mode the memo
        # holds a token minted for the OLD resource or the OLD identity, and it
        # outlives a save by up to an hour. A changed setting that appears to do
        # nothing for an hour is indistinguishable from a broken one.
        try:
            from ..services import workload_credentials_service as _wlc
            _wlc.clear_token_cache()
        except Exception:
            pass

    if feature == "vault":
        # A cached AppRole token, mount lookups and resolved values all belong to the old
        # settings; a save must take effect now, not when they expire.
        try:
            from ..services import vault_service
            vault_service.reset()
        except Exception:
            logger.warning("Vault: could not clear its caches after a settings change.")
        # The dynamic AWS and Azure settings live here too, so a save can reroute a cloud's
        # leases or fix the role that was failing: as for Workload Credentials above.
        try:
            from ..services import workload_credential_lease
            workload_credential_lease.invalidate()
            workload_credential_lease.clear_backoff()
        except Exception:
            logger.warning("Vault: could not clear the lease backoff after a settings change.")

    if feature == "bt_platform_identity":
        # The memo is keyed on platform|audience|client id, but a changed service
        # name or token file is not in the key — clear it so a save always takes.
        try:
            from ..services import workload_credentials_service as _wlc
            _wlc.clear_token_cache()
        except Exception:
            pass

    if feature == "oidc":
        # Discovery + JWKS are cached for an hour; without this an operator who
        # fixes a typo'd issuer would keep hitting the old one until it expired.
        try:
            from ..services import external_workload, oidc_service
            oidc_service.clear_cache()
            external_workload.clear_state()
        except Exception:
            pass


def _guard_vault(filtered: dict) -> None:
    """Refuse a HashiCorp Vault save the client would refuse at every read.

    The address is normalised in place (``https://host:8200/`` and ``…/v1`` both store as
    ``https://host:8200``), so what is stored is what is sent to. A Vault sign-in secret
    stored as a ``vault://`` reference is refused here as well as at read time: it would
    ask Vault for the key to Vault.
    """
    from ..services import config_service, vault_service
    try:
        if filtered.get("vault_addr"):
            filtered["vault_addr"] = vault_service.normalize_addr(filtered["vault_addr"])
    except vault_service.VaultError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    mode = (filtered.get("vault_auth_mode") or "").strip().lower()
    if "vault_auth_mode" in filtered:
        if mode not in vault_service.AUTH_MODES:
            raise HTTPException(status_code=400,
                                detail="vault_auth_mode must be token, approle or jwt.")
        filtered["vault_auth_mode"] = mode
    ns = (filtered.get("vault_namespace") or "").strip().strip("/")
    if "vault_namespace" in filtered:
        if not vault_service.valid_namespace(ns):
            raise HTTPException(status_code=400, detail="The Vault namespace may hold only "
                                "letters, digits, dots, dashes, underscores and slashes.")
        filtered["vault_namespace"] = ns
    for key, label in (("vault_approle_mount", "AppRole"), ("vault_jwt_mount", "JWT"),
                       ("vault_aws_mount", "AWS"), ("vault_azure_mount", "Azure")):
        if key in filtered:
            mount = str(filtered[key] or "").strip().strip("/")
            if mount and not vault_service.valid_mount(mount):
                raise HTTPException(status_code=400, detail=f"The {label} mount may hold only "
                                    "letters, digits, dots, dashes, underscores and slashes.")
            filtered[key] = mount
    for cloud in vault_service.DYNAMIC_CLOUDS:
        for key in (f"vault_{cloud}_role", f"vault_{cloud}_readonly_role"):
            if key in filtered:
                role = str(filtered[key] or "").strip()
                if role and not vault_service.valid_role(role):
                    raise HTTPException(status_code=400, detail=f"The Vault {cloud.upper()} "
                                        "role is a role name: letters, digits and . _ - only.")
                filtered[key] = role
        if filtered.get(f"vault_{cloud}_dynamic_enabled") and (
                config_service.get_bool("workload_credentials_enabled")
                and config_service.get_bool(f"wlc_{cloud}_enabled")):
            raise HTTPException(
                status_code=400,
                detail=f"{cloud.upper()} already takes its credentials from BeyondTrust "
                       "Workload Credentials. Turn that off on the Workload Credentials "
                       "panel first; a cloud has one issuer.")
    if "vault_jwt_audience" in filtered:
        aud = str(filtered["vault_jwt_audience"] or "").strip()
        if any(c.isspace() for c in aud) or len(aud) > 512:
            raise HTTPException(status_code=400, detail="The JWT audience is one string, "
                                "with no spaces, such as https://vault.example.com:8200.")
        filtered["vault_jwt_audience"] = aud
    for key in vault_service.SECRET_FIELDS:
        if str(filtered.get(key) or "").strip().startswith(vault_service.PREFIX):
            raise HTTPException(
                status_code=400,
                detail="The dashboard signs in to Vault with this value, so it cannot be a "
                       "vault:// reference. Store it here, or as a reference into another "
                       "backend.")


def _guard_wlc_auth_mode(filtered: dict, touched: set | None) -> None:
    """Refuse to switch Workload Credentials back to stored-PAT auth when the PAT
    has been migrated into Workload Credentials itself.

    That combination is unreadable by construction — the token needed to fetch the
    token — and it is reachable by an entirely reasonable sequence: migrate every
    database secret into the `wlc` backend while on workload identity (where nothing
    reads the PAT), then flip the auth dropdown back. The write would succeed, the
    panel would look right, and every call to the platform would start reporting a
    missing PAT for one the Secrets page shows as configured.

    Saving a real PAT in the same request is allowed: that write replaces the
    reference, so the state this guards against never exists.
    """
    from ..services import workload_credentials_service as wlc
    if "wlc_auth_mode" not in filtered:
        return
    # Normalised, not compared raw: the panel writes "workload" and older installs
    # hold "entra", and both mean the mode where wlc_pat is never read. Comparing
    # the raw string would refuse a save that is perfectly well formed.
    mode = wlc.normalise_auth_mode(str(filtered.get("wlc_auth_mode") or ""))
    if mode == wlc.AUTH_MODE_WORKLOAD:
        return
    typed_pat = str(filtered.get("wlc_pat") or "").strip()
    if typed_pat and (touched is None or "wlc_pat" in touched):
        return   # this same save overwrites the reference with a usable token
    if not wlc.pat_is_self_referential():
        return
    raise HTTPException(
        status_code=400,
        detail="wlc_pat is currently stored in Workload Credentials itself "
               "(wlc://…), so stored-token auth cannot read it. Stay on "
               "workload-identity auth, or paste a Personal Access Token into "
               "this panel in the same save.",
    )


def _carry_legacy_wlc_identity(data: dict) -> None:
    """Make a pre-rename install open this panel showing what it actually has.

    Two fields, both for installs configured before the workload-identity mode
    covered more than Azure:

    **The audience.** ``wlc_entra_resource`` held exactly this value, and
    ``workload_credentials_service.identity_audience`` still reads it. The panel
    no longer binds it, though — so without this an install that set it opens the
    page to a blank audience box, sees nothing wrong, and saves a config whose new
    key is empty while the old one is silently still in force. Carrying it forward
    means the first save through this panel writes the value under its new name.

    **The platform.** ``_read_feature`` returns a plain string field as whatever
    is stored, which for a key that did not exist yet is ``""`` — and a ``<select>``
    whose model is ``""`` renders blank. The value would still behave as ``azure``
    (:func:`~...identity_platform` defaults there), so this is cosmetic, but a
    blank dropdown on a working install reads as a setting nobody chose.
    """
    from ..services import config_service
    if not data.get("wlc_identity_audience"):
        legacy = config_service.get("wlc_entra_resource") or ""
        if legacy:
            data["wlc_identity_audience"] = legacy
    if not data.get("wlc_identity_platform"):
        from ..services import workload_credentials_service as wlc
        data["wlc_identity_platform"] = wlc.PLATFORM_AZURE


_DEFAULT_WHEN_BLANK = (
    "pra_auth_mode", "pra_workload_api_url",
    "ps_auth_mode", "ps_workload_api_url",
    "epml_auth_mode",
    "insights_auth_mode",
    "vault_auth_mode", "vault_approle_mount", "vault_jwt_mount",
    "entitle_auth_mode", "entitle_workload_api_url",
)


@router.get("/feature/{feature_name}")
def get_feature_config(feature_name: str, request: Request):
    """Return current config for a single feature (secrets redacted). Admin JWT required."""
    _require_admin(request)
    model_cls = _FEATURE_MODELS.get(feature_name)
    if model_cls is None:
        raise HTTPException(status_code=404, detail=f"Unknown feature: {feature_name}")
    data = _read_feature(feature_name, model_cls)
    if feature_name == "bt_platform_identity":
        _carry_legacy_wlc_identity(data)
    # An unset key reads back as "", and a <select> bound to "" renders blank on an
    # install that never chose — so the auth-mode selects and the workload URL
    # templates show their model default instead. Display only: nothing is written
    # until the operator saves, and a blank stored value behaves as the default anyway.
    for field in _DEFAULT_WHEN_BLANK:
        if field in data and not data[field]:
            data[field] = model_cls.model_fields[field].default
    return data


@router.patch("/feature/{feature_name}")
def patch_feature_config(feature_name: str, payload: dict, request: Request):
    """Save config for a single feature. Admin JWT required."""
    _require_admin(request)
    model_cls = _FEATURE_MODELS.get(feature_name)
    if model_cls is None:
        raise HTTPException(status_code=404, detail=f"Unknown feature: {feature_name}")
    # `_secrets_touched` is panel metadata, not a config field — pull it out before the
    # model sees it. Its absence means "not touch-aware", which _write_feature treats as
    # "never write a blank secret" rather than assuming nothing was edited.
    raw = dict(payload)
    touched = raw.pop("_secrets_touched", None)
    if touched is not None:
        if not isinstance(touched, list) or not all(isinstance(t, str) for t in touched):
            raise HTTPException(status_code=400,
                                detail="_secrets_touched must be a list of field names")
        touched = set(touched)
    # Validate through the model for type safety, but only persist keys that were
    # explicitly sent — this prevents a toggle-only call ({enabled: true}) from
    # blanking out credential fields that weren't included in the payload.
    validated = model_cls(**raw).model_dump()
    filtered = {k: v for k, v in validated.items() if k in raw}
    # An integration this instance's profile masks cannot be turned on, so refuse the
    # write rather than accept it. The write itself would succeed and the flag would read
    # back as set, but feature_flags.enabled() would keep returning False -- so the
    # operator would get a toggle that saves cleanly, shows on, and does nothing. Saying
    # no, with the reason, is the only honest option. Turning one OFF is always allowed.
    from ..services import feature_flags
    if filtered.get("enabled") and feature_flags.profile_masks(
            _feature_to_cfg_key(feature_name)):
        raise HTTPException(
            status_code=409,
            detail=f"'{feature_name}' is not available on "
                   f"{feature_flags.profile_noun()}, so it cannot be "
                   f"enabled here. Run a separate instance for it.",
        )
    if feature_name == "workload_credentials":
        _guard_wlc_auth_mode(filtered, touched)
    if feature_name == "vault":
        _guard_vault(filtered)
    _write_feature(feature_name, filtered, touched=touched)
    logger.info("Feature '%s' configuration updated.", feature_name)
    return {"ok": True}


# ── BeyondTrust platform identity probe ───────────────────────────────────────

@router.post("/bt-platform-identity/test")
def test_bt_platform_identity(request: Request):
    """Fetch this container's identity token and report its (unverified) claims.

    Free and local: it calls the platform's token source and no BeyondTrust
    endpoint, so it separates "no usable identity here" from "Pathfinder declined
    it". Tests the SAVED values — save first.
    """
    _require_admin(request)
    from ..services import bt_platform_identity
    try:
        return bt_platform_identity.test_identity()
    except bt_platform_identity.IdentityError as e:
        raise HTTPException(status_code=502, detail=str(e))


# ── OIDC discovery probe ──────────────────────────────────────────────────────

@router.post("/oidc/test")
def test_oidc_discovery(request: Request):
    """Fetch the configured issuer's discovery document and report what came back.

    A typo'd issuer is the single most common misconfiguration, and without this
    the only feedback is a failed login redirect that says nothing useful. Reports
    the endpoints the provider advertises plus whether it can issue the groups
    claim the workgroup mapping depends on.
    """
    _require_admin(request)
    from ..services import config_service, oidc_service
    if not oidc_service.is_configured():
        raise HTTPException(status_code=400,
                            detail="Set an issuer and client id first, then save.")
    oidc_service.clear_cache()   # always probe live, never a cached answer
    try:
        doc = oidc_service.discovery()
    except oidc_service.OIDCError as e:
        raise HTTPException(status_code=502, detail=str(e))

    supported = doc.get("claims_supported") or []
    groups_claim = config_service.get("oidc_groups_claim") or "groups"
    return {
        "ok": True,
        "issuer": doc.get("issuer", ""),
        "authorization_endpoint": doc.get("authorization_endpoint", ""),
        "token_endpoint": doc.get("token_endpoint", ""),
        "jwks_uri": doc.get("jwks_uri", ""),
        "scopes_supported": doc.get("scopes_supported") or [],
        # Advisory only: many providers omit claims_supported entirely, and some
        # emit groups without advertising them, so absence is not a failure.
        "groups_claim": groups_claim,
        "groups_claim_advertised": (groups_claim in supported) if supported else None,
    }


@router.post("/oidc/workload-test")
def test_workload_idp(request: Request):
    """Probe the workload-token trust: discovery and signing keys for the workload
    issuer, and whether the issuer the provider reports is one the dashboard accepts.

    Separate from the SSO probe because workload tokens need no SSO client at all -- an
    install can trust an IdP for workloads without letting anyone sign in through it.
    """
    _require_admin(request)
    from ..services import external_workload, oidc_service
    if not external_workload.is_configured():
        raise HTTPException(
            status_code=400,
            detail="Set a workload audience (and an issuer, or the SSO issuer), then save.")
    oidc_service.clear_cache()
    external_workload.clear_state()
    issuer = external_workload.issuer()
    try:
        doc = oidc_service.discovery_for(issuer)
        keys = oidc_service.jwks_for(issuer).get("keys", [])
    except oidc_service.OIDCError as e:
        raise HTTPException(status_code=502, detail=str(e))
    except Exception as e:  # noqa: BLE001 -- the JWKS fetch itself failed
        raise HTTPException(status_code=502, detail=f"Could not fetch signing keys: {e}")
    accepted = list(external_workload.accepted_issuers())
    return {
        "ok": True,
        "issuer": issuer,
        "discovered_issuer": doc.get("issuer", ""),
        # A provider whose discovery issuer differs from what its tokens carry (Entra v1
        # vs v2) is the usual reason a correct-looking token is refused.
        "discovered_issuer_accepted": doc.get("issuer", "") in accepted,
        "accepted_issuers": accepted,
        "audiences": list(external_workload.audiences()),
        "jwks_uri": doc.get("jwks_uri", ""),
        "signing_keys": len(keys),
    }


# ── Skytap connection probe ───────────────────────────────────────────────────

@router.post("/skytap/test")
async def test_skytap_connection(request: Request):
    """Prove the stored Skytap credentials from Settings.

    Answers **200 either way**, with the outcome in the body — deliberately unlike the
    OIDC probe above, which 400s on a bad configuration. A credential that does not work
    is an ANSWER, not a transport failure, and an endpoint that raises here is one
    refactor away from somebody writing ``detail=str(exc)`` and re-introducing the
    stack-trace exposure that took three rounds to remove from the tenant verifier. It
    also means "not configured" and "wrong token" render through the same branch, so this
    handler has none.

    No feature gate: on a demo instance the Skytap keys are unset and the adapter answers
    "not configured", which is the honest thing for that instance to say.
    """
    _require_admin(request)
    from ..services import skytap_service
    ok, message = await skytap_service.verify()
    return {"ok": ok, "message": message}

@router.post("/pov-cloud/test")
async def test_pov_cloud_connection(request: Request):
    """Prove the stored credentials of a selected POV cloud provider.

    ``?cloud=`` names the one to test — each cloud's block on the panel has its own
    button. Without it, every selected cloud is tested and the answer is ok only if all
    of them are.

    Answers **200 either way**, with the outcome in the body, for the reason the Skytap
    probe above gives at length: a credential that does not work is an ANSWER, not a
    transport failure, and an endpoint that raises here is one refactor away from somebody
    writing ``detail=str(exc)`` and re-introducing a stack-trace exposure.

    Routed through the lab-platform registry rather than importing a cloud adapter, so a
    new cloud needs no edit here.
    """
    _require_admin(request)
    from ..services import lab_platforms
    asked = (request.query_params.get("cloud") or "").strip().lower()
    if asked:
        if not lab_platforms.cloud_selected(asked):
            return {"ok": False,
                    "message": (f"{asked} is not a selected POV cloud provider. Tick it "
                                "above and save, then test.")}
        clouds = [asked]
    else:
        clouds = lab_platforms.selected_clouds()
    if not clouds:
        return {"ok": False,
                "message": ("No POV cloud provider is selected. Pick one above and save, "
                            "then test.")}
    results = []
    for cloud in clouds:
        if not lab_platforms.supports(cloud, "verify"):
            results.append((False, f"The {cloud} adapter offers no credential check."))
        else:
            results.append(await lab_platforms.adapter(cloud).verify())
    if len(results) == 1:
        ok, message = results[0]
        return {"ok": ok, "message": message}
    return {"ok": all(ok for ok, _ in results),
            "message": " ".join(f"{lab_platforms.capabilities(c)['label']}: {m}"
                                for c, (_, m) in zip(clouds, results))}



# ── Azure per-region config sets (multi-region, Follow-on 6 PR3) ──────────────
#
# Each cloud's region map lives as ONE JSON value (``<cloud>_region_configs``) rather
# than flat keys, so it gets its own GET/PUT pair instead of riding the _FEATURE_MODELS
# panel. The Configure UI lists configured regions and edits a region's fields; blank
# fields fall back to the flat keys at resolve time (region_config.py).

class RegionConfigsPayload(BaseModel):
    """Full region map for replace-on-save: {region: {field: value}}."""
    regions: dict[str, dict] = {}


def _region_configs_response(cloud: str) -> dict:
    """Shared body for the region-config editor GET: the stored map (each entry
    reshaped through the cloud's model so every field key is present), the configured
    default region, the field list, and each field's flat-key fallback value."""
    from ..services import config_service, region_catalog
    from ..services.region_config import load_region_configs, region_fields, field_fallbacks

    model = _REGION_CONFIG_MODELS[cloud]
    stored = load_region_configs(cloud)
    regions = {
        loc: model(**{k: v for k, v in fields.items() if k in model.model_fields}).model_dump()
        for loc, fields in stored.items()
    }
    return {
        "cloud": cloud,
        "default_region": region_catalog.default_region(cloud),
        "fields": list(region_fields(cloud)),
        "fallbacks": {fld: config_service.get(flat)
                      for fld, flat in field_fallbacks(cloud).items()},
        "regions": regions,
    }


def _save_region_configs(cloud: str, payload: RegionConfigsPayload) -> dict:
    """Shared body for the region-config editor PUT (replace-on-save). Each entry is
    coerced through the cloud's model so only known fields persist; blank fields and
    empty regions are dropped by region_config.save_region_configs."""
    from ..services.region_config import save_region_configs
    model = _REGION_CONFIG_MODELS[cloud]
    cleaned = {
        loc: model(**{k: v for k, v in (vals or {}).items() if k in model.model_fields}).model_dump()
        for loc, vals in payload.regions.items()
    }
    save_region_configs(cloud, cleaned)
    logger.info("%s region config sets updated (%d regions).", cloud, len(payload.regions))
    return {"ok": True, "cloud": cloud, "regions": sorted(payload.regions.keys())}


@router.get("/regions/{cloud}")
def get_region_configs(cloud: str, request: Request):
    """Return the configured per-region map for ``cloud`` + its default region + the
    flat-key fallbacks (so the editor can show effective defaults). Admin JWT required."""
    _require_admin(request)
    cloud = (cloud or "").strip().lower()
    if cloud not in _REGION_CONFIG_MODELS:
        raise HTTPException(status_code=404, detail=f"no per-region config for cloud {cloud!r}")
    return _region_configs_response(cloud)


@router.put("/regions/{cloud}")
def put_region_configs(cloud: str, payload: RegionConfigsPayload, request: Request):
    """Replace the per-region map for ``cloud``. Admin JWT required."""
    _require_admin(request)
    cloud = (cloud or "").strip().lower()
    if cloud not in _REGION_CONFIG_MODELS:
        raise HTTPException(status_code=404, detail=f"no per-region config for cloud {cloud!r}")
    return _save_region_configs(cloud, payload)


# Back-compat alias for the original Azure-only editor endpoints (settings.html still
# calls /azure-regions until the UI is parameterised). GET keeps the original
# ``default_location`` response key.
@router.get("/azure-regions")
def get_azure_regions(request: Request):
    _require_admin(request)
    resp = _region_configs_response("azure")
    resp["default_location"] = resp["default_region"]
    return resp


@router.put("/azure-regions")
def put_azure_regions(payload: RegionConfigsPayload, request: Request):
    _require_admin(request)
    return _save_region_configs("azure", payload)


# ── Preview feature flags ─────────────────────────────────────────────────────
#
# Simple on/off toggles for features that gate a router + nav but carry NO
# connection config, so they don't fit the _FEATURE_MODELS panel above. Stored
# in config_service as "1"/"0" (same app_config table); the routers/nav read
# them live via config_service.get_bool, so toggling here takes effect with no
# restart.
_PREVIEW_FLAGS = {
    "vdesktops_enabled": (
        "Virtual Desktops",
        "Desktop pools on AWS, Azure and GCP, brokered as PRA Jump Items. AWS and GCP "
        "pools are Linux-only and their Shell Jumps inject no credential."),
    # Preview because none of the plugin's four submission paths has been proven against
    # a live CA yet — the shared core is covered by the plugin's own 307-assertion suite,
    # but ADCS, AWS Private CA, GCP CAS and the Entra publishers can only be exercised
    # against a real authority, account or tenant. Off means the dashboard behaves exactly
    # as it did before, and no CA pool can be created to bill for.
    # Preview because most of it has not run end to end against a live tenant: the AWS AD
    # Connector, the GCP DNS link and the on-prem agent paths are covered by tests with
    # stubbed clouds, and the Entra ID / Okta / PingOne providers by mocked HTTP only. Off
    # means no page, no router and nothing that can bill.
    "directories_enabled": (
        "Directories",
        "Preview. Build or register Active Directory domains for Windows servers on AWS "
        "and GCP, register on-prem AD and LDAP directories reached through a remote "
        "agent, and browse Entra ID, Okta, PingOne, Google Workspace and Keycloak users "
        "and groups, with opt-in group-membership changes. Managed AD bills around the "
        "clock and has no auto-delete timer."),
    "cert_lab_enabled": (
        "Certificate Lab",
        "Preview. Build a private CA (GCP CAS or AWS Private CA) that can be destroyed "
        "on a timer, and "
        "onboard certificate identities onto the Password Safe \"Certificate\" custom "
        "plugin — the managed account holds the PKCS#12 passphrase, Secrets Safe holds "
        "the bundle."),
    # Preview because the load-bearing question is still open: the SPIFFE SVID plugin
    # takes its whole configuration from BeyondInsight ATTRIBUTES, and whether the
    # gateway populates those for a plugin action has not been observed once. See
    # docs/runbooks/spire-lab-standup.md section 5 — the lab exists to answer it. Off
    # means the dashboard behaves exactly as before and no port is opened.
    # Preview because the load-bearing question is unobserved: the cell's image comes
    # from a Packer SHELL provisioner run against a VyOS builder, and VyOS is not a
    # general-purpose Linux guest. Whether that provisioner runs at all, and whether the
    # baked account is reachable once deployed, have not been seen once. Off means the
    # dashboard behaves exactly as before and no cell can be deployed.
    # Preview because the worker has never run against a live SPIRE trust domain or a
    # real MCP endpoint. Off means no agent can be minted, and nothing else changes.
    "agentcell_enabled": (
        "Agent Demo Cell",
        "Preview. Install a non-human principal that reads the estate through this "
        "dashboard's MCP server — attested by a SPIRE trust domain, authorized by a "
        "token that expires and can be revoked mid-run. Adds the Agent tab to the "
        "Workload Lab, where it can also be made answerable for that page's cloud and "
        "Kubernetes credentials. Needs the MCP server on and a SPIRE lab on the host. "
        "The agent's token is minted against a user you pick, and an administrator is "
        "refused."),
    # Preview because no call has been made against a live site: the docs publish one
    # concrete path (GET /v1/identities) and no response shape, and whether Pathfinder
    # accepts this install's workload identity for Insights is unobserved. Off means no
    # route exists and nothing else changes. Read-only: the status-update call is not built.
    "insights_enabled": (
        "Identity Security Insights",
        "Preview. Read the identities your BeyondTrust Insights site reports, over its "
        "public API, using this dashboard's own workload identity (a Personal Access "
        "Token is the fallback). Read-only, administrators only. Needs the Insights "
        "product added to the platform identity's Product Scopes in Pathfinder."),
    # Preview because no call has been made against a live instance: the list shapes and the
    # event fields are read defensively (docs/design/epm-windows.md). Off means no route
    # exists and nothing else changes. Read-only here: installing the agent and editing a
    # policy are POV features, which use a per-customer tenant and not these settings.
    "epmw_enabled": (
        "EPM for Windows",
        "Preview. Read the computers, policies and recent events of a BeyondTrust Endpoint "
        "Privilege Management for Windows instance, over its Management API, with an API "
        "account you create in its console. Can also install the agent on a synced Windows VM "
        "and add an application to one policy, once configured. Administrators only."),
    # Preview because namespaces have not run against Vault Enterprise, and dynamic cloud
    # credentials have run only against a mock of the AWS and Azure engines
    # (docs/design/identity-and-platform-gaps.md §3.2). Off means a vault:// reference does
    # not resolve, Vault is not offered as a secrets backend or a lease issuer, and nothing
    # calls Vault.
    "vault_enabled": (
        "HashiCorp Vault",
        "Preview. Resolve vault:// references to secrets in HashiCorp Vault KV mounts, and "
        "use Vault as a secrets backend the Secrets page can write to and migrate into, "
        "signing in with a token, AppRole or the dashboard's own SPIFFE identity. AWS and "
        "Azure can take short-lived credentials from Vault's secrets engines. A vault:// "
        "reference reads only KV mounts: a path on a "
        "credential engine is refused."),
    # Preview because no listing has run against a real account: the AWS, Graph, ARM and GCP
    # IAM calls and their shapes follow the providers' documentation and are tested on dicts. Off means no route
    # exists and nothing else changes. Read-only.
    "pipeline_trust_enabled": (
        "CI/CD workload identity",
        "Preview. List the AWS roles, Azure app registrations and managed identities, and GCP "
        "workload identity pools that GitHub Actions and GitLab pipelines can sign in as "
        "with no stored key, and how broad each trust is: any repository on the platform, "
        "any repository of one organisation, any branch of one repository, or one branch "
        "or environment. Read-only, administrators only."),
    # Preview because no read has run against a real organisation: the sso-admin and
    # identitystore calls follow AWS's documentation and are tested on fakes. Off means no
    # route exists and nothing else changes. Read-only.
    "identity_center_enabled": (
        "IAM Identity Center",
        "Preview. List AWS IAM Identity Center's permission sets, the account assignments "
        "that give a user or group one in an account, and the identity store's users and "
        "groups, flagging administrator-equivalent permission sets. Read-only, "
        "administrators only. Identity Center is read from the management account or a "
        "delegated administrator; from anywhere else the page says so."),
    # Preview because no read has run against a real tenant: the Graph PIM and Conditional
    # Access calls follow Microsoft's documentation and are tested on fakes. Off means no
    # route exists and nothing else changes. Read-only.
    "entra_governance_enabled": (
        "Entra privileged access",
        "Preview. For each registered Entra ID directory, list who holds a directory role "
        "now and who is eligible to activate one through PIM, with each assignment's end "
        "date, and the tenant's Conditional Access policies: on, off or report-only, who "
        "and what each covers, and what it requires. Read-only, administrators only. Needs "
        "the Graph application permissions RoleManagement.Read.Directory and "
        "Policy.Read.All on the directory's app."),
    # Preview because no read has run against a real account: GetAccountAuthorizationDetails
    # and its shapes follow AWS's documentation and are tested on fakes. Off means no route
    # exists and nothing else changes. Read-only.
    "aws_privileged_access_enabled": (
        "AWS privileged access",
        "Preview. On the Privileged access page, list the IAM roles in the dashboard's AWS "
        "account that grant admin-equivalent access, who each role's trust policy lets "
        "assume it (this account, another account, anyone, a pipeline, a service) and "
        "whether MFA is required, and the IAM users who hold admin all the time. "
        "Read-only, administrators only. Needs iam:GetAccountAuthorizationDetails."),
    # Preview because no read has run against a real project: the IAM and PAM shapes follow
    # Google's discovery documents and are tested on fakes. Off means no route exists.
    "gcp_privileged_access_enabled": (
        "GCP privileged access",
        "Preview. On the Privileged access page, list who holds admin on the dashboard's GCP "
        "project all the time and who only for a while, which admin service accounts can be "
        "acted as and by whom, and the Privileged Access Manager entitlements that make "
        "admin eligible. Read-only, administrators only. Needs roles/iam.securityReviewer, "
        "and roles/privilegedaccessmanager.viewer for the entitlements."),
    # Preview because no read has run against a real Entitle tenant: the shapes follow
    # Entitle's API reference and are tested on fakes. Off means no route exists.
    "entitle_privileged_enabled": (
        "Entitle requestable access",
        "Preview. On the Privileged access page, list the AWS, Azure and GCP roles people can "
        "request through Entitle, the workflow approving each and how many are held now, and "
        "the Entitle policies that grant cloud roles automatically. Read-only, administrators "
        "only. Needs the Entitle integration (Settings → Integrations → Entitle) with an "
        "administrator API token."),
    # Preview because no read has run against a real Insights site, and rows match Insights
    # nodes by name until the id properties are known. Off means no route exists.
    "insights_privileged_enabled": (
        "Insights on Privileged access",
        "Preview. On the Privileged access page, show for each row the paths to privilege "
        "Identity Security Insights found to it, with their steps, and Insights' AI "
        "explanation of a path when you ask for one. Rows match Insights by name. Needs "
        "Insights configured (Settings → Integrations → Insights); an explanation spends "
        "your Insights AI budget."),
    "netcell_enabled": (
        "Network Demo Cell",
        "Preview. Deploy a VyOS router/firewall with no external IP, reached only "
        "through a recorded PRA Shell Jump, so an emergency firewall rule change can be "
        "demonstrated on a device with a real `configure` mode. Needs a `vyos-cell` "
        "image you bake first from a VyOS image you supply. Password Safe vaults and "
        "injects the credential; rotating it needs a VyOS platform you build."),
    "spire_lab_enabled": (
        "SPIRE Lab",
        "Preview. Stand a SPIRE trust domain up on a VM this dashboard already "
        "deployed — install the server, seed the registration entries and mint the "
        "administrative credential — so the Password Safe \"SPIFFE SVID\" custom plugin "
        "has a trust domain to govern. Opens tcp/8081 to the sources you name, and "
        "closing it again is the teardown."),
}

# Preview flags that ALSO have a config panel — maps the flag key to the
# _FEATURE_MODELS key its "Configure" link opens. The flag stays the on/off;
# the panel is config-only (see _CONFIG_ONLY_FEATURES).
_PREVIEW_FLAG_CONFIG = {
    "vdesktops_enabled": "vdesktops",
    "cert_lab_enabled": "cert_lab",
    "directories_enabled": "directories",
    "spire_lab_enabled": "spire_lab",
    "insights_enabled": "insights",
    "epmw_enabled": "epmw",
    "vault_enabled": "vault",
    "pipeline_trust_enabled": "pipeline_trust",
    "identity_center_enabled": "identity_center",
}


@router.get("/flags")
def get_preview_flags(request: Request):
    """Current on/off state for each preview feature flag. Admin JWT required."""
    _require_admin(request)
    from ..config import settings
    from ..services import config_service
    return {
        key: {
            "label": label,
            "description": desc,
            "enabled": config_service.get_bool(key, getattr(settings, key, False)),
            "config_feature": _PREVIEW_FLAG_CONFIG.get(key),
        }
        for key, (label, desc) in _PREVIEW_FLAGS.items()
    }


@router.patch("/flag/{key}")
def patch_preview_flag(key: str, payload: dict, request: Request):
    """Toggle a single preview feature flag on/off. Admin JWT required."""
    _require_admin(request)
    if key not in _PREVIEW_FLAGS:
        raise HTTPException(status_code=404, detail=f"Unknown preview flag: {key}")
    from ..services import config_service
    enabled = bool(payload.get("enabled"))
    config_service.set(key, "1" if enabled else "0")
    logger.info("Preview flag '%s' set to %s.", key, enabled)
    return {"ok": True, "key": key, "enabled": enabled}


# ── Appearance (branding) ─────────────────────────────────────────────────────
#
# Deliberately NOT a _FEATURE_MODELS panel. That machinery is for integrations, and
# tests/test_settings_integrations pins integrations[] <-> _FEATURE_MODELS parity, so
# registering here would force an "Appearance" card into the grid beside AWS and VMware
# and give it an `enabled` toggle that means nothing. The preview-flags endpoints above are
# the precedent for a standalone settings card with its own pair of routes.
#
# The keys are plain app_config rows, so there is no migration: app_config is
# key-value. services/branding.py is the reader and re-validates everything this model
# checks, because these rows are also reachable from scripts/config_migrate and from psql.

_BRANDING_KEYS = (
    "brand_name",
    "brand_full",
    "brand_accent",
    "brand_env_label",
    "brand_env_color",
    "brand_primary",
    "brand_secondary",
    "brand_accent_hex",
    # Not branding, but the same shape (one global admin row saved from the Appearance
    # card), so it rides the same save/reset rather than getting a second endpoint.
    "brand_timezone",
)

# NOT here on purpose: the brand_logo_* pointer rows. patch_branding below writes every key
# in the tuple above on every save, including the empty ones, so that clearing a field
# erases its row. A logo pointer listed here would therefore be wiped every time somebody
# changed a colour -- orphaning the brand_asset blob and reverting the nav to the built-in
# mark, with a success toast. api/setup owns those rows through their own endpoints instead.
# tests/test_brand_logo pins this exclusion.


class BrandingConfig(BaseModel):
    """Operator branding. Every field optional; empty string means "use the default"."""

    brand_name: str = ""
    brand_full: str = ""
    brand_accent: str = ""
    brand_env_label: str = ""
    brand_env_color: str = ""
    brand_primary: str = ""
    brand_secondary: str = ""
    brand_accent_hex: str = ""
    brand_timezone: str = ""

    @field_validator("brand_timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from ..services import branding
        candidate = (v or "").strip()
        if not candidate:
            return ""
        cleaned = branding.clean_timezone(candidate)
        if not cleaned:
            raise ValueError(f"Unknown time zone '{v}'")
        return cleaned

    @field_validator("brand_name", "brand_full", "brand_env_label")
    @classmethod
    def _text(cls, v: str, info: ValidationInfo) -> str:
        from ..services import branding
        # One cleaner shared with the read path in services/branding. Duplicating the rules
        # here would let the two drift, and the drift would only ever surface as a stored
        # value the renderer silently refuses to use -- a setting that saves and then does
        # nothing, which is the worst shape this bug could take.
        #
        # Truncating rather than rejecting: these are display strings, and an operator who
        # pastes a 60-character company name wants the 32 that fit, not a 422.
        limits = {
            "brand_name": branding._MAX_BRAND,
            "brand_full": branding._MAX_BRAND_FULL,
            "brand_env_label": branding._MAX_ENV_LABEL,
        }
        return branding._clean_text(v or "", limits[info.field_name])

    @field_validator("brand_accent")
    @classmethod
    def _accent(cls, v: str) -> str:
        from ..services import ui_theme
        key = (v or "").strip().lower()
        if key and key not in ui_theme._ACCENTS:
            raise ValueError(f"Unknown accent '{v}'")
        return key

    @field_validator(
        "brand_env_color", "brand_primary", "brand_secondary", "brand_accent_hex"
    )
    @classmethod
    def _color(cls, v: str) -> str:
        from ..services import branding
        candidate = (v or "").strip()
        if not candidate:
            return ""
        cleaned = branding._clean_color(candidate)
        if not cleaned:
            raise ValueError("Colour must be a #rrggbb hex value")
        return cleaned

    @model_validator(mode="after")
    def _all_three_brand_colours(self):
        """The custom palette is all three or none.

        ui_theme derives twenty-one chrome slots from these, and it cannot fill the ones it
        was not given without inventing colours -- which is what the presets are for. So a
        partial trio is *inert* there, and an inert setting that saved cleanly is exactly
        the "saves, reports success, changes nothing" shape worth a 422 instead. The
        settings card makes this hard to hit; psql and config_migrate do not.
        """
        trio = (self.brand_primary, self.brand_secondary, self.brand_accent_hex)
        if any(trio) and not all(trio):
            raise ValueError(
                "Set all three brand colours (primary, secondary, accent), "
                "or leave all three blank"
            )
        return self


@router.get("/branding")
def get_branding(request: Request):
    """Current branding, plus the accent palette the picker renders. Admin JWT required.

    ``accents`` comes from ui_theme rather than from a copy in the template: the swatch a
    person clicks and the colour they get are then the same value by construction.

    ``defaults`` lets the panel show what "unset" will fall back to without the template
    hardcoding the shipped brand -- the one place it would otherwise reappear after the
    rest of the app was cleaned of it.
    """
    _require_admin(request)
    from ..services import brand_logo, branding, config_service, ui_theme
    return {
        "config": {k: config_service.get_raw(k) for k in _BRANDING_KEYS},
        "timezones": branding.timezone_choices(),
        "accents": ui_theme.accent_choices(),
        "defaults": {"brand_name": ui_theme.BRAND, "brand_full": ui_theme.BRAND_FULL},
        # Not folded into `config`: the panel PATCHes that object back wholesale, and the
        # logo is owned by its own endpoints. Read from the row rather than the pointer
        # rows because this is the admin panel, not the render path, and it wants the size
        # and filename too.
        "logo": brand_logo.metadata(),
        "logo_svg_allowed": brand_logo.svg_allowed(),
    }


@router.patch("/branding")
def patch_branding(payload: BrandingConfig, request: Request):
    """Persist branding. Admin JWT required.

    Writes every key in ``_BRANDING_KEYS`` every time, including the empty ones: clearing a
    field has to erase the stored row, and a PATCH that only wrote non-empty values would
    make "Reset to defaults" a no-op that looks like it worked. That is also why the
    ``brand_logo_*`` pointers are deliberately not in that tuple -- see the note above it.

    Takes effect within ``config_service``'s 5s cache TTL. Under multiple gunicorn workers
    the other worker keeps serving the old branding until its own cache expires, because
    ``invalidate()`` is process-local -- the settings panel says so rather than the code
    pretending otherwise.
    """
    _require_admin(request)
    from ..services import config_service
    values = {k: getattr(payload, k) for k in _BRANDING_KEYS}
    config_service.set_many(values)
    logger.info(
        "Branding updated: name=%r accent=%r env_label=%r custom=%r",
        values["brand_name"], values["brand_accent"], values["brand_env_label"],
        bool(values["brand_primary"]),
    )
    return {"ok": True, "config": values}


# ── Appearance: the uploaded logo ─────────────────────────────────────────────
#
# Its own endpoints rather than fields on BrandingConfig, for two reasons. The payload is
# an image, and the colours are five short strings that the panel PATCHes wholesale on a
# Save button -- merging them would mean carrying ~700 KB of base64 in the browser until
# somebody pressed Save, then reporting one outcome for two unrelated writes.
#
# The pointer rows these write are deliberately absent from _BRANDING_KEYS. See the note
# there: patch_branding blanks every key in that tuple on every save, so a pointer listed
# there would be erased whenever an operator changed a colour.
_LOGO_KEYS = ("brand_logo_etag", "brand_logo_mime", "brand_logo_w", "brand_logo_h")


class BrandLogoUpload(BaseModel):
    """base64-in-JSON, matching api/storage's inline lane rather than multipart.

    python-multipart is in requirements.txt but no route in this app uses it; the base64
    shape is the convention the codebase states for itself (see api/containers' import
    endpoint). It also keeps the browser side on the existing authenticated `API.post`,
    which matters here: this app has no auth cookie, and a hand-rolled FormData fetch that
    forgets the bearer header is a documented way to ship an endpoint that 401s.

    `content_type` is advisory. brand_logo.sniff is the control.
    """

    filename: str = ""
    content_type: str = ""
    content_b64: str


@router.post("/branding/logo", status_code=201)
def upload_branding_logo(payload: BrandLogoUpload, request: Request):
    """Store an uploaded logo. Admin JWT required.

    Applies immediately rather than waiting for the Appearance card's Save button: one
    request, one outcome to report. The colours stay deferred, and the card says so.
    """
    import base64
    username = _require_admin(request)
    from ..services import brand_logo, config_service

    # Before the decode, so a hostile multi-megabyte body does not get expanded into
    # memory first. Not a hard ceiling -- Starlette has already buffered the JSON by the
    # time this runs, and capping that needs content-length middleware this app does not
    # have -- but it is the cheap half, and it is free.
    b64 = payload.content_b64 or ""
    if len(b64) > (brand_logo._MAX_LOGO_BYTES * 4) // 3 + 1024:
        raise HTTPException(
            status_code=413,
            detail=f"The logo must be under {brand_logo._MAX_LOGO_BYTES // 1024} KB.",
        )
    try:
        data = base64.b64decode(b64, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="The upload was not valid base64.")

    try:
        mime, width, height = brand_logo.sniff_and_validate(data, payload.content_type)
    except brand_logo.RejectedLogo as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message)

    digest = brand_logo.store(
        data, mime, filename=payload.filename, width=width, height=height,
        username=username,
    )
    config_service.set_many({
        "brand_logo_etag": digest,
        "brand_logo_mime": mime,
        "brand_logo_w": str(width) if width else "",
        "brand_logo_h": str(height) if height else "",
    })
    logger.info(
        "Branding logo uploaded by %s: %s, %d bytes, sha256=%s",
        username, mime, len(data), digest[:16],
    )
    return {
        "ok": True,
        "url": brand_logo.url_for(digest),
        "mime": mime,
        "bytes": len(data),
        "width": width,
        "height": height,
        "filename": payload.filename or None,
    }


@router.delete("/branding/logo")
def delete_branding_logo(request: Request):
    """Remove the uploaded logo and fall back to the built-in mark. Admin JWT required."""
    username = _require_admin(request)
    from ..services import brand_logo, config_service

    brand_logo.remove()
    # Empty strings rather than deleting the rows, matching patch_branding: clearing a
    # setting has to leave a row that reads as "unset" through the same code path.
    config_service.set_many({k: "" for k in _LOGO_KEYS})
    logger.info("Branding logo removed by %s", username)
    return {"ok": True}


@router.get("/branding/logo/{etag}")
def get_branding_logo(etag: str, request: Request):
    """The logo bytes. **Deliberately unauthenticated.**

    No _require_admin, and that is not an oversight. The sign-in page and the public docs
    shell both render the brand mark, and this app has NO auth cookie -- only a bearer
    header, which a browser cannot attach to an img element's request. An admin gate here
    would make every logo a broken image, silently, with a 401 nobody sees.

    Nothing is disclosed by that: the same image is on the sign-in page of an instance
    anyone can reach, which is the point of a logo. The bytes are a public asset.

    Lives under /api/setup because that prefix is in main._SETUP_BYPASS_PREFIXES, so the
    image also loads before setup is complete.

    Sync `def` on purpose: this does a blocking SQLAlchemy query on a cache miss, and a
    sync route runs in the threadpool where that is fine. As `async def` it would block the
    event loop -- and this endpoint is hit by every cold browser.
    """
    from ..services import brand_logo

    found = brand_logo.load(etag)
    if found is None:
        # 404 rather than a redirect to the current logo. A stale page's img failing is a
        # briefly missing image; a redirect would let the browser cache the CURRENT bytes
        # under the OLD immutable URL, and that is a wrong image nobody can flush.
        raise HTTPException(status_code=404, detail="No such logo")
    data, mime = found

    headers = {
        "ETag": f'"{etag}"',
        # The digest is in the path, so these bytes can never change meaning. A new upload
        # changes the URL the server renders, which busts every cache at once.
        "Cache-Control": "public, max-age=31536000, immutable",
        # There is no CSP middleware in this app, so these four headers ARE the control
        # that makes accepting SVG safe, not decoration on top of one. An SVG reached
        # through an img element cannot run script; these stop it being reached any other
        # way. Do not drop them, and do not move this to FileResponse without carrying
        # them over.
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    }
    if mime == "image/svg+xml":
        # An img element ignores Content-Disposition and still renders, so this costs
        # nothing visually -- it only means an operator who pastes the URL into the address
        # bar gets a download instead of navigating into a document that could be active.
        headers["Content-Disposition"] = 'attachment; filename="logo.svg"'

    if request.headers.get("if-none-match", "").strip('"') == etag:
        return Response(status_code=304, headers=headers)
    return Response(content=data, media_type=mime, headers=headers)
