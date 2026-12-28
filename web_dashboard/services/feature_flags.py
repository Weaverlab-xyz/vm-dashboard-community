"""The feature map, in one place, for the app AND the job worker.

``/api/features`` used to build this inline in ``main.py``. It moved here because
``services/dashboard_collect`` needs the same map — it collects a tile exactly when the
dashboard would show it — and ``dash-worker`` runs ``python -m web_dashboard.jobs_worker``
and must NOT import ``main``: that would construct the FastAPI app, its routers and its
lifespan in a process that serves no requests.

The alternative was a second copy of the gating rules in the collector, and a feature map
that disagrees with the one the page reads is the drift ``main.py``'s warmer comment block
and ``tests/test_cache_warmer_parity`` exist to prevent. One source, two callers.

Nothing here imports the api layer or any cloud SDK: it is config_service and settings
only, so the worker pays nothing to import it.
"""
import os

from ..config import settings
from . import config_service


VALID_PROFILES = ("demo", "pov")

# Flags that belong to exactly ONE install profile. Anything absent from both tuples is
# profile-neutral (auth, notifications, secret scanning, the auto-delete timer, ...) and
# available in either kind of instance.
#
# The split is drawn around **which BeyondTrust tenant a feature would use**, not around
# taste. Every demo-only entry below either provisions demo infrastructure or reaches for
# the global `bt_*` / `pscli_*` / `entitle_*` singletons. A POV instance resolves tenants
# from a registry instead, so letting these run there is how a demo deploy ends up
# onboarding into a customer's Password Safe -- silently, because both paths "work".
_DEMO_ONLY = (
    "vmware_enabled",
    "portainer_enabled",
    "epml_enabled",
    # On-prem hypervisors. Listed here because their deploys and Web Jumps resolve the
    # global PRA tenant. NOTE for a later slice: the plan floats reusing a Proxmox/vSphere
    # connection as an on-prem POV lab platform. That is a real option, and it needs this
    # entry revisited deliberately rather than quietly deleted -- the tenancy argument
    # above has to be answered first.
    "proxmox_enabled",
    "vsphere_enabled",
    "hyperv_enabled",
    "nutanix_enabled",
    "xcpng_enabled",
    "vdesktops_enabled",
    "cloud_database_enabled",
    "k8s_management_enabled",
    "cloud_functions_enabled",
    # Provisions demo infrastructure (two Container Apps) and holds a Password Safe /
    # Workload Credentials identity of its own.
    "credential_gateway_enabled",
    # Builds billing domain controllers, and onboards their administrator through the
    # global pscli_* singletons — the cloud-database argument exactly.
    "directories_enabled",
    # Demo-only for the tenancy reason above, not by taste: the Certificate plugin's
    # managed system and functional account are written through the global pscli_*
    # singletons, so on a POV instance this would onboard certificate identities into
    # the wrong customer's Password Safe while appearing to work.
    "cert_lab_enabled",
    # Demo-only for exactly the same tenancy reason: the SPIRE lab's administrative
    # credential is written into Secrets Safe through the global pscli_* singletons,
    # so on a POV instance it would land in the wrong customer's tenant.
    "spire_lab_enabled",
    # Demo-only by DEPENDENCE rather than by tenancy, which is a different argument from
    # the two above and worth keeping distinct. The cell writes nothing through the
    # global pscli_* singletons -- it mints a dashboard PAT, and the worker reaches
    # Password Safe with credentials Workload Credentials brokers for it. What it cannot
    # do without is a SPIRE trust domain: `create_agent` 404s without a SpireLab row,
    # and only the SPIRE lab creates one, and that is masked here. So on a POV instance
    # this is a toggle an operator can switch on that can never work -- and since the
    # cell joined _DERIVED["workload_lab_enabled"], leaving it unmasked also meant one
    # flag could stand the whole Workload Lab up on a POV instance to show a single tab
    # whose own remedy ("turn on the SPIRE Lab preview") points at a masked switch.
    #
    # If the SPIFFE bridge ever lands and the cell stops needing a lab, this entry is
    # the one to revisit -- and it should be revisited deliberately rather than deleted
    # because the tenancy sentence above does not happen to apply.
    "agentcell_enabled",
    # The network demo cell. Demo-only for the tenancy reason at the top: its deploy is
    # an ordinary gce_deploy whose Shell Jump and Password Safe onboarding resolve the
    # global bt_* / pscli_* singletons. Its only page is /gcp#net, which
    # _PROFILE_PAGES["cloud_pages"] already 404s on a POV instance -- but the API router
    # was still mounted there, so a direct POST deployed into the global tenant from the
    # instance that does customer work. A VyOS VM in a POV belongs in a POV template.
    "netcell_enabled",
    # Identity Security Insights (preview). Demo-only for the tenancy reason at the top: it
    # reads ONE site through the install's own platform identity / insights_* singletons.
    # On a POV instance that would show the SE's estate findings next to a customer's POV.
    "insights_enabled",
    # EPM for Windows (preview). Demo-only for the same tenancy reason: it reads ONE instance
    # through the install's own epmw_* settings, which on a POV instance would put the SE's
    # estate beside a customer's POV. A POV reaches EPM-W through a registry tenant instead.
    "epmw_enabled",
    "cost_explorer_enabled",
)

# POV-only. `pra_enabled`, `password_safe_enabled`, `remote_agents_enabled`,
# `ansible_enabled` and the Entitle flags are deliberately NOT here: a POV instance needs
# all of them, so they are neutral rather than POV-owned.
_POV_ONLY = (
    "pov_environments_enabled",
    # Lab platforms. A demo instance has no use for one, and letting it hold Skytap
    # credentials would put customer-lab access on the instance that is deliberately
    # not the one doing customer work.
    "skytap_enabled",
    # The public cloud a POV may run on. Same argument as Skytap above, with more
    # force: this one puts a cloud CREDENTIAL on the instance, and a demo instance
    # already has its own.
    "pov_cloud_enabled",
)

_PROFILE_OF = {f: "demo" for f in _DEMO_ONLY}
_PROFILE_OF.update({f: "pov" for f in _POV_ONLY})

# Pages that belong to one profile but are NOT feature flags. The four cloud consoles and
# the image registry are gated on credential PRESENCE, not on a toggle -- which is how they
# survived the mask above and kept rendering on a POV instance, pointing at pages that can
# never hold data there (the wizard deliberately writes no cloud credentials on a POV; see
# api/setup.py `_apply_config`).
#
# They are here rather than in _DEMO_ONLY because a flag needs a default, and a
# `cloud_pages_enabled` defaulting to False would hide AWS on every demo instance that
# already exists while one defaulting to True would be a toggle nobody should ever turn
# off. A profile is not a preference, so this maps a NAME to its owning profile and reads
# nothing from config at all.
# `demo_pages` is the Demo hub (/demo, /api/demo): the estate instance's counterpart to /pov,
# gathering the demo cells that only the cloud consoles host. Not a flag for the same reason
# -- a hub is not an integration anybody switches on.
# `workspace_pages` is the Workspace (/workspace, /api/workspace): each estate role's
# landing page. Estate-only for the same reason the role lens is -- a POV instance leads
# with its POV, and has no role whose workspace it could show. This module still knows
# nothing about roles: the page group is the profile's answer, nothing more.
_PROFILE_PAGES = {"cloud_pages": "demo", "demo_pages": "demo", "workspace_pages": "demo"}


def install_profile() -> str:
    """This instance's profile, defaulting to ``demo``.

    An unrecognised value resolves to ``demo`` rather than raising: the profile is read on
    the request path by :func:`enabled`, and a typo in one config row must not take the
    whole app down. It also means the mask can only ever fall back to *today's* behaviour.
    """
    raw = (config_service.get("install_profile") or settings.install_profile or "demo")
    raw = raw.strip().lower()
    return raw if raw in VALID_PROFILES else "demo"


# What to call this instance in a sentence somebody reads, article included.
#
# The article ships WITH the noun on purpose. Three refusals used to interpolate the raw
# config value and each wrote its own article -- "not available on an 'demo' instance" --
# and two of the three were wrong on both profiles. An a/an helper kept apart from the word
# it has to agree with is the same bug waiting to happen again.
#
# And the value is not the word: ``demo`` names a tenancy shape rather than a purpose (see
# docs/profiles/README.md), so showing it told an operator running the infrastructure they
# depend on that the dashboard thought their estate was pretend.
_PROFILE_NOUN = {"demo": "an estate instance", "pov": "a POV instance"}


def profile_noun(profile: str | None = None) -> str:
    """This instance as a person would say it -- ``"an estate instance"``, ``"a POV
    instance"`` -- for messages, never for logic.

    Falls back to the demo noun on anything unrecognised, mirroring :func:`install_profile`:
    this is reached from a request-path 404, and a typo in one config row must not turn a
    refusal into a KeyError.
    """
    return _PROFILE_NOUN.get(profile or install_profile(), _PROFILE_NOUN["demo"])


def profile_masks(flag: str) -> bool:
    """Whether this instance's profile makes ``flag`` unavailable regardless of config."""
    owner = _PROFILE_OF.get(flag)
    return owner is not None and owner != install_profile()


def profile_page_allowed(name: str) -> bool:
    """Whether a profile-owned PAGE renders on this instance. See :data:`_PROFILE_PAGES`.

    The page equivalent of :func:`profile_masks`, and it has to obey the same rule that
    commit 28cfc67 established for flags: both the nav link and the route must resolve
    through one reader, or you get a link to a page that 404s -- or worse, a page with no
    link that still serves. ``main._profile_page_gate`` and :func:`flags` are those two
    readers, and this is the function they share.

    An unknown name is allowed, matching :func:`profile_masks`: a name nobody claims is
    profile-neutral, not forbidden.
    """
    owner = _PROFILE_PAGES.get(name)
    return owner is None or owner == install_profile()


# Flags with no config row of their own: each is the OR of the flags that can reveal the
# thing it gates. Resolved inside :func:`enabled` rather than in :func:`flags`, because
# ``main._feature_gate`` calls the former and the nav calls the latter -- a derived flag
# resolved in only one of them is the exact page-you-can-see-and-cannot-use bug this
# module exists to prevent.
_DERIVED = {
    # The Workload Lab page carries the Certificate and SPIRE labs as tabs, so the nav link
    # and the page route turn on any of its own labs being on. It is deliberately NOT a
    # preview flag of its own: Settings owns exactly one toggle per lab, and a further row
    # there would offer an operator a switch that controls nothing they cannot already
    # reach.
    #
    # The agent cell joins them because its toggle IS such a switch otherwise: turning it
    # on with both labs off left a router serving and no surface anywhere to reach it
    # from. Only flags with a Settings toggle of their own belong here. Capability flags
    # -- the ones the Kubernetes and Cloud tabs ride -- must stay out, or this stops
    # resolving as all-preview and tests/test_permission_catalog.py demands an RBAC scope
    # for the page.
    "workload_lab_enabled": ("cert_lab_enabled", "spire_lab_enabled",
                             "agentcell_enabled"),
    # The Privileged access page carries the Entra, AWS, GCP and Entitle sections, each
    # behind its own preview toggle, so the nav link and the page turn on when any is on. Not a preview
    # flag of its own, for the Workload Lab's reason above.
    "privileged_access_enabled": ("entra_governance_enabled", "aws_privileged_access_enabled",
                                  "gcp_privileged_access_enabled",
                                  "entitle_privileged_enabled"),
}


def enabled(flag: str, default: bool = False) -> bool:
    """Resolve a feature flag. **The one place this happens.**

    Both readers must come through here or they drift: ``main._feature_gate`` decides
    whether a router 404s, and :func:`flags` decides whether the nav link and the Settings
    toggle render. A mask applied in only one of them yields a page you can see and cannot
    use, or the reverse -- which is exactly the shape of bug
    ``tests/test_cache_warmer_parity`` was written about.

    The mask only ever subtracts. A profile can refuse a feature; it can never turn one on
    that config left off.
    """
    if profile_masks(flag):
        return False
    parts = _DERIVED.get(flag)
    if parts is not None:
        # Each part resolves through here too, so a profile mask on a constituent still
        # subtracts -- all THREE of the Workload Lab's are demo-only, which is what
        # keeps that page 404ing on a POV instance however its own flags are set.
        return any(enabled(p, getattr(settings, p, False)) for p in parts)
    return config_service.get_bool(flag, default)


def flags() -> dict:
    """Read feature flags from config_service (DB) with env-var fallback.
    Called per-request so wizard changes are visible without a restart."""
    return {
        "vmware_enabled":       enabled("vmware_enabled",        settings.vmware_enabled),
        "portainer_enabled":    enabled("portainer_enabled",     settings.portainer_enabled),
        "ansible_enabled":      enabled("ansible_enabled",       settings.ansible_enabled),
        "entitle_enabled":      enabled("entitle_enabled",       settings.entitle_enabled),
        # The three BeyondTrust products gate independently — a Password Safe-only
        # deployment should not render Gateway tabs or EPM-L sections it cannot use.
        "password_safe_enabled": enabled("password_safe_enabled", settings.password_safe_enabled),
        "pra_enabled":          enabled("pra_enabled",           settings.pra_enabled),
        "epml_enabled":         enabled("epml_enabled",          settings.epml_enabled),
        "proxmox_enabled":      enabled("proxmox_enabled",       settings.proxmox_enabled),
        "vsphere_enabled":      enabled("vsphere_enabled",       settings.vsphere_enabled),
        "hyperv_enabled":       enabled("hyperv_enabled",        settings.hyperv_enabled),
        "nutanix_enabled":      enabled("nutanix_enabled",       settings.nutanix_enabled),
        "xcpng_enabled":        enabled("xcpng_enabled",         settings.xcpng_enabled),
        "vdesktops_enabled":    enabled("vdesktops_enabled",     settings.vdesktops_enabled),
        "cloud_database_enabled": enabled("cloud_database_enabled", settings.cloud_database_enabled),
        "entitle_registration_enabled": enabled("entitle_registration_enabled", settings.entitle_registration_enabled),
        "k8s_management_enabled": enabled("k8s_management_enabled", settings.k8s_management_enabled),
        "cloud_functions_enabled": enabled("cloud_functions_enabled", settings.cloud_functions_enabled),
        "credential_gateway_enabled": enabled("credential_gateway_enabled", settings.credential_gateway_enabled),
        "directories_enabled":  enabled("directories_enabled",   settings.directories_enabled),
        "cert_lab_enabled":     enabled("cert_lab_enabled",      settings.cert_lab_enabled),
        "spire_lab_enabled":    enabled("spire_lab_enabled",     settings.spire_lab_enabled),
        "netcell_enabled":      enabled("netcell_enabled",       settings.netcell_enabled),
        "agentcell_enabled":    enabled("agentcell_enabled",     settings.agentcell_enabled),
        "insights_enabled":     enabled("insights_enabled",      settings.insights_enabled),
        "epmw_enabled":         enabled("epmw_enabled",          settings.epmw_enabled),
        "vault_enabled":        enabled("vault_enabled",         settings.vault_enabled),
        "pipeline_trust_enabled": enabled("pipeline_trust_enabled",
                                          settings.pipeline_trust_enabled),
        "identity_center_enabled": enabled("identity_center_enabled",
                                           settings.identity_center_enabled),
        "entra_governance_enabled": enabled("entra_governance_enabled",
                                            settings.entra_governance_enabled),
        "aws_privileged_access_enabled": enabled("aws_privileged_access_enabled",
                                                 settings.aws_privileged_access_enabled),
        "gcp_privileged_access_enabled": enabled("gcp_privileged_access_enabled",
                                                 settings.gcp_privileged_access_enabled),
        "entitle_privileged_enabled": enabled("entitle_privileged_enabled",
                                              settings.entitle_privileged_enabled),
        # Adds to the sections above; not one of its own, so not in _DERIVED.
        "insights_privileged_enabled": enabled("insights_privileged_enabled",
                                               settings.insights_privileged_enabled),
        # Derived from the four above -- see _DERIVED. Gates the nav link and
        # /privileged-access.
        "privileged_access_enabled": enabled("privileged_access_enabled"),
        # Derived from the three above -- see _DERIVED. Gates the nav link and
        # /workload-lab.
        "workload_lab_enabled": enabled("workload_lab_enabled"),
        # Workload Credentials, a BeyondTrust integration (GA, no longer a preview flag).
        # Present here because `main._feature_gate` already gates the /api/workload-cloud
        # router on it, and a flag one reader can see and the other cannot is the exact
        # drift this module's `enabled` docstring warns about -- it was missing, so the
        # Workload Lab's Cloud tab could not render against a router that was serving.
        # Deliberately NOT added to _DERIVED: it is not a preview flag, so adding it would
        # stop `workload_lab_enabled` resolving as all-preview, and
        # tests/test_permission_catalog.py would demand an RBAC scope for the page.
        "workload_credentials_enabled": enabled(
            "workload_credentials_enabled", settings.workload_credentials_enabled),
        "cost_explorer_enabled": enabled("cost_explorer_enabled", settings.cost_explorer_enabled),
        "cloud_unmanaged_discovery_enabled": enabled(
            "cloud_unmanaged_discovery_enabled", settings.cloud_unmanaged_discovery_enabled),
        "cloud_identity_discovery_enabled": enabled(
            "cloud_identity_discovery_enabled", settings.cloud_identity_discovery_enabled),
        "vm_spend_cap_enabled": enabled("vm_spend_cap_enabled",
                                        settings.vm_spend_cap_enabled),
        "remote_agents_enabled": enabled("remote_agents_enabled", settings.remote_agents_enabled),
        # POV environments. Masked off entirely on a demo instance — see _POV_ONLY.
        "pov_environments_enabled": enabled("pov_environments_enabled", settings.pov_environments_enabled),
        "skytap_enabled": enabled("skytap_enabled", settings.skytap_enabled),
        "pov_cloud_enabled": enabled("pov_cloud_enabled",
                                     settings.pov_cloud_enabled),
        # MCP server. Profile-neutral: an AI client is as useful on a POV instance as
        # on an estate one. Read by api/mcp_server._MCPAuth, which cannot use
        # main._feature_gate because /mcp is a mount rather than a router.
        "mcp_server_enabled":   enabled("mcp_server_enabled",    settings.mcp_server_enabled),
        "vm_suspend_schedule_enabled": enabled("vm_suspend_schedule_enabled",
                                               settings.vm_suspend_schedule_enabled),
        "admission_control_enabled": enabled("admission_control_enabled", settings.admission_control_enabled),
        # Auto-delete timer — gates the Expires column on /inventory and the dashboard's
        # "expiring soon" warning. Deletion has its own second gate
        # (resource_expiry_enforce), read server-side only.
        "resource_expiry_enabled": enabled("resource_expiry_enabled", settings.resource_expiry_enabled),
        # Was missing, so Settings → Integrations rendered the Notifications toggle
        # permanently off: the switch saved fine, but its initial state is read from
        # /api/features and this key never reached it.
        "notifications_enabled": enabled("notifications_enabled", settings.notifications_enabled),
        "feedback_enabled": enabled("feedback_enabled", settings.feedback_enabled),
        # Entitle user-JIT Phase 4 UI affordances — surfaces the
        # "Request access" nav link + portal URL when both are configured.
        "entitle_user_jit_enabled":   enabled("entitle_user_jit_enabled", settings.entitle_user_jit_enabled),
        "entitle_request_portal_url": config_service.get("entitle_request_portal_url",   settings.entitle_request_portal_url),
        # Not a feature flag — a profile-owned page group. Shipped in this dict because
        # _nav_links.html already spreads it, so the nav link and main._profile_page_gate
        # keep reading the same answer. See _PROFILE_PAGES.
        "cloud_pages":          profile_page_allowed("cloud_pages"),
        "demo_pages":           profile_page_allowed("demo_pages"),
        "workspace_pages":      profile_page_allowed("workspace_pages"),
    }

def _keyless_aws() -> bool:
    """AWS with no stored key: Workload Credentials or the dashboard's SPIFFE identity.

    Without this a deployment that retired its key (the point of both) read as having
    no AWS at all: tiles hidden, node routes refused. Lazy and fail-safe, because this is
    consulted while building every page's feature map.
    """
    try:
        from . import cloud_federation, workload_credential_lease
        return bool(workload_credential_lease.dynamic_enabled("aws")
                    or cloud_federation.active("aws"))
    except Exception:  # noqa: BLE001
        return False


def cloud_configured(cloud: str) -> bool:
    """Whether ``cloud`` has usable credentials.

    Extracted from :func:`feature_map` so callers that gate on "can I put a resource
    in this cloud?" — the managed Portainer/Rancher node routes, for one — answer that
    question the same way the tiles do, rather than each re-deriving it from a
    different key and disagreeing.
    """
    cloud = (cloud or "").strip().lower()
    if cloud == "aws":
        if (config_service.get("aws_access_key_id")
                or os.environ.get("AWS_ACCESS_KEY_ID", "")):
            return True
        return _keyless_aws()
    if cloud == "azure":
        return bool(
            (config_service.get("azure_client_id") or settings.azure_client_id)
            and (config_service.get("azure_subscription_id")
                 or settings.azure_subscription_id))
    if cloud == "gcp":
        return bool(config_service.get("gcp_project_id") or settings.gcp_project_id)
    if cloud == "oci":
        return bool(
            (config_service.get("oci_tenancy_ocid") or settings.oci_tenancy_ocid)
            and (config_service.get("oci_user_ocid") or settings.oci_user_ocid)
            and (config_service.get("oci_private_key") or settings.oci_private_key)
            and (config_service.get("oci_region") or settings.oci_region))
    return False


def feature_map() -> dict:
    """The map ``/api/features`` serves: raw flags plus the credential-presence checks.

    AWS/Azure/GCP/OCI are not gated by a feature flag — they are "configured" iff
    credentials are present, which is what hides their tiles on a bare install."""
    raw = flags()
    # AWS/Azure/GCP aren't gated by a feature flag — they're "configured" iff
    # credentials are present. The dashboard uses these to hide tiles on bare installs.
    #
    # …and on a POV instance they must ALSO answer to the page group, because a POV may
    # now hold one cloud's credentials for its lab platform. Without this, selecting a POV
    # cloud provider would sprout AWS tiles on the POV dashboard linking to /aws — which
    # still 404s, deliberately. That is the dead-tile shape `_PROFILE_PAGES` was added to
    # fix, arriving by a different route.
    #
    # `cloud_configured` itself stays honest: it answers "are there credentials", which is
    # exactly what the POV cloud adapter needs to know, and is a different question from
    # "should this instance show a console".
    consoles = profile_page_allowed("cloud_pages")
    aws_configured = consoles and cloud_configured("aws")
    azure_configured = consoles and cloud_configured("azure")
    gcp_configured = consoles and cloud_configured("gcp")
    # OCI is "configured" iff the API-key signing quad (tenancy + user + key +
    # region) is present — mirrors the AWS/Azure/GCP credential-presence check.
    oci_configured = consoles and cloud_configured("oci")
    # Portainer needs both the toggle AND a URL — enabled-but-unconfigured should
    # hide the dashboard tile rather than show a permanently "unavailable" one.
    portainer_configured = raw["portainer_enabled"] and bool(
        config_service.get("portainer_url") or settings.portainer_url
    )
    return {
        # Not a feature flag: the instance's profile, so the UI can say *why* a
        # demo-only integration is unavailable rather than showing a dead toggle.
        "install_profile": install_profile(),
        "pov_environments": raw["pov_environments_enabled"],
        "skytap":          raw["skytap_enabled"],
        "pov_cloud":       raw["pov_cloud_enabled"],
        "vmware":       raw["vmware_enabled"],
        # Named to match the Settings panel keys, so settings.html's flag map needs no
        # translation layer. There is deliberately no combined "beyondtrust" key: an
        # OR would tell a caller the integration is on when only one of three products
        # is, and every consumer wants a specific product.
        "password_safe": raw["password_safe_enabled"],
        "pra":          raw["pra_enabled"],
        "epml":         raw["epml_enabled"],
        "portainer":    raw["portainer_enabled"],
        # Distinct from the enabled toggle: the dashboard tile hides unless
        # Portainer is both enabled AND has a URL configured.
        "portainer_configured": portainer_configured,
        "ansible":      raw["ansible_enabled"],
        "entitle":      raw["entitle_enabled"],
        # The Settings toggle hydrates from this key (settings.html map[intg.key]).
        "workload_credentials": raw["workload_credentials_enabled"],
        "aws":          aws_configured,
        "azure":        azure_configured,
        "gcp":          gcp_configured,
        "oci":          oci_configured,
        "proxmox":      raw["proxmox_enabled"],
        "vsphere":      raw["vsphere_enabled"],
        "hyperv":       raw["hyperv_enabled"],
        "nutanix":      raw["nutanix_enabled"],
        "xcpng":        raw["xcpng_enabled"],
        "cost":         raw["cost_explorer_enabled"],
        "admission":    raw["admission_control_enabled"],
        # Key must equal the settings.html integration key AND
        # api/setup._FEATURE_MODELS's, since the toggle hydrates from
        # map[intg.key] and PATCHes /api/setup/feature/<intg.key>.
        "mcp_server":   raw["mcp_server_enabled"],
        "vm_suspend_schedule": raw["vm_suspend_schedule_enabled"],
        "cloud_database": raw["cloud_database_enabled"],
        "k8s_management": raw["k8s_management_enabled"],
        "cloud_functions": raw["cloud_functions_enabled"],
        "credential_gateway": raw["credential_gateway_enabled"],
        "directories":    raw["directories_enabled"],
        "cert_lab":       raw["cert_lab_enabled"],
        "spire_lab":      raw["spire_lab_enabled"],
        "netcell":        raw["netcell_enabled"],
        "agentcell":      raw["agentcell_enabled"],
        "insights":       raw["insights_enabled"],
        "epmw":           raw["epmw_enabled"],
        "vault":          raw["vault_enabled"],
        "pipeline_trust": raw["pipeline_trust_enabled"],
        "identity_center": raw["identity_center_enabled"],
        "entra_governance": raw["entra_governance_enabled"],
        "aws_privileged_access": raw["aws_privileged_access_enabled"],
        "gcp_privileged_access": raw["gcp_privileged_access_enabled"],
        "entitle_privileged": raw["entitle_privileged_enabled"],
        "insights_privileged": raw["insights_privileged_enabled"],
        "resource_expiry": raw["resource_expiry_enabled"],
        "remote_agents": raw["remote_agents_enabled"],
        "cloud_unmanaged_discovery": raw["cloud_unmanaged_discovery_enabled"],
        "cloud_identity_discovery": raw["cloud_identity_discovery_enabled"],
        "vm_spend_cap": raw["vm_spend_cap_enabled"],
        "notifications": raw["notifications_enabled"],
        "feedback": raw["feedback_enabled"],
        # Not a feature flag -- the profile-owned page group, forwarded from flags()
        # so the BROWSER reads the same answer main._profile_page_gate and
        # _nav_links.html already do. Without it the dashboard's OT tile, whose only
        # link is a cloud console, had no way to ask whether this instance serves one
        # and would have had to re-derive it from the four cloud keys -- a second
        # reader of a question that is deliberately allowed only one. See
        # _PROFILE_PAGES.
        "cloud_pages":  raw["cloud_pages"],
        "demo_pages":   raw["demo_pages"],
        "workspace_pages": raw["workspace_pages"],
    }
