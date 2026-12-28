"""The sealed run bundle a remote agent fetches to execute one Config-Management job.

The signed job envelope carries four scalars and nothing else (``agent_ansible_meta``).
Everything a run actually needs — the playbook bytes, the SSH key, the become password, a
database login — is assembled here, per job, and sealed to a key the agent generated for
that one fetch. Two things follow from that split, and both are the point:

* **No executable content is ever merely *signed*.** A signature proves the dashboard sent
  it. The seal proves it was sent *for this agent, this job and this target*, and the
  ciphertext is opaque to the TLS-inspecting proxy the whole remote-agent feature exists to
  work through.
* **Nothing sensitive is written down.** Job metadata holds refs; this module turns them
  into values at the moment the agent asks, through the same
  :mod:`ansible_credentials` resolver the dashboard-local runner uses. There is no second
  credential path to drift out of step with the first.

One credential here does not begin life as a ref, and it is worth knowing why. A POV
Resource Broker run takes its Windows login from the **lab platform's** stored credentials
(``services/pov_credentials``), read at this moment rather than stored — so the job row
names an environment and a VM instead of a source, and there is no per-POV Windows
password in this database at all.

**What this deliberately does NOT send: an inventory, or any ``ansible_*`` variable.**
That is not tidiness, it is the security boundary. An inventory is a place to say
``ansible_connection: local`` — which turns "configure that VM over SSH" into "execute this
playbook inside the runner container", on a network the dashboard cannot otherwise reach,
with the cloud image's ``kubectl`` and ``helm`` on ``PATH``. ``ansible_python_interpreter``
and ``ansible_ssh_executable`` are the same hole wearing different hats, and ``extra_vars``
is worse than all of them because ``-e`` outranks every inventory variable in Ansible's
precedence order.

So the credential fields below are **typed**, one key per meaning, and the agent renders its
own inventory from the envelope scalars it has already signature-checked. A field this module
does not have a name for cannot be smuggled through as a variable: the agent refuses any
``extra_vars`` key matching ``^ansible_``. That refusal lives on the agent because that is
the side whose threat model includes a compromised dashboard — but the filter is applied here
too, so an operator who typed one gets a clean 400 at enqueue instead of a puzzling refusal
in Live Output half a minute later.
"""
import base64
import json
import logging
import os
import re

from . import (agent_ansible_meta, ansible_credentials, ansible_local_service,
               storage_service)

logger = logging.getLogger(__name__)


class BundleError(Exception):
    """The bundle could not be assembled. The message is operator-facing and travels to
    the agent, which puts it straight into the job's error message."""


# A variable an operator may not set, because Ansible reads it as connection configuration
# rather than data. Matched on the agent as well; this copy only moves the refusal earlier.
_RESERVED_VAR = re.compile(r"^ansible_", re.IGNORECASE)

# Bundles above this are refused with a message naming the limit. The agent's own
# `_MAX_RESPONSE_BYTES` is 1 MiB and trips as an opaque "response exceeded the size cap",
# so the useful limit is the one stated here — and base64 plus the JSON wrapper means the
# sealed body is roughly 4/3 of this before the cap on the far side applies.
MAX_BUNDLE_BYTES = 256 * 1024

# Above this, an asset is NOT carried in the bundle. It is left in object storage and the
# play downloads it on the target instead — see `_remote_fetch_playbook`.
#
# Well under MAX_BUNDLE_BYTES rather than equal to it, because the asset is only one of the
# bundle's tenants: base64 costs it a third again, and the playbook, extra vars and
# connection material share the same 256 KB. Picking the ceiling itself would mean an asset
# that "fits" still failing at the check below, with a message about the total that names
# nothing the operator can act on.
MAX_EMBEDDED_ASSET_BYTES = 128 * 1024

# How long the download link stays good. Long enough for a slow link to pull a few hundred
# MB, short enough that one leaked into a log outlives its usefulness quickly — the
# download starts within seconds of the agent leasing the job, so most of this is slack for
# the transfer itself.
ASSET_URL_TTL_SECONDS = 3600

# Where the agent extracts the run's files. NOT /tmp: the sibling mounts a tmpfs over /tmp
# at start, which would shadow anything placed there before start and delete it with no
# diagnostic at all. Stated here because the path is half of a contract with the agent.
JOB_DIR = "/opt/job"


def reserved_vars(extra_vars) -> list:
    """Any ``extra_vars`` key Ansible would read as connection config rather than data.

    Returned rather than raised so the enqueue endpoint can name every offending key at
    once instead of making the operator fix them one run at a time.
    """
    if not isinstance(extra_vars, dict):
        return []
    return sorted(k for k in extra_vars if _RESERVED_VAR.match(str(k)))


def _winrm_options(transport: str, port: int) -> dict:
    """Non-secret WinRM connection options for a Windows guest.

    Deliberately not ``ansible_local_service._hyperv_hostvars``: that one describes the
    *hypervisor management host* and reads its options off a connection row. This describes
    a **guest**, whose WinRM listener has nothing to do with how the agent talks to the
    hypervisor brokering it. Values are named options, not ``ansible_*`` keys — the agent
    maps them, so this module never hands over a variable name.
    """
    if transport != "winrm":
        return {}
    return {
        # 5986 is WinRM over TLS; 5985 is plain. Derived from the port rather than a
        # separate flag, because two fields that must agree eventually will not.
        "scheme": "https" if int(port) == 5986 else "http",
        "transport": "ntlm",
        # A guest's WinRM listener almost always carries a self-signed certificate, and the
        # agent is already inside the network. Stated rather than defaulted so it is visible
        # in review: this does not weaken the credential's protection, which is the seal.
        "cert_validation": "ignore",
    }


async def _playbook_and_asset(asset: str, asset_backend: str,
                              prefetched_b64: str = "") -> tuple:
    """``(playbook_yaml, asset_name, asset_bytes)`` for one run.

    A ``.yml`` asset is the playbook. Anything else is wrapped in a generated play that
    copies or runs it, and its bytes travel beside the playbook — the agent's sibling has
    **no bind mounts**, so the wrapper cannot point at a mounted asset directory the way the
    dashboard-local runner's does.

    ``prefetched_b64`` is the asset read at ENQUEUE time. Only the agent-brokered storage
    backend supplies it, and it is not an optimisation — reading that backend from here
    would deadlock. This function runs inside the agent's own bundle request, while that
    agent is blocked waiting on the response, so an ``agent_storage`` job queued for it
    could not be leased until the deadline expired. See api/config_mgmt.py.
    """
    if prefetched_b64:
        try:
            raw = base64.b64decode(prefetched_b64)
        except Exception as exc:  # noqa: BLE001
            raise BundleError(f"The stored copy of asset {asset!r} is unreadable: {exc}")
        return _split_playbook_and_asset(asset, raw)

    try:
        if asset_backend:
            raw = await storage_service.fetch_asset_in(asset_backend, asset)
        else:
            raw = base64.b64decode(await storage_service.fetch_asset_b64(asset))
    except storage_service.StorageError as exc:
        raise BundleError(f"Asset storage error: {exc}") from exc

    return _split_playbook_and_asset(asset, raw)


def _split_playbook_and_asset(asset: str, raw: bytes) -> tuple:
    """Turn the asset's bytes into ``(playbook_yaml, asset_name, asset_bytes)``.

    Split out from :func:`_playbook_and_asset` so the prefetched and the freshly-read
    paths cannot diverge on the auto-wrap semantics — the thing the ``replace`` below
    exists to keep identical between the two runners in the first place.
    """
    if ansible_local_service.asset_type(asset) == "playbook":
        return raw.decode("utf-8", "replace"), "", b""

    base = os.path.basename(asset)
    try:
        play = ansible_local_service.generate_playbook_yaml(asset)
    except ValueError as exc:
        raise BundleError(str(exc)) from exc
    # The generated play references the dashboard runner's bind-mount directory. Retarget it
    # at the directory the agent extracts into. A replace rather than a second generator so
    # there is one wrapper-play author and the auto-wrap semantics cannot drift between the
    # two runners.
    play = play.replace("/ansible/assets/", f"{JOB_DIR}/assets/")
    return play, base, raw


async def _remote_fetch_url(asset: str, asset_backend: str, *, prefetched_b64: str) -> str:
    """A signed download URL when this asset is too big to travel in the bundle, else "".

    Decided from the asset's SIZE, read off the backend's listing, and decided BEFORE
    anything is fetched. That ordering is the point: the question is "is this file too
    large to move through the dashboard", and answering it by moving the file through the
    dashboard would be the bug. A 314 MB installer read into memory here would cost the
    container more than the run does.

    Returns "" — meaning "embed it, as before" — whenever the asset is small, already
    prefetched, or of a type the download wrapper has no shape for. Raises
    :class:`BundleError` only when the asset is too big AND nothing can rescue it, because
    that is the case where the operator has something to fix.
    """
    # An agent-brokered prefetch has already happened at enqueue and is bounded by that
    # backend's own ~190 KB ceiling, so there is nothing to decide.
    if prefetched_b64:
        return ""

    backend = asset_backend or storage_service.active_backend()
    if not backend:
        return ""

    try:
        size = await storage_service.asset_size(backend, asset)
    except storage_service.StorageError:
        # Not being able to size it is not itself a failure: fall through to the embedding
        # path, which reads the asset and will report a real error if one exists. Better a
        # run that tries than one refused because a listing hiccuped.
        return ""

    if size < 0 or size <= MAX_EMBEDDED_ASSET_BYTES:
        return ""

    human = f"{size / (1024 * 1024):.1f} MB"
    if not ansible_local_service.can_remote_fetch(asset):
        raise BundleError(
            f"{asset} is {human}, over the "
            f"{MAX_EMBEDDED_ASSET_BYTES // 1024} KB an agent-executed run can carry, and "
            f"a {ansible_local_service.asset_type(asset)} cannot be installed from a "
            f"download link. Only "
            f"{', '.join(ansible_local_service.REMOTE_FETCH_TYPES)} assets can.")
    if not storage_service.can_presign(backend):
        raise BundleError(
            f"{asset} is {human}, over the "
            f"{MAX_EMBEDDED_ASSET_BYTES // 1024} KB an agent-executed run can carry, so "
            f"the target has to download it itself — and '{backend}' cannot produce a "
            f"download link, because it is a filesystem path rather than an object store. "
            f"Move this asset to a cloud backend and re-run.")

    # `asset_key` then `presigned_url` — the pair `packer_build_service` already uses to
    # hand an EPM-L package to a Packer build. `presigned_url` takes a storage KEY, not an
    # asset name, and the prefix differs per backend, so calling it with the bare name
    # would sign a URL for an object that is not there.
    try:
        key = storage_service.asset_key(backend, asset)
        return await storage_service.presigned_url(
            backend, key, expiry_seconds=ASSET_URL_TTL_SECONDS)
    except storage_service.StorageError as exc:
        raise BundleError(str(exc)) from exc


def _remote_fetch_playbook(asset: str) -> str:
    """The wrapper play for an asset the target downloads itself."""
    try:
        return ansible_local_service.generate_remote_fetch_playbook_yaml(asset)
    except ValueError as exc:
        raise BundleError(str(exc)) from exc


# Playbooks the dashboard itself queues (not an operator's upload), shipped inside the
# package so they need no storage backend. Named "builtin:<name>"; a closed set, so an
# asset string can never reach the filesystem beyond it.
_BUILTIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "builtin_playbooks")
BUILTIN_PLAYBOOKS = ("ad-join-computer", "ad-ensure-groups", "ad-dc-health",
                     "pov-windows-functional-account",
                     "pov-vendor-account-windows", "pov-vendor-account-linux",
                     "pov-ad-accounts", "pov-ad-local-admin",
                     "pov-dc-promote", "pov-domain-join", "pov-epml-activate")


def builtin_playbook(asset: str) -> str:
    """The YAML of a built-in playbook named ``builtin:<name>``, else ``""``."""
    asset = str(asset or "")
    if not asset.startswith("builtin:"):
        return ""
    name = asset.split(":", 1)[1]
    if name not in BUILTIN_PLAYBOOKS:
        raise BundleError(f"{asset!r} is not a built-in playbook.")
    with open(os.path.join(_BUILTIN_DIR, name + ".yml"), encoding="utf-8") as fh:
        return fh.read()


def _epml_target_for(db, meta: dict):
    """The EPM-L ``Target`` an installation token must be minted from, or ``None``.

    ``None`` means "the install's own site", and is right only for a run that is not a POV's.
    A token bound to a POV run comes from THAT POV's customer tenant, or the run is refused.
    Never from this install's own settings: the resolver falls back to them when it is given
    no target, and for a POV that would register the customer's host against our site and
    report success.
    """
    if meta.get("epml_package_var") and not meta.get("pov_environment_id"):
        # Package URLs are a POV tenant's. There is no "the install's own" for them.
        raise BundleError("An EPM-L package can only be bound to a POV run.")
    wants = meta.get("epml_token_var") or meta.get("epml_package_var")
    if not (wants and meta.get("pov_environment_id")):
        return None
    from . import pov_epml_agent
    try:
        return pov_epml_agent.target_for_env(db, str(meta["pov_environment_id"]))
    except pov_epml_agent.PovEpmlError as exc:
        raise BundleError(str(exc)) from None


def _epmw_enrollment(db, meta: dict):
    """``(var, msiexec arguments, installation key)`` for an EPM-W install, or ``None``.

    The arguments carry the long-lived installation key. A POV run takes them from THAT POV's
    tenant or is refused. A run that names no POV is the demo-profile preview's
    (``POST /api/epmw/install``) and takes them from this install's own ``epmw_*`` settings,
    only while the ``epmw_enabled`` preview is on: a POV can never reach those.
    """
    var = str(meta.get("epmw_enrollment_var") or "")
    if not var:
        return None
    if _RESERVED_VAR.match(var):
        raise BundleError(f"{var!r} is reserved for Ansible connection configuration.")
    if not meta.get("pov_environment_id"):
        from ..config import settings
        from . import epmw_demo, epmw_service, feature_flags
        if not feature_flags.enabled("epmw_enabled", settings.epmw_enabled):
            raise BundleError("An EPM-W install outside a POV needs the EPM for Windows "
                              "preview turned on in Settings.")
        try:
            arguments, install_key = epmw_demo.enrollment()
        except epmw_service.EpmwError as exc:
            raise BundleError(str(exc)) from None
        return var, arguments, install_key
    from . import pov_epmw_agent
    try:
        arguments, install_key = pov_epmw_agent.enrollment_for_env(
            db, str(meta["pov_environment_id"]))
    except pov_epmw_agent.PovEpmwError as exc:
        raise BundleError(str(exc)) from None
    return var, arguments, install_key


async def build(db, *, job, agent) -> tuple:
    """``(bundle, scrub)`` for one ``agent_ansible`` job.

    ``scrub`` is every value the agent must redact from output. It is **advisory**: the
    agent derives its own set from the typed fields it decodes, because a list is exactly
    the kind of thing that goes stale when a field is added. Sent anyway so a value the
    agent has no field for — a named ``secret_vars`` entry, say — is still redacted.

    Raises :class:`BundleError` for anything the operator can fix.
    """
    raw_meta = job.metadata_dict or {}
    meta = agent_ansible_meta.run_kwargs(raw_meta)
    problem = agent_ansible_meta.check(meta)
    if problem:
        raise BundleError(problem)

    offending = reserved_vars(meta.get("extra_vars"))
    if offending:
        raise BundleError(
            f"This run sets {', '.join(offending)} as extra vars. Ansible reads "
            f"ansible_* variables as connection configuration, not data, so a run may not "
            f"set them — one of them could redirect the play into the runner container "
            f"instead of the target. Remove them and re-run.")

    # Read off the RAW metadata, not `meta`: run_kwargs normalises to the closed key set
    # the agent's envelope uses, and these bytes deliberately are not in it — they stay on
    # the dashboard side of the bundle.
    builtin = builtin_playbook(meta["asset"])
    asset_url = "" if builtin else await _remote_fetch_url(
        meta["asset"], meta["asset_backend"],
        prefetched_b64=str(raw_meta.get("asset_bytes_b64") or ""))
    if builtin:
        playbook, asset_name, asset_bytes = builtin, "", b""
    elif asset_url:
        playbook, asset_name, asset_bytes = _remote_fetch_playbook(meta["asset"]), "", b""
    else:
        playbook, asset_name, asset_bytes = await _playbook_and_asset(
            meta["asset"], meta["asset_backend"],
            prefetched_b64=str(raw_meta.get("asset_bytes_b64") or ""))

    run_kind = meta["run_kind"]
    transport = meta["transport"]
    target = meta["target_host"]

    # Credential refs → values, through the SAME resolver the dashboard-local runner uses.
    #
    # `cloud=""` for an on-prem target is correct rather than lazy: there is no cloud secret
    # store in play there, so nothing should be looked for in one. A routed CLOUD VM is the
    # exception and passes its cloud, so a managed-account lookup searches the same place the
    # remote worker's would. The name hint is the VM's own name, which matters because a
    # Password Safe managed system is as often onboarded by NAME as by address.
    cloud = meta.get("cloud") if meta.get("cloud_deploy_job_id") else ""

    epml_target = _epml_target_for(db, meta)

    try:
        creds = await ansible_credentials.resolve(
            db,
            secret_vars=meta.get("secret_vars"),
            secret_become_source=meta.get("secret_become_source"),
            secret_ssh_key_source=meta.get("secret_ssh_key_source"),
            epml_token_var=meta.get("epml_token_var"),
            epml_target=epml_target,
            managed_account=meta.get("managed_account"),
            managed_become=meta.get("managed_become"),
            target=target, cloud=cloud or "",
            name_hint=meta.get("target_label") or "")
    except ansible_credentials.CredentialError as exc:
        raise BundleError(str(exc)) from exc

    scrub = [v for v in creds.scrub if v]

    # The POV tenant's installable packages, for a run that installs the agent. The URLs are
    # pre-signed bearer links, so they join the scrub set exactly as the token does.
    package_vars = {}
    if meta.get("epml_package_var"):
        from . import pov_epml_agent
        try:
            candidates = await pov_epml_agent.package_candidates(epml_target)
        except pov_epml_agent.PovEpmlError as exc:
            raise BundleError(str(exc)) from None
        package_vars[meta["epml_package_var"]] = candidates
        scrub.extend(c["link"] for c in candidates)

    # An EPM for Windows install: the MSI arguments, built from THIS POV's tenant. They carry
    # the long-lived installation key, so the key and the whole string are scrubbed, and a
    # run with no POV (or a tenant missing a field) is refused rather than defaulted.
    enrollment = _epmw_enrollment(db, meta)
    if enrollment:
        var, arguments, install_key = enrollment
        package_vars[var] = arguments
        # The install task carries the key in its arguments: censor it, not only scrub it.
        package_vars[ansible_local_service.WINPKG_NO_LOG_VAR] = True
        scrub.extend([arguments, install_key])

    # A routed cloud VM with no key named on the run: the keypair it was BUILT with, else
    # the cloud's Ansible key — the same rule, in the same function, as the remote worker
    # (ansible_local_run_service.cloud_ssh_key_for_deploy). Read off the deploy job the
    # enqueue gate pinned, never looked up again by address.
    ssh_pem = creds.ssh_pem or ""
    if cloud and not ssh_pem:
        from ..database import Job
        from .ansible_local_run_service import cloud_ssh_key_for_deploy
        deploy = db.query(Job).filter(Job.id == meta["cloud_deploy_job_id"]).first()
        if deploy is None or (deploy.metadata_dict or {}).get("destroyed"):
            raise BundleError("That cloud VM is no longer deployed.")
        try:
            ssh_pem = await cloud_ssh_key_for_deploy(cloud, deploy.metadata_dict or {}) or ""
        except Exception as exc:  # noqa: BLE001 — named for the operator, below
            raise BundleError(f"Could not read this VM's SSH key from {cloud.upper()}: "
                              f"{exc}") from exc
        if not ssh_pem:
            raise BundleError(
                f"No SSH key for this VM was found in {cloud.upper()}: neither the keypair "
                f"it was built with nor the cloud's Ansible key. Name one on the run form.")
        scrub.append(ssh_pem)

    # Operator vars, plus resolved named secret_vars — but never the connection material the
    # resolver merged into extra_vars for the inline runners. Those go in typed fields below,
    # so `ansible_*` stays absent from everything this module sends.
    extra_vars = dict(meta.get("extra_vars") or {})
    extra_vars.update({n: v for n, v in package_vars.items()
                       if not _RESERVED_VAR.match(str(n))})
    for name, value in (creds.extra_vars or {}).items():
        if not _RESERVED_VAR.match(str(name)):
            extra_vars[name] = value

    # The download URL rides with the other play data, and is scrubbed like a password
    # because that is what it is: a bearer token that reads the object until it expires.
    # Set AFTER the resolver's vars so an operator cannot shadow it, and scrubbed even
    # though the play marks its own task `no_log` — belt and braces, since the agent
    # derives its redaction set from what it is handed.
    if asset_url:
        extra_vars[ansible_local_service.ASSET_URL_VAR] = asset_url
        scrub.append(asset_url)

    # A POV run's login comes from the LAB PLATFORM, not from this database. Fetched here,
    # at the moment the agent asks, so nothing has to be stored for it — and so a POV whose
    # template password changed picks the new one up on the next run with nothing to
    # update. The job row names an environment and a VM; neither is a credential.
    login_user = meta.get("login_user") or creds.managed_plain_vars.get("ansible_user") or ""
    login_password = creds.managed_cred_vars.get("ansible_password") or ""
    pov_env_id = str(meta.get("pov_environment_id") or "")
    pov_vm_id = str(meta.get("pov_vm_id") or "")
    if pov_env_id and pov_vm_id:
        from . import pov_resource_broker
        try:
            login_user, login_password = await pov_resource_broker.platform_login(
                db, pov_env_id, pov_vm_id)
        except pov_resource_broker.ResourceBrokerError as exc:
            raise BundleError(str(exc)) from None
        scrub.append(login_password)

    bundle = {
        "run_kind": run_kind,
        "transport": transport,
        "job_dir": JOB_DIR,
        "playbook": playbook,
        "asset_name": asset_name,
        "asset_b64": base64.b64encode(asset_bytes).decode() if asset_bytes else "",
        "extra_vars": extra_vars,
        # Typed connection material. One key per meaning; the agent maps these into host
        # vars itself so no variable name ever crosses the wire.
        "login_user": login_user,
        "login_password": login_password,
        "become_password": creds.extra_vars.get("ansible_become_password") or "",
        # A plugin NAME, and typed for the same reason the passwords are: the agent
        # strips `ansible_*` out of `extra_vars` above, so this could not travel as one.
        # The agent re-checks it against its own allowlist before using it.
        "become_method": str(meta.get("become_method") or ""),
        "ssh_private_key": ssh_pem,
        # A Windows server over OpenSSH: the agent sets the PowerShell shell itself, from
        # this one typed bool, because `ansible_*` from the dashboard is refused by name.
        "windows_ssh": bool(meta.get("windows_ssh")),
        "winrm": _winrm_options(transport, meta["target_port"]),
    }

    if run_kind == "database":
        from . import cloud_database_service
        try:
            conn = await cloud_database_service.ansible_connection_vars(db, meta["target_id"])
        except cloud_database_service.CloudDatabaseError as exc:
            raise BundleError(str(exc)) from exc
        engine = conn.get("db_engine")
        from . import ansible_cloud_run_service as acr
        if engine not in acr.ANSIBLE_DB_ENGINES:
            raise BundleError(
                f"engine {engine!r} is not supported for Ansible runs "
                f"(supported: {', '.join(acr.ANSIBLE_DB_ENGINES)}).")
        # db_* keys, not ansible_* — they are play *data* for the DB modules' login args,
        # which is why they are allowed through where a connection var is not.
        bundle["db"] = conn
        if conn.get("db_login_password"):
            scrub.append(conn["db_login_password"])

    if run_kind == "k8s":
        # A cluster-admin kubeconfig, so the agent must STILL qualify and still be the
        # cluster's executor (k8s_executor_service) — the bundle is built at lease time,
        # and that is when it counts. Minted now, so a 15-minute EKS token is fresh.
        from ..database import K8sCluster
        from . import ansible_cloud_run_service, k8s_executor_service, k8s_service
        cluster = db.query(K8sCluster).filter(K8sCluster.id == meta["target_id"]).first()
        if cluster is None:
            raise BundleError("That cluster no longer exists.")
        why = k8s_executor_service.ready_refusal(db, agent, cluster)
        if why or (cluster.executor_agent_id or "") != agent.id:
            raise BundleError(why or "This cluster's Kubernetes work no longer runs on "
                                     "this agent.")
        kubeconfig = k8s_service._runner_kubeconfig(
            k8s_service.resolve_kubeconfig(db, cluster.id))
        bundle["kubeconfig"] = kubeconfig
        scrub.extend(ansible_cloud_run_service._kubeconfig_tokens(kubeconfig))

    if run_kind == "directory":
        from ..database import ManagedDirectory
        from . import directory_service
        row = (db.query(ManagedDirectory)
               .filter(ManagedDirectory.id == meta["target_id"]).first())
        if not row or row.cloud != "local":
            raise BundleError("That on-premises directory is no longer registered.")
        try:
            conn = await directory_service.directory_connection_vars(row)
        except directory_service.DirectoryError as exc:
            raise BundleError(str(exc)) from exc
        # dir_* keys, not ansible_* — play data for the LDAP modules' bind arguments, the
        # same reason db_* is allowed through.
        bundle["directory"] = conn
        if conn.get("dir_bind_password"):
            scrub.append(conn["dir_bind_password"])
        join_job_id = str(meta.get("join_deploy_job_id") or "")
        if join_job_id:
            # Joining a new server: WinRM logs on as THAT server's local administrator,
            # read from where its deploy stored it. The directory account is only the
            # join identity, passed to microsoft.ad.membership as dir_*.
            from . import job_service, windows_admin_secret
            deploy = job_service.get_job(db, join_job_id)
            # A completed job's result is merged into its metadata (job_service.set_completed).
            result = (deploy.metadata_dict or {}) if deploy else {}
            backend, ref = result.get("admin_password_backend"), result.get("admin_password_ref")
            if not (backend and ref and result.get("admin_username")):
                raise BundleError("the server to join has no stored administrator password, "
                                  "so the agent cannot log on to it.")
            try:
                local_pw = windows_admin_secret.read(backend, ref)
            except Exception as exc:  # noqa: BLE001 — the backend's own error class varies
                raise BundleError(f"could not read the server's administrator password "
                                  f"from {backend}: {exc}") from None
            bundle["login_user"] = result["admin_username"]
            bundle["login_password"] = local_pw
            scrub.append(local_pw)
        elif transport == "winrm":
            # One credential for both halves: WinRM logs on as the directory's Password
            # Safe account (a UPN, which NTLM accepts), and the microsoft.ad modules then
            # act as that same identity. An operator-chosen managed account would be a
            # second checkout of a domain credential for no gain.
            bundle["login_user"] = conn.get("dir_bind_dn") or ""
            bundle["login_password"] = conn.get("dir_bind_password") or ""

    # In-playbook BeyondTrust / Portainer lookups, the same auto-injected env the other
    # runners get. Non-`ansible_*` by construction, and carried as env rather than vars.
    from . import password_safe_runner as _psr, portainer_runner as _ptr
    env = {}
    env.update(_psr.runner_env() or {})
    env.update(_ptr.runner_env() or {})
    bundle["env"] = env
    for key in (_psr.SECRET_KEY, _ptr.SECRET_KEY):
        if env.get(key):
            scrub.append(env[key])

    for value in (bundle["login_password"], bundle["become_password"],
                  bundle["ssh_private_key"]):
        if value:
            scrub.append(value)

    payload = json.dumps(bundle)
    if len(payload.encode()) > MAX_BUNDLE_BYTES:
        raise BundleError(
            f"This run's playbook and connection material total "
            f"{len(payload.encode()) // 1024} KB, over the {MAX_BUNDLE_BYTES // 1024} KB "
            f"limit for a run an agent executes. Split the playbook, or move large files "
            f"into a role the play fetches itself.")

    # De-duplicated, and short values dropped the way `hold_secret` would anyway — a
    # two-character password redacted everywhere would turn the log into asterisks.
    scrub = sorted({str(v) for v in scrub if v and len(str(v)) >= 4})
    return bundle, scrub
