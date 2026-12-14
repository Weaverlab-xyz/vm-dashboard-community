"""Azure Container Instances runners: the one-shot ACI tasks the dashboard launches, and generic
Compose-to-ACI container groups.

The Ansible runner (mirrors ECS Fargate Ansible in aws_service.py), the Kubernetes runner, the
Ansible localhost runner used for Kubernetes-cluster and cloud-database targets, a generic
Docker Compose to ACI container group, and listing and stopping container groups. Moved out of
azure_service.py, which re-exports every name here, so `azure_service.run_aci_ansible_task`,
`run_aci_k8s_task`, `deploy_compose_aci`, `list_aci_container_instances` and the rest (what
ansible_local_run_service, k8s_runner_service and api/containers call) resolve as before.

Nothing else in azure_service.py calls anything here, so every caller is in another module and
reaches these through azure_service at call time. That is why a test that replaces
`azure_service.run_aci_ansible_task` still takes effect.

How this file reaches the rest of azure_service, and why it matters. Everything it needs from
there (the ACI client and credential helpers, AzureError, the logger, the ACI SDK model classes)
is looked up as `_az.NAME` AT CALL TIME, never bound with `from .azure_service import NAME`.
Tests patch those helpers on azure_service; a name bound at import time here would keep pointing
at the real one and the patch would silently stop reaching this code. `_az` is bound at the
bottom of the file so that either module can be imported first."""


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

    aci = _az._get_aci(cred, sub_id)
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

    container = _az.Container(
        name="ansible",
        image=image,
        resources=_az.ResourceRequirements(requests=_az.ResourceRequests(cpu=1.0, memory_in_gb=1.0)),
        command=["sh", "-c", cmd],
        environment_variables=(
            [
                _az.EnvironmentVariable(name="PLAYBOOK_B64", value=playbook_b64),
                _az.EnvironmentVariable(name="SSH_KEY_B64", secure_value=ssh_key_b64),
            ]
            + ([_az.EnvironmentVariable(name=_cas.MANIFEST_ENV, value=manifest_b64)]
               if manifest_b64 else [])
            + [_az.EnvironmentVariable(name=e["env"], secure_value=e["value"])
               for e in (secret_entries or [])]
            # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — all
            # passed as secure_value (hidden from the portal); harmless for URL/ID.
            + [_az.EnvironmentVariable(name=k, secure_value=v) for k, v in (ps_env or {}).items()]
        ),
    )

    group_params = _az.ContainerGroup(
        location=location,
        containers=[container],
        os_type=_az.OperatingSystemTypes.LINUX,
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
        _az.logger.info("ACI Ansible: creating container group %s in %s", group_name, rg)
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
            _az.logger.warning("ACI Ansible: could not retrieve logs: %s", log_err)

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
            _az.logger.warning("ACI Ansible: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        # Always delete the runner container group
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            _az.logger.info("ACI Ansible: deleted container group %s", group_name)
        except Exception as del_err:
            _az.logger.warning("ACI Ansible: could not delete group %s: %s", group_name, del_err)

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
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _run_aci_ansible_sync,
            cred, sub_id, rg, location, subnet_id, image,
            target_ip, ansible_user, playbook_b64, ssh_key_b64, job_id,
            acr_server, acr_username, acr_password,
            secret_entries, manifest_b64, ps_env, windows,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to run ACI Ansible task: {e}") from e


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

    aci = _az._get_aci(cred, sub_id)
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

    env_vars = [_az.EnvironmentVariable(name="KUBECONFIG_B64", secure_value=kubeconfig_b64)]
    if stdin_b64:
        env_vars.append(_az.EnvironmentVariable(name="STDIN_B64", secure_value=stdin_b64))

    container = _az.Container(
        name="k8s",
        image=image,
        resources=_az.ResourceRequirements(requests=_az.ResourceRequests(cpu=1.0, memory_in_gb=1.0)),
        command=["sh", "-c", full_cmd],
        environment_variables=env_vars,
    )

    group_params = _az.ContainerGroup(
        location=location,
        containers=[container],
        os_type=_az.OperatingSystemTypes.LINUX,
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
        _az.logger.info("ACI k8s: creating container group %s in %s", group_name, rg)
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
            _az.logger.warning("ACI k8s: could not retrieve logs: %s", log_err)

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
            _az.logger.warning("ACI k8s: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        # Always delete the runner container group
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            _az.logger.info("ACI k8s: deleted container group %s", group_name)
        except Exception as del_err:
            _az.logger.warning("ACI k8s: could not delete group %s: %s", group_name, del_err)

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
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _run_aci_k8s_sync,
            cred, sub_id, rg, location, subnet_id, image,
            command, kubeconfig_b64, stdin_b64, job_id,
            acr_server, acr_username, acr_password,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to run ACI k8s task: {e}") from e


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

    aci = _az._get_aci(cred, sub_id)
    group_name = f"{_ANSIBLE_RUNNER_PREFIX}-{job_id[:8]}" if job_id else f"{_ANSIBLE_RUNNER_PREFIX}-adhoc"

    cmd = build_localhost_command(
        with_conn_vars=bool(conn_vars_b64), with_kubeconfig=bool(kubeconfig_b64))

    env_vars = [_az.EnvironmentVariable(name="PLAYBOOK_B64", value=playbook_b64)]
    if conn_vars_b64:
        env_vars.append(_az.EnvironmentVariable(name="CONN_VARS_B64", secure_value=conn_vars_b64))
    if kubeconfig_b64:
        env_vars.append(_az.EnvironmentVariable(name="KUBECONFIG_B64", secure_value=kubeconfig_b64))
    # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — secure_value.
    for k, v in (ps_env or {}).items():
        env_vars.append(_az.EnvironmentVariable(name=k, secure_value=v))

    container = _az.Container(
        name="ansible",
        image=image,
        resources=_az.ResourceRequirements(requests=_az.ResourceRequests(cpu=1.0, memory_in_gb=1.0)),
        command=["sh", "-c", cmd],
        environment_variables=env_vars,
    )

    group_params = _az.ContainerGroup(
        location=location,
        containers=[container],
        os_type=_az.OperatingSystemTypes.LINUX,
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
        _az.logger.info("ACI ansible-local: creating container group %s in %s", group_name, rg)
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
            _az.logger.warning("ACI ansible-local: could not retrieve logs: %s", log_err)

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
            _az.logger.warning("ACI ansible-local: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            _az.logger.info("ACI ansible-local: deleted container group %s", group_name)
        except Exception as del_err:
            _az.logger.warning("ACI ansible-local: could not delete group %s: %s", group_name, del_err)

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
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _run_aci_ansible_local_sync,
            cred, sub_id, rg, location, subnet_id, image,
            playbook_b64, conn_vars_b64, kubeconfig_b64, job_id,
            acr_server, acr_username, acr_password, ps_env,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to run ACI ansible-local task: {e}") from e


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

    aci = _az._get_aci(cred, sub_id)

    containers = []
    group_ports = []
    restart_policy = "Always"
    for svc in services:
        cpu = svc.cpu if svc.cpu else default_cpu
        mem_gb = (svc.memory_mb / 1024.0) if svc.memory_mb else default_memory_gb
        env_vars = [_az.EnvironmentVariable(name=k, value=v) for k, v in svc.env]
        container_ports = []
        for _host, container_p, proto in svc.ports:
            container_ports.append(ContainerPort(port=container_p, protocol=proto.upper()))
            group_ports.append(Port(port=container_p, protocol=proto.upper()))
        # ACI's `command` is the full exec form (it replaces the image
        # entrypoint+cmd), so concatenate compose entrypoint + command. Supplying
        # both makes ACI behave identically to ECS/GCE for entrypoint images.
        aci_command = (svc.entrypoint or []) + (svc.command or [])
        containers.append(_az.Container(
            name=svc.name,
            image=svc.image,
            resources=_az.ResourceRequirements(
                requests=_az.ResourceRequests(cpu=cpu, memory_in_gb=round(mem_gb, 2))
            ),
            command=aci_command or None,
            environment_variables=env_vars or None,
            ports=container_ports or None,
        ))
        if svc.restart:
            restart_policy = _ACI_RESTART_MAP.get(svc.restart, restart_policy)

    group_params = _az.ContainerGroup(
        location=location,
        containers=containers,
        os_type=_az.OperatingSystemTypes.LINUX,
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

    _az.logger.info("ACI compose: creating container group %s (%d services) in %s", name, len(containers), rg)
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
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _deploy_compose_aci_sync,
            cred, sub_id, rg, location, name, services,
            subnet_id, acr_server, acr_username, acr_password,
            default_cpu, default_memory_gb,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to deploy compose to ACI: {e}") from e


def _list_aci_container_instances_sync(cred, sub_id: str, rg: str) -> list:
    """List all ACI container instances (not filtered by tag/prefix)."""
    aci = _az._get_aci(cred, sub_id)
    results = []
    try:
        groups = list(aci.container_groups.list_by_resource_group(rg))
    except Exception as e:
        _az.logger.warning("Failed to list ACI container groups in RG=%s: %s", rg, e, exc_info=True)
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
                "os_type": _az._os_type_str(group.os_type) if group.os_type else "Linux",
                "cpu": cpu,
                "memory": memory,
                "containers": containers,
                "created_at": None,
                "restart_policy": group.restart_policy if hasattr(group, "restart_policy") else "OnFailure",
            })
        except Exception as e:
            _az.logger.warning("Failed to parse ACI container group %s: %s", getattr(group, "name", "?"), e)
    return results


async def list_aci_container_instances(rg: str) -> list:
    """List all ACI container instances in resource group."""
    try:
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(_list_aci_container_instances_sync, cred, sub_id, rg)
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to list ACI container instances: {e}") from e


def _stop_aci_container_group_sync(cred, sub_id: str, rg: str, group_name: str) -> None:
    """Stop a container group by deleting it."""
    aci = _az._get_aci(cred, sub_id)
    try:
        aci.container_groups.begin_delete(rg, group_name).result()
        _az.logger.info("Stopped ACI container group %s", group_name)
    except Exception as e:
        raise _az.AzureError(f"Failed to stop ACI container {group_name}: {e}") from e


async def stop_aci_container_group(rg: str, container_group_name: str) -> None:
    """Stop (delete) an ACI container group."""
    try:
        cred, sub_id = await _az._ensure_creds()
        await _az._to_thread(_stop_aci_container_group_sync, cred, sub_id, rg, container_group_name)
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to stop ACI container group: {e}") from e


# ── Tenant robot (a one-shot browser container; see services/tenant_robot_service) ──

_TENANT_ROBOT_PREFIX = "tenant-robot"
_TENANT_ROBOT_POLLS = 90          # x 10 s: a run is a few minutes; this is the ceiling
_TENANT_ROBOT_CONTAINER = "robot"


def _run_aci_tenant_robot_sync(
    cred, sub_id: str, rg: str, location: str, image: str,
    secure_env: dict, plain_env: dict, job_id: str,
    acr_server: str = "", acr_username: str = "", acr_password: str = "",
) -> tuple:
    """Create an ACI container group that runs the tenant robot once, wait for it to exit,
    return (exit_code, log_output), and delete the group.

    The same create / poll / logs / exit-code / delete shape as `_run_aci_k8s_sync`. What
    differs: the image's own entrypoint runs (no shell command), every value of
    ``secure_env`` goes in as a ``secure_value`` (hidden from the portal and the ARM
    response), the group has a public address and no VNet (the robot talks to the public
    BeyondTrust consoles and to the dashboard's agent host), and the group is TAGGED so the
    orphan sweep can find one a crashed run left behind.
    """
    import time

    aci = _az._get_aci(cred, sub_id)
    group_name = f"{_TENANT_ROBOT_PREFIX}-{job_id[:8]}"
    container = _az.Container(
        name=_TENANT_ROBOT_CONTAINER,
        image=image,
        # Chromium needs more than the 1 GB the other one-shot runners get.
        resources=_az.ResourceRequirements(requests=_az.ResourceRequests(cpu=1.0, memory_in_gb=2.0)),
        environment_variables=(
            [_az.EnvironmentVariable(name=k, value=v) for k, v in plain_env.items()]
            + [_az.EnvironmentVariable(name=k, secure_value=v) for k, v in secure_env.items()]),
    )
    group_params = _az.ContainerGroup(
        location=location,
        containers=[container],
        os_type=_az.OperatingSystemTypes.LINUX,
        restart_policy="Never",
        tags={"managed-by": "vm-dashboard", "Purpose": "tenant-robot"},
    )
    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    output = ""
    exit_code = 1
    state = ""
    try:
        _az.logger.info("ACI tenant robot: creating container group %s in %s", group_name, rg)
        # Inside the try: a container that cannot start raises from .result(), and the finally
        # below must still delete the failed group rather than leave it in the subscription.
        aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()
        for _ in range(_TENANT_ROBOT_POLLS):
            cg = aci.container_groups.get(rg, group_name)
            state = (cg.instance_view.state if cg.instance_view else "") or ""
            if state in ("Succeeded", "Failed", "Stopped"):
                break
            time.sleep(10)
        else:
            output = f"The tenant robot did not finish within {_TENANT_ROBOT_POLLS * 10 // 60} minutes.\n"
        try:
            log_resp = aci.containers.list_logs(rg, group_name, _TENANT_ROBOT_CONTAINER)
            output += log_resp.content or ""
        except Exception as log_err:  # noqa: BLE001
            _az.logger.warning("ACI tenant robot: could not retrieve logs: %s", log_err)
        try:
            cg = aci.container_groups.get(rg, group_name)
            for c in (cg.containers or []):
                if (c.name == _TENANT_ROBOT_CONTAINER and c.instance_view
                        and c.instance_view.current_state):
                    ec = c.instance_view.current_state.exit_code
                    exit_code = ec if ec is not None else (0 if state == "Succeeded" else 1)
                    break
            else:
                exit_code = 0 if state == "Succeeded" else 1
        except Exception as ec_err:  # noqa: BLE001
            _az.logger.warning("ACI tenant robot: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1
    finally:
        # Always delete the group: this container exists for one run.
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            _az.logger.info("ACI tenant robot: deleted container group %s", group_name)
        except Exception as del_err:  # noqa: BLE001
            _az.logger.warning("ACI tenant robot: could not delete group %s: %s",
                               group_name, del_err)
    return exit_code, output


async def run_aci_tenant_robot_task(
    *, rg: str, location: str, image: str, secure_env: dict, plain_env: dict,
    job_id: str, acr_server: str = "", acr_username: str = "", acr_password: str = "",
) -> tuple:
    """Run the tenant robot once in ACI. Returns (exit_code, output_log)."""
    try:
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _run_aci_tenant_robot_sync,
            cred, sub_id, rg, location, image, secure_env, plain_env, job_id,
            acr_server, acr_username, acr_password,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to run the ACI tenant robot: {e}") from e


def _sweep_tenant_robot_groups_sync(cred, sub_id: str, rg: str, older_than_min: int) -> int:
    """Delete tenant-robot container groups older than ``older_than_min`` minutes. The run's own
    finally deletes its group; this is for a worker killed between create and delete."""
    from datetime import datetime, timedelta, timezone
    aci = _az._get_aci(cred, sub_id)
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=older_than_min)
    deleted = 0
    for cg in aci.container_groups.list_by_resource_group(rg):
        if (cg.tags or {}).get("Purpose") != "tenant-robot":
            continue
        started = None
        try:
            started = cg.containers[0].instance_view.current_state.start_time
        except Exception:  # noqa: BLE001  # silent-ok: never started, treated as old enough below
            pass
        if started is not None and started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        if started is not None and started > cutoff:
            continue
        try:
            aci.container_groups.begin_delete(rg, cg.name).result()
            deleted += 1
        except Exception as exc:  # noqa: BLE001
            _az.logger.warning("tenant robot sweep: could not delete %s: %s", cg.name, exc)
    return deleted


async def sweep_tenant_robot_groups(rg: str, older_than_min: int = 30) -> int:
    """The orphan sweep's cloud half. Returns how many groups were deleted."""
    try:
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(_sweep_tenant_robot_groups_sync, cred, sub_id, rg,
                                    older_than_min)
    except Exception as e:  # noqa: BLE001
        _az.logger.warning("tenant robot sweep skipped: %s", e)
        return 0


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import azure_service as _az  # noqa: E402
