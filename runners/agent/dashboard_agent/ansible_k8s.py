"""Config Management and Kubernetes work: the closed set of Ansible and kubectl/helm runs, with
the argv, inventory and scope each one is built from.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`_run_ansible_sibling`, `_secret_for`, `PolicyRefusal`, `_JOB_DIR`, ...)
it reads THROUGH the package (`_az.NAME`) at call time, so a test that patches one on the
package still reaches this code.

The sibling container itself (`_run_ansible_sibling`, its HostConfig and CPU sizing) stays in
the core: tests patch `_run_ansible_sibling` and set `_host_ncpu_cached` there."""
import base64
import ipaddress
import json
import re
import yaml
from urllib.parse import urlparse


# ── Config Management ─────────────────────────────────────────────────────────

# A variable an operator may not set, because Ansible reads it as connection configuration
# rather than data. THIS is the check that matters — the dashboard applies the same filter,
# but a compromised dashboard is precisely the thing that would stop applying it.
#
# What it prevents, concretely: `ansible_connection: local` turns "configure that VM over
# SSH" into "run this playbook inside the runner container", on this network, with the
# runner image's kubectl and helm on PATH. `ansible_python_interpreter` and
# `ansible_ssh_executable` are the same hole in different clothes. And `-e` outranks every
# inventory variable in Ansible's precedence order, so a filter on the inventory alone would
# be worth nothing.
_RESERVED_VAR_PREFIX = "ansible_"

# The escalation methods this agent will set. Mirrors
# ``web_dashboard.services.ansible_become.BECOME_METHODS`` and is pinned to it by
# tests/test_ansible_become.py.
#
# Re-checked HERE and not merely dashboard-side, for the reason `_check_extra_vars` gives:
# the dashboard applying a filter is not the same as this agent enforcing one. What keeps
# the surface safe is that a become METHOD is a plugin name Ansible looks up in its own
# table — it can never be a command. `become_exe` and `become_flags` CAN be, which is why
# the bundle has no field for either and this list may never grow one.
_BECOME_METHODS = frozenset({
    "sudo", "pbrun", "pmrun", "doas", "dzdo", "pfexec",
    "su", "ksu", "sesu", "machinectl", "runas",
})

# Ansible's own exit codes. Reported as text because "the run failed (exit 4)" sends an
# operator to a search engine, and every one of these has a specific meaning worth stating.
_ANSIBLE_EXIT = {
    0: "",
    1: "ansible-playbook itself failed — usually a malformed playbook or a bad argument",
    2: "one or more hosts failed a task",
    3: "one or more hosts were unreachable (older ansible reports this as 4)",
    4: "the target was unreachable — check the address, the port and the credential",
    99: "the run was aborted by a callback or a signal",
    250: "an unexpected internal ansible error",
}


def _check_extra_vars(extra_vars: dict) -> None:
    """Raise :class:`PolicyRefusal` if the dashboard tried to send a connection variable."""
    bad = sorted(k for k in (extra_vars or {})
                 if str(k).lower().startswith(_RESERVED_VAR_PREFIX))
    if bad:
        raise _az.PolicyRefusal(
            f"the dashboard sent {', '.join(bad)} as extra vars, and this agent refuses "
            f"them: Ansible reads ansible_* variables as CONNECTION configuration, so one "
            f"of them could redirect this playbook into the runner container instead of the "
            f"target host. Remove them from the run and try again.")


def _vm_inventory(*, ip: str, port: int, transport: str, login_user: str,
                  winrm: dict, windows_ssh: bool = False) -> str:
    """A one-host Ansible inventory, authored HERE rather than received.

    Every value comes from the signed job envelope or from the typed credential fields —
    never from a structure the dashboard composed. That is the difference between this and
    accepting an inventory: there is no key here that the dashboard chose the *name* of.

    ``ansible_host`` is the **resolved IP**, not the name the job used. ``check_ansible``
    validated the resolved address to defeat DNS rebinding, but the connection happens later,
    in another process, in another namespace — so pinning the address here is what makes that
    check mean anything. It goes in the inventory rather than in ``HostConfig.ExtraHosts``,
    which would be a job-derived HostConfig field. A database run is the one exception
    (2.14): its play must connect by name for TLS, so the name is pinned with a single
    ExtraHosts entry the agent builds itself (:func:`_run_ansible_sibling`, ``pin``).
    """
    hostvars = {"ansible_host": ip, "ansible_port": int(port)}
    if transport == "winrm":
        hostvars.update({
            "ansible_connection": "winrm",
            "ansible_winrm_scheme": str(winrm.get("scheme") or "http"),
            "ansible_winrm_transport": str(winrm.get("transport") or "ntlm"),
            "ansible_winrm_server_cert_validation":
                str(winrm.get("cert_validation") or "ignore"),
        })
    else:
        hostvars["ansible_connection"] = "ssh"
        # A Windows server over OpenSSH — how a dashboard-deployed cloud Windows server is
        # configured. A CONSTANT, chosen by one typed bool: the shell name never comes from
        # the dashboard, and services/ansible_vm_cmd.WINDOWS_SSH_VARS is the same pair.
        if windows_ssh:
            hostvars["ansible_shell_type"] = "powershell"
    if login_user:
        hostvars["ansible_user"] = login_user
    # JSON, which is valid YAML, so ansible's yaml inventory plugin reads it. Written by
    # json.dumps rather than assembled as text so no value can inject structure.
    return json.dumps({"all": {"hosts": {"target": hostvars}}})


def _ansible_argv(*, run_kind: str, transport: str, has_key: bool,
                  has_vars: bool) -> list:
    """The ``ansible-playbook`` argv, mirroring ``services/ansible_vm_cmd.build_vm_argv``.

    Byte-identical to the dashboard's builder for the VM shape, and pinned by a test, for the
    reason that module's docstring gives: the ORDER of the two ``--extra-vars`` is what makes
    a resolved secret win a name conflict, and two copies would eventually disagree about it.

    The database shape is the ``hosts: localhost`` play instead, matching
    ``services/ansible_localhost_cmd.build_localhost_command``.
    """
    # A directory run over LDAP is the same localhost play as a database run; over WinRM
    # it is the VM shape against the domain controller, below.
    if run_kind in ("database", "k8s") or (run_kind == "directory" and transport == "local"):
        argv = ["ansible-playbook", "-i", "localhost,", "-c", "local",
                f"{_az._JOB_DIR}/playbook.yml"]
        if has_vars:
            argv += ["--extra-vars", f"@{_az._JOB_DIR}/secret_vars.json"]
        return argv
    argv = [
        "ansible-playbook",
        "-i", f"{_az._JOB_DIR}/inventory.json",
        f"{_az._JOB_DIR}/playbook.yml",
        "--ssh-common-args",
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
    ]
    if has_key:
        argv += ["--private-key", f"{_az._JOB_DIR}/id_rsa"]
    if has_vars:
        argv += ["--extra-vars", f"@{_az._JOB_DIR}/secret_vars.json"]
    return argv


# A DNS name as a database endpoint carries it: labels of letters, digits and hyphens, at
# most 253 characters. Nothing that could add a second ExtraHosts entry or a Docker option.
_PIN_NAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def _norm_host(name: str) -> str:
    return str(name or "").strip().rstrip(".").lower()


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _pin_entry(name: str, ip: str) -> str:
    """``name:ip`` for ``HostConfig.ExtraHosts``, or raise. Both halves checked: the name
    is a plain hostname, the address a literal IP."""
    name = _norm_host(name)
    if not _PIN_NAME_RE.match(name) or _is_ip(name):
        raise _az.PolicyRefusal(f"{name!r} is not a hostname this agent can pin.")
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        raise _az.PolicyRefusal(f"{ip!r} is not an address this agent can pin {name} to.")
    return f"{name}:{addr}"


def _check_every_address(policy: "_az.Policy", host: str, addresses: list, port: int,
                         check) -> None:
    """Check EVERY address ``host`` resolves to, not just the one this run uses: a name
    whose other answers point somewhere the policy denies is not a target to trust, and a
    client that re-resolves it (or retries the next answer) could land there."""
    for addr in addresses:
        try:
            check(addr, port)
        except _az.PolicyRefusal as exc:
            raise _az.PolicyRefusal(f"{host} also resolves to {addr}, which this agent's "
                                f"policy refuses: {exc}")


def _k8s_scope(kubeconfig: str, host: str, port: int, ip: str) -> tuple:
    """``(kubeconfig, pin)`` for a Kubernetes run: the kubeconfig cut down to its CURRENT
    context alone, and the ``(name, ip)`` to pin (None when the endpoint is an address).

    kubectl, helm and kubernetes.core connect to the current context's ``server``, not to
    the envelope, so that server must be the endpoint this job was signed for or the run
    is refused (2.15). Everything else in the file is dropped (2.16): a registered
    cluster's kubeconfig is stored exactly as pasted, often with other clusters in it,
    and keeping them would let a play's ``context:`` reach a server nobody checked.

    Pinned for the same reason a database run is: kubectl verifies the API server's
    certificate by NAME, so the checked address cannot replace the name in the
    kubeconfig, and without the entry the name would be resolved again after the check."""
    try:
        doc = yaml.safe_load(kubeconfig) or {}
    except yaml.YAMLError:
        raise _az.PolicyRefusal("the dashboard's kubeconfig is not YAML.")
    if not isinstance(doc, dict):
        raise _az.PolicyRefusal("the dashboard's kubeconfig is not a mapping.")

    def _named(key):
        return {str(e.get("name")): e for e in doc.get(key) or []
                if isinstance(e, dict) and e.get("name") is not None}
    contexts, clusters, users = _named("contexts"), _named("clusters"), _named("users")
    current = str(doc.get("current-context") or "")
    if not current and len(contexts) == 1:
        current = next(iter(contexts))
    context = contexts.get(current)
    if context is None:
        raise _az.PolicyRefusal(
            "the dashboard's kubeconfig names no current context this agent can use; "
            "nothing was run.")
    ctx = context.get("context")
    ctx = ctx if isinstance(ctx, dict) else {}
    cluster = clusters.get(str(ctx.get("cluster") or ""))
    user = users.get(str(ctx.get("user") or ""))
    body = cluster.get("cluster") if cluster is not None else None
    if cluster is None or user is None or not isinstance(body, dict):
        raise _az.PolicyRefusal(
            f"the dashboard's kubeconfig context {current!r} names a cluster or user it "
            f"does not define; nothing was run.")
    # A proxy would carry the cluster-admin credential to an address this agent never
    # resolved or checked, and the pin would not apply to it (2.17).
    if body.get("proxy-url"):
        raise _az.PolicyRefusal(
            "the dashboard's kubeconfig sends this cluster's traffic through a proxy "
            "(proxy-url), which this agent cannot check; nothing was run.")
    want = (_norm_host(host), int(port))
    server = body.get("server")
    parsed = urlparse(str(server or ""))
    try:
        got = (_norm_host(parsed.hostname or ""), parsed.port or 443)
    except ValueError:
        got = None                                   # a port that is not a port
    if parsed.scheme != "https" or got != want:
        raise _az.PolicyRefusal(
            f"the dashboard's kubeconfig points at {server!r}, not the API server this "
            f"job was signed for ({want[0]}:{want[1]}); nothing was run.")
    scoped = yaml.safe_dump({
        "apiVersion": doc.get("apiVersion") or "v1", "kind": "Config",
        "clusters": [cluster], "users": [user], "contexts": [context],
        "current-context": current}, sort_keys=False)
    return scoped, (None if _is_ip(want[0]) else (want[0], ip))


def run_ansible(payload: dict, policy: "_az.Policy", emit, cancelled, job_id: str,
                dashboard) -> dict:
    """Run one Config-Management job on this host, in a one-shot container.

    The order of the first four steps is the security model, so it is worth reading as one
    thing rather than four:

    1. Read the FOUR scalars the envelope carries. There is nothing else in it — no playbook,
       no filename, no variable name, no credential.
    2. Resolve the address and check it against ``ansible.targets`` in the customer's
       policy.yaml. This happens before anything is fetched, so a refused target costs the
       dashboard nothing and tells it nothing.
    3. Ask policy which image a run of this kind uses. The dashboard never names an image.
    4. Only now fetch the sealed bundle, whose AAD binds it to the endpoint checked in (2).

    Nothing is written to this host's filesystem: the files go straight into the container
    through the archive API and die with it.
    """
    run_kind = str(payload.get("run_kind") or "")
    transport = str(payload.get("transport") or "")
    host = str(payload.get("target_host") or "")
    try:
        port = int(payload.get("target_port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not port:
        raise _az.PolicyRefusal("this job names no target address, so there is nothing to run "
                            "against.")

    # (3) before (2)'s fetch, and before the network: an agent whose policy has no image for
    # this kind should say so rather than resolving a customer's DNS first.
    image = policy.k8s_image() if run_kind == "k8s" else policy.ansible_image(run_kind)

    # (2) The resolved address is what gets checked AND what gets used, so the name cannot
    # resolve to one thing here and another at connect time.
    addresses = _az._resolve_all(host)
    if not addresses:
        raise _az.PolicyRefusal(f"{host!r} does not resolve to any address from this agent.")
    ip = addresses[0]
    # A cluster's API server is checked against `k8s.targets`, not `ansible.targets`.
    _check_every_address(policy, host, addresses, port,
                         policy.check_k8s if run_kind == "k8s" else policy.check_ansible)
    emit(f"target {host} resolved to {ip}:{port} and is allowed by policy.yaml")

    if _az.MODE == "audit":
        # Audit mode promises the agent "logs every job it would run, in full, and executes
        # nothing". A playbook is the one job type where breaking that promise would be
        # unrecoverable, so the return is here — before the bundle is even fetched, so no
        # credential is released either.
        emit(f"AUDIT MODE — would run {run_kind} Config Management against {ip}:{port} "
             f"using {image}; nothing was fetched and nothing was executed")
        return {"exit_code": 0, "audit": True}

    # (4) The bundle, sealed and bound to this endpoint. Credentials are registered for
    # redaction inside this call, before anything below can emit.
    bundle, _scrub = dashboard.ansible_bundle(
        job_id, run_kind=run_kind, transport=transport, host=host, port=port)

    extra_vars = bundle.get("extra_vars") or {}
    _check_extra_vars(extra_vars)

    playbook = str(bundle.get("playbook") or "")
    if not playbook.strip():
        # Named here rather than left to ansible, which answers an empty playbook with
        # "Unable to parse … did not contain a list of plays" — a message that reads as a
        # broken playbook rather than as one that never arrived.
        raise _az.PolicyRefusal(
            "the dashboard sent an empty playbook, so there is nothing to run. The asset it "
            "named is empty or could not be read out of storage.")

    files = {f"{_az._JOB_DIR.strip('/')}/playbook.yml": playbook.encode("utf-8")}

    if bundle.get("asset_name") and bundle.get("asset_b64"):
        files[f"{_az._JOB_DIR.strip('/')}/assets/{bundle['asset_name']}"] = \
            base64.b64decode(bundle["asset_b64"])

    if run_kind == "directory" and transport not in ("local", "winrm"):
        # The dashboard refuses this at enqueue; refused again here because the envelope
        # is the dashboard's word, and an ssh "directory" run would be a VM run in disguise.
        raise _az.PolicyRefusal(f"a directory run uses transport local or winrm, not "
                            f"{transport!r}.")

    run_env = dict(bundle.get("env") or {})
    pin = None
    if run_kind == "k8s":
        kubeconfig = str(bundle.get("kubeconfig") or "")
        if not kubeconfig.strip():
            raise _az.PolicyRefusal("the dashboard sent no kubeconfig for this cluster run.")
        scoped, pin = _k8s_scope(kubeconfig, host, port, ip)
        if pin:
            emit(f"pinned {pin[0]} to {ip} for this run")
        files[f"{_az._JOB_DIR.strip('/')}/kubeconfig"] = scoped.encode("utf-8")
        # Set by the AGENT, after the env the dashboard sent: kubernetes.core reads
        # K8S_AUTH_KUBECONFIG, kubectl and helm read KUBECONFIG.
        run_env.update(_k8s_env())

    has_key = False
    if run_kind == "vm" or (run_kind == "directory" and transport == "winrm"):
        files[f"{_az._JOB_DIR.strip('/')}/inventory.json"] = _vm_inventory(
            ip=ip, port=port, transport=transport,
            login_user=str(bundle.get("login_user") or ""),
            winrm=bundle.get("winrm") or {},
            windows_ssh=(run_kind == "vm" and transport == "ssh"
                         and bundle.get("windows_ssh") is True)).encode("utf-8")
        if bundle.get("ssh_private_key"):
            files[f"{_az._JOB_DIR.strip('/')}/id_rsa"] = \
                str(bundle["ssh_private_key"]).encode("utf-8")
            has_key = True

    # Everything the play should see as DATA, in one file rather than on the command line so
    # no value lands in `ps` on this host. The connection material the inventory does not
    # carry — a WinRM/SSH password, a become password — goes here as the ansible_* names
    # ANSIBLE expects; that is this agent naming them, not the dashboard, which is the whole
    # reason `_check_extra_vars` runs against the dashboard's dict and not against this one.
    play_vars = dict(extra_vars)
    db_vars = bundle.get("db") or {}
    if run_kind == "database":
        # The play connects to `db_login_host`, so it must be the target checked above: a
        # bundle naming another host would send the credential somewhere the policy never
        # saw. Then that name is pinned to the checked address for this run (2.14).
        login_host = _norm_host(db_vars.get("db_login_host") or host)
        if login_host != _norm_host(host):
            raise _az.PolicyRefusal(
                f"the dashboard's connection details name {login_host!r}, not the target "
                f"this job was signed for ({_norm_host(host)!r}); nothing was run.")
        if not _is_ip(login_host):
            pin = (login_host, ip)
            emit(f"pinned {login_host} to {ip} for this run")
    play_vars.update(db_vars)
    if run_kind == "database" and pin:
        # The exact spelling pinned (lower-case, no trailing dot), so the lookup hits it.
        # A database run's only: a Kubernetes play's pin is the API server's name, and it
        # must not appear in the play's variables.
        play_vars["db_login_host"] = pin[0]
    # dir_* bind vars for the LDAP / microsoft.ad modules. Only keys with that prefix: the
    # dict is the dashboard's, and this is the agent choosing which names it accepts.
    play_vars.update({k: v for k, v in (bundle.get("directory") or {}).items()
                      if str(k).startswith("dir_")})
    if bundle.get("login_password"):
        play_vars["ansible_password"] = bundle["login_password"]     # WinRM
        play_vars["ansible_ssh_pass"] = bundle["login_password"]     # SSH
    if bundle.get("become_password"):
        play_vars["ansible_become_password"] = bundle["become_password"]
    # Escalation method. Refused rather than ignored when it is not one this agent knows:
    # dropping it would run the play under sudo on a host the operator chose pbrun for,
    # and sudo's own failure there is a password prompt spliced into the module's stdout,
    # which Ansible reports as "No start of json char found" and names nothing.
    become_method = str(bundle.get("become_method") or "").strip().lower()
    if become_method:
        if become_method not in _BECOME_METHODS:
            raise _az.PolicyRefusal(
                f"the dashboard asked for become method {become_method!r}, which this "
                f"agent does not allow. Permitted: {', '.join(sorted(_BECOME_METHODS))}.")
        play_vars["ansible_become_method"] = become_method
    if play_vars:
        files[f"{_az._JOB_DIR.strip('/')}/secret_vars.json"] = \
            json.dumps(play_vars).encode("utf-8")

    argv = _ansible_argv(run_kind=run_kind, transport=transport, has_key=has_key,
                         has_vars=bool(play_vars))
    # `exec` so ansible-playbook becomes PID 1 and SIGTERM reaches it. Without it `sh` is
    # PID 1 and does not forward signals while waiting, so Cancel would do nothing until the
    # SIGKILL ten seconds later.
    command = "exec " + " ".join(_shell_quote(a) for a in argv)

    emit(f"running {run_kind} Config Management against {ip}:{port}")
    code = _az._run_ansible_sibling(
        policy, image=image, files=files, env=run_env,
        command=command, emit=emit, cancelled=cancelled,
        **({"kind": "k8s"} if run_kind == "k8s" else {}),
        **({"pin": pin} if pin else {}))

    meaning = _ANSIBLE_EXIT.get(code, "")
    if code == 0:
        emit("ansible-playbook completed successfully")
    elif code < 0:
        # Cancelled. `execute` reads `reporter.cancelled` and reports it; returning quietly
        # is what lets it, and a cancel must not be dressed up as a playbook failure.
        return {"exit_code": code, "cancelled": True}
    else:
        # Raised, not returned: the job must land as FAILED. Returning a non-zero exit code
        # in a result dict would complete the job green, which is the single worst outcome
        # for a config-management run — an operator reads "completed" and believes the host
        # was configured.
        raise _az.RunFailure(
            f"ansible-playbook exited {code}" + (f" — {meaning}" if meaning else "")
            + ". The failing task is in this job's output.")
    return {"exit_code": code}


def _k8s_env() -> dict:
    """Where kubectl, helm and kubernetes.core find the kubeconfig and keep their caches:
    the job volume and /tmp, since the root filesystem is read-only."""
    return {"KUBECONFIG": f"{_az._JOB_DIR}/kubeconfig",
            "K8S_AUTH_KUBECONFIG": f"{_az._JOB_DIR}/kubeconfig",
            "HOME": "/tmp", "HELM_CACHE_HOME": "/tmp/helm/cache",
            "HELM_CONFIG_HOME": "/tmp/helm/config", "HELM_DATA_HOME": "/tmp/helm/data"}

# ── Kubernetes work (2.12) ─────────────────────────────────────────────────────
#
# A closed set of steps. A step names a KIND and typed fields; this agent builds the argv.
# No field reaches a shell unquoted, no field names a binary, and a manifest or a Helm
# values file is a file in the job volume, never a command-line argument. That is what
# "the handler set stays closed" means (docs/design/remote-worker-and-agent.md, phase 3):
# the dashboard can ask for the operations it already performs, and for nothing else.

K8S_STEP_KINDS = ("apply", "delete", "helm_upgrade", "helm_uninstall")
K8S_MAX_STEPS = 16
K8S_MAX_DOC_BYTES = 256 * 1024
K8S_BEST_EFFORT_MARKER = "K8S_STEP_BEST_EFFORT_FAILED"
_K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$")
_K8S_NAMESPACE_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_K8S_CHART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_K8S_REPO_RE = re.compile(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$")
_K8S_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$")
_K8S_SET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\[\]\\-]{0,127}=[^\r\n]{0,1024}$")
_K8S_TIMEOUT_RE = re.compile(r"^[0-9]{1,4}[sm]$")


def _k8s_step_argv(index: int, step: dict, files: dict) -> list:
    """One step's argv, validated field by field. Writes its manifest or values file into
    ``files``. Raises PolicyRefusal naming the step and the field."""
    if not isinstance(step, dict):
        raise _az.PolicyRefusal(f"step {index} is not a mapping.")
    kind = step.get("kind")
    where = f"step {index} ({kind})"

    def _doc(key: str, name: str) -> str:
        text = step.get(key)
        if not isinstance(text, str) or not text.strip():
            raise _az.PolicyRefusal(f"{where} carries no {key}.")
        if len(text.encode("utf-8")) > K8S_MAX_DOC_BYTES:
            raise _az.PolicyRefusal(f"{where}: {key} is over {K8S_MAX_DOC_BYTES} bytes.")
        path = f"{_az._JOB_DIR}/{name}"
        files[path.lstrip("/")] = text.encode("utf-8")
        return path

    def _field(key: str, pattern, required: bool = True) -> str:
        value = step.get(key)
        if value in (None, "") and not required:
            return ""
        if not isinstance(value, str) or not pattern.match(value):
            raise _az.PolicyRefusal(f"{where}: {key} {value!r} is not allowed.")
        return value

    if kind == "apply":
        return ["kubectl", "apply", "-f", _doc("manifest", f"step{index}.yaml")]
    if kind == "delete":
        return ["kubectl", "delete", "--ignore-not-found", "-f",
                _doc("manifest", f"step{index}.yaml")]
    if kind == "helm_uninstall":
        return ["helm", "uninstall", _field("release", _K8S_NAME_RE),
                "--namespace", _field("namespace", _K8S_NAMESPACE_RE)]
    if kind == "helm_upgrade":
        argv = ["helm", "upgrade", "--install", _field("release", _K8S_NAME_RE),
                _field("chart", _K8S_CHART_RE),
                "--namespace", _field("namespace", _K8S_NAMESPACE_RE)]
        repo = _field("repo", _K8S_REPO_RE, required=False)
        if repo:
            argv += ["--repo", repo]
        version = _field("version", _K8S_VERSION_RE, required=False)
        if version:
            argv += ["--version", version]
        if step.get("create_namespace") is True:
            argv.append("--create-namespace")
        if step.get("wait") is True:
            argv.append("--wait")
        timeout = _field("timeout", _K8S_TIMEOUT_RE, required=False)
        if timeout:
            argv += ["--timeout", timeout]
        sets = step.get("set") or []
        if not isinstance(sets, list) or len(sets) > 64:
            raise _az.PolicyRefusal(f"{where}: set must be a list of at most 64 key=value.")
        for item in sets:
            if not isinstance(item, str) or not _K8S_SET_RE.match(item):
                raise _az.PolicyRefusal(f"{where}: set entry {item!r} is not allowed.")
            argv += ["--set", item]
        if step.get("values"):
            argv += ["--values", _doc("values", f"step{index}.values.yaml")]
        return argv
    raise _az.PolicyRefusal(f"step {index}: {kind!r} is not a Kubernetes step this agent runs "
                        f"(known: {', '.join(K8S_STEP_KINDS)}).")


def k8s_command(steps: list, files: dict) -> str:
    """The one shell line that runs every step in order. A required step that fails stops
    the run (``&&``); a ``best_effort`` one prints the marker and carries on — the shape the
    dashboard's Entitle install already reads."""
    if not isinstance(steps, list) or not steps:
        raise _az.PolicyRefusal("the dashboard sent no Kubernetes steps.")
    if len(steps) > K8S_MAX_STEPS:
        raise _az.PolicyRefusal(f"at most {K8S_MAX_STEPS} Kubernetes steps run in one job.")
    parts = []
    for index, step in enumerate(steps, 1):
        cmd = " ".join(_shell_quote(a) for a in _k8s_step_argv(index, step, files))
        if step.get("best_effort") is True:
            cmd = f"{{ {cmd} || echo {K8S_BEST_EFFORT_MARKER} step={index}; }}"
        parts.append(f"echo {_shell_quote('--- step %d: %s' % (index, step['kind']))} && {cmd}")
    return " && ".join(parts)


def run_k8s(payload: dict, policy: "_az.Policy", emit, cancelled, job_id: str,
            dashboard) -> dict:
    """Run one ``agent_k8s`` job: a list of kubectl/helm steps against one cluster, in a
    one-shot container, with a cluster-admin kubeconfig that exists only inside it.

    The order is :func:`run_ansible`'s, for the same reasons: the envelope's scalars, the
    image from policy, the endpoint resolved and checked against ``k8s.targets``, audit mode
    returning before anything is fetched, and only then the sealed bundle, bound to that
    endpoint. The bundle's step kinds must be exactly the ones the signed envelope listed.
    """
    host = str(payload.get("cluster_host") or "")
    try:
        port = int(payload.get("cluster_port") or 0)
    except (TypeError, ValueError):
        port = 0
    kinds = payload.get("step_kinds")
    if not host or not port:
        raise _az.PolicyRefusal("this job names no cluster endpoint.")
    if (not isinstance(kinds, list) or not kinds or len(kinds) > K8S_MAX_STEPS
            or any(k not in K8S_STEP_KINDS for k in kinds)):
        raise _az.PolicyRefusal("this job's step list is not one this agent runs.")
    image = policy.k8s_image()
    addresses = _az._resolve_all(host)
    if not addresses:
        raise _az.PolicyRefusal(f"{host!r} does not resolve to any address from this agent.")
    ip = addresses[0]
    _check_every_address(policy, host, addresses, port, policy.check_k8s)
    emit(f"cluster {host} resolved to {ip}:{port} and is allowed by policy.yaml")
    if _az.MODE == "audit":
        emit(f"AUDIT MODE — would run {len(kinds)} Kubernetes step(s) ({', '.join(kinds)}) "
             f"against {ip}:{port} using {image}; nothing was fetched or executed")
        return {"exit_code": 0, "audit": True}

    bundle = dashboard.k8s_bundle(job_id, host=host, port=port)
    steps = bundle.get("steps")
    if [s.get("kind") if isinstance(s, dict) else None for s in steps or []] != kinds:
        raise _az.PolicyRefusal("the sealed steps are not the ones the signed job listed.")
    kubeconfig = str(bundle.get("kubeconfig") or "")
    if not kubeconfig.strip():
        raise _az.PolicyRefusal("the dashboard sent no kubeconfig for this cluster.")
    scoped, pin = _k8s_scope(kubeconfig, host, port, ip)
    if pin:
        emit(f"pinned {pin[0]} to {ip} for this run")
    files = {f"{_az._JOB_DIR.strip('/')}/kubeconfig": scoped.encode("utf-8")}
    command = k8s_command(steps, files)

    emit(f"running {len(steps)} Kubernetes step(s) against {ip}:{port}")
    code = _az._run_ansible_sibling(policy, image=image, files=files, env=_k8s_env(),
                                command=command, emit=emit, cancelled=cancelled, kind="k8s",
                                **({"pin": pin} if pin else {}))
    if code < 0:
        return {"exit_code": code, "cancelled": True}
    if code != 0:
        raise _az.RunFailure(f"a Kubernetes step exited {code}. The failing step is in this "
                         f"job's output.")
    emit("Kubernetes steps completed")
    return {"exit_code": 0, "steps": len(steps)}


def _shell_quote(value: str) -> str:
    """``shlex.quote`` without importing shlex — POSIX single-quote escaping.

    Written out because the argv it quotes is built from a credential-bearing bundle, and
    the rule is three lines: wrap in single quotes, and end/reopen the quoting around any
    single quote in the value.
    """
    if value and all(c.isalnum() or c in "@%+=:,./-_" for c in value):
        return value
    return "'" + value.replace("'", "'\"'\"'") + "'"


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
