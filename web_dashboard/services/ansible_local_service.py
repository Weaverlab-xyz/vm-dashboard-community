"""
Local Docker Ansible runner — on-premises hypervisor inventory + execution.

build_inventory()
    Returns an Ansible JSON inventory populated from every on-premises
    hypervisor integration that is both enabled and has a host configured.
    Only those hypervisors appear, keeping the target list clean.

get_configured_targets()
    Returns a list of {key, label, host} dicts for the UI target picker.

asset_type(name)
    Returns the asset type based on file extension: playbook | script | rpm | deb.

generate_playbook_yaml(asset_name)
    Generates an Ansible playbook YAML that runs/installs a non-playbook asset.
    The asset is expected at /ansible/assets/{asset_name} inside the container.

fetch_ssh_key(cloud)
    Retrieves the SSH private key PEM for a cloud provider from the appropriate
    secret store (AWS Secrets Manager for "aws", GCP Secret Manager for "gcp").

run_playbook(asset_b64, target, extra_vars, asset_name, ssh_key_pem)
    Runs an Ansible playbook or provisioning asset in a sibling Docker container
    (launched via the mounted Docker socket). Returns (combined_output, returncode).
    Credentials and keys are embedded in a temp directory that is deleted after run.
    Hyper-V targets use ansible_connection=winrm; all others SSH.
"""
import asyncio
import base64
import json
import logging
import os
import subprocess
import tempfile

logger = logging.getLogger(__name__)

_EXT_TYPE: dict[str, str] = {
    ".yml": "playbook", ".yaml": "playbook",
    ".sh": "script", ".ps1": "powershell",
    ".rpm": "rpm", ".deb": "deb",
    # Windows installers. Anything NOT in this map falls through to "playbook" and is
    # handed to ansible as YAML, which fails with "did not contain a list of plays" — a
    # message that reads as a broken playbook rather than as a file that never was one.
    # A `.exe` that lands here rather than in that hole is the whole point of these two.
    ".exe": "winpkg", ".msi": "winpkg",
}

# Arguments the generated Windows-installer play passes through. The play itself names no
# argument: it renders whatever the caller put in `installer_arguments`, which is play
# DATA rather than connection configuration and so is allowed where an `ansible_*` var is
# not. Kept as a named var so the wrapper is the same shape for every installer.
WINPKG_ARGS_VAR = "installer_arguments"
# When a run binds this to true the install task is `no_log`. Conditional rather than fixed
# because the arguments are usually harmless, and hiding every installer's output would hide
# the errors operators need; a run whose arguments carry a long-lived credential (the EPM for
# Windows installation key) sets it, and the generated play then censors that one task.
WINPKG_NO_LOG_VAR = "installer_no_log"

# Where the installer was told to write its own log, so the play can read it back when the
# install fails. An MSI-backed installer reports failure as a BARE EXIT CODE -- a live
# Resource Broker install returned `rc: 1603` with `"stdout": ""` and `"stderr": ""`, which
# is every byte of diagnosis the run produced. 1603 is "fatal error during installation"
# and nothing more; the log is the only artefact that says which one. Leaving it on the
# target is not enough either, because reaching a POV guest to read it means RDP through a
# Gateway that may be what you were installing.
#
# Empty by default, and the play skips the read when it is: an asset that names no log is
# an ordinary case, not a broken one.
WINPKG_LOG_VAR = "installer_log_path"

# Enough to carry an MSI's error rows and the actions around them, without pasting a
# 6 MB verbose log into Live Output.
WINPKG_LOG_TAIL_LINES = 120


def _cfg(key: str) -> str:
    from . import config_service
    return config_service.get(key) or ""


def _cfg_bool(key: str, default: bool = False) -> bool:
    from . import config_service
    return config_service.get_bool(key, default)


# ── Asset type helpers ────────────────────────────────────────────────────────

def asset_type(name: str) -> str:
    """Return asset type based on file extension: playbook | script | rpm | deb."""
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    return _EXT_TYPE.get(ext, "playbook")


# The variable the remote-fetch wrapper reads its download URL from. A VAR rather than a
# URL rendered into the YAML: the URL is a bearer token for the object, and a value carried
# in extra_vars is scrubbed from output by the same machinery that scrubs a password, while
# one baked into the playbook text would be echoed by any task that prints the play.
ASSET_URL_VAR = "asset_source_url"

# Types the remote-fetch wrapper knows how to install. Scripts and playbooks are absent on
# purpose: they are kilobytes, they already fit in any envelope, and a `script`/`win_script`
# task wants a file on the CONTROLLER rather than on the target, so "download it on the far
# end" is not a shape they have.
REMOTE_FETCH_TYPES = ("winpkg", "rpm", "deb")


def _winpkg_failure_rescue(base: str) -> str:
    """The tasks that run when a ``win_package`` install fails: read the installer's own
    log off the target, print it, and then fail with the exit code.

    **Shared by both winpkg plays on purpose.** They are the embedded and the
    remote-fetch spelling of one install, and the difference between them is where the
    file came from -- not what a failure deserves to say.

    Why a ``rescue`` rather than a task with ``when: ... is failed``: a failed task ends
    the play for that host, so a following task never runs no matter what its condition
    says. Ansible registers the result of a task that failed, so ``winpkg_result.rc`` is
    still readable here, and the closing ``fail`` keeps the run red -- reading a log is
    not the same as tolerating the error.
    """
    return f"""\
      rescue:
        - name: Read the log {base} left behind
          ansible.windows.win_shell: |
            $path = '{{{{ {WINPKG_LOG_VAR} | default('') }}}}'
            if (Test-Path -LiteralPath $path) {{
              Get-Content -LiteralPath $path -Tail {WINPKG_LOG_TAIL_LINES}
            }} else {{
              "no installer log was written to $path"
            }}
          register: winpkg_log
          when: ({WINPKG_LOG_VAR} | default('')) | length > 0
          changed_when: false
          failed_when: false

        - name: The log {base} wrote
          ansible.builtin.debug:
            msg: "{{{{ winpkg_log.stdout_lines | default(['this asset names no installer log, so there is nothing to read back']) }}}}"

        - name: Fail with the exit code {base} returned
          ansible.builtin.fail:
            msg: "{base} exited {{{{ winpkg_result.rc | default('unknown') }}}}. The log above is the installer's own account of why."
"""


def can_remote_fetch(asset_name: str) -> bool:
    """Whether :func:`generate_remote_fetch_playbook_yaml` handles this asset."""
    return asset_type(asset_name) in REMOTE_FETCH_TYPES


def generate_remote_fetch_playbook_yaml(asset_name: str) -> str:
    """A wrapper play that downloads the asset ON THE TARGET, then installs it.

    The sibling of :func:`generate_playbook_yaml`, and the reason it is a sibling rather
    than a flag on that function: the two differ in *where the file is*, which changes
    every task, not just a path. The other generator hands Ansible a file on the
    controller and lets it copy; this one never has the file at all.

    It exists because a run executed by a remote agent carries its asset inside a signed
    job envelope capped at 256 KB, so an installer cannot travel that way. Here the bytes
    go straight from object storage to the target host and are never held by the
    dashboard, the agent, or the envelope.

    The download is ``no_log`` throughout: the URL is a time-limited bearer token for the
    object, and a task that echoed its own arguments would put it in the job log.
    """
    atype = asset_type(asset_name)
    base = os.path.basename(asset_name)
    if atype not in REMOTE_FETCH_TYPES:
        raise ValueError(
            f"{base} is a {atype}, which cannot be installed from a download link. "
            f"Only {', '.join(REMOTE_FETCH_TYPES)} assets can.")

    if atype == "winpkg":
        # `ansible.windows.win_get_url` to a path under the remote temp dir, then the same
        # `win_package` install the embedded wrapper does — including its exit-code
        # handling, so a 3010 "reboot required" still reads as success. The file is removed
        # afterwards because it is large and the target did not ask to keep it — from an
        # `always`, because the removal used to be the task after the install and so was
        # skipped by exactly the runs that leave a copy behind: the failing ones, which are
        # also the ones an operator retries.
        # The Windows destination is a SINGLE-quoted YAML scalar, and it has to be: the
        # path puts a backslash before the filename, and inside a double-quoted scalar
        # YAML reads that as an escape sequence -- the '\B' of Bootstrapper.exe is not a
        # valid one, so the whole play fails to parse before Ansible ever sees it. In a
        # single-quoted scalar a backslash is literal. The tests round-trip the generated
        # YAML rather than eyeballing it, which is how this was caught.
        return f"""\
- hosts: all
  vars:
    _asset_dest: '{{{{ ansible_env.TEMP }}}}\\{base}'
  tasks:
    - name: Download {base} to the target
      ansible.windows.win_get_url:
        url: "{{{{ {ASSET_URL_VAR} }}}}"
        dest: "{{{{ _asset_dest }}}}"
        force: yes
      no_log: true

    - block:
        - name: Install {base}
          ansible.windows.win_package:
            path: "{{{{ _asset_dest }}}}"
            arguments: "{{{{ {WINPKG_ARGS_VAR} | default('') }}}}"
            state: present
          register: winpkg_result
          no_log: "{{{{ {WINPKG_NO_LOG_VAR} | default(false) | bool }}}}"

        - name: Report {base} result
          ansible.builtin.debug:
            msg: "rc={{{{ winpkg_result.rc | default('n/a') }}}} reboot_required={{{{ winpkg_result.reboot_required | default(false) }}}}"

{_winpkg_failure_rescue(base)}\
      always:
        - name: Remove the downloaded {base}
          ansible.windows.win_file:
            path: "{{{{ _asset_dest }}}}"
            state: absent
          when: not ansible_check_mode
"""

    if atype == "rpm":
        return f"""\
- hosts: all
  become: yes
  vars:
    _asset_dest: "/tmp/{base}"
  tasks:
    - name: Download {base} to the target
      ansible.builtin.get_url:
        url: "{{{{ {ASSET_URL_VAR} }}}}"
        dest: "{{{{ _asset_dest }}}}"
        mode: "0644"
      no_log: true

    - name: Install {base}
      ansible.builtin.dnf:
        name: "{{{{ _asset_dest }}}}"
        state: present
        disable_gpg_check: true

    - name: Remove the downloaded {base}
      ansible.builtin.file:
        path: "{{{{ _asset_dest }}}}"
        state: absent
"""

    return f"""\
- hosts: all
  become: yes
  vars:
    _asset_dest: "/tmp/{base}"
  tasks:
    - name: Download {base} to the target
      ansible.builtin.get_url:
        url: "{{{{ {ASSET_URL_VAR} }}}}"
        dest: "{{{{ _asset_dest }}}}"
        mode: "0644"
      no_log: true

    - name: Install {base}
      ansible.builtin.apt:
        deb: "{{{{ _asset_dest }}}}"

    - name: Remove the downloaded {base}
      ansible.builtin.file:
        path: "{{{{ _asset_dest }}}}"
        state: absent
"""


def generate_playbook_yaml(asset_name: str) -> str:
    """
    Generate an Ansible playbook that runs/installs the given asset.

    The asset is available at /ansible/assets/{basename} inside the container
    (bind-mounted from {tmpdir}/assets/).  Raises ValueError for .yml assets
    since those should be used as-is.
    """
    atype = asset_type(asset_name)
    base = os.path.basename(asset_name)
    container_path = f"/ansible/assets/{base}"

    if atype == "script":
        return f"""\
- hosts: all
  become: yes
  tasks:
    - name: Run {base}
      ansible.builtin.script:
        cmd: {container_path}
        executable: /bin/bash
"""

    if atype == "powershell":
        # Targets Windows hosts via WinRM. The host's inventory entry must
        # set ansible_connection=winrm (set in your hypervisor hostvars).
        # win_script copies the .ps1 to the remote temp dir, runs it under
        # PowerShell.exe, and removes it afterwards.
        return f"""\
- hosts: all
  tasks:
    - name: Run {base}
      ansible.windows.win_script:
        cmd: {container_path}
"""

    if atype == "winpkg":
        # `win_package` rather than win_command: it handles the exit codes an MSI-backed
        # installer returns (0, 3010 "reboot required", 1641) instead of reading 3010 as a
        # failure, which is exactly what a bundle that wants a restart produces.
        #
        # `arguments` comes from a variable with a default of "", so a run that passes none
        # still renders valid YAML. A BeyondTrust Resource Broker install puts its /quiet,
        # INSTALLKEY and ZONE there — see docs/profiles/pov/design/resource-broker.md.
        return f"""\
- hosts: all
  tasks:
    - block:
        - name: Install {base}
          ansible.windows.win_package:
            path: {container_path}
            arguments: "{{{{ {WINPKG_ARGS_VAR} | default('') }}}}"
            state: present
          register: winpkg_result
          no_log: "{{{{ {WINPKG_NO_LOG_VAR} | default(false) | bool }}}}"

        - name: Report {base} result
          ansible.builtin.debug:
            msg: "rc={{{{ winpkg_result.rc | default('n/a') }}}} reboot_required={{{{ winpkg_result.reboot_required | default(false) }}}}"

{_winpkg_failure_rescue(base)}"""

    if atype == "rpm":
        return f"""\
- hosts: all
  become: yes
  tasks:
    - name: Copy {base} to remote
      ansible.builtin.copy:
        src: {container_path}
        dest: /tmp/{base}
    - name: Install {base}
      ansible.builtin.dnf:
        name: /tmp/{base}
        state: present
        disable_gpg_check: true
"""

    if atype == "deb":
        return f"""\
- hosts: all
  become: yes
  tasks:
    - name: Copy {base} to remote
      ansible.builtin.copy:
        src: {container_path}
        dest: /tmp/{base}
    - name: Install {base}
      ansible.builtin.apt:
        deb: /tmp/{base}
"""

    raise ValueError(f"Cannot auto-generate playbook for type {atype!r} — supply a .yml file")


# ── SSH key retrieval ─────────────────────────────────────────────────────────

def _normalize_key(value: str) -> str:
    """Strip CR characters, normalize line endings, and guarantee exactly one
    trailing newline. Some secret stores (and copy-paste from PRA / Key Vault
    portals) deliver PEM blobs with CRLF, which `cryptography` rejects via its
    line-based regex matchers. And OpenSSH refuses a private-key file that lacks a
    final newline with ``Load key "…": error in libcrypto`` → the connection then
    fails ``Permission denied (publickey)``; many stores hold the PEM with no
    trailing newline, so add one."""
    v = (value or "").replace("\r\n", "\n").replace("\r", "\n").rstrip()
    return v + "\n" if v else ""


def _extract_private_key(raw: str) -> str:
    """If `raw` is a JSON `{private_key, public_key}` envelope, return the
    private_key field; otherwise return the raw value. Always normalized."""
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return _normalize_key(data.get("private_key") or data.get("key") or raw)
    except (json.JSONDecodeError, TypeError, AttributeError):
        pass
    return _normalize_key(raw)


def _fetch_aws_ssh_key_sync(secret_name: str) -> str:
    from .aws_service import _get_secret_sync
    region = _cfg("aws_region") or "us-east-1"
    return _extract_private_key(_get_secret_sync(secret_name, region))


def _fetch_gcp_ssh_key_sync(secret_name: str) -> str:
    from .gcp_service import _get_secret_sync
    project_id = _cfg("gcp_project_id")
    return _extract_private_key(_get_secret_sync(project_id, secret_name))


def _fetch_azure_ssh_key_sync(cred, vault_url: str, secret_name: str) -> str:
    from .azure_service import _get_ssh_key_from_vault_sync
    # _get_ssh_key_from_vault_sync already runs _normalize_pem on the raw value
    # but returns it whole — so when the secret is a JSON keypair envelope we
    # still need to pull the private_key field out here.
    return _extract_private_key(_get_ssh_key_from_vault_sync(cred, vault_url, secret_name))


async def fetch_ssh_key(cloud: str, secret_name: str = "") -> str | None:
    """
    Fetch the SSH private key PEM for the given cloud.

    ``secret_name`` — when given, fetch that specific secret (used to retrieve the
    keypair a cloud VM was actually built with, resolved from its deploy metadata).
    When empty, fall back to the per-cloud global Ansible key config:

    "aws"   → AWS Secrets Manager (ansible_ssh_key_sm_name config key)
    "gcp"   → GCP Secret Manager  (gcp_ssh_key_secret_name config key)
    "azure" → Azure Key Vault     (ansible_aci_ssh_key_secret_name config key)
    "oci"   → OCI Vault           (oci_ssh_key_secret — the deploy keypair)
    ""      → None

    All three paths handle either a raw PEM secret or a JSON
    `{public_key, private_key}` envelope and return CRLF-normalized PEM.
    """
    if cloud == "aws":
        secret_name = secret_name or _cfg("ansible_ssh_key_sm_name")
        if not secret_name:
            return None
        return await asyncio.to_thread(_fetch_aws_ssh_key_sync, secret_name)
    if cloud == "gcp":
        secret_name = secret_name or _cfg("gcp_ssh_key_secret_name")
        if not secret_name:
            return None
        return await asyncio.to_thread(_fetch_gcp_ssh_key_sync, secret_name)
    if cloud == "azure":
        secret_name = secret_name or _cfg("ansible_aci_ssh_key_secret_name")
        vault_url = _cfg("azure_key_vault_url")
        if not secret_name or not vault_url:
            return None
        from .azure_service import _ensure_creds
        cred, _ = await _ensure_creds()
        return await asyncio.to_thread(_fetch_azure_ssh_key_sync, cred, vault_url, secret_name)
    if cloud == "oci":
        # OCI has no separate Ansible key: the fallback is the deploy keypair itself.
        secret_name = secret_name or _cfg("oci_ssh_key_secret")
        if not secret_name:
            return None
        from . import oci_service
        return _extract_private_key(await oci_service.get_secret(secret_name)) or None
    return None


# ── Per-hypervisor hostvars builders ─────────────────────────────────────────

def _ssh_hostvars(user: str, password: str) -> dict:
    hvars: dict = {}
    if user:
        hvars["ansible_user"] = user
    if password:
        hvars["ansible_password"] = password
    return hvars


def _split_user(raw: str, default: str) -> str:
    """The OS login half of a management username: ``root@pam`` -> ``root``."""
    return (raw or default).split("@")[0]


def _hyperv_hostvars(conn) -> dict:
    opts      = conn.options or {}
    use_ssl   = bool(opts.get("use_ssl"))
    transport = opts.get("transport") or "ntlm"
    port      = int(conn.port or (5986 if use_ssl else 5985))

    hvars: dict = {
        "ansible_connection":                   "winrm",
        "ansible_winrm_scheme":                 "https" if use_ssl else "http",
        "ansible_winrm_port":                   port,
        "ansible_winrm_transport":              transport,
        "ansible_winrm_server_cert_validation": "validate" if conn.verify_ssl else "ignore",
    }
    if conn.username:
        hvars["ansible_user"] = conn.username
    if conn.secret:
        hvars["ansible_password"] = conn.secret
    return hvars


# ── Hypervisor registry ───────────────────────────────────────────────────────
#
# Keyed by connection kind. Each entry is (flag_key, label, hostvars_fn(conn)).
# Reads a resolved Connection rather than the singleton config keys, so an install
# with three Proxmox clusters now gets three inventory hosts instead of silently
# only ever the first one.

_HYPERVISOR_DEFS = {
    "proxmox": ("proxmox_enabled", "Proxmox VE",
                lambda c: _ssh_hostvars(_split_user(c.username, "root@pam"), c.secret)),
    "vsphere": ("vsphere_enabled", "VMware vSphere / ESXi",
                lambda c: _ssh_hostvars(_split_user(c.username, "root"), c.secret)),
    "hyperv":  ("hyperv_enabled", "Microsoft Hyper-V", _hyperv_hostvars),
    "nutanix": ("nutanix_enabled", "Nutanix AHV",
                lambda c: _ssh_hostvars(c.username or "nutanix", c.secret)),
    "xcpng":   ("xcpng_enabled", "XCP-ng / XenServer",
                lambda c: _ssh_hostvars(c.username or "root", c.secret)),
}


def _enabled_connections(db) -> list:
    """Every enabled, dashboard-reachable hypervisor connection.

    Agent-bound connections are deliberately skipped: they have no host and no
    credential here by design, and this inventory is for plays the dashboard runs
    itself. Including them would produce an entry nothing could ever connect to.

    ``db`` may be None — callers that have no session (and installs mid-migration)
    fall back to the legacy singletons through ``resolve``'s COMPAT branch.
    """
    from . import hypervisor_connection_service as hcs
    out = []
    for kind, (flag_key, label, hvars_fn) in _HYPERVISOR_DEFS.items():
        if not _cfg_bool(flag_key):
            continue
        try:
            if db is None:
                conns = [hcs.resolve(db, kind)]
            else:
                rows = [r for r in db.query(hcs.HypervisorConnection).filter(
                    hcs.HypervisorConnection.kind == kind,
                    hcs.HypervisorConnection.is_active.is_(True)).all()
                    if not r.agent_id]
                conns = [hcs.to_connection(r) for r in rows] or [hcs.resolve(db, kind)]
        except Exception:  # noqa: BLE001 — an unconfigured kind is not an error here
            continue
        for conn in conns:
            if conn.host and not conn.agent_id:
                out.append((kind, label, conn, hvars_fn))
    return out


# ── Public helpers ────────────────────────────────────────────────────────────

def build_inventory(db=None) -> dict:
    """
    Build an Ansible JSON inventory from enabled, dashboard-reachable hypervisors.

    One host per *connection*, not per kind: an install with two Proxmox clusters
    gets both. Hyper-V gets ansible_connection=winrm with its WinRM settings; all
    others get SSH with ansible_password. Agent-bound connections are excluded —
    see :func:`_enabled_connections`.
    """
    inventory: dict = {
        "_meta": {"hostvars": {}},
        "on_premises": {"children": []},
    }

    for kind, label, conn, hvars_fn in _enabled_connections(db):
        hostvars = {
            "ansible_host":     conn.host,
            "hypervisor_type":  kind,
            "hypervisor_label": label,
            **hvars_fn(conn),
        }
        group = inventory.setdefault(kind, {"hosts": []})
        if conn.host not in group["hosts"]:
            group["hosts"].append(conn.host)
        inventory["_meta"]["hostvars"][conn.host] = hostvars
        if kind not in inventory["on_premises"]["children"]:
            inventory["on_premises"]["children"].append(kind)

    return inventory


# A hostvar whose name contains one of these holds a credential. build_inventory puts the
# decrypted connection secret in `ansible_password` (and Hyper-V's WinRM settings beside it).
_SECRET_HOSTVAR_PARTS = ("password", "pass", "secret", "token", "private_key", "key_file")


def redact_inventory(inventory: dict) -> dict:
    """A copy of ``inventory`` with every credential hostvar replaced by ``"********"``.

    For anything that leaves the run itself. ``GET /api/config-mgmt/inventory`` used to
    return the decrypted root password of every hypervisor to anyone with
    ``config_mgmt:read``; its one UI caller only ever read ``targets``.
    """
    out = json.loads(json.dumps(inventory))
    for hv in out.get("_meta", {}).get("hostvars", {}).values():
        for k in list(hv):
            if any(part in k.lower() for part in _SECRET_HOSTVAR_PARTS) and hv[k]:
                hv[k] = "********"
    return out


def inventory_for_target(inventory: dict, target: str) -> dict:
    """Only what a run against ``target`` needs: that group's hosts, or that one host.

    The run directory is mounted into the playbook's container, so whatever inventory is
    written there is readable by the playbook (``lookup('file', '/ansible/inventory.json')``).
    Writing the whole inventory handed every hypervisor's credentials to a playbook aimed
    at one of them.
    """
    hostvars = inventory.get("_meta", {}).get("hostvars", {})
    if target in inventory and target not in ("_meta", "on_premises"):
        hosts = list(inventory[target].get("hosts", []))
        return {"_meta": {"hostvars": {h: hostvars[h] for h in hosts if h in hostvars}},
                target: {"hosts": hosts}}
    if target in hostvars:
        return {"_meta": {"hostvars": {target: hostvars[target]}}}
    return {"_meta": {"hostvars": {}}}


def get_configured_targets(db=None) -> list[dict]:
    """[{key, label, host, connection_id, connection_name}] per reachable connection."""
    return [
        {"key": kind, "label": label, "host": conn.host,
         "connection_id": conn.id, "connection_name": conn.name}
        for kind, label, conn, _ in _enabled_connections(db)
    ]


# ── Local Docker runner ───────────────────────────────────────────────────────

def _run_sync(cmd: list[str]) -> tuple[str, int]:
    """Run a subprocess and return (combined stdout+stderr, returncode)."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    lines: list[str] = []
    if proc.stdout:
        for line in iter(proc.stdout.readline, ""):
            lines.append(line.rstrip())
    proc.wait()
    return "\n".join(lines), proc.returncode or 0


async def run_playbook(
    asset_b64: str,
    target: str,
    extra_vars: dict | None = None,
    asset_name: str = "playbook.yml",
    ssh_key_pem: str | None = None,
    secret_extra_vars: dict | None = None,
    ps_env: dict | None = None,
    db=None,
) -> tuple[str, int]:
    """
    Run an Ansible playbook or provisioning asset in a sibling Docker container.

    asset_b64    — base64-encoded asset bytes (.yml playbook, .sh script, .rpm, .deb)
    target       — inventory group key (e.g. "proxmox") or bare host/IP for cloud
    extra_vars   — optional dict forwarded as --extra-vars JSON
    asset_name   — original filename; drives whether to generate a wrapper playbook
    ssh_key_pem  — PEM private key for cloud targets; written to tmpdir/id_rsa
    ps_env       — optional auto-injected credential env (PASSWORD_SAFE_* and/or
                   PORTAINER_*) for an in-playbook beyondtrust.secrets_safe
                   lookup; written to a 0600 --env-file so the client secret never lands
                   on the command line (see services/password_safe_runner.py)

    Returns (combined_output, returncode).  Non-zero rc means Ansible failed;
    the output text contains the error details.

    The temp directory (containing credentials and any SSH key) is deleted as
    soon as the container exits.
    """
    image = _cfg("ansible_local_image") or "chrweav/ansible-winrm:latest"
    inventory = build_inventory(db)
    is_group = target in inventory and target not in ("_meta", "on_premises")
    atype = asset_type(asset_name)

    with tempfile.TemporaryDirectory(prefix="ansible_run_") as tmpdir:

        # ── write asset and playbook ──────────────────────────────────────────
        if atype == "playbook":
            pb_path = os.path.join(tmpdir, "playbook.yml")
            with open(pb_path, "wb") as f:
                f.write(base64.b64decode(asset_b64))
        else:
            assets_dir = os.path.join(tmpdir, "assets")
            os.makedirs(assets_dir, exist_ok=True)
            asset_path = os.path.join(assets_dir, os.path.basename(asset_name))
            with open(asset_path, "wb") as f:
                f.write(base64.b64decode(asset_b64))
            pb_path = os.path.join(tmpdir, "playbook.yml")
            with open(pb_path, "w") as f:
                f.write(generate_playbook_yaml(asset_name))

        # ── write inventory ───────────────────────────────────────────────────
        inv_path = os.path.join(tmpdir, "inventory.json")
        with open(inv_path, "w") as f:
            json.dump(inventory_for_target(inventory, target), f)

        inv_arg = "/ansible/inventory.json" if is_group else f"{target},"

        # ── write SSH key if provided ─────────────────────────────────────────
        has_key = bool(ssh_key_pem)
        if ssh_key_pem:
            key_path = os.path.join(tmpdir, "id_rsa")
            with open(key_path, "w") as f:
                f.write(ssh_key_pem)
            # chmod 600 on host side; container will also chmod to satisfy SSH
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass  # Windows NTFS — container will handle it

        # ── write secret extra-vars to a 0600 file (never on the command line) ──
        has_secret_vars = bool(secret_extra_vars)
        if has_secret_vars:
            sv_path = os.path.join(tmpdir, "secret_vars.json")
            with open(sv_path, "w") as f:
                json.dump(secret_extra_vars, f)
            try:
                os.chmod(sv_path, 0o600)
            except OSError:
                pass  # Windows NTFS — the file is in the per-run tmpdir either way

        # ── write PASSWORD_SAFE_* to a 0600 docker env-file (never on the cmd line) ──
        # Fed to `docker run --env-file`; only the file *path* appears in the argv, and
        # the file is deleted with the per-run tmpdir. Docker env-file lines are literal
        # KEY=VALUE (no shell interpolation), so a client secret is carried verbatim.
        has_ps_env = bool(ps_env)
        if has_ps_env:
            ps_env_path = os.path.join(tmpdir, "ps_env")
            with open(ps_env_path, "w", newline="\n") as f:
                for k, v in ps_env.items():
                    f.write(f"{k}={v}\n")
            try:
                os.chmod(ps_env_path, 0o600)
            except OSError:
                pass  # Windows NTFS — the file is in the per-run tmpdir either way

        # ── build ansible-playbook args ───────────────────────────────────────
        # Shared with the remote agent's one-shot sibling, which runs the same play shape
        # from a different directory. The flag ORDER is the part that must not drift: the
        # `@secret_vars.json` after the inline `--extra-vars` is what makes a resolved
        # secret win a name conflict. See services/ansible_vm_cmd.
        from . import ansible_vm_cmd
        ansible_args = ansible_vm_cmd.build_vm_argv(
            job_dir="/ansible", inventory=inv_arg,
            limit=target if is_group else "",
            private_key=has_key, extra_vars=extra_vars,
            secret_vars_file=has_secret_vars)

        # Wrap in sh -c so we can chmod the key inside the container (needed on
        # Windows Docker Desktop where host-side chmod may not propagate).
        ansible_cmd_str = ansible_vm_cmd.quote(ansible_args)
        if has_key:
            shell_cmd = f"chmod 600 /ansible/id_rsa 2>/dev/null; {ansible_cmd_str}"
        else:
            shell_cmd = ansible_cmd_str

        cmd: list[str] = ["docker", "run", "--rm", "-v", f"{tmpdir}:/ansible"]
        if has_ps_env:
            # --env-file is read by the docker CLI (client-side) from this process's
            # filesystem, so pass the local tmpdir path — not the /ansible bind-mount path.
            cmd += ["--env-file", ps_env_path]
        cmd += [image, "sh", "-c", shell_cmd]

        logger.info(
            "ansible-local: target=%s image=%s is_group=%s atype=%s has_key=%s ps_env=%s",
            target, image, is_group, atype, has_key, has_ps_env,
        )
        return await asyncio.to_thread(_run_sync, cmd)
