"""Hypervisor actions: the allow-listed verbs (power, snapshot, tags) per platform, and the
one-shot sibling container for the two transports the agent cannot carry itself.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`_hv_request`, `_secret_for`, `_engine`, `PolicyRefusal`, ...) it reads
THROUGH the package (`_az.NAME`) at call time, so a test that patches one on the package
still reaches this code.

The Docker client itself (`DOCKER_SOCKET`, `_UnixHTTP`, `_engine`) stays in the core: the
Ansible sibling uses it too."""
import base64
import json
import re
import ssl
from .hypervisor_sync import _power_workstation
from urllib.parse import quote as _quote


# Verb -> (proxmox path fragment, nutanix power state, XAPI method). Hyper-V is absent
# on purpose: WinRM needs a real NTLM/Negotiate stack, which is the one transport the
# stdlib cannot do, so Hyper-V power goes through the sibling runner instead — see
# _SIBLING_KINDS and runners/hypervisor/run.py::_PS_POWER.
#
# The nutanix column is inert — `_power_nutanix` refuses before reading this table — and
# is kept only so the rows stay the same shape. A v3 power change is a full spec PUT, so
# there is no action string for it to hold in the first place.
_POWER = {
    "power_on":    {"proxmox": "start",    "nutanix": "ON",  "xcpng": "VM.start"},
    "power_off":   {"proxmox": "stop",     "nutanix": "OFF", "xcpng": "VM.hard_shutdown"},
    "power_reset": {"proxmox": "reset",    "nutanix": "OFF", "xcpng": "VM.hard_reboot"},
    "shutdown":    {"proxmox": "shutdown", "nutanix": "OFF", "xcpng": "VM.clean_shutdown"},
    "reboot":      {"proxmox": "reboot",   "nutanix": "OFF", "xcpng": "VM.clean_reboot"},
    # `restart` predates `shutdown`/`reboot` and resolves differently per kind, which is
    # exactly why those two were added. It stays for one reason: an agent is upgraded
    # separately from the dashboard, so removing a verb an already-deployed policy.yaml
    # grants would break the button that uses it. Only XCP-ng's Reboot still maps here;
    # the dashboard's PAGE_OPS says so and says why.
    "restart":     {"proxmox": "shutdown", "nutanix": "OFF", "xcpng": "VM.clean_reboot"},
}


def _power_proxmox(conn, payload, policy, emit, verb, checkins=None):
    host, port = _az._conn_endpoint(conn, 8006)
    _az._check_endpoint(policy, host, port)
    node = payload.get("target_scope") or ""
    vm_type = payload.get("target_type") or "qemu"
    vmid = payload.get("target_id") or ""
    if not (node and vmid):
        raise _az.PolicyRefusal("a Proxmox power verb needs target_scope (node) and target_id")
    user = str(conn.get("username") or "root@pam")
    header = {"Authorization":
              f"PVEAPIToken={user}!{conn.get('token_id')}={_az._secret_for(conn, checkins)}"}
    action = _POWER[verb]["proxmox"]
    _az._hv_request(conn, "POST",
                f"https://{host}:{port}/api2/json/nodes/{node}/{vm_type}/{vmid}"
                f"/status/{action}", headers=header)
    emit(f"{verb} issued for {vm_type}/{vmid} on {node}")
    return {"verb": verb, "target_id": vmid, "ok": True}


def _power_vsphere(conn, payload, policy, emit, verb, checkins=None):
    """vCenter power via the Automation REST API. vCenter only — ESXi serves SOAP."""
    host, port = _az._conn_endpoint(conn, 443)
    _az._check_endpoint(policy, host, port)
    base = f"https://{host}:{port}"
    user = str(conn.get("username") or "")
    basic = base64.b64encode(f"{user}:{_az._secret_for(conn, checkins)}".encode()).decode()
    session = _az._hv_request(conn, "POST", f"{base}/api/session",
                          headers={"Authorization": f"Basic {basic}"})
    token = session if isinstance(session, str) else str(session.get("value") or session)
    vm = payload.get("target_id") or ""
    if not vm:
        raise _az.PolicyRefusal("a vSphere power verb needs target_id (the VM moref)")
    # Verb -> the sub-path under /api/vcenter/vm/{vm}, not just the ?action= value,
    # because vCenter puts the graceful pair on a DIFFERENT ENDPOINT. `power` is the
    # virtual power button; `guest/power` asks the operating system, through VMware
    # Tools. Holding the whole sub-path here is what lets one table say which of the two
    # a verb uses — a table of bare actions could only have said `shutdown`, and
    # `power?action=shutdown` is not a thing vCenter accepts.
    path = {"power_on":    "power?action=start",
            "power_off":   "power?action=stop",
            "power_reset": "power?action=reset",
            "restart":     "power?action=reset",
            "shutdown":    "guest/power?action=shutdown",
            "reboot":      "guest/power?action=reboot"}[verb]
    try:
        _az._hv_request(conn, "POST", f"{base}/api/vcenter/vm/{vm}/{path}",
                    headers={"vmware-api-session-id": token})
    except _az.PolicyRefusal as exc:
        # The guest endpoint has one failure the power endpoint cannot have, and its
        # bare status line does not say so: 503 here means VMware Tools is not answering
        # in that guest. Without this the operator reads "answered 503" on a VM that is
        # plainly running and has no reason to suspect the guest agent.
        if path.startswith("guest/") and getattr(exc, "status", None) in (400, 503):
            raise _az.PolicyRefusal(
                f"{exc}. A graceful {verb} on vCenter is not a power action — it asks "
                f"the guest OS through VMware Tools (503: Tools not running in the "
                f"guest; 400: the VM is not powered on). Install or start VMware Tools, "
                f"or use Force Off, which cuts power and needs no guest agent."
            ) from exc
        raise
    emit(f"{verb} issued for {vm}")
    return {"verb": verb, "target_id": vm, "ok": True}


def _power_nutanix(conn, payload, policy, emit, verb, checkins=None):
    raise _az.PolicyRefusal(
        "Nutanix power verbs are not implemented in this agent build — a v3 power "
        "change is a full spec PUT with a metadata version, not a simple action.")


def _power_xcpng(conn, payload, policy, emit, verb, checkins=None):
    import xmlrpc.client

    host, port = _az._conn_endpoint(conn, 443)
    _az._check_endpoint(policy, host, port)
    context = ssl.create_default_context()
    if not conn.get("verify_ssl"):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    server = xmlrpc.client.ServerProxy(
        f"https://{host}:{port}/",
        transport=xmlrpc.client.SafeTransport(context=context))
    result = server.session.login_with_password(
        str(conn.get("username") or "root"), _az._secret_for(conn, checkins), "2.0", "dashboard-agent")
    if result.get("Status") != "Success":
        raise _az.PolicyRefusal(f"XAPI login refused at {host}")
    session = result["Value"]
    try:
        ref = server.VM.get_by_uuid(session, payload.get("target_id") or "").get("Value")
        method = _POWER[verb]["xcpng"]
        obj = server
        for part in method.split("."):
            obj = getattr(obj, part)
        args = (session, ref, False, False) if method == "VM.start" else (session, ref)
        obj(*args)
    finally:
        try:
            server.session.logout(session)
        except Exception:  # noqa: BLE001
            pass
    emit(f"{verb} issued for {payload.get('target_id')}")
    return {"verb": verb, "target_id": payload.get("target_id"), "ok": True}


_POWER_IMPL = {"proxmox": _power_proxmox, "nutanix": _power_nutanix,
               "xcpng": _power_xcpng, "vsphere": _power_vsphere,
               "workstation": _power_workstation}


# Mirrors agent_hypervisor_meta.snapshot_name. Derived from the job id the agent
# already holds, NOT sent in the payload: a snapshot needs a name, and the moment a
# name travels as a field there is a free-form string in a payload whose whole premise
# is that there isn't one. The job id also makes the snapshot traceable to the row
# that created it, which an operator-typed name would not be.
SNAPSHOT_NAME_PREFIX = "dash-"


def _snapshot_name(job_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9-]", "", str(job_id or ""))[:32]
    return f"{SNAPSHOT_NAME_PREFIX}{clean}" if clean else f"{SNAPSHOT_NAME_PREFIX}unknown"


def _snapshot_proxmox(conn, payload, policy, emit, name, checkins=None):
    host, port = _az._conn_endpoint(conn, 8006)
    _az._check_endpoint(policy, host, port)
    node = payload.get("target_scope") or ""
    vm_type = payload.get("target_type") or "qemu"
    vmid = payload.get("target_id") or ""
    if not (node and vmid):
        raise _az.PolicyRefusal("a Proxmox snapshot needs target_scope (node) and target_id")
    user = str(conn.get("username") or "root@pam")
    header = {"Authorization":
              f"PVEAPIToken={user}!{conn.get('token_id')}={_az._secret_for(conn, checkins)}"}
    _az._hv_request(conn, "POST",
                f"https://{host}:{port}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot",
                headers=header, body={"snapname": name})
    emit(f"snapshot {name} requested for {vm_type}/{vmid} on {node}")
    return {"verb": "snapshot", "target_id": vmid, "snapshot": name, "ok": True}


def _snapshot_vsphere(conn, payload, policy, emit, name, checkins=None):
    host, port = _az._conn_endpoint(conn, 443)
    _az._check_endpoint(policy, host, port)
    base = f"https://{host}:{port}"
    user = str(conn.get("username") or "")
    basic = base64.b64encode(f"{user}:{_az._secret_for(conn, checkins)}".encode()).decode()
    session = _az._hv_request(conn, "POST", f"{base}/api/session",
                          headers={"Authorization": f"Basic {basic}"})
    token = session if isinstance(session, str) else str(session.get("value") or session)
    vm = payload.get("target_id") or ""
    if not vm:
        raise _az.PolicyRefusal("a vSphere snapshot needs target_id (the VM moref)")
    _az._hv_request(conn, "POST", f"{base}/api/vcenter/vm/{vm}/snapshots",
                headers={"vmware-api-session-id": token},
                body={"name": name, "description": "created by vm-dashboard",
                      "memory": False, "quiesce": False})
    emit(f"snapshot {name} requested for {vm}")
    return {"verb": "snapshot", "target_id": vm, "snapshot": name, "ok": True}


def _snapshot_xcpng(conn, payload, policy, emit, name, checkins=None):
    import xmlrpc.client

    host, port = _az._conn_endpoint(conn, 443)
    _az._check_endpoint(policy, host, port)
    context = ssl.create_default_context()
    if not conn.get("verify_ssl"):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    server = xmlrpc.client.ServerProxy(
        f"https://{host}:{port}/",
        transport=xmlrpc.client.SafeTransport(context=context))
    result = server.session.login_with_password(
        str(conn.get("username") or "root"), _az._secret_for(conn, checkins), "2.0", "dashboard-agent")
    if result.get("Status") != "Success":
        raise _az.PolicyRefusal(f"XAPI login refused at {host}")
    session = result["Value"]
    try:
        ref = server.VM.get_by_uuid(session, payload.get("target_id") or "").get("Value")
        server.VM.snapshot(session, ref, name)
    finally:
        try:
            server.session.logout(session)
        except Exception:  # noqa: BLE001
            pass
    emit(f"snapshot {name} requested for {payload.get('target_id')}")
    return {"verb": "snapshot", "target_id": payload.get("target_id"),
            "snapshot": name, "ok": True}


def _snapshot_nutanix(conn, payload, policy, emit, name, checkins=None):
    raise _az.PolicyRefusal(
        "Nutanix snapshots are not implemented in this agent build — a v3 snapshot is "
        "a separate resource with its own spec, not an action on the VM.")


_SNAPSHOT_IMPL = {"proxmox": _snapshot_proxmox, "vsphere": _snapshot_vsphere,
                  "xcpng": _snapshot_xcpng, "nutanix": _snapshot_nutanix}


# Proxmox's own pve-tag-id charset. Re-declared here rather than shared with the
# dashboard's copy for the reason every check in this file is: the dashboard's pass
# stops an operator typo, THIS one stops a compromised dashboard, and a check imported
# from the thing it defends against defends nothing.
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,59}$")
_MAX_TAGS = 32


def _set_tags_proxmox(conn, payload, policy, emit, checkins=None):
    """Replace a guest's tag set. `tags` is the COMPLETE desired list, not a delta.

    Proxmox holds tags as one semicolon-joined config field and a PUT replaces it, so
    the dashboard computes the final set and this writes it. An empty list is a real
    instruction — "remove the last tag" — so it is sent, not treated as missing.
    """
    host, port = _az._conn_endpoint(conn, 8006)
    _az._check_endpoint(policy, host, port)
    node = payload.get("target_scope") or ""
    vm_type = payload.get("target_type") or "qemu"
    vmid = payload.get("target_id") or ""
    if not (node and vmid):
        raise _az.PolicyRefusal("set_tags needs target_scope (node) and target_id")

    tags = payload.get("tags")
    if not isinstance(tags, (list, tuple)):
        raise _az.PolicyRefusal("set_tags needs a `tags` list")
    if len(tags) > _MAX_TAGS:
        raise _az.PolicyRefusal(f"{len(tags)} tags; this agent accepts at most {_MAX_TAGS}")
    for tag in tags:
        # Refused, never sanitised: a repaired tag is a different tag, and silently
        # writing one the operator did not ask for is worse than refusing the job.
        if not isinstance(tag, str) or not _TAG_RE.match(tag):
            raise _az.PolicyRefusal(
                f"{tag!r} is not a valid Proxmox tag — letters, digits, underscore, "
                f"hyphen, plus and dot, starting with a letter, digit or underscore")

    user = str(conn.get("username") or "root@pam")
    header = {"Authorization":
              f"PVEAPIToken={user}!{conn.get('token_id')}={_az._secret_for(conn, checkins)}"}
    joined = ";".join(tags)
    _az._hv_request(conn, "PUT",
                f"https://{host}:{port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config",
                headers=header, body={"tags": joined})
    emit(f"tags set on {vm_type}/{vmid} on {node}: {joined or '(none)'}")
    return {"verb": "set_tags", "target_id": vmid, "ok": True}


# Proxmox only. vSphere tags are a separate Automation API with its own category
# objects, Nutanix uses categories, and XCP-ng calls them `other_config` — three
# different models, none of which the dashboard reads yet, so none of them is guessed
# at here. An unlisted kind is refused by name in `_run_verb`.
_SET_TAGS_IMPL = {"proxmox": _set_tags_proxmox}


# The two the agent cannot speak to itself. `esxi` is a distinct kind from `vsphere`
# on purpose: the same product, but a bare host serves SOAP only while vCenter serves
# the Automation REST API the agent uses directly, and conflating them is how someone
# ends up pointing pyVmomi at a vCenter for no reason.
_SIBLING_KINDS = ("hyperv", "esxi")

SIBLING_LABEL = "com.weaverlab.dashboard-agent"


def _demux_frames(buf: bytearray) -> list:
    """Every COMPLETE frame in ``buf`` as ``[(stream, payload)]``, consumed in place.

    A partial frame — a header split across reads, or a payload that has not all arrived —
    is deliberately LEFT in ``buf`` for the next call. That is the whole difference between
    this and :func:`_demux`, and it is what makes the same walker usable on a follow stream:
    a walker that discards the tail of every read would drop most of the output, and one
    that mistook a partial payload for a header would desync every subsequent frame — the
    exact corruption :func:`_engine`'s docstring records.

    ``stream`` is Docker's first header byte: 1 stdout, 2 stderr. Returned rather than
    discarded so a caller can keep the two apart; concatenating them splices a stderr
    warning into the middle of a half-written stdout line.
    """
    frames = []
    while True:
        if len(buf) < 8:
            return frames
        size = int.from_bytes(buf[4:8], "big")
        if len(buf) < 8 + size:
            return frames          # payload still arriving — keep the header for next time
        stream = buf[0] or 1
        frames.append((stream, bytes(buf[8:8 + size])))
        del buf[:8 + size]


def _demux(raw: bytes) -> str:
    """Strip Docker's 8-byte stream framing from a complete, in-hand log body.

    A thin wrapper over :func:`_demux_frames` so there is one framing implementation. Used
    for the non-follow read, where the whole body genuinely is in hand: the hypervisor
    sibling's single JSON result, and the diagnostic tail after a failed start.

    The fallback matters for that second case: a body with no complete frame at all is
    almost always an unframed error string, so returning it as text beats returning "".
    """
    buf = bytearray(raw)
    frames = _demux_frames(buf)
    if not frames:
        return raw.decode("utf-8", "replace")
    return b"".join(payload for _stream, payload in frames).decode("utf-8", "replace")


def sweep_orphans() -> int:
    """Remove sibling containers a previous agent left behind.

    A crash between create and remove leaves one; without this they accumulate on the
    host forever. Scoped by label, so it can never touch a container this agent did not
    create. Best effort — a socket that is not mounted simply means there is nothing to
    sweep.
    """
    try:
        status, body = _az._engine(
            "GET", "/containers/json?all=1&filters="
                   + _quote(json.dumps({"label": [SIBLING_LABEL]})))
    except _az.PolicyRefusal:
        return 0
    if status != 200 or not isinstance(body, list):
        return 0
    removed = 0
    for container in body:
        try:
            _az._engine("DELETE", f"/containers/{container['Id']}?force=1&v=1")
            removed += 1
        except Exception:  # noqa: BLE001
            pass
    if removed:
        _az.log.info("swept %d orphaned sibling container(s)", removed)
    return removed


def _run_sibling(policy: "_az.Policy", env: dict, emit, cancelled,
                 timeout: float = 300.0) -> dict:
    """Run one hypervisor operation in a throwaway container and return its JSON.

    Note what is NOT derived from the job: the image (policy), and every field of
    HostConfig. There is deliberately no path by which a payload can ask for a bind
    mount, a capability, host networking or privileged mode — a fully hostile dashboard
    cannot get `--privileged` out of this agent because there is no field to ask with.
    """
    image = policy.sibling_image
    if not policy.sibling_enabled or not image:
        raise _az.PolicyRefusal(
            "this agent's policy.yaml does not enable the sibling runner. Set "
            "`sibling: {enabled: true, image: chrweav/hypervisor-runner:latest}` and "
            "mount the Docker socket — see docs/platform/spiffe/remote-agents/hypervisors.md#the-sibling-runner.")

    # The credential rides in Env in the create body: not in argv (where it would show
    # in `ps` on the host) and not in a file (which would need a bind mount).
    spec = {
        "Image": image,
        "Env": [f"{k}={v}" for k, v in env.items()],
        "Labels": {SIBLING_LABEL: "1"},
        "HostConfig": {
            "AutoRemove": False,       # racing the log read; we remove explicitly
            "Binds": [],
            "Privileged": False,
            "CapDrop": ["ALL"],
            "ReadonlyRootfs": True,
            "Tmpfs": {"/tmp": "rw,size=16m"},
            "NetworkMode": policy.sibling_network,
            "PidsLimit": 128,
            "Memory": 256 * 1024 * 1024,
            "SecurityOpt": ["no-new-privileges:true"],
        },
    }
    status, body = _az._engine("POST", "/containers/create", spec)
    if status == 404:
        raise _az.PolicyRefusal(
            f"the sibling image {image!r} is not present on this host. Pull it first: "
            f"docker pull {image}")
    if status not in (200, 201):
        raise _az.PolicyRefusal(f"could not create the sibling container ({status}): "
                            f"{str(body)[:200]}")
    container = body.get("Id")
    emit(f"running {image} for this operation")

    try:
        status, _ = _az._engine("POST", f"/containers/{container}/start")
        if status not in (204, 304):
            raise _az.PolicyRefusal(f"the sibling container would not start ({status})")

        if cancelled():
            _az._engine("POST", f"/containers/{container}/kill")
            raise _az.PolicyRefusal("cancelled while the sibling was starting")

        status, _ = _az._engine("POST", f"/containers/{container}/wait",
                            timeout=timeout + 15)
        # raw=True, never a str: re-encoding a decoded log stream mangles the frame
        # headers and silently lost half of all results, successes included.
        status, stream = _az._engine(
            "GET", f"/containers/{container}/logs?stdout=1&stderr=1", raw=True)
        text = _demux(stream)
    finally:
        try:
            _az._engine("DELETE", f"/containers/{container}?force=1&v=1")
        except Exception:  # noqa: BLE001
            _az.log.warning("could not remove sibling container %s", container[:12])

    # The runner prints exactly one JSON object, and prints a refusal the same way, so
    # a failure is reported rather than inferred from an empty pipe.
    line = next((ln for ln in reversed(text.splitlines()) if ln.strip().startswith("{")),
                "")
    if not line:
        raise _az.PolicyRefusal(f"the sibling runner produced no result: {text[-300:]}")
    try:
        result = json.loads(line)
    except ValueError:
        raise _az.PolicyRefusal("the sibling runner produced unparseable output")
    if not result.get("ok"):
        raise _az.PolicyRefusal(result.get("error") or "the sibling runner failed")
    result.pop("ok", None)
    return result


def _sibling_env(conn: dict, kind: str, verb: str, payload: dict, secret: str) -> dict:
    host, port = _az._conn_endpoint(conn, 5985 if kind == "hyperv" else 443)
    opts = conn.get("options") if isinstance(conn.get("options"), dict) else conn
    env = {
        "HV_KIND": kind, "HV_VERB": verb,
        "HV_HOST": host, "HV_PORT": str(port),
        "HV_USERNAME": str(conn.get("username") or ""),
        "HV_PASSWORD": secret,
        "HV_VERIFY_SSL": "1" if conn.get("verify_ssl") else "0",
        "HV_TARGET_ID": str(payload.get("target_id") or ""),
    }
    if kind == "hyperv":
        env["HV_TRANSPORT"] = str(opts.get("transport") or "ntlm")
        env["HV_USE_SSL"] = "1" if opts.get("use_ssl") else "0"
        # Report each guest's addresses and OS as well as the VM list. Off by default: it
        # costs a KVP read per VM on the host, and it is only needed where those guests are
        # Config-Management targets. It reads from YOUR connections.yaml rather than from a
        # dashboard field for the same reason `host` does — how much this agent reads out of
        # your guests is your decision, not the dashboard's.
        if opts.get("sync_guest_details"):
            env["HV_GUEST_DETAILS"] = "1"
    return env


def _via_sibling(conn, payload, policy, emit, verb, kind, checkins=None):
    host, port = _az._conn_endpoint(conn, 5985 if kind == "hyperv" else 443)
    # The policy gate applies exactly as it does to an in-process call: the sibling is
    # a different process, not a different trust boundary.
    _az._check_endpoint(policy, host, port)
    env = _sibling_env(conn, kind, verb, payload, _az._secret_for(conn, checkins))
    return _run_sibling(policy, env, emit, lambda: False)


def _run_verb(conn, payload, policy, emit, verb, kind, job_id, checkins):
    # Hyper-V and bare ESXi have no in-agent transport; they go to the sibling runner.
    if kind in _SIBLING_KINDS:
        if verb == "set_tags":
            raise _az.PolicyRefusal(
                f"{kind} has no tag concept: Hyper-V and bare ESXi store nothing the "
                f"dashboard could set here.")
        if verb == "snapshot":
            raise _az.PolicyRefusal(
                f"snapshot is not available for {kind!r} through the sibling runner")
        if verb == "reboot" and kind == "hyperv":
            # Refused here rather than by the runner's verb list, which would answer
            # "unknown verb 'reboot'" and read as a version mismatch. It is not one:
            # Hyper-V has no graceful-reboot cmdlet to run. Restart-VM is documented as
            # a "hard" restart — "like powering the computer down, then back up again" —
            # so it is what `power_reset` uses, and there is nothing left for `reboot`.
            raise _az.PolicyRefusal(
                "Hyper-V has no graceful reboot: Restart-VM is a hard restart, which is "
                "what the page's Restart button already does. Shut the guest down and "
                "start it again if the reboot has to be graceful.")
        return _via_sibling(conn, payload, policy, emit, verb, kind, checkins)

    if verb == "inventory_sync":
        handler = _az._SYNC.get(kind)
        if handler is None:
            raise _az.PolicyRefusal(f"no inventory sync for {kind!r} in this agent build")
        return handler(conn, payload, policy, emit, checkins)

    if verb == "snapshot":
        impl = _SNAPSHOT_IMPL.get(kind)
        if impl is None:
            raise _az.PolicyRefusal(f"no snapshot support for {kind!r} in this agent build")
        return impl(conn, payload, policy, emit, _snapshot_name(job_id), checkins)

    if verb == "set_tags":
        impl = _SET_TAGS_IMPL.get(kind)
        if impl is None:
            raise _az.PolicyRefusal(f"no tag support for {kind!r} in this agent build")
        return impl(conn, payload, policy, emit, checkins)

    impl = _POWER_IMPL.get(kind)
    if impl is None or (verb not in _POWER and kind != "workstation"):
        raise _az.PolicyRefusal(f"{verb!r} is not available for {kind!r} in this agent build")
    return impl(conn, payload, policy, emit, verb, checkins)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
