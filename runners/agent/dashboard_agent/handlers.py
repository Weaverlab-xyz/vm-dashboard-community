"""Job handlers that are not a platform's own module: hypervisor verbs against a named
connection, the UI robot, the PRA Gateway container, and the slots jobs run in.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`HANDLERS`, `_secret_for`, `_engine`, `_run_ansible_sibling`, ...) it
reads THROUGH the package (`_az.NAME`) at call time, so a test that patches one on the
package still reaches this code.

The HANDLERS table itself stays in the core: it is built at import from every module's
handlers, and the supervisor dispatches through it."""
from __future__ import annotations

import json
import os
import threading
import time
import yaml
from typing import Optional
from urllib.parse import quote as _quote


# ── Hypervisor connections: the customer's file, not the dashboard's ──────────
#
# The dashboard never holds these credentials. A job names a connection by the string
# it has HERE, and the agent resolves it locally — so a fully compromised dashboard can
# ask for a granted verb on a name the customer already wrote down, and nothing more.
#
# The secret is pluggable on purpose (`password`, `password_file`, and later a Password
# Safe managed-account id), so agent-side just-in-time checkout becomes a new branch in
# _secret_for rather than a redesign.

CONNECTIONS_FILE = os.environ.get("AGENT_CONNECTIONS_FILE",
                                  "/etc/dashboard-agent/connections.yaml")


class HypervisorConnections:
    """Parsed connections.yaml, keyed by name."""

    def __init__(self, by_name: dict):
        self.by_name = by_name

    @classmethod
    def load(cls, path: str = "") -> "HypervisorConnections":
        path = path or CONNECTIONS_FILE
        if not os.path.exists(path):
            # Absent is fine — an agent that only does discovery has no reason to have
            # one. A hypervisor job then fails with "unknown connection", which names
            # the missing thing rather than the missing file.
            return cls({})
        try:
            with open(path, "rb") as fh:
                doc = yaml.safe_load(fh.read()) or {}
        except OSError as exc:
            raise _az.AgentFatal(
                f"Cannot read the connections file at {path}: {exc}. Mount it :ro,Z — "
                f"see docs/platform/spiffe/remote-agents.md.")
        except yaml.YAMLError as exc:
            raise _az.AgentFatal(f"connections.yaml is not valid YAML: {exc}")
        if not isinstance(doc, dict):
            raise _az.AgentFatal("connections.yaml must be a mapping at the top level.")

        by_name = {}
        for entry in doc.get("connections") or []:
            if isinstance(entry, dict) and entry.get("name"):
                by_name[str(entry["name"])] = entry
        return cls(by_name)

    def names(self) -> list:
        return sorted(self.by_name)

    def get(self, name: str) -> dict:
        conn = self.by_name.get(name)
        if conn is None:
            known = ", ".join(self.names()) or "none"
            raise _az.PolicyRefusal(
                f"unknown connection {name!r} — this agent's connections.yaml defines: "
                f"{known}. The dashboard holds no credential for it; the name is the "
                f"whole join between the two.")
        return conn


def run_hypervisor(payload: dict, policy: _az.Policy, emit, cancelled, job_id: str = "",
                   dashboard=None) -> dict:
    """Execute ONE allow-listed verb against ONE named connection.

    Three independent gates, and all three must agree:

    1. the dashboard granted this agent the job type (``allowed_job_types``);
    2. the customer's policy.yaml grants this verb on this connection name;
    3. the customer's connections.yaml actually defines that name, with a credential
       the dashboard has never seen.

    Note what this function never reads out of ``payload``: a host, a port, a URL, a
    username or a password. There is no field for any of them, and a static test
    asserts it — that is the difference between a verb allowlist and a proxy.
    """
    verb = str(payload.get("verb") or "")
    ref = str(payload.get("connection_ref") or "")
    kind = str(payload.get("kind") or "")

    policy.check_verb(ref, verb)
    conn = HypervisorConnections.load().get(ref)
    declared = str(conn.get("kind") or kind)
    if not _kind_matches(declared, kind):
        raise _az.PolicyRefusal(
            f"connection {ref!r} is a {declared} connection; the job asked for {kind}")
    # The AGENT's kind wins from here on. The dashboard has no `esxi` connection kind —
    # from its side a bare host and a vCenter are both "vsphere" — but the two need
    # different transports, and only this file knows which one this endpoint is.
    kind = declared

    emit(f"{verb} on {ref} ({kind}) — granted by policy digest {policy.digest[:12]}")
    if cancelled():
        raise _az.PolicyRefusal("cancelled before the connection was opened")

    if conn.get("ps_managed_account"):
        emit(f"checking a credential out of Password Safe for account "
             f"{conn['ps_managed_account']} — this agent stores none")
    elif conn.get("dashboard_secret"):
        # A statement of fact, never the value. The credential is scrubbed out of anything
        # outbound anyway (Dashboard.hold_secret), but nothing should be relying on that.
        emit(f"fetching the credential for {ref} from the dashboard — "
             f"nothing is stored on this host")
    checkins = _az.JobSecrets(job_id=job_id, dashboard=dashboard, ref=ref)
    try:
        return _az._run_verb(conn, payload, policy, emit, verb, kind, job_id, checkins)
    finally:
        _az._checkin_all(checkins)


def _kind_matches(declared: str, asked: str) -> bool:
    """Does the agent's own kind for this connection satisfy what the job asked for?

    Exact match, plus one deliberate specialisation: a job for ``vsphere`` may be served
    by a connection this agent knows is ``esxi``. The dashboard cannot tell them apart —
    it stores no host for an agent-bound connection, let alone a probe of it — and both
    are vSphere as far as its model goes. The distinction is purely local: vCenter
    serves the Automation REST API the agent speaks directly, a bare host serves SOAP
    and has to go through the sibling runner.

    Not symmetric. A job for `esxi` is NOT served by a `vsphere` connection, because
    that direction would silently send SOAP work to a vCenter.
    """
    return declared == asked or (asked == "vsphere" and declared == "esxi")


def run_ui_robot(payload: dict, policy: "_az.Policy", emit, cancelled, job_id: str = "",
                 dashboard=None) -> dict:
    """Run one ``agent_ui_robot`` task in a throwaway browser container.

    The order is run_k8s's: the envelope's scalars, the image from policy, audit mode
    returning before anything is fetched, and only then the sealed bundle. The bundle (the
    Password Safe and PRA logins) is written into the container as a FILE, never into `Env`,
    where `docker inspect` would show it for the container's life.

    The robot talks to the dashboard itself, as a SPIFFE-authenticated service account, so
    nothing is returned here but status. A secret reaches Live Output only if the robot prints
    it in a form other than the exact string, which redaction cannot catch; the robot never
    echoes a credential.
    """
    task = str(payload.get("task") or "")
    if task not in ("installer", "integration", "brokers"):
        raise _az.PolicyRefusal(f"{task!r} is not a UI robot task this agent runs.")
    try:
        timeout_s = float(payload.get("timeout_s") or 0)
    except (TypeError, ValueError):
        timeout_s = 0.0
    image = policy.ui_robot_image()
    if _az.MODE == "audit":
        emit(f"AUDIT MODE: would run the UI robot task {task!r} using {image}; nothing was "
             f"fetched and nothing was started")
        return {"task": task, "audit": True}
    if dashboard is None:
        raise _az.PolicyRefusal("no dashboard channel, so the robot's logins cannot be fetched")

    bundle = dashboard.ui_robot_bundle(job_id)
    if str(bundle.get("ROBOT_TASK") or "") != task:
        raise _az.PolicyRefusal("the sealed bundle is not for the task the signed job named.")
    robot_dir = _az._JOB_DIR.strip("/")
    files = {f"{robot_dir}/bundle.json": json.dumps(bundle).encode("utf-8")}
    env = {"ROBOT_BUNDLE_FILE": f"{_az._JOB_DIR}/bundle.json",
           "ROBOT_DOWNLOAD_DIR": f"{_az._JOB_DIR}/dl",
           "DASHBOARD_SPIFFE_JWT_FILE": f"{_az._UI_ROBOT_SVID_DIR}/oauth.jwt"}
    if cancelled():
        raise _az.PolicyRefusal("cancelled before the robot was started")

    emit(f"running the UI robot task {task!r}")
    code = _az._run_ansible_sibling(policy, image=image, files=files, env=env,
                                command=f"exec python -m robot {task}", emit=emit,
                                cancelled=cancelled, kind="ui_robot",
                                timeout_s=timeout_s or None)
    if code < 0:
        return {"task": task, "cancelled": True}
    if code != 0:
        raise _az.RunFailure(f"the UI robot task {task!r} exited {code}. The reason is in this "
                         f"job's output.")
    emit(f"the UI robot task {task!r} completed")
    return {"task": task, "ok": True}


# What the Gateway container is called on this host. GENERATED, never supplied — there is
# no field in the agent_gateway protocol through which a dashboard string could name
# something on this machine, which is the same rule the snapshot verb follows.
GATEWAY_CONTAINER = "pov-gateway"


def _gateway_container_id(name: str = GATEWAY_CONTAINER):
    """The id of the Gateway container on this host, or None.

    Matches on the exact name. Docker's filter is a substring match by default, so an
    unanchored one would also find `pov-gateway-old` — and stopping the wrong container is
    not a mistake this should be able to make.
    """
    status, body = _az._engine(
        "GET", "/containers/json?all=1&filters="
               + _quote(json.dumps({"name": [name]})))
    if status != 200 or not isinstance(body, list):
        return None
    for row in body:
        for raw in row.get("Names") or []:
            if str(raw).lstrip("/") == name:
                return row.get("Id")
    return None


def _remove_gateway(emit) -> bool:
    """Stop and remove the Gateway container. True if there was one."""
    container = _gateway_container_id()
    if not container:
        return False
    _az._engine("POST", f"/containers/{container}/stop?t=10")
    status, _ = _az._engine("DELETE", f"/containers/{container}?force=1")
    if status not in (204, 404):
        raise _az.PolicyRefusal(
            f"the Gateway container would not be removed ({status}). Remove it by hand on "
            f"this host: docker rm -f {GATEWAY_CONTAINER}")
    emit(f"removed the {GATEWAY_CONTAINER} container")
    return True


def run_gateway(payload: dict, policy: "_az.Policy", emit, cancelled, job_id: str = "",
                dashboard=None) -> dict:
    """Start (or remove) the BeyondTrust Gateway container on this host.

    The odd one out among these handlers, and worth saying why: every other job here is a
    one-shot that finishes. This one leaves a **long-lived, privileged container running**,
    because that is what a Gateway is. So the order below is the security model:

    1. Read the two scalars the envelope carries. There is nothing else in it — no image,
       no container name, no privileged flag, no network.
    2. Ask policy for the image, which also asserts the customer opted into privileged. A
       removal skips this: taking a container away must not need the grant that putting
       one there does, or a POV whose policy was narrowed becomes un-teardownable.
    3. Only then fetch the sealed deploy key — so a refused policy costs the dashboard
       nothing and releases no credential.

    The container is recreated rather than reused. A deploy key change is the whole reason
    to run this again, and a running container holds the key it started with.
    """
    action = str(payload.get("gateway_action") or "install")
    try:
        timeout = float(payload.get("timeout_s") or 120)
    except (TypeError, ValueError):
        timeout = 120.0

    if action == "remove":
        if _az.MODE == "audit":
            emit("AUDIT MODE — would remove the Gateway container; nothing was changed")
            return {"removed": False, "audit": True}
        removed = _remove_gateway(emit)
        return {"removed": removed,
                "detail": "removed" if removed else "there was no Gateway container"}

    # (2) Before the network and before the fetch.
    image = policy.gateway_image()

    if _az.MODE == "audit":
        # Audit mode promises this agent "logs every job it would run, in full, and
        # executes nothing". Returning here means no deploy key is released either.
        emit(f"AUDIT MODE — would start {image} as {GATEWAY_CONTAINER} (privileged); "
             f"nothing was fetched and nothing was started")
        return {"started": False, "audit": True}

    if dashboard is None:
        raise _az.PolicyRefusal("no dashboard channel, so the deploy key cannot be fetched")
    # (3) Registered for redaction inside this call, before anything below can emit.
    deploy_key = dashboard.gateway_deploy_key(job_id)
    if not deploy_key.strip():
        raise _az.PolicyRefusal(
            "the dashboard sent an empty Gateway deploy key. Paste the key from the "
            "Gateway you created in PRA onto the POV and try again.")

    # Replace whatever is there. Not an optimisation to skip this: the reason to re-run is
    # usually a new key, and a running container keeps the one it started with.
    if _remove_gateway(emit):
        emit("replaced the previous Gateway container")

    if cancelled():
        raise _az.PolicyRefusal("cancelled before the Gateway was started")

    spec = {
        "Image": image,
        # In Env rather than argv: argv shows in `ps` on the host.
        "Env": [f"DEPLOY_KEY={deploy_key}"],
        "HostConfig": {
            # Every field here is a CONSTANT. Nothing in the job can reach any of them.
            "RestartPolicy": {"Name": "unless-stopped"},
            "Binds": [],
            # The one privileged container this agent will ever start, and only because
            # the customer wrote `privileged: true` in their own file. See
            # Policy.gateway_image for what breaks without it.
            "Privileged": True,
            "NetworkMode": policy.gateway_network,
            "SecurityOpt": [],
        },
    }
    status, body = _az._engine("POST",
                           f"/containers/create?name={_quote(GATEWAY_CONTAINER)}",
                           spec)
    if status == 404:
        raise _az.PolicyRefusal(
            f"the Gateway image {image!r} is not present on this host. Pull it first: "
            f"docker pull {image}")
    if status not in (200, 201):
        raise _az.PolicyRefusal(f"could not create the Gateway container ({status}): "
                            f"{str(body)[:200]}")
    container = body.get("Id")

    status, _ = _az._engine("POST", f"/containers/{container}/start")
    if status not in (204, 304):
        raise _az.PolicyRefusal(f"the Gateway container would not start ({status})")
    emit(f"started {image} as {GATEWAY_CONTAINER}")

    # A short settle, then read the state back. Deliberately NOT a registration check:
    # whether PRA accepted this node is a question only the dashboard can ask, against the
    # tenant's own API, and an agent that guessed at it would report green for a Gateway
    # with a bad key. All this proves is that the container did not exit immediately —
    # which is the failure a wrong image or a missing /dev/net/tun produces.
    deadline = time.monotonic() + min(timeout, 60.0)
    state = {}
    while time.monotonic() < deadline:
        if cancelled():
            raise _az.PolicyRefusal("cancelled while the Gateway was starting")
        status, info = _az._engine("GET", f"/containers/{container}/json")
        state = (info or {}).get("State") or {} if status == 200 else {}
        if not state.get("Running"):
            break
        time.sleep(3)

    if not state.get("Running"):
        raise _az.PolicyRefusal(
            f"the Gateway container exited (code {state.get('ExitCode')}). Check "
            f"`docker logs {GATEWAY_CONTAINER}` on this host — a wrong image tag and a "
            f"kernel without /dev/net/tun both look like this.")

    emit("the Gateway container is running; the dashboard will confirm registration "
         "against the PRA tenant")
    return {"started": True, "container": GATEWAY_CONTAINER, "image": image}


class JobSlots:
    """Where leased jobs run: ``ansible`` slots for Config Management, one for the rest.

    With one ansible slot (the default) this is the serial agent every earlier build was:
    each job runs to completion on the main thread before the next lease, so nothing about
    a single-slot agent's behaviour moved. With more, ``agent_ansible`` jobs run on worker
    threads, at most ``ansible`` at once, while every other job type keeps a single slot of
    its own and runs in order.
    """

    def __init__(self, ansible: int, robot: Optional[bool] = None):
        self.ansible = max(1, int(ansible))
        # A robot run is minutes long. With its own slot it must not hold up discovery or
        # gateway jobs, so an agent that grants it is never serial. Read from the policy
        # unless a caller says otherwise.
        self.robot = bool(getattr(_az.POLICY, "ui_robot_enabled", False)
                          if robot is None else robot)
        self.serial = self.ansible == 1 and not self.robot
        self.draining = False
        # Set by a control job: lease nothing new while it waits for the rest to finish.
        self.hold = False
        self._lock = threading.Condition()
        self._running = {"ansible": 0, "other": 0, "robot": 0}
        self._threads: list = []

    def _kind(self, job_type: str) -> str:
        if job_type == _az.CONCURRENT_JOB_TYPE:
            return "ansible"
        return "robot" if job_type == _az.ROBOT_JOB_TYPE else "other"

    def wanted(self) -> Optional[set]:
        """The job types there is a free slot for, or an empty set when there is none."""
        with self._lock:
            free_ansible = self._running["ansible"] < self.ansible
            free_other = self._running["other"] < 1
            free_robot = self._running["robot"] < 1
        types = set(_az.HANDLERS) & _az.POLICY.job_types
        if getattr(_az.POLICY, "upgrades", None):
            # Control jobs take the serial slot (and quiesce the rest themselves). Left
            # out, an agent running several jobs at once could never be upgraded.
            types |= set(_az.CONTROL_JOB_TYPES)
        free = {"ansible": free_ansible, "other": free_other, "robot": free_robot}
        return {t for t in types if free[self._kind(t)]}

    def run(self, fn, job_type: str) -> None:
        if self.serial:
            fn()
            return
        kind = self._kind(job_type)

        def _wrapped():
            try:
                fn()
            finally:
                with self._lock:
                    self._running[kind] -= 1
                    self._lock.notify_all()

        with self._lock:
            self._running[kind] += 1
        thread = threading.Thread(target=_wrapped, name=f"job-{kind}", daemon=True)
        self._threads = [t for t in self._threads if t.is_alive()] + [thread]
        thread.start()

    def quiesce(self, timeout: float) -> bool:
        """Stop leasing and wait until the control job is the only one running. True when
        that happened within ``timeout`` seconds."""
        self.hold = True
        deadline = time.time() + timeout
        with self._lock:
            while True:
                others = (self._running["ansible"] + self._running["robot"]
                          + max(0, self._running["other"] - 1))
                if self.serial or others <= 0:
                    return True
                left = deadline - time.time()
                if left <= 0:
                    return False
                self._lock.wait(min(left, 1.0))

    def busy(self) -> bool:
        """Whether any job is running."""
        with self._lock:
            return any(self._running.values())

    def wait_for_free(self, seconds: float, *, any_change: bool = True) -> None:
        """Sleep up to ``seconds``; with ``any_change``, wake early when a slot frees."""
        with self._lock:
            if self.draining:
                return
            if any_change and not self.serial:
                self._lock.wait(timeout=seconds)
                return
        time.sleep(seconds)

    def drain(self, seconds: float) -> None:
        """Stop leasing and give running jobs up to ``seconds`` to finish. A job still
        running after that is abandoned; the dashboard fails it when its heartbeat goes
        stale (job_service.reconcile_stale_jobs), as it always has for a killed agent."""
        self.draining = True
        deadline = time.time() + max(0.0, seconds)
        for thread in list(self._threads):
            thread.join(timeout=max(0.0, deadline - time.time()))


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
