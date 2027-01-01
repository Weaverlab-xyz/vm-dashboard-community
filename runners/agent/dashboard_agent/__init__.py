#!/usr/bin/env python3
"""Remote on-prem agent for the infrastructure dashboard.

Runs inside a private network, dials OUT to the dashboard over HTTPS, and asks for
work. Nothing listens; no inbound firewall rule is needed anywhere.

What this process will and will not do
--------------------------------------
It polls, it validates, it probes, it reports. It does **not** execute anything the
dashboard sends it. A discovery job names networks and ports; there is no field in the
protocol that can carry a command, a script, a URL or a filename, and the handler table
below is a closed dict rather than a dispatch on a string from the wire. That is
deliberate and it is the whole security argument: an agent is a dashboard-controlled
endpoint inside someone else's network, so a compromise of the dashboard must not
become code execution on the LAN.

Two independent gates enforce it:

* **The envelope signature.** Every job is signed by the dashboard with a key this
  agent pinned at enrolment. An attacker who can write to the dashboard's database
  still cannot produce a signature, so the job is refused before it is even parsed.
* **policy.yaml.** Mounted read-only, owned by whoever runs the agent, and reachable by
  no dashboard API. It names the networks and ports that may be touched. Missing,
  unreadable or unparseable means *refuse everything* — never "allow everything".

Probes never authenticate. Not once. Discovery is a TCP connect and a pre-auth
protocol banner, because authenticated probing of unknown hosts is how a discovery
feature becomes a credential-spray tool and how service accounts get locked out.

Dependencies are deliberately few: requests, PyYAML, cryptography. No Docker socket,
no kubectl, no ansible — this image is structurally incapable of running a playbook.
"""
from __future__ import annotations

import base64
import errno
import ipaddress
import json
import logging
import os
import posixpath
import random
import http.client as http_client
import socket
import ssl
import sys
import threading
import time
from typing import Optional
import urllib.error as _urlerror
import urllib.request as _urlrequest
from urllib.parse import quote as _quote, urlparse

import requests
import yaml
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

# 2.x scans for HYPERVISORS. 1.x scanned for Kubernetes API servers and database
# listeners, and handed a 2.x scan request it would probe nothing, complete green and
# report zero findings — indistinguishable from a clean network. The dashboard refuses
# to queue for a 1.x agent (api/agent.queue_discovery), which is why the major matters
# and why the lease body reports it on every poll rather than only at enrolment.
# 2.1 added `dashboard_secret`: the credential is fetched per job from the dashboard and
# opened with `open_sealed`, so nothing sensitive sits in connections.yaml. A 2.0 agent
# does not know the key and would fall through to a local password the operator has just
# deleted — sending an empty one — so the dashboard refuses to QUEUE for an agent below
# this (agent_service.supports_dashboard_secret) rather than let it fail against the
# hypervisor, where an empty password reads as a wrong one and retries risk a lockout.
# 2.2 added `password_sealed` / `client_secret_sealed`: a credential the customer keeps on
# THIS host, encrypted against a key in the state volume rather than sitting in their YAML
# as text. Deliberately NOT gated from the dashboard, and it is worth knowing why the
# asymmetry is correct rather than an omission — `dashboard_secret` could be gated because
# the dashboard holds that credential and therefore knows the connection uses it, whereas a
# sealed value exists only in the customer's own file and the dashboard cannot see it at
# all. What replaces the gate: `seal` ships in the same image that reads the key, so a
# sealed value cannot be produced by a build that would ignore it; and `_secret_for` now
# REFUSES a connection with no credential instead of sending an empty password, which is
# the failure an ungated old agent would otherwise produce.
# 2.3 added `agent_ansible`: Config Management executed on THIS host, in a one-shot sibling
# container, against a VM or database the dashboard has no route to. Gated from the
# dashboard (agent_service.supports_ansible) because an older agent has no such entry in
# HANDLERS and would refuse the job by name — a refusal that lands in Live Output, where it
# reads as a policy.yaml problem and sends the operator to edit the wrong file.
# Two things about this release are load-bearing rather than incidental:
#   * The signed job envelope carries FOUR SCALARS and no playbook. Executable content is
#     never merely signed; it arrives sealed, from /jobs/{id}/ansible-bundle, bound by AAD
#     to this agent, this job and this endpoint.
#   * The agent renders the Ansible inventory ITSELF from those four scalars, and refuses
#     any `ansible_*` extra var. A dashboard-supplied inventory could set
#     `ansible_connection: local`, which would run the operator's playbook inside the runner
#     container on this network instead of against the target it names.
# 2.7 added `dashboard_secret: true` on a shares.yaml entry: the SMB password is fetched
# per job from the dashboard, sealed, exactly as a connection's is. Gated from the dashboard
# (agent_service.supports_share_secret) whenever it holds that password, because an older
# agent ignores the key and offers the file server whatever password is left in
# shares.yaml — or none.
# 2.12 added Kubernetes work for an agent the dashboard deployed and OWNS: the `agent_k8s`
# handler (a closed set of kubectl/helm steps — apply, delete, helm upgrade, helm
# uninstall — whose argv this agent builds; no step names a command) and the `k8s` run kind
# of Config Management. Both need a `k8s:` policy block whose image is pinned BY DIGEST, and
# both receive a cluster-admin kubeconfig, sealed to this agent, this job and the cluster's
# API endpoint. The dashboard sends either only to an agent it deployed, SPIRE-attested,
# with Kubernetes work allowed on its host (k8s_executor_service); a customer-hosted agent
# never gets one, whatever its policy says.
# 2.20 signs with ML-DSA-65 beside Ed25519 once the dashboard asks for it, and then refuses a
# job envelope that lacks the second signature. Nothing else changed on the wire.
# 2.21 takes a new dashboard signing key without enrolling again, on a statement signed by the
# one it has, and says on every lease which one it trusts.
# The PATCH digit exists so a host can be told apart from itself. Every gate here and in
# agent_service compares (major, minor) only, so bumping it changes no behaviour anywhere —
# what it changes is that the Agents page can answer "did this host actually pick up the
# fix?". 2.5.0 shipped twice: once before the NanoCpus clamp and once after, and a POV
# broker running the earlier one failed identically while reporting the same string as the
# build that fixed it. A behaviour change the fleet cannot see is a behaviour change nobody
# can confirm arrived, so bump this whenever the agent's behaviour moves.
AGENT_VERSION = "2.21.0"

log = logging.getLogger("agent")

# ── Configuration ─────────────────────────────────────────────────────────────

DASHBOARD_URL = (os.environ.get("DASHBOARD_URL") or "").rstrip("/")
ENROLLMENT_CODE = os.environ.get("AGENT_ENROLLMENT_CODE", "").strip()
# Preferred over the variable above. An env var is baked into the container's config and
# stays readable via `docker inspect` for the container's whole life, long after the code
# has been spent; a mounted file leaves nothing durable in Docker's metadata and can be
# deleted the moment enrolment succeeds.
ENROLLMENT_CODE_FILE = os.environ.get("AGENT_ENROLLMENT_CODE_FILE", "").strip()
# SPIRE attestation (opt-in). A file holding a JWT-SVID whose audience is
# <dashboard>/api/agent/attest, kept fresh by a SPIRE sidecar (spiffe-helper in
# examples/remote-agent/docker-compose.spire.yml). Set, the agent attests at every start
# with a key that lives only in this process's memory, and never reads or writes
# identity.json. Unset, nothing changes: enrolment code and identity.json, as always.
SPIFFE_JWT_FILE = os.environ.get("AGENT_SPIFFE_JWT_FILE", "").strip()
# SPIRE mode (2.11): attest again every this many hours while running, with a fresh key,
# so a long-running agent does not keep one key for weeks. Only between jobs: new leases
# wait for running jobs to finish first, up to REATTEST_MAX_WAIT_S. 0 turns it off (a
# restart still attests). Reported on the lease, so the dashboard can flag an agent that
# stopped rotating.
try:
    REATTEST_HOURS = max(0.0, float(os.environ.get("AGENT_REATTEST_HOURS", "24")))
except ValueError:
    REATTEST_HOURS = 24.0
REATTEST_MAX_WAIT_S = 900
STATE_DIR = os.environ.get("AGENT_STATE_DIR", "/var/lib/dashboard-agent")
# Lifecycle control (agent 2.10). A volume shared with the updater container
# (runners/agent-updater), the ONLY channel between the two: the agent writes a request,
# the updater writes its status, and a successor writes `ready`. The updater holds the
# Docker socket and verifies the image signature; the agent never touches either. Unused
# unless policy.yaml enables `upgrades:`.
CONTROL_DIR = os.environ.get("AGENT_CONTROL_DIR", "/var/lib/dashboard-agent-control")
POLICY_FILE = os.environ.get("AGENT_POLICY_FILE", "/etc/dashboard-agent/policy.yaml")
CA_BUNDLE = os.environ.get("AGENT_CA_BUNDLE", "").strip()
INSECURE_TLS = os.environ.get("AGENT_INSECURE_TLS", "").strip() in ("1", "true", "yes")
# "audit" logs in full what it WOULD do and executes nothing. Run this for a couple of
# weeks and diff intent against policy before letting it act — in practice this is what
# gets an agent approved by a security team.
MODE = (os.environ.get("AGENT_MODE") or "normal").strip().lower()
# Ports a hypervisor MANAGEMENT endpoint listens on. Mirrors agent_job_meta
# _DEFAULTS["ports"] server-side; both sides clamp, for the two different reasons
# that module documents.
_PORT_DEFAULTS = {"vmware": [443], "proxmox": [8006], "nutanix": [9440],
                  "xcpng": [443], "winrm": [5985, 5986],
                  # Directories (2.8): LDAP and LDAPS. Never part of an "all" sweep, which
                  # stays the hypervisor sweep it has always been — see run_discovery.
                  "directory": [389, 636]}
_HYPERVISOR_FAMILIES = ("vmware", "proxmox", "nutanix", "xcpng", "winrm")

_IDENTITY_FILE = os.path.join(STATE_DIR, "identity.json")
_HTTP_TIMEOUT = 30
_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_FINDINGS = 200


class AgentFatal(Exception):
    """Misconfiguration the operator has to fix; the process exits rather than
    spinning in a crash loop that hides the message."""


class PolicyRefusal(Exception):
    """The agent declined the work. Reported back as a job failure, and logged
    locally in full — the local log is the audit record the dashboard cannot edit."""


class RunFailure(Exception):
    """The work was permitted, was started, and failed. Reported back VERBATIM.

    Distinct from :class:`PolicyRefusal` because the two send an operator to opposite
    places. A refusal means this agent said no and the fix is in policy.yaml; a run failure
    means policy said yes, the runner started, and the playbook or the Engine is what broke
    — the fix is in the play or on the target. Rendering the second as "Agent policy
    refused: ansible-playbook exited 2" is the specific confusion this type exists to stop:
    it sends someone hunting for a rule that never fired, and the error line is the ONLY
    text a failed job row renders, so there is nothing else to correct the impression.
    """


class Throttled(Exception):
    """The dashboard answered 429 and said when to come back.

    Distinct from ``requests.RequestException`` so the retry uses the interval the server
    asked for rather than this process's own doubling — and distinct from ``AgentFatal``
    because being asked to slow down is not a reason to exit.
    """

    def __init__(self, retry_after: float):
        self.retry_after = max(1.0, float(retry_after))
        super().__init__(f"throttled for {self.retry_after:.0f}s")


# ── Moved to local_secrets.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .local_secrets import (  # noqa: E402,F401
    LOCAL_PURPOSE_PASSWORD,
    LOCAL_PURPOSE_PS_CLIENT,
    LOCAL_SEAL_PREFIX,
    LOCAL_SEAL_VERSION,
    LocalSealError,
    PS_CLIENT_FILE,
    PasswordSafe,
    _LOCAL_CIPHER_INFO,
    _LOCAL_KEYID_INFO,
    _LOCAL_KEY_BYTES,
    _LOCAL_NONCE_BYTES,
    _SEAL_USAGE,
    _generate_local_key,
    _key_id,
    _local_derive,
    _read_secret_file,
    _refuse_sealed_in_the_wrong_place,
    _seal_command,
    _secret_file_undecodable,
    bundle_ref,
    enrollment_code,
    k8s_ref,
    local_seal,
    local_seal_aad,
    local_unseal,
    looks_locally_sealed,
    ps_seal_host,
    seal_host_key,
)


def _retry_after_seconds(resp, default: float) -> float:
    """The server's ``Retry-After`` in seconds, or ``default``.

    Only the delta-seconds form is handled, because that is the only form this dashboard
    sends. An HTTP-date would fall through to the default rather than being parsed
    wrongly, which is the safe direction to be wrong in.
    """
    try:
        return max(1.0, float(int((resp.headers.get("Retry-After") or "").strip())))
    except (TypeError, ValueError):
        return default


# ── Moved to client.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .client import (  # noqa: E402,F401
    ATTEST_PROOF_CONTEXT,
    Dashboard,
    HEADER_AGENT_ID,
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_SIGNATURE_PQ,
    HEADER_TIMESTAMP,
    KEYS_KIND,
    PQ_CONTEXT,
    SEAL_ALG,
    SEAL_ALG_PQ,
    SEAL_INFO,
    SEAL_INFO_PQ,
    SEAL_NONCE_BYTES,
    SEAL_VERSION,
    SEAL_VERSION_PQ,
    SPIRE_LOCKOUT_HINT,
    SealError,
    _ATTEST_PATIENCE_S,
    _HELD_LOCK,
    _JOB_CONTEXT,
    _MLKEM_SEED_BYTES,
    _PQ_RETRY_S,
    _PQ_SETTLE_S,
    _SEAL_KEY_BYTES,
    _SEAL_PQ_PRIVATE_BYTES,
    _SVID_WAIT_HINT_S,
    _new_keypair,
    _new_keypair_pq,
    _open_sealed_pq,
    _parse_jwt_file,
    _public_pq,
    _seal_b64,
    _sealed_payload,
    _wait_for_new_token,
    canonical_request,
    generate_reply_keypair,
    generate_reply_keypair_pq,
    key_id,
    open_sealed,
    read_jwt_svid,
    seal_aad,
    seal_context,
    serialize,
)


# ── Locally sealed credentials (a secret this host keeps, but not in cleartext) ─
#
# For the customer who will not move a credential to the dashboard — that being the
# point of an on-prem agent for them — but does not want it sitting in a YAML file as
# text. `seal` encrypts one value against a key in this container's state volume and
# prints it; the operator pastes the result into `password_sealed:` and deletes the
# plaintext. `_secret_for` opens it per job.
#
# BE PRECISE ABOUT WHAT THIS DEFENDS AGAINST, because docs/platform/spiffe/remote-agents.md argues the
# opposite for identity.json and both statements have to stay true. This is NOT
# protection from root on this host: the key is on the same machine, which is unavoidable
# for a process that must restart unattended. What it protects is the file TRAVELLING.
# connections.yaml is authored, edited, versioned and copied — into a git repo, an
# Ansible role, a runbook, a support ticket, a screenshot, a backup — and identity.json
# is not. The key lives in the state volume, which none of those copies carry, so a copy
# of the config is worthless anywhere else.
#
# The AAD binds the connection's HOST, for the same reason `seal_aad` binds `ref`.
# HypervisorConnections.load() runs per job, so an edit takes effect with no restart and
# without Docker access; unbound, somebody who can write connections.yaml but not read
# the state volume could move a sealed vCenter password onto an entry whose host they
# control, with verify_ssl: false, and read the plaintext off the next sync. The cost is
# that changing `host` means re-sealing, and the refusal below says so.
#
# The KEY is what stays here: its file, its cache, the state-volume checks and `local_key`,
# because tests set them on the package. Sealing and opening values with it (`local_seal`,
# `local_unseal`, the `seal` subcommand) moved to local_secrets.py.

_LOCAL_KEY_FILE =os.path.join(STATE_DIR, "sealing.key")
_MOUNTINFO = "/proc/self/mountinfo"
# Lab escape hatch, in the shape of AGENT_INSECURE_TLS: seal against a key that will not
# survive the container. Case-sensitive for the same reason.
SEAL_EPHEMERAL_OK = os.environ.get(
    "AGENT_SEAL_EPHEMERAL_KEY_OK", "").strip() in ("1", "true", "yes")

# Read once per process. `_secret_for` has thirteen call sites and `_vmrest` reaches it on
# EVERY HTTP call — the same fact that made JobSecrets.dashboard_secret memoise — so an
# uncached read is one file open per API request. A module-level global is right here and
# not the usual per-worker hazard: the agent is a single process, not `gunicorn -w 2`.
_LOCAL_KEY_CACHE: Optional[bytes] = None


# The kubeconfig user fields that are credentials. Everything else — server URLs, names,
# the CA — is what a kubectl error message prints, and redacting it would hide the cause.
_KUBECONFIG_SECRET_FIELDS = ("token", "password", "client-key-data",
                             "client-certificate-data")


def kubeconfig_secrets(text: str) -> list:
    """The credential values in a kubeconfig, for redaction. Tolerant: an unparseable one
    yields nothing here, and kubectl reports it."""
    try:
        doc = yaml.safe_load(text) if text else None
    except yaml.YAMLError:
        return []
    out = []
    for entry in (doc or {}).get("users") or [] if isinstance(doc, dict) else []:
        user = (entry or {}).get("user") if isinstance(entry, dict) else None
        for key in _KUBECONFIG_SECRET_FIELDS:
            value = (user or {}).get(key) if isinstance(user, dict) else None
            if isinstance(value, str) and len(value) >= 8:
                out.append(value)
    return out


def _state_dir_is_ephemeral() -> bool:
    """Whether a key written to STATE_DIR would die with this container.

    Two questions, because neither alone is the one that matters. ``st_dev`` against ``/``
    answers *"is this a different filesystem from the container's own layer"*, which catches
    the common case — no volume mounted at all. It does not answer *"will it still be there
    tomorrow"*: a ``--tmpfs`` mount is a different device and is gone on exit, and losing the
    key is unrecoverable, since the operator has been told to delete the plaintext. So the
    fstype is checked too.

    **Stat the directory, never a file inside it.** On overlayfs a non-directory inode can
    report the *lower* layer's ``st_dev``, which is the whole reason ``xino`` exists — so
    stat'ing ``sealing.key`` would sometimes report the image layer and conclude the opposite
    of the truth.

    ``st_dev`` is the primary check rather than ``/proc/self/mountinfo`` because it needs no
    parsing and cannot get the subdirectory-of-a-mount case wrong: with
    ``-v vol:/data -e AGENT_STATE_DIR=/data/agent`` the subdirectory inherits the volume's
    device, whereas an exact-match on mountinfo would report no mount. (A longest-prefix
    match on mountinfo would get that right too — this is a simplicity argument, not a
    correctness one.) The fstype lookup below *does* use mountinfo, with a longest-prefix
    match, and fails **open**: a wrong refusal here blocks a legitimate operator, which is
    the more expensive direction to be wrong in.
    """
    try:
        if os.stat(STATE_DIR).st_dev != os.stat("/").st_dev:
            # realpath here rather than inside _mount_fstype: symlink resolution is an OS
            # question and belongs with the stat calls, while the parser below is pure.
            return _mount_fstype(os.path.realpath(STATE_DIR)) in ("tmpfs", "ramfs")
        return True
    except OSError:
        return False  # cannot tell — never block on a question we could not answer


def _mount_fstype(path: str) -> str:
    """The filesystem type backing ``path``, or ``""`` when it cannot be determined.

    Longest-prefix match over ``/proc/self/mountinfo``, which is the only place a container
    can see this. Absent or unparseable — a non-Linux host, a restricted ``/proc`` — returns
    ``""``, and every caller treats that as "no objection".

    Takes an already-resolved path and normalises it with ``posixpath``, never
    ``os.path`` — mount points are POSIX whatever the interpreter is running on, and
    ``os.path`` on Windows rewrites ``/var/lib`` as ``C:\\var\\lib``, so every comparison
    here would silently fail to match. That is only reachable from a test, since ``_MOUNTINFO``
    does not exist on Windows, and a test that can only pass on one platform is the thing
    ``tests/test_open_encoding.py`` exists to stamp out.

    The source path is a module constant rather than a literal so a test can drive the parser
    against a real mountinfo fixture; there is nowhere else this file runs.
    """
    try:
        with open(_MOUNTINFO, encoding="utf-8") as fh:
            entries = fh.read().splitlines()
    except OSError:
        return ""
    target = posixpath.normpath(path)
    best_len, best_type = -1, ""
    for line in entries:
        head, sep, tail = line.partition(" - ")
        fields = head.split()
        if not sep or len(fields) < 5 or not tail.split():
            continue
        point = fields[4]
        if (target == point or target.startswith(point.rstrip("/") + "/")) \
                and len(point) > best_len:
            best_len, best_type = len(point), tail.split()[0]
    return best_type


def local_key(*, create: bool = False) -> bytes:
    """The sealing key file's bytes — created on first use by ``seal``, then only read.

    Not the AES key: that and the fingerprint are both HKDF'd out of this under separate
    labels. See ``_LOCAL_CIPHER_INFO``.

    ``create`` is False on every job path on purpose. An agent that generated a key
    because it could not find one would turn "the wrong volume is mounted" into a silent
    new key and a pile of values it can no longer open; a refusal naming the file is the
    useful answer.

    Cached for the life of the process, which is right for one agent on one volume but means
    redirecting ``_LOCAL_KEY_FILE`` does nothing until the cache is cleared — worth knowing
    if you are writing a test.
    """
    global _LOCAL_KEY_CACHE
    if _LOCAL_KEY_CACHE is not None:
        return _LOCAL_KEY_CACHE

    try:
        text = _read_secret_file(_LOCAL_KEY_FILE)
    except FileNotFoundError:
        if not create:
            raise LocalSealError(
                f"a sealed value needs the sealing key, and there is none at "
                f"{_LOCAL_KEY_FILE}. That path is the state volume — check the agent is "
                f"running with the same -v the value was sealed with, and that the volume "
                f"has not been recreated.")
        text = _generate_local_key()
        if not text:
            # Another process won the O_EXCL race. Re-read inside its own guard, so a
            # surprise here still arrives as a LocalSealError rather than a raw chained
            # traceback thrown from inside an except block.
            try:
                text = _read_secret_file(_LOCAL_KEY_FILE)
            except (OSError, ValueError) as exc:
                raise LocalSealError(
                    f"another process created {_LOCAL_KEY_FILE} at the same moment and it "
                    f"cannot be read back ({exc}). Run this again.")
    except ValueError:
        raise LocalSealError(_secret_file_undecodable("the sealing key",
                                                     _LOCAL_KEY_FILE))
    except OSError as exc:
        raise LocalSealError(
            f"cannot read the sealing key at {_LOCAL_KEY_FILE} ({exc}). The container "
            f"runs as uid 10001 and the file is mode 0600, so a key owned by another user "
            f"is unreadable inside it.")

    try:
        key = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise LocalSealError(
            f"{_LOCAL_KEY_FILE} is not base64. It should be one line holding "
            f"{_LOCAL_KEY_BYTES} base64-encoded random bytes.") from exc
    if len(key) != _LOCAL_KEY_BYTES:
        raise LocalSealError(
            f"{_LOCAL_KEY_FILE} decodes to {len(key)} bytes, not {_LOCAL_KEY_BYTES}. If "
            f"nothing has been sealed with it yet, delete it and seal again; if something "
            f"has, restore the file — a truncated key cannot open it.")
    _LOCAL_KEY_CACHE = key
    return key


# ── Policy ────────────────────────────────────────────────────────────────────

_DESKTOP_KERNEL_MARKERS = ("microsoft", "wsl", "linuxkit")


def _in_docker_desktop_vm() -> bool:
    """Whether this container's kernel is a Docker Desktop / WSL2 Linux VM.

    ``/proc/version`` names the kernel the container shares with whatever is running it,
    which is about the only thing a container can learn about its host without asking.
    Docker Desktop brands both of its backends: ``-microsoft-standard-WSL2`` on the WSL2
    one and ``-linuxkit`` on the Hyper-V one (and on macOS). Neither VM has SELinux and
    neither can, so where this is true every ``chcon`` instruction is not merely unhelpful
    but impossible — and the real cause of an unreadable bind mount is file sharing.

    ``False`` is the safe answer, which is why every failure path returns it: it produces
    the message that names both causes rather than the one that names the wrong cause, so
    a mis-detection costs a longer message and never a misleading one.
    """
    try:
        with open("/proc/version", encoding="utf-8", errors="replace") as fh:
            version = fh.read().lower()
    except OSError:
        return False
    return any(marker in version for marker in _DESKTOP_KERNEL_MARKERS)


# ── Moved to policy.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .policy import (  # noqa: E402,F401
    ANSIBLE_MAX_CONCURRENT_CEILING,
    Policy,
    _DEFAULT_DENY,
    _DuplicatePolicyKey,
    _PolicyLoader,
    _REPO_RE,
    _UI_ROBOT_VOLUME,
    _expand,
    _policy_unreadable,
    k8s_verify_key,
    parse_k8s,
    parse_ui_robot,
    parse_upgrades,
    parse_verify,
    run_discovery,
)

# The job type that runs in the concurrent slots. Everything else runs one at a time.
CONCURRENT_JOB_TYPE = "agent_ansible"

# The browser robot's own slot (2.18), one at a time, on a worker thread.
ROBOT_JOB_TYPE = "agent_ui_robot"


def _resolve_all(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({i[4][0] for i in infos})


# ── Identity ──────────────────────────────────────────────────────────────────

class Identity:
    def __init__(self, agent_id: str, private_b64: str, dashboard_public: str,
                 audience: str, private_pq: str = "", dashboard_public_pq: str = ""):
        self.agent_id = agent_id
        self.private_b64 = private_b64
        self.dashboard_public = dashboard_public
        self.audience = audience
        # ML-DSA-65 beside each Ed25519 key, exchanged after enrolment by
        # Dashboard.sync_signing_keys. With the dashboard's half held, an envelope that
        # lacks the second signature is refused.
        self.private_pq = private_pq
        self.dashboard_public_pq = dashboard_public_pq
        self.pq_next_try = 0.0

    def sign(self, message: bytes) -> str:
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(self.private_b64))
        return base64.b64encode(key.sign(message)).decode("ascii")

    def sign_pq(self, message: bytes) -> str:
        key = mldsa.MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(self.private_pq))
        return base64.b64encode(key.sign(message, PQ_CONTEXT)).decode("ascii")

    def check_dashboard_keys(self) -> None:
        """ValueError unless the dashboard's public keys are usable ones."""
        Ed25519PublicKey.from_public_bytes(base64.b64decode(self.dashboard_public))
        if self.dashboard_public_pq:
            mldsa.MLDSA65PublicKey.from_public_bytes(
                base64.b64decode(self.dashboard_public_pq))

    def verify_dashboard(self, message: bytes, signature: str, signature_pq: str = "") -> bool:
        """Both signatures, once this agent holds the dashboard's post-quantum key."""
        try:
            key = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(self.dashboard_public))
            key.verify(base64.b64decode(signature), message)
            if self.dashboard_public_pq:
                mldsa.MLDSA65PublicKey.from_public_bytes(
                    base64.b64decode(self.dashboard_public_pq)).verify(
                    base64.b64decode(signature_pq), message, PQ_CONTEXT)
            return True
        except Exception:  # noqa: BLE001 — every failure mode is one answer
            return False

    def save(self) -> None:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        tmp = _IDENTITY_FILE + ".tmp"
        # Create with 0600 from the start rather than chmod-ing after: a private key
        # must never exist world-readable, not even for an instant.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"agent_id": self.agent_id, "private_key": self.private_b64,
                       "dashboard_public_key": self.dashboard_public,
                       "audience": self.audience,
                       "private_key_pq": self.private_pq,
                       "dashboard_public_key_pq": self.dashboard_public_pq}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, _IDENTITY_FILE)

    @staticmethod
    def load() -> Optional["Identity"]:
        try:
            with open(_IDENTITY_FILE, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return None
        try:
            return Identity(data["agent_id"], data["private_key"],
                            data["dashboard_public_key"], data["audience"],
                            data.get("private_key_pq") or "",
                            data.get("dashboard_public_key_pq") or "")
        except KeyError:
            log.warning("identity file is incomplete; re-enrolling")
            return None


# ── Moved to probes.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reads nothing from this module.
from .probes import (  # noqa: E402,F401
    _AD_LEVELS,
    _PVE_SERVER,
    _ROOTDSE_ATTRS,
    _VMWARE_APITYPE,
    _VMWARE_APIVERSION,
    _VMWARE_BUILD,
    _VMWARE_FULLNAME,
    _XAPI_SERVER,
    _ber,
    _ber_int,
    _ber_len,
    _ber_read,
    _cert_cn,
    _cert_issuer,
    _cert_name,
    _connect,
    _dn_to_domain,
    _group,
    _header,
    _https_probe,
    _identify,
    _status,
    classify_rootdse,
    parse_rootdse_response,
    probe_directory,
    probe_hypervisor,
    rootdse_request,
)


# ── Moved to handlers.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .handlers import (  # noqa: E402,F401
    CONNECTIONS_FILE,
    GATEWAY_CONTAINER,
    HypervisorConnections,
    JobSlots,
    _gateway_container_id,
    _kind_matches,
    _remove_gateway,
    run_gateway,
    run_hypervisor,
    run_ui_robot,
)


# ── File shares: the customer's file, not the dashboard's ────────────────────
#
# The same split as connections.yaml above, for the same reason. A storage job names a
# share by the string it has HERE; the agent resolves it to a path locally, and for a UNC
# path supplies the SMB credential locally too. The dashboard stores an agent id and a
# share name and nothing else, so a fully compromised dashboard can ask for a granted
# operation on a share the customer already wrote down, and nothing more.
#
# There is no path field anywhere in an agent_storage envelope. That is what makes
# a UNC path to some other server unreachable rather than merely refused.

SHARES_FILE = os.environ.get("AGENT_SHARES_FILE", "/etc/dashboard-agent/shares.yaml")


# ── Moved to storage.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .storage import (  # noqa: E402,F401
    FileShares,
    _SHARE_EXTENSIONS,
    _SHARE_NAME_RE,
    _share_credential,
    _share_dir,
    _share_is_unc,
    _share_list,
    _share_path,
    _share_read,
    _share_remove,
    _share_root,
    _share_smb_session,
    _share_write,
    run_storage,
)


class JobSecrets(list):
    """The per-job credential context, carried by the `checkins` parameter.

    A ``list`` subclass, which is a liberty taken on purpose. ``_secret_for`` needs a job
    id and a dashboard client, and thirteen call sites across the per-kind sync, power and
    snapshot functions already thread ``checkins`` down to it. Subclassing means
    ``checkins.append(request_id)``, ``_checkin_all(checkins)`` and every one of those
    thirteen signatures stay byte-for-byte unchanged — and, more to the point, so do the
    fourteen tests in ``tests/test_agent_ps_checkout.py`` that pin the precedence chain.
    Rewriting the call shape of the file that *proves* the ordering, in the change that
    adds to the ordering, is the diff you least want to review.

    The alternative, if this ever grates: rename the last parameter to ``ctx`` at all
    thirteen sites and take the test churn.

    One consequence of holding both the credential and the Password Safe request ids on
    one object: taint analysis treats anything read out of it as secret-derived, so a
    request id must not be logged. ``PasswordSafe.checkin`` says the same at the point it
    matters. That is a fair price — a request id has no diagnostic value — but it is a
    real constraint rather than a style preference, so it is written down here too.
    """

    def __init__(self, *, job_id: str = "", dashboard=None, ref: str = ""):
        super().__init__()
        self.job_id = job_id
        self.dashboard = dashboard
        self.ref = ref
        self._fetched: Optional[str] = None

    def dashboard_secret(self, conn: dict) -> str:
        """The credential the dashboard holds for this connection, fetched once per job.

        Memoised because a Workstation job reads the credential on *every* HTTP call —
        `_vmrest` calls `_secret_for` each time — and for a `ps_account://` connection each
        of those would otherwise be another Password Safe request to open and close.
        """
        if self._fetched is not None:
            return self._fetched
        if not self.dashboard or not self.job_id:
            raise PolicyRefusal(
                f"connection {conn.get('name')!r} declares 'dashboard_secret: true', but "
                f"this build cannot fetch a dashboard-held credential outside a leased "
                f"job. Remove the key and configure a local credential, or upgrade the "
                f"agent image.")
        self._fetched = self.dashboard.job_secret(self.job_id, self.ref or
                                                  str(conn.get("name") or ""))
        return self._fetched


def _secret_for(conn: dict, checkins: list = None) -> str:
    """The connection's password, by whichever of the five means it declares.

    Precedence is deliberate: a *remote* source first, because an operator who has moved a
    connection off local storage should not silently keep authenticating with a stale
    literal left in the file underneath it. Then `password_sealed`, for the same reason one
    step down — someone who sealed a value has finished with the plaintext. Then
    `password_file` (so a Docker/Podman secret can be mounted), then an inline `password`.

    ``ps_managed_account`` and ``dashboard_secret`` are the two remote sources and they are
    **mutually exclusive** rather than ordered. They are different authorities — one has
    this agent ask Password Safe directly, the other has the dashboard do it — and there is
    no stale-leftover story that makes silently preferring one over the other kind. Picking
    quietly would leave nobody able to say which credential a job actually used.

    ``password_sealed`` is not a fourth authority; it is the same local credential, not
    written down in the clear. So it is *ordered* against the plaintext forms rather than
    exclusive with them, and a leftover is warned about exactly as it is above.

    When `checkins` is provided, a just-in-time checkout appends its request id so the
    caller can check the credential back in when the job finishes. Without it the
    request simply expires on its own duration — which is safe, just untidy.
    """
    account = conn.get("ps_managed_account")
    sealed = conn.get("password_sealed")
    if conn.get("dashboard_secret"):
        if account:
            raise PolicyRefusal(
                f"connection {conn.get('name')!r} declares both 'ps_managed_account' and "
                f"'dashboard_secret: true'. Those are two different authorities and this "
                f"agent will not choose between them — remove one from connections.yaml "
                f"and restart the agent.")
        for stale in ("password", "password_sealed", "password_file"):
            if conn.get(stale):
                # Warned, not refused, so this matches the rule already in force for
                # `ps_managed_account` over a leftover literal — and warned rather than
                # silent because the operator has left a credential on this host believing
                # they had moved it to the dashboard. A sealed leftover is named too: it is
                # better than plaintext, but it is still a credential here.
                log.warning(
                    "connection %r takes its credential from the dashboard; the %r left "
                    "in connections.yaml is IGNORED and should be deleted",
                    conn.get("name"), stale)
        if not isinstance(checkins, JobSecrets):
            raise PolicyRefusal(
                f"connection {conn.get('name')!r} declares 'dashboard_secret: true', but "
                f"this code path has no job context to fetch it with. This is an agent "
                f"bug — please report it.")
        return _held(checkins, checkins.dashboard_secret(conn))
    if account:
        ps = PasswordSafe.from_file()
        ps.sign_in()
        try:
            request_id, credential = ps.checkout(
                int(account), int(conn.get("ps_duration_minutes") or 30))
        finally:
            ps.sign_out()
        if checkins is not None:
            checkins.append(request_id)
        if not credential:
            raise PolicyRefusal(
                f"connection {conn.get('name')!r}: Password Safe released an empty "
                f"credential for account {account}")
        return _held(checkins, credential)

    if sealed:
        for stale in ("password", "password_file"):
            if conn.get(stale):
                log.warning(
                    "connection %r takes its credential from 'password_sealed'; the %r "
                    "left in connections.yaml is IGNORED and is still plaintext on this "
                    "host — delete it", conn.get("name"), stale)
        try:
            # The connection name goes on the outside only. `what` naming it too produced
            # "connection 'dc1': this 'password_sealed' for connection 'dc1' …".
            return _held(checkins, local_unseal(
                str(sealed), host=str(conn.get("host") or ""),
                purpose=LOCAL_PURPOSE_PASSWORD, what="'password_sealed'"))
        except LocalSealError as exc:
            raise PolicyRefusal(f"connection {conn.get('name')!r}: {exc}")

    path = conn.get("password_file")
    if path:
        try:
            secret = _read_secret_file(path)
        except ValueError:
            raise PolicyRefusal(
                f"connection {conn.get('name')!r}: "
                + _secret_file_undecodable("password_file", str(path)))
        except OSError as exc:
            raise PolicyRefusal(
                f"connection {conn.get('name')!r}: cannot read password_file {path}: {exc}")
        _refuse_sealed_in_the_wrong_place(
            secret, what=f"the contents of password_file {path}",
            belongs_in="password_sealed", name=str(conn.get("name") or ""))
        return _held(checkins, secret)

    literal = str(conn.get("password") or "")
    _refuse_sealed_in_the_wrong_place(
        literal, what="'password'", belongs_in="password_sealed",
        name=str(conn.get("name") or ""))
    if not literal:
        # Never an empty string. This used to fall through to `""`, which the hypervisor
        # answers as "wrong username or password" — so a connection that simply declares no
        # credential looks like a bad one, and on the inventory sync schedule it retries
        # until the service account locks out. It is also the shape an agent too old to
        # know `password_sealed` would produce against a file that only declares it, which
        # is what stands in for a dashboard-side version gate that cannot exist here: the
        # dashboard never sees the sealed value, so it has nothing to gate on.
        raise PolicyRefusal(
            f"connection {conn.get('name')!r} declares no credential — none of "
            f"'dashboard_secret', 'ps_managed_account', 'password_sealed', "
            f"'password_file' or 'password' is set on it in connections.yaml. Refusing "
            f"rather than sending an empty password, which the endpoint would report as a "
            f"wrong one and which repeats on every sync until the account locks out. If "
            f"this agent image predates 'password_sealed' (2.2.0), that is the likely "
            f"cause: pull a newer chrweav/dashboard-agent and restart.")
    return _held(checkins, literal)


def _held(checkins, secret: str) -> str:
    """Register a credential for outbound redaction, then hand it back.

    Every source goes through this, not just the dashboard fetch. ``hold_secret`` used to
    have exactly one caller — ``Dashboard.job_secret`` — so a credential from a local file
    or a Password Safe checkout was *not* scrubbed, and a hypervisor that echoes it into an
    error string could carry it into a job log the dashboard stores and renders. Sealing a
    value and then leaking it that way would defeat the point.

    Guarded because ``checkins`` is legitimately ``None`` or a bare ``list`` at several call
    sites — and in tests — and because ``hold_secret`` lives on the dashboard client, which
    is the thing that owns the outbound direction.
    """
    if isinstance(checkins, JobSecrets) and checkins.dashboard:
        checkins.dashboard.hold_secret(secret)
    return secret


def _checkin_all(request_ids: list) -> None:
    """Return every credential this job checked out. Best effort by design."""
    if not request_ids:
        return
    try:
        ps = PasswordSafe.from_file()
        ps.sign_in()
        try:
            for request_id in request_ids:
                ps.checkin(request_id)
        finally:
            ps.sign_out()
    except Exception:  # noqa: BLE001 — a failed check-in must not fail a finished job
        log.warning("could not check %d Password Safe credential(s) back in",
                    len(request_ids))


def _conn_endpoint(conn: dict, default_port: int) -> tuple:
    host = str(conn.get("host") or "")
    if not host:
        raise PolicyRefusal(f"connection {conn.get('name')!r} has no host")
    try:
        port = int(conn.get("port") or default_port)
    except (TypeError, ValueError):
        port = default_port
    return host, port


def _hv_request(conn: dict, method: str, url: str, *, headers=None, body=None,
                timeout: float = 60.0):
    """One HTTPS call to a hypervisor management API, using only the stdlib.

    No new dependency: Prism v3, Proxmox's /api2/json and the vSphere Automation REST
    API are all plain JSON over HTTPS, and XCP-ng's XAPI is stdlib xmlrpc. Fattening
    the agent image with pyVmomi/proxmoxer would trade the two image-audit tests — which
    ARE the security argument, in executable form — for a capability REST already gives.

    Verification follows the connection's own `verify_ssl`, unlike the discovery probe:
    this one carries a credential, so trusting an unverified certificate is a real
    interception risk rather than an identification detail.
    """
    parsed = urlparse(url)
    context = ssl.create_default_context()
    if not conn.get("verify_ssl"):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    payload = json.dumps(body).encode() if body is not None else None
    request = _urlrequest.Request(url, data=payload, method=method)
    request.add_header("Accept", "application/json")
    if payload is not None:
        request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with _urlrequest.urlopen(request, timeout=timeout, context=context) as resp:
            raw = resp.read()
    except _urlerror.HTTPError as exc:
        # The code is carried on the exception as well as in the message: a caller that
        # can explain one particular status (see _power_vsphere and VMware Tools) should
        # not have to parse the sentence back apart to find out which one it got.
        refusal = PolicyRefusal(
            f"{parsed.hostname} answered {exc.code} for {method} {parsed.path}")
        refusal.status = exc.code
        raise refusal from exc
    except (OSError, ssl.SSLError) as exc:
        raise PolicyRefusal(f"could not reach {parsed.hostname}: {exc}")
    try:
        return json.loads(raw.decode("utf-8", "replace")) if raw else {}
    except ValueError:
        return {}


def _check_endpoint(policy: "Policy", host: str, port: int,
                    connection_ref: str = "") -> None:
    """The policy gate, on the RESOLVED address — same rule as a discovery probe.

    Matching the resolved IP rather than the name is what stops DNS rebinding: a name
    that resolves inside the allowed range when checked and elsewhere when connected.

    One exception, and only here: a connection whose policy entry sets `allow_loopback`
    may reach a loopback address. `Policy.check` — which every discovery probe goes
    through — is untouched and still refuses loopback unconditionally. The port needs no
    separate allow-listing because it comes from the operator's own connections.yaml,
    not from anything the dashboard sent.
    """
    addresses = _resolve_all(host)
    if not addresses:
        raise PolicyRefusal(f"{host} does not resolve")
    loopback_ok = policy.allows_loopback(connection_ref)
    for addr in addresses:
        try:
            if loopback_ok and ipaddress.ip_address(addr).is_loopback:
                continue
        except ValueError:
            pass
        policy.check(addr, port)


# ── Moved to hypervisor_sync.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .hypervisor_sync import (  # noqa: E402,F401
    _SYNC,
    _VMREST_MEDIA,
    _VMREST_POWER,
    _power_workstation,
    _proxmox_guest_ips,
    _proxmox_tag_list,
    _sync_nutanix,
    _sync_proxmox,
    _sync_vsphere,
    _sync_workstation,
    _sync_xcpng,
    _vmrest,
    _vmrest_guest_os,
    _vmrest_name,
    _vsphere_guest_identity,
)

# ── Moved to hypervisor_actions.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .hypervisor_actions import (  # noqa: E402,F401
    SIBLING_LABEL,
    SNAPSHOT_NAME_PREFIX,
    _MAX_TAGS,
    _POWER,
    _POWER_IMPL,
    _SET_TAGS_IMPL,
    _SIBLING_KINDS,
    _SNAPSHOT_IMPL,
    _TAG_RE,
    _demux,
    _demux_frames,
    _power_nutanix,
    _power_proxmox,
    _power_vsphere,
    _power_xcpng,
    _run_sibling,
    _run_verb,
    _set_tags_proxmox,
    _sibling_env,
    _snapshot_name,
    _snapshot_nutanix,
    _snapshot_proxmox,
    _snapshot_vsphere,
    _snapshot_xcpng,
    _via_sibling,
    sweep_orphans,
)


# ── The sibling runner ────────────────────────────────────────────────────────
#
# Hyper-V (WinRM/NTLM) and bare ESXi (SOAP) are the two transports this agent cannot
# carry itself. Rather than fatten the image — the four-dependency rule is the security
# argument, in executable form, and two tests enforce it — those two run in a one-shot
# container that exits when the work is done. The supervisor stays inert.
#
# THE COST, STATED PLAINLY: launching a container needs the Docker socket, and the
# socket is root on the host. It is NOT mounted by the default deployment, whose compose
# file still promises it launches nothing; it lives in a separate opt-in overlay. So the
# capability needs three independent parties to agree — the dashboard grants the job
# type, the customer's policy.yaml enables the runner and names its image, and the host
# operator physically mounts the socket. Withhold any one and nothing happens.
#
# The Engine API is spoken with the standard library: http.client over an AF_UNIX
# socket, about sixty lines. Adding the `docker` SDK would put a package the audit tests
# ban into the image to do something they already cover.

DOCKER_SOCKET = os.environ.get("AGENT_DOCKER_SOCKET", "/var/run/docker.sock")


class _UnixHTTP(http_client.HTTPConnection):
    """HTTPConnection that dials a unix socket instead of a host:port."""

    def __init__(self, path: str, timeout: float = 60.0):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _engine(method: str, path: str, body=None, timeout: float = 60.0,
            raw: bool = False):
    """One Docker Engine API call. Returns (status, parsed-or-raw-body).

    `raw=True` hands back the response bytes undecoded, and the container log stream is
    the one caller that needs it. Its 8-byte frame headers carry the payload length as a
    big-endian int32 — binary, not text — so the decode below turns any length byte >=
    0x80 into U+FFFD, and re-encoding then yields three bytes where the frame had one.
    That shifts every subsequent frame boundary and destroys the stream. It is not a rare
    edge: it corrupts half of all payload sizes, and it cost a whole class of runner
    result its error message (see the note in _run_sibling).
    """
    conn = _UnixHTTP(DOCKER_SOCKET, timeout=timeout)
    try:
        payload = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if payload else {}
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
    except OSError as exc:
        # EACCES is a different fault from ENOENT and has a different fix, so it does not
        # get the "needs it mounted" line. A socket that is mounted and unopenable produces
        # exactly the same PolicyRefusal on the job as one that is absent, and telling an
        # operator to go and mount the thing already sitting in front of them costs the
        # afternoon: the POV Gateway was debugged as a mounting problem for that reason.
        if getattr(exc, "errno", None) in (errno.EACCES, errno.EPERM):
            # getattr because this module is imported by tests on Windows, where os.getuid
            # does not exist. The uid is the useful half of the diagnosis, so it is worth
            # reporting when it can be had rather than dropping it for both platforms.
            _getuid = getattr(os, "getuid", None)
            whoami = f"uid {_getuid()}" if _getuid else "a non-root user"
            raise PolicyRefusal(
                f"the Docker socket at {DOCKER_SOCKET} is mounted but this process cannot "
                f"open it: {exc}. This agent runs as {whoami}, and a socket owned "
                f"root:docker mode 0660 is unopenable without that group — add the "
                f"socket's group to the container (`--group-add <gid of the socket>`), or "
                f"mount a rootless socket this user owns. Mounting it again will not help.")
        raise PolicyRefusal(
            f"cannot reach the Docker socket at {DOCKER_SOCKET}: {exc}. The sibling "
            f"runner needs it mounted — see docker-compose.sibling.yml.")
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    if raw:
        return resp.status, data
    try:
        return resp.status, json.loads(data.decode("utf-8", "replace")) if data else {}
    except ValueError:
        return resp.status, data.decode("utf-8", "replace")


# ── The Ansible sibling: streamed, cancellable, one-shot ──────────────────────
#
# A hypervisor operation is one API call whose whole result is a line of JSON. An Ansible
# run is minutes of human-readable output an operator watches, so it needs a different
# shape: follow the log stream, forward lines as they arrive, and be killable. That is why
# this lives beside `_run_sibling` rather than inside it — the hypervisor path is correct as
# it is, and bending it to do both would put a `follow` flag through code where the failure
# mode is a corrupted stream.

# Where the run's files are extracted, and a VOLUME rather than a directory in the image.
# Both halves of that were found the hard way against a real dockerd:
#
#   NOT under /tmp, because the tmpfs below is mounted over /tmp when the container starts,
#   which shadows anything placed there beforehand and takes it away with no diagnostic
#   whatsoever.
#
#   A volume, because `PUT /containers/<id>/archive` is refused outright — 400 "container
#   rootfs is marked read-only" — on any container whose HostConfig sets ReadonlyRootfs,
#   unless the extract destination resolves INTO a mount. The daemon decides that from
#   HostConfig alone, so "put the files in before it starts" does not get around it.
#
# A tmpfs mount here would take the PUT and pass every test, and then lose the files: the
# tmpfs is mounted empty at start, over the top of what was just extracted. It has to be a
# volume, which the daemon mounts for the extract as well and which therefore survives.
# Anonymous, so the `?force=1&v=1` removals below take it away with the container.
#
# Must match agent_ansible_bundle.JOB_DIR on the dashboard.
_JOB_DIR = "/opt/job"

# Every value is a CONSTANT. `run_kind` selects the image (from policy) and nothing else, so
# no HostConfig field is derived from anything the dashboard sends — the property
# tests/test_agent_sibling_runner.py::test_no_hostconfig_field_comes_from_the_job asserts.
#
# Each number is here for a reason a real run found:
#   Memory      256 MB SIGKILLs ansible-core before it prints anything — the controller alone
#               is ~150-200 MB once requests/cryptography/pywinrm are imported, and every
#               forked worker dirties copy-on-write pages immediately. MemorySwap equal to it
#               makes the limit a limit rather than an invitation to thrash.
#   PidsLimit   threads count against the pids cgroup, and a run is ansible + N forks + a
#               persistent ansible-connection per host + ssh/sshpass.
#   Tmpfs       the playbook and key fit in 16 MB; ansible's assembled AnsiballZ_* module
#               payloads do not.
#   LogConfig   NOT optional. `GET /logs` answers 501 when the container's logging driver is
#               not file-based, and journald is the default on RHEL, Fedora, Rocky and Alma —
#               so without this the whole feature is dead on those hosts, reported as "the
#               runner produced no output". The rotation is free for a streaming reader.
#
# `NanoCpus` is NOT in the dict below, and it is the one field that cannot be: see
# `_ansible_nano_cpus`. It is still not derived from the job — the host's own CPU count is
# a fact about this machine, which is the same class of input as `policy.ansible_network`
# and the opposite of anything the dashboard sends.
_ANSIBLE_MEMORY = 1024 * 1024 * 1024
_ANSIBLE_HOSTCONFIG = {
    "AutoRemove": False,        # the log stream and /wait both outlive the container
    "Binds": [],               # no bind mount: nothing of this host is exposed to a run
    # The job dir, and the only writable thing besides /tmp. Anonymous — no Source, so
    # there is still no host path here for a job to influence. See _JOB_DIR above for why
    # the archive PUT does not work without it.
    "Mounts": [{"Type": "volume", "Target": _JOB_DIR}],
    "Privileged": False,
    "CapDrop": ["ALL"],
    "ReadonlyRootfs": True,
    "Tmpfs": {"/tmp": "rw,nosuid,nodev,size=128m,mode=1777"},
    "PidsLimit": 512,
    "Memory": _ANSIBLE_MEMORY,
    "MemorySwap": _ANSIBLE_MEMORY,
    "SecurityOpt": ["no-new-privileges:true"],
    "LogConfig": {"Type": "json-file",
                  "Config": {"max-size": "16m", "max-file": "2"}},
}

# The UI robot's own HostConfig (2.18), a constant like the Ansible one and for the same
# reason: no field of it may come from the job. A browser needs what a playbook does not:
# shared memory (Chromium crashes on Docker's 64 MB /dev/shm default), more memory and /tmp,
# and a read-only mount of the SPIFFE SVID volume. `Mounts` is completed per run with that
# volume, whose NAME comes from policy.yaml and is validated at load, never from the job.
_UI_ROBOT_MEMORY = 2 * 1024 * 1024 * 1024
_UI_ROBOT_UID = 10001  # the SPIFFE helper's uid: the SVID volume is owned by it, mode 0700
_UI_ROBOT_SVID_DIR = "/run/spiffe/jwt"
_UI_ROBOT_HOSTCONFIG = {
    "AutoRemove": False,
    "Binds": [],
    "Mounts": [{"Type": "volume", "Target": _JOB_DIR}],
    "Privileged": False,
    "CapDrop": ["ALL"],
    "ReadonlyRootfs": True,
    "Tmpfs": {"/tmp": "rw,nosuid,nodev,size=512m,mode=1777"},
    "ShmSize": 1024 * 1024 * 1024,
    "PidsLimit": 1024,
    "Memory": _UI_ROBOT_MEMORY,
    "MemorySwap": _UI_ROBOT_MEMORY,
    "SecurityOpt": ["no-new-privileges:true"],
    "LogConfig": {"Type": "json-file",
                  "Config": {"max-size": "16m", "max-file": "2"}},
}

# What a run may have when the host can spare it. A ceiling, never a reservation.
_ANSIBLE_CPUS = 2.0

# What to ask for when the host will not say how many CPUs it has. One CPU is the only
# answer that is valid on every host there is, and an Ansible run is bound by the network
# and the target far more than by the controller, so the cost of being wrong here is small
# and the cost of guessing high is a run that cannot start at all.
_ANSIBLE_CPUS_FALLBACK = 1.0

_host_ncpu_cached = None


def _host_ncpu() -> int:
    """How many CPUs the Docker host has, or 0 if it will not say.

    Read from the Engine rather than from `os.cpu_count()`: this agent is itself a
    container, and a cgroup CPU limit on IT would make the interpreter under-report a host
    that is in fact larger. `NCPU` is the daemon's own view of the machine the sibling will
    actually run on, which is the number the daemon then validates against.

    Cached for the process's lifetime. A host does not grow a CPU while the agent is up,
    and a `GET /info` on every Config-Management run is a round trip for an answer that
    cannot have changed.
    """
    global _host_ncpu_cached
    if _host_ncpu_cached is None:
        try:
            status, body = _engine("GET", "/info", timeout=15.0)
            value = (body or {}).get("NCPU") if status == 200 else 0
            _host_ncpu_cached = int(value or 0)
        except Exception:  # noqa: BLE001
            # Never fatal. A host that will not answer /info still runs containers, and
            # refusing the job over a diagnostic call would be a worse trade than asking
            # for the one CPU every host has.
            _host_ncpu_cached = 0
    return _host_ncpu_cached


def _ansible_nano_cpus() -> int:
    """The `NanoCpus` for a runner, clamped to what this host actually has.

    **Docker REFUSES a create whose NanoCpus exceeds the host's CPU count**, with
    `400 Range of CPUs is from 0.01 to 1.00, as there are only 1 CPUs available`. So the
    flat 2.0 this used to send did not degrade on a one-CPU host — it made Config
    Management impossible there, and reported it as an opaque 400 from the daemon.

    That is not a rare shape. A POV broker VM is a single small guest whose only job is to
    run the agent; one vCPU is the sensible size for it and the default in more than one
    lab template. The feature was unreachable on exactly the host it was built for.
    """
    ncpu = _host_ncpu()
    cpus = min(_ANSIBLE_CPUS, float(ncpu)) if ncpu > 0 else _ANSIBLE_CPUS_FALLBACK
    return int(cpus * 1_000_000_000)


# Ansible writes outside /tmp by default — ~/.ansible/tmp for local temp, ~/.ansible/cp for
# SSH ControlPersist sockets — and both runner images run as root with HOME=/root. On a
# read-only root filesystem that is an immediate `[Errno 30] Read-only file system:
# '/root/.ansible'`, before a single task runs. Relocating them is what lets
# ReadonlyRootfs stay true, which is worth more than the convenience of turning it off.
_ANSIBLE_ENV = {
    "ANSIBLE_HOME": "/tmp/.ansible",
    "ANSIBLE_LOCAL_TEMP": "/tmp/.ansible/tmp",
    "ANSIBLE_SSH_CONTROL_PATH_DIR": "/tmp/.ansible/cp",
    "ANSIBLE_REMOTE_TMP": "/tmp/.ansible/remote",
    "ANSIBLE_RETRY_FILES_ENABLED": "0",
    # The agent has no host-key store and each run is a fresh container, so there is nothing
    # for a known_hosts check to be continuous with — it would refuse every first connection.
    "ANSIBLE_HOST_KEY_CHECKING": "False",
    "ANSIBLE_NOCOLOR": "1",
    # stdout is a pipe, not a tty: without this Python buffers and the "live" output arrives
    # in 4 KB blocks, which reads as a hung run.
    "PYTHONUNBUFFERED": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
}

# One log line the agent will forward without a newline before giving up on finding one.
# Matches Reporter.emit's own truncation so a line cannot be counted long here and short
# there.
_MAX_STREAM_LINE = 8192


def _archive_put(container: str, dest: str, files: dict, owner: Optional[tuple] = None) -> None:
    """Write ``{absolute path: bytes}`` into a created-but-not-started container as a tar.

    This is how the playbook, the inventory and the SSH key get in. The alternative —
    base64 in the environment, as the cloud runners use — cannot work here: ``execve``
    caps a *single* environment string at ``MAX_ARG_STRLEN``, which is 128 KB on a
    4 KB-page host and 2 MB on a 64 KB-page arm64 one. So an env-delivered playbook works
    on the machine it was developed on and fails on a customer's with `argument list too
    long`, surfacing as an unexplained container-start failure. There is no size limit here.

    It is also strictly better for the credential: a value in ``Env`` is visible in
    ``docker inspect`` for the life of the container, and these files are not.

    Modes are set in the tar rather than by a shell step afterwards, so the private key is
    never briefly world-readable. ``tarfile`` is stdlib, so the four-dependency rule holds.

    Everything is extracted into ``dest``, which must be a mount — see ``_JOB_DIR``. Members
    are named relative to it, so ``files`` stays keyed by the absolute path each file will
    have inside the container and there is one place that says where a file lands.
    """
    import io
    import tarfile

    prefix = "/" + dest.strip("/") + "/"
    blob = io.BytesIO()
    # No compression: this is a loopback socket, and gzip would only add CPU.
    with tarfile.open(fileobj=blob, mode="w") as tar:
        seen = set()
        for path, content in files.items():
            abs_path = "/" + path.strip("/")
            if not abs_path.startswith(prefix):
                # Refused rather than written: extraction is relative to `dest`, so a file
                # from outside it would silently land somewhere else entirely — and the one
                # place that could happen is a path assembled from a dashboard-supplied
                # asset name.
                raise PolicyRefusal(
                    f"refusing to place {abs_path!r}: the run's files must all be under "
                    f"{dest}")
            rel = abs_path[len(prefix):]
            # Explicit parent directories. Docker's extractor does not create them, and a
            # missing one fails the whole PUT rather than the single entry.
            parts = rel.split("/")[:-1]
            for i in range(len(parts)):
                d = "/".join(parts[:i + 1])
                if d in seen:
                    continue
                seen.add(d)
                info = tarfile.TarInfo(d)
                info.type = tarfile.DIRTYPE
                info.mode = 0o700
                if owner:
                    info.uid, info.gid = owner
                tar.addfile(info)
            info = tarfile.TarInfo(rel)
            info.size = len(content)
            info.mode = 0o600
            if owner:
                # The robot runs as a non-root uid so it can read the SVID volume; a root-owned
                # 0600 file would be unreadable to it.
                info.uid, info.gid = owner
            tar.addfile(info, io.BytesIO(content))
    payload = blob.getvalue()

    conn = _UnixHTTP(DOCKER_SOCKET, timeout=120.0)
    try:
        conn.request("PUT",
                     f"/containers/{container}/archive?path={_quote(dest, safe='')}",
                     body=payload,
                     headers={"Content-Type": "application/x-tar",
                              "Content-Length": str(len(payload))})
        resp = conn.getresponse()
        body = resp.read()
    except OSError as exc:
        raise PolicyRefusal(f"could not write the run's files into the container: {exc}")
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    if resp.status not in (200, 204):
        detail = body[:200].decode("utf-8", "replace")
        if "read-only" in detail:
            detail += (" — the runner is created with a read-only root filesystem, so the "
                       f"Engine only accepts an extract into a mount. {dest} should be one "
                       "of HostConfig.Mounts; if this agent has been patched, that is what "
                       "to put back.")
        raise PolicyRefusal(
            f"could not write the run's files into the container ({resp.status}): {detail}")


def _stream_logs(container: str, on_line, deadline: float) -> None:
    """Follow a container's log stream, calling ``on_line(text)`` per complete line.

    Three things here are not obvious and all three were bugs waiting to happen.

    ``read1`` and never ``read``: ``read(n)`` blocks until *n* bytes accumulate, so a
    64 KB buffer would hold a play's output back for minutes at a time and the run would
    look hung. ``read1`` does one recv and returns what is there.

    ``IncompleteRead`` is a NORMAL end of stream, not an error. When a container is killed
    the socket EOFs mid-chunk and ``http.client`` raises it; uncaught, a cancel would surface
    as a traceback instead of "cancelled".

    Nothing here polls for cancellation. The socket timeout is a generous *ceiling*, not a
    clock — a timeout raised inside ``http.client``'s chunked state machine can leave it
    between a chunk trailer and the next size line, with no defined way to resume, and one
    desynced chunk desyncs every subsequent 8-byte frame header. Cancellation is a separate
    thread that kills the container; the daemon closing the stream is what ends this loop.
    """
    conn = _UnixHTTP(DOCKER_SOCKET, timeout=max(30.0, deadline - time.monotonic() + 60.0))
    try:
        conn.request("GET", f"/containers/{container}/logs?stdout=1&stderr=1&follow=1")
        resp = conn.getresponse()
        if resp.status != 200:
            detail = resp.read()[:200].decode("utf-8", "replace")
            if resp.status == 501:
                raise RunFailure(
                    "this host's Docker logging driver is not file-based, so the run's "
                    "output cannot be read back (the Engine answered 501). The agent asks "
                    "for json-file per container, so this usually means the daemon forbids "
                    "it — check `log-driver` in /etc/docker/daemon.json.")
            raise RunFailure(f"could not read the runner's output ({resp.status}): {detail}")

        buf = bytearray()
        held = {1: bytearray(), 2: bytearray()}
        while True:
            try:
                chunk = resp.read1(65536)
            except (http_client.IncompleteRead, OSError):
                break              # killed, or the daemon went away: an ordinary EOF here
            if not chunk:
                break
            buf += chunk
            for stream, payload in _demux_frames(buf):
                # stdout and stderr are kept apart deliberately: one shared buffer splices a
                # stderr warning into the middle of a half-written stdout line.
                pending = held[2 if stream == 2 else 1]
                pending += payload
                while True:
                    nl = pending.find(b"\n")
                    if nl >= 0:
                        line, del_to = bytes(pending[:nl]), nl + 1
                    elif len(pending) >= _MAX_STREAM_LINE:
                        # No newline in sight. Flush what we have — and delete exactly what
                        # was emitted, with no +1: the +1 is for a newline that is not there,
                        # and it would silently eat one byte every 8 KB.
                        line, del_to = bytes(pending[:_MAX_STREAM_LINE]), _MAX_STREAM_LINE
                    else:
                        break
                    del pending[:del_to]
                    on_line(line.decode("utf-8", "replace"))
        # Whatever each stream ended on without a newline. Ansible's last line usually has
        # one, but a crash mid-write does not, and that is the line worth having.
        for pending in held.values():
            if pending:
                on_line(bytes(pending).decode("utf-8", "replace"))
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def _run_ansible_sibling(policy: "Policy", *, image: str, files: dict, env: dict,
                         command: str, emit, cancelled, kind: str = "ansible",
                         pin: Optional[tuple] = None,
                         timeout_s: Optional[float] = None) -> int:
    """Run one playbook in a throwaway container, streaming its output. Returns the exit code.

    Same guarantees as :func:`_run_sibling` — the image comes from policy, every HostConfig
    field is a constant, nothing is bind-mounted — with three additions a long run needs:
    output as it happens, a working Cancel, and a wall-clock ceiling.

    ``kind="k8s"`` is Kubernetes work (2.12): the same container shape, gated on the
    ``k8s:`` block instead, with its network and runtime ceiling.

    ``pin`` (2.14 database runs, 2.15 Kubernetes runs) is the ONE exception to "every HostConfig field is a
    constant": ``(name, ip)``, the signed target's name and the address this agent resolved
    and checked, as one ``ExtraHosts`` entry. A database play connects by NAME, because TLS
    verifies the certificate against it, so the checked address cannot go in its vars the
    way a VM's ``ansible_host`` does; without the entry its client would resolve the name
    again, in another namespace, after the check. Re-validated here (:func:`_pin_entry`), so
    no caller can widen it into anything but one hostname mapped to one address.
    """
    if kind == "ui_robot":
        if not policy.ui_robot_enabled:
            raise PolicyRefusal("this agent's policy.yaml does not enable the UI robot.")
        network, runtime = policy.ui_robot_network, policy.ui_robot_max_runtime_minutes
    elif kind == "k8s":
        if not policy.k8s_enabled:
            raise PolicyRefusal("this agent's policy.yaml does not enable Kubernetes work.")
        network, runtime = policy.k8s_network, policy.k8s_max_runtime_minutes
    else:
        if not policy.ansible_enabled:
            raise PolicyRefusal(
                "this agent's policy.yaml does not enable Config Management "
                "(`ansible: {enabled: true}`).")
        network, runtime = policy.ansible_network, policy.ansible_max_runtime_minutes
    if network == "none":
        # Worth refusing rather than running: with no network every task fails as
        # "unreachable", which reads as a firewall or credential problem on the target.
        raise PolicyRefusal(
            "policy.yaml sets `ansible.network: none`, so the runner has no network and "
            "every task would fail as unreachable. Use `bridge`, or a network that can "
            "reach the target.")

    robot = kind == "ui_robot"
    if robot:
        hostconfig = {**_UI_ROBOT_HOSTCONFIG, "NetworkMode": network,
                      "NanoCpus": _ansible_nano_cpus()}
        if policy.ui_robot_svid_volume:
            hostconfig["Mounts"] = list(_UI_ROBOT_HOSTCONFIG["Mounts"]) + [
                {"Type": "volume", "Source": policy.ui_robot_svid_volume,
                 "Target": _UI_ROBOT_SVID_DIR, "ReadOnly": True}]
        # PYTHONPATH because WorkingDir is the job dir, not the image's /app: `python -m robot`
        # finds its package through the working directory, so without this it fails with
        # "No module named robot" before running anything.
        base_env = {"PYTHONUNBUFFERED": "1", "HOME": _JOB_DIR, "PYTHONPATH": "/app"}
    else:
        hostconfig = {**_ANSIBLE_HOSTCONFIG, "NetworkMode": network,
                      "NanoCpus": _ansible_nano_cpus(),
                      **({"ExtraHosts": [_pin_entry(*pin)]} if pin else {})}
        base_env = _ANSIBLE_ENV
    spec = {
        "Image": image,
        "Env": [f"{k}={v}" for k, v in {**base_env, **env}.items()],
        # A LIST, because the Engine API's Cmd is an array of strings — a bare string is not
        # shell-parsed for you, it is taken as argv[0]. `caller` already prefixed `exec`, so
        # the container's PID 1 becomes ansible-playbook itself: without that, `sh` is PID 1
        # and does not forward SIGTERM to a child while waiting, so Cancel would do nothing
        # until the SIGKILL ten seconds later — the same reason `docker stop` on `sh -c`
        # always burns the full grace period.
        "Cmd": ["/bin/sh", "-c", command],
        # Cleared explicitly. `chrweav/ansible-winrm` is built on an upstream image that sets
        # its own ENTRYPOINT, which would otherwise be prepended to the Cmd above and turn a
        # valid command into an unrecognised argument.
        "Entrypoint": [],
        "WorkingDir": _JOB_DIR,
        "Tty": False,              # the deframer's precondition, stated rather than assumed
        "Labels": {SIBLING_LABEL: "1"},
        "HostConfig": hostconfig,
        **({"User": f"{_UI_ROBOT_UID}:{_UI_ROBOT_UID}"} if robot else {}),
    }
    status, body = _engine("POST", "/containers/create", spec)
    if status == 404:
        raise PolicyRefusal(
            f"the Ansible runner image {image!r} is not present on this host. Pull it "
            f"first: docker pull {image}")
    if status not in (200, 201):
        # The body is included deliberately — it carries the real reason, and discarding it
        # is what turns a one-line diagnosis into an unsolvable report.
        raise PolicyRefusal(f"could not create the Ansible runner ({status}): "
                            f"{str(body)[:300]}")
    container = body.get("Id")

    timeout = max(60.0, runtime * 60.0)
    if timeout_s:
        # The envelope's own limit may only SHORTEN the policy ceiling, never extend it.
        timeout = max(60.0, min(timeout, float(timeout_s)))
    deadline = time.monotonic() + timeout
    done = threading.Event()
    killed = threading.Event()
    expired = threading.Event()

    def _watch():
        """Kill the container on Cancel or on the deadline.

        A separate thread because the reader must not poll: see :func:`_stream_logs`. Its own
        short-timeout Engine calls, so a wedged daemon cannot make the watcher hang too.
        """
        while not done.wait(1.0):
            over = time.monotonic() > deadline
            if not (over or cancelled()):
                continue
            if over:
                expired.set()
            killed.set()
            try:
                _engine("POST", f"/containers/{container}/kill?signal=SIGTERM", timeout=20.0)
            except Exception:  # noqa: BLE001
                pass
            if not done.wait(10.0):
                try:
                    _engine("POST", f"/containers/{container}/kill?signal=SIGKILL",
                            timeout=20.0)
                except Exception:  # noqa: BLE001
                    pass
            return

    watcher = threading.Thread(target=_watch, name="ansible-watch", daemon=True)
    try:
        # The files go in BEFORE start, into the job-dir volume: the tmpfs is mounted over
        # /tmp at start, and the Engine refuses an extract anywhere but a mount on a
        # container whose rootfs is read-only — created or running, it reads HostConfig.
        if robot:
            _archive_put(container, _JOB_DIR, files, owner=(_UI_ROBOT_UID, _UI_ROBOT_UID))
        else:
            _archive_put(container, _JOB_DIR, files)

        status, start_body = _engine("POST", f"/containers/{container}/start")
        if status not in (204, 304):
            raise RunFailure(f"the Ansible runner would not start ({status}): "
                             f"{str(start_body)[:300]}")
        emit(f"running {image}")
        watcher.start()
        _stream_logs(container, emit, deadline)
        done.set()

        # /wait AFTER the stream, and it is /wait rather than an inspect on purpose. The
        # container has already exited by the time the follow stream ends, so this returns
        # at once — but if the daemon has not yet recorded the exit, /wait blocks until it
        # can answer, whereas `GET /json` polled a millisecond early answers
        # `Running: true, ExitCode: 0`. That is a FALSE SUCCESS, which for a config run
        # means a failed playbook reported green.
        status, waited = _engine("POST", f"/containers/{container}/wait", timeout=120.0)
        code = int((waited or {}).get("StatusCode", -1)) if isinstance(waited, dict) else -1
        wait_error = ((waited or {}).get("Error") or {}).get("Message") \
            if isinstance(waited, dict) else ""

        if expired.is_set():
            raise PolicyRefusal(
                f"the run exceeded its time limit of {int(timeout // 60)} minutes and was "
                f"stopped. Raise `{'ui_robot' if robot else 'ansible'}.max_runtime_minutes` "
                f"in policy.yaml if it is legitimately this slow.")
        if killed.is_set():
            # An operator cancel, and it RETURNS rather than raising. `execute` checks
            # `reporter.cancelled` before it looks at the result and reports "Cancelled by
            # the operator."; raising here would instead render as "Agent policy refused:
            # cancelled", which reads like the policy stopped something the operator asked
            # for. The exit code is 137 or 143 and is deliberately not reported as a failure.
            emit("cancelled — the runner was stopped")
            return -1
        if code == 137 and _oom_killed(container):
            raise PolicyRefusal(
                f"the runner was killed for exceeding its "
                f"{(_UI_ROBOT_MEMORY if robot else _ANSIBLE_MEMORY) // (1024 * 1024)} MB memory limit. That is a fixed limit "
                f"in this agent, not a setting — a playbook this heavy should do its work "
                f"on the target rather than on the controller.")
        if code < 0 and wait_error:
            raise RunFailure(f"the Ansible runner failed to run: {wait_error}")
        return code
    finally:
        done.set()
        try:
            _engine("DELETE", f"/containers/{container}?force=1&v=1")
        except Exception:  # noqa: BLE001
            log.warning("could not remove Ansible runner container %s", container[:12])


def _oom_killed(container: str) -> bool:
    """Whether the kernel OOM-killed this container.

    Only inspect reports it, and it is the difference between "exit 137" and a message that
    names the memory limit — 137 alone is ambiguous between an OOM and the agent's own
    cancel-kill. Best effort: a container already gone is simply not an OOM we can prove.
    """
    try:
        status, body = _engine("GET", f"/containers/{container}/json", timeout=20.0)
    except Exception:  # noqa: BLE001
        return False
    if status != 200 or not isinstance(body, dict):
        return False
    return bool((body.get("State") or {}).get("OOMKilled"))


# ── Moved to ansible_k8s.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .ansible_k8s import (  # noqa: E402,F401
    K8S_BEST_EFFORT_MARKER,
    K8S_MAX_DOC_BYTES,
    K8S_MAX_STEPS,
    K8S_STEP_KINDS,
    _ANSIBLE_EXIT,
    _BECOME_METHODS,
    _K8S_CHART_RE,
    _K8S_NAMESPACE_RE,
    _K8S_NAME_RE,
    _K8S_REPO_RE,
    _K8S_SET_RE,
    _K8S_TIMEOUT_RE,
    _K8S_VERSION_RE,
    _PIN_NAME_RE,
    _RESERVED_VAR_PREFIX,
    _ansible_argv,
    _check_every_address,
    _check_extra_vars,
    _is_ip,
    _k8s_env,
    _k8s_scope,
    _k8s_step_argv,
    _norm_host,
    _pin_entry,
    _shell_quote,
    _vm_inventory,
    k8s_command,
    run_ansible,
    run_k8s,
)


# The `ref` the dashboard seals this POV's deploy key under. Must match
# `web_dashboard/services/pov_gateway.SEAL_REF` exactly: it is part of the sealed
# envelope's AAD, so a mismatch fails as "did not authenticate" rather than as a typo.
GATEWAY_SEAL_REF = "pov-gateway-deploy-key"

# The AAD `ref` of the UI robot's sealed bundle. Must match pov_ui_robot.SEAL_REF.
UI_ROBOT_SEAL_REF = "pov-ui-robot-bundle"


HANDLERS = {"agent_discover": run_discovery,
            "agent_hypervisor": run_hypervisor,
            "agent_ansible": run_ansible,
            "agent_gateway": run_gateway,
            "agent_storage": run_storage,
            "agent_k8s": run_k8s,
            "agent_ui_robot": run_ui_robot}


# ── Moved to control.py ──
# Re-exported so every `dashboard_agent.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .control import (  # noqa: E402,F401
    CONTROL_JOB_TYPES,
    HandedOff,
    _DIGEST_RE,
    _UPDATER_FRESH_S,
    _VERSION_RE,
    _control_path,
    _read_control,
    _remove_control,
    _version_tuple,
    _write_control,
    check_control_request,
    finish_pending_control,
    k8s_signature_state,
    run_control,
    updater_present,
)


SLOTS: "Optional[JobSlots]" = None


# ── Job execution ─────────────────────────────────────────────────────────────

class Reporter:
    """Buffers Live Output and flushes it on a timer, so a fast scan does not make one
    HTTP request per line."""

    def __init__(self, dashboard: Dashboard, job_id: str):
        self.dashboard = dashboard
        self.job_id = job_id
        self.lines = []
        self.cancelled = False
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def emit(self, line: str) -> None:
        # Redacted before it reaches either destination, including the local log — a
        # credential this job fetched has no business in a line somebody pasted into a
        # ticket, wherever that line came from.
        line = self.dashboard.redact(line)
        log.info("[%s] %s", self.job_id[:8], line)
        with self._lock:
            self.lines.append(str(line)[:8000])

    def start(self):
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.wait(2.0):
            self.flush()

    def flush(self, pct: int = 50, message: str = "scanning"):
        with self._lock:
            batch, self.lines = self.lines[:500], self.lines[500:]
        try:
            if batch:
                self.dashboard.logs(self.job_id, batch)
            if self.dashboard.heartbeat(self.job_id, pct, message):
                self.cancelled = True
        except Exception as exc:  # noqa: BLE001 — a reporting hiccup must not kill work
            log.warning("could not report progress: %s", exc)

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=5)
        self.flush(90, "finishing")


def execute(dashboard: Dashboard, policy: Policy, job: dict) -> None:
    job_id = job["job_id"]
    job_type = job.get("job_type") or ""
    # Files every credential this thread fetches under this job, so the job releases its
    # own when it ends and not another run's (Dashboard.release_secrets).
    _JOB_CONTEXT.job_id = job_id
    reporter = Reporter(dashboard, job_id).start()
    try:
        # Two gates, both closed by default. The handler table is a dict lookup, not a
        # dispatch on a wire string, so an unknown type cannot reach any code path.
        if job_type in CONTROL_JOB_TYPES:
            # Lifecycle control has its own opt-in, not a `job_types` entry: the host's
            # operator enables `upgrades:` deliberately, with the signing identity.
            if not getattr(policy, "upgrades", None):
                raise PolicyRefusal("policy.yaml does not enable `upgrades:`, so this "
                                    "agent cannot be upgraded or restarted remotely")

            def handler(payload, pol, emit, cancelled, jid, dash, _t=job_type):
                return run_control(_t, payload, pol, emit, cancelled, jid, dash)
        else:
            if job_type not in policy.job_types:
                raise PolicyRefusal(f"policy.yaml does not permit job type '{job_type}'")
            handler = HANDLERS.get(job_type)
            if handler is None:
                raise PolicyRefusal(f"this agent has no handler for job type '{job_type}'")

        if MODE == "audit":
            reporter.emit(f"AUDIT MODE — would run {job_type}; nothing will be executed")

        reporter.emit(f"Starting {job_type} (policy {policy.digest[:12]}…)")
        result = handler(job.get("payload") or {}, policy, reporter.emit,
                         lambda: reporter.cancelled, job_id, dashboard)
        reporter.stop()

        if reporter.cancelled:
            dashboard.complete(job_id, status="failed", error="Cancelled by the operator.")
            return
        result["audit_mode"] = MODE == "audit"
        dashboard.complete(job_id, status="completed", result=result)
        log.info("job %s completed: %d finding(s)", job_id[:8],
                 len(result.get("findings") or []))
    except HandedOff:
        # Not completed: the successor (or, after a rollback, this agent's own restart)
        # settles the job from CONTROL_DIR. One last beat keeps it from looking stale.
        log.info("job %s handed to the updater; stopping", job_id[:8])
        reporter.stop()
    except PolicyRefusal as exc:
        # Refusals are logged locally in full. The local log is the record the
        # dashboard cannot rewrite, which matters most when the dashboard is the thing
        # behaving badly.
        log.warning("REFUSED job %s: %s", job_id, exc)
        reporter.stop()
        dashboard.complete(job_id, status="failed", error=f"Agent policy refused: {exc}")
    except RunFailure as exc:
        # Deliberately UNPREFIXED. Policy permitted this job and the agent ran it; what
        # failed is the work. The raise sites write a complete sentence for exactly this
        # reason — there is no prefix here to lean on.
        log.warning("job %s failed: %s", job_id, exc)
        reporter.stop()
        dashboard.complete(job_id, status="failed", error=str(exc))
    except Exception as exc:  # noqa: BLE001
        log.exception("job %s failed", job_id)
        reporter.stop()
        # Type name plus a shortened message rather than the raw `str(exc)`. This string
        # lands in the job row and is the ONLY text a failed job renders, and an arbitrary
        # library's exception message is not something this agent can vouch for — a driver
        # that prints its connection string, or an XML-RPC fault echoing the request it
        # failed on, both arrive here. `Dashboard._scrub` removes any credential this job
        # fetched on the way out; the type name is what keeps the line diagnosable.
        dashboard.complete(job_id, status="failed",
                           error=f"{type(exc).__name__}: {str(exc)[:400]}")
    finally:
        # The credential is scoped to the job, so the scrub set is too. Nothing here
        # pretends to wipe it from memory — a Python str cannot be zeroed, and claiming
        # otherwise would be theatre; the bound is scope, not erasure.
        dashboard.release_secrets(job_id)
        _JOB_CONTEXT.job_id = ""


# ── Main loop ─────────────────────────────────────────────────────────────────

POLICY: Optional[Policy] = None


def _preflight() -> None:
    if not DASHBOARD_URL:
        raise AgentFatal("DASHBOARD_URL is not set.")
    scheme = urlparse(DASHBOARD_URL).scheme
    if scheme != "https":
        if not INSECURE_TLS:
            raise AgentFatal(
                f"DASHBOARD_URL is {scheme}://, and this agent will not send signed "
                f"requests over an unencrypted channel. Terminate TLS in front of the "
                f"dashboard, or set AGENT_INSECURE_TLS=1 for a throwaway lab.")
        log.warning("!! DASHBOARD_URL is not https and AGENT_INSECURE_TLS is set — "
                    "traffic is readable in transit. Never do this outside a lab.")
    if INSECURE_TLS:
        log.warning("!! TLS verification is disabled (AGENT_INSECURE_TLS=1)")
    if MODE not in ("normal", "audit"):
        raise AgentFatal(f"AGENT_MODE must be 'normal' or 'audit', not '{MODE}'")
    _check_state_dir_writable()


def _check_state_dir_writable() -> None:
    """Fail before enrolment if the identity cannot be saved afterwards.

    Enrolment spends the code on the SERVER — a successful ``/enroll`` NULLs
    ``enroll_code_hash`` — and only then does the agent write ``identity.json``. So a
    state directory that is not writable does not merely fail: it fails *after* the
    single-use code has been consumed, with a raw ``PermissionError`` traceback and exit
    1. Under ``--restart unless-stopped`` that becomes a crash loop in which every
    restart re-enrols with a dead code, and ten failures inside fifteen minutes trip the
    dashboard's per-address enrolment throttle, locking the host out for fifteen more.

    Checking here turns all of that into one clear message with the code untouched. The
    check is a real create-and-delete rather than ``os.access``, because ``access`` tests
    the *permission bits* and answers wrongly on a read-only filesystem, which is exactly
    the case ``--read-only`` without a mounted volume produces.
    """
    probe = os.path.join(STATE_DIR, ".write-probe")
    try:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("")
        os.unlink(probe)
    except OSError as exc:
        raise AgentFatal(
            f"The state directory {STATE_DIR} is not writable ({exc}). The agent stores "
            f"its identity there after enrolling, and the enrolment code is spent the "
            f"moment the dashboard accepts it — so starting without a writable volume "
            f"would burn the code and leave nothing to show for it. Mount one "
            f"(-v dashboard_agent_state:{STATE_DIR}) and make sure it is writable by "
            f"uid 10001, then start again. The code you have is still good.")


def main() -> int:
    global POLICY
    # Before _preflight, which hard-requires DASHBOARD_URL that `seal` has no use for — and
    # on stderr, so the token is the only thing on stdout.
    if sys.argv[1:2] == ["seal"]:
        logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(message)s")
        return _seal_command(sys.argv[2:])

    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)-7s %(message)s")
    if sys.argv[1:]:
        log.error("unknown argument %r. This container takes no arguments except the "
                  "`seal` subcommand; everything else is configured by environment "
                  "variable. See runners/agent/README.md.", sys.argv[1])
        return 2
    try:
        _preflight()
        POLICY = Policy.load(POLICY_FILE)
    except AgentFatal as exc:
        log.error("%s", exc)
        return 2

    log.info("agent %s starting; dashboard=%s policy=%s mode=%s",
             AGENT_VERSION, DASHBOARD_URL, POLICY.digest[:12], MODE)
    log.info("policy permits %d network(s) and job types %s",
             len(POLICY.allow), sorted(POLICY.job_types))

    dashboard = Dashboard(DASHBOARD_URL)
    if SPIFFE_JWT_FILE:
        # SPIRE mode: identity.json is neither read nor written. If one exists from an
        # earlier Ed25519 life it is left alone — it is the rollback, and the dashboard
        # replaced that key the moment this agent first attested.
        try:
            dashboard.identity = dashboard.attest(SPIFFE_JWT_FILE)
        except AgentFatal as exc:
            log.error("%s", exc)
            return 2
    else:
        dashboard.identity = Identity.load()
    if dashboard.identity is None:
        try:
            code = enrollment_code()
            if not code:
                raise AgentFatal(
                    "No stored identity, and neither AGENT_ENROLLMENT_CODE nor "
                    "AGENT_ENROLLMENT_CODE_FILE is set. Register an agent in the "
                    "dashboard and pass the code it gives you.")
            dashboard.identity = dashboard.enroll(code)
        except AgentFatal as exc:
            log.error("%s", exc)
            return 2

    poll = float(os.environ.get("AGENT_POLL_INTERVAL", "5"))
    backoff = poll
    global SLOTS
    slots = JobSlots(POLICY.ansible_max_concurrent)
    SLOTS = slots
    _install_drain(slots)
    settled = False
    if _read_control("request.json"):
        # A handoff is in flight: keep the predecessor's job from going stale while this
        # process waits for its first lease.
        pending = str((_read_control("request.json") or {}).get("job_id") or "")
        if pending:
            try:
                dashboard.heartbeat(pending, 90, "successor attested")
            except Exception:  # noqa: BLE001 — best effort; the lease below is what counts
                pass
    rotation = {"next": (time.time() + REATTEST_HOURS * 3600
                         if SPIFFE_JWT_FILE and REATTEST_HOURS > 0 else None),
                "waiting_since": None}
    while not slots.draining:
        try:
            if slots.hold:
                # A control job is draining this agent for the updater: lease nothing new.
                slots.wait_for_free(poll, any_change=False)
                continue
            if maybe_reattest(dashboard, slots, rotation):
                # Due, and jobs are still running: lease nothing new until they finish.
                slots.wait_for_free(poll)
                continue
            if not slots.busy():
                dashboard.sync_signing_keys()
            want = None if slots.serial else slots.wanted()
            if want is not None and not want and slots.busy():
                # Every slot busy: nothing to ask for, so wait for one to free up rather
                # than polling for work this agent could not start. Skipping the lease is
                # safe only while jobs run: the lease is also the heartbeat, and a running
                # job's own heartbeats are what keep the agent online meanwhile.
                slots.wait_for_free(poll)
                continue
            # None for a serial agent, which leases exactly as every earlier build did.
            job = dashboard.lease(want)
            backoff = poll
            if not settled:
                settled = True
                try:
                    finish_pending_control(dashboard)
                except Exception as exc:  # noqa: BLE001 — never block the agent on this
                    log.warning("could not settle a pending control job: %s", exc)
            if job:
                slots.run(lambda j=job: execute(dashboard, POLICY, j),
                          job.get("job_type") or "")
                continue
        except AgentFatal as exc:
            log.error("%s", exc)
            return 2
        except PolicyRefusal as exc:
            # A bad envelope is not a transient error — something is wrong at the other
            # end. Back off hard rather than hammering, and keep saying so.
            log.error("REFUSED a job envelope: %s", exc)
            backoff = min(backoff * 2, 300)
        except Throttled as exc:
            # Honour the server's interval instead of this process's own doubling. Never
            # shorter than the poll interval, and the jitter below is what keeps a fleet
            # that was throttled together from returning in lockstep and doing it again.
            log.warning("the dashboard asked us to slow down; waiting %.0fs",
                        exc.retry_after)
            backoff = max(exc.retry_after, poll)
        except requests.RequestException as exc:
            log.warning("dashboard unreachable (%s); retrying in %.0fs", exc, backoff)
            backoff = min(backoff * 2, 300)
        # Jittered so a fleet restarted together does not poll in lockstep.
        slots.wait_for_free(backoff * (0.8 + random.random() * 0.4), any_change=False)
    slots.drain(float(os.environ.get("AGENT_DRAIN_SECONDS", "25")))
    return 0


def maybe_reattest(dashboard, slots, state: dict, now=None) -> bool:
    """Attest again with a fresh key when it is due. Returns True while it is due but
    waiting for running jobs to finish (the caller leases nothing meanwhile).

    Between jobs only: nothing is in flight while the key changes, so no request is ever
    signed by a key the dashboard just replaced (that would read as a second copy). A
    failure keeps the current key, which still works, and tries again in an hour; a
    revoked agent learns it from its next lease's 401, as before.
    """
    now = time.time() if now is None else now
    if state.get("next") is None or now < state["next"]:
        return False
    if slots.busy():
        state["waiting_since"] = state.get("waiting_since") or now
        if now - state["waiting_since"] < REATTEST_MAX_WAIT_S:
            return True
        log.warning("re-attestation is due but jobs are still running after %ds; "
                    "trying again in an hour", REATTEST_MAX_WAIT_S)
        state.update(next=now + 3600, waiting_since=None)
        return False
    state["waiting_since"] = None
    try:
        dashboard.identity = dashboard.attest(SPIFFE_JWT_FILE)
    except (AgentFatal, requests.RequestException) as exc:
        log.warning("re-attestation failed (%s); keeping the current key, retrying in an "
                    "hour", exc)
        state["next"] = now + 3600
        return False
    log.info("re-attested: new signing key in memory, next in %.0f h", REATTEST_HOURS)
    state["next"] = now + REATTEST_HOURS * 3600
    return False


def _install_drain(slots: "JobSlots") -> None:
    """SIGTERM (``docker stop``) stops leasing and lets the running jobs finish, within
    AGENT_DRAIN_SECONDS. Size ``docker stop -t`` (or the compose ``stop_grace_period``)
    above that, or Docker kills the agent first. Only on the main thread, which is the only
    place Python allows a handler."""
    import signal
    # Every slot count since 2.10, not only a concurrent agent: the updater stops an agent
    # with `docker stop` to swap it, and a serial agent killed mid-job left that job to go
    # stale. A serial job runs on the main thread, so the flag takes effect when it ends.
    if threading.current_thread() is not threading.main_thread():
        return

    def _stop(signum, frame):
        # A flag and nothing else: a handler runs between bytecodes on the main thread,
        # which may be inside the slots' lock, so it must not take it. The loop sees the
        # flag within one poll interval.
        log.info("SIGTERM: no more leases; waiting for running jobs to finish")
        slots.draining = True

    signal.signal(signal.SIGTERM, _stop)

