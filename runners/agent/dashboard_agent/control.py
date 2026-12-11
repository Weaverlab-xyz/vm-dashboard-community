"""Lifecycle control (agent 2.10): the `agent_upgrade` and `agent_restart` jobs, the checks a
request must pass, and the files the agent and the updater hand the job over in. The three
gates on an upgrade are set out in the comment below.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`CONTROL_DIR`, `SLOTS`, `AGENT_VERSION`, `RunFailure`, ...) it reads
THROUGH the package (`_az.NAME`) at call time, so a test that sets one on the package still
reaches this code."""
from __future__ import annotations

import json
import os
import re
import time
from typing import Optional


# ── Lifecycle control: upgrade and restart (agent 2.10) ──────────────────────
#
# The dashboard may only CHOOSE which signed release this host runs; three gates, none of
# them the dashboard's, decide whether it does:
#
#   1. policy.yaml must enable `upgrades:` — the dashboard cannot turn it on;
#   2. this agent accepts only the policy's repository, by digest, and no downgrade
#      unless the policy allows one (:func:`check_control_request`);
#   3. the updater, a separate container holding the Docker socket, verifies the image's
#      cosign signature against the identity pinned in this same policy file before it
#      pulls anything.
#
# The agent never holds the socket. It drains, writes `request.json` into CONTROL_DIR and
# waits to be stopped; its successor finishes the job (:func:`finish_pending_control`).

CONTROL_JOB_TYPES = ("agent_upgrade", "agent_restart")
_UPDATER_FRESH_S = 120
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


class HandedOff(Exception):
    """A control job handed to the updater: this process is about to be stopped, and its
    successor (or, after a rollback, its own restart) finishes the job."""


def k8s_signature_state(policy: "_az.Policy") -> str:
    """``unchecked`` (no `k8s.verify`), ``pending`` (no result for this image and signer
    yet), ``failed: <reason>`` or ``verified``. Reported on every lease, so the dashboard
    sends a cluster's work to the remote worker until it reads ``verified``."""
    if not getattr(policy, "k8s_enabled", False):
        return "off"
    if not getattr(policy, "k8s_verify", None):
        return "unchecked"
    doc = _read_control("k8s-image.json") or {}
    if doc.get("key") != policy.k8s_verify_key:
        return "pending"
    if doc.get("ok") is True:
        return "verified"
    return f"failed: {str(doc.get('reason') or 'no reason given')[:200]}"


def _version_tuple(text: str) -> tuple:
    return tuple(int(p) for p in str(text).split("."))


def check_control_request(job_type: str, payload: dict, upgrades: dict) -> dict:
    """The request this agent will hand the updater, or raise :class:`PolicyRefusal`."""
    if job_type == "agent_restart":
        return {"op": "restart", "version": _az.AGENT_VERSION}
    repo = str(payload.get("repository") or "").strip()
    digest = str(payload.get("digest") or "").strip()
    version = str(payload.get("version") or "").strip()
    if repo != upgrades["repository"]:
        raise _az.PolicyRefusal(f"upgrades are allowed only from {upgrades['repository']}, "
                            f"not {repo or '(none)'}")
    if not _DIGEST_RE.match(digest):
        raise _az.PolicyRefusal("an upgrade must name an image digest (sha256:…), not a tag")
    if not _VERSION_RE.match(version):
        raise _az.PolicyRefusal(f"{version!r} is not a release version")
    if (_version_tuple(version) < _version_tuple(_az.AGENT_VERSION)
            and not upgrades["allow_downgrade"]):
        raise _az.PolicyRefusal(f"{version} is older than this agent ({_az.AGENT_VERSION}) and "
                            f"policy.yaml does not allow downgrades")
    return {"op": "upgrade", "repository": repo, "digest": digest, "version": version}


def _control_path(name: str) -> str:
    return os.path.join(_az.CONTROL_DIR, name)


def _read_control(name: str) -> Optional[dict]:
    try:
        with open(_control_path(name), encoding="utf-8") as fh:
            doc = json.load(fh)
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def _write_control(name: str, doc: dict) -> None:
    """Atomically: the updater must never read half a request."""
    tmp = _control_path(f".{name}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    os.replace(tmp, _control_path(name))


def _remove_control(name: str) -> None:
    try:
        os.remove(_control_path(name))
    except OSError:
        pass


def updater_present() -> bool:
    """Whether an updater is running beside this agent: it touches `updater.alive`."""
    try:
        return time.time() - os.stat(_control_path("updater.alive")).st_mtime < _UPDATER_FRESH_S
    except OSError:
        return False


def run_control(job_type: str, payload: dict, policy: "_az.Policy", emit, cancelled,
                job_id: str, dashboard: "_az.Dashboard") -> dict:
    """``agent_upgrade`` / ``agent_restart``: drain, hand the request to the updater, and
    wait to be stopped. Returns only if the updater refuses before stopping us."""
    request = check_control_request(job_type, payload, policy.upgrades)
    if not updater_present():
        raise _az.RunFailure(
            "No updater is running beside this agent, so it cannot be upgraded or "
            "restarted from the dashboard. Add the updater container "
            "(examples/remote-agent/docker-compose.updater.yml).")
    slots = _az.SLOTS
    if slots is not None:
        emit("Draining: no new jobs; waiting for running jobs to finish")
        if not slots.quiesce(float(os.environ.get("AGENT_DRAIN_SECONDS", "25")) * 12):
            slots.hold = False
            raise _az.RunFailure("Other jobs were still running after the drain period; "
                             "nothing was changed. Try again when the agent is idle.")
    request.update({"job_id": job_id, "requested_at": int(time.time()),
                    "ready_timeout_s": policy.upgrades["ready_timeout_s"]})
    _remove_control("ready")
    _write_control("request.json", request)
    emit(f"Handed to the updater: {request['op']}"
         + (f" to {request['version']} ({request['digest'][:19]}…)"
            if request["op"] == "upgrade" else ""))
    deadline = time.time() + policy.upgrades["ready_timeout_s"] + 120
    seen = ""
    while time.time() < deadline:
        if slots is not None and slots.draining:
            raise HandedOff()
        status = _read_control("status.json") or {}
        if status.get("job_id") == job_id:
            state = str(status.get("state") or "")
            if state and state != seen:
                seen = state
                emit(f"updater: {state}" + (f" — {status.get('reason')}"
                                           if status.get("reason") else ""))
            if state == "failed":
                _remove_control("request.json")
                if slots is not None:
                    slots.hold = False
                raise _az.RunFailure(f"The updater refused: {status.get('reason') or 'no reason'}")
        time.sleep(2)
    _remove_control("request.json")
    if slots is not None:
        slots.hold = False
    raise _az.RunFailure("The updater did not act on the request in time; nothing was changed.")


def finish_pending_control(dashboard: "_az.Dashboard") -> Optional[str]:
    """At start: finish a control job a predecessor handed to the updater.

    Called after the first successful lease, so `ready` means this process really reached
    the dashboard. A successor completes the job; after a rollback the restarted previous
    agent fails it with the updater's reason. Returns the job id it settled, if any."""
    request = _read_control("request.json")
    if not request or not request.get("job_id"):
        return None
    job_id = str(request["job_id"])
    if time.time() - float(request.get("requested_at") or 0) > 7200:
        _remove_control("request.json")         # a stale leftover, not a live handoff
        return None
    status = _read_control("status.json") or {}
    state = str(status.get("state") or "") if status.get("job_id") == job_id else ""
    if state in ("rolled_back", "failed"):
        dashboard.complete(job_id, status="failed",
                           error=f"Rolled back to {_az.AGENT_VERSION}: "
                                 f"{status.get('reason') or 'the new agent did not come up'}")
    else:
        _write_control("ready", {"job_id": job_id, "version": _az.AGENT_VERSION,
                                 "at": int(time.time())})
        if request.get("op") == "upgrade" and request.get("version") != _az.AGENT_VERSION:
            dashboard.complete(job_id, status="failed",
                               error=f"The agent came up as {_az.AGENT_VERSION}, "
                                     f"not {request.get('version')}.")
        else:
            dashboard.complete(job_id, status="completed",
                               result={"version": _az.AGENT_VERSION, "outcome":
                                       "upgraded" if request.get("op") == "upgrade"
                                       else "restarted"})
    _remove_control("request.json")
    return job_id


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
