"""A numbered, persistent ladder for setting up a POV's Password Safe tenant.

``pov_ps_config.read`` answers "what does the tenant hold" as a flat list. An SE preparing a
first call needs the other question: **which numbered steps have I not finished, and what
can I re-run?** This turns the same probes into one ordered ladder.

**It reads nothing new.** It is a pure function of the ``items`` ``pov_ps_config.read``
already built plus the hand-ticks stored on the POV row, so it costs no extra call.

Two kinds of step, and the difference is why there are five states:

  * **Probed** steps map to a collection the API serves. ``done`` when the count is met.
    Otherwise ``ready`` if this dashboard can create it (``rerun`` names the bootstrap key
    the Re-run button sends) and ``todo`` if only the console can.
  * **Manual** steps have no endpoint at all (resource broker, discovery credentials, the
    scan, directory queries, roles). Nothing can verify them, so the SE ticks them. A ticked
    step reads ``done`` with ``by_hand`` set -- never a green tick the dashboard earned.

``unknown`` is a probed step whose read failed or whose endpoint this Password Safe does not
serve. It is not ``todo``: telling an SE to do work that may already be finished is the
failure this exists to prevent.

Ticks live in ``PovEnvironment.extra_data["ps_manual"]`` as ``{key: iso-time}``.
"""
from __future__ import annotations

from ..utils.clock import utcnow

DONE = "done"
READY = "ready"      # this dashboard can create it: Re-run does
TODO = "todo"        # console only
UNKNOWN = "unknown"  # the read failed or is not served

META_KEY = "ps_manual"

# (key, label, kind, source, rerun)
#   kind    "probe" -> source is a pov_ps_config item key; "manual" -> ticked by hand
#   rerun   the pov_ps_bootstrap.apply key, or "" when the console is the only way
# Order follows the SE's own first-call checklist.
STEPS = (
    ("resource_zone",   "Create resource zone",                       "probe",  "workgroups",          ""),
    ("resource_broker", "Install Resource Broker",                    "manual", "",                    ""),
    ("functional",      "Functional accounts",                        "probe",  "functional_accounts", "functional_accounts"),
    ("directory",       "Directory account + AD managed system",      "probe",  "directories",         "directories"),
    ("discovery_creds", "Discovery / scan accounts",                  "manual", "",                    ""),
    ("discovery_scan",  "Initiate discovery scan",                    "manual", "",                    ""),
    ("password_policy", "Password policies",                          "probe",  "password_policies",   ""),
    ("access_policy",   "Access policies",                            "probe",  "access_policies",     ""),
    ("managed_systems", "Managed systems",                            "probe",  "managed_systems",     ""),
    ("groups",          "User groups",                                "probe",  "user_groups",         "user_groups"),
    ("roles",           "Configure roles",                            "manual", "",                    ""),
    ("dir_query",       "Directory query",                            "manual", "",                    ""),
    ("smart_rules",     "Smart Rules",                                "probe",  "smart_rules",         ""),
)

MANUAL_KEYS = tuple(k for k, _l, kind, _s, _r in STEPS if kind == "manual")


class SetupStepError(ValueError):
    """A refusal naming what is wrong."""


def ticks(env) -> dict:
    raw = (getattr(env, "metadata_dict", None) or {}).get(META_KEY)
    return dict(raw) if isinstance(raw, dict) else {}


def set_tick(db, env, key: str, done: bool) -> dict:
    """Tick or untick one manual step. Refuses a probed step: those are read, never claimed."""
    if key not in MANUAL_KEYS:
        raise SetupStepError(
            f"{key!r} is not a hand-ticked step; steps the API can read are judged on the "
            f"tenant itself.")
    meta = dict(env.metadata_dict or {})
    marks = dict(meta.get(META_KEY) or {})
    if done:
        marks[key] = utcnow().isoformat() + "Z"
    else:
        marks.pop(key, None)
    meta[META_KEY] = marks
    env.metadata_dict = meta
    db.commit()
    return marks


def describe(items: list, marks: dict) -> dict:
    """The ladder. ``items`` is ``pov_ps_config.read``'s ``items``; ``marks`` is :func:`ticks`."""
    by_key = {i["key"]: i for i in (items or [])}
    steps = []
    for n, (key, label, kind, source, rerun) in enumerate(STEPS, start=1):
        step = {"n": n, "key": key, "label": label, "kind": kind, "rerun": "",
                "by_hand": False, "ticked_at": "", "detail": ""}
        if kind == "manual":
            at = marks.get(key)
            step["state"] = DONE if at else TODO
            step["by_hand"] = bool(at)
            step["ticked_at"] = str(at or "")
            step["detail"] = ("marked done by hand" if at else
                              "no API to check this; do it in the console, then tick it")
        else:
            item = by_key.get(source) or {}
            state = item.get("state")
            if state == "ok":
                step["state"] = DONE
                step["detail"] = f"{item.get('found', 0)} found"
            elif state in ("short", "missing"):
                step["state"] = READY if rerun else TODO
                step["rerun"] = rerun
                step["detail"] = item.get("remedy") or ""
                if state == "short":
                    step["detail"] = (f"{item.get('found', 0)} of {item.get('expected', 0)}. "
                                      + step["detail"]).strip()
            else:
                step["state"] = UNKNOWN
                step["detail"] = item.get("detail") or "could not be read"
        steps.append(step)

    pending = [s for s in steps if s["state"] != DONE]
    nxt = pending[0] if pending else {}
    return {
        "steps": steps,
        "done": len(steps) - len(pending),
        "total": len(steps),
        "next": nxt.get("key", ""),
        "next_n": nxt.get("n", 0),
        "complete": not pending,
    }
