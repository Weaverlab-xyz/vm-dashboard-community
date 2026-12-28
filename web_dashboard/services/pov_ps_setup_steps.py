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

**One list with the Setup tab, not two.** Each step names the Setup step (``setup_step``) whose
button produces it, and takes that step's word when the tenant cannot say: the Setup tab sees a
POV's own state with no network call, this ladder sees the tenant. So a step the Setup tab
finishes reads ``done`` here, a step the Setup tab skips (a POV with no domain) reads ``skipped``
here, and a step only the console can do stays ``console``. ``group`` splits the two for the page.
"""
from __future__ import annotations

from ..utils.clock import utcnow

DONE = "done"
READY = "ready"      # this dashboard can create it: Re-run does
TODO = "todo"        # console only
UNKNOWN = "unknown"  # the read failed or is not served
SKIPPED = "skipped"  # this POV does not need it (no domain): neither done nor owed

# Where the work happens. ``setup`` rows are done by a button on the Setup tab; ``console`` rows
# only in Password Safe's own console, so the page tells the two apart.
SETUP = "setup"
CONSOLE = "console"

META_KEY = "ps_manual"

# (key, label, kind, source, rerun, group, setup_step)
#   kind        "probe" -> source is a pov_ps_config item key; "manual" -> ticked by hand
#   rerun       the pov_ps_bootstrap.apply key, or "" when the console is the only way
#   group       SETUP (a Setup-tab button does it) or CONSOLE (only Password Safe's console)
#   setup_step  the pov_setup_steps key whose button produces this, or ""
# Order follows the SE's own first-call checklist.
STEPS = (
    ("resource_zone",   "Create resource zone",                  "probe",  "workgroups",          "",                    CONSOLE, ""),
    ("resource_broker", "Install Resource Broker",               "manual", "",                    "",                    SETUP,   "resource_broker"),
    ("functional",      "Functional accounts",                   "probe",  "functional_accounts", "functional_accounts", SETUP,   "ps_tenant"),
    ("directory",       "Directory account + AD managed system", "probe",  "directories",         "directories",         SETUP,   "domain"),
    ("discovery_creds", "Discovery / scan accounts",             "manual", "",                    "",                    CONSOLE, ""),
    ("discovery_scan",  "Initiate discovery scan",               "manual", "",                    "",                    CONSOLE, ""),
    ("password_policy", "Password policies",                     "probe",  "password_policies",   "",                    CONSOLE, ""),
    ("access_policy",   "Access policies",                       "probe",  "access_policies",     "",                    CONSOLE, ""),
    ("managed_systems", "Managed systems",                       "probe",  "managed_systems",     "",                    SETUP,   "wireup"),
    ("groups",          "User groups",                           "probe",  "user_groups",         "user_groups",         SETUP,   "ps_tenant"),
    ("roles",           "Configure roles",                       "manual", "",                    "",                    CONSOLE, ""),
    ("dir_query",       "Directory query",                       "manual", "",                    "",                    CONSOLE, "domain"),
    ("smart_rules",     "Smart Rules",                           "probe",  "smart_rules",         "",                    CONSOLE, ""),
)

MANUAL_KEYS = tuple(k for k, _l, kind, *_rest in STEPS if kind == "manual")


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


def describe(items: list, marks: dict, setup: dict | None = None) -> dict:
    """The ladder. ``items`` is ``pov_ps_config.read``'s ``items``; ``marks`` is :func:`ticks`;
    ``setup`` is the POV's Setup ladder (``pov_setup_steps.describe``), when the caller has it."""
    by_key = {i["key"]: i for i in (items or [])}
    setup_by_key = {s["key"]: s for s in ((setup or {}).get("steps") or [])}
    steps = []
    for n, (key, label, kind, source, rerun, group, setup_key) in enumerate(STEPS, start=1):
        owner = setup_by_key.get(setup_key) or {}
        step = {"n": n, "key": key, "label": label, "kind": kind, "rerun": "",
                "by_hand": False, "ticked_at": "", "detail": "", "group": group,
                # The Setup step that does this, so the page can say which button to press and
                # whether it has been pressed. Blank for a console-only row.
                "setup_step": setup_key if owner else "",
                "setup_label": owner.get("label", ""), "setup_state": owner.get("state", ""),
                "by_setup": False, "optional": bool(owner.get("optional"))}
        if owner.get("state") == "skipped" and owner.get("optional"):
            # The POV does not need it (no domain). Neither done nor owed, and it must not
            # hold the count down or become the "next" step.
            step["state"] = SKIPPED
            step["detail"] = owner.get("detail") or "not needed for this POV"
            steps.append(step)
            continue
        if kind == "manual":
            at = marks.get(key)
            step["state"] = DONE if at else TODO
            step["by_hand"] = bool(at)
            step["ticked_at"] = str(at or "")
            step["detail"] = ("marked done by hand" if at else
                              "no API to check this; do it in the console, then tick it")
            if not at and setup_key == "resource_broker" and owner.get("state") in (
                    "configured", "done"):
                # The install is run by the Resource Broker step. This dashboard cannot read
                # back that it took, so say what is true: it was set up and run from Setup.
                step["state"] = DONE
                step["by_setup"] = True
                step["detail"] = ("set up and run from the Setup tab; Password Safe cannot "
                                  "confirm the install, so check the broker shows online")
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

    pending = [s for s in steps if s["state"] not in (DONE, SKIPPED)]
    nxt = pending[0] if pending else {}
    skipped = sum(1 for s in steps if s["state"] == SKIPPED)
    return {
        "steps": steps,
        "done": sum(1 for s in steps if s["state"] == DONE),
        # Skipped rows are out of the count, like the Setup tab's grey steps: a POV with no
        # domain is complete without one, and a denominator that included it would not be.
        "skipped": skipped,
        "total": len(steps) - skipped,
        "next": nxt.get("key", ""),
        "next_n": nxt.get("n", 0),
        "complete": not pending,
    }
