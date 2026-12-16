"""What is still to be done to a POV, in order, derived from what the row already says.

Standing a POV up is **choose the use cases, provision, broker agent, Gateway, Resource Broker, Entitle agent,
wire-up, share** — and until this module the page stated that order nowhere. Every step was
a button, none of them said whether it was the *next* one, and a step pressed out of turn
fails with a refusal that reads like a bug rather than like a queue. So an SE learned the
sequence from a runbook or from somebody else, and the page they were looking at knew it all
along.

This turns the readiness signals ``api/pov.py::_serialize`` has already computed into one
ladder, so the page can answer "what do I press next" instead of offering eleven controls
and a guess.

**It reads, and it reads nothing new.** Every key comes from a ``describe`` that already ran
for that row — ``pov_broker``, ``pov_gateway``, ``pov_resource_broker``,
``pov_entitle_agent``, ``pov_wireup``, ``pov_share`` — each of which states in its own
docstring that it makes no network call. This module holds no session, runs no query and
reaches nothing. That is what makes it free to put on a list endpoint which renders one row
per POV, where a per-step live check would make the page as slow as the slowest customer's
network.

**A finished job is not evidence.** The one place that matters most is the wire-up.
``run_env_wireup``'s failure gate is ``if failed and not wired``, and a VM that ``wireable``
refuses increments *skipped*, not *failed* — so a POV whose guests all report no OS runs the
wire-up, skips every guest, and finishes **completed** with ``wired == 0``. The /jobs row is
green and nothing was wired. Every step here is therefore derived from the *artifact*
(``wired_count``, an enrolled agent, a minted token, a published link), never from a job's
status, and ``wireup`` refuses to call itself done on a count of zero. Surfacing that is the
most useful thing this module does, because it is a failure the page currently reports as a
success.

**Two steps can never be `done`, and that is why there are six states.** There is no stored
"installed" truth for the Gateway or the Resource Broker. A Gateway is a *cluster*: its name
is present whether or not a node of it is connected, which is why ``pov_gateway.status`` is a
live read behind a button. And of the Resource Broker, ``templates/pov/detail.html`` already
says it outright — what this dashboard knows is whether the install has everything it needs,
not whether it ran. Those two therefore report ``configured``: everything needed is in place,
and whether it took is a live question. Inventing a green tick there would be the one
genuinely harmful thing this module could do, and calling them ``ready`` forever would park
the ladder's cursor on them and never advance past.

``skipped`` is a property of the **recipe** — no Password Safe tenant, a platform that
publishes no share link. ``blocked`` is a property of the **run**. Conflating the two is how
a correctly scoped PRA-only POV reads as half broken, so they are separate states and the
page must render ``skipped`` as grey rather than as a warning.
"""
from __future__ import annotations

# The artifact exists. Derived from the artifact, never from a job's status.
DONE = "done"
# Something is in flight. Pressing anything else is refused by `may_act_on` anyway.
RUNNING = "running"
# This is the next thing to press.
READY = "ready"
# It needs something first, and `detail` says what.
BLOCKED = "blocked"
# This POV was never going to have it. Not a warning.
SKIPPED = "skipped"
# Everything this dashboard needs is in place; whether the install ran is a LIVE question.
# Only the Gateway and the Resource Broker ever report this — see the module docstring.
CONFIGURED = "configured"

# States that stop the ladder: the cursor points at the first step in one of them.
_CURSOR_STATES = (READY, BLOCKED)

# Where a step's job id lives on the row, for the steps that have one. A mapping rather
# than a special case, so a step that gains a job id later is one line here.
_JOB_KEYS = {"environment": "provision_job_id", "rb_installer": "ui_robot_job_id"}


def _int(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _join(items: list) -> str:
    """"a, b and c" — for a refusal that names several missing things at once.

    Naming all of them matters: a message that reveals one missing field per press is how
    an operator presses the same button four times.
    """
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


def _no_tenant(product: str) -> str:
    """Why a product's steps are grey, phrased as a choice rather than a verdict.

    "Choose later" is a real answer on the create form — a POV is routinely stood up while
    the customer's appliance is still being provisioned — so a POV with no tenant for a
    product is not necessarily a POV that will never have one. Grey either way, because it
    is not a warning, but the remedy has to be in the text or the ladder reads as though it
    has decided something it has not.
    """
    return (f"this POV names no {product} tenant — pick one in the Tenants column to "
            f"bring these steps into its ladder")


def _not_chosen(product: str) -> str:
    """Why a product's steps are grey when the POV has chosen not to test it."""
    return (f"{product} is not in this POV's use cases — change that on the Use cases "
            f"chosen step to bring these steps back")


def _out(p: dict, *products: str) -> str:
    """The first of ``products`` (keys) this POV's chosen use cases leave out, as a label.

    Read off the serialised ``use_case_products`` string rather than through
    ``pov_use_case_scope``, because this module imports nothing. Blank means nobody has
    chosen, which leaves out nothing -- so a POV from before the choice existed keeps the
    ladder it had.
    """
    raw = str(p.get("use_case_products") or "").strip()
    if not raw:
        return ""
    chosen = raw.split(",")
    labels = {"pra": "PRA", "password_safe": "Password Safe", "entitle": "Entitle"}
    for product in products:
        if product not in chosen:
            return labels[product]
    return ""


# Lab platforms whose guests are separate VMs with no domain of their own (the cloud ones).
# Spelled here because this module imports nothing; `lab_platforms.CLOUD_PLATFORMS` is the
# source and tests/test_pov_setup_steps.py holds the two together.
_CLOUD_PLATFORMS = ("aws", "azure", "gcp", "oci")
DOMAIN_CONTROLLER_ROLE = "domain-controller"

# Steps a POV can be told it does not need (a POV with no Active Directory). The list the
# page sends back in `setup_optout`; `pov_ps_bootstrap.OPTIONAL_STEPS` is what accepts it.
OPTIONAL = ("domain", "domain_accounts")


def _ps_off(p: dict) -> str:
    """Why this POV's Password Safe steps are grey, or ``""`` when they apply."""
    if _out(p, "password_safe"):
        return _not_chosen("Password Safe")
    if not p.get("ps_tenant_id"):
        return _no_tenant("Password Safe")
    return ""


def _opted_out(p: dict, key: str) -> bool:
    return key in (p.get("setup_optout") or [])


# ── one resolver per step: (state, detail, action) ───────────────────────────
#
# `action` names what the page should offer, never a URL — the row already owns the
# handlers, and a target built here would be a second place the route lives.


def _use_cases(p: dict):
    """Which use cases this POV tests -- the first decision, and a choice, not a job.

    Never ``blocked`` and nothing depends on it: a POV from before this step existed has
    no choice recorded and must keep working, so the step only ever asks.
    """
    raw = str(p.get("use_case_products") or "").strip()
    if not raw:
        return (READY, "pick what this POV tests: Password Safe, PRA, Total PASM (both), "
                       "Entitle, or a mix — and untick any use case you will not run",
                "use_cases")
    detail = str((p.get("use_case_scope") or {}).get("label") or raw)
    total = (p.get("use_cases") or {}).get("total") if isinstance(p.get("use_cases"),
                                                                   dict) else None
    if total is not None:
        detail += f" — {total} use case{'' if total == 1 else 's'}"
    return DONE, detail, "use_cases"


def _environment(p: dict):
    status = str(p.get("status") or "")
    if status == "active":
        return DONE, "", ""
    if status == "provisioning":
        return RUNNING, "creating the environment on the lab platform", ""
    if status == "destroying":
        return SKIPPED, "this POV is being destroyed", ""
    if status == "failed":
        return BLOCKED, str(p.get("error_message") or "the provision failed"), ""
    return BLOCKED, f"the environment is {status or 'in an unknown state'}", ""


def _guest_os(p: dict):
    """Every guest's OS known — the step with no job, and the usual real blocker.

    Skytap reports no guest-OS field, so the dashboard infers one and answers *unknown*
    rather than guessing: an SSH jump built to a Windows box fails at session launch, in
    front of whoever clicked it. Unknown is therefore a state an operator has to end, and
    until they do, the broker's auto-detection, the wire-up, the Password Safe half and the
    guest steps are all blind to that guest.
    """
    if str(p.get("status") or "") != "active":
        return BLOCKED, "the environment has to be running first", ""
    total = _int(p.get("vm_count"))
    if not total:
        return BLOCKED, "the environment has reported no VMs yet", ""
    unknown = _int(p.get("os_unknown_count"))
    if not unknown:
        return DONE, "", ""
    named = [str(n) for n in (p.get("os_unknown_names") or [])]
    more = " and others" if unknown > len(named) else ""
    detail = f"{unknown} of {total} guests report no OS"
    if named:
        detail += f": {', '.join(named)}{more}"
    detail += (". Set it on the POV's VMs tab — the wire-up skips a guest whose OS is "
               "unknown and still reports success.")
    return BLOCKED, detail, "vms"


def _broker(p: dict):
    """The broker agent, which every in-environment install is leased by.

    ``pov_broker.describe`` reports ``agent_service.status_of`` plus one value that function
    does not have: ``none``, for a POV with no broker at all.
    """
    status = str(p.get("broker_status") or "none")
    if status == "online":
        return DONE, "", ""
    if status == "enrolling":
        return RUNNING, "waiting for the agent to redeem its enrolment code", ""
    error = str(p.get("broker_error") or "")
    if status == "none":
        if str(p.get("status") or "") != "active":
            return BLOCKED, "the environment has to be running first", ""
        # NOT "not started yet". `run_env_provision` installs the broker inline at its last
        # step, and `ensure_broker` waits out the enrolment code's full TTL before
        # returning — so by the time the environment is active there is nothing still
        # coming, and the remedy is already recorded on the row.
        return READY, error or ("the control node's agent was never enrolled. Press "
                                "Install control node to install and enrol it."), "broker"
    # offline | revoked — the agent existed and does not answer. Re-brokering replaces it.
    return READY, error or f"the control node's agent is {status}. Install control node to replace it.", "broker"


def _gateway(p: dict):
    if _out(p, "pra"):
        return SKIPPED, _not_chosen("PRA"), ""
    if not p.get("pra_tenant_id"):
        return SKIPPED, _no_tenant("PRA"), ""
    if p.get("gateway_ready"):
        # `configured`, never `done` — see the module docstring.
        return (CONFIGURED,
                "configured; Check asks the appliance whether a node is connected",
                "gateway")
    if not p.get("broker_agent_id"):
        return BLOCKED, "needs an enrolled control node agent to run on", "gateway"
    # A missing name or key is no longer a blocker: Create & install makes the Gateway in
    # PRA with the tenant's API account and stores the key it returns.
    if p.get("gateway_name") and not p.get("gateway_has_key"):
        return (READY, f"{p.get('gateway_name')!r} is named but has no deploy key — "
                       f"Create & install, or paste its key", "gateway")
    return (READY, "Create & install creates the Gateway in PRA and installs it on the "
                   "control node", "gateway")


def _resource_broker(p: dict):
    if _out(p, "password_safe"):
        return SKIPPED, _not_chosen("Password Safe"), ""
    if not p.get("ps_tenant_id"):
        return SKIPPED, _no_tenant("Password Safe"), ""
    if p.get("rb_ready"):
        return (CONFIGURED,
                "configured; this dashboard cannot read back whether the install ran",
                "resource_broker")
    missing = []
    if not p.get("rb_asset"):
        missing.append("a staged installer")
    if not p.get("rb_zone"):
        missing.append("a resource zone")
    if not p.get("rb_has_key"):
        missing.append("an installer key")
    if not p.get("broker_agent_id"):
        missing.append("an enrolled control node agent")
    return BLOCKED, "needs " + _join(missing), "resource_broker"


def _ps_tenant(p: dict):
    """The tenant items the API lets this dashboard create: functional accounts and groups.

    Judged on the marks ``pov_ps_bootstrap`` records (and on the account ids a wire-up
    mints), never on a call returning. The readiness list on the Readiness tab judges the same
    items by reading the tenant, so the two agree once this has run.
    """
    why = _ps_off(p)
    if why:
        return SKIPPED, why, ""
    done = p.get("ps_setup") or {}
    missing = [label for key, label in (("functional_accounts", "functional accounts"),
                                        ("user_groups", "user groups")) if not done.get(key)]
    if not missing:
        return DONE, "functional accounts and user groups are in the tenant", ""
    return (READY, f"Creates the {_join(missing)} this POV uses in Password Safe. Safe to "
                   f"press again: what exists is left alone.", "ps_tenant")


def _domain(p: dict):
    """A domain for the Windows servers, and the directory that lets Password Safe use it.

    The one step a POV can simply not need, so it has three ways to be grey: no Password Safe,
    no Windows server (or no domain controller in a cloud template), and the operator saying
    so. Only a cloud template with a ``domain-controller`` guest can have the domain BUILT
    here; any other POV brings its own and only needs its directory added.
    """
    why = _ps_off(p)
    if why:
        return SKIPPED, why, ""
    if _opted_out(p, "domain"):
        return SKIPPED, "marked not needed for this POV", ""
    if not _int(p.get("windows_count")):
        return SKIPPED, "this POV has no Windows server, so there is no domain to set up", ""
    done = p.get("ps_setup") or {}
    if done.get("directories"):
        name = str(p.get("ps_setup_domain") or "")
        return DONE, (f"{name} is a directory in Password Safe" if name
                      else "the domain's directory is in Password Safe"), ""
    roles = p.get("cell_role_counts") or {}
    if roles.get(DOMAIN_CONTROLLER_ROLE):
        if not p.get("broker_agent_id"):
            return BLOCKED, "needs an enrolled control node agent", "domain_build"
        return (READY, "Promotes the domain controller, joins the other Windows servers and "
                       "adds the directory to Password Safe. Takes several minutes.",
                "domain_build")
    if str(p.get("platform") or "") in _CLOUD_PLATFORMS:
        return (SKIPPED, "this cloud template has no domain-controller VM. Give one Windows VM "
                         "the domain-controller role to build a domain here, or leave it", "")
    return (READY, "Name the domain and an admin login on the Readiness tab to add its directory "
                   "to Password Safe", "domain_register")


def _domain_accounts(p: dict):
    """The POV's domain accounts vaulted and linked — optional, and only after a domain."""
    state, detail, _action = _domain(p)
    if state == SKIPPED:
        return SKIPPED, detail, ""
    if _opted_out(p, "domain_accounts"):
        return SKIPPED, "marked not needed for this POV", ""
    raw_accounts = p.get("ad_accounts")
    accounts: dict = raw_accounts if isinstance(raw_accounts, dict) else {}
    vaulted = _int(accounts.get("vaulted"))
    if vaulted:
        return DONE, (f"{vaulted} account(s) vaulted, {_int(accounts.get('links'))} "
                      f"link(s) to servers"), ""
    if state != DONE:
        return BLOCKED, "needs the domain's directory in Password Safe first", ""
    if not accounts.get("configured"):
        return (READY, "Name the domain controller on the Readiness tab, then create, vault and "
                       "link the accounts", "ad_accounts")
    return READY, "Create, vault and link the domain's accounts", "ad_accounts"


def _rb_installer(p: dict):
    """The installer and its key fetched from Password Safe by the UI robot.

    Judged on the artifacts the Resource Broker step reads (a staged installer and a stored
    key), never on the robot job, for the same reason as every step here. A POV whose operator
    staged both by hand is simply done, which is why this step is never a gate on
    ``resource_broker``.
    """
    if _out(p, "password_safe"):
        return SKIPPED, _not_chosen("Password Safe"), ""
    if not p.get("ps_tenant_id"):
        return SKIPPED, _no_tenant("Password Safe"), ""
    if p.get("rb_asset") and p.get("rb_has_key"):
        return DONE, f"installer {p['rb_asset']} and its key are stored", ""
    if p.get("ui_robot_job_id"):
        if p.get("ui_robot_task", "installer") == "installer":
            return RUNNING, "the UI robot is fetching the installer", ""
        # The other task (the PRA integration) holds the POV's one robot slot.
        return BLOCKED, "the UI robot is busy with another task; fetch once it finishes", ""
    block = p.get("ui_robot_installer_block")
    if block:
        return BLOCKED, f"{block}. Or stage the installer and key by hand.", "ui_robot_installer"
    return (READY, "Log in to Password Safe and fetch the installer and its key",
            "ui_robot_installer")


def _entitle_agent(p: dict):
    if _out(p, "entitle"):
        return SKIPPED, _not_chosen("Entitle"), ""
    if not p.get("entitle_tenant_id"):
        return SKIPPED, _no_tenant("Entitle"), ""
    if p.get("entitle_agent_installed"):
        return DONE, "", ""
    if p.get("entitle_agent_ready"):
        return READY, "", "entitle_agent"
    return BLOCKED, "needs an enrolled control node agent", "entitle_agent"


def _wireup(p: dict):
    """The VMs in PRA, Password Safe and Entitle — judged on artifacts, never on the job."""
    if _out(p, "pra"):
        return SKIPPED, _not_chosen("PRA"), ""
    if not p.get("pra_tenant_id"):
        return SKIPPED, _no_tenant("PRA"), ""
    total = _int(p.get("vm_count"))
    wired = _int(p.get("wired_count"))
    errors = _int(p.get("wiring_error_count"))
    unknown = _int(p.get("os_unknown_count"))
    if total and wired >= total and not errors:
        return DONE, "", ""
    if not p.get("wireup_ready"):
        missing = []
        if not p.get("gateway_name"):
            missing.append("a Gateway name")
        if not total:
            missing.append("at least one VM")
        return BLOCKED, "needs " + _join(missing or ["a resolvable PRA tenant"]), "wireup"
    if not wired and total and unknown >= total:
        # The failure this module exists to surface: every guest would be skipped, the job
        # would complete, and the row would read as a success with nothing behind it.
        return BLOCKED, ("no guest has a known OS, so this would skip every one of them "
                         "and still report success. Set their OS first."), "vms"
    if errors and not wired:
        return READY, (f"{errors} of {total} VMs failed to wire. The POV's Readiness tab has "
                       f"each row's reason."), "wireup"
    if wired < total:
        detail = f"{wired} of {total} VMs wired"
        if errors:
            detail += f", {errors} with errors"
        if unknown:
            detail += f", {unknown} with no OS"
        return READY, detail + ". Run it again to pick up the rest.", "wireup"
    return READY, "", "wireup"


def _ot_adapter(p: dict):
    """The OT DMZ broker's Entitle adapter -- only on a POV with an OT simulator guest.

    Judged on the registration, the artifact this dashboard records, never on the deploy
    job: the deploy is queued on the broker agent and the step is done when Entitle holds
    an integration for it.
    """
    roles = p.get("cell_role_counts") or {}
    if not roles.get("ot-sim"):
        return SKIPPED, "this POV has no OT simulator guest", ""
    if _out(p, "entitle"):
        return SKIPPED, _not_chosen("Entitle"), ""
    if not p.get("entitle_tenant_id"):
        return SKIPPED, _no_tenant("Entitle"), ""
    if p.get("ot_adapter_registered"):
        mode = "dry run" if p.get("ot_adapter_dry_run", True) else "live HMI grants"
        return DONE, f"registered ({mode})", ""
    missing = []
    if not roles.get("ot-broker"):
        missing.append("a guest with the ot-broker cell role")
    if not p.get("entitle_agent_installed"):
        missing.append("the Entitle agent, installed on that guest")
    if not (p.get("cell_wired_counts") or {}).get("ot-sim"):
        missing.append("the HMI Web Jump (run Wire up)")
    if missing:
        return BLOCKED, "needs " + _join(missing), "ot_adapter"
    return READY, "", "ot_adapter"


def _pra_ps(p: dict):
    """PRA can inject this POV's Password Safe credentials — judged on the stored COUNTS
    from ``pov_pra_ps_link``, never on whether a call returned.

    The integration itself is a PRA /login setting with no API, so the honest blocked
    state is "PRA sees none of them", with the checklist behind the action.
    """
    left_out = _out(p, "pra", "password_safe")
    if left_out:
        return SKIPPED, _not_chosen(left_out), ""
    if not p.get("pra_tenant_id") or not p.get("ps_tenant_id"):
        return SKIPPED, "needs both a PRA and a Password Safe tenant", ""
    # The VENDOR accounts, not the guests onboarded: the admin account is onboarded too but is
    # never linked, so a POV with onboarded guests and no vendor account has nothing to offer.
    if not _int(p.get("vendor_account_count")):
        return BLOCKED, ("no guest has its vendor account vaulted in Password Safe yet — "
                         "run the wire-up first"), "wireup"
    linked = _int(p.get("pra_ps_linked_count"))
    matched = _int(p.get("pra_ps_matched_count"))
    if linked:
        return DONE, f"{linked} vendor account(s) usable from their jump items", ""
    if matched:
        return (READY, f"PRA sees {matched} of this POV's vendor account(s) — Link them "
                       f"to their jump items", "pra_ps")
    if p.get("pra_ps_checked"):
        return (BLOCKED, ("PRA sees none of this POV's vendor accounts. Create the Password "
                          "Safe connection in PRA (Create integration, or /login > Vault > "
                          "Connections by hand), then Check again"),
                "pra_ps")
    return READY, "Check whether PRA sees this POV's vendor accounts", "pra_ps"


def _share(p: dict):
    if not p.get("shareable"):
        return SKIPPED, "this lab platform publishes no share link", ""
    if p.get("share_url") and not p.get("share_expired"):
        return DONE, "", ""
    if p.get("share_expired"):
        return READY, "the link has expired. Re-share to replace it.", "share"
    if str(p.get("status") or "") != "active":
        return BLOCKED, "the environment has to be running first", ""
    return READY, "", "share"


# The order is the dependency order, and it is the whole point of the module. `guest_os`
# sits ahead of `broker` deliberately: broker auto-detection is blind to a guest with no
# OS, so a POV that reaches the broker step with unknown guests is one whose inline install
# has usually already failed for exactly that reason.
STEPS = (
    ("use_cases",       "Use cases chosen",                  _use_cases),
    ("environment",     "Environment running",               _environment),
    ("guest_os",        "Every guest's OS known",            _guest_os),
    ("broker",          "Control node agent enrolled",       _broker),
    ("gateway",         "PRA Gateway",                       _gateway),
    ("ps_tenant",       "Password Safe tenant set up",       _ps_tenant),
    ("rb_installer",    "Resource Broker installer fetched", _rb_installer),
    ("resource_broker", "Resource Broker",                   _resource_broker),
    ("entitle_agent",   "Entitle agent",                     _entitle_agent),
    ("wireup",          "VMs wired into PRA / PS / Entitle", _wireup),
    ("domain",          "Domain for this POV",               _domain),
    ("domain_accounts", "Domain accounts in Password Safe",  _domain_accounts),
    ("pra_ps",          "Password Safe credentials in PRA",  _pra_ps),
    ("ot_adapter",      "OT HMI access through Entitle",     _ot_adapter),
    ("share",           "Customer share link",               _share),
)

STEP_KEYS = tuple(key for key, _label, _fn in STEPS)

# What each step genuinely needs settled before its button can do anything. Deliberately
# NOT "every earlier step": the Resource Broker, the Entitle agent and the PRA<->PS link are
# optional halves, and locking the share link behind a Password Safe integration the
# customer has not configured yet would park a working POV forever. A dependency the
# server would refuse anyway is the only thing that locks a button.
NEEDS = {
    "use_cases":       (),
    "environment":     (),
    "guest_os":        ("environment",),
    "broker":          ("environment", "guest_os"),
    "gateway":         ("broker",),
    "ps_tenant":       ("guest_os",),
    "rb_installer":    ("broker",),
    "resource_broker": ("environment",),
    "entitle_agent":   ("broker",),
    "wireup":          ("gateway", "guest_os"),
    # The wire-up first, because the accounts link to each server's managed system.
    "domain":          ("broker", "ps_tenant", "wireup"),
    "domain_accounts": ("domain", "wireup"),
    "pra_ps":          ("wireup",),
    "ot_adapter":      ("entitle_agent", "wireup"),
    "share":           ("environment",),
}

# The page that explains each step, as a path under docs/ with no `.md` — the spelling
# `UseCase.docs` uses. A fragment is allowed and is how a step points at its own section of
# a page covering several.
#
# A dict rather than a fourth element in STEPS: the resolvers' `(state, detail, action)`
# contract is unpacked directly by `describe` and by the tests, and a doc path is not a
# function of the row anyway — it is a property of the step, which is what NEEDS already is.
#
# Two steps point at the presenter walkthrough rather than at a deeper page. `broker`
# because the control node is documented twice, once per platform, and a static map can
# only name one — the walkthrough's section is the neutral answer and links on to both.
# `use_cases` because the only other page on it is a design note written for implementers.
_STEP_DOCS = {
    "use_cases":       "profiles/pov/first-pov#choose-the-use-cases",
    "environment":     "profiles/pov/lifecycle#warming-a-pov-up-for-a-demo",
    "guest_os":        "profiles/pov/gateway-and-broker#telling-the-dashboard-what-a-guest-runs",
    "broker":          "profiles/pov/first-pov#enrol-the-control-node-agent",
    "gateway":         "profiles/pov/gateway-and-broker#the-pov-gateway",
    "ps_tenant":       "profiles/pov/ps-runbook#setting-the-tenant-up-from-the-setup-tab",
    "rb_installer":    "profiles/pov/gateway-and-broker#the-resource-broker",
    "resource_broker": "profiles/pov/gateway-and-broker#the-resource-broker",
    "entitle_agent":   "profiles/pov/wiring#the-entitle-agent",
    "wireup":          "profiles/pov/wiring",
    "domain":          "profiles/pov/public-cloud#a-domain-for-a-cloud-pov",
    "domain_accounts": "profiles/pov/wiring#domain-accounts-vaulted-in-password-safe-and-linked-to-the-windows-servers",
    "pra_ps":          "profiles/pov/ps-runbook#password-safe-credentials-in-pra",
    "ot_adapter":      "profiles/pov/demo-cells#just-in-time-hmi-access-through-entitle",
    "share":           "profiles/pov/customer-access/share-link",
}

# A dependency in one of these no longer holds anything up.
_SETTLED = (DONE, SKIPPED, CONFIGURED)


def describe(parts: dict) -> dict:
    """The ladder for one POV row.

    ``parts`` is the dict ``_serialize`` has built so far, so this MUST be called after
    every ``update()`` that contributes to it. Called earlier it would read a half-built
    row and report every step blocked — which would look like a POV problem rather than an
    ordering one, and is the single easiest way to break this module by accident.

    Returns the steps plus a cursor, because "which one is next" is a rule and it belongs
    in one place rather than in each template that renders a ladder.
    """
    steps = []
    for key, label, resolve in STEPS:
        state, detail, action = resolve(parts)
        step = {"key": key, "label": label, "state": state,
                "detail": detail, "action": action, "job_id": "",
                # An optional step can be told "not needed" and told back; the page shows the
                # toggle. `opted_out` is the operator's word, apart from a step that is grey
                # because the POV has no Windows server.
                "optional": key in OPTIONAL, "opted_out": _opted_out(parts, key),
                # `.get` so a step added without a guide serves "" and the row still
                # renders; tests/test_pov_setup_step_docs is what keeps the map complete.
                "docs": f"/docs/{_STEP_DOCS[key]}" if _STEP_DOCS.get(key) else ""}
        job_key = _JOB_KEYS.get(key)
        if job_key and state == RUNNING:
            step["job_id"] = str(parts.get(job_key) or "")
        steps.append(step)

    # `locked_by` names the first unsettled dependency, so a greyed-out button can say
    # which step to finish first instead of just refusing.
    by_key = {s["key"]: s for s in steps}
    for step in steps:
        blocker = next((by_key[n] for n in NEEDS.get(step["key"], ())
                        if n in by_key and by_key[n]["state"] not in _SETTLED), None)
        step["locked"] = blocker is not None
        step["locked_by"] = blocker["label"] if blocker else ""

    # A step in flight stops the cursor dead rather than pointing past it: `may_act_on`
    # refuses every other action while a POV is mid-job, so offering one would be offering
    # a button that answers 409.
    busy = any(s["state"] == RUNNING for s in steps)
    nxt = {}
    if not busy:
        nxt = next((s for s in steps if s["state"] in _CURSOR_STATES), {})

    return {
        "steps": steps,
        "busy": busy,
        # "" when there is nothing to press: either something is running, or the POV is as
        # far along as this dashboard can take it.
        "next": nxt.get("key", ""),
        "next_label": nxt.get("label", ""),
        "next_action": nxt.get("action", ""),
        "next_detail": nxt.get("detail", ""),
        "next_blocked": nxt.get("state", "") == BLOCKED,
        # For the row's summary. `skipped` counts as settled — a PRA-only POV is finished
        # without a Resource Broker, and a denominator that included one would make a
        # correctly scoped evaluation look incomplete forever.
        "settled": sum(1 for s in steps
                       if s["state"] in (DONE, SKIPPED, CONFIGURED)),
        "total": len(steps),
        "complete": not busy and not nxt,
    }
