"""Wiring a POV's VMs into PRA and Password Safe: one jump item and one managed system
per VM.

Slices 6a and 6b. Everything before this made a POV *reachable* — an environment (slice 2), an
agent inside it (slice 3), a tenant to belong to (slice 4), a Gateway to route through
(slice 5). This is the first slice that puts something in front of a **user**: a jump item
per VM, in the customer's own appliance, through that POV's own Gateway.

Four things decide the shape, and three of them are consequences of earlier slices:

**The POV's own Gateway, never the tenant's default.** A POV's jump items must route
through the Gateway installed *inside that environment* — ``PovEnvironment.gateway_name``
— and not through the appliance-wide one. Falling back to that default would build jump items
that authenticate perfectly and cannot reach anything, because no Gateway on the customer's
side has a route into this POV's private network. So a POV with no Gateway is refused.

**The tenant is never the singleton.** ``terraform_pra_service`` reads ``bt_api_host`` and
friends by default, which on a POV instance is the wrong appliance for every POV. Slice 4's
registry answers it, and this is its second consumer — the credentials are threaded through
as a per-call override, and a *partial* override is refused rather than merged.

**The protocol follows the guest.** A Shell Jump is SSH-only, so a Windows VM gets a Remote
RDP jump instead. ``os_family`` is blank when the platform did not say, and slice 3 was
deliberate that blank means *unknown* — so a blank one is skipped with a reason rather than
guessed at. A confident wrong answer here builds an SSH jump to a Windows box, which fails
at session launch in front of whoever clicked it.

**One VM's failure is not the run's failure.** Each artifact is persisted the moment it
exists, and a VM that could not be wired records its reason in ``wiring_error`` and the run
continues. A POV where seven of eight VMs are reachable is worth more than one that rolled
back to zero because the eighth had no address yet.

**Password Safe reaches these VMs through the Resource Broker slice 5b installed, and
``application_host_id`` is NOT what arranges that.** What routes a cloud tenant to a
private address is the broker's resource ZONE and the workgroup mapped to it — a
BeyondInsight configuration step this dashboard performs no part of. The evidence is in
this repo: ``cloud_database_service`` onboards private databases through a Resource Broker
and passes no ``application_host_id`` at all, and ``ps_vm_hook`` passes an operator-typed
config integer. Both work.

So ``PovEnvironment.ps_application_host_id`` is an OPTIONAL override here, passed straight
through when an operator has set it and sent as ``0`` ("leave it to the platform") when
they have not. It used to be a hard precondition, which blocked every Password Safe
onboarding on a column nothing in the codebase ever wrote. If a rotation later fails to
reach a guest, the zone/workgroup mapping is the thing to check first.

**A managed system is named after the POV, never after the guest's address.** Password
Safe names a workgroup-created managed system after its HostName, and the Terraform
provider attaches an account to its system BY NAME. POV environments are cloned from one
template, so two of them very plausibly hold the same private IPs — which is why
``host_name`` is the per-VM label (the same one the jump item carries) and the address
rides ``dns_name`` + ``ip_address``. See ``onboard_vm``.

The Password Safe half is **optional and independent**. A POV wired into PRA is already
useful, and a tenant that has not been given a workgroup or a functional account is a
reason to skip that half with a message, never a reason to fail the jump item that
already worked. The Entitle half is optional on the same terms.

**Entitle needs something the dashboard does not install.** Its SSH ephemeral-accounts
integration reaches a *private* target through an Entitle agent — a Kubernetes deployment
inside the customer's network, named by ``agent_token_name`` on the tenant. This dashboard
installs a Gateway (slice 5) and a Resource Broker (slice 5b) but not that, so a POV whose
Entitle tenant names no agent is skipped with the reason rather than registered against
the install's own tenant. The service raises the same refusal from its own side; this just
gets there first, with a message an SE can act on.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ..database import PovEnvironment, PovEnvironmentVM
from .pra_tenant_api import PRATenantError
from . import (bt_tenant_service, config_service, entitle_registration_service,
               job_service, pov_ad_accounts, pov_cell_roles, pov_domain, pov_functional_account,
               pov_gateway,
               pov_vendor_access, pov_vendor_credentials, pov_windows_functional,
               pra_vendor_api, ps_api_service,
               ps_resource_service, terraform_pra_service)

logger = logging.getLogger(__name__)


class WireupError(Exception):
    """A refusal carrying the remedy, not just the cause."""


# The tag every POV jump item carries in PRA. One value, so an SE can find or filter this
# dashboard's items in an appliance that also holds hand-built ones — and so the reaping
# story is legible from the PRA side as well as this one.
JUMP_TAG = "POV"

# The ports a jump item is created against, by guest. Not configurable: these are the
# protocols the jump TYPES speak, not a preference — a Shell Jump is SSH and a Remote RDP
# jump is RDP, and a port field that disagreed with its jump type would be a way to build
# an item that cannot work.
SSH_PORT = 22
RDP_PORT = 3389


# ── the tenant ───────────────────────────────────────────────────────────────

def _pra_tenant_with_creds(db: Session, env: PovEnvironment):
    """This POV's PRA tenant, refused when it cannot authenticate. No network call."""
    tenant = pov_gateway.pra_tenant(db, env)   # same resolution, same refusals
    if not tenant.client_id or not tenant.secret:
        raise WireupError(
            f"the PRA tenant {tenant.name!r} has no OAuth client id and secret, so "
            f"terraform cannot authenticate to it.")
    return tenant


def _on_shared_group(db: Session, env: PovEnvironment) -> bool:
    """True for a POV whose jump items are in the tenant's appliance-wide Asset Group.

    That is: something is wired and the POV has no group of its own. Such a POV was wired
    before per-POV groups existed, and the tenant's ``jump_group_name`` is the only record
    of where its items are.
    """
    if (env.pra_jump_group_name or "").strip():
        return False
    return bool(db.query(PovEnvironmentVM)
                  .filter(PovEnvironmentVM.environment_id == env.id,
                          PovEnvironmentVM.pra_jump_id.isnot(None)).count())


def shared_group_povs(db: Session, tenant_id: str) -> list:
    """Every POV on this PRA tenant still in its appliance-wide Asset Group, by name.

    :func:`_on_shared_group` asked of a whole tenant: these are the POVs the tenant's
    ``jump_group_name`` is still the only record for, so while this is non-empty the
    fallback in :func:`tenant_override` has a consumer. A destroyed POV is not one; a
    destroying one still is, because its teardown resolves the group through that same
    fallback. Health's BeyondTrust tenants area counts these, so the fallback can be
    removed the day every one has been moved (Move to its own Asset Group) or destroyed.
    """
    from . import pov_env_service
    wired = (db.query(PovEnvironmentVM.environment_id)
               .filter(PovEnvironmentVM.pra_jump_id.isnot(None)))
    rows = (db.query(PovEnvironment)
              .filter(PovEnvironment.pra_tenant_id == tenant_id,
                      PovEnvironment.status != pov_env_service.STATUS_DESTROYED,
                      PovEnvironment.id.in_(wired))
              .order_by(PovEnvironment.name).all())
    # The name test in Python, so "blank" means exactly what _on_shared_group means by it.
    return [env for env in rows if not (env.pra_jump_group_name or "").strip()]


def _shared_group_unnamed(tenant) -> WireupError:
    """The refusal for a POV on the tenant's shared Asset Group when the tenant names none."""
    return WireupError(
        f"this POV's jump items are in the PRA tenant's appliance-wide Asset Group, and the "
        f"tenant {tenant.name!r} no longer names one. Set it on the tenant, or press Move "
        f"to its own Asset Group.")


def preflight(db: Session, env: PovEnvironment) -> None:
    """What Wire up's API refuses before it queues a job. No network call.

    **Not** :func:`tenant_override`, and that difference is the point. ``tenant_override``
    answers which Asset Group jump items go into, and on a POV with nothing wired yet the
    honest answer is "none yet" — :func:`ensure_jump_group` creates ``pov-<name>`` at the
    top of the job. Preflighting with ``tenant_override`` refused exactly that POV, on a
    tenant that names no group, with a 409 before the job that would have fixed it could
    run — which is why SEs were being asked to create a group by hand in /login.

    The tenant's group is demanded only where it is still load-bearing: a POV whose items
    are already in it.
    """
    tenant = _pra_tenant_with_creds(db, env)
    if _on_shared_group(db, env) and not tenant.option("jump_group_name"):
        raise _shared_group_unnamed(tenant)


def tenant_override(db: Session, env: PovEnvironment) -> dict:
    """The three PRA credentials this POV's jump items are created against.

    Resolved through ``bt_tenant_service`` with the POV's explicit id, so a POV whose
    tenant was deleted or disabled is an error rather than a quiet fall back to the
    default — which here would mean creating a customer's jump items in somebody else's
    appliance.

    **Makes no network call, on purpose.** It is called by the Move endpoint's preflight
    and by ``teardown``, and a destroy that has to reach an appliance before it can decide what
    to destroy is a destroy that fails when the appliance is down. Creating the per-POV
    Asset Group is :func:`ensure_jump_group`'s job, once, at the top of the wire-up run.
    """
    tenant = _pra_tenant_with_creds(db, env)
    # This POV's own Asset Group wins, and the tenant's appliance-wide one is the fallback.
    #
    # The fallback is not legacy tolerance, it is the ONLY correct answer for a POV wired
    # before per-POV groups existed: its jump items really are in the tenant's group, and
    # re-homing the name here would point a destroy at a group those items are not in.
    # `pov_vendor_access.blocker` is what tells an operator the consequence — a vendor
    # cannot be scoped to a group every POV shares.
    jump_group = (env.pra_jump_group_name or "").strip() or tenant.option("jump_group_name")
    if not jump_group:
        # Never a blank group handed to terraform. Which sentence depends on whether the
        # tenant's group is actually this POV's only answer — see `_on_shared_group`.
        if _on_shared_group(db, env):
            raise _shared_group_unnamed(tenant)
        raise WireupError(
            "this POV has no Asset Group of its own yet. Press Wire up — it creates one "
            "before building any jump item.")
    return {
        "env": terraform_pra_service.tenant_env(
            tenant.base_url, tenant.client_id, tenant.secret),
        "jump_group_name": jump_group,
        # Deliberately NOT a `jump_group_shared` flag. Whether this POV is on the tenant's
        # shared group is `not env.pra_jump_group_name`, which every caller that cares
        # already has in front of it — `pov_vendor_access.blocker` reads the column and the
        # Access tab reads the blocker. A third spelling here would be a field nobody
        # consumes claiming to be the one answer, which is the shape
        # `bt_tenant_service.OPTION_KEYS` has a comment about.
        "label": tenant.name,
    }


async def ensure_jump_group(db: Session, env: PovEnvironment) -> str:
    """Give this POV its own PRA Asset Group if it does not have one. Returns a log line.

    **Why an Asset Group per POV at all.** A PRA Group Policy grants access BY ASSET GROUP,
    so the tenant's appliance-wide group is the wrong scope for anything a third party is
    attached to: a vendor let into it reaches every POV on that appliance. Nothing else in
    the wire-up cares — jump items work either way — which is exactly why this landed late
    and why the fallback in :func:`tenant_override` has to stay.

    **Why REST and not Terraform.** ``terraform_pra_service`` resolves an Asset Group by name
    through the ``sra_jump_group_list`` data source and its docstring says the group must
    already exist. The provider does have an ``sra_jump_group`` resource, but each VM's
    jump item is its own Terraform workspace — so declaring the group there would put it in
    eight workspaces, and destroying one VM's jump item would try to destroy the group out
    from under the other seven.

    **Adoption is refused.** A same-named group this dashboard did not create is a hard
    refusal, not a reuse. Adopting one would scope a vendor policy to whatever is already
    in it, which is the failure this whole feature exists to prevent, and it is the
    "no silent tenant side effects" rule besides.

    Idempotent: a POV that already has a group whose id matches simply reuses it, so
    pressing Wire up twice is safe.
    """
    if (env.pra_jump_group_name or "").strip() and env.pra_jump_group_id:
        return ""

    # An already-wired POV keeps the group its items are actually in. Moving it would need
    # every jump item destroyed and rebuilt, which is a wire-up teardown, not a side effect
    # of one — and doing it silently would orphan the items in the old group.
    if _on_shared_group(db, env):
        return ("This POV's jump items are in the PRA tenant's appliance-wide Asset Group. "
                "They are left there — moving them means destroying and rebuilding every "
                "one, which is not something a re-run of Wire up should do quietly. Press "
                "Move to its own Asset Group on the Access tab if you need per-POV vendor "
                "access.")

    tenant = pov_gateway.pra_tenant(db, env)
    wanted = pov_vendor_access.JUMP_GROUP_FMT.format(name=env.name)
    existing = await pra_vendor_api.find_jump_group(tenant, wanted)
    if existing is not None:
        found_id = str(existing.get("id") or "")
        if found_id and found_id == (env.pra_jump_group_id or ""):
            env.pra_jump_group_name = wanted
            db.commit()
            return f"Reusing this POV's Asset Group {wanted}."
        raise WireupError(
            f"PRA already holds an Asset Group named {wanted!r} that this dashboard did not "
            f"create. It will not adopt one — a vendor group policy scoped to it would "
            f"hand a third party whatever is already in there. Rename this POV, or remove "
            f"that Asset Group in PRA.")

    row = await pra_vendor_api.create_jump_group(
        tenant, name=wanted, code_name=pov_vendor_access.jump_group_code_name(env),
        comments=f"POV {env.name} ({env.id}). Created by the VM dashboard; removed with "
                 f"the POV.")
    # Checked BEFORE either column is written, and that order is the whole point. Writing
    # the name with a blank id and then raising leaves a row that fails this function's own
    # adoption check forever: the next run finds the group by name, compares it to a blank
    # id, decides it is somebody else's, and refuses with a message telling the operator to
    # rename their POV. A wedge, wearing a misleading remedy.
    new_id = str(row.get("id") or "")
    if not new_id:
        raise WireupError(
            f"PRA created the Asset Group {wanted!r} and returned no id for it, so it "
            f"cannot be scoped or removed from here. Remove it in PRA before re-running.")
    # Both, committed, BEFORE a single jump item is built. The loop after this is N calls
    # that can each fail, and a group created with nothing recorded is a group this
    # dashboard cannot reap — the same rule `_record` follows per artifact.
    env.pra_jump_group_name = wanted
    env.pra_jump_group_id = new_id
    db.commit()
    return (f"Created this POV's own Asset Group {wanted} (id {new_id}), so a vendor can be "
            f"scoped to this POV and nothing else.")


def gateway_name(env: PovEnvironment) -> str:
    """The Gateway a POV's jump items route through.

    **Never the tenant's appliance-wide default.** That one lives on the customer's side
    of the world and has no route into this POV's private network, so a jump item pointed at it
    is created successfully, looks correct in the appliance, and times out at session
    launch — the failure that costs the most to diagnose because nothing reports it until
    a person clicks.
    """
    name = (env.gateway_name or "").strip()
    if not name:
        raise WireupError(
            "this POV has no Gateway, so its jump items would have nothing to route "
            "through. Install one from the Gateway column first — the tenant's "
            "appliance-wide Gateway cannot see inside this environment.")
    return name


# ── the Password Safe tenant ─────────────────────────────────────────────────

async def ps_context(db: Session, env: PovEnvironment, *, mint: bool = True) -> dict:
    """Everything the Password Safe half needs, or a refusal naming what is missing.

    Resolved once per run rather than per VM: a missing workgroup is not something the
    second VM will do better at, and the functional-account lookups are two REST round
    trips to a customer's tenant that should not be repeated eight times.

    Returns ``{}`` — not an error — when the POV has no Password Safe tenant at all. The
    two halves of this wire-up are independent, and a POV wired into PRA alone is a
    perfectly good POV.

    ``mint=False`` resolves the functional accounts and never creates one. **Teardown
    must pass it.** Teardown calls this only to get the tenant credentials it off-boards
    with, and a creating read there would mint an account seconds before deleting
    everything — worse, it would read credentials from guests already on their way out,
    so it would usually fail and mask the teardown's real outcome with a refusal about
    provisioning.
    """
    if not env.ps_tenant_id:
        return {}
    try:
        tenant = bt_tenant_service.resolve(db, "password_safe", env.ps_tenant_id)
    except bt_tenant_service.BTTenantError as exc:
        raise WireupError(
            f"this POV's Password Safe tenant could not be resolved: {exc}") from None

    run_as = tenant.option("api_account_name")
    workgroup = tenant.option("workgroup")
    if not run_as:
        raise WireupError(
            f"the Password Safe tenant {tenant.name!r} names no run-as user, which the "
            f"passwordsafe Terraform provider requires. Set it on the tenant.")
    if not workgroup:
        raise WireupError(
            f"the Password Safe tenant {tenant.name!r} names no workgroup, so there is "
            f"nowhere for a managed system to land. Set it on the tenant.")

    api = ps_api_service.tenant_creds(tenant.base_url, tenant.client_id, tenant.secret)
    tf = ps_resource_service.tenant_creds(
        tenant.base_url, tenant.client_id, tenant.secret, run_as)
    try:
        workgroup_id = await ps_api_service.get_workgroup_id(workgroup, api)
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: resolving the Password Safe workgroup failed", env.id,
                       exc_info=True)
        raise WireupError(
            f"could not resolve workgroup {workgroup!r} in Password Safe tenant "
            f"{tenant.name!r} ({type(exc).__name__}) — check the name and the API "
            f"account's permissions.") from None

    # Both are optional here and refused per VM instead: a POV with only Linux guests has
    # no use for a Windows functional account, and demanding one would block a wire-up
    # that could have completed.
    #
    # A NAME on the tenant is the customer's own account: resolved, used as-is, and never
    # touched at teardown. A BLANK one means this dashboard mints a per-POV account from
    # the guests' own login — the only honest answer for a POV tenant where neither
    # account exists yet, and the reason this half used to skip every VM on a fresh one.
    # See services/pov_functional_account.
    #
    # A per-family mint failure is COLLECTED rather than raised, for the same reason the
    # whole half is optional: a POV whose Linux guests agree and whose Windows guests do
    # not should still onboard its Linux VMs, with each Windows VM saying why it did not.
    # Raising here would cost both.
    accounts, problems = {}, {}
    for family, option in (("linux", "linux_functional_account"),
                           ("windows", "windows_functional_account")):
        name = tenant.option(option)
        if name:
            try:
                accounts[family] = await ps_api_service.get_functional_account(name, api)
            except Exception as exc:  # noqa: BLE001
                logger.warning("POV %s: functional account %r lookup failed", env.id,
                               name, exc_info=True)
                raise WireupError(
                    f"could not resolve the {family} functional account {name!r} in "
                    f"Password Safe tenant {tenant.name!r} "
                    f"({type(exc).__name__}).") from None
            continue
        # Teardown needs the tenant credentials, not the accounts: `cleanup` reads the
        # minted ids off the row itself. So resolve nothing here — a resolve that failed
        # transiently would make `ensure` forget the id, and a forgotten id is an account
        # left in a customer's tenant that nothing can find again.
        if not mint:
            continue
        # No guests of this family means nothing to mint FOR and nothing that would use
        # it — the ordinary shape of a Linux-only POV, not a problem to report. Minting
        # anyway would leave an unused credential in a customer's tenant.
        if not pov_functional_account.guests_of(db, env, family):
            continue
        # On AWS the Windows account is the dashboard's own local account, so it is only
        # worth minting once at least one guest has it. Otherwise the tenant would hold a
        # credential that works nowhere.
        if (family == "windows" and pov_windows_functional.applies(env)
                and not any(pov_windows_functional.prepared(env, vm)
                            for vm in pov_windows_functional.prepare_guests(db, env))):
            problems[family] = (f"no Windows guest has the {pov_windows_functional.ACCOUNT} "
                                f"account yet, so there is no functional account to create.")
            continue
        try:
            accounts[family] = await pov_functional_account.ensure(
                db, env, family, api=api)
        except pov_functional_account.FunctionalAccountError as exc:
            problems[family] = str(exc)
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: minting the %s functional account failed", env.id,
                           family, exc_info=True)
            problems[family] = (f"the {family} functional account could not be created "
                                f"({type(exc).__name__}) — see the dashboard log.")

    return {"tf": tf,
            # The REST credentials, kept alongside the terraform ones because the
            # functional-account calls are REST and terraform has no resource for them.
            # Carried rather than re-derived: re-resolving the tenant at teardown is how a
            # delete ends up pointed at the install's own Password Safe.
            "api": api,
            "workgroup_id": workgroup_id, "accounts": accounts,
            # Why a family has no account, when the reason is more specific than "none was
            # named". Read by `onboard_vm` so the VM's skip line carries it.
            "account_problems": problems,
            # The families whose account this run CREATED in the tenant, so the job log can
            # say so. An account minted in a customer's Password Safe is a side effect, and
            # a side effect nobody can see in the run that caused it is the shape this
            # codebase treats as a bug.
            "minted": {fam: acct["id"] for fam, acct in accounts.items()
                       if acct.get("created")},
            # 0 means "leave it to the platform", which is what every other caller in
            # this codebase sends. Only an operator-set override is ever non-zero.
            "application_host_id": int(env.ps_application_host_id or 0),
            "label": tenant.name}


# ── the Entitle tenant ───────────────────────────────────────────────────────

# Where a POV's Entitle SSH key lives. Per-POV rather than per-tenant because it is the
# key baked into THAT template's guests — the same storage shape the Gateway deploy key
# and the Resource Broker installer key use.
_ENTITLE_KEY_FMT = "pov/{env_id}/entitle_ssh_key"


def entitle_key_config_key(env_id: str) -> str:
    return _ENTITLE_KEY_FMT.format(env_id=env_id)


def set_entitle_key(env: PovEnvironment, pem: str) -> None:
    """Store a POV's Entitle SSH private key, encrypted. Blank clears it."""
    config_service.set(entitle_key_config_key(env.id), (pem or "").strip())


def has_entitle_key(env: PovEnvironment) -> bool:
    return bool(config_service.get(entitle_key_config_key(env.id)))


def clear_entitle_key(env: PovEnvironment) -> None:
    try:
        config_service.delete(entitle_key_config_key(env.id))
    except Exception:  # noqa: BLE001 — teardown must survive a key already gone
        logger.debug("POV %s: no Entitle SSH key to clear", env.id)


async def entitle_tenant_ctx(db: Session, env: PovEnvironment) -> dict:
    """This POV's Entitle tenant, and the two ids EVERY integration in it needs.

    ``{}`` — not an error — when the POV has no Entitle tenant. The three halves of the
    wire-up are independent, and a POV without Entitle is a perfectly good POV.

    Split out of :func:`entitle_context` because two different kinds of integration are
    created against this tenant and they need different things. This is the part they
    share: whose tenant, and the owner and workflow ids ``_common_attrs_hcl`` refuses
    without. The SSH connector's extra prerequisites — an agent token, and a private key —
    layer on top in ``entitle_context``; a REST adapter is called by Entitle over public
    HTTPS and needs neither, so demanding them there would block a registration on
    prerequisites that do not apply to it.
    """
    if not env.entitle_tenant_id:
        return {}
    try:
        tenant = bt_tenant_service.resolve(db, "entitle", env.entitle_tenant_id)
    except bt_tenant_service.BTTenantError as exc:
        raise WireupError(
            f"this POV's Entitle tenant could not be resolved: {exc}") from None

    missing = [label for label, value in (
        ("an owner id", tenant.option("owner_id")),
        ("a workflow id", tenant.option("workflow_id")),
    ) if not value]
    if missing:
        raise WireupError(
            f"the Entitle tenant {tenant.name!r} names {' and '.join(missing)}, which an "
            f"integration cannot be created without. Set them on the tenant.")

    return {
        "tenant": tenant,
        "ctx": entitle_registration_service.tenant_ctx(
            api_key=tenant.secret, endpoint=tenant.base_url,
            owner_id=tenant.option("owner_id"),
            workflow_id=tenant.option("workflow_id"),
            agent_token_name=agent_token_name(env, tenant),
            ssh_sudo_user=tenant.option("ssh_sudo_user")),
        "label": tenant.name,
    }


def agent_token_name(env: PovEnvironment, tenant) -> str:
    """The Entitle agent a POV's integrations must name — **its own first**.

    A tenant is per customer and a POV is not: two POVs for the same customer share one
    Entitle tenant, and the tenant's ``agent_token_name`` can only ever name one agent.
    Whichever POV installed second would create integrations pointed at the first one's
    network, and nothing would error — Entitle creates the integration happily and the
    SSH connector simply cannot reach the host. So an agent this dashboard installed *in
    this environment* wins, and the tenant option stays what it was: the answer for an
    agent an SE deployed by hand.
    """
    from . import pov_entitle_agent
    return pov_entitle_agent.agent_token_name(env) or tenant.option("agent_token_name")


async def entitle_context(db: Session, env: PovEnvironment) -> dict:
    """Everything the SSH half needs, or a refusal naming what is missing.

    ``{}`` — not an error — when the POV has no Entitle tenant. The three halves of this
    wire-up are independent, and a POV without Entitle is a perfectly good POV.

    The tenant and its owner/workflow ids come from :func:`entitle_tenant_ctx`; what is
    added here is what the **SSH ephemeral-accounts connector** specifically needs, and
    neither is a general Entitle requirement.
    """
    base = await entitle_tenant_ctx(db, env)
    if not base:
        return {}
    tenant = base["tenant"]

    if not tenant.option("ssh_sudo_user"):
        raise WireupError(
            f"the Entitle tenant {tenant.name!r} names no SSH sudo user, which the "
            f"ephemeral-accounts connector cannot mint an account without. Set it on the "
            f"tenant.")

    agent = agent_token_name(env, tenant)
    if not agent:
        # Said here, in front of the operator, rather than letting the terraform apply
        # fail with the provider's version of it half a minute later. The remedy names
        # the button first: this used to be the one prerequisite the dashboard could not
        # satisfy, and an SE who reads only the old half of this sentence goes off to
        # deploy Kubernetes by hand.
        raise WireupError(
            f"this POV has no Entitle agent, and the tenant {tenant.name!r} names none "
            f"either. A POV's VMs are on a private network, and Entitle reaches a private "
            f"target through an agent running inside it. Press Entitle agent on this POV "
            f"to install one, or name an agent you deployed yourself on the tenant.")

    pem = config_service.get(entitle_key_config_key(env.id))
    if not pem:
        raise WireupError(
            "this POV has no Entitle SSH key. Entitle's ephemeral-accounts integration "
            "authenticates with a key, not a password — add the private half of the key "
            "baked into this template's guests.")

    return {
        "ctx": base["ctx"],
        "sudo_user": tenant.option("ssh_sudo_user"),
        "private_key": pem,
        "label": tenant.name,
    }


# ── per-VM ───────────────────────────────────────────────────────────────────

def wireable(vm: PovEnvironmentVM) -> str:
    """Why this VM cannot be wired, or "" when it can."""
    if not (vm.private_ip or "").strip():
        return ("no private address — the platform reports one once the VM is running, "
                "so power the environment on and refresh")
    family = vm.guest_os
    if family not in ("linux", "windows"):
        # Blank means the platform did not say. Slice 3 refused to guess for exactly this
        # reason: an SSH jump to a Windows box fails at session launch, in front of
        # whoever clicked it.
        return ("the platform did not report an OS, and guessing would build an SSH jump "
                "to a Windows box or the reverse")
    return ""


def _record(db: Session, vm: PovEnvironmentVM, *, jump_id: str = "", state: str = "",
            vault_id: str = "", error: str = "", ps_system_id: str = "",
            ps_account_id: str = "", ps_state: str = "",
            entitle_id: str = "", entitle_state: str = "") -> None:
    """Persist one VM's outcome immediately.

    The moment the artifact exists, not at the end of the run. A re-derived id is how you
    delete the wrong thing at teardown, and a run that crashed halfway with nothing written
    leaves items in a customer's appliance that this dashboard no longer knows about.
    """
    if jump_id:
        vm.pra_jump_id = jump_id
    if state:
        vm.pra_jump_tf_state = state
    if vault_id:
        vm.vault_account_id = vault_id
    if ps_system_id:
        vm.ps_managed_system_id = ps_system_id
    if ps_account_id:
        vm.ps_managed_account_id = ps_account_id
    if ps_state:
        vm.ps_registration_tf_state = ps_state
    if entitle_id:
        vm.entitle_integration_id = entitle_id
    if entitle_state:
        vm.entitle_tf_state = entitle_state
    vm.wiring_error = error or None
    db.commit()


async def wire_vm(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *,
                  tenant: dict, gateway: str) -> str:
    """Create one VM's jump item. Returns a line for the job log.

    Idempotent in the only way that matters: a VM that already has a jump item is skipped
    rather than given a second one. PRA will happily create two items with the same name
    pointing at the same host, and the second is invisible in this database — so the check
    is here rather than left to the appliance.
    """
    if vm.pra_jump_id:
        return f"{vm.name}: already wired (jump {vm.pra_jump_id})."

    problem = wireable(vm)
    if problem:
        _record(db, vm, error=problem)
        return f"{vm.name}: skipped — {problem}."

    label = f"{env.name}-{vm.name}"
    windows = vm.guest_os == "windows"

    try:
        if windows:
            # No Vault account is made here. Password Safe is the only vault: the guest's
            # admin is onboarded there (`onboard_vm`) and the VENDOR account is added beside
            # it (`pov_vendor_credentials`), and PRA's Password Safe integration offers that
            # account on this jump item (`pov_pra_ps_link`). A second copy of the admin
            # password directly in the PRA Vault was never connected to either, so PRA's
            # Password Safe tab stayed empty while the same login sat unused beside it.
            # Without an injectable credential the jump item still works; the user just
            # types one.
            result = await terraform_pra_service.provision_rdp_jump(
                name=label, hostname=vm.private_ip,
                jump_group_name=tenant["jump_group_name"], jumpoint_name=gateway,
                rdp_username="", tag=JUMP_TAG,
                tenant=tenant["env"])
            jump_id = str(result.get("rdp_jump_id") or "")
            vault_id = ""
        else:
            result = await terraform_pra_service.provision_jump(
                vm_name=label, hostname=vm.private_ip,
                jump_group_name=tenant["jump_group_name"], jumpoint_name=gateway,
                port=SSH_PORT, tag=JUMP_TAG, tenant=tenant["env"])
            jump_id = str(result.get("shell_jump_id") or "")
            vault_id = ""
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: wiring %s failed", env.id, vm.name, exc_info=True)
        # Terraform's own text is the useful part here and it is not an exception's
        # `str()` in the CodeQL sense — TerraformPRAError carries the provider's message,
        # which is what names a missing Asset Group or a permission the OAuth client lacks.
        _record(db, vm, error=str(exc)[:2000])
        return f"{vm.name}: FAILED — {exc}"

    state = result.get("tf_state_json") or ""
    if not state:
        # The item exists in PRA and this database cannot destroy it. Loud, because it is
        # the one outcome that leaves an orphan nobody can reap from here.
        logger.error("POV %s: %s was wired but terraform returned no state", env.id, vm.name)
        _record(db, vm, jump_id=jump_id, vault_id=vault_id,
                error="the jump item was created but terraform returned no state, so this "
                      "dashboard cannot destroy it — remove it in PRA by hand at teardown")
        return f"{vm.name}: wired (jump {jump_id}) but NO STATE — see the row."

    _record(db, vm, jump_id=jump_id, state=state, vault_id=vault_id)
    kind = "RDP" if windows else "SSH"
    extra = f", vault account {vault_id}" if vault_id else ""
    return f"{vm.name}: {kind} jump {jump_id} created{extra}."


def ps_system_name(env: PovEnvironment, vm: PovEnvironmentVM) -> str:
    """The Password Safe managed system's name (its HostName) for one guest.

    One definition, because two readers depend on it agreeing: :func:`onboard_vm` writes
    it, and ``pov_pra_ps_link`` matches PRA's ``VaultPasswordSafeAccount.system`` against
    it to find this POV's accounts in PRA.
    """
    return f"{env.name}-{vm.name}"


async def onboard_vm(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *,
                     ps: dict) -> str:
    """Onboard one VM as a Password Safe managed system + account. Returns a log line.

    Independent of the jump item: a VM whose jump failed can still be onboarded, and a
    Password Safe tenant that is half-configured skips this half without touching the
    other. Same idempotence rule — a VM already onboarded is not onboarded twice, because
    Password Safe will accept a second managed system on the same address and the second
    is invisible here.
    """
    family = vm.guest_os
    if pov_windows_functional.is_domain_controller(vm):
        # Not a SKIP-by-accident: a domain controller has no local accounts to manage, and
        # onboarding it would rotate the Administrator that IS the domain's. It is reached
        # as the domain admin the domain build makes, vaulted through the directory.
        return (f"{vm.name}: skipped Password Safe as a local-account system — it is this "
                f"POV's domain controller, reached as the domain admin "
                f"povdomadmin through the directory instead.")
    own_account = family == "windows" and pov_windows_functional.applies(env)
    if vm.ps_managed_system_id:
        line = f"{vm.name}: already in Password Safe (system {vm.ps_managed_system_id})."
        if own_account and not pov_windows_functional.rotated(env, vm):
            # A rotation that failed on an earlier run is retried, because until it
            # succeeds the password EC2 publishes still logs in.
            line += await _rotate_admin(db, env, vm, ps=ps)
        return line

    if own_account and not pov_windows_functional.prepared(env, vm):
        # The functional account Password Safe would rotate with is the dashboard's local
        # account, and it is not on this guest. Onboarding anyway would fail its first
        # rotation, days later, on a schedule.
        problem = ((ps.get("prep_problems") or {}).get(vm.name)
                   or f"{pov_windows_functional.ACCOUNT} has not been created on it yet")
        return (f"{vm.name}: skipped Password Safe — the functional account is not on this "
                f"guest: {problem}")

    account = (ps.get("accounts") or {}).get(family)
    if account is None:
        # The mint attempt's own reason when there was one: it is specific and actionable
        # ("your guests report two different logins") where the generic line is neither.
        # A fallback rather than a replacement — the tenant may name an account this
        # dashboard was never asked to create.
        problem = (ps.get("account_problems") or {}).get(family)
        if problem:
            return f"{vm.name}: skipped Password Safe — {problem}"
        return (f"{vm.name}: skipped Password Safe — the tenant names no {family} "
                f"functional account, and the managed system's platform is derived from "
                f"one.")

    # The platform login, when the lab platform has one. Seeding it means the first
    # rotation replaces a password somebody knows rather than one nobody does; without it
    # the account is onboarded and the first rotation mints the credential.
    username, password = "", ""
    try:
        from . import pov_resource_broker
        # `service_account=False`: the account onboarded is the guest's own login
        # (Administrator on AWS), never the dashboard's functional account.
        username, password = await pov_resource_broker.platform_login(
            db, env.id, vm.platform_vm_id, service_account=False)
    except Exception as exc:  # noqa: BLE001
        logger.info("POV %s: no seedable credential for %s (%s)", env.id, vm.name,
                    type(exc).__name__)

    label = ps_system_name(env, vm)
    try:
        result = await ps_resource_service.register_managed_system(
            name=label,
            # The LABEL as HostName and the guest's address as DnsName, NOT the address
            # as both. Password Safe names a workgroup-created managed system after its
            # HostName, and the provider's passwordsafe_managed_account attaches to its
            # system BY NAME (there is no system_id argument — see
            # ps_resource_service._generate_managed_system_hcl). A POV is CLONED from a
            # shared template, so two POVs very plausibly hold the same 10.x address:
            # naming both systems after it would put the second POV's account on
            # whichever same-named system Password Safe resolved first. That is the exact
            # failure ps_vm_hook's PRA Vault mirror was measured hitting live and fixed
            # the same way. It also puts "poc-01-BtPocDC01" in front of a BeyondInsight
            # operator rather than "10.0.0.5".
            #
            # The address still rides TWO fields, which is what makes this safe to do on
            # a path with no live-proven rotation: whichever of DnsName / IPAddress the
            # built-in Windows and Linux platforms connect on, it is populated with the
            # same private IP the jump item reaches this guest at. The residual unknown
            # is a platform that connects on HostName ALONE and will not fall through —
            # if a Rotate now ever fails to reach a POV guest, put the address back in
            # host_name (uniquely, e.g. by appending the POV name) and check the resource
            # zone / workgroup mapping described in the module docstring.
            host_name=label,
            dns_name=vm.private_ip,
            ip_address=vm.private_ip,
            port=RDP_PORT if family == "windows" else SSH_PORT,
            functional_account_id=account["id"],
            # From the functional account, never chosen here — the rule ps_vm_hook
            # already follows, and the reason the accounts are split by guest OS.
            platform_id=account["platform_id"],
            workgroup_id=ps["workgroup_id"],
            managed_account_name=username or "adminuser",
            initial_password=password,
            # An OPTIONAL override, 0 unless an operator set one. What actually routes
            # Password Safe to a private address is the Resource Broker's resource zone —
            # see the module docstring.
            application_host_id=ps["application_host_id"],
            # PASSWORD-managed, not key-managed. A POV guest's credential is the lab
            # platform's own stored login (seeded above as `initial_password`); there is no
            # per-VM keypair anywhere in this feature and never was. `method="ssh"` demands
            # a `private_key` this path cannot supply, so it failed EVERY VM here with a
            # message about a "VM keypair secret" that does not exist for a POV.
            method="password",
            tenant=ps["tf"])
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: onboarding %s to Password Safe failed", env.id, vm.name,
                       exc_info=True)
        _record(db, vm, error=f"Password Safe: {exc}"[:2000])
        return f"{vm.name}: Password Safe FAILED — {exc}"

    system_id = str(result.get("managed_system_id") or "")
    account_id = str(result.get("managed_account_id") or "")
    state = result.get("tf_state_json") or ""
    if not state:
        logger.error("POV %s: %s was onboarded but terraform returned no state",
                     env.id, vm.name)
        _record(db, vm, ps_system_id=system_id, ps_account_id=account_id,
                error="the managed system was created but terraform returned no state, so "
                      "this dashboard cannot off-board it — remove it in Password Safe by "
                      "hand at teardown")
        return f"{vm.name}: onboarded (system {system_id}) but NO STATE — see the row."

    _record(db, vm, ps_system_id=system_id, ps_account_id=account_id, ps_state=state)
    seeded = " (credential seeded)" if result.get("initial_password_seeded") else ""
    line = f"{vm.name}: Password Safe system {system_id}, account {account_id}{seeded}."
    if own_account:
        line += await _rotate_admin(db, env, vm, ps=ps)
    return line


async def _rotate_admin(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *,
                        ps: dict) -> str:
    """Rotate an AWS Windows guest's onboarded account now. Returns a log suffix.

    Straight after onboarding, because EC2 keeps publishing the password it generated to
    anyone who holds the POV's key and ``ec2:GetPasswordData``. Until a rotation, Password
    Safe is not the only holder. Never fails the VM: auto-management rotates on its
    schedule anyway, and the line says so.
    """
    try:
        await ps_api_service.change_managed_account_password(
            int(vm.ps_managed_account_id), tenant=ps.get("api"))
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: rotating %s's account in Password Safe failed", env.id,
                       vm.name, exc_info=True)
        return (f" Rotating it failed ({type(exc).__name__}), so the password EC2 "
                f"published still works until auto-management rotates it; wiring again "
                f"retries.")
    pov_windows_functional.mark_rotated(db, env, vm)
    return " Rotated, so the password EC2 published no longer works."


async def register_vm_entitle(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *,
                              ent: dict) -> str:
    """Register one VM as an Entitle SSH ephemeral-accounts integration.

    Linux only, and that is the app rather than a limitation of this code: the SSH
    ephemeral-accounts connector mints a short-lived account over SSH, which a Windows
    guest does not answer. A Windows VM is skipped with that reason rather than registered
    into an integration that could never grant anything.
    """
    if vm.entitle_integration_id:
        return f"{vm.name}: already in Entitle ({vm.entitle_integration_id})."

    if vm.guest_os != "linux":
        return (f"{vm.name}: skipped Entitle — the SSH ephemeral-accounts app mints "
                f"accounts over SSH, which this guest does not answer.")

    role_reason = pov_cell_roles.entitle_skip_reason(vm)
    if role_reason:
        return f"{vm.name}: skipped Entitle — {role_reason}."

    label = f"{env.name}-{vm.name}"
    try:
        result = await entitle_registration_service.register_ssh_host(
            name=label, hostname=vm.private_ip, sudo_user=ent["sudo_user"],
            private_key=ent["private_key"], port=SSH_PORT,
            # A POV's VMs are on a private network by construction, so the integration is
            # always private and always needs the agent — which `entitle_context` has
            # already proven the tenant names.
            private=True, ctx=ent["ctx"])
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: registering %s in Entitle failed", env.id, vm.name,
                       exc_info=True)
        _record(db, vm, error=f"Entitle: {exc}"[:2000])
        return f"{vm.name}: Entitle FAILED — {exc}"

    integration_id = str(result.get("integration_id") or "")
    state = result.get("tf_state_json") or ""
    if not state:
        logger.error("POV %s: %s was registered in Entitle but terraform returned no "
                     "state", env.id, vm.name)
        _record(db, vm, entitle_id=integration_id,
                error="the Entitle integration was created but terraform returned no "
                      "state, so this dashboard cannot remove it — delete it in Entitle "
                      "by hand at teardown")
        return f"{vm.name}: Entitle {integration_id} but NO STATE — see the row."

    _record(db, vm, entitle_id=integration_id, entitle_state=state)
    return f"{vm.name}: Entitle integration {integration_id}."


# ── the job ──────────────────────────────────────────────────────────────────

async def run_env_wireup(job_id: str, meta: dict) -> None:
    """Wire every VM in a POV into its PRA tenant.

    Preflight refuses once, for the whole run: a missing tenant or Gateway is not
    something the second VM will do better at, and thirty identical failures in a job log
    hide the one line that matters.
    """
    from ..database import SessionLocal
    from . import pov_env_service

    db = SessionLocal()
    try:
        env = pov_env_service.get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return
        # Order inside this block is load-bearing twice over.
        #
        # `gateway_name` first because it costs nothing: a POV with no Gateway must be told
        # so, not left waiting on a DNS lookup against a customer's appliance to find out.
        # Everything free is refused before anything is spent.
        #
        # Then the Asset Group, and `tenant_override` AFTER it rather than before, because
        # ensure_jump_group CHANGES what that answers: a POV that gets its own group here
        # must have its jump items built in that group, not in the tenant's. Failing the
        # run is right — a POV that cannot get an Asset Group has nowhere to put a jump item,
        # and unlike the Password Safe and Entitle halves below there is no useful
        # half-result.
        jump_group_note = ""
        try:
            gateway = gateway_name(env)
            jump_group_note = await ensure_jump_group(db, env)
            tenant = tenant_override(db, env)
        except (WireupError, pov_gateway.GatewayInstallError,
                bt_tenant_service.BTTenantError, PRATenantError) as exc:
            job_service.set_failed(db, job_id, str(exc))
            return
        if jump_group_note:
            job_service.append_job_log(db, job_id, jump_group_note)

        # The Password Safe half is optional and resolved once. A refusal here does NOT
        # fail the run: the PRA half is independently useful, and a POV whose tenant is
        # half-configured should get its jump items rather than nothing.
        # On AWS the Windows functional account is a local account the dashboard creates
        # on each guest, so it has to exist BEFORE ps_context mints the Password Safe side
        # of it. A guest that fails is skipped by the Password Safe half below, never the
        # whole run.
        prep_problems = {}
        if (pov_windows_functional.wanted(env)
                and pov_windows_functional.prepare_guests(db, env)):
            prep_problems = await pov_windows_functional.ensure_prepared(
                db, env, created_by=str(meta.get("created_by") or ""),
                log=lambda line: job_service.append_job_log(db, job_id, line))

        ps = {}
        ps_note = ""
        try:
            ps = await ps_context(db, env)
        except (WireupError, bt_tenant_service.BTTenantError) as exc:
            ps_note = str(exc)
        if ps:
            ps["prep_problems"] = prep_problems

        # The vendor account goes on each guest BEFORE the loop, for the same reason the
        # Windows functional account does: creating it is a run per guest that has to log
        # on, and on AWS `onboard_vm` rotates Administrator the moment it onboards, after
        # which the platform's own copy no longer works. Vaulting it in Password Safe
        # happens per guest below, once that guest is a managed system. A guest that fails
        # is a problem RETURNED, and its vault line says why.
        vendor_problems = {}
        if (ps and pov_vendor_credentials.wanted(env)
                and pov_vendor_credentials.prepare_guests(db, env)):
            vendor_problems = await pov_vendor_credentials.ensure_prepared(
                db, env, created_by=str(meta.get("created_by") or ""),
                log=lambda line: job_service.append_job_log(db, job_id, line))

        # And the Entitle half, on exactly the same terms.
        ent = {}
        ent_note = ""
        try:
            ent = await entitle_context(db, env)
        except (WireupError, bt_tenant_service.BTTenantError) as exc:
            ent_note = str(exc)

        vms = (db.query(PovEnvironmentVM)
                 .filter(PovEnvironmentVM.environment_id == env.id)
                 .order_by(PovEnvironmentVM.name).all())
        if not vms:
            job_service.set_failed(
                db, job_id,
                "this environment has no VM rows, so there is nothing to wire. Refresh "
                "the POV once the platform reports them.")
            return

        job_service.append_job_log(
            db, job_id,
            f"Wiring {len(vms)} VM(s) into PRA tenant {tenant['label']} through Gateway "
            f"{gateway}.")
        if ps:
            host_id = ps["application_host_id"]
            job_service.append_job_log(
                db, job_id,
                f"Onboarding them into Password Safe tenant {ps['label']}"
                + (f" through application host {host_id}." if host_id else
                   ". No application host is set, so Password Safe reaches these VMs by "
                   "the Resource Broker's resource zone. If a rotation later cannot reach "
                   "a guest, check that the broker's zone is mapped to workgroup "
                   f"{ps['workgroup_id']}."))
            for family, fa_id in sorted((ps.get("minted") or {}).items()):
                job_service.append_job_log(
                    db, job_id,
                    f"Created a {family} functional account (id {fa_id}) in that tenant "
                    f"from this POV's {family} guests' own login. It is removed when this "
                    f"POV is torn down.")
            for family, problem in sorted((ps.get("account_problems") or {}).items()):
                # Once here as well as per VM: with eight guests the same line eight times
                # buries it, and this is the reason a whole OS was skipped.
                job_service.append_job_log(
                    db, job_id, f"No {family} functional account: {problem}")
        elif ps_note:
            job_service.append_job_log(
                db, job_id, f"Skipping the Password Safe half: {ps_note}")
        else:
            job_service.append_job_log(
                db, job_id,
                "This POV names no Password Safe tenant, so no managed systems are "
                "created.")

        if ent:
            job_service.append_job_log(
                db, job_id,
                f"Registering the Linux guests in Entitle tenant {ent['label']}.")
        elif ent_note:
            job_service.append_job_log(
                db, job_id, f"Skipping the Entitle half: {ent_note}")

        wired = skipped = failed = onboarded = registered = 0
        for index, vm in enumerate(vms):
            job_service.update_progress(
                db, job_id, int(5 + 90 * index / max(len(vms), 1)),
                f"Wiring {vm.name}…")
            line = await wire_vm(db, env, vm, tenant=tenant, gateway=gateway)
            job_service.append_job_log(db, job_id, line)
            if "FAILED" in line:
                failed += 1
            elif "skipped" in line:
                skipped += 1
            else:
                wired += 1

            # What the guest's demo-cell role adds (an OT simulator's HMI Web Jump and
            # protocol tunnels). Same tenant, Gateway and Asset Group as the line above,
            # and independent of it: a role item does not need the shell jump to exist.
            if vm.cell_role and not wireable(vm):
                for cell_line in await pov_cell_roles.wire_extras(
                        db, env, vm, tenant=tenant, gateway=gateway, tag=JUMP_TAG):
                    job_service.append_job_log(db, job_id, cell_line)

            # Independent of the jump item's outcome, and only when the VM is reachable
            # at all — `wireable` is the same precondition both halves need.
            if ps and not wireable(vm):
                ps_line = await onboard_vm(db, env, vm, ps=ps)
                job_service.append_job_log(db, job_id, ps_line)
                if "FAILED" not in ps_line and "skipped" not in ps_line:
                    onboarded += 1
                if pov_vendor_credentials.wanted(env):
                    job_service.append_job_log(
                        db, job_id,
                        await pov_vendor_credentials.vault_vm(
                            db, env, vm, ps=ps, problems=vendor_problems))

            if ent and not wireable(vm):
                ent_line = await register_vm_entitle(db, env, vm, ent=ent)
                job_service.append_job_log(db, job_id, ent_line)
                if "FAILED" not in ent_line and "skipped" not in ent_line:
                    registered += 1

        summary = {"environment_id": env.id, "wired": wired, "skipped": skipped,
                   "failed": failed, "onboarded": onboarded, "registered": registered,
                   "vendor_accounts": pov_vendor_credentials.vaulted_count(env)}
        if failed and not wired:
            # Nothing worked, so this is a failure rather than a partial success — the
            # distinction matters because a green job with zero artifacts is the one an
            # operator does not go back and read.
            job_service.set_failed(
                db, job_id,
                f"no VM could be wired ({failed} failed). Open the POV to see each row's "
                f"reason.")
            return
        job_service.set_completed(db, job_id, summary)
    finally:
        db.close()


async def run_env_jump_group_move(job_id: str, meta: dict) -> None:
    """Move a POV's jump items out of the tenant's shared Asset Group into its own.

    **The remedy ``pov_vendor_access.blocker`` names**, and it exists because pressing
    Wire up again cannot be that remedy: :func:`ensure_jump_group` deliberately leaves an
    already-wired POV's items where they are, since moving them means destroying and
    rebuilding every one. That is this job, asked for explicitly — not a side effect of a
    button whose job is to fill gaps.

    **Destroy, then create the group, then rebuild.** In that order, because a jump item
    names its Asset Group at creation and there is no update path here: each item is its
    own Terraform workspace, so re-homing one means a new item in the new group.

    Only the jump items are touched. This POV's managed systems, Entitle integrations,
    accessors, Gateway and VMs are all left exactly as they are — the only thing that
    changes is which PRA Asset Group its items live in, plus the Vault account a Windows
    guest keeps in the same workspace, which is rebuilt with it.

    **A partial destroy stops the run before the group is created.** Items split across
    two groups would be the one state worse than the one this fixes: a vendor scoped to
    the new group would reach some of the POV, and nothing on the screen would say which
    part. So that failure leaves everything in the tenant's group and says so.
    """
    from ..database import SessionLocal
    from . import pov_env_service

    db = SessionLocal()
    try:
        env = pov_env_service.get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return
        if (env.pra_jump_group_name or "").strip():
            # Not an error worth a stack trace, and not a success either: something has to
            # explain why a job queued to move items moved none.
            job_service.set_failed(
                db, job_id,
                f"this POV's jump items are already in its own Asset Group "
                f"{env.pra_jump_group_name}, so there is nothing to move.")
            return

        try:
            gateway = gateway_name(env)
            shared = tenant_override(db, env)   # still answers the tenant's shared group
        except (WireupError, pov_gateway.GatewayInstallError,
                bt_tenant_service.BTTenantError, PRATenantError) as exc:
            job_service.set_failed(db, job_id, str(exc))
            return

        rows = (db.query(PovEnvironmentVM)
                  .filter(PovEnvironmentVM.environment_id == env.id)
                  .order_by(PovEnvironmentVM.name).all())
        wired = [r for r in rows if r.pra_jump_tf_state or pov_cell_roles.has_artifacts(r)]
        if not wired:
            job_service.set_failed(
                db, job_id,
                "this POV has no jump items to move. Press Wire up instead — on a POV "
                "with nothing wired yet it creates the Asset Group itself.")
            return

        job_service.update_progress(db, job_id, 5, "Removing the jump items…")
        job_service.append_job_log(
            db, job_id,
            f"Removing {len(wired)} jump item(s) from Asset Group "
            f"{shared['jump_group_name']} in PRA tenant {shared['label']}, to rebuild "
            f"them in a group belonging to this POV alone. Nothing else this POV holds is "
            f"touched — its managed systems, Entitle integrations and Gateway stay as "
            f"they are. A Windows guest's Vault account is destroyed and rebuilt with its "
            f"jump item, because the two share one Terraform workspace.")
        removed, problems = await unwire_jump_items(db, env, wired, tenant=shared)
        if problems:
            job_service.set_failed(
                db, job_id,
                f"{problems} of {len(wired)} jump item(s) could not be removed from "
                f"{shared['jump_group_name']}, so nothing was moved — items split across "
                f"two Asset Groups would leave a vendor reaching part of this POV with "
                f"nothing on the screen saying which part. Press Wire up to rebuild the "
                f"{removed} that did come out; they go back into the tenant's group, "
                f"where the rest still are. Then fix the failures in PRA and move again.")
            return
        job_service.append_job_log(
            db, job_id,
            f"Removed {removed} jump item(s) from {shared['jump_group_name']}.")

        job_service.update_progress(db, job_id, 35, "Creating this POV's Asset Group…")
        # Every exception class, not the four refusals the preflight catches: by this
        # point the items are GONE, and the operator has to be told how to get them back
        # whatever went wrong. A message naming Wire up is worth more here than a stack
        # trace's fidelity, and the trace is logged either way.
        try:
            note = await ensure_jump_group(db, env)
            tenant = tenant_override(db, env)   # now answers this POV's own group
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: creating the POV's own Asset Group failed after its "
                           "jump items were removed", env.id, exc_info=True)
            job_service.set_failed(
                db, job_id,
                f"the {removed} jump item(s) were removed and this POV's own Asset Group "
                f"could not be created ({exc}). Press Wire up to rebuild them — they go "
                f"back into the tenant's shared group until this is fixed.")
            return
        if note:
            job_service.append_job_log(db, job_id, note)

        rebuilt = failed = 0
        for index, vm in enumerate(wired):
            job_service.update_progress(
                db, job_id, int(40 + 55 * index / max(len(wired), 1)),
                f"Rebuilding {vm.name}…")
            line = await wire_vm(db, env, vm, tenant=tenant, gateway=gateway)
            job_service.append_job_log(db, job_id, line)
            if vm.cell_role and not wireable(vm):
                for cell_line in await pov_cell_roles.wire_extras(
                        db, env, vm, tenant=tenant, gateway=gateway, tag=JUMP_TAG):
                    job_service.append_job_log(db, job_id, cell_line)
            if "FAILED" in line or "skipped" in line:
                failed += 1
            else:
                rebuilt += 1

        if failed and not rebuilt:
            job_service.set_failed(
                db, job_id,
                f"this POV's Asset Group {env.pra_jump_group_name} was created and no jump "
                f"item could be rebuilt in it ({failed} failed). Open the POV to see each "
                f"row's reason, then press Wire up.")
            return
        if failed:
            job_service.append_job_log(
                db, job_id,
                f"{failed} item(s) could not be rebuilt — press Wire up to retry those "
                f"rows. Until it succeeds they are in no Asset Group at all, and a vendor "
                f"group created now would not reach them.")
        job_service.append_job_log(
            db, job_id,
            f"This POV's jump items are now in {env.pra_jump_group_name}, which no other "
            f"POV shares, so a Vendor Group can be scoped to it from the Access tab.")
        job_service.set_completed(db, job_id, {"environment_id": env.id,
                                               "jump_group": env.pra_jump_group_name or "",
                                               "removed": removed,
                                               "rebuilt": rebuilt, "failed": failed})
    finally:
        db.close()

# ── teardown ─────────────────────────────────────────────────────────────────

async def unwire_jump_items(db: Session, env: PovEnvironment, rows: list, *,
                            tenant: dict) -> tuple[int, int]:
    """Destroy the jump items on ``rows``. Returns ``(removed, problems)``.

    Shared by :func:`teardown` and by the Asset Group move, which is the reason it is its
    own function: the move destroys exactly these items and nothing else this POV holds —
    its managed systems, Entitle integrations, Gateway and accessors all stay — so it
    cannot go through ``teardown``, and a second copy of this loop is a second place for
    the "clear the column only on success" rule to be got wrong.

    Best-effort per VM: one item that will not destroy must not stop the other seven.
    ``tenant`` is :func:`tenant_override`'s dict, and it must be the one the items were
    created against — a destroy pointed at another appliance authenticates fine, deletes
    nothing, and reports success.
    """
    removed = problems = 0
    for vm in rows:
        # A demo-cell role's items first, and counted with the jump items: they live in
        # the same Asset Group, so an Asset Group move or teardown that left them behind
        # would leave a vendor scoped to the old group still reaching the HMI.
        if pov_cell_roles.has_artifacts(vm):
            cell_removed, cell_problems = await pov_cell_roles.unwire_extras(
                db, env, vm, tenant=tenant)
            removed += cell_removed
            problems += cell_problems
        if not vm.pra_jump_tf_state:
            continue
        windows = vm.guest_os == "windows"
        try:
            if windows:
                await terraform_pra_service.remove_rdp_jump(vm.pra_jump_tf_state,
                                                            tenant=tenant["env"])
            else:
                await terraform_pra_service.remove_jump(vm.pra_jump_tf_state,
                                                        tenant=tenant["env"])
        except Exception:  # noqa: BLE001
            logger.warning("POV %s: removing the jump item for %s failed", env.id, vm.name,
                           exc_info=True)
            problems += 1
            continue
        # Cleared only on success. A row that still holds its state is a row a re-run can
        # finish; clearing it optimistically is how an item becomes unreachable.
        vm.pra_jump_id = None
        vm.pra_jump_tf_state = None
        vm.vault_account_id = None
        removed += 1
    db.commit()
    return removed, problems


async def teardown(db: Session, env: PovEnvironment) -> str:
    """Destroy every jump item this POV created. Returns a line for the job log.

    Runs against the SAME tenant the items were created in — a destroy pointed at another
    appliance authenticates fine, deletes nothing, and reports success.

    Best-effort per VM: one item that will not destroy must not stop the other seven, and
    it must not stop the environment delete either. A jump item left in a customer's
    appliance is untidy; a POV environment left running is billing.
    """
    rows = (db.query(PovEnvironmentVM)
              .filter(PovEnvironmentVM.environment_id == env.id).all())
    lines = [await _teardown_entitle(db, env, rows),
             await _teardown_password_safe(db, env, rows)]

    if has_entitle_key(env):
        clear_entitle_key(env)
        lines.append("Cleared the stored Entitle SSH key.")

    wired = [r for r in rows if r.pra_jump_tf_state or pov_cell_roles.has_artifacts(r)]
    if not wired:
        lines.append("No PRA jump items to remove.")
        lines.append(await _teardown_jump_group(db, env, problems=0))
        return " ".join(l for l in lines if l)

    try:
        tenant = tenant_override(db, env)
    except (WireupError, pov_gateway.GatewayInstallError,
            bt_tenant_service.BTTenantError) as exc:
        lines.append(f"Could not resolve this POV's PRA tenant ({exc}), so {len(wired)} "
                     f"jump item(s) were left in place — remove them by hand.")
        return " ".join(l for l in lines if l)

    removed, problems = await unwire_jump_items(db, env, wired, tenant=tenant)

    if problems:
        lines.append(f"Removed {removed} PRA jump item(s); {problems} could not be "
                     f"destroyed and are still in tenant {tenant['label']} — remove them "
                     f"by hand.")
    else:
        lines.append(f"Removed {removed} PRA jump item(s) from tenant {tenant['label']}.")
    lines.append(await _teardown_jump_group(db, env, problems=problems))
    return " ".join(l for l in lines if l)


async def _teardown_jump_group(db: Session, env: PovEnvironment, *,
                               problems: int) -> str:
    """Remove this POV's own Asset Group. Returns a line, never raises.

    **Last, and only when every jump item came out.** An Asset Group that still holds an
    item this dashboard could not remove must stay — deleting it would take the item with
    it, or fail, and either way the operator's remaining work gets harder. The same gate
    ``_teardown_password_safe`` puts on the minted functional accounts.

    **Only a group this dashboard created**, which is what ``pra_jump_group_id`` being set
    means. A POV on the tenant's appliance-wide group has no id here and reaches none of
    this — so a POV teardown can never delete the group every other POV is using.

    By this point the Vendor Group and its Group Policy are already gone: the destroy runs
    ``pov_vendor_access.teardown`` first, ahead of everything. A policy still referencing
    this group would make the delete fail, and the message says to look there.
    """
    if not env.pra_jump_group_id:
        return ""
    name = env.pra_jump_group_name or env.pra_jump_group_id
    if problems:
        return (f"The Asset Group {name} was left in place, because a jump item in it "
                f"could not be removed.")
    try:
        tenant = pov_gateway.pra_tenant(db, env)
        await pra_vendor_api.delete_jump_group(tenant, env.pra_jump_group_id)
    except Exception:  # noqa: BLE001 — a teardown line, never a raise
        logger.warning("POV %s: removing Asset Group %s failed", env.id, name,
                       exc_info=True)
        # Ids kept, so a re-run can finish it.
        return (f"The Asset Group {name} could not be removed from the appliance — check "
                f"whether a Group Policy still references it, then delete it by hand.")
    env.pra_jump_group_id = None
    env.pra_jump_group_name = None
    db.commit()
    return f"Removed this POV's Asset Group {name}."


async def _teardown_entitle(db: Session, env: PovEnvironment, rows: list) -> str:
    """Remove every Entitle integration this POV created. Returns a line, never raises.

    First of the three, and for the same reason the jump items come before the platform
    delete: an integration is standing *access*, so it is the artifact whose lingering
    matters most.
    """
    registered = [r for r in rows if r.entitle_tf_state]
    if not registered:
        return ""
    try:
        ent = await entitle_context(db, env)
    except (WireupError, bt_tenant_service.BTTenantError) as exc:
        return (f"Could not resolve this POV's Entitle tenant ({exc}), so "
                f"{len(registered)} integration(s) were left in place — delete them by "
                f"hand.")
    if not ent:
        return (f"This POV names no Entitle tenant, so {len(registered)} integration(s) "
                f"could not be removed — delete them by hand.")

    removed = problems = 0
    for vm in registered:
        try:
            await entitle_registration_service.deregister(vm.entitle_tf_state,
                                                          ctx=ent["ctx"])
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: removing %s from Entitle failed", env.id, vm.name,
                           exc_info=True)
            problems += 1
            continue
        vm.entitle_integration_id = None
        vm.entitle_tf_state = None
        removed += 1
    db.commit()

    if problems:
        return (f"Removed {removed} Entitle integration(s); {problems} could not be and "
                f"are still in tenant {ent['label']} — delete them by hand.")
    return f"Removed {removed} Entitle integration(s) from tenant {ent['label']}."


def _and_accounts(minted: bool) -> str:
    """The clause naming this POV's own functional accounts, when there are any.

    Appended to the two teardown refusals that return before the cleanup runs: an
    unresolvable tenant leaves the accounts behind as surely as it leaves the managed
    systems, and a message accounting for only half of what is still over there sends an
    SE looking for half.
    """
    return " and the functional account(s) this POV created" if minted else ""


async def _teardown_password_safe(db: Session, env: PovEnvironment, rows: list) -> str:
    """Off-board every managed system this POV created. Returns a line, never raises.

    Runs before the PRA half and inside the same teardown, but its failures are reported
    rather than propagated: a managed system left in a customer's tenant is untidy, and
    stopping the jump-item removal over it would leave something worse behind.
    """
    onboarded = [r for r in rows if r.ps_registration_tf_state]
    # A POV can have functional accounts to clean up and no managed systems left — a
    # wire-up that minted them and then failed on every register is exactly that shape,
    # and returning early there is how the accounts get left behind.
    minted = any(pov_functional_account.recorded_id(env, fam)
                 for fam in pov_functional_account.FAMILIES)
    if not onboarded and not minted:
        _forget_windows_functional(db, env)
        await pov_vendor_credentials.cleanup(db, env, ps=None)
        await pov_ad_accounts.cleanup(db, env, ps=None)
        await pov_domain.cleanup(db, env, ps=None)
        return ""
    try:
        # `mint=False`: this is a teardown. A creating read here would mint an account
        # seconds before deleting everything, from guests already being destroyed.
        ps = await ps_context(db, env, mint=False)
    except (WireupError, bt_tenant_service.BTTenantError) as exc:
        return (f"Could not resolve this POV's Password Safe tenant ({exc}), so "
                f"{len(onboarded)} managed system(s){_and_accounts(minted)} were left in "
                f"place — remove them by hand.")
    if not ps:
        return (f"This POV names no Password Safe tenant, so {len(onboarded)} managed "
                f"system(s){_and_accounts(minted)} could not be off-boarded — remove them "
                f"by hand.")

    # The vendor accounts first: they sit on the managed systems about to come off, and
    # `cleanup` never raises, so a failure here cannot stop the off-boarding below.
    vendor_line = await pov_vendor_credentials.cleanup(db, env, ps=ps)
    await pov_ad_accounts.cleanup(db, env, ps=ps)
    # After the accounts: Password Safe refuses to delete a directory that still holds some.
    domain_line = await pov_domain.cleanup(db, env, ps=ps)

    removed = problems = 0
    for vm in onboarded:
        try:
            await ps_resource_service.deregister(vm.ps_registration_tf_state,
                                                 tenant=ps["tf"])
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: off-boarding %s from Password Safe failed", env.id,
                           vm.name, exc_info=True)
            problems += 1
            continue
        vm.ps_managed_system_id = None
        vm.ps_managed_account_id = None
        vm.ps_registration_tf_state = None
        removed += 1
    db.commit()

    # The functional accounts this POV minted for itself, and only those — an account
    # NAMED on the tenant is the customer's. Last, because Password Safe refuses to delete
    # one a managed system still references, so anything that failed above correctly keeps
    # its account alive rather than orphaning a system whose credential just vanished.
    fa_line = ""
    if minted and not problems:
        try:
            fa_line = await pov_functional_account.cleanup(db, env, api=ps.get("api"))
        except Exception as exc:  # noqa: BLE001
            # `cleanup` does not raise; this catches the way it could stop being true.
            logger.warning("POV %s: cleaning up minted functional accounts failed",
                           env.id, exc_info=True)
            fa_line = (f"The functional account(s) this POV created could not be removed "
                       f"({type(exc).__name__}) — remove them by hand.")
    elif minted:
        fa_line = ("The functional account(s) this POV created were left in place, "
                   "because a managed system that references one is still there.")

    if problems:
        line = (f"Off-boarded {removed} managed system(s); {problems} could not be and "
                f"are still in tenant {ps['label']} — remove them by hand.")
    else:
        line = f"Off-boarded {removed} managed system(s) from tenant {ps['label']}."
        # Only once nothing in the tenant still uses it: a functional account that
        # survived the cleanup above still needs its password.
        if not pov_functional_account.recorded_id(env, "windows"):
            _forget_windows_functional(db, env)
    return f"{line} {vendor_line} {domain_line} {fa_line}".replace("  ", " ").strip()


def _forget_windows_functional(db: Session, env: PovEnvironment) -> None:
    """Drop the AWS local functional account's password and per-guest records."""
    if pov_windows_functional.applies(env):
        pov_windows_functional.forget_password(env)
        pov_windows_functional.clear_records(db, env)


# ── what the UI shows ────────────────────────────────────────────────────────

def _cell_counts(rows: list, *, wired_only: bool) -> dict:
    """``{role: n}`` over ``rows``; with ``wired_only``, only guests whose role is done."""
    out: dict = {}
    for row in rows:
        if not row.cell_role:
            continue
        if wired_only:
            state = pov_cell_roles.describe(row)
            if not (row.pra_jump_id and state["cell_wired"] == state["cell_items"]):
                continue
        out[row.cell_role] = out.get(row.cell_role, 0) + 1
    return out


def describe(db: Session, env: PovEnvironment) -> dict:
    """The wire-up's state for one POV row — counts, not a per-VM list.

    The list endpoint renders one row per POV, and a per-VM breakdown there would be a
    table inside a table. The detail endpoint already returns the VMs themselves.
    """
    rows = (db.query(PovEnvironmentVM)
              .filter(PovEnvironmentVM.environment_id == env.id).all())
    # Guests whose OS nobody has established yet. Counted HERE because `wireable` is the
    # predicate that refuses them and it lives in this module, and because the LIST
    # endpoint serves no per-VM rows -- so without this the POV page has no way to learn
    # that a wire-up it is about to offer will skip every guest it is given. A skipped VM
    # is not a failed one (see `run_env_wireup`'s gate), so that run would report success.
    unknown = [r for r in rows if not r.guest_os]
    return {
        "vm_count": len(rows),
        "os_unknown_count": len(unknown),
        # For the domain steps: a POV with no Windows server has no domain to speak of.
        "windows_count": sum(1 for r in rows if r.guest_os == "windows"),
        # Capped: this rides the list endpoint once per row, and the page needs enough to
        # act on rather than the whole inventory.
        "os_unknown_names": [(r.name or r.platform_vm_id or "?") for r in unknown][:4],
        "wired_count": sum(1 for r in rows if r.pra_jump_id),
        "onboarded_count": sum(1 for r in rows if r.ps_managed_system_id),
        "entitle_count": sum(1 for r in rows if r.entitle_integration_id),
        # Guests whose vendor account is vaulted in Password Safe: the artifact, not a job
        # status, is what says the vendor half is done.
        "vendor_account_count": (pov_vendor_credentials.vaulted_count(env)
                                 + pov_ad_accounts.exposed_count(env)),
        "wiring_error_count": sum(1 for r in rows if r.wiring_error),
        # Demo-cell roles, per role: how many guests play it, and how many of those are
        # fully wired (the base jump item plus every item the role adds). What the cell
        # cards in `pov_cards` resolve against.
        "cell_role_counts": _cell_counts(rows, wired_only=False),
        "cell_wired_counts": _cell_counts(rows, wired_only=True),
        "wireup_ready": bool(env.gateway_name and env.pra_tenant_id and rows),
        # Reported separately from `wireup_ready` because the two halves are independent:
        # a POV with no Password Safe tenant still wires into PRA.
        # Deliberately NOT gated on `ps_application_host_id`: that column is an optional
        # override, and gating on it reported every POV as un-onboardable.
        "ps_onboard_ready": bool(env.ps_tenant_id and rows),
        # The Entitle half needs a key this dashboard cannot derive, so "ready" here means
        # the operator supplied one — the agent-token check belongs to the tenant and is
        # reported by the run rather than guessed at per row.
        "entitle_ready": bool(env.entitle_tenant_id and has_entitle_key(env) and rows),
        "entitle_has_key": has_entitle_key(env),
    }
