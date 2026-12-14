"""Wiring a POV's VMs into its PRA tenant — the refusals, and the per-VM discipline.

Slice 6a. This is the first slice whose artifacts land in a **customer's appliance**, so
what is pinned here is mostly what stops one landing in the wrong place, or landing
somewhere this dashboard can no longer reach:

  * **The tenant is never the singleton**, and a partial override is refused rather than
    merged — a jump item created against one customer's host with another's client id is
    the silent cross-tenant mistake slice 4 exists to prevent.
  * **The POV's own Gateway, never the tenant's default.** A POV with no Gateway is
    refused, because the appliance-wide one has no route into the environment: the item
    would be created successfully and time out at session launch.
  * **The protocol follows the guest**, and an unknown OS is skipped rather than guessed.
  * **Each artifact is persisted the moment it exists**, and a VM that already has a jump
    item is never given a second one.
  * **One VM's failure is not the run's failure** — but a run where nothing worked is.
  * **The Password Safe half is independent of the PRA half.** A half-configured tenant
    skips it with a message; it never costs the jump items that already worked.
  * **`application_host_id` is an OPTIONAL override, not the broker handle.** It used to
    be a hard precondition, which blocked every onboarding here on a column nothing in
    the codebase ever wrote. What routes Password Safe to a private address is the
    broker's resource ZONE and the workgroup mapped to it; `cloud_database_service`
    onboards private databases through a broker sending no `application_host_id` at all.
  * **A POV guest's account is PASSWORD-managed.** There is no per-VM keypair in this
    feature, so `method="ssh"` — which demands one — failed every VM.
  * **The managed system is named after the POV, not the guest's private IP.** Password
    Safe names a workgroup-created system after its HostName and the provider attaches an
    account to its system BY NAME, and POVs are cloned from one template — so two POVs
    on the same 10.x address would have shared one system. The address rides DnsName and
    IPAddress instead.
  * **Entitle needs an agent this dashboard does not install**, so a tenant that names no
    agent token is refused with that reason rather than registered against the install's
    own tenant — and never at the cost of the halves that worked.
  * **An Entitle state is scrubbed before it is stored.** Terraform records sensitive
    attributes as plaintext and this one holds an SSH private key INSIDE its
    `connection_json` blob — the agent-token mint is the one deliberate exception.

Uses a real SQLite database and a fake terraform layer. No network, no FastAPI.

Runs under pytest, or standalone:
    python tests/test_pov_wireup.py
"""
import asyncio
import os
import pathlib
import re
import sys
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-wireup")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import (bt_tenant_service, job_service,  # noqa: E402
                                    pov_env_service, pov_functional_account,
                                    pov_wireup as w, terraform_pra_service)
from _pov_api_src import pov_api_source


def _name(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _tenant(db, **opts):
    options = {"jump_group_name": "POV", "jumpoint_name": "appliance-default"}
    options.update(opts)
    return bt_tenant_service.create(
        db, kind="pra", name=_name("pra"), base_url="acme.beyondtrustcloud.com",
        client_id="cid", secret="sekrit", created_by="t", options=options)


def _env(db, *, tenant=None, gateway="pov-gw", **kw):
    env = d.PovEnvironment(platform="skytap", name=_name("poc"),
                           platform_environment_id="sky-1",
                           status=pov_env_service.STATUS_ACTIVE,
                           gateway_name=gateway,
                           pra_tenant_id=(tenant or {}).get("id"), **kw)
    db.add(env)
    db.commit()
    return env


def _vm(db, env, *, name="web01", os_family="linux", ip="10.9.0.10"):
    row = d.PovEnvironmentVM(environment_id=env.id, platform_vm_id=_name("vm"),
                             name=name, os_family=os_family, private_ip=ip)
    db.add(row)
    db.commit()
    return row


class _FakeTF:
    """Records what terraform would have been asked to do."""

    def __init__(self, **behaviour):
        self.b = behaviour
        self.calls = []

    async def provision_jump(self, **kw):
        self.calls.append(("shell", kw))
        if self.b.get("raises"):
            raise RuntimeError(self.b["raises"])
        return {"shell_jump_id": "101",
                "tf_state_json": self.b.get("state", '{"resources":[]}')}

    async def provision_rdp_jump(self, **kw):
        self.calls.append(("rdp", kw))
        if self.b.get("raises"):
            raise RuntimeError(self.b["raises"])
        return {"rdp_jump_id": "202", "vault_account_id": "303",
                "tf_state_json": self.b.get("state", '{"resources":[]}')}

    async def remove_jump(self, state, tenant=None):
        self.calls.append(("remove_shell", tenant))
        if self.b.get("remove_raises"):
            raise RuntimeError(self.b["remove_raises"])

    async def remove_rdp_jump(self, state, tenant=None):
        self.calls.append(("remove_rdp", tenant))
        if self.b.get("remove_raises"):
            raise RuntimeError(self.b["remove_raises"])


class _FakeJumpGroups:
    """The Config API calls `ensure_jump_group` and the Asset Group teardown make.

    A separate fake from `_FakeTF` because they are separate layers: jump ITEMS go through
    terraform, and the Asset Group they live in is created over REST — the provider has an
    `sra_jump_group` resource, but each VM's jump item is its own workspace, so declaring
    the group there would put it in eight of them.
    """

    def __init__(self, **behaviour):
        self.b = behaviour
        self.calls = []

    async def find_jump_group(self, tenant, name):
        self.calls.append(("find", name))
        return self.b.get("existing")

    async def create_jump_group(self, tenant, *, name, code_name, comments=""):
        self.calls.append(("create", name, code_name))
        if self.b.get("create_raises"):
            raise RuntimeError(self.b["create_raises"])
        return {"id": self.b["group_id"]} if "group_id" in self.b else {"id": 44}

    async def delete_jump_group(self, tenant, group_id):
        self.calls.append(("delete", group_id))
        if self.b.get("delete_raises"):
            raise RuntimeError(self.b["delete_raises"])


_JG_PATCHED = ("find_jump_group", "create_jump_group", "delete_jump_group")


def _install(fake, jump_groups=None):
    original = {k: getattr(w.terraform_pra_service, k)
                for k in ("provision_jump", "provision_rdp_jump", "remove_jump",
                          "remove_rdp_jump")}
    for k in original:
        setattr(w.terraform_pra_service, k, getattr(fake, k))
    # Always installed, even when a test does not care: without it the wire-up run reaches
    # a real appliance at preflight and every assertion below becomes a DNS failure.
    jg = jump_groups or _FakeJumpGroups()
    original["_jg"] = {k: getattr(w.pra_vendor_api, k) for k in _JG_PATCHED}
    for k in _JG_PATCHED:
        setattr(w.pra_vendor_api, k, getattr(jg, k))
    original["_jg_fake"] = jg
    return original


def _restore(original):
    for k, v in original.items():
        if k == "_jg":
            for name, fn in v.items():
                setattr(w.pra_vendor_api, name, fn)
        elif k != "_jg_fake":
            setattr(w.terraform_pra_service, k, v)


# ── the tenant override ──────────────────────────────────────────────────────

def test_a_partial_tenant_override_is_refused_never_merged():
    """Merging would authenticate to one customer's appliance with another's client id —
    which succeeds or fails for reasons nobody can read."""
    try:
        terraform_pra_service._tf_env({"bt_api_host": "acme.example.com"})
        raise AssertionError("a partial override was accepted")
    except terraform_pra_service.TerraformPRAError as exc:
        assert "all required" in str(exc) or "part of its credentials" in str(exc)


def test_a_full_override_replaces_the_singletons():
    env = terraform_pra_service._tf_env(
        terraform_pra_service.tenant_env("acme.example.com", "cid", "sec"))
    assert env["TF_VAR_bt_host"] == "acme.example.com"
    assert env["TF_VAR_bt_client_id"] == "cid"
    assert env["TF_VAR_bt_client_secret"] == "sec"


def test_no_override_still_reads_the_singletons():
    """The compatibility contract: every existing caller passes nothing."""
    env = terraform_pra_service._tf_env()
    assert "TF_IN_AUTOMATION" in env      # it built an environment at all


def test_a_tenant_with_no_jump_group_is_refused():
    db = d.SessionLocal()
    tenant = _tenant(db, jump_group_name="")
    env = _env(db, tenant=tenant)
    try:
        w.tenant_override(db, env)
        raise AssertionError("a tenant with no Asset Group was accepted")
    except w.WireupError as exc:
        assert "Asset Group" in str(exc)
    finally:
        db.close()


def test_preflight_lets_a_fresh_pov_through_on_a_tenant_with_no_asset_group():
    """The bug this pins: Wire up's API preflighted with `tenant_override`, which refused
    this exact POV with a 409 -- before the job that creates `pov-<name>` could run. So
    SEs were told to build a group by hand in /login that nothing would ever use."""
    db = d.SessionLocal()
    try:
        env = _env(db, tenant=_tenant(db, jump_group_name=""))
        w.preflight(db, env)                  # no raise
    finally:
        db.close()


def test_preflight_still_refuses_a_legacy_pov_whose_tenant_lost_its_group():
    """A POV wired before per-POV groups has its items in the tenant's group, and that
    name is the only record of where they are."""
    db = d.SessionLocal()
    try:
        env = _env(db, tenant=_tenant(db, jump_group_name=""))
        vm = _vm(db, env)
        vm.pra_jump_id = "42"
        db.commit()
        try:
            w.preflight(db, env)
            raise AssertionError("a legacy POV with no group to resolve was let through")
        except w.WireupError as exc:
            assert "appliance-wide Asset Group" in str(exc)
            assert "Move to its own Asset Group" in str(exc)
    finally:
        db.close()


def test_preflight_refuses_a_tenant_that_cannot_authenticate():
    db = d.SessionLocal()
    try:
        tenant = bt_tenant_service.create(
            db, kind="pra", name=_name("pra"), base_url="acme.beyondtrustcloud.com",
            client_id="", secret="", created_by="t", options={})
        env = _env(db, tenant=tenant)
        try:
            w.preflight(db, env)
            raise AssertionError("a tenant with no credentials passed preflight")
        except w.WireupError as exc:
            assert "OAuth client id" in str(exc)
    finally:
        db.close()


def test_preflight_makes_no_network_call():
    db = d.SessionLocal()

    async def _boom(*a, **kw):
        raise AssertionError("preflight reached the appliance")

    original = {k: getattr(w.pra_vendor_api, k) for k in _JG_PATCHED}
    for k in original:
        setattr(w.pra_vendor_api, k, _boom)
    try:
        w.preflight(db, _env(db, tenant=_tenant(db, jump_group_name="")))
    finally:
        for k, fn in original.items():
            setattr(w.pra_vendor_api, k, fn)
        db.close()


def test_the_wireup_endpoint_preflights_without_demanding_a_group():
    """Static: the endpoint must call `preflight`, not `tenant_override`."""
    src = pov_api_source()
    handler = src.split('job_type="pov_env_wireup"', 1)[0].rsplit("@router.post", 1)[1]
    assert "pov_wireup.preflight(" in handler
    assert "pov_wireup.tenant_override(" not in handler


# -- the per-POV Asset Group --------------------------------------------------
#
# A PRA Group Policy grants access BY ASSET GROUP, so the tenant's appliance-wide group is
# the wrong scope for anything a third party is attached to: a vendor let into it reaches
# every POV on that appliance. Nothing else in the wire-up cares -- jump items work either
# way -- which is exactly why the fallback has to keep working and why these are pinned.

def test_a_povs_own_jump_group_beats_the_tenants():
    db = d.SessionLocal()
    try:
        env = _env(db, tenant=_tenant(db), pra_jump_group_name="pov-lab")
        out = w.tenant_override(db, env)
        assert out["jump_group_name"] == "pov-lab"
    finally:
        db.close()


def test_a_pov_without_one_still_resolves_to_the_tenants_group():
    """Not legacy tolerance -- the ONLY correct answer for a POV wired before per-POV
    groups existed. Its jump items really are in the tenant's group, and re-homing the name
    here would point a destroy at a group those items are not in."""
    db = d.SessionLocal()
    try:
        env = _env(db, tenant=_tenant(db))
        out = w.tenant_override(db, env)
        assert out["jump_group_name"] == "POV"
    finally:
        db.close()


def test_tenant_override_makes_no_network_call():
    """It is called by the API preflight and by teardown, and a destroy that has to reach
    an appliance before it can decide what to destroy fails when the appliance is down."""
    db = d.SessionLocal()

    async def _boom(*a, **kw):
        raise AssertionError("tenant_override reached the appliance")

    original = {k: getattr(w.pra_vendor_api, k) for k in _JG_PATCHED}
    for k in original:
        setattr(w.pra_vendor_api, k, _boom)
    try:
        env = _env(db, tenant=_tenant(db))
        w.tenant_override(db, env)
    finally:
        for k, fn in original.items():
            setattr(w.pra_vendor_api, k, fn)
        db.close()


def test_a_new_pov_gets_a_jump_group_named_after_itself():
    db = d.SessionLocal()
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db))
        line = asyncio.run(w.ensure_jump_group(db, env))
        assert env.pra_jump_group_name == "pov-" + env.name
        assert env.pra_jump_group_id == "44"
        assert "scoped to this POV" in line
        # The code_name has to satisfy PRA's CodeName pattern and its 64-char cap.
        code = [c for c in jg.calls if c[0] == "create"][0][2]
        assert len(code) <= 64 and re.match(r"^[a-zA-Z0-9_\-]+$", code)
    finally:
        _restore(original)
        db.close()


def test_a_create_that_returns_no_id_writes_neither_column():
    """Writing the NAME beside a blank id and then raising wedges this function's own
    adoption check forever: the next run finds the group by name, compares it to a blank
    id, decides it belongs to somebody else, and tells the operator to rename their POV."""
    db = d.SessionLocal()
    jg = _FakeJumpGroups(group_id=None)
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db))
        try:
            asyncio.run(w.ensure_jump_group(db, env))
            raise AssertionError("a blank Asset Group id was accepted")
        except w.WireupError as exc:
            assert "returned no id" in str(exc)
        assert env.pra_jump_group_name is None, "the name was committed with no id"
        assert not env.pra_jump_group_id
    finally:
        _restore(original)
        db.close()


def test_an_already_wired_pov_keeps_the_tenants_shared_group():
    """Moving it would need every jump item destroyed and rebuilt, and doing that silently
    would orphan the items in the old group."""
    db = d.SessionLocal()
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db))
        vm = _vm(db, env)
        vm.pra_jump_id = "101"
        db.commit()
        line = asyncio.run(w.ensure_jump_group(db, env))
        assert env.pra_jump_group_name is None
        assert jg.calls == [], "it reached the appliance anyway"
        assert "left there" in line
    finally:
        _restore(original)
        db.close()


def test_an_existing_group_of_the_same_name_is_refused_not_adopted():
    """Adopting one would scope a vendor policy to whatever is already in it -- the failure
    this whole feature exists to prevent, and the no-silent-tenant-side-effects rule."""
    db = d.SessionLocal()
    jg = _FakeJumpGroups(existing={"id": 99, "name": "whatever"})
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db))
        try:
            asyncio.run(w.ensure_jump_group(db, env))
            raise AssertionError("a foreign Asset Group was adopted")
        except w.WireupError as exc:
            assert "did not create" in str(exc)
            assert "will not adopt" in str(exc)
        assert "create" not in [c[0] for c in jg.calls]
        assert env.pra_jump_group_id is None
    finally:
        _restore(original)
        db.close()


def test_a_group_whose_id_this_row_already_holds_is_reused():
    """What makes pressing Wire up twice safe."""
    db = d.SessionLocal()
    jg = _FakeJumpGroups(existing={"id": 44, "name": "pov-x"})
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db), pra_jump_group_id="44")
        line = asyncio.run(w.ensure_jump_group(db, env))
        assert "Reusing" in line
        assert env.pra_jump_group_name == "pov-" + env.name
        assert "create" not in [c[0] for c in jg.calls]
    finally:
        _restore(original)
        db.close()


def test_a_pov_that_already_has_its_group_asks_the_appliance_nothing():
    db = d.SessionLocal()
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db), pra_jump_group_name="pov-x",
                   pra_jump_group_id="44")
        assert asyncio.run(w.ensure_jump_group(db, env)) == ""
        assert jg.calls == []
    finally:
        _restore(original)
        db.close()


def test_teardown_removes_the_povs_own_group_and_never_the_shared_one():
    """A POV on the tenant's group has no id here and reaches none of that code, so a POV
    teardown can never delete the group every other POV is using."""
    db = d.SessionLocal()
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(), jg)
    try:
        shared = _env(db, tenant=_tenant(db))
        asyncio.run(w.teardown(db, shared))
        assert jg.calls == []

        own = _env(db, tenant=_tenant(db), pra_jump_group_name="pov-own",
                   pra_jump_group_id="44")
        line = asyncio.run(w.teardown(db, own))
        assert ("delete", "44") in jg.calls
        assert "Removed this POV's Asset Group" in line
        assert own.pra_jump_group_id is None and own.pra_jump_group_name is None
    finally:
        _restore(original)
        db.close()


def test_a_failed_jump_item_removal_leaves_the_group_in_place():
    """Deleting it would take the item with it, or fail -- either way the operator's
    remaining work gets harder."""
    db = d.SessionLocal()
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(remove_raises="nope"), jg)
    try:
        env = _env(db, tenant=_tenant(db), pra_jump_group_name="pov-own",
                   pra_jump_group_id="44")
        vm = _vm(db, env)
        vm.pra_jump_tf_state = '{"resources":[]}'
        db.commit()
        line = asyncio.run(w.teardown(db, env))
        assert "delete" not in [c[0] for c in jg.calls]
        assert "left in place" in line
        assert env.pra_jump_group_id == "44"
    finally:
        _restore(original)
        db.close()


def test_a_group_delete_that_fails_keeps_the_ids_so_a_rerun_can_finish():
    db = d.SessionLocal()
    jg = _FakeJumpGroups(delete_raises="a policy still references it")
    original = _install(_FakeTF(), jg)
    try:
        env = _env(db, tenant=_tenant(db), pra_jump_group_name="pov-own",
                   pra_jump_group_id="44")
        line = asyncio.run(w.teardown(db, env))
        assert "could not be removed" in line
        assert "Group Policy still references it" in line
        assert env.pra_jump_group_id == "44"
    finally:
        _restore(original)
        db.close()


# ── which Gateway they route through ────────────────────────────────────────

def test_a_pov_with_no_gateway_is_refused_with_the_reason():
    """The appliance-wide Gateway has no route into the environment, so the item would be
    created successfully and time out at session launch."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db), gateway=None)
    try:
        w.gateway_name(env)
        raise AssertionError("a POV with no Gateway was accepted")
    except w.WireupError as exc:
        assert "route through" in str(exc)
    finally:
        db.close()


def test_the_jump_item_names_the_povs_gateway_not_the_tenants_default():
    db = d.SessionLocal()
    tenant = _tenant(db)          # its appliance-wide default is "appliance-default"
    env = _env(db, tenant=tenant, gateway="pov-gw")
    vm = _vm(db, env)
    fake = _FakeTF()
    original = _install(fake)
    try:
        asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                              gateway=w.gateway_name(env)))
    finally:
        _restore(original)
        db.close()
    kind, kw = fake.calls[0]
    assert kw["jumpoint_name"] == "pov-gw"
    assert kw["jumpoint_name"] != "appliance-default"


# ── protocol follows the guest ───────────────────────────────────────────────

def test_a_linux_vm_gets_an_ssh_shell_jump():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env, os_family="linux")
    fake = _FakeTF()
    original = _install(fake)
    try:
        asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                              gateway="pov-gw"))
    finally:
        _restore(original)
    assert fake.calls[0][0] == "shell"
    assert fake.calls[0][1]["port"] == w.SSH_PORT
    db.refresh(vm)
    assert vm.pra_jump_id == "101"
    db.close()


def test_a_windows_vm_gets_an_rdp_jump():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env, name="dc01", os_family="windows")
    fake = _FakeTF()
    original = _install(fake)
    try:
        asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                              gateway="pov-gw"))
    finally:
        _restore(original)
    assert fake.calls[0][0] == "rdp"
    # Password Safe is the only vault: no Vault account is requested from PRA, even if the
    # provisioner were to return one, and none is recorded on the row.
    sent = fake.calls[0][1]
    assert not sent.get("vault_account_name") and not sent.get("admin_password")
    db.refresh(vm)
    assert vm.pra_jump_id == "202" and not vm.vault_account_id
    db.close()


def test_an_unknown_os_is_skipped_with_a_reason_not_guessed():
    """A confident wrong answer builds an SSH jump to a Windows box, which fails at
    session launch in front of whoever clicked it."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env, os_family="")
    fake = _FakeTF()
    original = _install(fake)
    try:
        line = asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                                     gateway="pov-gw"))
    finally:
        _restore(original)
    assert fake.calls == [], "it built a jump item anyway"
    assert "skipped" in line
    db.refresh(vm)
    assert "did not report an OS" in vm.wiring_error
    db.close()


def test_a_vm_with_no_address_is_skipped():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env, ip="")
    fake = _FakeTF()
    original = _install(fake)
    try:
        line = asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                                     gateway="pov-gw"))
    finally:
        _restore(original)
    assert fake.calls == []
    assert "skipped" in line
    db.close()


# ── per-VM discipline ────────────────────────────────────────────────────────

def test_a_vm_that_is_already_wired_is_never_given_a_second_item():
    """PRA will happily create two items with the same name pointing at the same host,
    and the second is invisible in this database."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env)
    vm.pra_jump_id = "999"
    db.commit()
    fake = _FakeTF()
    original = _install(fake)
    try:
        line = asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                                     gateway="pov-gw"))
    finally:
        _restore(original)
        db.close()
    assert fake.calls == []
    assert "already wired" in line


def test_a_failure_records_the_reason_on_the_row_and_does_not_raise():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env)
    original = _install(_FakeTF(raises="Asset Group 'POV' not found"))
    try:
        line = asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                                     gateway="pov-gw"))
    finally:
        _restore(original)
    assert "FAILED" in line
    db.refresh(vm)
    assert "Asset Group" in vm.wiring_error
    assert vm.pra_jump_id is None
    db.close()


def test_a_jump_created_with_no_state_is_recorded_loudly():
    """The item exists in PRA and this database cannot destroy it — the one outcome that
    leaves an orphan nobody can reap from here."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env)
    original = _install(_FakeTF(state=""))
    try:
        line = asyncio.run(w.wire_vm(db, env, vm, tenant=w.tenant_override(db, env),
                                     gateway="pov-gw"))
    finally:
        _restore(original)
    assert "NO STATE" in line
    db.refresh(vm)
    assert vm.pra_jump_id == "101", "the id must be kept so it can be found by hand"
    assert "by hand" in vm.wiring_error
    db.close()


# ── the run ──────────────────────────────────────────────────────────────────

def _job(env_id):
    db = d.SessionLocal()
    job = job_service.create_job(db, job_type="pov_env_wireup", created_by="t",
                                 metadata={"environment_id": env_id})
    jid = job.id
    db.close()
    return jid


def _job_status(job_id):
    db = d.SessionLocal()
    j = db.query(d.Job).filter(d.Job.id == job_id).first()
    out = (j.status, j.error_message)
    db.close()
    return out


def test_one_vms_failure_does_not_stop_the_others():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _vm(db, env, name="web01")
    _vm(db, env, name="broken", ip="")      # skipped, not failed
    _vm(db, env, name="web02", ip="10.9.0.11")
    eid = env.id
    db.close()
    original = _install(_FakeTF())
    try:
        asyncio.run(w.run_env_wireup(_job(eid), {"environment_id": eid}))
    finally:
        _restore(original)
    db = d.SessionLocal()
    rows = db.query(d.PovEnvironmentVM).filter(
        d.PovEnvironmentVM.environment_id == eid).all()
    assert sum(1 for r in rows if r.pra_jump_id) == 2
    db.close()


def test_a_run_where_nothing_worked_is_a_failed_job():
    """A green job with zero artifacts is the one an operator does not go back and read."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _vm(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _job(eid)
    original = _install(_FakeTF(raises="boom"))
    try:
        asyncio.run(w.run_env_wireup(jid, {"environment_id": eid}))
    finally:
        _restore(original)
    status, error = _job_status(jid)
    assert status == "failed"
    assert "no VM could be wired" in error


def test_the_run_refuses_once_rather_than_per_vm():
    """Thirty identical failures in a job log hide the one line that matters."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db), gateway=None)
    for i in range(3):
        _vm(db, env, name=f"web{i}", ip=f"10.9.0.1{i}")
    eid = env.id
    db.close()
    jid = _job(eid)
    fake = _FakeTF()
    original = _install(fake)
    try:
        asyncio.run(w.run_env_wireup(jid, {"environment_id": eid}))
    finally:
        _restore(original)
    status, error = _job_status(jid)
    assert status == "failed" and "Gateway" in error
    assert fake.calls == [], "it started wiring before checking the Gateway"


# ── teardown ─────────────────────────────────────────────────────────────────

def test_teardown_destroys_against_the_same_tenant_it_created_in():
    """A destroy pointed at another appliance authenticates fine, deletes nothing, and
    reports success."""
    db = d.SessionLocal()
    tenant = _tenant(db)
    env = _env(db, tenant=tenant)
    vm = _vm(db, env)
    vm.pra_jump_id = "101"
    vm.pra_jump_tf_state = '{"resources":[]}'
    db.commit()
    fake = _FakeTF()
    original = _install(fake)
    try:
        line = asyncio.run(w.teardown(db, env))
    finally:
        _restore(original)
    assert "Removed 1" in line
    kind, passed = fake.calls[0]
    assert kind == "remove_shell"
    assert passed["bt_api_host"] == "acme.beyondtrustcloud.com"
    db.refresh(vm)
    assert vm.pra_jump_id is None and vm.pra_jump_tf_state is None
    db.close()


def test_a_row_whose_destroy_failed_keeps_its_state_so_a_rerun_can_finish():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    vm = _vm(db, env)
    vm.pra_jump_id = "101"
    vm.pra_jump_tf_state = '{"resources":[]}'
    db.commit()
    original = _install(_FakeTF(remove_raises="403"))
    try:
        line = asyncio.run(w.teardown(db, env))
    finally:
        _restore(original)
    assert "could not be destroyed" in line
    db.refresh(vm)
    assert vm.pra_jump_tf_state, "the state was cleared optimistically"
    db.close()


def test_teardown_with_an_unresolvable_tenant_says_what_was_left_behind():
    """The real shape of this: the tenant row was deleted after the POV was wired.

    Deliberately NOT "the POV names no tenant" — that case falls through to
    `bt_tenant_service.resolve`'s default/single-row steps and legitimately succeeds, so a
    test written that way passes or fails depending on how many tenants the shared test
    database happens to hold. Pointing at an id that does not exist is both hermetic and
    the case an operator actually hits.
    """
    db = d.SessionLocal()
    env = _env(db, tenant={"id": "deleted-tenant-id"})
    vm = _vm(db, env)
    vm.pra_jump_tf_state = '{"resources":[]}'
    db.commit()
    line = asyncio.run(w.teardown(db, env))
    assert "left in place" in line and "by hand" in line
    db.close()


def test_a_pov_that_named_no_tenant_falls_back_rather_than_refusing():
    """Slice 4's resolution order, seen from here — and worth pinning because it is the
    one place this feature does NOT refuse.

    `resolve` with no id falls through to the default row, then the only active row, then
    the install's singletons. That is deliberate (it is what lets a demo instance ignore
    the registry), and it means a POV nobody assigned a tenant to wires into whichever one
    is the default. On an instance with two and no default it refuses instead, which is
    the case that matters — guessing between two customers' appliances.
    """
    db = d.SessionLocal()
    only = _tenant(db)
    bt_tenant_service.set_default(db, only["id"])
    env = _env(db, tenant=None)
    resolved = w.tenant_override(db, env)
    assert resolved["label"] == only["name"], (
        "a POV with no tenant should resolve the default, not refuse")
    db.close()


def test_teardown_is_a_no_op_when_nothing_was_wired():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _vm(db, env)
    assert "No PRA jump items" in asyncio.run(w.teardown(db, env))
    db.close()


# ── the Password Safe half ───────────────────────────────────────────────────

def _ps_tenant(db, **opts):
    options = {"api_account_name": "svc", "workgroup": "POV",
               "linux_functional_account": "fa-linux",
               "windows_functional_account": "fa-windows"}
    options.update(opts)
    return bt_tenant_service.create(
        db, kind="password_safe", name=_name("ps"),
        base_url="acme.ps.beyondtrustcloud.com", client_id="cid", secret="sekrit",
        created_by="t", options=options)


class _FakePS:
    """Stands in for the two Password Safe services."""

    def __init__(self, **behaviour):
        self.b = behaviour
        self.registered = []

    async def get_workgroup_id(self, name, tenant=None):
        return "77"

    async def get_functional_account(self, name, tenant=None):
        return {"id": 5 if "linux" in name else 6,
                "platform_id": 11 if "linux" in name else 12,
                "platform_name": name, "account_name": name}

    async def register_managed_system(self, **kw):
        self.registered.append(kw)
        if self.b.get("raises"):
            raise RuntimeError(self.b["raises"])
        return {"managed_system_id": "900", "managed_account_id": "901",
                "tf_state_json": self.b.get("state", '{"resources":[]}'),
                "initial_password_seeded": True}

    async def deregister(self, state, tenant=None):
        self.registered.append(("deregister", tenant))
        if self.b.get("remove_raises"):
            raise RuntimeError(self.b["remove_raises"])


async def _no_mint(*a, **kw):
    """Every case in this file names its functional accounts on the tenant, so reaching
    the minting path here means a test drifted into one it does not model — and the real
    call would try the network. Fail loudly instead. The minting path has its own file,
    tests/test_pov_functional_account.py."""
    raise AssertionError(
        "a test in test_pov_wireup reached the functional-account MINTING path; it "
        "belongs in tests/test_pov_functional_account.py")


def _install_ps(fake):
    original = {
        "api_wg": w.ps_api_service.get_workgroup_id,
        "api_fa": w.ps_api_service.get_functional_account,
        "reg": w.ps_resource_service.register_managed_system,
        "dereg": w.ps_resource_service.deregister,
        "fa_pid": pov_functional_account.ps_api_service.get_platform_id,
        "fa_create":
            pov_functional_account.ps_api_service.create_functional_account_on_platform,
        "fa_delete": pov_functional_account.ps_api_service.delete_functional_account,
    }
    w.ps_api_service.get_workgroup_id = fake.get_workgroup_id
    w.ps_api_service.get_functional_account = fake.get_functional_account
    w.ps_resource_service.register_managed_system = fake.register_managed_system
    w.ps_resource_service.deregister = fake.deregister
    pov_functional_account.ps_api_service.get_platform_id = _no_mint
    pov_functional_account.ps_api_service.create_functional_account_on_platform = _no_mint
    pov_functional_account.ps_api_service.delete_functional_account = _no_mint
    return original


def _restore_ps(original):
    w.ps_api_service.get_workgroup_id = original["api_wg"]
    w.ps_api_service.get_functional_account = original["api_fa"]
    w.ps_resource_service.register_managed_system = original["reg"]
    w.ps_resource_service.deregister = original["dereg"]
    pov_functional_account.ps_api_service.get_platform_id = original["fa_pid"]
    pov_functional_account.ps_api_service.create_functional_account_on_platform = \
        original["fa_create"]
    pov_functional_account.ps_api_service.delete_functional_account = \
        original["fa_delete"]


def _ps_env(db, **opts):
    tenant = _tenant(db)
    ps = _ps_tenant(db, **opts)
    env = _env(db, tenant=tenant)
    env.ps_tenant_id = ps["id"]
    env.ps_application_host_id = 4242
    db.commit()
    return env


def test_a_pov_with_no_password_safe_tenant_is_not_an_error():
    """The two halves are independent — a POV wired into PRA alone is a good POV."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    assert asyncio.run(w.ps_context(db, env)) == {}
    db.close()


def test_no_application_host_is_accepted_and_sent_as_zero():
    """It is an override, not a route. Refusing without one blocked EVERY onboarding on a
    column nothing in the codebase writes — and `cloud_database_service` reaches private
    databases through a Resource Broker sending 0, which is the proof it is not the
    broker handle."""
    db = d.SessionLocal()
    env = _ps_env(db)
    env.ps_application_host_id = None
    db.commit()
    original = _install_ps(_FakePS())
    try:
        ps = asyncio.run(w.ps_context(db, env))
    finally:
        _restore_ps(original)
    assert ps, "a POV with no application host was refused"
    assert ps["application_host_id"] == 0
    db.close()


def test_readiness_does_not_depend_on_an_application_host():
    """`ps_onboard_ready` gated on it reported every POV as un-onboardable."""
    db = d.SessionLocal()
    env = _ps_env(db)
    env.ps_application_host_id = None
    db.commit()
    _vm(db, env)
    assert w.describe(db, env)["ps_onboard_ready"] is True
    db.close()


def test_a_tenant_with_no_workgroup_uses_default_workgroup():
    """A POV's Password Safe workgroup is always Default Workgroup, so blank is not a gap."""
    from web_dashboard.services import bt_tenant_service
    db = d.SessionLocal()
    env = _ps_env(db, workgroup="")
    try:
        tenant = bt_tenant_service.resolve(db, "password_safe", env.ps_tenant_id)
        assert tenant.option("workgroup") == "Default Workgroup"
    finally:
        db.close()


def test_an_operator_set_application_host_is_passed_through_unchanged():
    """The one thing the column still does: a tenant that wants an application host gets
    exactly the id an operator typed, and nothing derives or guesses one."""
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    fake = _FakePS()
    original = _install_ps(fake)
    try:
        ps = asyncio.run(w.ps_context(db, env))
        asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        _restore_ps(original)
    assert fake.registered[0]["application_host_id"] == 4242
    db.refresh(vm)
    assert vm.ps_managed_system_id == "900" and vm.ps_managed_account_id == "901"
    db.close()


def test_the_povs_onboarding_shape_survives_the_real_register_call():
    """The regression that hid behind ``_FakePS`` for the life of this feature.

    Every other Password Safe test in this file replaces ``register_managed_system``
    wholesale, so nothing ever exercised its argument validation — and this path passed
    ``method="ssh"`` with no ``private_key``, which that function refuses outright. The
    result was that EVERY VM failed the Password Safe half with a message about a "VM
    keypair secret", a thing a POV has never had: the only per-POV key in this feature is
    Entitle's, and a guest's credential comes from the lab platform's stored login.

    So this one patches only the terraform boundary. The real generator, the real method
    dispatch and the real refusals all run.
    """
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    original = _install_ps(_FakePS())
    # …and put the REAL register_managed_system back, faking terraform instead.
    w.ps_resource_service.register_managed_system = original["reg"]
    captured = {}

    def _apply(hcl, tf_vars, tenant):
        captured["hcl"], captured["vars"] = hcl, tf_vars
        return {"managed_system_id": "900", "managed_account_id": "901",
                "tf_state_json": '{"resources":[]}'}

    real_apply = w.ps_resource_service._apply_hcl_sync
    w.ps_resource_service._apply_hcl_sync = _apply
    try:
        ps = asyncio.run(w.ps_context(db, env))
        line = asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        w.ps_resource_service._apply_hcl_sync = real_apply
        _restore_ps(original)

    assert "FAILED" not in line, line
    assert "keypair" not in line, line
    # Password-managed all the way down: no key in the HCL and none in the TF_VARs.
    assert "private_key" not in captured["hcl"]
    assert "ps_account_private_key" not in captured["vars"]
    assert "dss_auto_management_flag = false" in captured["hcl"]
    # And a DnsName, which the second live failure of this same path turned out to need:
    # the built-in Windows and Linux platforms both answered a create without one with
    # 400 "DnsName is required" (2026-09-11), even with HostName and IPAddress populated.
    # The guest's private address, the same one the jump item reaches it at.
    assert w.ps_resource_service._line("dns_name", '"10.9.0.10"') in captured["hcl"]
    db.refresh(vm)
    assert vm.ps_managed_system_id == "900"
    db.close()


def test_the_managed_system_is_named_after_the_pov_not_the_private_ip():
    """HostName is the per-VM label; the address rides DnsName and IPAddress.

    Password Safe names a workgroup-created managed system after its HostName, and the
    provider attaches an account to its system BY NAME. Passing the private IP as
    host_name therefore named the system "10.9.0.10" — unhelpful in BeyondInsight, and
    a collision waiting for the second POV cloned off the same template.
    """
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    fake = _FakePS()
    original = _install_ps(fake)
    try:
        ps = asyncio.run(w.ps_context(db, env))
        asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        _restore_ps(original)
    kw = fake.registered[0]
    assert kw["host_name"] == f"{env.name}-{vm.name}"
    assert kw["host_name"] != vm.private_ip
    # The address is not lost — it rides BOTH remaining fields, so whichever of them the
    # built-in Windows/Linux platforms connect on is populated.
    assert kw["dns_name"] == "10.9.0.10"
    assert kw["ip_address"] == "10.9.0.10"
    db.close()


def test_two_povs_sharing_a_private_ip_get_two_managed_system_names():
    """The reason the label had to move into host_name.

    POV environments are cloned from one Skytap template, so two live POVs very plausibly
    hold the same 10.x guest addresses. Two register calls sharing a host_name share one
    system NAME, and the second POV's managed-account create resolves to whichever
    same-named system Password Safe returns first — measured live on the PRA Vault
    mirror, which is where this shape was fixed the first time.
    """
    db = d.SessionLocal()
    names = []
    for _ in range(2):
        env = _ps_env(db)
        vm = _vm(db, env, ip="10.9.0.10")
        fake = _FakePS()
        original = _install_ps(fake)
        try:
            ps = asyncio.run(w.ps_context(db, env))
            asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
        finally:
            _restore_ps(original)
        names.append(fake.registered[0]["host_name"])
        assert fake.registered[0]["ip_address"] == "10.9.0.10"
    assert names[0] != names[1], f"both POVs named their managed system {names[0]!r}"
    db.close()


def test_the_label_is_what_reaches_the_hcl_as_host_name():
    """Through the real register call, not the fake: nothing between onboard_vm and the
    generator turns the label back into an address.

    Only the HostName half is asserted here. That onboard_vm PASSES a dns_name is pinned
    by the test above this one; whether the generator emits the line for a non-plugin
    method is _generate_managed_system_hcl's business, pinned in tests/test_ps_resource.py.
    """
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    original = _install_ps(_FakePS())
    w.ps_resource_service.register_managed_system = original["reg"]
    captured = {}

    def _apply(hcl, tf_vars, tenant):
        captured["hcl"] = hcl
        return {"managed_system_id": "900", "managed_account_id": "901",
                "tf_state_json": '{"resources":[]}'}

    real_apply = w.ps_resource_service._apply_hcl_sync
    w.ps_resource_service._apply_hcl_sync = _apply
    try:
        ps = asyncio.run(w.ps_context(db, env))
        line = asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        w.ps_resource_service._apply_hcl_sync = real_apply
        _restore_ps(original)

    assert "FAILED" not in line, line
    label = f"{env.name}-{vm.name}"
    assert w.ps_resource_service._line("host_name", f'"{label}"') in captured["hcl"]
    assert w.ps_resource_service._line("host_name", '"10.9.0.10"') not in captured["hcl"]
    assert w.ps_resource_service._line("ip_address", '"10.9.0.10"') in captured["hcl"]
    db.close()


def test_the_platform_id_comes_from_the_functional_account_not_from_here():
    """Password Safe derives the managed system's platform from the functional account,
    which is why the accounts are split by guest OS."""
    db = d.SessionLocal()
    env = _ps_env(db)
    linux = _vm(db, env, name="web01", os_family="linux")
    win = _vm(db, env, name="dc01", os_family="windows", ip="10.9.0.11")
    fake = _FakePS()
    original = _install_ps(fake)
    try:
        ps = asyncio.run(w.ps_context(db, env))
        asyncio.run(w.onboard_vm(db, env, linux, ps=ps))
        asyncio.run(w.onboard_vm(db, env, win, ps=ps))
    finally:
        _restore_ps(original)
        db.close()
    assert fake.registered[0]["platform_id"] == 11
    assert fake.registered[0]["port"] == w.SSH_PORT
    assert fake.registered[1]["platform_id"] == 12
    assert fake.registered[1]["port"] == w.RDP_PORT


def test_a_family_with_no_guests_gets_no_functional_account_at_all():
    """A POV with only Linux guests has no use for a Windows functional account — so the
    tenant naming none is not a gap, and nothing is minted for one either. A Windows guest
    with a blank field is a different case: the dashboard mints from that guest's own
    login, which tests/test_pov_functional_account.py covers."""
    db = d.SessionLocal()
    env = _ps_env(db, windows_functional_account="")
    _vm(db, env, name="web01", os_family="linux")
    fake = _FakePS()
    original = _install_ps(fake)
    try:
        # `_install_ps` makes every minting call an AssertionError, so this passing IS the
        # assertion that no Windows account was reached for.
        ps = asyncio.run(w.ps_context(db, env))
    finally:
        _restore_ps(original)
    assert list(ps["accounts"]) == ["linux"]
    assert ps["account_problems"] == {}
    db.close()


def test_a_guest_whose_family_has_no_account_is_skipped_not_failed():
    """One VM's missing account must not fail the run, or cost the VMs that worked."""
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env, name="dc01", os_family="windows")
    fake = _FakePS()
    original = _install_ps(fake)
    try:
        ps = asyncio.run(w.ps_context(db, env))
        # The shape `ps_context` produces for a family it could not resolve an account
        # for, whatever the cause — built here rather than provoked, because every cause
        # is modelled in tests/test_pov_functional_account.py.
        ps["accounts"].pop("windows", None)
        line = asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        _restore_ps(original)
    assert "skipped" in line and fake.registered == []
    db.close()


def test_a_vm_already_onboarded_is_not_onboarded_twice():
    """Password Safe accepts a second managed system on the same address, and the second
    is invisible in this database."""
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    vm.ps_managed_system_id = "555"
    db.commit()
    fake = _FakePS()
    original = _install_ps(fake)
    try:
        ps = asyncio.run(w.ps_context(db, env))
        line = asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        _restore_ps(original)
    assert "already in Password Safe" in line and fake.registered == []
    db.close()


def test_a_password_safe_failure_does_not_touch_the_jump_item():
    """The two halves are independent, so one failing must not undo the other."""
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    vm.pra_jump_id = "101"
    db.commit()
    original = _install_ps(_FakePS(raises="workgroup 77 not found"))
    try:
        ps = asyncio.run(w.ps_context(db, env))
        line = asyncio.run(w.onboard_vm(db, env, vm, ps=ps))
    finally:
        _restore_ps(original)
    assert "FAILED" in line
    db.refresh(vm)
    assert vm.pra_jump_id == "101", "the jump item was cleared by a Password Safe failure"
    assert "Password Safe" in vm.wiring_error
    db.close()


def test_a_half_configured_password_safe_tenant_does_not_fail_the_run():
    """The PRA half is independently useful — a POV whose tenant is half-configured
    should get its jump items rather than nothing."""
    db = d.SessionLocal()
    env = _ps_env(db, api_account_name="")
    _vm(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _job(eid)
    original = _install(_FakeTF())
    ps_original = _install_ps(_FakePS())
    try:
        asyncio.run(w.run_env_wireup(jid, {"environment_id": eid}))
    finally:
        _restore(original)
        _restore_ps(ps_original)
    status, _ = _job_status(jid)
    assert status == "completed"
    db = d.SessionLocal()
    row = db.query(d.PovEnvironmentVM).filter(
        d.PovEnvironmentVM.environment_id == eid).first()
    assert row.pra_jump_id, "the PRA half was skipped because Password Safe was misconfigured"
    db.close()


def test_teardown_offboards_the_managed_systems_too():
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    vm.pra_jump_tf_state = '{"resources":[]}'
    vm.ps_registration_tf_state = '{"resources":[]}'
    vm.ps_managed_system_id = "900"
    db.commit()
    original = _install(_FakeTF())
    ps_original = _install_ps(_FakePS())
    try:
        line = asyncio.run(w.teardown(db, env))
    finally:
        _restore(original)
        _restore_ps(ps_original)
    assert "Off-boarded 1" in line and "Removed 1 PRA jump item" in line
    db.refresh(vm)
    assert vm.ps_registration_tf_state is None and vm.pra_jump_tf_state is None
    db.close()


def test_a_password_safe_offboard_failure_does_not_stop_the_jump_item_removal():
    """A managed system left behind is untidy; stopping the jump-item removal over it
    leaves something worse."""
    db = d.SessionLocal()
    env = _ps_env(db)
    vm = _vm(db, env)
    vm.pra_jump_tf_state = '{"resources":[]}'
    vm.ps_registration_tf_state = '{"resources":[]}'
    db.commit()
    original = _install(_FakeTF())
    ps_original = _install_ps(_FakePS(remove_raises="403"))
    try:
        line = asyncio.run(w.teardown(db, env))
    finally:
        _restore(original)
        _restore_ps(ps_original)
    assert "could not be" in line
    assert "Removed 1 PRA jump item" in line
    db.refresh(vm)
    assert vm.ps_registration_tf_state, "the state was cleared despite the failure"
    assert vm.pra_jump_tf_state is None
    db.close()


# ── the two tenant overrides ─────────────────────────────────────────────────

def test_a_partial_password_safe_override_is_refused_in_both_services():
    """Same rule as PRA, in both places a Password Safe credential is read."""
    from web_dashboard.services import ps_api_service, ps_resource_service
    try:
        ps_resource_service._tf_env(None, {"pscli_api_url": "x"})
        raise AssertionError("ps_resource_service accepted a partial override")
    except ps_resource_service.PSResourceError as exc:
        assert "all" in str(exc)
    try:
        ps_api_service._tcfg("pscli_api_url", {"pscli_api_url": "x"})
        raise AssertionError("ps_api_service accepted a partial override")
    except ps_api_service.PSApiError as exc:
        assert "all" in str(exc)


def test_a_full_password_safe_override_replaces_the_singletons():
    from web_dashboard.services import ps_api_service, ps_resource_service
    env = ps_resource_service._tf_env(
        None, ps_resource_service.tenant_creds("https://t.example", "cid", "sec", "svc"))
    assert env["TF_VAR_ps_url"] == ps_api_service.api_base("https://t.example")
    assert env["TF_VAR_ps_api_account_name"] == "svc"


def test_a_povs_tenant_hostname_reaches_terraform_as_a_url_the_provider_accepts():
    """A POV's Password Safe tenant holds what the tenant form asks for — a HOSTNAME.
    The REST half normalises it, so the workgroup and the functional accounts resolve and
    the wire-up looks healthy right up to Terraform, which used to be handed the raw value.
    The provider validates its inputs before connecting, refuses a scheme that is not
    https, and interpolates the scheme it found into the message — an empty one:

        provider "passwordsafe" { is not support. Use https

    That named neither the URL nor the tenant, and it repeated once per VM."""
    from web_dashboard.services import ps_api_service, ps_resource_service
    host = "poc-testing.ps.beyondtrustcloud.com"
    env = ps_resource_service._tf_env(
        None, ps_resource_service.tenant_creds(host, "cid", "sec", "svc"))
    assert env["TF_VAR_ps_url"] == ps_api_service.api_base(host), (
        "the two halves of the wire-up must reach the same tenant")
    assert env["TF_VAR_ps_url"].startswith("https://"), env["TF_VAR_ps_url"]


# ── the Entitle half ─────────────────────────────────────────────────────────

def _ent_tenant(db, **opts):
    options = {"owner_id": "own-1", "workflow_id": "wf-1",
               "agent_token_name": "pov-agent", "ssh_sudo_user": "ec2-user"}
    options.update(opts)
    return bt_tenant_service.create(
        db, kind="entitle", name=_name("ent"), base_url="https://api.entitle.io",
        client_id="", secret="ent-key", created_by="t", options=options)


class _FakeEntitle:
    def __init__(self, **behaviour):
        self.b = behaviour
        self.calls = []

    async def register_ssh_host(self, **kw):
        self.calls.append(kw)
        if self.b.get("raises"):
            raise RuntimeError(self.b["raises"])
        return {"integration_id": "int-1",
                "tf_state_json": self.b.get("state", '{"resources":[]}')}

    async def deregister(self, state, ctx=None):
        self.calls.append(("deregister", ctx))
        if self.b.get("remove_raises"):
            raise RuntimeError(self.b["remove_raises"])


def _install_ent(fake):
    original = {"reg": w.entitle_registration_service.register_ssh_host,
                "dereg": w.entitle_registration_service.deregister}
    w.entitle_registration_service.register_ssh_host = fake.register_ssh_host
    w.entitle_registration_service.deregister = fake.deregister
    return original


def _restore_ent(original):
    w.entitle_registration_service.register_ssh_host = original["reg"]
    w.entitle_registration_service.deregister = original["dereg"]


def _ent_env(db, *, key="-----BEGIN KEY-----", **opts):
    env = _env(db, tenant=_tenant(db))
    ent = _ent_tenant(db, **opts)
    env.entitle_tenant_id = ent["id"]
    db.commit()
    if key:
        w.set_entitle_key(env, key)
    return env


def test_a_pov_with_no_entitle_tenant_is_not_an_error():
    """Three independent halves — a POV without Entitle is a perfectly good POV."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    assert asyncio.run(w.entitle_context(db, env)) == {}
    db.close()


def test_a_pov_with_no_agent_token_is_refused_naming_the_button():
    """Entitle reaches a private target through an agent inside that network. This used to
    be the one prerequisite the dashboard could not satisfy; now the remedy names the
    button, because an SE who reads the old half of the sentence goes off to deploy
    Kubernetes by hand."""
    db = d.SessionLocal()
    env = _ent_env(db, agent_token_name="")
    try:
        asyncio.run(w.entitle_context(db, env))
        raise AssertionError("a POV with no agent token was accepted")
    except w.WireupError as exc:
        assert "Entitle agent" in str(exc)
        assert "does not install" not in str(exc), (
            "the refusal still says the dashboard cannot install an agent")
    finally:
        db.close()


def test_a_tenant_missing_owner_or_workflow_is_refused():
    db = d.SessionLocal()
    env = _ent_env(db, owner_id="")
    try:
        asyncio.run(w.entitle_context(db, env))
        raise AssertionError("a tenant with no owner id was accepted")
    except w.WireupError as exc:
        assert "owner id" in str(exc)
    finally:
        db.close()


def test_a_pov_with_no_ssh_key_is_refused_with_the_reason():
    """Entitle authenticates with a key, not the password the platform holds."""
    db = d.SessionLocal()
    env = _ent_env(db, key="")
    try:
        asyncio.run(w.entitle_context(db, env))
        raise AssertionError("a POV with no key was accepted")
    except w.WireupError as exc:
        assert "key, not a password" in str(exc)
    finally:
        db.close()


def test_the_integration_is_always_private_and_carries_the_tenant_context():
    db = d.SessionLocal()
    env = _ent_env(db)
    vm = _vm(db, env)
    fake = _FakeEntitle()
    original = _install_ent(fake)
    try:
        ent = asyncio.run(w.entitle_context(db, env))
        asyncio.run(w.register_vm_entitle(db, env, vm, ent=ent))
    finally:
        _restore_ent(original)
    call = fake.calls[0]
    assert call["private"] is True, "a POV VM is on a private network by construction"
    assert call["ctx"].api_key == "ent-key"
    assert call["ctx"].hcl["agent_token_name"] == "pov-agent"
    assert call["sudo_user"] == "ec2-user"
    db.refresh(vm)
    assert vm.entitle_integration_id == "int-1"
    db.close()


def test_a_windows_vm_is_skipped_because_the_app_mints_accounts_over_ssh():
    db = d.SessionLocal()
    env = _ent_env(db)
    vm = _vm(db, env, name="dc01", os_family="windows")
    fake = _FakeEntitle()
    original = _install_ent(fake)
    try:
        ent = asyncio.run(w.entitle_context(db, env))
        line = asyncio.run(w.register_vm_entitle(db, env, vm, ent=ent))
    finally:
        _restore_ent(original)
    assert "skipped Entitle" in line and fake.calls == []
    db.close()


def test_a_vm_already_registered_is_not_registered_twice():
    db = d.SessionLocal()
    env = _ent_env(db)
    vm = _vm(db, env)
    vm.entitle_integration_id = "int-existing"
    db.commit()
    fake = _FakeEntitle()
    original = _install_ent(fake)
    try:
        ent = asyncio.run(w.entitle_context(db, env))
        line = asyncio.run(w.register_vm_entitle(db, env, vm, ent=ent))
    finally:
        _restore_ent(original)
    assert "already in Entitle" in line and fake.calls == []
    db.close()


def test_an_entitle_failure_does_not_touch_the_other_two_artifacts():
    db = d.SessionLocal()
    env = _ent_env(db)
    vm = _vm(db, env)
    vm.pra_jump_id = "101"
    vm.ps_managed_system_id = "900"
    db.commit()
    original = _install_ent(_FakeEntitle(raises="owner own-1 not found"))
    try:
        ent = asyncio.run(w.entitle_context(db, env))
        line = asyncio.run(w.register_vm_entitle(db, env, vm, ent=ent))
    finally:
        _restore_ent(original)
    assert "FAILED" in line
    db.refresh(vm)
    assert vm.pra_jump_id == "101" and vm.ps_managed_system_id == "900"
    assert "Entitle" in vm.wiring_error
    db.close()


def test_an_entitle_tenant_with_no_agent_does_not_fail_the_run():
    """The PRA half is independently useful, and the agent is a prerequisite the operator
    supplies rather than a fault in the POV."""
    db = d.SessionLocal()
    env = _ent_env(db, agent_token_name="")
    _vm(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _job(eid)
    original = _install(_FakeTF())
    ent_original = _install_ent(_FakeEntitle())
    try:
        asyncio.run(w.run_env_wireup(jid, {"environment_id": eid}))
    finally:
        _restore(original)
        _restore_ent(ent_original)
    status, _ = _job_status(jid)
    assert status == "completed"
    db = d.SessionLocal()
    row = db.query(d.PovEnvironmentVM).filter(
        d.PovEnvironmentVM.environment_id == eid).first()
    assert row.pra_jump_id, "the PRA half was skipped because Entitle was not ready"
    assert row.entitle_integration_id is None
    db.close()


def test_teardown_removes_the_integrations_first_and_clears_the_key():
    """An integration is standing ACCESS, so it is the artifact whose lingering matters
    most."""
    db = d.SessionLocal()
    env = _ent_env(db)
    vm = _vm(db, env)
    vm.pra_jump_tf_state = '{"resources":[]}'
    vm.entitle_tf_state = '{"resources":[]}'
    vm.entitle_integration_id = "int-1"
    db.commit()
    original = _install(_FakeTF())
    ent_original = _install_ent(_FakeEntitle())
    try:
        line = asyncio.run(w.teardown(db, env))
    finally:
        _restore(original)
        _restore_ent(ent_original)
    assert line.index("Entitle integration") < line.index("PRA jump item")
    assert "Cleared the stored Entitle SSH key" in line
    db.refresh(vm)
    assert vm.entitle_tf_state is None and vm.entitle_integration_id is None
    assert not w.has_entitle_key(env)
    db.close()


def test_a_failed_entitle_removal_keeps_its_state_and_does_not_stop_the_rest():
    db = d.SessionLocal()
    env = _ent_env(db)
    vm = _vm(db, env)
    vm.pra_jump_tf_state = '{"resources":[]}'
    vm.entitle_tf_state = '{"resources":[]}'
    db.commit()
    original = _install(_FakeTF())
    ent_original = _install_ent(_FakeEntitle(remove_raises="403"))
    try:
        line = asyncio.run(w.teardown(db, env))
    finally:
        _restore(original)
        _restore_ent(ent_original)
    assert "could not be" in line and "Removed 1 PRA jump item" in line
    db.refresh(vm)
    assert vm.entitle_tf_state, "the state was cleared despite the failure"
    db.close()


def test_an_entitle_context_with_no_api_key_is_refused_by_the_service():
    """The same partial-override rule the PRA and Password Safe services follow."""
    from web_dashboard.services import entitle_registration_service as ers
    try:
        ers._tf_env(None, ers.tenant_ctx(api_key="", endpoint="https://api.entitle.io"))
        raise AssertionError("a context with no api key was accepted")
    except ers.EntitleRegistrationError as exc:
        assert "no API key" in str(exc)


def test_the_keyless_refusal_fires_before_anything_is_written():
    """The refusal moved off the HCL narrowing and onto the key accessor, so this pins
    the property that actually matters: every apply and destroy path reaches `_tf_env`
    before it writes a file, so a cross-tenant context is refused with nothing on disk."""
    from web_dashboard.services import entitle_registration_service as ers
    for fn, args in ((ers._apply_hcl_sync, ("# hcl", {})),
                     (ers._destroy_sync, ('{"resources": []}',))):
        try:
            fn(*args, ers.tenant_ctx(api_key=" "))
            raise AssertionError(f"{fn.__name__} accepted a keyless context")
        except ers.EntitleRegistrationError as exc:
            assert "no API key" in str(exc)


def test_the_hcl_generators_are_never_handed_the_api_key():
    """The generators turn their input into a file on disk. The key rides
    `TF_VAR_entitle_api_key` — that is what the `variable` block is for — so it lives
    on a SEPARATE attribute of the context rather than another key of the same dict. That
    is the point: `hcl` is an object the key was never in, so this is a property of the
    shape rather than of which lookups the current code happens to perform."""
    from web_dashboard.services import entitle_registration_service as ers
    ctx = ers.tenant_ctx(api_key="SUPERSECRET", endpoint="https://t.example",
                         owner_id="o", workflow_id="wf", agent_token_name="a")
    assert "SUPERSECRET" not in str(ctx.hcl)
    fields = ers._hcl_fields(ctx)
    assert "SUPERSECRET" not in str(fields)
    hcl = ers._generate_ssh_hcl(name="n", hostname="h", sudo_user="u", port=22,
                                private=True, fields=fields)
    assert "SUPERSECRET" not in hcl
    # …and everything the HCL legitimately needs still arrives. Asserted on the
    # rendered attribute rather than the bare URL: a substring test for a URL anywhere in
    # a blob is the shape of a sanitization check, which is both a weaker assertion and
    # one CodeQL flags on sight.
    assert 'endpoint = "https://t.example"' in hcl
    assert '"a"' in hcl and '"o"' in hcl


def test_the_entitle_context_reaches_both_the_env_and_the_hcl():
    """Unlike PRA and Password Safe, an Entitle registration's DESTINATION is written into
    the HCL rather than the environment — so a credential-only override would have left it
    pointing at the install's own tenant."""
    from web_dashboard.services import entitle_registration_service as ers
    ctx = ers.tenant_ctx(api_key="k", endpoint="https://tenant.example",
                         owner_id="o", workflow_id="wf", agent_token_name="a")
    assert ers._tf_env(None, ctx)["TF_VAR_entitle_api_key"] == "k"
    fields = ers._hcl_fields(ctx)
    assert "k" not in fields.values(), "the key does not travel with the destination"
    assert ers._provider_endpoint(fields) == "https://tenant.example"
    attrs = ers._common_attrs_hcl(True, fields=fields)
    assert "o" in attrs and "wf" in attrs and "a" in attrs


def test_the_entitle_state_is_scrubbed_before_it_is_stored():
    """Terraform records sensitive attributes as PLAINTEXT, and this state is stashed in
    the database for the life of the POV. The SSH private key lives INSIDE the
    `connection_json` blob, so redacting attribute names alone would reach nothing —
    which is what CodeQL caught.
    """
    import json as _json
    from web_dashboard.services import entitle_registration_service as ers
    state = _json.dumps({"resources": [{"type": "entitle_integration", "instances": [
        {"attributes": {
            "name": "poc-web01",
            "connection_json": _json.dumps({
                "host": "10.9.0.10", "user": "ec2-user",
                "key": "-----BEGIN OPENSSH PRIVATE KEY-----abc123"}),
        }}]}]})
    out = ers._scrub_state(state)
    assert "BEGIN OPENSSH" not in out and "abc123" not in out
    # Everything that is not a secret survives, because a destroy reads the resource ids
    # out of this and an operator reads the rest.
    assert "10.9.0.10" in out and "ec2-user" in out and "poc-web01" in out


def test_the_scrubber_fails_closed():
    """Dropping the state costs an automated teardown; keeping an unscrubbable one costs
    a plaintext key at rest. The first is the better failure."""
    from web_dashboard.services import entitle_registration_service as ers
    assert ers._scrub_state("not json at all") is None
    assert ers._scrub_state("") is None


def test_an_unknown_connector_blob_is_left_alone_rather_than_mangled():
    import json as _json
    from web_dashboard.services import entitle_registration_service as ers
    state = _json.dumps({"resources": [{"type": "entitle_integration", "instances": [
        {"attributes": {"connection_json": "a plain string, not an object"}}]}]})
    assert "a plain string, not an object" in ers._scrub_state(state)


def test_the_destroy_path_scrubs_before_writing_the_state_to_disk():
    """Two real cases reach a destroy with secrets intact: a row written before the
    scrubber existed, and a state this module did not produce. The destroy works from
    resource ids, so redacting first means no credential is written to disk at all."""
    import json as _json
    from web_dashboard.services import entitle_registration_service as ers

    written = {}

    class _FakePath:
        def __init__(self, *parts):
            self.name = parts[-1]

        def write_text(self, text):
            written[self.name] = text

    original_path, original_run = ers.Path, ers._run_tf
    original_chmod = ers._chmod_600
    ers.Path = _FakePath
    ers._chmod_600 = lambda p: None

    class _Done:
        returncode = 0
        stderr = stdout = ""
    ers._run_tf = lambda *a, **k: _Done()
    try:
        ers._destroy_sync(_json.dumps({"resources": [{"type": "entitle_integration",
            "instances": [{"attributes": {"connection_json": _json.dumps(
                {"host": "10.9.0.10", "key": "-----BEGIN KEY-----leaky"})}}]}]}))
    finally:
        ers.Path, ers._run_tf = original_path, original_run
        ers._chmod_600 = original_chmod

    state = written["terraform.tfstate"]
    assert "leaky" not in state and "BEGIN KEY" not in state
    assert "10.9.0.10" in state, "the destroy still needs the resource to be identifiable"


def test_the_agent_token_mint_is_deliberately_not_scrubbed():
    """Entitle returns an agent token's value only at creation, and
    `_agent_token_from_state` recovers it when the stored ref resolves empty. Redacting it
    would turn a recoverable mint into a hard `400 Resource already exists`."""
    src = (pathlib.Path(_ROOT) / "web_dashboard" / "services"
           / "entitle_registration_service.py").read_text(encoding="utf-8")
    # The FUNCTION, not the first mention of the HCL builder. Splitting on the builder's
    # name found its own `def` once the signature gained a second parameter, and the test
    # went green against 200 characters that were never the mint.
    mint = src.split("async def mint_agent_token", 1)[1].split(chr(10) + "async def ",
                                                               1)[0]
    apply_call = mint.split("_apply_hcl_sync", 1)[1]
    assert "False" in apply_call, "the agent-token mint no longer opts out of scrubbing"


# ── the job type ─────────────────────────────────────────────────────────────

def test_the_job_type_runs_locally_and_not_on_an_agent():
    """Terraform runs in the worker process, which is why a POV instance needs no Docker
    socket for this — and why it must not be an agent job type."""
    from web_dashboard import jobs_worker
    from web_dashboard.services import agent_service
    assert "pov_env_wireup" in jobs_worker.HANDLED_TYPES
    assert "pov_env_wireup" not in agent_service.AGENT_JOB_TYPES



# ── moving a POV onto its own Asset Group ────────────────────────────────────
#
# The remedy `pov_vendor_access.blocker` names. It exists because `ensure_jump_group`
# deliberately will not do it: a jump item names its Asset Group at creation, so moving one
# means destroying and rebuilding it, and a re-run of Wire up must not do that quietly to
# a POV that is working. What is pinned here is the order (destroy, create the group,
# rebuild) and the one state worse than the one it fixes — items split across two groups.

def _move_job(env_id):
    db = d.SessionLocal()
    job = job_service.create_job(db, job_type="pov_env_jump_group_move", created_by="t",
                                 metadata={"environment_id": env_id})
    jid = job.id
    db.close()
    return jid


def _job_lines(job_id):
    db = d.SessionLocal()
    lines = [line for _, line in job_service.get_job_logs(db, job_id)]
    db.close()
    return lines


def _wired(db, env, **kw):
    """A VM whose jump item already exists — which is what "wired before per-POV Jump
    Groups" means on this row."""
    vm = _vm(db, env, **kw)
    vm.pra_jump_id = "999"
    vm.pra_jump_tf_state = '{"resources":[]}'
    db.commit()
    return vm


def test_the_move_rebuilds_the_items_in_the_povs_own_group():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _wired(db, env, name="web01")
    _wired(db, env, name="web02", ip="10.9.0.11")
    eid, ename = env.id, env.name
    db.close()
    jid = _move_job(eid)
    fake = _FakeTF()
    jg = _FakeJumpGroups(group_id=77)
    original = _install(fake, jg)
    try:
        asyncio.run(w.run_env_jump_group_move(jid, {"environment_id": eid}))
    finally:
        _restore(original)

    assert _job_status(jid)[0] == "completed", _job_status(jid)
    # Destroy before create: an item rebuilt before the old one came out would be a
    # duplicate in the appliance, and the group cannot be created while items are in the
    # old one either.
    kinds = [c[0] for c in fake.calls]
    assert kinds[:2] == ["remove_shell", "remove_shell"], kinds
    assert ("create", "pov-" + ename) in [(c[0], c[1]) for c in jg.calls]
    # And the rebuilt items name the NEW group, which is the whole point.
    built = [kw for kind, kw in fake.calls if kind == "shell"]
    assert len(built) == 2
    assert {kw["jump_group_name"] for kw in built} == {"pov-" + ename}

    db = d.SessionLocal()
    env = db.query(d.PovEnvironment).filter(d.PovEnvironment.id == eid).first()
    assert env.pra_jump_group_name == "pov-" + ename
    assert env.pra_jump_group_id == "77"
    rows = db.query(d.PovEnvironmentVM).filter(
        d.PovEnvironmentVM.environment_id == eid).all()
    assert all(r.pra_jump_id for r in rows), "an item was left unwired"
    db.close()


def test_a_partial_destroy_stops_before_the_group_is_created():
    """Items split across two Asset Groups is the state worse than the one being fixed: a
    vendor would reach part of the POV with nothing on the screen saying which part."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _wired(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _move_job(eid)
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(remove_raises="403"), jg)
    try:
        asyncio.run(w.run_env_jump_group_move(jid, {"environment_id": eid}))
    finally:
        _restore(original)

    status, error = _job_status(jid)
    assert status == "failed"
    assert "could not be removed" in error
    assert "Wire up" in error, "the operator is not told how to get back to working items"
    assert jg.calls == [], "an Asset Group was created with items still in the old one"
    db = d.SessionLocal()
    env = db.query(d.PovEnvironment).filter(d.PovEnvironment.id == eid).first()
    assert env.pra_jump_group_name is None
    db.close()


def test_a_pov_that_already_has_its_own_group_is_refused():
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db), pra_jump_group_name="pov-own",
               pra_jump_group_id="44")
    _wired(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _move_job(eid)
    fake = _FakeTF()
    original = _install(fake)
    try:
        asyncio.run(w.run_env_jump_group_move(jid, {"environment_id": eid}))
    finally:
        _restore(original)
    status, error = _job_status(jid)
    assert status == "failed"
    assert "nothing to move" in error
    assert fake.calls == [], "a working POV's jump items were destroyed"


def test_a_pov_with_nothing_wired_is_sent_to_wire_up():
    """Wire up creates the group itself on a POV with no items, so the move would be a
    destroy of nothing followed by a rebuild of nothing."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _vm(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _move_job(eid)
    original = _install(_FakeTF())
    try:
        asyncio.run(w.run_env_jump_group_move(jid, {"environment_id": eid}))
    finally:
        _restore(original)
    status, error = _job_status(jid)
    assert status == "failed"
    assert "Wire up" in error


def test_a_group_that_cannot_be_created_says_how_to_get_the_items_back():
    """The window this job cannot avoid: the items are already gone, so the failure has to
    name the button that rebuilds them rather than leaving a POV nobody can reach."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _wired(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _move_job(eid)
    jg = _FakeJumpGroups(create_raises="the OAuth client cannot create Asset Groups")
    original = _install(_FakeTF(), jg)
    try:
        asyncio.run(w.run_env_jump_group_move(jid, {"environment_id": eid}))
    finally:
        _restore(original)
    status, error = _job_status(jid)
    assert status == "failed"
    assert "Wire up" in error
    db = d.SessionLocal()
    rows = db.query(d.PovEnvironmentVM).filter(
        d.PovEnvironmentVM.environment_id == eid).all()
    assert all(r.pra_jump_id is None for r in rows), "a destroyed item is still recorded"
    db.close()


def test_wire_up_alone_never_moves_a_wired_povs_items():
    """The reason this job exists. Pressing Wire up again on a POV whose items are in the
    tenant's group used to be the documented remedy, and it could only ever repeat the
    refusal — so the note it logs now names the button that does move them."""
    db = d.SessionLocal()
    env = _env(db, tenant=_tenant(db))
    _wired(db, env, name="web01")
    eid = env.id
    db.close()
    jid = _job(eid)
    jg = _FakeJumpGroups()
    original = _install(_FakeTF(), jg)
    try:
        asyncio.run(w.run_env_wireup(jid, {"environment_id": eid}))
    finally:
        _restore(original)
    assert jg.calls == [], "Wire up moved a working POV's jump items"
    note = [l for l in _job_lines(jid) if "appliance-wide Asset Group" in l]
    assert note, _job_lines(jid)
    assert "Move to its own Asset Group" in note[0]


def test_the_move_job_type_is_handled_and_runs_locally():
    from web_dashboard import jobs_worker
    from web_dashboard.services import agent_service
    assert "pov_env_jump_group_move" in jobs_worker.HANDLED_TYPES
    assert "pov_env_jump_group_move" not in agent_service.AGENT_JOB_TYPES

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
