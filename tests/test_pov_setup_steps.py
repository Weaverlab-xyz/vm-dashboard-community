"""The POV setup ladder: order, the six states, and the green-job-with-nothing-behind-it.

``services/pov_setup_steps`` is pure — it holds no session and makes no call — so this is
the cheapest test shape in the repo: load the module by path, hand it dictionaries shaped
like the ones ``api/pov.py::_serialize`` builds, and assert the ladder. No database, no app,
no stubs, and deliberately **no module-level import guard** — there is no third-party
import here to be absent, so there is nothing for a guard to catch and nothing that could
make this file skip itself silently (see ``tests/test_import_guard_narrowness.py``).

The assertion that earns its keep is ``test_the_wireup_is_never_done_on_a_count_of_zero``,
paired with the static one below it. A POV whose guests all report no OS runs the wire-up,
skips every guest, and the job finishes **completed**. Judging that step by its job would
paint a green tick on a POV with nothing wired into anything.

Runs under pytest, or standalone: python tests/test_pov_setup_steps.py
"""
import importlib.util
import io
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_SERVICES = os.path.join(_ROOT, "web_dashboard", "services")
_SRC = os.path.join(_SERVICES, "pov_setup_steps.py")

_spec = importlib.util.spec_from_file_location("pov_setup_steps_under_test", _SRC)
steps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(steps)


def _row(**over):
    """A POV that is completely built, as a dict of the keys `_serialize` contributes.

    Every test overrides from finished rather than building up from empty, so each one
    states the single thing it is about and a key added later defaults to "fine".
    """
    base = {
        # the use cases this POV tests -- every product, so nothing is skipped for scope
        "use_case_products": "pra,password_safe,entitle",
        "use_case_scope": {"label": "Total PASM + Entitle"},
        "use_cases": {"total": 30},
        "status": "active",
        "provision_job_id": "job-1",
        "error_message": "",
        # pov_wireup.describe
        "vm_count": 2,
        "os_unknown_count": 0,
        "os_unknown_names": [],
        "wired_count": 2,
        "wiring_error_count": 0,
        "wireup_ready": True,
        # pov_broker.describe
        "broker_status": "online",
        "broker_agent_id": "agent-1",
        "broker_error": "",
        # the three tenants
        "pra_tenant_id": "t-pra",
        "ps_tenant_id": "t-ps",
        "entitle_tenant_id": "t-ent",
        # pov_gateway.describe
        "gateway_name": "gw-1",
        "gateway_has_key": True,
        "gateway_ready": True,
        # pov_resource_broker.describe
        "rb_asset": "bootstrapper.exe",
        "rb_zone": "zone-1",
        "rb_has_key": True,
        "rb_ready": True,
        # pov_ui_robot.describe
        "ui_robot_wanted": True,
        "ui_robot_job_id": "",
        "ui_robot_installer_block": "",
        "ui_robot_integration_block": "",
        # pov_entitle_agent.describe
        "entitle_agent_installed": True,
        "entitle_agent_ready": True,
        # pov_wireup.describe (Password Safe half) + pov_pra_ps_link.describe
        "onboarded_count": 2,
        "vendor_account_count": 2,
        "pra_ps_matched_count": 2,
        "pra_ps_linked_count": 2,
        "pra_ps_checked": True,
        # pov_ps_bootstrap.describe + pov_domain / pov_ad_accounts: the Password Safe tenant
        # items the Setup tab created, and the domain a lab POV brings with it
        "ps_setup": {"functional_accounts": True, "user_groups": True, "directories": True},
        "ps_setup_domain": "pov.lab",
        "setup_optout": [],
        "platform": "skytap",
        "windows_count": 1,
        "cell_role_counts": {},
        "ad_accounts": {"vaulted": 2, "links": 3, "configured": True},
        # pov_share.describe
        "shareable": True,
        "share_url": "https://share.example/x",
        "share_expired": False,
    }
    base.update(over)
    return base


def _by_key(result):
    return {s["key"]: s for s in result["steps"]}


def _state(key, **over):
    return _by_key(steps.describe(_row(**over)))[key]["state"]


# ── order and shape ──────────────────────────────────────────────────────────

def test_the_ladder_is_the_dependency_order_and_every_step_appears_once():
    """The order IS the feature — it is the thing the page could not say before."""
    result = steps.describe(_row())
    keys = [s["key"] for s in result["steps"]]
    assert keys == ["use_cases", "environment", "guest_os", "broker", "gateway",
                    "ps_tenant", "rb_installer", "resource_broker", "entitle_agent", "wireup",
                    "domain", "domain_accounts", "pra_ps", "ot_adapter", "share"], keys
    assert len(set(keys)) == len(keys), "a step key is duplicated"
    assert keys == list(steps.STEP_KEYS), "STEP_KEYS has drifted from STEPS"
    # guest_os ahead of broker is deliberate: broker auto-detection is blind to a guest
    # with no OS, so asking for the OS first is what makes the broker step reliable.
    assert keys.index("guest_os") < keys.index("broker")
    # Every step carries the full contract, so no template has to guard on absence.
    for step in result["steps"]:
        assert set(step) == {"key", "label", "state", "detail", "action", "job_id",
                             "locked", "locked_by", "docs", "optional", "opted_out"}, step
        assert step["label"], f"{step['key']} has no label"


def test_a_finished_pov_has_nothing_left_to_press():
    result = steps.describe(_row())
    assert result["next"] == "", result["next"]
    assert result["complete"] is True
    assert result["busy"] is False
    assert result["settled"] == result["total"]
    for step in result["steps"]:
        assert step["state"] not in ("ready", "blocked"), step


# ── skipped is the recipe, blocked is the run ────────────────────────────────

def test_no_password_safe_tenant_greys_its_step_and_the_ladder_still_reaches_sharing():
    """A PRA-only POV is COMPLETE without a Resource Broker.

    Reading "no tenant" as a blocker is how a correctly scoped evaluation reads as half
    broken forever, so this pins the state and that the ladder still finishes.
    """
    result = steps.describe(_row(ps_tenant_id="", rb_ready=False, rb_has_key=False,
                                 rb_asset="", rb_zone=""))
    by_key = _by_key(result)
    assert by_key["resource_broker"]["state"] == steps.SKIPPED
    assert by_key["share"]["state"] == steps.DONE
    assert result["complete"] is True
    # Grey, but it must name the remedy: "choose later" is a real answer on the create
    # form, so this is a pending choice and not a verdict.
    assert "Tenants column" in by_key["resource_broker"]["detail"]


def test_no_entitle_tenant_greys_only_the_entitle_step():
    result = _by_key(steps.describe(_row(entitle_tenant_id="",
                                         entitle_agent_installed=False,
                                         entitle_agent_ready=False)))
    assert result["entitle_agent"]["state"] == steps.SKIPPED
    assert result["wireup"]["state"] == steps.DONE, "the PRA half must be unaffected"


def test_a_platform_that_publishes_no_link_greys_the_share_step():
    """Every cloud POV. `share_link` is a capability, not a setting to go and turn on."""
    result = steps.describe(_row(shareable=False, share_url="", share_expired=False))
    by_key = _by_key(result)
    assert by_key["share"]["state"] == steps.SKIPPED
    assert result["complete"] is True, "a cloud POV is finished without a share link"


# ── locking: a button is greyed only behind a dependency it really has ──────

def test_every_step_declares_what_it_needs_and_only_names_real_steps():
    assert set(steps.NEEDS) == set(steps.STEP_KEYS)
    for key, needs in steps.NEEDS.items():
        for n in needs:
            assert n in steps.STEP_KEYS, (key, n)
            assert steps.STEP_KEYS.index(n) < steps.STEP_KEYS.index(key), (key, n)


def test_a_finished_pov_locks_nothing():
    assert not any(s["locked"] for s in steps.describe(_row())["steps"])


def test_the_gateway_is_locked_until_the_broker_is_enrolled():
    by_key = _by_key(steps.describe(_row(broker_status="offline", broker_agent_id="",
                                         gateway_ready=False)))
    assert by_key["gateway"]["locked"] is True
    assert by_key["gateway"]["locked_by"] == "Control node agent enrolled"
    assert by_key["wireup"]["locked"] is True


def test_an_optional_half_never_locks_the_share_link():
    """A Password Safe integration the customer has not configured must not park a
    working POV: share needs only the environment."""
    by_key = _by_key(steps.describe(_row(pra_ps_matched_count=0, pra_ps_linked_count=0,
                                         pra_ps_checked=True, rb_ready=False,
                                         share_url="")))
    assert by_key["pra_ps"]["state"] == steps.BLOCKED
    assert by_key["share"]["locked"] is False


def test_every_action_the_ladder_emits_has_a_button_on_the_setup_tab():
    """An action with no label renders no button: a step the cursor points at that the
    SE cannot press. Parsed from the template, since the handler lives there."""
    import re
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from _settings_src import page_source
    src = page_source("pov/detail.html")    # template + static/js/pov_detail.js
    body = src.split("stepActionLabel(s) {", 1)[1].split("async stepPost(", 1)[0]
    labelled = set(re.findall(r"(\w+): \x27", body))
    emitted = set()
    for key, _label, resolve in steps.STEPS:
        for over in ({}, {"broker_agent_id": ""}, {"gateway_ready": False},
                     {"rb_ready": False}, {"entitle_agent_installed": False},
                     {"wired_count": 0}, {"share_url": ""}, {"os_unknown_count": 2},
                     {"onboarded_count": 0}, {"vendor_account_count": 0}):
            _s, _d, action = resolve(_row(**over))
            if action and key != "pra_ps":
                emitted.add(action)
    missing = sorted(emitted - labelled)
    assert not missing, f"the Setup tab has no button for: {missing}"
    runner = src.split("async runStep(s) {", 1)[1].split("watchSetup()", 1)[0]
    for action in emitted:
        assert f"\x27{action}\x27" in runner, f"runStep does not handle {action!r}"


# ── the use cases this POV tests ─────────────────────────────────────────────

def test_choosing_the_use_cases_is_the_first_step_and_never_locks_anything():
    """A POV from before the choice existed has none recorded. The step asks, and the
    ladder's cursor starts there, but nothing downstream waits on it."""
    result = steps.describe(_row(use_case_products="", use_case_scope={}))
    by_key = _by_key(result)
    assert result["steps"][0]["key"] == "use_cases"
    assert by_key["use_cases"]["state"] == steps.READY
    assert by_key["use_cases"]["action"] == "use_cases"
    assert result["next"] == "use_cases"
    assert steps.NEEDS["use_cases"] == ()
    assert not any("use_cases" in deps for deps in steps.NEEDS.values())
    for step in result["steps"]:
        assert not step["locked"], step
    # And nobody choosing changes no other step: the whole catalog is in.
    assert by_key["gateway"]["state"] == steps.CONFIGURED
    assert by_key["entitle_agent"]["state"] == steps.DONE


def test_a_chosen_scope_is_done_and_names_the_pov_type():
    step = _by_key(steps.describe(_row(
        use_case_products="pra,password_safe",
        use_case_scope={"label": "Total PASM (PRA + Password Safe)"},
        use_cases={"total": 21})))["use_cases"]
    assert step["state"] == steps.DONE
    assert "Total PASM" in step["detail"] and "21 use cases" in step["detail"], step


def test_a_password_safe_only_pov_skips_the_pra_and_entitle_steps_even_with_tenants():
    """The tenants say what the POV CAN reach; the choice says what it is testing."""
    result = steps.describe(_row(use_case_products="password_safe",
                                 cell_role_counts={"ot-sim": 1}))
    by_key = _by_key(result)
    for key in ("gateway", "wireup", "pra_ps", "entitle_agent", "ot_adapter"):
        assert by_key[key]["state"] == steps.SKIPPED, (key, by_key[key])
        assert "not in this POV's use cases" in by_key[key]["detail"], by_key[key]
    assert by_key["resource_broker"]["state"] == steps.CONFIGURED
    assert result["complete"] is True


def test_total_pasm_keeps_the_pra_password_safe_link_and_skips_entitle():
    by_key = _by_key(steps.describe(_row(use_case_products="pra,password_safe")))
    assert by_key["pra_ps"]["state"] == steps.DONE
    assert by_key["gateway"]["state"] == steps.CONFIGURED
    assert by_key["entitle_agent"]["state"] == steps.SKIPPED


# ── Password Safe credentials in PRA ─────────────────────────────────────────

def test_pra_ps_is_skipped_without_both_tenants():
    assert _state("pra_ps", ps_tenant_id="") == steps.SKIPPED
    assert _state("pra_ps", pra_tenant_id="") == steps.SKIPPED


def test_pra_ps_waits_for_the_wireup_to_vault_a_vendor_account():
    # Guests onboarded but no vendor account vaulted is still nothing to link: the admin
    # account is never offered to a vendor.
    by_key = _by_key(steps.describe(_row(onboarded_count=2, vendor_account_count=0,
                                         pra_ps_matched_count=0,
                                         pra_ps_linked_count=0, pra_ps_checked=False)))
    assert by_key["pra_ps"]["state"] == steps.BLOCKED
    assert by_key["pra_ps"]["action"] == "wireup"


def test_pra_ps_offers_check_before_it_has_ever_looked():
    by_key = _by_key(steps.describe(_row(pra_ps_matched_count=0, pra_ps_linked_count=0,
                                         pra_ps_checked=False)))
    assert by_key["pra_ps"]["state"] == steps.READY
    assert "Check" in by_key["pra_ps"]["detail"]


def test_pra_ps_blocks_on_the_integration_when_pra_sees_nothing():
    """The integration is a PRA /login setting with no API, so this is the honest state."""
    by_key = _by_key(steps.describe(_row(pra_ps_matched_count=0, pra_ps_linked_count=0,
                                         pra_ps_checked=True)))
    assert by_key["pra_ps"]["state"] == steps.BLOCKED
    assert "Vault > Connections" in by_key["pra_ps"]["detail"]


def test_pra_ps_is_done_only_on_a_linked_count():
    assert _state("pra_ps", pra_ps_linked_count=0, pra_ps_matched_count=2) == steps.READY
    assert _state("pra_ps") == steps.DONE


# ── the honesty rules ────────────────────────────────────────────────────────

def test_the_gateway_and_the_resource_broker_never_claim_to_be_done():
    """Neither has a stored installed-signal to read, on any input.

    A Gateway is a cluster, so its name is present whether or not a node of it is
    connected; and of the Resource Broker this dashboard knows only that the install has
    everything it needs. The state reserved for them means "configured, and whether it ran
    is a live question" — the rule is described here rather than by quoting the state name
    it must never take, so that a source-scanning sweep cannot match this explanation.
    """
    scenarios = [
        _row(),
        _row(gateway_ready=False, rb_ready=False),
        _row(gateway_has_key=False, rb_has_key=False),
        _row(broker_status="offline", broker_agent_id=""),
        _row(status="failed"),
        _row(wired_count=0),
    ]
    for parts in scenarios:
        by_key = _by_key(steps.describe(parts))
        for key in ("gateway", "resource_broker"):
            assert by_key[key]["state"] != steps.DONE, (key, parts.get("status"))
    # And when everything is in place it is the settled state, not a standing demand for
    # action — otherwise the cursor parks on it and the ladder never advances.
    assert _state("gateway") == steps.CONFIGURED
    assert _state("resource_broker") == steps.CONFIGURED


def test_the_wireup_is_never_done_on_a_count_of_zero():
    """The one the whole module exists for.

    `run_env_wireup` SKIPS a guest with no OS, and a skipped guest is not a failed one, so
    the job completes. The step is judged on artifacts instead: no jump items means not
    done, whatever /jobs says.
    """
    by_key = _by_key(steps.describe(_row(wired_count=0, os_unknown_count=2, vm_count=2)))
    assert by_key["wireup"]["state"] == steps.BLOCKED
    assert by_key["wireup"]["action"] == "vms", "the remedy is the OS, not another run"
    assert "still report success" in by_key["wireup"]["detail"]
    # A partial wire-up is not done either, and says where it got to.
    partial = _by_key(steps.describe(_row(wired_count=1, vm_count=3)))
    assert partial["wireup"]["state"] == steps.READY
    assert "1 of 3" in partial["wireup"]["detail"]


def test_the_wireup_source_still_completes_a_run_that_wired_nothing():
    """Why the step above ignores job status, pinned where somebody would go to check.

    If this test fails because `run_env_wireup` now FAILS a run that wired nothing, that is
    good news and the rule above can be relaxed — but relax it deliberately, here, rather
    than discovering the ladder had been trusting a job status all along.
    """
    src = io.open(os.path.join(_SERVICES, "pov_wireup.py"), encoding="utf-8").read()
    assert "if failed and not wired:" in src, (
        "run_env_wireup's completion gate has changed shape; re-read it before trusting "
        "a completed wire-up job")
    # A VM `wireable` refuses lands in the skipped counter, which the gate does not read.
    assert 'elif "skipped" in line:' in src
    assert "skipped += 1" in src


# ── in-flight, and the five broker states ────────────────────────────────────

def test_a_pov_mid_provision_offers_nothing_to_press():
    """`may_act_on` refuses every action while a POV is mid-job, so the ladder must not
    offer one. Pointing past a running step is how a page grows a button that answers 409."""
    result = steps.describe(_row(status="provisioning"))
    by_key = _by_key(result)
    assert by_key["environment"]["state"] == steps.RUNNING
    assert by_key["environment"]["job_id"] == "job-1", "the running step links its job"
    assert result["busy"] is True
    assert result["next"] == ""
    assert result["complete"] is False


def test_a_failed_provision_shows_the_platforms_own_reason():
    by_key = _by_key(steps.describe(_row(status="failed",
                                         error_message="Skytap said 422")))
    assert by_key["environment"]["state"] == steps.BLOCKED
    assert by_key["environment"]["detail"] == "Skytap said 422"


def test_every_broker_status_maps_to_exactly_one_state():
    """Five values, not three: `status_of` returns four and `pov_broker.describe` adds one.

    `offline` and `revoked` are the two that were easiest to leave out, and they are the
    ones that most need a button.
    """
    expected = {
        "online": steps.DONE,
        "enrolling": steps.RUNNING,
        "offline": steps.READY,
        "revoked": steps.READY,
        "none": steps.READY,
    }
    for status, want in expected.items():
        got = _state("broker", broker_status=status)
        assert got == want, f"broker_status {status!r} -> {got!r}, wanted {want!r}"


def test_a_broker_that_never_enrolled_carries_the_reason_already_on_the_row():
    """`ensure_broker` waits out the enrolment code's full TTL inside the provision job, so
    once the environment is active there is nothing still coming — only a recorded remedy."""
    step = _by_key(steps.describe(_row(broker_status="none", broker_agent_id="",
                                       broker_error="no VM reported a private address")))[
        "broker"]
    assert step["state"] == steps.READY
    assert step["detail"] == "no VM reported a private address"
    assert step["action"] == "broker"


# ── the blank-OS step itself ──────────────────────────────────────────────────

def test_unknown_guest_os_blocks_and_names_the_guests():
    step = _by_key(steps.describe(_row(
        vm_count=4, os_unknown_count=2,
        os_unknown_names=["BtPocLin01", "BtPocWin02"])))["guest_os"]
    assert step["state"] == steps.BLOCKED
    assert "2 of 4" in step["detail"]
    assert "BtPocLin01" in step["detail"] and "BtPocWin02" in step["detail"]
    assert step["action"] == "vms"


def test_the_names_are_capped_and_say_so():
    """`os_unknown_names` is capped by pov_wireup.describe, so the count and the list can
    disagree — and a list that silently stopped short would understate the work."""
    step = _by_key(steps.describe(_row(
        vm_count=9, os_unknown_count=9,
        os_unknown_names=["a", "b", "c", "d"])))["guest_os"]
    assert "and others" in step["detail"]


def test_a_pov_whose_vms_have_not_been_read_back_yet_is_blocked_not_done():
    """Zero VMs must never read as "every guest's OS is known"."""
    assert _state("guest_os", vm_count=0, os_unknown_count=0) == steps.BLOCKED


# ── the cursor ────────────────────────────────────────────────────────────────

def test_the_cursor_is_the_first_unsettled_step_and_carries_its_action():
    result = steps.describe(_row(wired_count=0, os_unknown_count=0, vm_count=2,
                                 shareable=True, share_url="", share_expired=False))
    assert result["next"] == "wireup", result["next"]
    assert result["next_action"] == "wireup"
    assert result["next_blocked"] is False
    assert result["next_label"]


def test_the_cursor_skips_the_two_steps_that_cannot_report_done():
    """Otherwise a fully configured POV parks on the Gateway forever and never offers the
    share link, which is the last thing an SE actually wants."""
    result = steps.describe(_row(shareable=True, share_url="", share_expired=False))
    assert result["next"] == "share", result["next"]


# ── the OT HMI adapter ───────────────────────────────────────────────────────

def test_the_ot_adapter_is_skipped_on_a_pov_with_no_ot_simulator():
    """Most POVs are not about OT. Grey, never a warning, and never holding anything up."""
    assert _state("ot_adapter") == "skipped"
    assert _state("ot_adapter", cell_role_counts={"vyos": 1}) == "skipped"


def test_the_ot_adapter_names_everything_it_is_missing_at_once():
    step = _by_key(steps.describe(_row(
        cell_role_counts={"ot-sim": 1}, cell_wired_counts={},
        entitle_agent_installed=False)))["ot_adapter"]
    assert step["state"] == "blocked"
    for needle in ("ot-broker", "Entitle agent", "Wire up"):
        assert needle in step["detail"], step["detail"]


def test_the_ot_adapter_is_ready_then_done_on_the_registration():
    ready = dict(cell_role_counts={"ot-sim": 1, "ot-broker": 1},
                 cell_wired_counts={"ot-sim": 1, "ot-broker": 1})
    assert _state("ot_adapter", **ready) == "ready"
    done = _by_key(steps.describe(_row(**ready, ot_adapter_registered=True,
                                       ot_adapter_dry_run=True)))["ot_adapter"]
    assert done["state"] == "done" and "dry run" in done["detail"]


def test_the_ot_adapter_is_skipped_without_an_entitle_tenant():
    assert _state("ot_adapter", cell_role_counts={"ot-sim": 1},
                  entitle_tenant_id="") == "skipped"


def test_the_installer_step_is_judged_on_the_artifacts_not_the_robot_job():
    """Done is a staged installer AND a stored key, however they got there."""
    done = _by_key(steps.describe(_row()))["rb_installer"]
    assert done["state"] == "done" and "bootstrapper.exe" in done["detail"]
    # Half staged is not done: the Resource Broker install needs both.
    assert _state("rb_installer", rb_has_key=False) == "ready"
    assert _state("rb_installer", rb_asset="", rb_has_key=False) == "ready"
    # A finished robot job proves nothing; only the artifacts do.
    assert _state("rb_installer", rb_asset="", rb_has_key=False,
                  ui_robot_job_id="") == "ready"


def test_the_installer_step_says_why_it_cannot_run_and_offers_the_manual_way():
    blocked = _by_key(steps.describe(_row(
        rb_asset="", rb_has_key=False,
        ui_robot_installer_block="this POV has no stored robot login for: ps_user")))["rb_installer"]
    assert blocked["state"] == "blocked" and blocked["action"] == "ui_robot_installer"
    assert "ps_user" in blocked["detail"] and "by hand" in blocked["detail"]


def test_the_installer_step_is_running_while_the_robot_job_is_active():
    step = _by_key(steps.describe(_row(rb_asset="", rb_has_key=False,
                                       ui_robot_job_id="job-9")))["rb_installer"]
    assert step["state"] == "running" and step["job_id"] == "job-9"


def test_the_installer_step_is_skipped_without_a_password_safe_tenant():
    assert _state("rb_installer", ps_tenant_id="", rb_asset="", rb_has_key=False) == "skipped"
    assert _state("rb_installer", use_case_products="pra", rb_asset="",
                  rb_has_key=False) == "skipped"


def test_the_installer_step_never_locks_the_resource_broker_step():
    """The operator can still stage by hand, so a robot that cannot run holds nothing up."""
    assert "rb_installer" not in steps.NEEDS["resource_broker"]
    row = _by_key(steps.describe(_row(
        rb_asset="", rb_has_key=False, ui_robot_installer_block="no login")))
    assert row["resource_broker"]["locked"] is False



def test_the_installer_step_is_not_running_while_the_robot_does_the_integration():
    step = _by_key(steps.describe(_row(rb_asset="", rb_has_key=False, ui_robot_job_id="job-9",
                                       ui_robot_task="integration")))["rb_installer"]
    assert step["state"] == "blocked" and step["job_id"] == "", step
    assert "another task" in step["detail"] and step["action"] == ""


# ── the Password Safe tenant and the optional domain steps ──────────────────

def test_the_tenant_step_is_ready_until_the_tenant_items_are_made_then_done():
    assert _state("ps_tenant") == steps.DONE
    row = _by_key(steps.describe(_row(
        ps_setup={"functional_accounts": False, "user_groups": True, "directories": True})))["ps_tenant"]
    assert row["state"] == steps.READY and row["action"] == "ps_tenant", row


def test_the_domain_steps_are_optional_and_skip_without_password_safe():
    result = _by_key(steps.describe(_row(ps_tenant_id="")))
    for key in ("domain", "domain_accounts"):
        assert result[key]["optional"] is True
        assert result[key]["state"] == steps.SKIPPED, (key, result[key])
    assert result["wireup"]["optional"] is False


def test_the_domain_steps_skip_without_a_windows_guest():
    assert _state("domain", windows_count=0) == steps.SKIPPED


def test_not_needed_skips_the_domain_steps_and_records_why():
    result = _by_key(steps.describe(_row(
        setup_optout=["domain", "domain_accounts"],
        ps_setup={"functional_accounts": True, "user_groups": True, "directories": False})))
    for key in ("domain", "domain_accounts"):
        assert result[key]["state"] == steps.SKIPPED, (key, result[key])
        assert result[key]["opted_out"] is True
    full = steps.describe(_row(setup_optout=["domain", "domain_accounts"],
                               ps_setup={"functional_accounts": True, "user_groups": True,
                                         "directories": False}))
    assert full["complete"] is True, "an opted-out step must not hold the ladder open"


def test_a_lab_pov_registers_its_domain_a_cloud_pov_builds_one():
    ps_off = {"functional_accounts": True, "user_groups": True, "directories": False}
    lab = _by_key(steps.describe(_row(ps_setup=ps_off)))["domain"]
    assert lab["state"] == steps.READY and lab["action"] == "domain_register", lab
    cloud = _by_key(steps.describe(_row(
        ps_setup=ps_off, platform="aws", cell_role_counts={"domain-controller": 1})))["domain"]
    assert cloud["state"] == steps.READY and cloud["action"] == "domain_build", cloud
    bare = _by_key(steps.describe(_row(ps_setup=ps_off, platform="aws")))["domain"]
    assert bare["state"] == steps.SKIPPED, "a cloud template with no DC role has nothing to build"


def test_the_domain_accounts_wait_for_the_domain_and_the_wireup():
    ps_off = {"functional_accounts": True, "user_groups": True, "directories": False}
    row = _by_key(steps.describe(_row(
        ps_setup=ps_off, ad_accounts={"vaulted": 0, "links": 0, "configured": True})))
    assert row["domain_accounts"]["locked"] is True
    done = _by_key(steps.describe(_row()))["domain_accounts"]
    assert done["state"] == steps.DONE


def test_the_cloud_platform_list_here_matches_the_platform_registry():
    """This module is import-free (loaded by path), so it carries a copy. Hold the two."""
    from web_dashboard.services import lab_platforms
    assert set(steps._CLOUD_PLATFORMS) == set(lab_platforms.CLOUD_PLATFORMS)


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
