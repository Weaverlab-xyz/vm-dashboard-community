"""The numbered Password Safe setup ladder (services/pov_ps_setup_steps).

Pure function of the readiness items plus the stored hand-ticks, so no network and no
fakes beyond a dict.

Runs under pytest, or standalone:
    python tests/test_pov_ps_setup_steps.py
"""
import os
import sys
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-ps-setup-steps")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import pov_env_service  # noqa: E402
from web_dashboard.services import pov_ps_config as c  # noqa: E402
from web_dashboard.services import pov_ps_setup_steps as s  # noqa: E402


def _items(**states):
    out = []
    for key, _step, expect, remedy in c._ITEMS:
        state = states.get(key, "ok")
        out.append({"key": key, "step": key, "state": state, "found": expect if state == "ok" else 0,
                    "expected": expect, "remedy": remedy, "detail": ""})
    return out


def _by(ladder):
    return {st["key"]: st for st in ladder["steps"]}


def _env(db):
    env = d.PovEnvironment(platform="skytap", name=f"poc-{uuid.uuid4().hex[:8]}",
                           platform_environment_id="sky-1",
                           status=pov_env_service.STATUS_ACTIVE)
    db.add(env)
    db.commit()
    return env


def test_steps_are_numbered_in_order_and_cover_every_probe():
    ladder = s.describe(_items(), {})
    assert [st["n"] for st in ladder["steps"]] == list(range(1, len(s.STEPS) + 1))
    probed = {row[3] for row in s.STEPS if row[2] == "probe"}
    assert probed == {i[0] for i in c._ITEMS}


def test_a_creatable_gap_is_ready_with_a_rerun_and_a_console_gap_is_todo():
    by = _by(s.describe(_items(functional_accounts="missing", access_policies="missing"), {}))
    assert by["functional"]["state"] == "ready"
    assert by["functional"]["rerun"] == "functional_accounts"
    assert by["access_policy"]["state"] == "todo"
    assert by["access_policy"]["rerun"] == ""


def test_a_short_count_says_how_short():
    by = _by(s.describe(_items(access_policies="short"), {}))
    assert by["access_policy"]["detail"].startswith("0 of 2")


def test_an_unreadable_step_is_unknown_not_todo():
    by = _by(s.describe(_items(password_policies="error", directories="unavailable"), {}))
    assert by["password_policy"]["state"] == "unknown"
    assert by["directory"]["state"] == "unknown"


def test_manual_steps_are_todo_until_ticked_and_then_done_by_hand():
    by = _by(s.describe(_items(), {}))
    assert by["resource_broker"]["state"] == "todo"
    by = _by(s.describe(_items(), {"resource_broker": "2026-12-14T00:00:00Z"}))
    assert by["resource_broker"]["state"] == "done"
    assert by["resource_broker"]["by_hand"] is True


def test_the_cursor_points_at_the_first_unfinished_step_and_completion_needs_all():
    ladder = s.describe(_items(), {})
    assert ladder["next"] == "resource_broker" and ladder["next_n"] == 2
    ticks = {k: "t" for k in s.MANUAL_KEYS}
    full = s.describe(_items(), ticks)
    assert full["complete"] is True and full["next"] == "" and full["done"] == full["total"]


def test_ticks_persist_on_the_row_and_can_be_cleared():
    db = d.SessionLocal()
    env = _env(db)
    s.set_tick(db, env, "discovery_scan", True)
    assert "discovery_scan" in s.ticks(env)
    s.set_tick(db, env, "discovery_scan", False)
    assert s.ticks(env) == {}
    db.close()


def test_a_probed_step_cannot_be_ticked_by_hand():
    db = d.SessionLocal()
    env = _env(db)
    try:
        s.set_tick(db, env, "functional", True)
        raise AssertionError("a probed step was ticked")
    except s.SetupStepError:
        pass
    db.close()


def test_ticking_keeps_the_rest_of_the_row_metadata():
    db = d.SessionLocal()
    env = _env(db)
    env.metadata_dict = {"ready_run": {"x": 1}}
    db.commit()
    s.set_tick(db, env, "roles", True)
    assert env.metadata_dict["ready_run"] == {"x": 1}
    db.close()


def _setup(**states):
    keys = ("ps_tenant", "resource_broker", "domain", "wireup")
    return {"steps": [{"key": k, "label": k.title(), "state": states.get(k, "done"),
                       "detail": "off" if states.get(k) == "skipped" else "",
                       "optional": k == "domain"} for k in keys]}


def test_every_row_names_the_setup_step_that_owns_it_or_none():
    keys = {"ps_tenant", "resource_broker", "domain", "wireup", ""}
    assert {row[6] for row in s.STEPS} <= keys
    assert {row[5] for row in s.STEPS} == {s.SETUP, s.CONSOLE}


def test_a_skipped_optional_setup_step_greys_its_rows_and_drops_them_from_the_count():
    by = _by(s.describe(_items(directories="missing"), {}, _setup(domain="skipped")))
    assert by["directory"]["state"] == s.SKIPPED
    assert by["dir_query"]["state"] == s.SKIPPED
    plain = s.describe(_items(directories="missing"), {})
    skipped = s.describe(_items(directories="missing"), {}, _setup(domain="skipped"))
    assert skipped["skipped"] == 2
    assert skipped["total"] == plain["total"] - 2
    assert skipped["next"] != "directory"


def test_the_resource_broker_row_is_ticked_by_the_setup_step():
    by = _by(s.describe(_items(), {}, _setup(resource_broker="configured")))
    assert by["resource_broker"]["state"] == s.DONE and by["resource_broker"]["by_setup"] is True
    by = _by(s.describe(_items(), {}, _setup(resource_broker="ready")))
    assert by["resource_broker"]["state"] == s.TODO


def test_a_row_carries_the_setup_step_label_and_state_for_the_open_button():
    by = _by(s.describe(_items(functional_accounts="missing"), {}, _setup(ps_tenant="ready")))
    assert by["functional"]["setup_step"] == "ps_tenant"
    assert by["functional"]["setup_state"] == "ready"
    assert by["functional"]["setup_label"]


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
