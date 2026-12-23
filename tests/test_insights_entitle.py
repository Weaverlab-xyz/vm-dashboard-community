"""Standing paths into admin that Entitle could make just-in-time (insights_entitle)."""
import asyncio
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret")
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="insights-entitle-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402
build_schema("insights-entitle")

from web_dashboard.services import insights_entitle as ie  # noqa: E402
from web_dashboard.services import insights_privileged as ip  # noqa: E402

ACCOUNT = "111122223333"


def _path(n, priv=9, dest=""):
    return {"id": f"p{n}", "privilege": priv, "escalation": True, "source": f"src{n}",
            "destination": dest}


INS = {
    "state": "ok",
    "rows": {
        "adminrole": {"node": "AdminRole", "paths": [_path(1, 9.5), _path(2, 6)]},
        "alice": {"node": "alice", "paths": [_path(3, 8)]},      # alice holds admin via Entitle
        "ops": {"node": "ops", "paths": [_path(1, 9.5)]},         # the same path twice
    },
    "outside": {"state": "ok", "items": [_path(4, 9, "SecretsAdmin")]},
}


def _role(name, resource, cloud="aws", integration="AWS prod", privileged=True,
          requestable=True, workflow="Manager approval", auto=False, ext=""):
    return {"name": name, "resource": resource, "cloud": cloud, "integration": integration,
            "external_id": ext, "privileged": privileged, "requestable": requestable,
            "workflow": workflow, "auto_approves": auto}


CATALOGUE = {
    "state": "ok",
    "integrations": [{"name": "AWS prod", "cloud": "aws"}, {"name": "AWS dev", "cloud": "aws"},
                     {"name": "GCP", "cloud": "gcp"}, {"name": "Azure", "cloud": "azure"}],
    "roles": [
        _role("AdministratorAccess", f"prod ({ACCOUNT})"),
        _role("PowerUser", f"prod ({ACCOUNT})", auto=True, workflow="Auto approve"),
        _role("ReadOnly", f"prod ({ACCOUNT})", privileged=False),       # not privileged
        _role("Hidden admin", f"prod ({ACCOUNT})", requestable=False),   # not requestable
        _role("AdministratorAccess", "dev (444455556666)", integration="AWS dev"),
        _role("Owner", "my-project", cloud="gcp", integration="GCP", ext="roles/owner"),
        _role("Global Administrator", "Directory", cloud="azure", integration="Azure"),
    ],
}


def test_roles_are_this_scopes_requestable_privileged_roles():
    roles, assumed = ie.roles_for("aws", ACCOUNT, CATALOGUE)
    assert [r["name"] for r in roles] == ["AdministratorAccess", "PowerUser"] and not assumed
    roles, _ = ie.roles_for("aws", "999999999999", CATALOGUE)
    assert roles == [], "two AWS integrations and none names the account: nothing assumed"


def test_one_integration_for_the_cloud_is_assumed_and_said():
    roles, assumed = ie.roles_for("entra", "tenant-guid", CATALOGUE)
    assert [r["name"] for r in roles] == ["Global Administrator"] and assumed
    roles, assumed = ie.roles_for("gcp", "my-project", CATALOGUE)
    assert [r["name"] for r in roles] == ["Owner"] and not assumed


def test_standing_paths_skip_granted_rows_low_privilege_and_repeats():
    paths = ie.standing_paths(INS, {"alice"})
    assert [p["id"] for p in paths] == ["p1", "p4"]
    assert paths[0]["destination"] == "AdminRole", "a row's path is named for its row"
    assert [p["id"] for p in ie.standing_paths(INS, set())] == ["p1", "p4", "p3"]
    unread = {**INS, "outside": {"state": "error", "items": [_path(9)]}}
    assert [p["id"] for p in ie.standing_paths(unread, set())] == ["p1", "p3"]


def test_the_part_counts_paths_and_lists_roles_auto_approving_first():
    j = ie.jit("aws", ACCOUNT, INS, CATALOGUE, ["user:alice"])
    assert j["state"] == "ok" and j["count"] == 2 and j["role_count"] == 2
    assert [r["name"] for r in j["roles"]] == ["PowerUser", "AdministratorAccess"]
    assert j["auto_approved"] == 1 and not j["assumed"]
    assert set(j["roles"][0]) == {"name", "resource", "integration", "workflow", "auto_approves"}


def test_a_failed_read_is_a_state_not_zero():
    j = ie.jit("aws", ACCOUNT, {"state": "error"}, CATALOGUE)
    assert j["state"] == "unchecked" and j["count"] == 0
    j = ie.jit("aws", ACCOUNT, INS, {"state": "not_configured", "detail": "Set Entitle up."})
    assert j["state"] == "not_configured" and j["detail"] == "Set Entitle up."
    j = ie.jit("aws", ACCOUNT, INS, {"state": "error"})
    assert j["state"] == "error" and j["detail"]


def test_the_route_joins_only_with_entitle_on_and_shares_its_cache():
    from web_dashboard.api import entitle_privileged as eapi
    from web_dashboard.api import insights_privileged as api
    from web_dashboard.services import cache_service, feature_flags
    keys = []

    async def cached(key, ttl, fetch):
        keys.append((key, ttl))
        if key == "entitle_privileged":
            return CATALOGUE, "t2"
        return INS, "t"
    saved_cache, saved_flag = cache_service.get_or_refresh, feature_flags.enabled
    try:
        cache_service.get_or_refresh = cached
        feature_flags.enabled = lambda flag, default=False: False
        off = asyncio.run(api.read(section="aws", scope=ACCOUNT, name=["AdminRole"],
                                   granted=[], _=None))
        assert "jit" not in off and [k for k, _ in keys] == [keys[0][0]]
        feature_flags.enabled = lambda flag, default=False: flag == "entitle_privileged_enabled"
        on = asyncio.run(api.read(section="aws", scope=ACCOUNT, name=["AdminRole"],
                                  granted=["alice"], _=None))
        assert ("entitle_privileged", eapi._TTL) in keys, "the Entitle section's own entry"
        assert on["jit"]["count"] == 2 and on["jit"]["role_count"] == 2
    finally:
        cache_service.get_or_refresh, feature_flags.enabled = saved_cache, saved_flag


def _src(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_card_is_in_all_three_sections_and_needs_both_flags():
    tpl = _src("web_dashboard", "templates", "privileged_access", "_insights.html")
    assert "Standing paths into admin that Entitle could make just-in-time" in tpl
    assert "{% if insights_privileged_enabled and entitle_privileged_enabled %}" in tpl
    for part, call, granted in (
            ("_aws.html", "{{ jit() }}", "this.data.users.filter(u => u.entitle)"),
            ("_gcp.html", "{{ jit() }}", "!m.standing"),
            ("index.html", '{{ jit("d.ins") }}', "part.items.filter(a => a.entitle)")):
        src = _src("web_dashboard", "templates", "privileged_access", part)
        assert call in src and granted in src, part
    assert ie.SHOWN_PATHS <= 50 and ip.OUTSIDE_MIN_PRIVILEGE == 8


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
            traceback.print_exc()
    sys.exit(1 if failures else 0)
