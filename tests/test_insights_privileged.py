"""Insights' paths to privilege on the Privileged access page.

Fakes only: a ``get`` that answers the documented Insights paths and fails on any other,
and a fake explanation stream. The load-bearing tests: a row matches a node by name within
its section's provider, and several nodes of that name are narrowed by scope or reported
as ambiguous, never guessed; paths are asked for in batches by destination; an unchecked
Insights is a state, never "no paths"; an explanation is cached by the path's version, so
a repeat spends no budget and a changed path is explained again; an error event is not
cached.

Run: python tests/test_insights_privileged.py   (or under pytest)
"""
import asyncio
import json
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="insights-pa-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-insights-privileged")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("insights_pa")

from web_dashboard.services import insights_privileged as ip  # noqa: E402
from web_dashboard.services.insights_service import InsightsError  # noqa: E402


def _id(n):
    return f"{n:032x}"


ACCOUNT = "111122223333"
NODES = [
    {"id": _id(1), "display_name": "AdminRole", "provider": "aws_iam", "type": "role",
     "workspace_scope": "ws-a", "properties": {"arn": f"arn:aws:iam::{ACCOUNT}:role/AdminRole"},
     "true_privilege": 10, "risk_score": 80},
    # The same name in another account: narrowed away by scope.
    {"id": _id(2), "display_name": "AdminRole", "provider": "aws_iam", "type": "role",
     "workspace_scope": "ws-b", "properties": {"arn": "arn:aws:iam::999999999999:role/AdminRole"}},
    {"id": _id(3), "display_name": "alice", "provider": "aws_iam", "type": "user"},
    # Two of these, neither tied to the account: ambiguous.
    {"id": _id(4), "display_name": "Deployer", "provider": "aws_iam", "type": "role"},
    {"id": _id(5), "display_name": "Deployer", "provider": "aws_iam", "type": "role"},
    {"id": _id(6), "display_name": "dev-user", "provider": "aws_iam", "type": "user"},
    # Two of these, both tied to the account: still ambiguous, never the first one.
    {"id": _id(7), "display_name": "Twin", "provider": "aws_iam", "workspace_scope": ACCOUNT},
    {"id": _id(8), "display_name": "Twin", "provider": "aws_iam", "workspace_scope": ACCOUNT},
    # Not rows: reached only by the paths into the scope.
    {"id": _id(9), "display_name": "SecretsAdmin", "provider": "aws_iam", "type": "role",
     "workspace_scope": ACCOUNT},
    {"id": _id(10), "display_name": "OtherAcctAdmin", "provider": "aws_iam", "type": "role",
     "workspace_scope": "999999999999"},
]
EDGE = {"id": _id(90), "source_id": _id(6), "destination_id": _id(1), "provider": "aws_iam",
        "type": "can_update_trust", "display_name": "Can edit trust policy",
        "role_name": "DevPolicy", "top_primitives": ["iam:UpdateAssumeRolePolicy",
                                                     "iam:GetRole"],
        "crosses_security_boundary": True}
XEDGE = {"id": _id(91), "source_id": _id(70), "destination_id": _id(1), "provider": "cross_domain",
         "type": "sso", "display_name": "Signs in through IAM Identity Center"}
PATHS = [
    {"id": _id(50), "source_id": _id(6), "destination_id": _id(1), "privilege": 9.5,
     "privilege_category": "critical", "privilege_escalation": True, "lateral_movement": False,
     "cross_provider": False, "truncated": False, "type": "admin", "provider": "aws_iam",
     "current_version_timestamp": "2026-12-20T00:00:00Z",
     "subgraph": {"nodes": [], "edges": [EDGE]}},
    {"id": _id(51), "source_id": _id(70), "destination_id": _id(1), "privilege": 7,
     "privilege_escalation": False, "lateral_movement": True, "cross_provider": True,
     "truncated": True, "type": "admin", "provider": "cross_domain",
     "current_version_timestamp": "2026-12-21T00:00:00Z",
     "subgraph": {"nodes": [], "edges": [XEDGE]}},
]
def _out(n, dest, provider="aws_iam", priv=9, esc=False, lat=False, cross=False, src=6):
    return {"id": _id(n), "source_id": _id(src), "destination_id": _id(dest), "privilege": priv,
            "privilege_escalation": esc, "lateral_movement": lat, "cross_provider": cross,
            "truncated": False, "type": "admin", "provider": provider,
            "current_version_timestamp": "2026-12-22T00:00:00Z", "subgraph": {"nodes": [], "edges": []}}


OUTSIDE = {
    "aws_iam": [
        _out(80, 9, esc=True),                 # kept: into the scope, not a row
        _out(81, 1, esc=True),                 # a row (AdminRole): already shown
        _out(82, 9, priv=9.5),                 # no escalation, lateral or cross-provider
        _out(83, 10, esc=True),                # another account's node: unconfirmed
        _out(84, 70, esc=True),                # an Entra node: not this section's scope
    ],
    # From a node no row's path names: its name needs its own lookup.
    "cross_domain": [_out(85, 9, provider="cross_domain", lat=True, cross=True, src=71, priv=8)],
}

ENTRA_NODE = {"id": _id(70), "display_name": "Ops Group", "provider": "entra_id", "type": "group"}
ENTRA_NODE_2 = {"id": _id(71), "display_name": "Contractors", "provider": "entra_id",
                "type": "group"}


class _Insights:
    def __init__(self, fail=None, providers=None, node_pages=1, path_pages=1,
                 path_providers=None, outside_pages=1):
        self.calls, self.fail = [], fail
        self.providers = providers if providers is not None else [{"id": "aws_iam"},
                                                                  {"id": "entra_id"},
                                                                  {"id": "gcp_iam"}]
        self.node_pages, self.path_pages, self.outside_pages = node_pages, path_pages, outside_pages
        self.path_providers = path_providers if path_providers is not None else [
            {"id": "aws_iam"}, {"id": "cross_domain"}, {"id": "entra_id"}]

    async def __call__(self, path, params):
        params = list(params or [])
        self.calls.append((path, params))
        q = dict(params)
        if self.fail and path == self.fail:
            raise InsightsError("Insights refused (HTTP 403 feature_disabled).")
        if path == "/v1/node-providers":
            return {"items": self.providers, "next_page_token": None}
        if path == "/v1/path-providers":
            return {"items": self.path_providers, "next_page_token": None}
        if path == "/v1/paths" and "provider[eq]" in q:
            assert q["privilege[gte]"] == str(ip.OUTSIDE_MIN_PRIVILEGE)
            assert q["provider[eq]"] in ("aws_iam", "cross_domain"), "only this section's provider"
            page = int(q.get("page_token") or 1)
            return {"items": OUTSIDE.get(q["provider[eq]"], []) if page == 1 else [],
                    "next_page_token": str(page + 1) if page < self.outside_pages else None}
        if path == "/v1/nodes" and "id[in]" in q:
            ids = q["id[in]"].split(",")
            return {"items": [n for n in [ENTRA_NODE, ENTRA_NODE_2] if n["id"] in ids],
                    "next_page_token": None}
        if path == "/v1/nodes":
            assert q["provider[eq]"] == "aws_iam"
            page = int(q.get("page_token") or 1)
            token = str(page + 1) if page < self.node_pages else None
            return {"items": NODES if page == 1 else [], "next_page_token": token}
        if path == "/v1/paths":
            dest = q["destination_id[in]"].split(",")
            assert q["sort"] == "privilege" and q["sort_direction"] == "desc"
            page = int(q.get("page_token") or 1)
            return {"items": [p for p in PATHS if p["destination_id"] in dest] if page == 1 else [],
                    "next_page_token": str(page + 1) if page < self.path_pages else None}
        raise AssertionError(f"unexpected Insights call {path}")


def _read(names, fake=None, scope=ACCOUNT, section="aws"):
    fake = fake or _Insights()
    return asyncio.run(ip.read(section, scope, names, get=fake)), fake


def test_rows_match_nodes_by_name_and_scope_narrows_duplicates():
    out, _ = _read(["AdminRole", "ALICE", "Deployer", "Twin", "nobody"])
    assert out["state"] == "ok" and out["matched_by"] == "name" and out["asked"] == 5
    assert out["rows"]["adminrole"]["node_id"] == _id(1), "the account in its ARN decides"
    assert out["rows"]["alice"]["node_id"] == _id(3), "names compare ignoring case"
    assert out["ambiguous"] == ["Deployer", "Twin"] and out["unmatched"] == ["nobody"]
    assert "deployer" not in out["rows"], "an ambiguous row is not guessed"


def test_paths_to_a_row_with_their_steps_and_flags():
    out, fake = _read(["AdminRole", "alice"])
    row = out["rows"]["adminrole"]
    assert row["count"] == 2 and row["max_privilege"] == 9.5
    assert row["escalation"] and row["lateral"] and row["cross_provider"]
    assert row["true_privilege"] == 10 and row["risk_score"] == 80
    first, second = row["paths"]
    assert first["id"] == _id(50) and first["source"] == "dev-user" and first["escalation"]
    assert first["version"] == "2026-12-20T00:00:00Z"
    assert first["steps"] == [{"from": "dev-user", "to": "AdminRole",
                               "edge": "Can edit trust policy", "role": "DevPolicy",
                               "permissions": ["iam:UpdateAssumeRolePolicy", "iam:GetRole"],
                               "crosses_boundary": True}]
    # A cross-provider source is named by one id[in] lookup, not left as an id.
    assert second["source"] == "Ops Group" and second["truncated"]
    assert out["rows"]["alice"]["count"] == 0
    # One paths call for both destinations.
    paths_calls = [p for path, p in fake.calls if path == "/v1/paths"
                   and "destination_id[in]" in dict(p)]
    assert len(paths_calls) == 1
    assert dict(paths_calls[0])["destination_id[in]"] == f"{_id(1)},{_id(3)}"


def test_destinations_are_batched():
    saved = ip.BATCH
    try:
        ip.BATCH = 1
        _, fake = _read(["AdminRole", "alice", "dev-user"])
        assert len([1 for path, p in fake.calls if path == "/v1/paths"
                    and "destination_id[in]" in dict(p)]) == 3
    finally:
        ip.BATCH = saved


def test_refused_unconfigured_and_no_provider_are_states_never_no_paths():
    out, _ = _read(["AdminRole"], _Insights(fail="/v1/nodes"))
    assert out["state"] == "error" and "403" in out["detail"] and out["rows"] == {}
    out, _ = _read(["AdminRole"], _Insights(providers=[{"id": "active_directory"}]))
    assert out["state"] == "no_provider" and "AWS" in out["detail"]
    from web_dashboard.services import insights_service
    saved = insights_service.configured
    try:
        insights_service.configured = lambda: False
        out = asyncio.run(ip.read("aws", ACCOUNT, ["AdminRole"]))
        assert out["state"] == "not_configured" and out["asked"] == 1
    finally:
        insights_service.configured = saved


def test_a_capped_node_list_is_said():
    saved = ip.MAX_NODE_PAGES
    try:
        ip.MAX_NODE_PAGES = 2
        out, _ = _read(["AdminRole"], _Insights(node_pages=5))
        assert out["capped"]
        out, _ = _read(["AdminRole"], _Insights(path_pages=ip.MAX_PATH_PAGES + 1))
        assert out["capped"], "a capped paths list is said too"
        out, _ = _read(["AdminRole"])
        assert not out["capped"]
    finally:
        ip.MAX_NODE_PAGES = saved


def test_gcp_members_match_without_their_prefix_and_providers_by_hint():
    assert ip.row_key("serviceAccount:Admin@p.iam.gserviceaccount.com") == \
        "admin@p.iam.gserviceaccount.com"
    assert ip.row_key("user:Carol@example.test") == "carol@example.test"
    prov = [{"id": "okta"}, {"id": "gcp_iam"}, {"id": "aws_iam"}, {"id": "entra_id"}]
    assert ip.provider_for("gcp", prov) == "gcp_iam"
    assert ip.provider_for("entra", prov) == "entra_id"
    assert ip.provider_for("aws", [{"id": "okta"}]) == ""


def test_bad_section_and_no_names():
    try:
        asyncio.run(ip.read("okta", "", ["x"], get=_Insights()))
        raise AssertionError("an unknown section must be refused")
    except ValueError:
        pass
    out, fake = _read([])
    assert out["state"] == "ok" and out["asked"] == 0 and out["rows"] == {}
    # With no rows there is still a scope to look into.
    # With no rows, AdminRole is not a row either, so its path counts too.
    assert out["outside"]["state"] == "ok" and out["outside"]["count"] == 3


# ── paths into the scope that are not a row ────────────────────────────────────

def test_paths_into_the_scope_that_are_not_rows():
    out, fake = _read(["AdminRole", "alice"])
    o = out["outside"]
    assert o["state"] == "ok" and o["min_privilege"] == ip.OUTSIDE_MIN_PRIVILEGE
    # 80 (escalation into SecretsAdmin) and 85 (cross-provider into it); not 81 (a row),
    # 82 (no flag), 83 (another account) or 84 (not this provider's node).
    assert [p["id"] for p in o["items"]] == [_id(80), _id(85)] and o["count"] == 2
    assert o["unconfirmed"] == 1, "a node in another scope is counted, not shown"
    first, second = o["items"]
    assert first["destination"] == "SecretsAdmin" and first["source"] == "dev-user"
    assert second["source"] == "Contractors" and second["cross_provider"]
    assert not o["capped"]
    capped, _ = _read(["AdminRole"], _Insights(outside_pages=ip.MAX_PATH_PAGES + 1))
    assert capped["outside"]["capped"], "a capped list of paths into the scope is said"


def test_a_site_with_one_scope_needs_no_scope_match():
    saved = list(NODES)
    try:
        NODES[:] = [n for n in NODES if n["id"] not in (_id(2), _id(10))]
        for n in NODES:
            n.pop("workspace_scope", None)
        out, _ = _read(["alice"], scope="")
        assert [p["id"] for p in out["outside"]["items"]] == [_id(80), _id(81), _id(85)]
        assert out["outside"]["unconfirmed"] == 0
    finally:
        NODES[:] = saved
        for n in NODES:
            if n["id"] in (_id(1), _id(7), _id(8), _id(9)):
                n["workspace_scope"] = ACCOUNT if n["id"] != _id(1) else "ws-a"


def test_a_refused_scope_read_leaves_the_rows_paths():
    out, _ = _read(["AdminRole"], _Insights(fail="/v1/path-providers"))
    assert out["state"] == "ok" and out["rows"]["adminrole"]["count"] == 2
    assert out["outside"]["state"] == "error" and out["outside"]["items"] == []
    out, _ = _read(["AdminRole"], _Insights(path_providers=[{"id": "okta"}]))
    assert out["outside"]["state"] == "ok" and out["outside"]["count"] == 0
    bad, _ = _read(["AdminRole"], _Insights(fail="/v1/nodes"))
    assert bad["outside"]["state"] == "error", "an unread section leaves its scope unread"


# ── explanations ───────────────────────────────────────────────────────────────

class _Stream:
    def __init__(self, events):
        self.events, self.calls = events, 0

    def __call__(self, kind, object_id):
        assert kind == "path_id"
        self.calls += 1
        events = self.events

        async def gen():
            for e in events:
                yield (json.dumps(e) + "\n").encode()
        return gen()


def test_an_explanation_is_cached_by_version_and_a_change_asks_again():
    ip._EXPLAINED.clear()
    s = _Stream([{"type": "text", "text": "dev-user can "}, {"type": "text", "text": "edit it."},
                 {"type": "end", "stop_reason": "end_turn"}])
    one = asyncio.run(ip.explain(_id(50), "v1", stream=s))
    assert one == {"text": "dev-user can edit it.", "cut": False, "cached": False}
    two = asyncio.run(ip.explain(_id(50), "v1", stream=s))
    assert two["cached"] and s.calls == 1, "a repeat spends no budget"
    asyncio.run(ip.explain(_id(50), "v2", stream=s))
    assert s.calls == 2, "a changed path is explained again"


def test_an_error_event_raises_and_is_not_cached_and_a_cut_is_said():
    ip._EXPLAINED.clear()
    bad = _Stream([{"type": "text", "text": "partial"},
                   {"type": "error", "error": {"message": "model busy"}}])
    for _ in range(2):
        try:
            asyncio.run(ip.explain(_id(51), "v", stream=bad))
            raise AssertionError("an error event must raise")
        except InsightsError as exc:
            assert "model busy" in str(exc)
    assert bad.calls == 2, "a failure is not cached"
    cut = _Stream([{"type": "text", "text": "long"}, {"type": "end", "stop_reason": "max_tokens"}])
    assert asyncio.run(ip.explain(_id(52), "v", stream=cut))["cut"]
    try:
        asyncio.run(ip.explain("not-an-id", "v", stream=cut))
        raise AssertionError("a bad id must be refused before any call")
    except InsightsError:
        pass


def test_the_explanation_cache_is_bounded():
    ip._EXPLAINED.clear()
    saved = ip.EXPLAIN_CACHE
    try:
        ip.EXPLAIN_CACHE = 2
        s = _Stream([{"type": "text", "text": "x"}, {"type": "end"}])
        for n in range(3):
            asyncio.run(ip.explain(_id(60 + n), "v", stream=s))
        assert len(ip._EXPLAINED) == 2 and (_id(60), "v") not in ip._EXPLAINED
    finally:
        ip.EXPLAIN_CACHE = saved


# ── routes and wiring ──────────────────────────────────────────────────────────

def _src(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_read_route_caches_by_names_and_refuses_bad_input():
    from fastapi import HTTPException
    from web_dashboard.api import insights_privileged as api
    from web_dashboard.services import cache_service
    keys = []

    async def ok(key, ttl, fetch):
        keys.append(key)
        assert ttl == api._TTL
        return {"state": "ok"}, "t"
    saved = cache_service.get_or_refresh
    try:
        cache_service.get_or_refresh = ok
        a = asyncio.run(api.read(section="aws", scope="1", name=["b", "a"], _=None))
        asyncio.run(api.read(section="aws", scope="1", name=["a", "b", " a "], _=None))
        asyncio.run(api.read(section="aws", scope="2", name=["a", "b"], _=None))
        assert a == {"state": "ok", "cached_at": "t"}
        assert keys[0] == keys[1] != keys[2], "the same rows share a cache entry"
        for kw in ({"section": "okta", "scope": "", "name": []},
                   {"section": "aws", "scope": "", "name": ["x"] * (ip.MAX_NAMES + 1)}):
            try:
                asyncio.run(api.read(**kw, _=None))
                raise AssertionError("must be refused")
            except HTTPException as exc:
                assert exc.status_code == 400
    finally:
        cache_service.get_or_refresh = saved


def test_the_explain_route_maps_failures():
    from fastapi import HTTPException
    from web_dashboard.api import insights_privileged as api
    saved = ip.explain
    try:
        async def boom(path_id, version=""):
            raise InsightsError("model busy")
        ip.explain = boom
        try:
            asyncio.run(api.explain(api.ExplainRequest(path_id=_id(1)), _=None))
            raise AssertionError("must fail")
        except HTTPException as exc:
            assert exc.status_code == 502 and "busy" in exc.detail
    finally:
        ip.explain = saved


def test_routes_are_admin_only_behind_the_flag_and_only_one_post():
    src = _src("web_dashboard", "api", "insights_privileged.py")
    assert src.count("@router.") == 2 and src.count("@router.post(") == 1
    assert src.count("Depends(require_admin)") == 2
    main = _src("web_dashboard", "main.py")
    assert '_feature_gate("insights_privileged_enabled")' in main
    svc = _src("web_dashboard", "services", "insights_privileged.py")
    assert "update_status" not in svc and ".post(" not in svc


def test_the_flag_ships_off_and_the_page_asks_only_when_on():
    from web_dashboard.config import Settings
    from web_dashboard.services import feature_flags
    assert Settings.model_fields["insights_privileged_enabled"].default is False
    assert "insights_privileged_enabled" not in feature_flags._DERIVED["privileged_access_enabled"]
    tpl = _src("web_dashboard", "templates", "privileged_access", "_insights.html")
    assert tpl.count("{% if insights_privileged_enabled %}") == 4
    assert "AI explanation from Insights" in tpl and "Matched by name" in tpl
    for part, call in (("_aws.html", "InsightsPA.load('aws'"), ("_gcp.html", "InsightsPA.load('gcp'"),
                       ("index.html", "InsightsPA.load('entra'")):
        src = _src("web_dashboard", "templates", "privileged_access", part)
        assert call in src and "{% if insights_privileged_enabled %}" in src, part
    # The card for paths into the scope is in all three sections.
    assert "Escalation paths into admin (from Insights)" in tpl
    for part, call in (("_aws.html", "{{ outside() }}"), ("_gcp.html", "{{ outside() }}"),
                       ("index.html", '{{ outside("d.ins") }}')):
        assert call in _src("web_dashboard", "templates", "privileged_access", part), part
    # Explanations are asked for one path at a time, from the drawer only.
    page = _src("web_dashboard", "templates", "privileged_access", "index.html")
    assert "insights-privileged/explain" not in page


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
