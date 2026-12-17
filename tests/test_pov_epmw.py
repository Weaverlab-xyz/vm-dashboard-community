"""EPM for Windows, slice 2: a POV holds an ``epmw`` tenant and reads it, read-only.

Pins: the column, its migration (inline FK, so an upgraded database equals a fresh one),
the sixth product and its card, the validators and the tenant re-point carrying the new id,
the list readers (defensive about shape, whitelisted fields, bounded), and the route being
GET-only with no install-wide fall-back.

Runs under pytest, or standalone:
    python tests/test_pov_epmw.py
"""
import asyncio
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-epmw")

from tests.test_epmw import _Mock, _read, _svc, _tenant  # noqa: E402


def test_the_column_and_its_migration_carry_an_inline_foreign_key():
    from web_dashboard import schema_migrations as m
    from web_dashboard.database.models.pov import PovEnvironment
    assert hasattr(PovEnvironment, "epmw_tenant_id")
    mig = [x for x in m.MIGRATIONS if x.name == "0020_pov_epmw_tenant"]
    assert len(mig) == 1
    src = _read("web_dashboard", "schema_migrations.py")
    assert 'REFERENCES beyondtrust_tenants(id) ON DELETE SET NULL' in \
        src.split("0020_pov_epmw_tenant")[1].split("create_index")[0]


def test_it_is_the_sixth_product_with_a_card_and_an_artifact():
    from web_dashboard.services import bt_tenant_service as s, pov_cards as C, pov_use_cases
    assert C.POV_PRODUCTS[-1] == "epmw" and s.TENANT_COLUMNS["epmw"] == "epmw_tenant_id"
    assert C._PRODUCT_ARTIFACT["epmw"] == "epmw_ready"
    ids = [c.id for c in C.cards("epmw")]
    assert ids == ["pov-epmw-instance", "pov-epmw-events", "pov-epmw-install",
                   "pov-epmw-elevate"]
    env = type("E", (), {"pra_tenant_id": None, "ps_tenant_id": None, "entitle_tenant_id": None,
                         "insights_tenant_id": None, "epml_tenant_id": None,
                         "epmw_tenant_id": "t1"})()
    flags = pov_use_cases.products_for(None, env, wireup={})
    assert flags["epmw"] is True and flags["epmw_ready"] is True


def test_the_selection_validator_and_the_repoint_route_know_the_new_id():
    from web_dashboard.services import bt_tenant_service as s
    assert s.validate_selection(None)["epmw_tenant_id"] is None
    assert "epmw_tenant_id" in _read("web_dashboard", "api", "pov_wiring.py")
    pov = _read("web_dashboard", "api", "pov.py")
    assert pov.count("epmw_tenant_id") >= 4          # request, serialiser, validate, blueprint
    assert "pov_epmw" in pov                          # the router module is registered


def test_a_live_pov_pins_the_tenant_it_uses():
    src = _read("web_dashboard", "services", "bt_tenant_service.py")
    assert "PovEnvironment.epmw_tenant_id == tenant_id" in src


def test_the_lists_are_whitelisted_defensive_and_bounded():
    svc = _svc()
    import httpx

    def handler(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if req.url.path.endswith("/v3/Computers"):
            assert req.url.params["pageSize"] == str(svc.LIST_LIMIT)
            return httpx.Response(200, json={"data": [
                {"Name": "WIN01", "adapterVersion": "26.1", "secretToken": "NOPE",
                 "nested": {"x": 1}}] + [{"name": f"c{i}"} for i in range(80)]})
        if req.url.path.endswith("/v3/Policies"):
            return httpx.Response(200, json=[{"name": "Base", "revision": 3}, "junk"])
        return httpx.Response(404)

    target = svc.target_from_tenant(_tenant())
    with _Mock(svc, handler):
        computers = asyncio.run(svc.list_computers(target))
        policies = asyncio.run(svc.list_policies(target))
    assert len(computers) == svc.LIST_LIMIT
    assert computers[0] == {"name": "WIN01", "adapterVersion": "26.1"}     # whitelist only
    assert policies == [{"name": "Base", "revision": 3}]
    assert svc._rows({"unexpected": 1}) == [] and svc._rows(None) == []


def test_the_routes_are_reads_plus_two_gated_writes_with_no_fallback():
    src = _read("web_dashboard", "api", "pov_epmw.py")
    assert src.count("@router.get(") == 3 and src.count("@router.post(") == 2
    for verb in ("@router.put", "@router.patch", "@router.delete"):
        assert verb not in src
    # Every write is the own-POV write gate.
    for chunk in src.split("@router.post(")[1:]:
        assert "dependencies=_POV_WRITE_OWN" in chunk.split("def ")[0]
    assert "config_service" not in src and "settings." not in src
    assert 'resolve(db, "epmw", env.epmw_tenant_id)' in src


def test_the_tab_and_pickers_are_wired():
    js = _read("web_dashboard", "static", "js", "pov_detail.js")
    html = _read("web_dashboard", "templates", "pov", "detail.html")
    idx = _read("web_dashboard", "static", "js", "pov_index.js")
    assert "{ id: 'epmw'," in js and "tenant: 'epmw_tenant_id'" in js
    assert "povEpmwPanel(env.id)" in html and "function povEpmwPanel" in html
    assert "/epmw/overview" in html                   # via API.get, never a bare fetch
    assert "fetch('/api" not in html.split("function povEpmwPanel")[1]
    assert idx.count("epmw_field") >= 3 and "epmw_tenant_id: pick('epmw')" in idx


class _Patch:
    def __init__(self, *pairs):
        self.pairs = pairs

    def __enter__(self):
        self.orig = [(o, n, getattr(o, n)) for (o, n, _v) in self.pairs]
        for o, n, v in self.pairs:
            setattr(o, n, v)

    def __exit__(self, *a):
        for o, n, v in self.orig:
            setattr(o, n, v)


def test_target_resolution_answers_404_and_409_in_words():
    from types import SimpleNamespace
    from fastapi import HTTPException
    from web_dashboard.api import pov_epmw
    from web_dashboard.services import bt_tenant_service, pov_env_service
    for env, code, word in ((None, 404, "No such POV"),
                            (SimpleNamespace(epmw_tenant_id=""), 409, "no EPM for Windows tenant")):
        with _Patch((pov_env_service, "get", lambda db, i, e=env: e)):
            try:
                pov_epmw._target(None, "x")
            except HTTPException as exc:
                assert exc.status_code == code and word in exc.detail
            else:
                raise AssertionError("expected a refusal")
    env = SimpleNamespace(epmw_tenant_id="t1")

    def boom(db, kind, tid):
        raise bt_tenant_service.BTTenantError("tenant gone")
    with _Patch((pov_env_service, "get", lambda db, i: env), (bt_tenant_service, "resolve", boom)):
        try:
            pov_epmw._target(None, "x")
        except HTTPException as exc:
            assert exc.status_code == 409 and "tenant gone" in exc.detail
        else:
            raise AssertionError("expected a refusal")
    with _Patch((pov_env_service, "get", lambda db, i: env),
                (bt_tenant_service, "resolve", lambda db, kind, tid: _tenant())):
        assert pov_epmw._target(None, "x").base == "https://acme-services.pm.beyondtrustcloud.com"


def test_the_overview_route_returns_the_three_reads_and_maps_a_failure_to_502():
    from fastapi import HTTPException
    from web_dashboard.api import pov_epmw
    from web_dashboard.services import epmw_service as svc

    async def about(t):
        return {"version": "26.1"}

    async def computers(t):
        return [{"name": "W1"}]

    async def policies(t):
        return []
    with _Patch((pov_epmw, "_target", lambda db, i: object()), (svc, "about", about),
                (svc, "list_computers", computers), (svc, "list_policies", policies)):
        out = asyncio.run(pov_epmw.epmw_overview("e1", db=None, current_user=None))
    assert out == {"version": "26.1", "computers": [{"name": "W1"}], "policies": [],
                   "limit": svc.LIST_LIMIT}

    async def bad(t):
        raise svc.EpmwError("nope")
    with _Patch((pov_epmw, "_target", lambda db, i: object()), (svc, "about", bad)):
        try:
            asyncio.run(pov_epmw.epmw_overview("e1", db=None, current_user=None))
        except HTTPException as exc:
            assert exc.status_code == 502 and "nope" in exc.detail
        else:
            raise AssertionError("expected a 502")


def test_a_non_json_list_body_reads_as_empty():
    svc = _svc()
    import httpx

    def handler(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        return httpx.Response(200, text="<html>not json</html>")
    with _Mock(svc, handler):
        assert asyncio.run(svc.list_policies(svc.target_from_tenant(_tenant()))) == []


def test_event_rows_are_a_scalar_projection_that_tolerates_missing_paths():
    svc = _svc()
    ev = {"@timestamp": "2026-12-16T10:00:00Z", "host": {"name": "WIN01"},
          "EPMWinMac": {"Event": {"Type": "Elevation", "Action": "Allow"},
                        "Configuration": {"Name": "Lab workstyle",
                                          "Application": {"Description": "putty"}},
                        "AuthorizingUser": {"Name": "CORP\\sam"}},
          "message": "NOT SHOWN", "process": {"name": "ignored.exe"}}
    row = svc.event_row(ev)
    assert row == {"time": "2026-12-16T10:00:00Z", "computer": "WIN01", "event": "Elevation",
                   "action": "Allow", "application": "putty", "user": "CORP\\sam",
                   "workstyle": "Lab workstyle"}
    # A different shape falls back, and an absent path is a blank cell, never an error.
    sparse = svc.event_row({"agent": {"name": "A1"}, "process": {"name": "calc.exe"},
                            "user": {"name": ["not", "a", "scalar"]}})
    assert sparse["computer"] == "A1" and sparse["application"] == "calc.exe"
    assert sparse["user"] == "" and sparse["time"] == ""


def test_the_event_window_is_clamped_and_utc():
    from datetime import datetime, timezone
    svc = _svc()
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    assert svc.event_window(24, now) == ("2026-12-15T12:00:00.000Z", "2026-12-16T12:00:00.000Z")
    assert svc.event_window(9999, now)[0] == "2026-12-09T12:00:00.000Z"      # 168 hours
    assert svc.event_window(0, now)[0] == "2026-12-16T11:00:00.000Z"         # floor of 1


def test_the_search_sends_the_documented_dotted_params_and_reads_defensively():
    svc = _svc()
    import httpx
    seen = {}

    def handler(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        seen["path"], seen["params"] = req.url.path, dict(req.url.params)
        if seen.get("bad"):
            return httpx.Response(200, text="<html>")
        return httpx.Response(200, json={"totalRecordsReturned": 7, "events": [
            {"host": {"name": "W"}}, "junk"]})
    target = svc.target_from_tenant(_tenant())
    with _Mock(svc, handler):
        out = asyncio.run(svc.search_events(target, hours=1))
        assert out == {"events": [svc.event_row({"host": {"name": "W"}})], "total": 7}
        seen["bad"] = True
        assert asyncio.run(svc.search_events(target)) == {"events": [], "total": 0}
    assert seen["path"].endswith("/management-api/v3/Events/search")
    for key in ("TimePeriod.StartDate", "TimePeriod.EndDate", "OperatingSystem",
                "Pagination.PageSize", "Pagination.PageNumber"):
        assert key in seen["params"], key
    assert seen["params"]["OperatingSystem"] == svc.EVENTS_OS


def test_the_events_route_clamps_the_window_and_maps_a_failure_to_502():
    from fastapi import HTTPException
    from web_dashboard.api import pov_epmw
    from web_dashboard.services import epmw_service as svc
    got = {}

    async def fake(target, hours=24):
        got["hours"] = hours
        return {"events": [], "total": 0}
    saved = (pov_epmw._target, svc.search_events)
    pov_epmw._target = lambda db, eid: object()
    svc.search_events = fake
    try:
        out = asyncio.run(pov_epmw.epmw_events("e1", hours=99999, db=None, current_user=None))
        assert got["hours"] == svc.MAX_EVENT_HOURS and out["hours"] == svc.MAX_EVENT_HOURS

        async def bad(target, hours=24):
            raise svc.EpmwError("no")
        svc.search_events = bad
        try:
            asyncio.run(pov_epmw.epmw_events("e1", hours=1, db=None, current_user=None))
        except HTTPException as exc:
            assert exc.status_code == 502
        else:
            raise AssertionError("expected a 502")
    finally:
        pov_epmw._target, svc.search_events = saved


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print("FAIL", name, "-", repr(exc))
    sys.exit(1 if failed else 0)
