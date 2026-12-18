"""EPM for Windows is a demo-profile preview feature, and every reader of that fact must agree.

Pins: the flag is off by default and demo-only; the router mounts behind it and is admin-only;
the install-wide settings reach EPM-W only through ``epmw_demo`` (never ``epmw_service``, and
never a POV module); a missing setting is refused by name; the secret is hygiene-listed; the
router exposes no write verb.

Runs under pytest, or standalone:
    python tests/test_epmw_preview.py
"""
import asyncio
import glob
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-epmw-preview")


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_flag_is_off_by_default_and_declared():
    assert re.search(r"^\s+epmw_enabled: bool = False", _read("web_dashboard", "config.py"), re.M)
    assert '"epmw_enabled": (' in _read("web_dashboard", "api", "setup.py")


def test_flag_is_demo_only():
    ff = _read("web_dashboard", "services", "feature_flags.py")
    assert '"epmw_enabled"' in ff.split("_DEMO_ONLY = (", 1)[1].split("\n)", 1)[0]


def test_router_is_mounted_behind_the_flag():
    main = _read("web_dashboard", "main.py")
    assert re.search(r'epmw_api\.router,\s*dependencies=\[_feature_gate\("epmw_enabled"\)\]', main)
    assert re.search(r'@app\.get\("/epmw".*?\n\s+dependencies=\[_feature_gate\("epmw_enabled"\)\]',
                     main, re.S)


def test_secret_is_hygiene_listed():
    from web_dashboard.services import secret_hygiene
    assert "epmw_client_secret" in secret_hygiene.SECRET_KEYS


def test_router_is_admin_only_and_read_only():
    src = _read("web_dashboard", "api", "epmw.py")
    routes = re.findall(r"@router\.(get|post|put|patch|delete)\(", src)
    assert routes.count("get") == 3 and routes == ["get", "post", "get", "get"]
    assert src.count("Depends(require_admin)") == 4
    for verb in ("add_application", "assign_revision", "enrollment_arguments"):
        assert verb not in src


def test_only_epmw_demo_reads_install_settings():
    assert "config_service" not in _read("web_dashboard", "services", "epmw_service.py")
    for path in glob.glob(os.path.join(_ROOT, "web_dashboard", "**", "*.py"), recursive=True):
        name = os.path.basename(path)
        if name in ("epmw_demo.py", "epmw.py") or "pov" not in name:
            continue
        assert "epmw_demo" not in open(path, encoding="utf-8").read(), name


def test_target_refuses_by_name(monkeypatch=None):
    from web_dashboard.services import epmw_demo, epmw_service
    orig = epmw_demo._cfg
    try:
        epmw_demo._cfg = lambda k: {"epmw_base_url": "", "epmw_client_id": "i",
                                    "epmw_client_secret": "s"}[k]
        try:
            epmw_demo.target()
            raise AssertionError("expected a refusal")
        except epmw_service.EpmwError as exc:
            assert "url" in str(exc).lower()
        d = epmw_demo.describe()
        assert d["configured"] is False and d["problem"] and "s" != d["base"]
    finally:
        epmw_demo._cfg = orig


def test_routes_with_a_mocked_service():
    from fastapi import HTTPException
    from web_dashboard.api import epmw as api
    from web_dashboard.services import epmw_demo, epmw_service

    saved = (epmw_demo.target, epmw_service.about, epmw_service.list_computers,
             epmw_service.list_policies, epmw_service.search_events)
    tgt = type("T", (), {"base": "https://x"})()

    async def about(t):
        return {"version": "26.1"}

    async def comps(t):
        return [{"id": "c"}]

    async def pols(t):
        return [{"id": "p"}]

    async def ev(t, hours):
        return {"events": [], "hours_seen": hours}

    try:
        epmw_demo.target = lambda: tgt
        epmw_service.about, epmw_service.list_computers = about, comps
        epmw_service.list_policies, epmw_service.search_events = pols, ev
        assert asyncio.run(api.test_connection(None))["version"] == "26.1"
        ov = asyncio.run(api.overview(None))
        assert ov["computers"] == [{"id": "c"}] and ov["policies"] == [{"id": "p"}]
        assert asyncio.run(api.events(hours=9999, current_user=None))["hours"] == \
            epmw_service.MAX_EVENT_HOURS
        assert asyncio.run(api.events(hours=0, current_user=None))["hours"] == 1

        def boom():
            raise epmw_service.EpmwError("not configured")
        epmw_demo.target = boom
        try:
            asyncio.run(api.overview(None))
            raise AssertionError("expected 409")
        except HTTPException as exc:
            assert exc.status_code == 409

        epmw_demo.target = lambda: tgt

        async def bad(t):
            raise epmw_service.EpmwError("down")
        epmw_service.about = bad
        try:
            asyncio.run(api.test_connection(None))
            raise AssertionError("expected 502")
        except HTTPException as exc:
            assert exc.status_code == 502
    finally:
        (epmw_demo.target, epmw_service.about, epmw_service.list_computers,
         epmw_service.list_policies, epmw_service.search_events) = saved


def test_persona_card_and_docs_exist():
    p = _read("web_dashboard", "services", "personas.py")
    assert "itops-epmw-endpoint-estate" in p and 'requires_flags=("epmw_enabled",)' in p
    assert os.path.isfile(os.path.join(_ROOT, "docs", "preview", "epmw.md"))
    assert "epmw_enabled" in _read("docs", "preview", "epmw.md")


if __name__ == "__main__":
    fails = 0
    for n, f in sorted(globals().items()):
        if n.startswith("test_") and callable(f):
            try:
                f()
                print("ok  ", n)
            except Exception as e:  # noqa: BLE001
                fails += 1
                print("FAIL", n, "-", repr(e)[:300])
    sys.exit(1 if fails else 0)
