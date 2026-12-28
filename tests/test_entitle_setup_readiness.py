"""The Entitle setup check: pure judging, the tenant read, and that it only reads.

Runs under pytest or standalone:  python tests/test_entitle_setup_readiness.py
"""
import asyncio
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

os.environ.setdefault("DATABASE_URL", "sqlite:///" + os.path.join(
    os.environ.get("TEMP", "/tmp"), "test_entitle_setup_readiness.db"))

from web_dashboard.services import entitle_setup_readiness as rd  # noqa: E402

TENANT = [
    {"id": "a1", "name": "Prod AWS", "application": "AWS Basic"},
    {"id": "z1", "name": "Corp Entra", "application": "Azure Active Directory"},
    {"id": "o1", "name": "Wrong one", "application": "Okta"},
]


def _by(rows, key, val):
    return next(r for r in rows if r[key] == val)


def test_cloud_statuses():
    out = rd.evaluate(cloud_pins={"aws": "a1", "azure": "gone", "gcp": "o1"},
                      directories=[], integrations=TENANT)
    c = out["clouds"]
    assert _by(c, "cloud", "aws")["status"] == rd.OK
    assert _by(c, "cloud", "aws")["integration_name"] == "Prod AWS"
    assert _by(c, "cloud", "azure")["status"] == rd.MISSING
    assert _by(c, "cloud", "gcp")["status"] == rd.MISMATCH
    assert _by(c, "cloud", "oci")["status"] == rd.NOT_PINNED
    assert out["attention"] == 2   # missing + mismatch; an unpinned cloud is not a problem


def test_directory_statuses_use_the_directory_hints():
    dirs = [{"id": "d1", "name": "Corp", "provider": "entra_id", "integration_id": "z1"},
            {"id": "d2", "name": "Okta", "provider": "okta", "integration_id": "z1"},
            {"id": "d3", "name": "Bare", "provider": "pingone", "integration_id": ""}]
    out = rd.evaluate(cloud_pins={}, directories=dirs, integrations=TENANT)
    d = out["directories"]
    assert _by(d, "directory_id", "d1")["status"] == rd.OK
    assert _by(d, "directory_id", "d2")["status"] == rd.MISMATCH
    assert _by(d, "directory_id", "d3")["status"] == rd.NOT_PINNED


def test_no_sync_or_health_is_claimed():
    out = rd.evaluate(cloud_pins={"aws": "a1"}, directories=[], integrations=TENANT)
    row = _by(out["clouds"], "cloud", "aws")
    assert not {"synced", "healthy", "sync_status"} & set(row)


def test_unconfigured_and_unreadable_are_reported_not_raised():
    class _Link:
        EntitleLinkError = rd.link.EntitleLinkError
        APPLICATION_HINTS = rd.link.APPLICATION_HINTS
        configured = staticmethod(lambda: False)

    real = rd.link
    try:
        rd.link = _Link
        out = asyncio.run(rd.readiness(None))
        assert out["configured"] is False and out["clouds"] == []

        async def boom(provider=""):
            raise _Link.EntitleLinkError("Entitle said no")
        _Link.configured = staticmethod(lambda: True)
        _Link.list_integrations = staticmethod(boom)
        out = asyncio.run(rd.readiness(None))
        assert out["configured"] is True and out["error"] == "Entitle said no"
    finally:
        rd.link = real


def test_the_module_never_writes():
    src = open(rd.__file__, encoding="utf-8").read()
    for banned in ("config_service.set", ".commit(", "db.add(", ".post(", ".put(", ".delete("):
        assert banned not in src, banned


if __name__ == "__main__":
    for f in [v for k, v in sorted(globals().items()) if k.startswith("test_")]:
        f()
        print("ok", f.__name__)
