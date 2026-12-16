"""The POV evidence report: who had access, who approved it, what was done.

Pinned properties:
  * the audit slice matches the POV's id EXACTLY in ``details`` (a substring hit on another
    POV's entry is not this POV's evidence)
  * an Entitle-minted login reports the request id and an EMPTY approver: the dashboard does
    not hold who approved it, and the report must not invent one
  * revoked access is still listed, with when and why
  * the report says what it does not hold
  * the CSV neutralises spreadsheet formulas
  * the route is read-only and reuses the summary's gates (no new scope)

Runs under pytest, or standalone:
    python tests/test_pov_evidence.py
"""
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="pov-evidence-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-evidence")

try:
    from web_dashboard.database import (PovAccessor, PovEnvironment, PovVendorUser,
                                        SessionLocal, init_db)
    from web_dashboard.services import job_service, pov_evidence
except Exception as exc:  # pragma: no cover
    try:
        import pytest
        pytest.skip(f"app dependencies unavailable: {exc}", allow_module_level=True)
    except ModuleNotFoundError:
        print(f"SKIP: {exc}")
        sys.exit(0)

_state = {}


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _fixture():
    if _state:
        return _state
    init_db()
    db = SessionLocal()
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    for i, n in ((a, "acme"), (b, "other")):
        db.add(PovEnvironment(id=i, platform="skytap", name=n, status="destroyed",
                              created_by="se@example", ps_tenant_id="t"))
    db.add(PovAccessor(environment_id=a, username="povguest_manual", source="manual",
                       created_by="se@example", expires_at=_now() + timedelta(days=3),
                       last_login_at=_now()))
    db.add(PovAccessor(environment_id=a, username="povguest_ent", source="entitle",
                       entitle_request_id="req-42", created_by="entitle",
                       revoked_at=_now(), revoke_reason="expired"))
    db.add(PovVendorUser(environment_id=a, username="povvnd_x", created_by="se@example",
                         pra_vendor_user_id="v1"))
    db.commit()
    job_service.log_audit(db, "se@example", "pov_accessor_minted", target_vm="acme",
                          details={"environment_id": a, "username": "=cmd()"})
    # Mentions A's id inside another field, belonging to B: must NOT be claimed by A.
    job_service.log_audit(db, "se@example", "pov_accessor_minted", target_vm="other",
                          details={"environment_id": b, "note": a})
    db.close()
    _state.update(a=a, b=b)
    return _state


def _report():
    st = _fixture()
    db = SessionLocal()
    try:
        env = db.query(PovEnvironment).filter(PovEnvironment.id == st["a"]).first()
        return pov_evidence.build(db, env)
    finally:
        db.close()


def test_audit_slice_is_exact_to_this_pov():
    r = _report()
    audit = r["activity"]["audit"]
    assert len(audit) == 1 and audit[0]["target"] == "acme", audit
    assert r["integrity"]["chain_ok"] is True


def test_access_lists_every_login_including_revoked():
    r = _report()
    by = {a["username"]: a for a in r["access"]}
    assert set(by) == {"povguest_manual", "povguest_ent", "povvnd_x"}
    assert by["povguest_ent"]["revoked_at"] and by["povguest_ent"]["revoke_reason"] == "expired"
    assert by["povguest_manual"]["ever_signed_in"] is True
    assert by["povvnd_x"]["ever_signed_in"] is None


def test_entitle_approver_is_not_invented():
    by = {a["username"]: a for a in _report()["access"]}
    ent = by["povguest_ent"]
    assert ent["approved_by"] == "" and ent["reference"] == "req-42"
    assert by["povguest_manual"]["approved_by"] == "se@example"


def test_report_states_what_it_does_not_hold():
    r = _report()
    assert any("Entitle" in t for t in r["not_held"])
    md = pov_evidence.to_markdown(r)
    assert "Not in this report" in md and "Entitle request req-42" in md


def test_csv_neutralises_formulas():
    assert "access" in pov_evidence.to_csv(_report())
    assert pov_evidence._cell("=1+1") == "'=1+1"
    assert pov_evidence._cell("plain") == "plain"


def test_route_is_read_only_and_adds_no_scope():
    with open(os.path.join(_ROOT, "web_dashboard", "api", "pov_closeout.py"),
              encoding="utf-8") as fh:
        src = fh.read()
    start = src.index('@router.get("/managed/{env_id}/evidence")')
    block = src[start:src.index("@router.post", start)]
    assert "require_permission" not in block and "dependencies=" not in block
    assert "db.add" not in block and "db.delete" not in block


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
