"""The evidence report: who had access, who approved it, and what was done.

An auditor, or a customer's security lead at the end of a POV, asks three things, and the
dashboard already holds an answer to each — it just never put them on one page:

  access    every login this evaluation issued, into the dashboard (accessors) and into the
            lab through PRA (vendor users): who minted it, when, until when, whether and
            why it was revoked, and whether the customer ever signed in
  approval  who authorised that access, and who agreed with the outcome (sign-offs)
  activity  the hash-chained audit entries recorded against this POV, plus the checklist
            ticks, and whether the chain verified at the moment the report was built

Read-only, and no network: like :mod:`pov_summary` it must work for a destroyed POV, whose
platform environment is gone.

What it does NOT hold, and says so in the report rather than leaving the reader to assume:

  * **Entitle approvers.** An accessor minted by Entitle records the Entitle request id,
    not who approved it. The approval lives in Entitle; the id is the pointer to it.
  * **Session recordings and keystrokes.** PRA and Password Safe keep those. This report
    records that access existed, not what was typed during it.
  * **Anything before the audit hooks existed.** Entries are only as old as the events
    that write them.

The audit slice is matched on the POV's id inside each entry's ``details``. A LIKE narrows
the table, then the JSON is parsed and the id compared exactly, so an id that merely appears
as a substring of something else is not claimed as this POV's.
"""
from __future__ import annotations

import csv
import io
import json

from sqlalchemy.orm import Session

from ..database import AuditLog, PovAccessor, PovEnvironment, PovVendorUser
from . import entitle_audit_feed, job_service, pov_summary

# Past this many entries the report says it stopped, rather than silently truncating.
MAX_AUDIT_ROWS = 5000

NOT_HELD = [
    "Who approved an Entitle-issued login: the dashboard stores the Entitle request id "
    "only. The approval itself is in Entitle; the events below appear only if the "
    "dashboard was receiving Entitle's audit feed at the time.",
    "What was typed or shown during a remote session: PRA and Password Safe keep the "
    "session recordings and their own audit trails.",
]


def _iso(value) -> str:
    return value.isoformat() if value else ""


def _approval_for(row: PovAccessor) -> dict:
    if row.source == "entitle":
        return {"approved_by": "", "approval": "entitle",
                "reference": row.entitle_request_id or ""}
    return {"approved_by": row.created_by or "", "approval": "se_minted", "reference": ""}


def _accessors(db: Session, env: PovEnvironment) -> list:
    rows = (db.query(PovAccessor).filter(PovAccessor.environment_id == env.id)
              .order_by(PovAccessor.created_at).all())
    return [{
        "kind": "dashboard_login",
        "username": r.username,
        "email": r.email or "",
        "created_at": _iso(r.created_at),
        "created_by": r.created_by or "",
        "expires_at": _iso(r.expires_at),
        "revoked_at": _iso(r.revoked_at),
        "revoke_reason": r.revoke_reason or "",
        "last_login_at": _iso(r.last_login_at),
        "ever_signed_in": bool(r.last_login_at),
        **_approval_for(r),
    } for r in rows]


def _vendors(db: Session, env: PovEnvironment) -> list:
    rows = (db.query(PovVendorUser).filter(PovVendorUser.environment_id == env.id)
              .order_by(PovVendorUser.created_at).all())
    return [{
        "kind": "vendor_pra_login",
        "username": r.username,
        "email": r.email or "",
        "created_at": _iso(r.created_at),
        "created_by": r.created_by or "",
        "expires_at": _iso(r.expires_at),
        "revoked_at": _iso(r.revoked_at),
        "revoke_reason": r.revoke_reason or "",
        "last_login_at": "",
        "ever_signed_in": None,  # PRA holds sign-ins; this table never sees them
        "approved_by": r.created_by or "",
        "approval": "se_minted",
        "reference": r.pra_vendor_user_id or "",
    } for r in rows]


def _audit(db: Session, env: PovEnvironment) -> tuple:
    """This POV's audit entries, oldest first, and whether the list was cut."""
    rows = (db.query(AuditLog)
              .filter(AuditLog.details.like(f"%{env.id}%"))
              .order_by(AuditLog.seq.asc(), AuditLog.timestamp.asc())
              .limit(MAX_AUDIT_ROWS + 1).all())
    out = []
    for r in rows:
        try:
            details = json.loads(r.details) if r.details else {}
        except ValueError:
            continue
        if not isinstance(details, dict) or details.get("environment_id") != env.id:
            continue
        out.append({
            "seq": r.seq,
            "at": _iso(r.timestamp),
            "actor": r.username or "",
            "action": r.action,
            "target": r.target_vm or "",
            "ip_address": r.ip_address or "",
            "details": details,
            "entry_hash": r.entry_hash or "",
        })
    truncated = len(rows) > MAX_AUDIT_ROWS
    return out[:MAX_AUDIT_ROWS], truncated


def _entitle(db: Session, access: list) -> dict:
    """What Entitle's own audit feed recorded about this POV's Entitle-issued logins.

    Matched on the Entitle request ids the accessor rows carry. ``feed_on`` is stated so a
    reader can tell "no events" from "the feed was never turned on" -- the report never
    implies Entitle recorded nothing when the dashboard simply was not listening.
    """
    ids = {a["reference"] for a in access if a["approval"] == "entitle" and a["reference"]}
    feed = entitle_audit_feed.status(db)
    events = entitle_audit_feed.events_for_requests(db, ids) if ids else []
    return {"feed_on": feed["enabled"], "events_stored": feed["events"],
            "last_received_at": feed["last_received_at"], "request_ids": sorted(ids),
            "events": events}


def build(db: Session, env: PovEnvironment) -> dict:
    summary = pov_summary.build(db, env)
    activity, truncated = _audit(db, env)
    chain = job_service.verify_audit_chain(db)
    access = _accessors(db, env) + _vendors(db, env)
    entitle = _entitle(db, access)
    return {
        "environment": summary["environment"],
        "access": access,
        "approvals": {
            "signoffs": summary["signoffs"],
            "checklist_ticks": [
                {"id": e["id"], "title": e["title"], "state": e["state"],
                 "by": e["by"], "by_kind": e["by_kind"], "at": e["at"]}
                for e in summary["covered"] + summary["skipped"]],
        },
        "activity": {"audit": activity, "truncated": truncated},
        "entitle": entitle,
        "integrity": {"chain_ok": chain["ok"], "entries_checked": chain["count"],
                      "first_broken_seq": chain["first_broken_seq"],
                      "note": "The whole audit chain is verified, not only this POV's "
                              "entries; each entry_hash lets a recipient recheck it."},
        "not_held": NOT_HELD,
    }


# ── renderings ───────────────────────────────────────────────────────────────

_ACCESS_COLS = ["kind", "username", "email", "created_at", "created_by", "approval",
                "approved_by", "reference", "expires_at", "revoked_at", "revoke_reason",
                "last_login_at", "ever_signed_in"]


def _cell(value) -> str:
    text = "" if value is None else str(value)
    # A cell starting with one of these is a formula to a spreadsheet.
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def to_csv(report: dict) -> str:
    """One flat sheet: access rows, then audit rows, told apart by the ``section`` column."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "when", "actor", "what", "target", "detail"])
    for a in report["access"]:
        who = a["approved_by"] or ("Entitle request " + a["reference"]
                                    if a["approval"] == "entitle" else "")
        w.writerow([_cell(x) for x in (
            "access", a["created_at"], a["created_by"], a["kind"] + " minted",
            a["username"],
            f"approved by: {who or 'not held'}; expires {a['expires_at'] or 'n/a'}; "
            f"revoked {a['revoked_at'] or 'no'}")])
    for s in report["approvals"]["signoffs"]:
        w.writerow([_cell(x) for x in (
            "approval", s.get("signed_at", ""), s.get("signed_by", ""), "sign-off",
            report["environment"]["name"],
            f"{s.get('signed_by_kind', '')}; current={s.get('current')}; "
            f"revoked={s.get('revoked_at') or 'no'}")])
    for e in report["activity"]["audit"]:
        w.writerow([_cell(x) for x in (
            "activity", e["at"], e["actor"], e["action"], e["target"],
            json.dumps(e["details"], sort_keys=True))])
    for e in report["entitle"]["events"]:
        w.writerow([_cell(x) for x in (
            "entitle", e["received_at"], "Entitle", "audit event", "",
            json.dumps(e["event"], sort_keys=True))])
    return buf.getvalue()


def to_markdown(report: dict) -> str:
    env = report["environment"]
    chain = report["integrity"]
    lines = [f"# Access evidence: {env['name']}", "",
             f"- Platform: {env['platform']} · started {env['created_at'][:10] or 'unknown'}"
             f" · {'finished' if env['finished'] else 'live'}",
             f"- Audit chain at generation: "
             + ("verified" if chain["chain_ok"]
                else f"**BROKEN at seq {chain['first_broken_seq']}**")
             + f" ({chain['entries_checked']} entries checked)", "",
             "## Who had access", ""]
    if not report["access"]:
        lines.append("No logins were issued for this evaluation.")
    for a in report["access"]:
        who = a["approved_by"] or (f"Entitle request {a['reference']}"
                                   if a["approval"] == "entitle" else "unknown")
        lines.append(
            f"- **{a['username']}** ({a['kind'].replace('_', ' ')}) · created "
            f"{a['created_at'][:16]} by {a['created_by'] or 'unknown'} · approved by "
            f"{who} · expires {a['expires_at'][:16] or 'n/a'} · "
            + (f"revoked {a['revoked_at'][:16]}"
               + (f" ({a['revoke_reason']})" if a["revoke_reason"] else "")
               if a["revoked_at"] else "not revoked"))
    lines += ["", "## Agreed by", ""]
    live = [s for s in report["approvals"]["signoffs"] if not s.get("revoked")]
    if not live:
        lines.append("No sign-off recorded.")
    for s in report["approvals"]["signoffs"]:
        lines.append(f"- {s.get('signed_by', '?')} ({s.get('signed_by_kind', '')}) "
                     f"{s.get('signed_at', '')[:16]}"
                     + (" · withdrawn" if s.get("revoked") else ""))
    lines += ["", "## What was done", ""]
    if not report["activity"]["audit"]:
        lines.append("No audit entries recorded against this evaluation.")
    for e in report["activity"]["audit"]:
        lines.append(f"- {e['at'][:19]} · {e['actor'] or 'system'} · `{e['action']}`"
                     f" · {e['target']}")
    if report["activity"]["truncated"]:
        lines.append(f"- … stopped at {MAX_AUDIT_ROWS} entries; use /api/audit/export.")
    ent = report["entitle"]
    lines += ["", "## What Entitle recorded", ""]
    if not ent["request_ids"]:
        lines.append("No login in this evaluation was issued through Entitle.")
    elif not ent["feed_on"] and not ent["events_stored"]:
        lines.append("The dashboard was not receiving Entitle's audit feed, so this report "
                     "cannot say what Entitle recorded. That is not the same as nothing.")
    elif not ent["events"]:
        lines.append(f"The feed is on ({ent['events_stored']} events stored) but none "
                     "mention this evaluation's Entitle requests.")
    for e in ent["events"]:
        lines.append(f"- {e['received_at'][:19]} · `{json.dumps(e['event'], sort_keys=True)[:300]}`")
    lines += ["", "## Not in this report", ""] + [f"- {t}" for t in report["not_held"]]
    return "\n".join(lines) + "\n"
