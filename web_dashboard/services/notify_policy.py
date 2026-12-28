"""Pure policy for outbound notifications.

Answers *is this event worth sending*, *what does it say*, and *what key makes it
fire once* — and nothing else. Stdlib + ``config_service`` only: no Session, no
models, no HTTP client. That keeps it unit-testable by file path, mirroring
``expiry_policy.py``, and it is enforced by ``tests/test_notify_wiring.py``.

The pieces that touch the world live elsewhere:

  * ``services/notify_transports.py`` — payload shapes and the actual POST.
  * ``services/notification_service.py`` — the outbox, the drain loop, retry.
  * ``services/notify_scanner.py`` — the periodic condition scan.

Two properties matter here:

  * **Off by default, and dry-run by default even once on.** ``notifications_enabled``
    gates everything; ``notify_dry_run`` then still writes delivery rows and sends
    nothing. Enabling notifications against a live inventory without that second brake
    is an incident, not a rollout — the same reasoning behind ``resource_expiry_dry_run``.
  * **Every read goes through here rather than being captured at import**, so a Settings
    change takes effect on the next drain pass without restarting anything
    (``config_service``'s 5s process cache bounds the lag).
"""
import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


def _utcnow() -> datetime:
    """Naive UTC now (datetime.utcnow() is deprecated). Local rather than
    utils.clock: this module is loaded on its own, without the package."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

logger = logging.getLogger(__name__)


# ── The event catalogue ──────────────────────────────────────────────────────
#
# event_type → default severity. Dotted rather than the flat snake_case the audit
# actions use (`resource_expiry_reaped`): audit actions are a flat greppable
# namespace, while notification types need hierarchical matching (`job.*`) the day
# per-event routing rules land. Do not rename the audit actions to match.
EVENT_SEVERITY = {
    "resource.expiring":     "warning",
    "resource.reaped":       "critical",
    "job.failed":            "warning",
    "cost.budget_exceeded":  "warning",
    # Per-VM, and distinct from the account-level budget above: one VM over its own cap is
    # a different event from the whole estate over its monthly budget, and an operator
    # filtering for one should not be handed the other.
    "vm.spend_warn":         "warning",
    "vm.spend_capped":       "critical",
    "vm.spend_unpriced":     "warning",
    # Distinct from `job.failed`: that one fires the first time anything fails, this one
    # only when every retry has been used and the failure is persistent. An operator who
    # filters for one should not be handed the other.
    "job.dead_lettered":     "critical",
    "secret.stale":          "warning",
    "config.drift":          "warning",
    # Critical, and the only condition that is never merely informational:
    # a tamper-evident log that stopped verifying is either corruption or
    # someone editing history, and both want a human today.
    "audit.chain_broken":    "critical",
    # A change booked into a window that closed before the job could start. Warning
    # rather than info because NOTHING ELSE reports it: the job did not fail, so
    # `job.failed` never fires, and the row simply sits `cancelled` — a change an
    # operator believes is scheduled has quietly not happened, and they will find out
    # from the thing it was supposed to fix.
    "job.window_missed":     "warning",
    # A scheduled change is waiting for a second person.
    #
    # Warning rather than info, and the reason is a deadline rather than a severity
    # judgement: an approval request that nobody sees expires. The change sits until its
    # window closes and is then marked missed, so "nobody read the notification" and "the
    # change did not happen" are the same outcome. `info` would be below
    # `notify_min_severity`'s default floor of `warning`, which means this event would
    # ship switched on and silently never deliver — the worst of both.
    "job.awaiting_approval": "warning",
    # A POV changed hands. Warning rather than info for the same floor reason as
    # `job.awaiting_approval`: the person it now belongs to has to find out, and an
    # `info` event ships switched on and never delivers under the default floor.
    "pov.owner_changed":     "warning",
    # A remote agent's ongoing checks found something after it attested: a second copy
    # running, its policy.yaml changed, an unrecorded version, a key it stopped rotating.
    "agent.attention":       "warning",
    "notification.test":     "info",
    # One audit-log entry, forwarded to an endpoint that asked for it BY NAME. Not in
    # DEFAULT_EVENT_TYPES and not subject to the severity floor or the global list: the
    # operator selects entries with `notify_audit_forward_prefixes` and a destination by
    # listing this type on that endpoint, which is a deliberate act twice over. See
    # should_notify.
    "audit.event":           "info",
}

AUDIT_EVENT = "audit.event"

# Shipped on by default. `notification.test` is absent deliberately — the test button
# bypasses filtering entirely, so listing it here would only let someone "turn off"
# a thing that ignores the setting.
DEFAULT_EVENT_TYPES = (
    "resource.expiring,resource.reaped,job.failed,"
    "cost.budget_exceeded,secret.stale,config.drift,audit.chain_broken,"
    "vm.spend_warn,vm.spend_capped,vm.spend_unpriced,job.dead_lettered,"
    "job.window_missed,job.awaiting_approval,pov.owner_changed,agent.attention"
)

SEVERITY_ORDER = ("info", "warning", "critical")

# Retry schedule, indexed by attempts already made. Held here rather than in the
# drain loop because it is policy, and because a test can then assert the shape
# without importing anything that touches a database.
BACKOFF_SECONDS = (30, 120, 600, 1800)

# Ceiling on a Retry-After the remote asks us to honour. A webhook that says
# "come back in 6 hours" should not be able to park a row for 6 hours.
RETRY_AFTER_CAP_SECONDS = 1800

# A row left in `sending` this long is assumed to belong to a worker that died
# mid-POST and is returned to `pending`.
STALE_SENDING_SECONDS = 600

_MAX_SUBJECT_CHARS = 180
_MAX_DEDUPE_CHARS = 200

_DEFAULT_HTTP_TIMEOUT_S = 10
_DEFAULT_FLUSH_INTERVAL_S = 30
_DEFAULT_SCAN_INTERVAL_S = 3600
_DEFAULT_MAX_ATTEMPTS = 4
_DEFAULT_MAX_PER_FLUSH = 50
_DEFAULT_MAX_QUEUE = 500
_DEFAULT_RETENTION_DAYS = 30


@dataclass(frozen=True)
class NotificationEvent:
    """One thing worth telling somebody about.

    ``resource_id`` deliberately reuses ``inventory_service``'s id scheme
    (``job:<uuid>`` / ``clouddb:<id>`` / ``k8s:<id>``) so a delivery row can be mapped
    back to its resource by the code that already owns that mapping
    (``expiry_reaper._resolve_row``), and so a future "extend from the alert link"
    needs no new identifier.

    ``dedupe_bucket`` is for repeatable conditions: the scanner sets it to today's
    date so a sustained budget breach notifies once a day rather than once an hour.
    """
    event_type: str
    title: str
    body: str = ""
    severity: str = ""                    # blank = look up EVENT_SEVERITY
    resource_id: str = ""
    resource_kind: str = ""
    resource_name: str = ""
    cloud: str = ""
    region: str = ""
    workgroup: str = ""
    url: str = ""                         # dashboard-relative path, e.g. "/jobs/<id>"
    dedupe_bucket: str = ""
    fields: dict = field(default_factory=dict)

    def effective_severity(self) -> str:
        sev = (self.severity or "").strip().lower()
        if sev in SEVERITY_ORDER:
            return sev
        return EVENT_SEVERITY.get(self.event_type, "info")


# ── Config access ────────────────────────────────────────────────────────────

def _cs():
    from . import config_service
    return config_service


def _flag(key: str, default: bool) -> bool:
    try:
        return _cs().get_bool(key, default)
    except Exception:                                  # pragma: no cover - defensive
        logger.debug("notify: could not read %s, using %s", key, default)
        return default


def _str(key: str, default: str = "") -> str:
    try:
        raw = _cs().get(key, "")
    except Exception:                                  # pragma: no cover - defensive
        raw = ""
    if raw in (None, ""):
        try:
            from ..config import settings
            raw = getattr(settings, key, default)
        except Exception:                              # pragma: no cover - defensive
            raw = default
    return str(raw or default).strip()


def _int(key: str, default: int) -> int:
    raw = _str(key, "")
    if raw in (None, ""):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def enabled() -> bool:
    """Master switch. Off means nothing is emitted, drained, or scanned."""
    return _flag("notifications_enabled", False)


def dry_run() -> bool:
    """Record what would be sent and send nothing. Defaults ON.

    The per-endpoint test button ignores this — a test that doesn't send is not a test.
    """
    return _flag("notify_dry_run", True)


def allow_private_targets() -> bool:
    """Let webhooks point at private (RFC 1918 / ULA / CGNAT) addresses. Defaults OFF.

    Loopback, link-local and cloud metadata addresses stay refused either way; see
    services/outbound_url.
    """
    return _flag("notifications_allow_private_targets", False)


def base_url() -> str:
    """Absolute origin for deep links, e.g. ``https://dash.corp.example``.

    The worker has no request context, so it cannot derive this the way a template
    can from ``window.location.origin``. Blank means links are omitted rather than
    emitted as a broken relative path.
    """
    return _str("notify_base_url", "").rstrip("/")


def min_severity() -> str:
    sev = _str("notify_min_severity", "warning").lower()
    return sev if sev in SEVERITY_ORDER else "warning"


def audit_forward_prefixes() -> tuple:
    """Which audit actions are forwarded, as prefixes. Empty (the default) = none; ``*`` = all.

    Prefixes rather than exact names because audit actions are a namespaced flat list
    (``pov_``, ``agent.``) and the thing an operator knows is the family, not every verb.
    """
    raw = _str("notify_audit_forward_prefixes", "")
    return tuple(p.strip() for p in raw.split(",") if p.strip())


def audit_action_forwarded(action: str) -> bool:
    """Whether a just-written audit entry should be forwarded. The notification layer's
    own audit entries are never forwarded: ``_audit_storm`` writes one when the queue
    overflows, and forwarding it would feed the overflow."""
    action = action or ""
    if action.startswith("notification"):
        return False
    prefixes = audit_forward_prefixes()
    return bool(prefixes) and any(p == "*" or action.startswith(p) for p in prefixes)


def event_types() -> frozenset:
    """The globally enabled event types, as a CSV — same shape as
    ``admission_gated_actions`` and ``resource_expiry_exempt_workgroups``."""
    return parse_event_types(_str("notify_event_types", "") or DEFAULT_EVENT_TYPES)


def parse_event_types(raw: str) -> frozenset:
    """CSV → set. Unknown tokens are kept, not rejected: a downgrade that no longer
    knows about an event type should quietly stop matching it, not 500 the panel."""
    return frozenset(t.strip() for t in (raw or "").split(",") if t.strip())


def http_timeout_s() -> int:
    return max(1, _int("notify_http_timeout_s", _DEFAULT_HTTP_TIMEOUT_S))


def flush_interval_seconds() -> int:
    return max(5, _int("notify_flush_interval_s", _DEFAULT_FLUSH_INTERVAL_S))


def scan_interval_seconds() -> int:
    """Cadence of the cost / secret-staleness / drift condition scan. Longer than the
    flush interval because those conditions change slowly and the cost read is billable."""
    return max(300, _int("notify_scan_interval_s", _DEFAULT_SCAN_INTERVAL_S))


def max_attempts() -> int:
    return max(1, min(len(BACKOFF_SECONDS) + 1, _int("notify_max_attempts", _DEFAULT_MAX_ATTEMPTS)))


def max_per_flush() -> int:
    return max(1, _int("notify_max_per_flush", _DEFAULT_MAX_PER_FLUSH))


def max_queue() -> int:
    """Ceiling on pending deliveries. Above it, emit() suppresses rather than queues —
    the brake that keeps "enable notifications" from becoming an outage."""
    return max(1, _int("notify_max_queue", _DEFAULT_MAX_QUEUE))


def retention_days() -> int:
    """0 = keep delivery rows forever."""
    return max(0, _int("notify_retention_days", _DEFAULT_RETENTION_DAYS))


# ── Gating ───────────────────────────────────────────────────────────────────

def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index((severity or "").lower())
    except ValueError:
        return 0


def should_notify(event: NotificationEvent, *, endpoint_event_types=None) -> bool:
    """Whether this event passes the global gates and (optionally) an endpoint's filter.

    ``endpoint_event_types`` of None or an empty set means "inherit the global list",
    which is what almost every endpoint wants.
    """
    if not enabled():
        return False
    if event.event_type == AUDIT_EVENT:
        # Only an endpoint that lists it by name. Inheriting the global list would send
        # every audit entry to the Slack channel that wanted budget warnings.
        return bool(endpoint_event_types) and AUDIT_EVENT in endpoint_event_types
    if severity_rank(event.effective_severity()) < severity_rank(min_severity()):
        return False
    if event.event_type not in event_types():
        return False
    if endpoint_event_types:
        return event.event_type in endpoint_event_types
    return True


def backoff_seconds(attempts: int) -> int:
    """Delay before retry number ``attempts`` (0-based: 0 = after the first failure)."""
    idx = max(0, min(len(BACKOFF_SECONDS) - 1, attempts))
    return BACKOFF_SECONDS[idx]


def retry_after_seconds(header_value, *, default: int) -> int:
    """Parse a Retry-After header, capped. Accepts the delta-seconds form only —
    the HTTP-date form is legal but no chat platform sends it."""
    try:
        secs = int(str(header_value).strip())
    except (TypeError, ValueError):
        return default
    return max(1, min(RETRY_AFTER_CAP_SECONDS, secs))


# ── Rendering ────────────────────────────────────────────────────────────────

def clean_subject(text: str) -> str:
    """One line, bounded length. CR/LF is stripped rather than escaped: the subject
    flows into a Slack ``text`` and a Teams ``TextBlock``, and a resource name that
    someone pasted a newline into should not become two messages' worth of layout."""
    flat = " ".join(str(text or "").split())
    if len(flat) > _MAX_SUBJECT_CHARS:
        flat = flat[:_MAX_SUBJECT_CHARS - 1].rstrip() + "…"
    return flat


def absolute_url(path: str) -> str:
    """Join a dashboard-relative path onto ``notify_base_url``. Empty when either side
    is missing — a caller must treat "" as "omit the link", not as a valid URL."""
    root = base_url()
    p = (path or "").strip()
    if not root or not p:
        return ""
    if p.startswith("http://") or p.startswith("https://"):
        return p
    return f"{root}/{p.lstrip('/')}"


def audit_event(entry) -> NotificationEvent:
    """An audit row as a notification, carrying what a receiver needs to verify it.

    ``seq`` and the hashes let the SIEM recompute the chain from its own copy, so the
    forwarded stream is checkable evidence rather than a log line to be taken on trust.
    ``dedupe`` is the seq: one entry, one delivery per endpoint, however many workers run.
    """
    return NotificationEvent(
        event_type=AUDIT_EVENT,
        title=f"{entry.action} by {entry.username or 'system'}",
        resource_id=f"audit:{entry.seq}", resource_kind="audit",
        resource_name=entry.target_vm or "",
        fields={"seq": entry.seq,
                "timestamp": entry.timestamp.isoformat() if entry.timestamp else "",
                "actor": entry.username or "", "action": entry.action,
                "target": entry.target_vm or "", "ip_address": entry.ip_address or "",
                "details": entry.details or "", "prev_hash": entry.prev_hash or "",
                "entry_hash": entry.entry_hash or ""})


def event_facts(event: NotificationEvent) -> list:
    """The (label, value) pairs every channel renders, in one place so the plain-text
    body, the Slack block and the Teams FactSet cannot drift apart."""
    pairs = []
    if event.resource_kind:
        pairs.append(("Kind", event.resource_kind))
    if event.cloud:
        loc = f"{event.cloud} / {event.region}" if event.region else event.cloud
        pairs.append(("Cloud", loc))
    if event.workgroup:
        pairs.append(("Workgroup", event.workgroup))
    for k, v in (event.fields or {}).items():
        if v not in (None, ""):
            pairs.append((str(k), str(v)))
    return pairs


def render(event: NotificationEvent) -> tuple:
    """→ ``(subject, body)``. Plain text; each channel decorates it its own way."""
    label = event.resource_name or event.event_type
    subject = clean_subject(f"[{event.effective_severity().upper()}] {event.title}")
    lines = [event.body.strip()] if event.body and event.body.strip() else []
    facts = event_facts(event)
    if facts:
        width = max(len(k) for k, _ in facts)
        lines.append("\n".join(f"{k.ljust(width)}  {v}" for k, v in facts))
    link = absolute_url(event.url)
    if link:
        lines.append(link)
    body = "\n\n".join(lines) if lines else label
    return subject, body


# ── Dedupe ───────────────────────────────────────────────────────────────────

def dedupe_key(event: NotificationEvent, endpoint_id: str) -> str:
    """The value behind ``UNIQUE(notification_deliveries.dedupe_key)``.

    This constraint — not an in-process set — is what makes an event fire once across
    two gunicorn app workers and three worker replicas. Anything that should repeat
    (a daily budget breach) has to say so via ``dedupe_bucket``; the default is
    fire-once-forever per resource per endpoint.
    """
    subject_part = event.resource_id or hashlib.sha256(
        event.title.encode("utf-8", "replace")).hexdigest()[:16]
    parts = [event.event_type, subject_part, endpoint_id or "-"]
    if event.dedupe_bucket:
        parts.append(event.dedupe_bucket)
    key = ":".join(parts)
    if len(key) > _MAX_DEDUPE_CHARS:
        # Hash the whole thing rather than truncating: two long keys sharing a prefix
        # would collide, and a collision here means a notification silently vanishes.
        key = f"{event.event_type}:{hashlib.sha256(key.encode()).hexdigest()}"
    return key[:_MAX_DEDUPE_CHARS]


def day_bucket(now: Optional[datetime] = None) -> str:
    """``dedupe_bucket`` value for a condition that should re-notify once per day."""
    return (now or _utcnow()).strftime("%Y-%m-%d")
