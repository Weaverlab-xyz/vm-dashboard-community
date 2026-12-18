# Notifications

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to hear about expiring resources and failed jobs without opening the dashboard.

Part of [Operations](../operations.md).

**Outbound only.** The dashboard POSTs to endpoints you configure. It never opens an
inbound webhook, and nothing here listens for anything. (A per-tenant *inbound* endpoint
is reserved for the hosted edition — see [SaaS Roadmap](../editions/roadmap.md) — and is a
different feature entirely.)

The problem it solves: everything the dashboard knows is on a page you have to open.
That was tolerable until the [auto-delete timer](../operations/auto-delete-timer.md) started **destroying
resources on a schedule**, whose only warning was a banner in a browser nobody had open.
Three more signals had the same shape — a cloud budget, a stale secret, a drifted host —
each with an evaluator and no way to tell anybody.

Off by default, and **dry-run by default even once on**.

---

## Architecture

```
 EMIT — INSERT only. No network call, ever, at any of these sites.
   job_service.set_failed / reconcile_stale_jobs   ──┐
   expiry_reaper  (warn, reaped)                    ──┼──► notification_deliveries
   notify_scanner (cost, secrets, drift)            ──┘        one row per endpoint
                                                                       │
 DELIVER — worker process, alongside the job runner                    ▼
   notification_service.drain_loop()  ── claim → POST → sent | retry | failed
```

Two properties carry the design:

**A notification can never fail the thing it reports on.** Emit sites only write a row.
The HTTP call happens later, in a different process, in a different transaction. A dead
webhook cannot slow down, block, or fail a deploy — and this is enforced statically by
`tests/test_notify_wiring.py`, which fails the build if `job_service` so much as imports
an HTTP client.

**`UNIQUE(dedupe_key)` is the coordination.** The app runs `gunicorn -w 2` and the worker
at `replicas: 3` — five processes that all reach the same tick. An in-process dedupe set
would be worthless across them; a database constraint is not. That is also why no
advisory lock is taken.

Delivery is **at-least-once**. A worker killed after the POST but before the `sent` write
re-sends when the row is reclaimed 10 minutes later. A duplicate alert beats silence.

---

## Events

| Event | Fires when | Severity |
|---|---|---|
| `resource.expiring` | A VM/database/cluster enters the auto-delete warning window. **Once per resource**, latched on `expiry_warned_at`; extending the expiry clears the latch so the new deadline re-warns. | warning |
| `resource.reaped` | The auto-delete sweep started a teardown. Fires on *enqueue* of the destroy job — the job itself carries the rest. | critical |
| `job.failed` | Any job reaches `failed`, including "the worker died mid-provision" (which writes `failed` inline and used to notify nobody). | warning |
| `cost.budget_exceeded` | Month-to-date spend is over `cost_monthly_budget` or a per-cloud budget. Once per day per budget. | warning |
| `secret.stale` | Stored secrets have gone past `secret_max_age_days`. Once per day. | warning |
| `config.drift` | Ansible targets are changed or unverified. Once per day, or again if the counts change. | warning |
| `job.awaiting_approval` | A change that [needs a second person's approval](../operations/scheduling/change-windows.md) was created. Once per change. Carries the job id, type, requester and the approval call. | warning |
| `audit.event` | An audit entry matched `notify_audit_forward_prefixes`. **Only** sent to an endpoint that lists `audit.event` itself: see [Sending audit entries to a SIEM](#sending-audit-entries-to-a-siem). | info |
| `agent.attention` | A remote agent's [ongoing checks](../platform/spiffe/remote-agents/spire-attestation.md#ongoing-checks) raised an item: a second copy running on the key its last attestation replaced, a changed `policy.yaml`, a version that is not a recorded release, or a key it stopped rotating. Once per agent and check until someone presses **Acknowledge** on the Agents page. | warning |

Selection is the **Events to send** CSV. `notify_min_severity` is a second filter on top.

Not wired on purpose: `job.completed` and `job.cancelled`. `set_completed` fires for
every `expiry_sweep` every 30 minutes, and a 30-VM bulk deploy would be 30 messages.

---

## Sending audit entries to a SIEM

The [audit log](audit-log.md) is hash-chained and can be exported by hand. To stream it
instead, create an endpoint for the SIEM (the `custom` format is signed JSON, which Splunk
HEC, Sentinel and most collectors take through a small forwarder or a native webhook input),
then:

1. Set **Forward audit entries** (`notify_audit_forward_prefixes`) to the families you want:
   `pov_, agent., change_`, or `*` for everything. Prefixes match the start of the action.
2. Put **`audit.event`** in that endpoint's own event list. This is deliberate: an endpoint
   that inherits the global list never receives audit entries, so a chat channel cannot start
   getting the audit stream because someone set a prefix.

Each delivery's `fields` carries `seq`, `timestamp`, `actor`, `action`, `target`,
`ip_address`, `details`, `prev_hash` and `entry_hash`. A receiver that keeps them can
recompute the chain and spot a gap or an edit. One entry is one delivery per endpoint.

What this is not: the audit table remains the record. Forwarding is best-effort and retried
like any other delivery, so a SIEM that was down for longer than the retry schedule has a
gap the `seq` numbers will show; backfill it from `GET /api/audit/export`. The
notification layer's own audit entries are never forwarded, to keep an overflow from
feeding itself. There is no syslog output; the receiver is an HTTPS webhook.

## Routing change approvals to a ticket queue

When a change needs a second person (`change_approval_required`, or a schedule that sets it),
the dashboard emits **`job.awaiting_approval`** as soon as the job is created. Point an
endpoint at the ticket system's inbound webhook (ServiceNow scripted REST or Flow, Jira
automation, or a forwarder) and the request lands in the queue approvers already watch, with
the job id, type, requester, scheduled time and a link to the job.

### Approving from the ticket

Approval can also come back from the ticket system, so closing the ticket releases the change.
When the ticket's own approval completes, have it call:

```
POST /api/change-windows/approvals/{job_id}/ticket
X-Dashboard-Timestamp: <unix seconds>
X-Dashboard-Signature: sha256=<hex>

{"ticket": "CHG0012345", "approver": "jane.doe", "status": "approved"}
```

The signature is the one the dashboard puts on what it sends: HMAC-SHA256, keyed with that
endpoint's secret, over `"<timestamp>." + <raw body>`. There is no dashboard login and no new
setting; what may call it is narrow on purpose:

- **The endpoint's own secret.** The endpoint must be `custom` format (the only signed one),
  have a secret, and list `job.awaiting_approval` by name.
- **Only for a change that was sent to that endpoint.** Anything else answers `404`, whether it
  exists or not, so a signed caller learns nothing about changes that are not its own.
- **Not the requester.** An `approver` matching the requester's username or email is refused
  (`403`) unless an administrator has allowed self-approval. The approver's name comes from the
  ticket system and is exactly as trustworthy as its signature, so protect that secret like one
  that can release changes, because it can.
- **Five-minute window** on the timestamp; a replay inside it just finds the change already
  approved and changes nothing.
- **`"status": "rejected"` (or anything but `approved`) releases nothing.** It is audited and the
  change keeps waiting.
- **Failures are throttled.** Ten refused calls for one change, or fifty from one address, inside
  fifteen minutes answer `429` with `Retry-After` until they age out (the same budget the sign-in
  page uses). A refused call is any `4xx`; a correct call never counts, and the limit lifts by itself.

The approver of record becomes `jane.doe via CHG0012345`, the ticket number is kept on the job,
and `change_approved` in the [audit log](audit-log.md) carries `via: ticket`.

Approving in the dashboard works as before, through
`POST /api/change-windows/approvals/{job_id}` or the Jobs page.

---

## Endpoints

Each endpoint is a URL plus a **format**. Transport is always HTTP POST; the format picks
the body, because Slack and Teams reject anything that isn't their own shape.

Add them on the **Notifications** page (`/notifications`), which anyone holding the
`notifications` permission can open: `read` lists the endpoints, `write` adds, tests, edits
and deletes them. Administrators see the same list in **Settings → Notifications**, beside
the delivery settings and the delivery log, which stay administrator-only. URLs and signing secrets are
Fernet-encrypted at rest with the same key as every other stored secret, and are never
returned by the API — the UI shows a scheme+host hint.

### `slack`

An **Incoming Webhook** URL from the Slack app that owns the channel. Body is
`{"text": …, "blocks": […]}`.

> Slack reports `invalid_payload` / `no_service` as **HTTP 200 with an error body**. The
> dashboard treats any 200 whose body isn't `ok` as a failure, so a misconfigured webhook
> shows up in the delivery log instead of silently doing nothing.

### `teams`

A **Power Automate Workflows** webhook. Create a flow from the *"Post to a channel when a
webhook request is received"* template and paste its URL (it will be on
`logic.azure.com`).

Three things that will otherwise cost you an afternoon:

- **The old connector webhooks are gone.** Office 365 Connectors inside Teams were
  permanently switched off in May 2026, not deprecated. A URL on `outlook.office.com`
  will not work and cannot be made to work — recreate it as a Workflow.
- **Workflows answers `202 Accepted`, not `200`.** The dashboard accepts any 2xx. If you
  are writing your own receiver, don't accept only 200.
- **The card needs the envelope.** The body is
  `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{…}}]}`.
  Posting a bare Adaptive Card is the single most common reason a Workflows webhook
  "succeeds" and renders an empty post. If your Flow reads the card explicitly, the path
  is `triggerBody()?['attachments']?[0]?['content']`.

Messages post as the **Flow bot**; the name and icon can't be customised. That's a
Microsoft limitation, not a setting we've omitted.

### Entra ID authentication (Flow set to "Any user in my tenant")

Some tenants grey out **Anyone** on a Workflows trigger and allow only **Any user in my
tenant**. That trigger answers `401` to a bare POST: it wants an Entra token in an
`Authorization: Bearer` header. Tick **Authenticate with Microsoft Entra ID** on the
endpoint and the dashboard signs in with an app registration (client-credentials grant)
and sends the token with every delivery. It works with any format; it is an auth setting,
not a fourth format.

You need:

1. An **app registration** in the tenant that owns the Flow, with a **client secret**.
   Its tenant ID and application (client) ID are on its Overview page. No API permission
   is added to the registration; the scope below is what the token is minted for.
2. On the endpoint: **Tenant ID**, **Client ID**, **Client secret**, and the **Scope**.
   Leave Scope blank for the Power Automate default, `https://service.flow.microsoft.com//.default`
   (the doubled slash is part of Microsoft's resource identifier, not a typo).

The client secret is Fernet-encrypted at rest like every other secret here, is never
returned by the API, and may be a vault reference (`azure_kv://…` and friends) resolved at
send time. Tokens are cached per process and refreshed two minutes before expiry; changing
the secret takes effect on the next send.

Things that will cost you an afternoon:

- **`AADSTS7000222` / `invalid_client`** in the delivery log means the client secret has
  expired or is wrong. Entra secrets expire (6–24 months), and alerts stop when they do.
  Put the expiry in a calendar.
- **`401` after a successful sign-in** means the token's audience is not what the Flow
  validates. The default scope is Power Automate's; if your tenant or receiver wants a
  different resource, set **Scope** to it. This is the one setting that cannot be verified
  without a real call: press **Test** first.
- **`403`** means the token was accepted but the identity is not allowed to run the Flow.
  Check the Flow's trigger setting and its sharing, and any data-loss-prevention policy
  that restricts the HTTP trigger.
- **Sign-in needs outbound HTTPS to `login.microsoftonline.com`**, in addition to the
  Flow's own `*.logic.azure.com`. Behind a corporate proxy it uses the same CA bundle as
  the delivery itself.

### OAuth2 client credentials (any token URL)

For a receiver protected by an identity provider other than Entra — Okta, Auth0, Keycloak,
an internal gateway — choose **Authentication → OAuth2 client credentials** and give the
endpoint a **Token URL**, a **Client ID** and a **Client secret**. The dashboard POSTs
`grant_type=client_credentials` with the credentials in the form body
(`client_secret_post`, which those servers accept), and sends the returned `access_token` as
`Authorization: Bearer`. **Scope** and **Audience** are optional and sent only if filled in;
Auth0, for one, needs an audience.

- The token URL must be `https://`, and gets the same safety check as the webhook URL:
  loopback, link-local and cloud-metadata addresses are always refused, private ranges only
  if **Allow internal webhook targets** is on. It is checked when you save and again at
  every fetch.
- **Redirects are not followed**, because a redirect would carry the client secret to a new
  host. If the server moves, use its final address.
- A server that wants HTTP Basic client authentication instead of body parameters is not
  supported yet.
- Errors come back from the server's own `error` / `error_description`, and appear in the
  delivery log as `Token server sign-in failed: …`.

### `custom` — and how to send email

A stable, versioned JSON envelope. **There is no SMTP client in this codebase**, and adding
one would mean a blocking I/O path, TLS modes and its own CA handling for one more
delivery target. Instead: point a `custom` endpoint at a Power Automate Flow, a Zapier
hook, or anything else that can send mail — and get a mailbox, a channel, and a ticket
queue out of one endpoint.

```json
{
  "version": 1,
  "event": "resource.expiring",
  "severity": "warning",
  "subject": "[WARNING] web-01 auto-deletes in about 23h",
  "body": "…",
  "resource": {"id": "job:3f21…", "kind": "vm", "name": "web-01",
               "cloud": "aws", "region": "us-east-1", "workgroup": "lab"},
  "fields": {"Expires": "2026-07-30T14:00:00", "State": "active"},
  "url": "https://dashboard.example.com/inventory",
  "occurred_at": "2026-07-29T15:04:05Z"
}
```

`version` is the contract. Receivers can rely on these keys.

Headers:

| Header | |
|---|---|
| `X-Dashboard-Event` | the event type |
| `X-Dashboard-Delivery` | the delivery row id, for your own dedupe |
| `X-Dashboard-Timestamp` | unix seconds |
| `X-Dashboard-Signature` | `sha256=<hex>`, present only when a secret is set |

The signature is `HMAC-SHA256(secret, "<timestamp>." + raw_body)` over the **exact bytes
posted** (compact separators, sorted keys). Verify against the raw request body, not a
re-serialisation of the parsed JSON. The timestamp gives you replay protection.

The signing secret may be an `aws_sm://` / `azure_kv://` / `gcp_sm://` / `bt_safe://`
reference; it is resolved at send time.

---

## Rolling it out

1. **Add an endpoint** and press **Test**. This ignores dry-run and sends immediately,
   returning the verbatim error — which is the whole point of the button.
2. **Enable the feature** (`notifications_enabled`), leave **Dry run** on. Set the **Dashboard URL**.
3. Watch **Recent deliveries** for a day. Everything appears with status `dry-run`,
   rendered exactly as it would be sent.
4. Turn **Dry run** off.

### Settings

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Dry run | `notify_dry_run` | on | Record, don't send. |
| Forward audit entries | `notify_audit_forward_prefixes` | *blank* | Audit-action prefixes sent as `audit.event`; `*` = all. Blank forwards nothing. |
| Dashboard URL | `notify_base_url` | *blank* | **Set this.** The worker has no request context, so blank means every message ships with no link — which looks like a bug and is this setting. |
| Events to send | `notify_event_types` | all six | CSV. An endpoint can narrow this, never widen it. |
| Minimum severity | `notify_min_severity` | `warning` | |
| Send every | `notify_flush_interval_s` | 30s | Drain cadence. |
| Condition scan every | `notify_scan_interval_s` | 3600s | Budget / secret / drift. Reads the **cached** cost summary and skips when cold — those API calls are billable. |
| Attempts | `notify_max_attempts` | 4 | Then terminal. Backoff 30s → 2m → 10m → 30m, honouring `Retry-After` on a 429. Retry state is a column, so it survives a worker restart. |
| Timeout | `notify_http_timeout_s` | 10s | Per delivery attempt. |
| Max per pass | `notify_max_per_flush` | 50 | |
| Queue ceiling | `notify_max_queue` | 500 | Past this, new messages are recorded `suppressed` rather than queued, with one audit entry per pass. This is the brake that keeps a first enable against a large estate from becoming an incident. |
| Keep delivery history | `notify_retention_days` | 30 days | 0 = forever. Failed rows are never pruned — they're the evidence. |

---

## Failure modes

**Everything fails with `CERTIFICATE_VERIFY_FAILED`, but terraform and boto3 work.**
You're behind a TLS-inspecting proxy. `httpx` verifies against `certifi` and ignores
`SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` — which this image sets and
`docker-compose.corp-ca.yml` mounts over. The dashboard resolves the bundle explicitly
from those variables, so the fix is to make sure your CA actually reaches the container:
use the corp-CA overlay, or `--corp-ca` at onboard time. There is deliberately no
"disable TLS verification" switch.

**Every delivery to a Flow answers `401`.** The trigger is set to "Any user in my tenant". Turn on Entra ID authentication for the endpoint (above).

**A Teams post arrives blank.** The Flow isn't reading the Adaptive Card from the
attachment. See the envelope note above.

**Everything fails right after a `JWT_SECRET_KEY` rotation.** Unless `CONFIG_ENCRYPTION_KEY`
is set, endpoint URLs and secrets are encrypted with a key derived from the JWT key. After a
rotation they can't be decrypted: they read as empty, the app logs an error saying so, and
the delivery log shows the failure. Re-enter the URL and secret on each endpoint. (Every
stored secret in the dashboard has this property; it isn't specific to notifications.
Setting `CONFIG_ENCRYPTION_KEY` removes it; see
[cloud-hosting](../platform/cloud-hosting.md#environment-everywhere).)

**A resource was deleted and never warned.** Check
`/api/notifications/deliveries?status=failed`. `expiry_warned_at` is stamped only *after*
the outbox accepts the row, so a warning that was never queued — feature off, no
endpoints, storm-suppressed — is re-offered next sweep. But a warning that was queued and
then failed to deliver **has** burned the latch for that resource.

**Duplicate messages.** Expected, occasionally: delivery is at-least-once. If it's
constant, look for a worker being killed mid-send (rows reclaimed from `sending`).

**Nothing at all is queued.** In order: is the feature on; is there an enabled endpoint;
is the event type in the CSV; is its severity at or above the floor; is the queue over its
ceiling.

---

## Where things live

| | |
|---|---|
| `services/notify_policy.py` | Pure: the event shape, gating, dedupe keys, rendering. Stdlib + `config_service` only. |
| `services/notify_transports.py` | The three payload builders and the POST. |
| `services/notification_service.py` | Outbox, drain loop, retry, endpoint storage. |
| `services/notify_scanner.py` | The periodic cost / secret / drift scan. |
| `api/notifications.py` | Endpoint CRUD + the delivery log. Admin-only. |
| `notification_endpoints`, `notification_deliveries` | The two tables. |

Deliberately not built: per-user subscriptions, digests, on-call routing, and
owner-address lookup. Routing is one function (`recipients_for` semantics live in
`emit`), so those are additive when someone actually needs them.
