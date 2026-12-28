# Entitle's audit log in the POV evidence report

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want a POV's evidence report to show what Entitle itself recorded for the logins it issued, or the feed has stopped delivering.

Part of [Entitle Integration](../entitle.md).

An Entitle-issued POV login records only the **Entitle request id**. The evidence report could say
that access existed and who held it, but never what Entitle recorded about the request. Entitle can
post its audit log (tenant changes, access granted and revoked) to a webhook. With the feed on, the
report quotes Entitle's own events for those request ids.

## Turning it on

1. In **Settings → Integrations → Entitle**, under **Audit feed from Entitle**, press **Turn on**. The
   dashboard mints a secret and shows the URL.
2. In Entitle, add that URL as an audit-log webhook (Organization settings → Audit logs).

**The URL is the credential.** Entitle's webhook form takes a name and a URL, and the pages this was
built from describe no signature, so there is no signed body to verify. The secret is 256 random
bits, compared in constant time, and a wrong one answers `404` exactly like an unknown address.
Anyone who holds the URL can post events, so treat it like a password. **Rotate URL** replaces it and
stops the old one at once; **Turn off** removes it.

Because it is an inbound, unauthenticated route, it follows the same rules as the
[ticket approval callback](../../admin/notifications.md): failures are throttled per source address,
and nothing is read before the throttle and the secret have been checked.

## What is stored

Each delivery is kept **exactly as received**, as JSON, up to 64 KB. A redelivery of the same body is
ignored. Events older than 90 days are deleted as new ones arrive. The dashboard assumes no field in
the body: the pages describe no payload shape, so none is relied on.

An event is matched to a POV by **exact string equality** between an Entitle request id and any
string value anywhere in the event. A request id that merely appears inside a longer string is not
claimed.

## In the evidence report

The report has a **What Entitle recorded** section, and it distinguishes three cases that must not be
confused:

| The report says | It means |
|---|---|
| No login in this evaluation was issued through Entitle | There was nothing to look for |
| The dashboard was not receiving Entitle's audit feed | **It cannot say what Entitle recorded.** That is not the same as nothing |
| The feed is on but none mention this evaluation's requests | Entitle's events were received and none matched |

## When it goes quiet

**Entitle disables a webhook automatically after repeated delivery failures**, and approvals that
depended on it then escalate to Entitle administrators. A dashboard outage can therefore end the feed
without anyone being told. The panel shows the time of the **last delivery**: if it stops moving, check
the webhook in Entitle and re-enable it.

## Not verified

Built from Entitle's published audit-streaming pages and not run against a live tenant. In particular,
the **shape of an event** and whether Entitle's request id appears in it as a plain string are
unconfirmed; if it appears only inside a longer string, the match will find nothing, and the report
will say the feed is on with no matching events.
