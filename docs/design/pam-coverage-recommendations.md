# Design — PAM coverage: the use cases the Demo and POV profiles do not yet tell

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are deciding which privileged-access use case to build a card, cell or runbook for next, or someone asks "do we cover X?".

> **Status:** Recommendation note, v2. Items 2, 4, 5, 6 and 7 are built, item 3 is built in
> part, and item 1 is built for EPM for Linux and, as a POV product, for EPM for Windows
> ([design](epm-windows.md), slices 1 to 4, never run live). What is left is item 8 and the
> remainder of items 1 and 3; see [Suggested order](#suggested-order). The counts below were
> taken before that work, from keyword searches of the POV card registry, the Password Safe
> runbook, the demo personas and the design notes, so they show where the gaps were, not
> exactly how big they are. The current picture is the
> [PAM capability matrix](../profiles/capability-matrix.md). Re-measure before sizing any item.
> **Depends on:** [The demo cells we do not have](next-demo-cells.md) (item 1 is its
> Candidate C) and [Identity Security Insights](../preview/insights.md) (item 5).

## What is covered

- **POV:** 36 product cards across PRA, Password Safe, Entitle and OT when this note was
  written, plus 14 Password Safe runbook use cases (UC1–11B, 18 and 20). Insights added five
  ([a fourth product](../preview/insights.md#on-a-pov-the-fourth-product)), EPM for Linux two
  and EPM for Windows four; the registry now holds 53 cards: six products, the OT group and five
  presenter to-dos.
- **Runbook holes:** UC12–17 and UC19 are documented gaps with no card.
- **Demo:** 13 personas told through four layers (Provisioning, PRA, Password Safe,
  Entitle), plus the OT, Network, Agent and Custom demo cells.
- **Strong:** brokered access with no inbound rule, recorded sessions, credential rotation,
  just-in-time access, secretless playbooks, vendor access, non-human identity.

## Gaps, ranked by impact

### 1. Endpoint privilege management (EPM) — the biggest hole

EPM for Linux has a demo card; **no POV card mentions EPM at all**. EPM for Windows is only
an image-recipe note marked "not run" and [a design candidate](next-demo-cells.md). Least
privilege on the endpoint is half of what customers mean by PAM, and the four-layer story
ends before it.

Recommend: the Windows endpoint cell that note proposes, then cards for application
elevation by policy, a removed local-admin right, an unknown application blocked or
elevated with approval, and an audit trail of elevations; EPM-L and EPM-W cards in the POV
registry. Making endpoint a **fifth layer** of the personas and the POV groups completes the
narrative. Needs a Windows image and an activation flow, so it is the one item that is not
just cards and docs.

### 2. PRA session control

Cards say "recorded" but nothing shows the controls: live monitoring and terminate (the
runbook's UC3 covers Password Safe sessions only), session policies (command filtering, time
limits, approval to start, file-transfer controls), Jump Client access to roaming
endpoints, Remote Support beside PRA, and a "find the one command in the recording" card.

### 3. Discovery

Almost every evaluation starts with "find what we do not know about". **Partly addressed:**
two cards now exist: a POV card that re-runs the Password Safe onboarding Smart Rule on the
Wired tab, and a DBA demo card for Import from Password Safe (PR #1483). Both read what
Password Safe's own discovery scan already found; the scan and its credentials are set up in
the console, because the public API has no endpoint for them.

Two things this note first claimed are **not true**, so they stay open as gaps rather than
cards:

- `cloud_unmanaged_discovery` lists unmanaged **VMs** only. It does not enumerate identities,
  service accounts or keys, and the VM story already has the `finops-unmanaged` card. A cloud
  identity and key card needs new read-only enumeration first (IAM users and access keys,
  Azure service principals, GCP service-account keys). **That enumeration is now built** (the
  [Cloud credentials](../clouds/cloud-credentials.md) page, #1497, #1505, #1512); a card for
  it is still open.
- Service-account and SSH-key discovery into Password Safe has no API and no card. The
  runbook's UC19 (SSH key management) is unwritten.

### 4. Application-to-application credentials

Mostly unaddressed; UC12–17 are the runbook holes. Recommend an A2A card where an app
fetches a credential through the Password Safe API with no hardcoded secret (extend the
secretless-playbook cards), CI/CD secret injection, and a "find the committed credential"
POV card (the Security persona already has the demo version).

### 5. Identity threat and privilege analytics

Previously thin. **Partly addressed:** the Insights preview gives five demo persona cards
and five POV cards for posture, detections and paths to privilege. Still open is the
"toxic combinations" story that ties it to action: standing admin rights, dormant
privileged accounts, Entra role assignment, and how Entitle removes them.

### 6. Cloud privilege and Entra role JIT

Entitle JIT is covered. There is no Entra PIM or cross-cloud role-elevation comparison and
no Cloud Privilege Broker story. Recommend a "same person, three clouds, zero standing
roles" card for both profiles.

### 7. Workflow and compliance integration

**Built** (#1484, #1490, #1495); all three recommendations shipped.

- **Evidence report** (#1484): a one-click "who had access, approved by whom, doing what"
  export on the POV Summary tab (JSON, CSV or Markdown). It states what it does not hold,
  for example the approver of an Entitle-minted grant.
- **SIEM forwarding** (#1490): audit entries go out through the existing outbound webhooks
  as `audit.event`, filtered by action prefix. Card `security-siem-audit-forward`.
- **Approval through the customer's ticket** (#1490, #1495): a job needing approval emits
  `job.awaiting_approval` to the ticket webhook, and the ticket system answers on a signed
  callback that releases the job. Card `security-change-approval-ticket`.

Also built: the callback throttles refused calls (ten for one change or fifty from one
address in fifteen minutes answer `429`; #1509). Remaining: nothing was run against a real
ServiceNow, Jira or SIEM.

### 8. Smaller items

Break-glass with real emergency access, check-in and rotation; MFA and step-up on checkout;
AD bridging for Linux (nothing in the repo); Password Safe DR and cache (UC15) and SSH key
management (UC19), both blocked on the runbook.

## Structural recommendations

1. **A PAM capability matrix** in `docs/profiles/`: capabilities (vault, rotation, session,
   JIT, endpoint, secrets, discovery, analytics, workflow) against Demo persona, Demo cell,
   POV card and Runbook, so a coverage question is a table to read.
2. **Endpoint as a fifth layer** (item 1).
3. **Turn runbook holes into cards from your own demos.** A use case gets a card once
   someone has run it on a real POC; UC14 and UC16 are closest.
4. **Share cards across Demo and POV**, so the two catalogs draw from the same IDs and
   cannot drift.

## Suggested order

1. EPM: ~~Linux cards and POV tenant, activation and install~~ done (#1481, #1487, #1493,
   #1494). Windows: tenant kind, read-only tab, agent install and an add-one-application
   write are built as a POV product (#1498, #1502, #1510, #1517; never run live); the
   Windows endpoint cell remains; the `itops` persona card is built through the demo preview
   (#1528).
2. ~~PRA session-control cards.~~ Done (#1482).
3. ~~Discovery card.~~ Done in part (#1483). Cloud identity and key enumeration is built as a
   read-only page (#1497, #1505, #1512; [guide](../clouds/cloud-credentials.md),
   [design](cloud-identity-discovery.md)); a card for it and onboarding into Password Safe
   remain.
4. ~~A2A card.~~ Done as cards only (#1503). A guest-side fetch was rejected: workload identity
   is accepted only for the install's own Password Safe, so a guest would need a stored key.
5. ~~Evidence-pack report.~~ Done (#1484, with the SIEM and ticket cards in #1490, #1495).
6. ~~Capability matrix.~~ Done (#1508), in [docs/profiles](../profiles/capability-matrix.md).

Item 6 of the gaps (cloud privilege and Entra role JIT) needed no work: the Demo profile has
`cloudops-console-jit` and the POV has four Entitle JIT cards. What is left is item 8 and the
two remainders above, which depend on infrastructure that is not in the repo.
