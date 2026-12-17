# Design: discovering cloud identities and keys

> **Audience:** contributor · **Profile:** `demo` · **Read this when:** you are deciding whether to build read-only discovery of unmanaged identities and long-lived keys in AWS, Azure and GCP, or wondering why the existing "unmanaged discovery" does not do it. A scope and a recommendation. Slices 1 and 2 are built (see [Slices 1 and 2 as built](#slices-1-and-2-as-built); the operator page is [Cloud credentials](../clouds/cloud-credentials.md)); slices 3 and 4 are not.

## The problem

"Find what we do not know about" opens most privileged-access evaluations, and for cloud the
unknowns are not machines. They are the IAM users with an access key nobody has rotated, the
Azure service principals with a client secret that expires next spring, and the GCP service
accounts holding a downloaded JSON key. Every one of those is a standing credential, and the
dashboard can show none of them.

The obvious starting point does not help. `cloud_unmanaged_discovery_enabled` lists **VMs**
the dashboard did not deploy and nothing else (`api/unmanaged.py`,
`services/unmanaged_vms.py`; its demo card is `finops-unmanaged`). It has no identity or key
code to extend. The coverage note first said otherwise; that was wrong, and
the correction to the PAM coverage note (PR #1488) is why this note exists.

What does exist, and what this must not duplicate:

| Exists | Where | Relevance |
|---|---|---|
| Password Safe's own discovery scan, imported read-only | `ps_database_catalog.py`, `cloud-services/databases/import` | Databases only; the scan is configured in the console |
| Entra directory import, privileged-group and stale-account audit | `iamops-*` persona cards | Directory users and groups, not cloud IAM |
| Secrets scan of playbooks and scripts | `services/secret_scan.py` | Finds a key *pasted into a file*, not one that exists in a cloud account |
| Graph service-principal lookup | `azure_service.service_principal_object_id` | One id lookup; shows Graph consent is **not** assumed |

## What to build

One idea: **a read-only inventory of non-human identities and their long-lived credentials,
per cloud, shown beside the dashboard's own records and never acted on.**

A row is `{cloud, identity, kind, credential_id, created, last_used, age_days, managed}`.
The set is *identities and keys*, never key material.

| Cloud | Identities | Credentials | Read APIs |
|---|---|---|---|
| AWS | IAM users | access keys: id, status, created, last used | `ListUsers`, `ListAccessKeys`, `GetAccessKeyLastUsed` |
| Azure | service principals / app registrations | client secrets and certificates: id, end date | Microsoft Graph `applications`, `servicePrincipals` |
| GCP | service accounts | user-managed keys: id, valid-after, valid-before | IAM `serviceAccounts.list`, `serviceAccounts.keys.list` |

OCI is left out of v1: the card promise is "AWS, Azure, GCP" and OCI API keys are a fourth
code path for no extra story.

The API names above come from the providers' documentation, not from this repo, and have not
been exercised here.

## Rules that carry over from unmanaged VMs

These are the parts of the VM feature that were hard-won; copy them rather than rediscover
them.

1. **A separate route, not a flag on an existing listing.** `/unmanaged` exists so nothing
   downstream mistakes a discovered row for one the dashboard built. Identity rows get their
   own route for the same reason.
2. **Off by default behind its own flag** (`cloud_identity_discovery_enabled`), declared the
   way `cloud_unmanaged_discovery_enabled` is: `config.py`, `feature_flags.flags()`,
   `feature_map()`, the Settings integrations list and `api/setup.py`. The flag-off answer is
   a **404**, not a 403.
3. **No action path exists.** v1 has no delete, rotate, disable or deactivate. As with
   destroy on a discovered VM, the guarantee is that nothing resolves into such a call, not
   that a button is hidden.
4. **No key material, ever.** Store and return ids, dates and status. AWS never returns a
   secret key after creation and the other two do not either, but the rule is also a
   test: no field in a row may be a secret, and the cache holds only that shape.
5. **Ownership answers 404**, per `api_ownership_guard_404_convention`. Discovered rows are
   admin-only. Unlike VMs there is no `workgroup` tag to let a non-admin see one; do not
   invent that.
6. **Short TTL through `cache_service`.** IAM and Graph listings grow with the estate, not
   with what was deployed, so a long TTL serves a large stale answer.

## Authorisation and RBAC

**No new scope.** Admin-only, on the existing admin role, exactly as the VM feature treats a
row with no workgroup. Adding a scope to the catalogue silently revokes existing grants
(`permission_catalog_expansion`), which is a cost out of proportion to a read-only listing.

## What each cloud will actually need

This is the real risk, so it is stated plainly:

- **AWS:** the dashboard's identity needs `iam:ListUsers`, `iam:ListAccessKeys` and
  `iam:GetAccessKeyLastUsed`. `ReadOnlyAccess` has them; a narrower custom role may not.
  IAM calls are free. Cost Explorer is the untaggable, billed API
  (`cloud_cost_guardrails`), so keep the two apart.
- **Azure:** Graph needs an **application permission with admin consent**
  (`Application.Read.All` or `Directory.Read.All`). The dashboard's registration is
  ARM-scoped and does not have it by default; `service_principal_object_id` already degrades
  to "" for that reason. Discovery must do the same: a 401/403 becomes "needs Graph consent"
  in the response, never an empty list. An empty 200 that means "no permission" is the
  `azure_list_empty_200_no_role` trap.
- **GCP:** `iam.serviceAccounts.list` and `iam.serviceAccountKeys.list`, for example
  `roles/iam.securityReviewer`. Listing is per project, so which projects are in scope has
  to be a setting rather than whatever the identity can reach.

In all three, distinguish **no data**, **no permission** and **provider error** in the
payload. Reporting "0 risky keys" when the call was refused would be the worst possible
demo.

## Is it managed?

The row's `managed` field is the point. For v1 it means one thing the dashboard can know:
**the identity or key was created by this dashboard** (its own tag or naming, the same
dashboard-managed test the VM feature uses). That excludes the dashboard's own federation
role and the keys it mints for Cloud SQL functional accounts (`clouddb_gcp_functional_accounts`),
which would otherwise be listed as findings against the tool that made them.

Whether a key is held in **Password Safe** is a separate question, and v1 does not answer it.
See slice 3.

## Slicing

| Slice | What | Needs |
|---|---|---|
| 1. AWS | `services/cloud_identity_discovery.py` (pure policy: partition, age buckets, managed test), the AWS lister, the route, the flag | Nothing new. Testable on dicts like `unmanaged_vms` |
| 2. Azure and GCP | The other two listers, with the permission-state payload | Graph consent; a GCP project list |
| 3. Onboarding | Offer to register a discovered key as a managed account in Password Safe | See below. Do not start it before the open question is answered |
| 4. Cards | One demo card, one POV card | Slices 1 and 2 merged, run once for real |

### Slices 1 and 2 as built

Slice 1 (AWS) is merged. Slice 2 adds `GET /api/azure/identities` and `GET /api/gcp/identities`
on the same flag, admin gate and 60-second cache. What differs from AWS, and was decided
rather than discovered:

- **No last-use date.** Graph application credentials and GCP service-account keys carry
  none in their listing APIs. Those rows set `last_use_known` false, so the risk word is
  judged on age alone. Saying "unused" about them would be a claim nobody checked.
- **Expiry is a column.** Azure secrets, certificates and GCP keys have an end date, so a
  row gains `expires`; AWS rows leave it empty.
- **Azure is the application registration**, not the service principal, and covers client
  secrets and certificates. Refusal (401/403) is `no_permission` and names
  `Application.Read.All`.
- **GCP covers the one configured project** (`gcp_project_id`) and `USER_MANAGED` keys.
  A wider scope has to be a setting; it is not "whatever the identity can reach".
- **Managed is mostly "no".** Nothing here writes a tag onto an Azure app registration, and
  the dashboard mints GCP keys on existing accounts without marking them, so those rows read
  as unmanaged. That includes the keys it mints for Cloud SQL functional accounts, which will
  show as findings until the mint is changed to leave a marker. Failing towards unmanaged is
  the safe direction, but it is a known false positive.

The page is `/identities` ("Cloud credentials" in the Admin nav group): one card per cloud, reading the three routes through `API.get`, showing the three states as three different banners. It has no button that changes anything, and a transport failure is shown as an error, never as an empty list.

None of this has run against a real tenant. The Graph and IAM calls follow the providers'
documentation and are tested on dicts only.

Slice 1 alone makes a showable AWS demo. Ship it before designing the rest against listing
code that may change.

### Slice 3 is the hard one

"Discover and **onboard**" is what an evaluator asks for, and it is not a listing problem. A
discovered AWS access key can only be brought under management through a Password Safe
platform or plugin that can verify and rotate it, and this note has not established that one
exists in the tenants the dashboard targets. Cloud DB onboarding creates a functional account
on a platform through `ps_api_service.create_functional_account_on_platform`, but that
creates the *login for rotating a database*, not a managed account for an arbitrary IAM key.
Until a rotating platform is confirmed, the honest v1 stops at "here is the list, and here is
what is not under management", and a card must say that rather than imply an onboarding
button.

## Cards, once built

- **Demo:** under a security or iamops persona, *"The keys nobody rotated"*: the discovered
  list sorted by age and last use. `requires_flags=("cloud_identity_discovery_enabled",)`,
  `requires_clouds=("aws", "azure", "gcp")`. No product requirement, no onboarding claim.
- **POV:** a card in the group matching whichever product holds the follow-up. Hold it back
  until slice 3 exists; a POV card must be something a presenter can run end to end.

## What to test

Standalone, as the existing guards run (`python tests/<file>.py`):

- the pure policy on dicts: partition, age buckets, the dashboard-managed exclusion;
- the flag ships off, is in `flags()` and `feature_map()`, and the flag-off route is a 404;
- **no row field or cached value is a secret** (the key-material rule as a test);
- a 401/403 from any cloud yields the permission state, never an empty success;
- no route in the module deletes, rotates or disables anything;
- the card ids are unique across the POV and demo registries, as `test_pov_use_cases` checks.

## Open questions

1. Is there a Password Safe platform that verifies and rotates an AWS access key, an Entra
   client secret and a GCP service-account key in the tenants this targets? It decides
   whether slice 3 exists.
2. Do the dashboard's real identities hold the read permissions above, or does each cloud
   need a documented policy change first? Nothing here has been run against a live account.
3. Should GCP scope come from a setting or from the projects the dashboard already knows?
4. Is Entra's `last sign-in` for a service principal reachable with the same Graph
   permission? Without it, Azure has an age but no last-used, and the "dormant" story is
   weaker there than on AWS.
