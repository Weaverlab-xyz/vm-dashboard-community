# Identity providers

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to browse users and groups in Entra ID, Okta, PingOne, Google Workspace, Keycloak or AWS IAM Identity Center from the dashboard, or change group membership there.

Part of [Directories](../directories.md).

This page is about **managing** an identity provider's users and groups. To have people
**sign in** to the dashboard through one, see [OIDC and single sign-on](../../platform/oidc.md).

**Register identity provider** adds a Microsoft Entra ID tenant, an Okta org, a
PingOne environment, a Google Workspace domain, a Keycloak realm or an AWS IAM Identity Center
identity store. These are not domains a server joins. They are where users and
groups live, and where Entitle and Password Safe grant access. Once one is registered you
can:

- **browse** its users and groups, search them by prefix, and see who is in a group and
  which groups a user is in;
- **add or remove** a user in a group, once **writes** are turned on for that directory.

The dashboard calls the provider's API itself; no agent is involved.

## Registering a provider

Registration signs in and reads one user and one group **before** anything is saved. A
wrong secret, a missing permission or an unconsented app fails the dialog, so a
registered row is one that worked at least once.

The secret is never stored. The credential field takes either:

- a **vault reference**, such as `bt_safe://Dashboard/okta-api-token`, `aws_sm://…`,
  `azure_kv://…` or `gcp_sm://…`; or
- a **Password Safe managed account**. It is checked out on first use, and the resulting
  token is held in memory only until it expires (15 minutes at most for an Okta API
  token, and never longer than the Password Safe request).

Pasting the secret itself is refused.

| Provider | What you enter | Sign-in |
|---|---|---|
| Entra ID | Tenant id, client id | Client secret, or the **dashboard's Azure identity** (the tenant is then read from its token) |
| Okta | Org URL, `https://<org>.okta.com` | API token, or an API Services app with a private key (client id and key id) |
| PingOne | Region (`com`, `eu`, `ca`, `asia`, `com.au`, `sg`), environment id, client id | Client secret of a worker app |
| Google Workspace | Primary domain (`example.com`), the admin email to act as; for keyless, the delegated service account's email | A service account with domain-wide delegation: its JSON key, or **keyless** through the dashboard's own GCP identity |
| Keycloak | Server URL (`https://sso.example.com`), realm name, client id | Client secret of a confidential client with service accounts on |
| AWS IAM Identity Center | Region; the identity store id (`d-…`) only when the region has more than one instance | The **dashboard's AWS identity**; no credential is entered. Read-only |

The Okta URL must be the org's own `okta.com`, `oktapreview.com`, `okta-emea.com` or
`okta-gov.com` address. The management API is served there even when the org has a
custom sign-in domain, and pinning it stops the dashboard being pointed at an internal
host.

## The permissions each provider needs

| Provider | To browse | To change membership |
|---|---|---|
| Entra ID | Graph **application** permissions `User.Read.All` and `Group.Read.All`, admin-consented | add `GroupMember.ReadWrite.All` |
| Okta, API token | the token acts as the admin who made it: give it to a read-only admin | that admin also needs Group Membership Admin (or higher) |
| Okta, API Services app | grant `okta.users.read` and `okta.groups.read` | also grant `okta.groups.manage`, which is requested only while writes are on. Turn off **Require DPoP**; the dashboard does not send DPoP proofs |
| PingOne | worker app with the **Identity Data Read Only** role | **Identity Data Admin** |
| Google Workspace | delegate `admin.directory.user.readonly` and `admin.directory.group.readonly`; the admin it acts as needs a role that can read users and groups | also delegate `admin.directory.group.member`, which is requested only while writes are on; the admin also needs a role that can manage group members |
| Keycloak | the client's service account needs the `realm-management` role `view-users`; on Keycloak 26.8 or later the client also needs the `kc-admin-api` client scope as a Default scope | also assign `manage-users`. **Test** says whether the client has it |
| AWS IAM Identity Center | the dashboard's AWS identity needs `sso:ListInstances` and `identitystore:ListUsers`, `ListGroups`, `DescribeUser`, `DescribeGroup`, `ListGroupMemberships` and `ListGroupMembershipsForMember` | not available: it is read-only |

To see Entra Connect sync freshness on [Directory health](health.md), an Entra app
also needs `Organization.Read.All`. It is optional; nothing else uses it.

**Test** on the directory's row signs in afresh. For Entra ID it lists any Graph
permission the app is missing, for browsing and for writes separately.

## Changing group membership

Writes are **off** when a directory is registered unless you tick the box, and **Allow
writes** / **Make read-only** on the row changes it later. With writes on, the browse
dialog offers **Add** and **Remove** on a group's members. Each one asks for
confirmation and names the directory, and each one is written to the audit log
(`directory_member_add` / `directory_member_remove`) with the tenant, group and user ids.

Some groups are refused whatever the setting, because their membership is not the
provider API's to change:

- **Entra ID:** dynamic groups, groups synced from on-premises AD, role-assignable
  groups, and distribution lists or mail-enabled security groups (Exchange owns those).
- **Okta:** app and directory groups (`APP_GROUP`), and the built-in Everyone group.
- **PingOne:** dynamic groups.
- **Google Workspace:** none by the dashboard. The Directory API does not mark a group
  as owned elsewhere, so a group Google will not change, such as a dynamic group, is
  refused by Google, and its message is shown.
- **Keycloak:** none by the dashboard. Keycloak's group data does not say whether a
  federation mapper (LDAP, for example) owns a group, so such a group is refused by
  Keycloak, and its message is shown.
- **AWS IAM Identity Center:** every group. It is registered read-only, and writes cannot
  be turned on for it.

The dashboard does **not** create, disable or delete users, reset passwords, or create
groups. Unregistering a provider only forgets it.

## Google Workspace

**Tested against a mocked API only.** The dashboard's tests cover the sign-in, search,
paging and refusals against a stand-in for Google's API. Nobody has run it against a
real Workspace tenant yet, so treat the first registration as the real test, and tell
us what it says.

It reads users and groups through the Admin SDK Directory API with a **service account
that has domain-wide delegation**. The dashboard sends Google a signed token request
naming an admin to act as, and Google answers with a token for that admin. The request
is signed one of two ways:

- **Service account key:** the dashboard signs it with the service account's JSON key,
  which you keep in a vault or Password Safe.
- **Keyless:** no key is stored. The dashboard's own GCP identity, the one it already
  uses for GCP (a configured key, workload identity federation, or the machine's
  default credentials), asks Google's IAM Credentials API to sign as the service
  account. The key never leaves Google.

**Domain-wide delegation is powerful.** The service account can act as that admin for
every scope the delegation grants, and the delegation is not limited to this dashboard.
So:

- delegate **only** the scopes the dashboard asks for:
  - `https://www.googleapis.com/auth/admin.directory.user.readonly`
  - `https://www.googleapis.com/auth/admin.directory.group.readonly`
  - `https://www.googleapis.com/auth/admin.directory.group.member`, only if you will turn
    writes on. The dashboard requests it only while writes are on;
- make the admin a **dedicated account** with a custom role that can only read users and
  groups (and, for writes, manage group members), not a super admin;
- prefer **keyless** where the dashboard has a GCP identity. Otherwise keep the JSON key
  in a vault or Password Safe, and rotate it like any other secret.

To set it up:

1. In a Google Cloud project, create a service account. Enable the **Admin SDK API** in
   that project. For the key mode, create a **JSON key** for the service account. For
   keyless, create no key. Instead, enable the **IAM Service Account Credentials API**
   and grant the dashboard's GCP identity **Service Account Token Creator**
   (`roles/iam.serviceAccountTokenCreator`) on the service account.
2. In the Google Admin console, open **Security → Access and data control → API controls →
   Manage domain-wide delegation** and add the service account's **client id** (the
   number on its details page) with the scopes above: the two read scopes, and the
   member scope too if you will turn writes on.
3. Create the admin to act as, and give it the custom role.
4. Key mode only: store the JSON key, the whole file as one value, in a vault (for
   example `gcp_sm://…` or `bt_safe://…`) or as a Password Safe managed account's
   password.
5. Under **Register identity provider**, choose **Google Workspace**. Enter the primary
   domain and the admin's email. Then either choose **Service account key** and give
   the key's reference, or choose **Dashboard's GCP identity (keyless)** and give the
   service account's email.

The dashboard always calls `oauth2.googleapis.com` for tokens,
`iamcredentials.googleapis.com` for keyless signing and `admin.googleapis.com` for the
API. It ignores any other address in the key file. The domain you enter only names
the tenant on the page; it is never called.

If registration or **Test** fails with a message about domain-wide delegation, the client
id or the scopes in step 2 do not match. Google refuses the whole sign-in when one
requested scope is not delegated, so turning **writes** on before delegating
`admin.directory.group.member` makes every call fail until you delegate it or turn writes
off again. The scopes must be added exactly as written above. If a
keyless registration says the dashboard cannot sign as the service account, the Token
Creator grant or the IAM Credentials API from step 1 is missing.

It is unconfirmed whether Cloud Identity Free tenants serve the same API in the same way.

## Keycloak

This was run against a real Keycloak 26.8.3 server. Sign-in, paging, search, nested
groups, members, a user's groups, adding and removing a member, and the wrong-secret,
wrong-realm and missing-role errors all behaved as described here. Older versions have
not been tried.

To set it up, in the realm you want to browse:

1. Create a client with **Client authentication** on and **Service accounts roles** on.
   Turn off the other flows.
2. On the client's **Service account roles** tab, assign the `realm-management` client
   role `view-users`. It brings `query-users` and `query-groups` with it. To allow
   membership changes, also assign `manage-users`. **Test** on the row reads the
   client's roles from its token and says whether `manage-users` is there.
3. On Keycloak **26.8 or later**, open the client's **Client scopes** tab and add the
   built-in `kc-admin-api` scope as a **Default** scope. From 26.8 the Admin API only
   accepts tokens whose audience names it, and only that scope adds it. Without it,
   sign-in works but every read fails with HTTP 401, and the error says to add the scope.
4. Store the client secret in a vault or Password Safe.
5. Under **Register identity provider**, choose **Keycloak**. Enter:
   - the **server URL**, such as `https://sso.example.com`. Add `/auth` only if the
     server still uses that old path;
   - the **realm** name exactly as it is written, because realm names are case-sensitive;
   - the **client id**, and the secret's reference.

The server URL must use HTTPS, and it cannot be a loopback, link-local or metadata
address. Keycloak is self-hosted, so the dashboard cannot pin it to one vendor domain the
way it does for Okta. It can still keep the URL off the dashboard's own machine.

The group list shows a realm's **top-level** groups. A search finds groups at any depth.
Every group is named by its path, such as `/Engineering/Platform`. Search matches the
start of a name, username or email address.

Keycloak answers an add or a remove the same way whether or not anything changed. So
before each change the dashboard reads the user's groups, and reports **no change**
when the user was already in the group (for an add) or not in it (for a remove).

## AWS IAM Identity Center

Identity Center's identity store is registered **read-only**. You can browse its users and
groups, see a group's members and a user's groups, but not add or remove anyone: change
membership in Identity Center, or in the directory it syncs from (Entra ID, Okta and so on).
The **Allow writes** toggle is not offered, and the API refuses to turn writes on.

No credential is entered. The calls are signed with the **dashboard's own AWS identity**,
the one the rest of the AWS pages use, and go only to the region on the row. That identity
must be in the organisation's management account or a delegated administrator account,
and needs the `identitystore` permissions in the table above.

To set it up:

1. Give the dashboard's AWS identity `sso:ListInstances` and the six `identitystore` read
   actions.
2. Under **Register identity provider**, choose **AWS IAM Identity Center**. Enter the
   **region** Identity Center was enabled in. Left blank, it is the region set on the
   [IAM Identity Center](../identity-center.md) page, or else the dashboard's AWS region.
3. Leave the **identity store id** blank: registration reads it from the region's
   instance. Enter it only when the region has more than one instance; registration
   then checks it is one of them.

Registration is refused, with the reason, when no instance is visible. That is what AWS
answers from an account that is not the management or delegated administrator account,
or from the wrong region.

The Identity Store API has no prefix or free-text search. A search here matches a user's
**user name** or a group's **display name** exactly, including case.

**Unverified:** the calls follow AWS's documentation and are tested against fakes only.
Nothing has run against a real organisation.

## Entitle

**Entitle** on the row pins the Entitle integration that syncs this directory. Pinning is
only a label: nothing is created or changed in Entitle. Once a directory is pinned,
**Virtual app** creates an Entitle virtual application over its synced groups, giving them
clear role names and approval tiers. Nothing is created in the directory. See
[Entitle virtual applications](../../beyondtrust/entitle/virtual-apps.md). The
same button works on Active Directory and LDAP rows.
