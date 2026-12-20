# HashiCorp Vault (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you keep secrets in HashiCorp Vault (or OpenBao) and want the dashboard to read them through `vault://` references, or to keep its own secrets there instead of in its database, signing in with a token, AppRole or its own SPIFFE identity.

**Preview.** Off by default (`vault_enabled`). Turn it on under Settings → Preview features →
*HashiCorp Vault*, then **Configure** it.

Vault is used three ways:

- **References.** A `vault://` reference resolves wherever the dashboard takes a secret
  reference: a Settings key, a directory credential, a workstream's PRA credential.
- **A secrets backend.** On the Secrets page, Vault can be the place new secrets are
  written, a migration target for the secrets the dashboard stores, and a store whose
  secrets are listed, edited and deleted there. See [Vault as the secrets
  backend](#vault-as-the-secrets-backend).
- **A credential issuer.** Vault's AWS and Azure secrets engines can issue the short-lived
  cloud credentials the dashboard leases, in place of Workload Credentials. See [Dynamic AWS
  and Azure credentials](#dynamic-aws-and-azure-credentials).

## The reference

```
vault://[<registered-vault-id>/]<path>[#<field>]
```

- **`<path>`** is the full path the Vault CLI takes, mount included: `secret/app/db`,
  `team/kv/app`, `kv1/legacy`. The dashboard finds the mount by asking Vault
  (`sys/internal/ui/mounts/<path>`), the way `vault kv get` does, so a nested mount needs no
  setting.
- **`#<field>`** picks one key of the secret: `vault://secret/app/db#password`. Without it,
  the whole secret comes back as JSON, `{"username": "app", "password": "…"}`.
- **`<registered-vault-id>/`** routes the read to another Vault server registered on the
  Secrets page (**Vaults**, backend `vault`, the endpoint is its address). It uses the same
  sign-in, and can be scoped to one workstream like any other registered vault.

KV version 1 and version 2 mounts are both read. A version 2 secret is dated from its
metadata, so the Secrets page's age check uses the time it really last changed. A version 1
secret has no date, so the dashboard falls back to when the reference was saved.

### Only KV is read

A reference whose path is on any other engine is refused before anything is read, with a
message that names the engine:

> dbcreds/creds/app is on a database engine at dbcreds/, not a KV store.

This is on purpose. The dashboard resolves a reference each time it needs the value, and a
credential engine (AWS, Azure, database, PKI, …) issues, and may bill, a new credential on
every read. Short-lived cloud credentials from Vault are issued through the dashboard's
shared lease store instead: see [Dynamic AWS and Azure credentials](#dynamic-aws-and-azure-credentials).

## Set it up

1. **Write a policy** that allows only what the dashboard needs. To read, for KV version 2:
   read on the path's `data/` form, plus `metadata/` for the age check:

   ```hcl
   path "secret/data/dashboard/*"     { capabilities = ["read"] }
   path "secret/metadata/dashboard/*" { capabilities = ["read"] }
   ```

   To use Vault as the secrets backend as well, the policy also writes, lists and deletes
   under the path for new secrets:

   ```hcl
   path "secret/data/dashboard/*"     { capabilities = ["create", "read", "update"] }
   path "secret/metadata/dashboard"   { capabilities = ["list"] }
   path "secret/metadata/dashboard/*" { capabilities = ["read", "list", "delete"] }
   ```

   On a KV version 1 mount there is no `data/` or `metadata/`: grant the same capabilities
   on `kv1/dashboard/*` itself, and `list` on `kv1/dashboard`.

   Keep the built-in `default` policy on the token (it is there unless the token was created
   with `-no-default-policy`); the mount lookup and **Test** both rely on it.
2. **Choose a sign-in method.**
   - **Token:** a periodic token is the usual choice:
     `vault token create -policy=dashboard-read -period=24h`.
   - **AppRole:** create a role with the policy and **no secret-ID use limit**
     (`secret_id_num_uses=0`), since the dashboard signs in again each time its token's lease
     ends. Note the role ID and generate a secret ID.
   - **The dashboard's SPIFFE identity**, which stores nothing: see
     [Keyless sign-in](#keyless-sign-in-the-dashboards-spiffe-identity).
3. In Settings → Preview features → *HashiCorp Vault* → **Configure**, enter:
   - **Vault address**, such as `https://vault.example.com:8200`. HTTPS only; it may not be
     this machine, a link-local address or an unroutable one. A private address is fine.
   - **Namespace**, only on Vault Enterprise or HCP Vault.
   - **CA certificate**, a PEM, when Vault's certificate is signed by a private CA. It is
     added to the system bundle; verification is never turned off.
   - The **token**, or the **AppRole mount**, **role ID** and **secret ID**. Secrets are
     stored encrypted and never shown again; leave a box blank to keep the stored value.
4. **Save**, then press **Test connection**. It signs in, looks the token up and reports
   its policies and expiry, without reading a secret. A root token is accepted but flagged.
5. Use a reference: paste `vault://secret/dashboard/db#password` where the dashboard takes a
   secret reference.

The token and the AppRole secret ID may themselves be references into another backend
(`aws_sm://…`, `bt_safe://…`), but not `vault://` ones: that would ask Vault for the key to
Vault, and the save and every read refuse it.

## Keyless sign-in: the dashboard's SPIFFE identity

With **Sign in with** set to *The dashboard's SPIFFE identity*, nothing is stored. The
dashboard keeps a short-lived JWT-SVID for Vault, `vault.jwt`, beside the ones it keeps for
the clouds ([the dashboard's own identity](../platform/oidc/dashboard-identity.md)), and
logs in with it to Vault's **JWT auth method**. Vault checks the token against the keys
the dashboard publishes at its issuer.

1. **Turn on the identity** under Settings → Integrations → Platform → *SPIFFE and SPIRE* →
   **Give the dashboard its own SPIFFE identity**, and tick **HashiCorp Vault**. Note the
   **issuer** and the dashboard's **SPIFFE ID** (`spiffe://<trust domain>/dashboard`)
   from that panel.
2. **Enable and configure the JWT auth method in Vault**, pointed at the issuer. Vault fetches
   `<issuer>/.well-known/openid-configuration` and the keys it names, so it must be able to
   reach the issuer; add `oidc_discovery_ca_pem=@ca.pem` when the issuer's certificate is
   from a private CA:

   ```bash
   vault auth enable jwt
   vault write auth/jwt/config \
       oidc_discovery_url="https://agents.example.com/spiffe" \
       bound_issuer="https://agents.example.com/spiffe"
   ```
3. **Create a role** that accepts only the dashboard's own subject and this audience, with
   the policy from above. The audience is the **JWT audience** on the Vault panel; left blank
   it is the Vault address, exactly as entered there:

   ```bash
   vault write auth/jwt/role/dashboard \
       role_type=jwt user_claim=sub \
       bound_subject="spiffe://example.org/dashboard" \
       bound_audiences="https://vault.example.com:8200" \
       token_policies=dashboard-write token_ttl=1h
   ```

   Bind the exact subject, never a pattern over the trust domain: remote agents and
   service-account workloads share it (see
   [pin the subject](../platform/oidc/dashboard-identity.md#pin-the-subject-never-the-trust-domain)).
4. In Settings → Preview features → *HashiCorp Vault* → **Configure**, set **Sign in with**
   to *The dashboard's SPIFFE identity*, the **JWT mount** (`jwt`) and **role**
   (`dashboard`), and the **JWT audience** if you chose one. **Save**, then **Test
   connection**.

The dashboard reads `vault.jwt` afresh at each sign-in and keeps the Vault token it gets
until shortly before its lease ends; a 403 signs in once more. The worker reads the same file,
so jobs that resolve a `vault://` reference sign in the same way.

Nothing is stored, so in this mode the Vault token and the AppRole secret ID are no
longer kept out of a migration into Vault (see below).

## Vault as the secrets backend

Turn the preview on and configure it as above, then on the Secrets page choose **HashiCorp
Vault** as the backend and set **Path for new secrets**: a KV mount and a folder,
`secret/dashboard` by default. The path is checked when you save: it must start with a
mount and contain only letters, digits and `_ . -` between the slashes.

- **Writing.** Each secret the dashboard stores becomes its own Vault secret,
  `<path>/<key>`, with the value in one field, `value`, and its reference is
  `vault://<path>/<key>#value`. A KV version 2 write uses check-and-set, so a secret that
  changed in Vault after the dashboard read it is not overwritten; the save fails and asks
  you to try again.
- **What it will overwrite.** Writing the same key again (an adapter paired a second time,
  say) replaces the value; on KV version 2 the old value stays as an earlier version. A
  secret already at that path with any other fields is someone else's, and the write is
  refused rather than replacing it. So is a secret whose latest version was deleted:
  undelete it or delete it permanently first.
- **Migrating.** Choose Vault as the target on the Secrets page's migration form. The secret
  is written as above and the setting is replaced with its reference. Running a migration
  again with the same value is harmless.
- **Listing and editing.** The Secrets page lists the secrets under the path, folders
  included (up to six levels and 500 secrets). Editing a secret with a `#field` reference
  changes only that field; editing a whole secret takes a JSON object of fields.
- **Deleting** removes the secret and, on KV version 2, every version of it (the metadata
  delete, `vault kv metadata delete`). Deleting a `#field` reference is refused when the
  secret holds other fields, since that would delete those too; delete the fields in Vault,
  or the whole secret. A secret that is already gone counts as deleted.

The **Vault token** and the **AppRole secret ID** cannot be migrated into Vault while
the dashboard signs in with them: stored there, it could never read them. Keep them in the
database or another backend. With the SPIFFE identity, nothing reads them, so they migrate
like any other secret.

## Dynamic AWS and Azure credentials

Vault's **AWS** and **Azure secrets engines** can give the dashboard short-lived cloud
credentials, in place of a stored access key or client secret. Vault is then the
**issuer** of the dashboard's cloud leases, the role BeyondTrust Workload Credentials
plays on [that page](../beyondtrust/workload-credentials.md): the same lease store, one
credential per cloud and purpose shared by the app and the worker, issued again only
when it is due (at half its lifetime, `wlc_refresh_margin_pct`) and handed to boto3,
the Azure SDK, Terraform and Packer exactly as a Workload Credentials lease is. A failed
issue backs off, and saving the Vault panel clears the backoff.

A cloud has **one issuer**. With Workload Credentials on for a cloud, it wins, and the
Vault panel refuses to turn Vault on for that cloud until Workload Credentials is turned
off for it.

1. **Enable and configure the engine** in Vault, with credentials that can create what
   it issues. AWS:

   ```bash
   vault secrets enable aws
   vault write aws/config/root access_key=… secret_key=… region=us-east-1
   vault write aws/roles/dashboard-sts credential_type=assumed_role \
       role_arns=arn:aws:iam::123456789012:role/vm-dashboard default_sts_ttl=1h
   ```

   Only `assumed_role` and `federation_token` roles are used: their credential carries a
   session token and expires by itself. An `iam_user` role creates an IAM user per issue,
   whose key takes seconds to work; the dashboard revokes such a credential at once and
   refuses the role. Azure:

   ```bash
   vault secrets enable azure
   vault write azure/config subscription_id=… tenant_id=… client_id=… client_secret=…
   vault write azure/roles/dashboard-sp ttl=1h \
       azure_roles='[{"role_name": "Contributor", "scope": "/subscriptions/…"}]'
   ```

   Vault does not return the tenant with an Azure credential, so the dashboard uses the
   **tenant ID** from its own Azure settings; set it there.
2. **Allow the dashboard's Vault policy** to issue and revoke:

   ```hcl
   path "aws/creds/dashboard-sts"  { capabilities = ["read"] }
   path "azure/creds/dashboard-sp" { capabilities = ["read"] }
   path "sys/leases/revoke"        { capabilities = ["update"] }
   ```
3. On the Vault panel, under **Dynamic cloud credentials**, tick the cloud and set its
   **mount** and **role**. An optional **read-only role** gives everyday calls a
   credential of their own, and the role above is then used only inside jobs, as the
   read-only dynamic secret does on Workload Credentials.

When a credential is replaced, the dashboard revokes the old lease in Vault
(`sys/leases/revoke`), which deletes the Azure secret behind it at once instead of at the
end of its TTL. An AWS STS lease has nothing to delete and revokes cleanly. A lease id is
kept with the credential it belongs to, so a lease issued by Workload Credentials before a
cloud moved to Vault is still released there.

The lease state is in `GET /api/secrets/credential-sources`, whose `issuer` says `vault`
or `wlc` for each cloud.

## When it does not work

| Message | What to do |
|---|---|
| *presented a certificate this dashboard does not trust* | Paste the CA certificate that signed Vault's certificate into **CA certificate**. |
| *Looking up the token was refused (HTTP 403) … invalid token* | The token is wrong, revoked or expired. Create a new one. |
| *the AppRole sign-in was refused … invalid role or secret ID* | The role ID or secret ID is wrong, the secret ID has expired or was used up, or a CIDR binding excludes the dashboard's address. |
| *finding the mount for … was refused (HTTP 403)* | The token has no policy on that path. Vault answers the mount lookup only for paths the token can use. |
| *Reading … was refused (HTTP 403)* | The policy allows the path's mount but not this secret; for KV version 2 the rule must name `<mount>/data/<path>`. |
| *… is on a … engine, not a KV store* | The path is not on a KV mount. Only KV secrets are read (see above). |
| *the latest version of … has been deleted* | Undelete it in Vault (`vault kv undelete`), or point the reference at another secret. |
| *Writing … was refused (HTTP 403)* | The policy needs `create` and `update` on the path's `data/` form (see the write policy above). |
| *Deleting … was refused (HTTP 403)* | The policy needs `delete` on the path's `metadata/` form for KV version 2, or on the path for version 1. |
| *already exists in Vault with other fields* | A secret not written by the dashboard is at that path. Move it, or change **Path for new secrets**. |
| *changed in Vault after the dashboard read it* | Someone else wrote the secret in the meantime. Reload and try again. |
| *there is no SPIFFE token at …/vault.jwt yet* | The identity is off, the Vault audience is not ticked, or minting failed: the SPIFFE and SPIRE panel shows which. |
| *the JWT sign-in was refused* | The role's `bound_subject` or `bound_audiences` does not match the token, or Vault cannot fetch the issuer's keys (its error says which). |
| *… is a … engine, not Vault's AWS secrets engine* | The mount is not where the AWS (or Azure) engine is enabled. Set the mount. |
| *issued a credential with no session token, so it is an iam_user role* | Use an `assumed_role` or `federation_token` role. The IAM user it created was revoked. |
| *issuing a credential from … was refused (HTTP 403)* | The policy needs `read` on `<mount>/creds/<role>`. |
| *revoking a lease was refused (HTTP 403)* | The policy needs `update` on `sys/leases/revoke`. Until then an old Azure secret lives to the end of its TTL. |
| *Vault does not return the Azure tenant* | Set the tenant ID in the dashboard's Azure settings. |
| *is a preview feature and is turned off* | Turn the preview on under Settings → Preview features. |

A reference that fails to resolve gives an empty value, as with every backend, and the
reason is in the application log.

## What has been checked

These ran against a real **Vault 2.2.2** server (a dev-mode server with a TLS listener):
- token and AppRole sign-in, including signing in again after the token was revoked;
- KV version 1 and version 2 reads, a nested mount, a single field, the whole secret;
- the dates from KV version 2 metadata;
- the refusals: a missing field, a missing secret, a deleted version, a path outside the
  policy, a token with only the `default` policy, a bad token, a bad secret ID, a database
  and a TOTP engine;
- an untrusted certificate, then the CA certificate setting;
- a second registered Vault;
- writing, replacing, listing, editing and deleting secrets with a token and with AppRole,
  on KV version 1 and version 2, and the refusals: a secret with other fields, a deleted
  version, a stale check-and-set, a write and a delete outside the policy;
- JWT sign-in with Vault's JWT auth method, which fetched the discovery document and keys
  over HTTPS (with `oidc_discovery_ca_pem`) from a test issuer serving them in the dashboard's
  own shape; reads, writes, listing and deleting with the token it gave; signing in again
  after that token was revoked; and Vault's refusals of a wrong subject, an audience the role
  does not bind, a key not in the published set, an expired token and a missing role. The
  token was signed by a test key rather than minted by the dashboard's SPIRE server, which
  is the path the other audiences already use.

Dynamic credentials were run against a **mock** of the AWS and Azure engines only, in the
responses' documented shape; there were no cloud accounts to issue from. Against the real
Vault server: the engine check (an AWS engine enabled, and a KV mount refused as one); an
issue from an AWS engine with no AWS account behind it, whose error is passed through and
backs the lease off; a policy without `read` on the role, and one without `update` on
`sys/leases/revoke`; and revoking a real lease (a PKI certificate's, as no cloud lease
could be had), which Vault then no longer knows.

Not checked: **namespaces**. They are a Vault Enterprise feature; the open-source server
ignores the header, so only that the header is sent has been tested. **OpenBao** uses the
same API but has not been run. Vault has been licensed under the Business Source License
since version 1.14; OpenBao is the open-source fork.
