# HashiCorp Vault (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you keep secrets in HashiCorp Vault (or OpenBao) and want the dashboard to read them through `vault://` references instead of storing them itself.

**Preview.** Off by default (`vault_enabled`). Turn it on under Settings → Preview features →
*HashiCorp Vault*, then **Configure** it.

**Read-only for now.** A `vault://` reference resolves wherever the dashboard takes a secret
reference: a Settings key, a directory credential, a workstream's PRA credential. The
dashboard does not write to Vault yet. Vault is not offered as the storage backend or a
migration target on the Secrets page, and the API refuses it as either.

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
every read. Short-lived cloud credentials from Vault are a separate, planned feature that
uses the dashboard's shared lease store instead.

## Set it up

1. **Write a policy** that reads only what the dashboard needs. For KV version 2, a read on
   the path's `data/` form, plus `metadata/` for the age check:

   ```hcl
   path "secret/data/dashboard/*"     { capabilities = ["read"] }
   path "secret/metadata/dashboard/*" { capabilities = ["read"] }
   ```

   Keep the built-in `default` policy on the token (it is there unless the token was created
   with `-no-default-policy`); the mount lookup and **Test** both rely on it.
2. **Choose a sign-in method.**
   - **Token:** a periodic token is the usual choice:
     `vault token create -policy=dashboard-read -period=24h`.
   - **AppRole:** create a role with the policy and **no secret-ID use limit**
     (`secret_id_num_uses=0`), since the dashboard signs in again each time its token's lease
     ends. Note the role ID and generate a secret ID.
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
- the API refusing Vault as a storage backend or migration target.

Not checked: **namespaces**. They are a Vault Enterprise feature; the open-source server
ignores the header, so only that the header is sent has been tested. **OpenBao** uses the
same API but has not been run. Vault has been licensed under the Business Source License
since version 1.14; OpenBao is the open-source fork.
