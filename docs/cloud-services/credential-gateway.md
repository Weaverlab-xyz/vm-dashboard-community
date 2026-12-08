# Credential Gateway

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want pipelines, playbooks or scripts to use a credential held in Workload Credentials or Password Safe without ever holding it.

The Credential Gateway lets automation **use** a credential without possessing it. The
dashboard deploys it as a managed service on **Azure Container Apps** and keeps its
configuration. It is the DevOps counterpart to a service-account password in a pipeline
variable: the pipeline holds a short-lived caller token, and the secret itself never leaves
the vault except into the outbound request the gateway makes on the pipeline's behalf.

The gateway is its own open-source project (`Weaverlab-xyz/Credential-Gateway`), not a
supported BeyondTrust product, and almost none of it has been exercised against a live
tenant. The dashboard deploys a pinned release of it and does not change what it does.

## What gets deployed

Two Container Apps from one image, because an app has one primary ingress and the gateway
has two front ends:

| App | Port | What it is |
|---|---|---|
| `ccgw-ccp` | 8443, HTTP ingress | the CCP-compatible API (`/AIMWebService/api/Accounts`). TLS is terminated by the platform |
| `ccgw-proxy` | 3128, TCP ingress | the injecting forward proxy: a caller asks for an outbound URL and the gateway adds the credential |

A Log Analytics workspace receives the gateway's audit trail, which is written to standard
output.

**The dashboard renders the gateway's configuration and never edits it in place.** The
gateway runs with its management console switched off, so there is no management surface to
reach. Everything it reads (its config, one file per connector, the token files) is a
Container Apps secret mounted as a file. A change in the dashboard re-renders the files and
runs a Terraform apply, and the gateway picks the new files up without a restart.

## Before you deploy

1. Turn on **Credential Gateway** in Settings → integrations (the `credential_gateway_enabled`
   flag), then open its panel.
2. Choose where the gateway reads credentials from, and give it an identity **of its own**: a
   Workload Credentials site and token, or a Password Safe base URL, API key and run-as
   user. This is deliberately not the dashboard's own identity, so the gateway can be
   least-privilege.
3. Pin a release tag. `latest` is refused, and so is a release whose configuration schema
   this dashboard has not been taught, because the gateway rejects unknown fields and would
   crash-loop.
4. While the gateway's repository is private its container package is private too, so enter
   a registry pull user and token.

Then open **Cloud services → Credential Gateway** (the `/credential-gateway` page) and choose
**Deploy gateway**. The page
says exactly why a deploy is blocked when it is.

## Callers

A caller is a pipeline or script allowed to ask the gateway for a credential. Adding one
mints a token (256 bits) and shows it **once**; afterwards it exists only encrypted in the
dashboard and as a file in the gateway. Callers authenticate by token only. Behind Container
Apps ingress the gateway sees the platform's address rather than the client's, so a source
CIDR on a CCP caller would never match.

## DevOps: Terraform Cloud

The **Connect Terraform** form adds a caller and a proxy connector for `app.terraform.io`
(or your own Terraform Enterprise host). A script that calls the HCP Terraform API through
the gateway's proxy has the API token added on the way out:

```text
curl -x http://<caller>:<token>@<proxy-host>:3128 http://app.terraform.io/api/v2/account/details
```

The token lives in Workload Credentials (a secret path) or Password Safe (a system and
account); the connector only references it.

This is **API-token injection**. It is not a Terraform provider, it does not issue dynamic
credentials, and a Terraform run executing on HashiCorp's own runners cannot reach a proxy
inside your environment. It is for your own automation calling the API. It has not been run
against a live Terraform Cloud organisation.

## Security notes

- The proxy must never be internet-facing. By default it is reachable only from inside the
  Container Apps environment; exposing it needs a VNet-integrated environment and a
  deliberate setting.
- The gateway is single-tenant: one configuration and one audit chain. The dashboard models
  one instance and makes no stronger isolation claim.
- Built-in approvals and role assignments are in-memory in the gateway, so replicas are kept
  independent and no feature that depends on shared state is enabled.
- A caller token cannot be recalled once a secret has been handed out; remove the caller to
  stop further use.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Deploy button blocked | the reason is printed on the page; usually a missing Azure setting, provider credential or an unknown image line |
| Apply fails reading a caller | the caller's stored token is missing or under 20 characters (the gateway ignores shorter tokens): remove the caller and add it again |
| Revision never becomes ready | check the app's log stream; the gateway names the offending config field and refuses to start |
| Image pull fails | the package is private: set the registry pull user and token |
