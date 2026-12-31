# Credential Gateway

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want pipelines, playbooks or scripts to use a credential held in Workload Credentials or Password Safe without ever holding it.

The Credential Gateway lets automation **use** a credential without possessing it. The
dashboard deploys it as a managed service on **Azure Container Apps** (or, for the CCP API only, **Cloud Run**) and keeps its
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
   This dashboard knows the 26.0 to 26.5 lines, and a new install pins 26.4.0. 26.3 added
   opt-in OAuth discovery for MCP clients, and 26.4 lets its public address be named late and
   lets claims be lists; the dashboard does not set up the discovery, and the
   [MCP Gateway](#mcp-gateway) sign-in below works without it. An existing install keeps the
   version it pinned until you change it.
4. While the gateway's repository is private its container package is private too, so enter
   a registry pull user and token.

Then open **Cloud services → Credential Gateway** (the `/credential-gateway` page) and choose
**Deploy gateway**. The page
says exactly why a deploy is blocked when it is.

## ECS Fargate

Set **Deploy to** to **AWS ECS Fargate** to deploy there. Unlike Cloud Run it carries both
front ends, so every integration is available, including the proxy ones and Ansible.

| Service | Fronted by | What it is |
|---|---|---|
| `ccgw-ccp` | an Application Load Balancer, HTTPS 443 | the CCP API; TLS ends at the load balancer |
| `ccgw-proxy` | a Network Load Balancer, TCP 3128 | the injecting proxy, **internal** unless you set the proxy-external option, which you should not |

- **A certificate is required.** The panel takes an ACM certificate ARN and refuses a deploy
  without one, so caller tokens never cross the network in clear. The page shows the load
  balancer's DNS name; point a name your certificate covers at it, or callers will fail TLS
  verification.
- **The allow-list works here**: it becomes the load balancer's security-group rule, which is
  what lets an AppID caller (Ansible) be restricted to a network.
- **Config as files.** ECS cannot mount a secret as a file, so each file is a key of a
  Secrets Manager secret that a short-lived init container writes into a volume the gateway
  then reads. The values never appear in the task definition.
- **Network.** Leave the VPC and subnets blank for the region's default VPC, or set both.
  Tasks get a public address by default because they must reach `ghcr.io` and Secrets
  Manager; behind a NAT the module variable `assign_public_ip` turns that off.

Like the others, it has not been deployed live.

## Cloud Run

Set **Deploy to** on the panel to **Google Cloud Run** to deploy there instead. It is chosen
when a gateway is first created and a deployed gateway stays where it is.

Cloud Run serves HTTP only, so only the **CCP API** is deployed: there is no injecting
proxy and no `ccgw-proxy`. That has three consequences, and the dashboard enforces each one
rather than configure something that cannot work:

- **Terraform Cloud and GitHub API** are Azure-only, because both are proxy integrations.
- **Ansible** is Azure-only, because it identifies itself by AppID, which is a label, and
  its only network control is a source-IP allow-list on the CCP ingress. Cloud Run has no
  such allow-list, so a deploy is also refused while `credential_gateway_allowed_cidrs` is set.
- **GitHub Actions** and **Kubernetes** work, because they prove identity with a JWT and need
  no stored secret.

The service is public (`allUsers` invoker) by design: the gateway authenticates every caller
itself, and requiring a Google identity as well would fight for the `Authorization` header.
Remove that binding only if every caller can present a Google ID token some other way.

Cloud Run cannot mount two secrets into one directory, so the config, connectors and token
files are versions of one Secret Manager secret, each mapped to its own file. Cloud Run pulls
only from Artifact Registry, so the module creates a remote repository that proxies
`ghcr.io`, using the registry pull user and token when the package is private. The deploying
identity needs permission to create those, to enable the Cloud Run, Secret Manager and
Artifact Registry APIs, and to set an IAM binding on the service. Like the rest of this
gateway it has not been deployed live.

## Scaling

Set a minimum and a maximum replica count on the panel. The gateway never runs fewer than one
replica: it watches its configuration and writes its audit trail between requests, so scaling
to zero would drop both. The maximum is also written to the gateway's `fleet_size`, so its
per-Safe rate budget is split across the replicas it can reach.

- **Azure Container Apps** scales between the two on its default HTTP rule.
- **Cloud Run** scales between the two on request load and CPU on its own. The only other
  knob is **concurrency**, the requests one instance serves before another is added.
- **ECS Fargate** uses target tracking on average CPU for both services, held at the **CPU
  target** you set (60% by default). It scales out after a minute and in after five, because
  a replaced task drops its in-flight connections. The first use creates the Application Auto
  Scaling service-linked role, which needs `iam:CreateServiceLinkedRole` once per account. A
  re-apply never resets a scaled-out service to its minimum.

Replicas share nothing, so each keeps its own cache. The approvals and role store are in
memory per replica too, which is why the dashboard does not enable any feature that needs them.

## MCP Gateway

Gateway 26.2.0 added a **reverse proxy** for clients that cannot be pointed at an HTTP proxy.
An MCP client is given a server URL and a header, and the server it talks to may accept only
a bearer token. With the reverse proxy the client calls the gateway's URL with **its own
gateway identity** (an OIDC identity token, by preference); the gateway checks who it is, takes the MCP server's token from the vault,
adds it, and streams the answer back. The client never holds the server's token.

The gateway carries the traffic and adds the credential. It does not read MCP messages,
allow or block tools, or record tool names. Which tools an agent may use is for other
tools to decide, and this page makes no claim that the gateway does.

On the Credential Gateway page choose **MCP Gateway**, then give:

- the MCP server's **host** (`mcp.example.com`),
- the **public path** on the gateway (`/pathfinder`), and optionally the **server path**
  it maps to (`/mcp`),
- where the server's token lives in the vault, and a **caller** name,
- **how the client proves who it is** (below).

Use one caller per agent, so access and audit stay separate. The client's server URL is the
MCP address the page shows plus the public path, and the usage text gives a ready
`claude mcp add` line.

**Sign-in: OIDC is the recommended way.** The client presents a short-lived identity token
from an OpenID Connect issuer (your identity provider, a cloud's workload identity, a SPIFFE
JWT-SVID service) as its bearer token, in the `Authorization` header.

- The gateway checks the signature, the issuer, the audience (default `ccgateway`) and the
  expiry, then your rule for **who**: an exact subject, a subject prefix, or a claim such as
  a stable object id (`oid=...`). The dashboard refuses a caller with no such rule, because
  an issuer with no rule would let every identity it signs use the MCP server's credential.
- **Nothing long-lived is issued.** There is no secret to show, store, leak or rotate, and the
  dashboard writes no token file for the caller. Disabling the caller, or the token expiring,
  ends its open streams.
- Type the **issuer exactly as it appears in the token's `iss` claim**. It is compared as a
  string, so a trailing slash matters (Auth0 has one, Entra does not). On Entra prefer a
  claim rule on `oid` over the subject: `sub` is different for every application.
- **Groups.** To let in the members of particular groups, list them in **Groups** (any of,
  comma separated): on Entra the group **object ids**, on Okta the group **names**. It matches
  a token whose `groups` claim contains one of them, and it can stand alone or be combined
  with a subject or claim rule, in which case every rule must match. This needs **gateway
  26.4.0 or later**: an older image reads a claim as one string, so it would never match an
  array and would refuse everyone. The dashboard refuses it for an older image. The IdP has to
  put the claim in the token first (on Entra, add the `groups` claim to the application's token
  configuration). Entra leaves `groups` out of the token for a user in more than about 200
  groups (a "group overage"), and that user is then refused; for a large directory use app
  roles or an assignment requirement instead. Not tried against a real tenant.
- The token is short-lived, so the client must fetch a fresh one before it expires. A header
  typed once into a client goes stale; use a client or helper that refreshes it.
- The gateway has to reach the issuer's discovery document over the internet. A private
  issuer, or one needing its own CA or key file, is not offered on this page.
- Reusing a caller name for a second MCP server is allowed only with identical sign-in
  settings, so one agent can reach several servers without its rule being changed silently.

**SPIFFE / SPIRE.** A workload that holds a SPIRE JWT-SVID can sign in with it: choose
**SPIFFE / SPIRE** on the card. There are two routes, and the dashboard picks the first when
its settings are filled in.

*By SPIFFE ID, following the trust bundle (gateway 26.5.0 or later; recommended).* In
**Settings, Credential Gateway, SPIFFE / SPIRE trust** give the **trust domain** and the
**bundle endpoint** (an https URL the gateway can reach), plus the JWT-SVID **audience**
(default `ccgateway`). The gateway then verifies a JWT-SVID against the trust domain's own
keys, which it keeps current, so SPIRE's key rotation needs no change here, and it needs no
issuer and no key set. This is the only route that works for a **default SPIRE JWT-SVID**,
which carries no `iss` claim.

- **Who may sign in** is an exact **SPIFFE ID** or a **prefix** in that trust domain. A prefix
  must end in `/`, so `spiffe://example.org/agents/` cannot match
  `spiffe://example.org/agents-admin/...`, and a trust domain on its own is refused, because it
  would let every workload in the domain use the server's credential. A trust domain other than
  the one in Settings is refused.
- **The bundle endpoint** authenticates itself with its SPIFFE ID by default (SPIRE's
  `https_spiffe` profile). Paste the bundle (`spire-server bundle show -format spiffe`) into
  **Bootstrap bundle** so the gateway can check it; it is public trust material, not a secret,
  and is delivered to the gateway as a file. Add the **endpoint SPIFFE ID** only when it is not
  `spiffe://<trust domain>/spire/server`. Leave the bundle blank for an endpoint with an
  ordinary web certificate.
- **The gateway keeps the last good bundle** if the endpoint goes away, and stops trusting the
  trust domain after 24 hours without a refresh. One that starts while the endpoint is down
  trusts nobody from that domain until the first bundle arrives.
- **Once these settings are filled in, there is no quiet fallback** to the issuer route: if the
  image is older than 26.5.0 or a setting is invalid, the card refuses and says why.
- Changing the trust settings applies to every SPIFFE caller on the next apply; the gateway
  restarts its listeners when the `spiffe` section first appears.

*By issuer (any gateway image from 26.2.0).* With no trust domain set in Settings, a JWT-SVID
is treated as an identity token: the **issuer** is the SPIRE OIDC discovery provider's URL as it
appears in the token's `iss`, with an optional **key set URL**. A default SPIRE token has no
`iss`, so this works only where the SPIRE server is configured to set one.

For both routes the workload fetches a token for the audience from its local SPIRE agent
(`spire-agent api fetch jwt -audience ccgateway`) and sends it as the bearer token. A JWT-SVID
is short-lived, so it must fetch a fresh one before it expires.

- Client-certificate (X.509-SVID) sign-in is not offered: the gateway sits behind platform
  ingress that ends TLS, so a client certificate cannot reach it. (The gateway itself can match
  one over mutual TLS where it is reached directly.)
- Not run against a real SPIRE server. A federation or https_spiffe endpoint is covered by the
  gateway's library, not by an end-to-end test.

**Shared token (fallback).** For a client that cannot obtain an identity token, the dashboard
mints a 256-bit token and shows it once. Whoever holds it is that caller until it is rotated,
and a leaked token works from anywhere the ingress allows. Use OIDC wherever the client can.

Both forms go in `Authorization: Bearer ...` on the MCP address. This is not the
`Proxy-Authorization` header the forward proxy reads, and every refusal looks the same (a
`403`), so a wrong header, an unknown caller and a caller not allowed on that path cannot be
told apart from the client side; the gateway's audit log names the reason.

- **A third app.** The reverse proxy is plain HTTP behind the platform's TLS, so it gets its
  own app or service (`ccgw-mcp`) on every cloud, created when the first MCP server is exposed
  and removed with the last. It shares the callers, connectors and ingress allow-list with the
  CCP app.
- **It needs gateway 26.2.0 or later.** The dashboard refuses to expose an MCP server while the
  configured image is older, and never renders the `reverse:` block for an older image, because
  the gateway would refuse to start.
- **Settings** on the panel: browser origins that may call the listener (none by default; agent
  clients send no `Origin`, so this only keeps a web page from using a visitor's browser),
  the longest a request or stream may last (an hour), and an idle timeout (ten minutes, or
  blank for off). Bad values are refused here, because the gateway would crash-loop on them.
- **Streams and platform timeouts.** Server-sent events are relayed as they arrive. Azure
  Container Apps ends an HTTP request after about four minutes, so a long stream there is cut
  and the client reconnects (MCP clients resume with `Last-Event-ID`). Cloud Run allows an
  hour, and the ECS load balancer is set to an hour.
- **Rotating the server's token.** See [Rotated tokens](#rotated-tokens).
- **Not verified.** It has not been run against a real MCP client or BeyondTrust's Pathfinder
  MCP gateway, whose endpoint is not published; use the host your site shows. How clients
  handle a URL, headers and a 403 differs by product.

## Rotated tokens

A stored token that gets rotated leaves the gateway's cached copy stale, and every call
fails with a 401 until the cache expires. **Pick up a rotated token automatically** on the
Terraform Cloud, GitHub API and MCP Gateway cards turns on the gateway's `refresh_on_401`
for that connector: when the destination answers 401 the gateway drops its cached copy,
reads the vault again and, **only if the value changed**, sends the request once more. If
the value is the same, the 401 goes back to the client unchanged, so a token that was simply
revoked is not retried.

- The request must be replayable: no body, or a body of at most 64 KiB, which the gateway
  holds in memory for this. A larger body is sent once with no retry.
- A connector refreshes at most once every 30 seconds, so a revoked token does not send every
  request to the vault.
- On Password Safe a refresh can check out a fresh release of the account. Use it where that
  is acceptable.
- It is off by default and needs gateway 26.2.0 or later. The dashboard refuses to turn it on
  for an older image and never renders it for one, because the gateway would refuse to start.
- The audit record says "credential refreshed after 401".

## Callers

A caller is a pipeline or script allowed to ask the gateway for a credential. Adding one
mints a token (256 bits) and shows it **once**; afterwards it exists only encrypted in the
dashboard and as a file in the gateway. Shared-token callers authenticate by token only.
Behind Container Apps ingress the gateway sees the platform's address rather than the
client's, so a source CIDR on a CCP caller would never match. The integrations below can
also add callers that hold no token at all (a verified GitHub or Kubernetes token, or an
AppID).

## DevOps integrations

The dashboard ships a short, hand-picked list aimed at building and configuring cloud
infrastructure. It is deliberately not a browser for the gateway's whole integration
catalog. Each one is a card on the page with a one-click connect and usage text pointed at
your instance. All six are written from the vendors' public documentation and none has
been run against a live tenant.

| Integration | Pattern | What it does |
|---|---|---|
| Terraform Cloud | proxy | API-token injection for `app.terraform.io` or your own Terraform Enterprise host |
| GitHub API | proxy | API-token injection for `api.github.com`, for automation that opens PRs on infrastructure repositories |
| GitHub Actions | CCP, verified token | a workflow job proves who it is with GitHub OIDC and fetches a credential; no stored secret |
| Kubernetes pod | CCP, verified token | a pod fetches a credential with a projected service-account token; no stored secret |
| SPIFFE / SPIRE workload | CCP, verified token | a workload fetches a credential with a SPIRE JWT-SVID; no stored secret. Matched by SPIFFE ID following the trust bundle on gateway 26.5.0 or later, otherwise by issuer. Needs a SPIFFE ID or prefix, never a bare trust domain |
| Ansible | CCP, AppID | `cyberark.pas.cyberark_credential` fetches a credential in a playbook |
| MCP Gateway | reverse proxy | an MCP client given a URL and a header reaches an MCP server that takes only a bearer token ([below](#mcp-gateway)) |

**Proxy pattern.** The connector adds a caller and a bearer-injecting connector, and a
script that calls the API through the proxy has the token added on the way out:

```text
curl -x http://<caller>:<token>@<proxy-host>:3128 http://app.terraform.io/api/v2/account/details
```

The token lives in Workload Credentials (a secret path) or Password Safe (a system and
account); the connector only references it. This is token injection. It is not a Terraform
provider, it does not issue dynamic credentials, and a Terraform run executing on
HashiCorp's own runners cannot reach a proxy inside your environment.

**CCP pattern.** The connector adds a caller that needs no stored secret, plus a CCP account
(a Safe and Object) mapped to the credential that caller may fetch.

- **GitHub Actions** pins the caller to one repository and one exact branch. A wildcard or a
  blank branch is refused, because an issuer with no subject rule would let every GitHub
  repository fetch the credential. GitHub-hosted runners come from the public internet, so
  the CCP app needs a public ingress they are allowed through; a private gateway needs a
  self-hosted runner.
- **Kubernetes** matches a namespace, or one service account in it. The gateway must be able
  to reach the cluster's OIDC issuer; a private cluster needs its key set supplied.
- **Ansible** identifies itself by AppID only, because the module cannot send a token. An
  AppID is a label, not a secret, and behind Container Apps ingress the gateway never sees
  the caller's address. The network control is therefore the CCP ingress allow-list, and
  connecting Ansible is refused until one is set.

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
