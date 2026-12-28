# GitHub Actions without stored secrets

> **Audience:** operator · **Profile:** `both` · **Read this when:** a GitHub Actions workflow holds a long-lived secret (a registry token, an API key) and you want it to fetch that secret from Workload Credentials at run time instead.

## What is it?

A workflow can prove who it is with the OIDC token GitHub mints for every job, and
Workload Credentials will hand a registered workflow a **static secret** in return. The
secret then lives in one place, is never copied into GitHub, and rotating it is a single
edit in Workload Credentials that no repository has to follow.

This is a separate use of the same Pathfinder mechanism the dashboard uses for itself
(see [BeyondTrust platform identity](platform-identity.md)), with a different caller. The
dashboard is not involved: the workflow talks to BeyondTrust directly, and nothing in
this guide needs Workload Credentials enabled on the dashboard.

Static secret reads are **not metered**. Only dynamic credential issuance is billed (see
[Workload Credentials](workload-credentials.md)), so fetching a secret on every job and
every matrix leg costs nothing.

The worked example is this project's own release workflow, which reads its Docker Hub
credential this way.

## Setup

### 1. Store the secret

Create a static secret in a folder on the Pathfinder site. A static secret is a **map**,
so a registry login is one secret with two keys, not two secrets:

```json
{"username": "<account>", "token": "<access token>"}
```

The example uses folder `cicd` and name `dockerhub`. Both are plain environment values in
the workflow step, so change them there if yours differ. Create it from the Secrets API
(`POST /site/<site>/secrets/static/<name>?folder=<folder>` with `{"secret": {...}}`) or
with the Terraform provider; the dashboard's Secrets page does not create secrets in
this folder.

### 2. Register the workflow

In Pathfinder open **Administration → Workload Identities → Register** and choose
**GitHub Actions**:

| Field | Value |
|---|---|
| Service Name | any unique name, for example `github-publish-images`. The workflow sends it as `X-BT-Service-Name`, so it must match exactly |
| Repository | `<owner>/<repo>` |
| Scope by | **Environment**, and the environment's name (see below) |
| Additional claim condition | `aud` equal to a string that only this use shares, for example `beyondtrust-workload-credentials` |
| Site access | the site that holds the secret, with the **Secrets** product scope and nothing else |

Leave **Organization ID** and **Repository ID** blank. The form builds the `sub` with the
IDs inside it, but a standard GitHub token's `sub` does not carry them, so filling them in
produces a registration that never matches. Add them only if **Validate a token** shows a
token that includes them.

**Why Environment, not Branch.** A GitHub `sub` carries a branch *or* an environment,
never both. A workflow that runs on a tag push has no branch, so a Branch registration
cannot match it. Running the job in a named GitHub environment makes the `sub` the same
whether a tag or a manual dispatch started it.

**Why the `aud` condition.** The pinned `sub` shows the token came from your
environment. It does not show the token was minted *for this purpose*: a job can request
a token for any audience, and any of them would satisfy the trust. The condition closes
that.

### 3. Grant the identity read access

Registering the identity lets it **authenticate**. It does not let it **read** anything:
until a Cedar policy grants an action, every call returns HTTP 403. The Pathfinder GUI has
no screen for this, so create the policy with the IAM API, using an org-admin personal
access token minted on the **Administration** site:

```
@siteId("<site GUID>")
permit (
  principal == Pathfinder::WorkloadIdentity::"<identity id>",
  action == WorkloadCredentials::Action::"ReadSecret",
  resource == WorkloadCredentials::Secret::"/cicd/dockerhub"
);
```

Send it as raw `text/plain`:
`PUT https://api.beyondtrust.io/site/<org id>/platform/iam/policies/<policy name>`.
The answer is 202; poll the same URL until `status` is `ACTIVE`. A status of
`WAITING_FOR_RESOURCE` means the secret path does not exist yet. The identity id is the
one on the registration's detail page. A wrong id still goes `ACTIVE` and grants nothing,
so a 403 after an `ACTIVE` policy means check the id first.

Policies are shared across the whole organization, so create a new one and leave the
others alone. Granting `Pathfinder::Action::"Viewer"` on `WorkloadCredentials::Product`
instead would let the identity read every secret on the site; the narrow form above is
the one to use.

### 4. Create the GitHub environment

In the repository's **Settings → Environments**, create the environment named in the
registration. Under **Deployment branches and tags**, choose *Selected branches and
tags* and add the rule with Ref type **Tag** and your release pattern (`v*.*.*` here).
Check the row afterwards: it should read "applies to N tags". A rule saved as a branch
rule matches no tag, and every release is then refused deployment.

This is also what bounds who can reach the secret. A branch that is not allowed to deploy
to the environment never gets a token with the environment's `sub`.

### 5. Set three repository variables

Under **Settings → Secrets and variables → Actions → Variables**. They are not secrets:

| Variable | Value |
|---|---|
| `WLC_SITE_ID` | the Pathfinder site GUID |
| `WLC_SERVICE_NAME` | the registration's Service Name |
| `WLC_AUDIENCE` | the `aud` string from the claim condition |

### 6. Fetch the secret in the workflow

The job needs `permissions: id-token: write` and `environment: <name>`. The step requests
the token for the audience, reads the secret, masks both values, and passes them on as
step outputs:

```yaml
- name: Fetch Docker Hub credentials from Workload Credentials
  id: hub
  env:
    WLC_SITE_ID: ${{ vars.WLC_SITE_ID }}
    WLC_SERVICE_NAME: ${{ vars.WLC_SERVICE_NAME }}
    WLC_AUDIENCE: ${{ vars.WLC_AUDIENCE }}
    WLC_FOLDER: cicd
    WLC_SECRET: dockerhub
  run: |
    set -euo pipefail
    aud=$(jq -rn --arg a "$WLC_AUDIENCE" '$a|@uri')
    jwt=$(curl -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$aud" | jq -r .value)
    echo "::add-mask::$jwt"
    # ... GET .../secrets/static/$WLC_SECRET?folder=$WLC_FOLDER with
    #     Authorization: Bearer $jwt, X-BT-Service-Name and bt-secrets-api-version
```

The complete step, including the status check and masking, is in
`.github/workflows/publish-images.yml`. Mask **before** writing a value anywhere, and
never echo the response body.

## Troubleshooting

| Symptom | Cause |
|---|---|
| HTTP 401, no detail | The runtime collapses site, scope, Service Name, audience and `sub` mismatches into one answer. Paste a token into Pathfinder's **Validate a token** tab: it names the claim that fails |
| Validate says a claim is **not present** | The condition names a claim the token does not carry, usually the ID fields above |
| HTTP 403 | The token was accepted but no Cedar policy grants `ReadSecret` on the secret (step 3), or the policy names the wrong identity id |
| HTTP 404 | The folder or secret name is wrong, or the site has no such secret |
| `jq` fails on `.secret.username` | The secret's keys are not the ones the step reads |
| The job is refused before any step | The environment's deployment rule does not cover the ref. Check it is a **tag** rule |
| `ACTIONS_ID_TOKEN_REQUEST_URL` is empty | The job lacks `id-token: write` |

## Limits worth knowing

- **Only the environment, repository and audience are checked**, so anything able to run
  a job in that environment can read the secret. Keep the environment's deployment rule
  narrow, and add required reviewers if a human should approve each release.
- **Revocation is manual.** The token a workflow gets is valid for minutes, but the
  secret it fetched is the same long-lived value as before. This design removes the copy
  in GitHub, not the need to rotate it.
- **Signing is separate.** Keyless cosign signing in the same workflow uses GitHub's own
  identity directly and does not touch Workload Credentials.

## See also

- [Workload Credentials](workload-credentials.md)
- [BeyondTrust platform identity](platform-identity.md)
