# UI robot

Drives the two things the APIs cannot do. Everything else (PS setup, PRA Jump Groups,
users, vault) stays on the APIs.

| Command | What it does |
|---|---|
| `installer` | Logs into Password Safe, downloads the Resource Broker installer, captures the installer key, uploads the installer through the dashboard's **active storage backend** |
| `integration` | Logs into PRA and creates the Password Safe integration, gives its group the Requestor role on All Managed Accounts, and imports the local accounts a Vault discovery finds |

`integration` needs an account that can open PRA `/login` as an administrator, signing in as a
local account (not SAML). With `PS_GROUP` set it makes the Password Safe credentials itself
(API registrations `playwright-app` and `playwright-key`, and an Application User) and creates
two PRA connections, Shadow Access and Direct User Access. Run `installer` first, API setup in
between, `integration` last.

## The tenant robot (`Dockerfile.tenant`)

A second, single-purpose image built from this directory: `python -m robot.tenant`. The
dashboard launches it as a one-shot Azure container to onboard a customer tenant (a PRA API
account; a Password Safe group with eleven features at Full control, an API Access Policy
registration and an Application User) and deletes it when it exits. It carries no storage client
and no installer flow, and it can call one dashboard route, once. Everything arrives as
environment variables: `PRA_URL`, `PRA_USER`, `PRA_PASSWORD`, `PRA_TOTP_SECRET` (optional),
`TENANT_NAME`, `ADMIT_IPS` (at most ten), `RESULT_URL`, `RESULT_TOKEN`. See
`web_dashboard/services/tenant_robot_service.py`.

Its group, feature and PRA API-account selectors were recorded 2026-12-14 by reading the live
pages (nothing saved). Unconfirmed: the landing page after Create Group, and the "All Features"
option. Not run end to end.

## Storage

The robot has no cloud credentials. It uses the dashboard's chunked upload API
(`/api/storage/upload/*`, see `docs/operations/storage-management/uploading.md`), so the
file goes wherever the dashboard's active backend points (S3 on pov.weaverlab.app).

With `POV_ENV_ID` set, the robot records the installer and its key on that POV through the
dashboard (`install: false`, so it only stages). Without it, the key goes to the file named
by `INSTALLER_KEY_FILE`.

## Run

```bash
docker build -t ui-robot runners/ui-robot
docker run --rm -v "$PWD/work:/work" \
  -e DASHBOARD_URL -e DASHBOARD_SPIFFE_JWT_FILE \
  -e PS_URL -e PRA_URL -e PRA_USER -e PRA_PASSWORD -e PRA_TOTP_SECRET \
  -e POV_ENV_ID \
  ui-robot installer
```

`integration` needs the same `PRA_*` values (the account signs in once through Pathfinder, and the
session carries into Password Safe), plus
`PRA_TOTP_SECRET` (optional) and `PS_GROUP` (the Password Safe group named after the tenant,
which authorizes the Application User). `PRA_EGRESS_IPS` (comma list, optional) names PRA's
addresses up front; otherwise the robot learns them from Password Safe's User Audits.
`PRA_PS_CONNECTION_NAME` and `PRA_PS_DIRECT_CONNECTION_NAME` rename the connections.
Without `PS_GROUP` it falls back to credentials you hold: `PS_CLIENT_ID` + `PS_CLIENT_SECRET`
(Shadow Access, Application User) and/or `PS_DIRECT_API_KEY` (Direct User Access);
`PS_API_KEY` + `PS_RUNAS_USER` + `PS_RUNAS_PASSWORD` select PRA's API Key mode instead.
Dashboard auth is a **service account**, never a PAT (the dashboard refuses one at use).
Preferred: set `DASHBOARD_SPIFFE_JWT_FILE` to a JWT-SVID file whose audience is
`<dashboard>/api/oauth/token`, and the robot stores no secret (see
[Authenticating with a SPIFFE assertion](../../docs/profiles/pov/design/ui-robot.md#5-authenticating-with-a-spiffe-assertion)).
Otherwise set `DASHBOARD_CLIENT_ID` and `DASHBOARD_CLIENT_SECRET`. `DASHBOARD_SCOPE`
optionally narrows the token.
Set `DASHBOARD_CA_BUNDLE` for a corporate CA and `ROBOT_HEADED=1` to watch locally.

## Recording the selectors

`robot/selectors.py` is all `TODO`. For each flow, run once by hand:

```bash
pip install playwright && playwright install chromium
playwright codegen https://<password-safe-or-pra-url>
```

Do the steps, then copy the generated selectors into `selectors.py`. A flow stops with the
name of any selector still `TODO`.

## Not yet verified

Nothing here has been run against a live Password Safe or PRA, and the download and
integration steps are skeletons until the selectors are recorded.
