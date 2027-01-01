# `chrweav/dashboard-agent`

A long-lived agent that runs **inside a private network**, dials out to the dashboard
over HTTPS, and asks for work. Nothing listens; no inbound firewall rule is needed.

Unlike the other images under `runners/`, this one is not launched by the dashboard —
an operator runs it, on their own infrastructure, and the published tag is how it gets
there. See [`docs/platform/spiffe/remote-agents.md`](../../docs/platform/spiffe/remote-agents.md) for the full setup.

## The contract

| | |
|---|---|
| Talks to | one dashboard, over HTTPS, outbound only |
| Authenticates with | an Ed25519 keypair it generates at enrolment |
| Executes | nothing the dashboard sends — see below |
| Needs | a `policy.yaml` you write, mounted read-only (`:ro,Z` — see below) |
| Exits non-zero when | misconfigured, revoked, or the policy is missing/corrupt |

## Why it cannot be turned into a backdoor

An agent is, structurally, a dashboard-controlled endpoint inside someone else's
network. The design assumes the dashboard may be compromised and makes that
insufficient:

1. **No executable content crosses the protocol.** A discovery job names networks and
   ports. There is no field that can hold a command, a script, a URL or a filename, and
   the handler table is a closed dict rather than a dispatch on a string from the wire.
2. **Job envelopes are signed** by a dashboard key the agent pins at enrolment. Someone
   who can write a row into the dashboard's database still cannot produce a signature,
   so the job is refused before its payload is parsed.
3. **`policy.yaml` is yours.** No dashboard API can read, write or override it. It
   names the networks and ports that may be touched, and the agent reports only its
   sha256 so you can see on the Agents page if it changed. Missing or unparseable means
   *refuse everything*.
4. **The image carries no execution machinery** — no ansible, no kubectl, no helm, no
   container socket. `tests/test_agent_runner_contract.py` asserts that, so it stays
   true rather than being a claim in a README.

**The one exception is an agent the dashboard deployed and owns.** From 2.12, a `k8s:`
block (written by the dashboard into the policy of a host it deployed, never by you)
enables Kubernetes work: the `agent_k8s` handler and the `k8s` Config-Management run kind.
The block's image must be pinned by digest (`repo@sha256:…`) or the agent will not start.
From 2.13 the block also names who signed that image (`k8s.verify`: `keyless:` identity and
issuer, or `public_key:` path, the shape of `upgrades.verify`). The updater beside the agent
checks the signature with cosign and writes `k8s-image.json` in the control volume; the
agent runs no Kubernetes work until that file says the check passed for exactly its image
and signer, and reports the state (`verified`, `pending`, `failed: …`) on every lease.
The work is a closed set of steps (apply, delete, helm upgrade, helm uninstall) whose
commands the agent builds itself, with a cluster-admin kubeconfig sealed to the job. A
customer-hosted agent is never sent this work, whatever its policy says: see
[Deploying an agent → Kubernetes work](../../docs/platform/spiffe/remote-agents/deploying.md#kubernetes-work).

**Database runs (2.14).** A database play connects to its endpoint by name, so that TLS can
verify the certificate. The agent checks every address that name resolves to. It refuses a
bundle whose `db_login_host` is not the signed target. It then pins the name to the address
it checked, with one hosts entry in the run's container. That entry is the only container
setting derived from a job, and the agent builds it from the signed name and its own lookup.
From 2.15 a Kubernetes run is pinned the same way: the kubeconfig's current context must be
the API server the job was signed for, and that name is pinned to the address the agent
checked, so kubectl still verifies the certificate by name but reaches only that address.
From 2.16 only the kubeconfig's current context reaches the run; any other clusters,
users and contexts in the file are dropped. From 2.17 a cluster entry with a `proxy-url`
is refused.

Probes never authenticate. Discovery is a TCP connect plus a pre-auth protocol banner
(Postgres SSLRequest, MySQL greeting, TDS PRELOGIN, Oracle TNS, Kubernetes
`GET /version`). Authenticated probing of unknown hosts locks out service accounts and
reads like credential spraying in a customer's SIEM.

## Environment

| Variable | Default | Notes |
|---|---|---|
| `DASHBOARD_URL` | — | Required. Must be `https://` unless `AGENT_INSECURE_TLS=1`. |
| `AGENT_ENROLLMENT_CODE` | — | Required on first start only; the identity persists. Stays readable via `docker inspect` for the container's life — prefer the file below. |
| `AGENT_SPIFFE_JWT_FILE` | — | **SPIRE mode (opt-in, 2.6.0+).** Path to a JWT-SVID file kept fresh by a SPIRE sidecar, audience `<DASHBOARD_URL>/api/agent/attest`. Set, the agent attests at every start with a key held only in memory and never reads or writes `identity.json`; the enrolment code is not used. Needs the dashboard's **Let agents attest through SPIRE** setting and a SPIFFE ID bound to the agent. Layout: `examples/remote-agent/docker-compose.spire.yml`. |
| `AGENT_ENROLLMENT_CODE_FILE` | — | Path to a mounted file holding the code. Wins over the variable above. Must be readable by uid 10001, and mounted `:ro,Z`. Read as text, so it must be ASCII or UTF-8 with no BOM — see [Running on a Windows host](#running-on-a-windows-host). |
| `AGENT_STATE_DIR` | `/var/lib/dashboard-agent` | Holds the 0600 private key, and `sealing.key` if you use [`seal`](#sealing-a-credential-kept-on-this-host). Mount a volume. |
| `AGENT_POLICY_FILE` | `/etc/dashboard-agent/policy.yaml` | Mount read-only, as `:ro,Z`. |
| `AGENT_MODE` | `normal` | `audit` logs what it would do and executes nothing. |
| `AGENT_POLL_INTERVAL` | `5` | Seconds, jittered. |
| `AGENT_DRAIN_SECONDS` | `25` | On SIGTERM the agent stops leasing and waits this long for running jobs (every agent from 2.10; before that only with `ansible.max_concurrent` above 1). Set the container's stop timeout higher. |
| `AGENT_REATTEST_HOURS` | `24` | **SPIRE mode, 2.11+.** Attest again this often while running, with a fresh in-memory key, between jobs only. `0` turns it off (a restart still attests). Reported to the dashboard, which flags an agent that stops rotating. |
| `AGENT_CONTROL_DIR` | `/var/lib/dashboard-agent-control` | **2.10+, only with `upgrades:` in policy.yaml.** The volume shared with the updater container: the agent writes an upgrade or restart request, the updater its status. See [Upgrading and restarting agents centrally](../../docs/platform/spiffe/remote-agents/lifecycle.md). |
| `AGENT_CA_BUNDLE` | — | For a TLS-inspecting corporate proxy. |
| `AGENT_INSECURE_TLS` | — | Lab only. Warns once at startup. Case-sensitive: `1`, `true` or `yes`. |
| `KUBECONFIG` | `/etc/dashboard-agent/kubeconfig` | Optional. Only the server URL and version are reported. |

`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` are honoured. Set `NO_PROXY` for your private
ranges, or probes get routed to the corporate proxy and fail confusingly.

## Sealing a credential kept on this host

`seal` is the one subcommand this image takes; everything else is an environment variable.
It encrypts a single value against a key in the state volume and prints the result, which
you paste into `password_sealed:` in `connections.yaml` or `client_secret_sealed:` in
`passwordsafe.yaml`.

```bash
docker run --rm -it -v dashboard_agent_state:/var/lib/dashboard-agent \
    chrweav/dashboard-agent:latest seal --host vcenter.lab.internal

docker run --rm -it -v dashboard_agent_state:/var/lib/dashboard-agent \
    chrweav/dashboard-agent:latest seal --api-url https://passwordsafe.corp.internal
```

The value is read from a prompt without echo, or from stdin when there is no TTY. Only the
token goes to stdout, so `seal … > value.txt` works.

**Mount the same volume the agent runs with.** Without it the key would be created inside
the container and destroyed on exit, taking every value sealed against it — so `seal`
refuses instead. The sealed value is also bound to the address you pass, so `--host` must
match the entry's `host:` and changing that address means sealing again.

This is not protection from `root` on this host: the key is on the same machine, which is
unavoidable for a container that restarts unattended. It protects the *config file*, which
gets copied into repos, tickets and backups in a way the state volume does not. See
[docs/platform/spiffe/remote-agents/credentials.md](../../docs/platform/spiffe/remote-agents/credentials.md#sealing-a-credential-this-host-keeps)
for the full trade against `ps_managed_account` and `dashboard_secret`. Where the site
allows it, the recommended model stores nothing here at all: `dashboard_secret: true`, with
this agent attested through SPIRE ([how to attest it](../../docs/platform/spiffe/remote-agents/spire-attestation.md)) — see
[Central storage with SPIRE](../../docs/platform/spiffe/remote-agents/credentials.md#central-storage-with-spire-the-recommended-model).

## Bind mounts need `:ro,Z` on SELinux hosts

On Fedora, RHEL, CentOS, Rocky or Alma — a large share of on-prem Linux — a bind-mounted
file keeps its host SELinux label, and the container may not read the `user_home_t` of a
file in your home directory however permissive its mode is. Without the `Z` suffix the
agent exits 2 on `Cannot read the policy file … Permission denied` on a mode 644 file, and
because that happens *before* the first network call, nothing reaches the dashboard: the
agent row stays at `enrolling` with no source IP, which reads like a DNS or TLS fault.
Docker and Podman ignore `z`/`Z` where SELinux is absent, so the flag is safe everywhere
and no host detection is needed. The install command the Agents page emits already includes
it; check a hand-written one with `ls -lZ policy.yaml`.

`Z` gives the file a label private to this container, which is what you want for one agent
per host. Use lowercase `z` instead if the same `policy.yaml` is mounted into more than one
container, since a private label would leave only the most recent one able to read it.

## Running on a Windows host

This is a Linux image (`linux/amd64`, `linux/arm64`) and there is no Windows-container
build. It runs on a Windows desktop or server under Docker Desktop's Linux VM, which is an
ordinary supported arrangement — keep Docker Desktop in **Linux containers** mode, or the
pull fails with `no matching manifest for windows/amd64`.

What changes is the shell, not the container: PowerShell continues lines with a backtick
rather than a `\`, spells the working directory `${PWD}`, and writes files with
`Set-Content` rather than `printf`. The Agents page emits both flavours behind a toggle, so
there is nothing to translate by hand.

Two things behave differently here rather than merely looking different:

- **`:ro,Z` is inert**, since there is no SELinux. Harmless, and kept so there is one mount
  string rather than two. An unreadable mount on Windows is Docker Desktop file sharing, not
  a label — so the `chcon` and `ls -lZ` advice above cannot apply. Bind mounts also arrive
  with permissive ownership, so the uid-10001 readability problem does not arise at all.
- **`AGENT_ENROLLMENT_CODE_FILE` is encoding-sensitive.** The file is read as text, so a
  UTF-16 one — what PowerShell 5.1's `>` and `Out-File` produce — fails to decode, and a
  UTF-8 BOM survives the whitespace trim and makes the code invalid. Write it with
  `Set-Content -Encoding ascii -NoNewline`.

See [`docs/platform/spiffe/remote-agents/agent-host.md`](../../docs/platform/spiffe/remote-agents/agent-host.md#running-on-windows) for the host
setup, including why `--restart unless-stopped` does not survive a logoff.

## Back-pressure

The dashboard throttles each agent (see `services/agent_guard.py`) and answers **429**
with `Retry-After` when one is over its cap. The agent honours that interval instead of
its own doubling, with jitter so a fleet throttled together does not return in lockstep.

A **401 is not a 429**: 401 means the signature was refused — revoked, re-enrolled
elsewhere, or the audience changed — and the process exits rather than hammering. Only a
429 means "come back later". Anything that conflates the two turns a busy minute into a
fleet that never reconnects.

## Build

```bash
docker build -t chrweav/dashboard-agent:dev runners/agent
```

CI publishes multi-arch (amd64 + arm64) on a version tag, alongside the other runner
images — see `.github/workflows/publish-images.yml`.

## Local checks

```bash
python tests/test_agent_probes.py
```

The agent is the `dashboard_agent` package; `agent.py` beside it only starts it, and stays so
the image's entrypoint (`python /app/agent.py`) never changes. Tests load the agent through
`tests/_agent_src.py`, never by a path of their own, so their checks cover every module of it.

`tests/test_agent_runner_contract.py` is the one that matters most: the agent vendors
its own copy of the request canonicalization (this image versions independently of the
dashboard, like `runners/promote`), and that test pins the copy against
`web_dashboard/services/agent_signing.py` byte for byte. Drift there would produce
signatures that are always generated and never verify — a failure that looks like a
revoked agent rather than a bug.

Since 2.20 the agent also signs with ML-DSA-65 when the dashboard asks for it
(`Dashboard.sync_signing_keys`), and from then on refuses a job that lacks the second
signature. Since 2.21 the same exchange also gives it a new dashboard signing key, when that
is being replaced. `tests/test_agent_pq_signatures.py` runs this client against the real API.
