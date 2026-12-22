# Sample Ansible playbooks (managed-service starters)

Ready-to-adapt playbooks for configuring **Linux** and **Windows** cloud VMs, plus
**Kubernetes clusters** and **databases**, via the dashboard's **Config
Management** feature
(see [docs/platform/remote-worker.md](../../docs/platform/remote-worker.md)). They are
the Ansible counterpart to [`examples/compose/`](../compose/) — upload one, edit
the placeholders, and run.

## How to run

1. **Upload** the `.yml` to a storage backend — Storage page, or `POST /api/storage/upload`.
2. **Run** — Config Management (`/config-mgmt`) → pick the asset → choose a target
   (a cloud VM's IP + its cloud, or an on-prem group) → optionally set extra vars → Run.
3. **Watch** the job on the Jobs page; output (and CloudWatch/Cloud Logging logs for
   cloud runners) is linked from there.

### Supplying credentials — use a secret, not plaintext

Anything sensitive a play needs (a WinRM/SSH password, a become password, an API
token a task references) can be injected from **Secrets Management** via the run
form's **Use a secret** panel instead of a plaintext extra var — the value is never
shown, never stored on the job, and is scrubbed from the job output (requires the
`secrets:use` permission). Three ways to bind one:

- **As a named variable** — e.g. map `ansible_password` (Windows) or a var the play
  references (`admin_password`, …) to a stored secret.
- **As the become/sudo password** — injected as `ansible_become_password`.
- **As a BeyondTrust Password Safe managed account** — pick the account from the
  live list; the credential is checked out just-in-time.

See [Using a Secrets-Management secret in a run](../../docs/platform/remote-worker/secrets.md#using-a-secrets-management-secret-in-a-run).
Plaintext extra vars still work for non-sensitive parameters.

### Optional: fetch a secret from Password Safe inside the play

Several samples can source their secret **directly from BeyondTrust Password Safe**
instead, without any run-form interaction. Each such play declares an optional
`…_secret` var — set it to a SECRET path (`folder/title`) and the value is fetched
mid-run; leave it blank and the play behaves exactly as before:

| Playbook | Optional var |
|---|---|
| `windows/win-create-local-admin.yml` | `new_admin_password_secret` |
| `database/postgres-create-role.yml` | `target_role_password_secret` |
| `database/mysql-create-user.yml` | `target_user_password_secret` |
| `database/oracle-create-user.yml` | `target_user_password_secret` |
| `database/mongodb-create-user.yml` | `target_user_password_secret` |
| `ot/entitle-agent-install.yml` | `entitle_agent_token_secret` |
| `portainer/*.yml` | `portainer_pat_secret` |
| `directory/ad-user.yml` | `ad_user_password_secret` |
| `directory/ad-reset-password.yml` | `ad_new_password_secret` |
| `directory/ldap-password.yml` | `ldap_new_password_secret` |
| `network/vyos-ad-site-vpn.yml` | `psk_secret` on each entry of `vpn_tunnels` |

The `PASSWORD_SAFE_*` credentials are auto-injected into every runner, so nothing else
is needed. The lookup runs on the **controller** (the runner container), so a remote
target never needs Password Safe reachability — that's why it works in the Windows
play too. [`password-safe/`](password-safe/) has the full treatment, including the
managed-account variant and the write-side modules.

Two things to know:

- **The Password Safe path wins** when both it and a directly-supplied value are set.
  The fetch writes to a private `_ps_*` fact rather than back onto the caller's
  variable — Ansible extra vars outrank `set_fact`, so writing back would be silently
  ignored whenever the value was also supplied.
- **Connection credentials stay with the run form.** Binding the SSH key, become
  password or `ansible_password` through **Use a secret** covers cases an in-playbook
  lookup can't (SSH keys, `sshpass`, ephemeral cloud secrets). These `…_secret` vars
  are for secrets a *task* consumes.

## Linux (`linux/`)

`- hosts: all`, `become: yes`, generic modules so they span Debian/Ubuntu and
RHEL/Rocky/Alma. These run cleanly via the **cloud runner** (it SSHes to the VM IP
as the per-cloud user with the key the dashboard injected at deploy) or the local runner.

| File | Purpose |
|---|---|
| `patch-and-reboot.yml` | Update all packages; reboot only if required |
| `ssh-hardening.yml` | Disable root login + password auth, tighten sshd (validated reload) |
| `create-admin-user.yml` | Create a sudo user + authorized key (params via extra_vars) |
| `install-docker.yml` | Install Docker Engine from the official repos, enable the service |
| `node-exporter.yml` | Install Prometheus node_exporter as a systemd unit (:9100) |
| `nginx-web.yml` | Install + enable nginx, serve a sample page (:80) |
| `epml-activate.yml` | Activate an already-installed BeyondTrust EPM for Linux agent (token bound at run time) |
| `pmul-ansible-entitlement.yml` | Entitle Ansible's `pbrun` become probe in a PMUL role — run against the **policy server**, not the managed client |

## Docker Swarm (`swarm/`)

`hosts: all`, `become: true` plays that stand up and operate a Swarm on **on-prem
Linux hosts** — Swarm's natural home. Prerequisite: Docker, via
[`linux/install-docker.yml`](linux/install-docker.yml).

| File | Purpose |
|---|---|
| `swarm-init.yml` | Initialise a manager; prints the worker + manager join commands |
| `swarm-join.yml` | Join a node as worker (default) or manager |
| `swarm-open-ports.yml` | Open 2377/tcp, 7946/tcp+udp, 4789/udp (firewalld or ufw) |
| `swarm-stack-deploy.yml` | `docker stack deploy` a compose file on a manager |
| `swarm-status.yml` | Read-only — node role, and on a manager the nodes/services/stacks |
| `swarm-leave.yml` | Remove a node from the swarm (guarded; `confirm: true` required) |

### Bootstrapping a cluster

Config Management runs against **one target per run**, so a cluster is built one node
at a time with the join token relayed between runs:

1. `swarm-open-ports.yml` on every node (skip if your network already allows it).
2. `swarm-init.yml` on the first manager → its output contains `manager_addr` and
   `join_token`.
3. `swarm-join.yml` on each remaining node, passing those two as extra vars
   (`join_role: manager` for additional managers, using the manager token).
4. `swarm-status.yml` on the manager to confirm everyone arrived.

**Use the local runner.** Cloud runners don't forward plaintext extra vars, and the
relay depends on them.

### Keeping the token out of job output

Set `join_token_secret` on **both** halves and the token is never printed anywhere:

```
swarm-init.yml   join_token_secret: infra/swarm-worker-token   # writes it
swarm-join.yml   join_token_secret: infra/swarm-worker-token   # reads it back
```

`swarm-init.yml` stores the token with `beyondtrust.secrets_safe.secrets_create` and
prints only the path; `swarm-join.yml` fetches it with the lookup. Both use the
auto-injected `PASSWORD_SAFE_*` credentials, so there's nothing extra to configure —
but the **write side needs create rights** on `token_safe` (default `Automation`),
which is more than the read scope the other samples need, and the safe and folder must
already exist ([`password-safe/onboard-safe-and-account.yml`](password-safe/onboard-safe-and-account.yml)
creates them).

Three things worth knowing:

- **Without those paths set, the join token is printed** by `swarm-init.yml` —
  deliberately, since the relay needs you to read it. Anyone who can see the job and
  reach `:2377` can then join the swarm, so rotate it when you're done
  (`docker swarm join-token --rotate worker`) or use the Password Safe route above.
- **These drive the `docker` CLI, not `community.docker`.** That collection isn't in
  the runner image's documented set, and its modules would additionally need the
  Docker SDK for Python on every target, which `install-docker.yml` doesn't install.
  Idempotency is hand-rolled off a `docker info` state probe and pinned by
  `tests/test_playbook_swarm.py`.
- **Swarm honours the compose `deploy:` block** — `replicas`, `placement`,
  `update_config` — so the [`examples/compose/`](../compose/) files work here and can
  be extended with them. That's the opposite of the dashboard's *cloud* compose deploy
  (Containers → Cloud), which targets ECS/ACI/GCE and rejects those keys outright.

## Kubernetes: k3s (`k3s/`)

`hosts: all`, `become: true` plays that **build** an on-prem Kubernetes cluster —
something the dashboard otherwise can't do (its Terraform modules are cloud-only and
Rancher is import-only). k3s: single binary, bundled CNI, and a join token that's just
a file read.

| File | Purpose |
|---|---|
| `k3s-server-init.yml` | Install the first control-plane node; store or print the node token |
| `k3s-join.yml` | Join a node as `agent` (default) or additional `server` |
| `k3s-open-ports.yml` | Open 6443/tcp, 8472/udp, 10250/tcp (+ etcd for HA) |
| `k3s-kubeconfig.yml` | Fetch the admin kubeconfig, rewrite its server address, print or store |
| `k3s-status.yml` | Read-only — service state, version, and on a server the nodes/pods |
| `k3s-uninstall.yml` | Run k3s's uninstall script (guarded; `confirm: true` required) |
| `k3s-spiffe-auth.yml` | Make the API server accept SPIFFE JWT-SVIDs as bearer tokens (needs 1.34+; **never live-validated**) |
| `k3s-spiffe-unlink.yml` | Undo `k3s-spiffe-auth.yml`, keeping any other authenticator (Dex) the API server trusts |
| `k3s-dex-auth.yml` | Make the API server accept Dex ID tokens for **people** — usernames and groups `dex:`-prefixed. **Required** after `k3s-server-init.yml`: Dex is the only way people reach an on-prem cluster (needs 1.34+; see [`dex/`](dex/README.md)) |

`k3s-spiffe-auth.yml` and `k3s-dex-auth.yml` share one `AuthenticationConfiguration` (k3s
takes a single `--authentication-config`). Each replaces only its own entry, keyed by its
username prefix, so either can be run, re-run or undone without touching the other's.

### Building a cluster

Same node-by-node shape as `swarm/`, since a run targets one host:

1. `k3s-open-ports.yml` on every node (skip if your network already allows it).
2. `k3s-server-init.yml` on the first server → gives you `server_url` and the node token.
3. `k3s-join.yml` on each remaining node (`node_role: server` for extra control-plane
   nodes — the first server must have been started with `cluster_init: true`).
4. `k3s-status.yml` on a server to confirm everyone registered.
5. `k3s-kubeconfig.yml` on a server to collect the kubeconfig for registration. This is the
   dashboard's own (admin) credential and break-glass, not something to hand to people.
6. `k3s-dex-auth.yml` on each server, against a Dex from [`dex/`](dex/README.md). People
   reach on-prem clusters only through Dex.

**Use the local runner**, and note the install fetches `get.k3s.io` over HTTPS, so the
nodes need egress. Air-gapped installs are out of scope.

### A workload reaching the cluster with a short-lived token

`k3s-spiffe-auth.yml` is the last step of a five-stage chain that spans this directory
and `spire/`, and the dashboard drives the whole chain from a button on a SPIRE lab's row: a SPIRE-attested workload fetches a JWT-SVID over the Workload API and `kubectl`
sends it as the bearer token, so nothing is stored on disk or in a vault. It exists because
`--authentication-config` is a kube-apiserver flag and **EKS, AKS and GKE do not expose it**
— a self-managed cluster is the only place the pattern works at all. (For *people* the
managed clouds each accept one public OIDC issuer, which is enough for Dex — see
[`dex/`](dex/README.md).)

Run order, alternating hosts:

1. `k3s-server-init.yml` — on the **k3s node**. A plain VM becomes a k3s server.
2. `spire/spire-oidc-provider.yml` — on the **SPIRE server**. Publishes the trust domain as
   an OIDC issuer, serving TLS with an SVID SPIRE issued itself.
3. `spire/spire-k8s-entry.yml` — on the **SPIRE server**. A join token for the k3s node, and
   the workload entry carrying the `k8s` audience.
4. `spire/spire-agent-install.yml` — on the **k3s node**. The agent, and the first real
   proof: it fetches a JWT-SVID *as the workload account* before reporting success.
5. `k3s-spiffe-auth.yml` — on the **k3s server**. The `AuthenticationConfiguration`, the
   apiserver flag as a `config.yaml.d` drop-in, an RBAC binding whose subject is the SPIFFE
   ID, and a kubeconfig holding no credential.

**None of the five has been run against a live pair yet.** Step 5 edits the API server's
authentication configuration, so read its "If k3s will not come back" note first — the
recovery is deleting one drop-in file. The reasoning, and the comparison against the
ServiceAccount-token path the dashboard already has, is in
[docs/design/workload-k8s-short-lived-token.md](../../docs/design/workload-k8s-short-lived-token.md).

Set `node_token_secret` / `kubeconfig_secret` on both halves to route the token and
kubeconfig through Password Safe instead of job output — the same pattern as
`swarm/`, and the write side needs create rights on the safe.

### Running playbooks against the cluster you just built

Once registered, a `cloud=local` cluster is a Config Management target like any other:
pick it under **Kubernetes Clusters** and run the [`k8s/`](k8s/) samples against it.

It runs differently from a cloud cluster, though, and the difference is the reason it
works at all. An EKS/AKS/GKE run is dispatched to a transient runner *inside* that cloud,
because the control plane is private to its VPC. Your on-prem cluster is the opposite
case — an ECS task has no route to your LAN — so the run happens in a sibling container
**on the dashboard host**, which is the only thing with line-of-sight. Two consequences:

- The dashboard host needs a working `docker` CLI and network reach to the cluster's API
  address. A dashboard deployed *in* a cloud has neither and will refuse the run with a
  message saying so.
- Local filesystem storage works fine for these runs. The "move it to S3 first" rule
  exists because in-cloud runners can't read the dashboard's disk; the local runner is
  the dashboard's disk.

### One thing that will bite you otherwise

- **The registered kubeconfig is stored and used verbatim, as standing cluster-admin.**
  The dashboard only rewrites *cloud* exec-auth kubeconfigs; anything else is used
  as-is. k3s's admin kubeconfig is a client certificate you can't revoke without
  re-issuing the cluster CA. For anything past a lab, mint a dedicated ServiceAccount
  with a scoped ClusterRole and register a kubeconfig built from its token.

  This matters more now that the cluster is a Config Management target: that credential
  is no longer just stored, it's what every playbook run authenticates with. Registering
  cluster-admin means anyone who can start a run has cluster-admin.

Importing into Rancher works — the agent dials *outbound*, so no inbound opening is
needed — but the Rancher node's firewall only auto-whitelists clusters the dashboard
*provisioned*. A registered cluster has no known egress IP, so add your site's NAT
address to `rancher_allowed_source_cidrs` by hand.

## Kubernetes: KubeSolo (`kubesolo/`)

`hosts: all`, `become: true` plays that put a **single-node** Kubernetes on an edge or
plant-floor host and then install the BeyondTrust Entitle agent on it. Where `k3s/`
builds a cluster you can join nodes to, KubeSolo is deliberately one machine: no etcd,
no leader election, a control plane in about 200 MB, and stock Helm charts unmodified.
The point is running the *same* Entitle agent from the *same* chart on a plant IPC as in
the datacenter.

| File | Purpose |
|---|---|
| `kubesolo-install.yml` | Install KubeSolo, plus helm and kubectl; optionally trust a corporate root CA first |
| `kubesolo-status.yml` | Read-only — node, pods, footprint, and the agent release if present |
| `kubesolo-uninstall.yml` | Remove KubeSolo and its state (guarded; `confirm: true` required) |

The Entitle agent plays are shared with the OT broker and live in [`ot/`](#ot-demo-the-dmz-brokers-plays-ot);
they find KubeSolo's kubeconfig themselves.

KubeSolo bundles CoreDNS, kube-proxy, containerd's CNI plugins and local-path storage,
so there is no networking step. It does **not** bundle a kubectl — there is no
`k3s kubectl` equivalent — so `kubesolo-install.yml` installs kubectl and helm on the
host and every play shells out to them, for the same reason `k3s/` does: the VM runner
image ships no `kubernetes.core`.

### Installing the agent

The [OT demo cell](../../docs/profiles/demo/ot-demo-cell.md) runs k3s, not KubeSolo, so
these plays are for edge and plant-floor hosts where KubeSolo is the right fit.

1. `kubesolo-install.yml` — set `node_ca_pem` if an inspecting proxy re-signs your
   egress, because containerd's pull fails first and looks like a blocked port.
2. `kubesolo-status.yml` — captures the idle baseline.
3. `ot/entitle-agent-install.yml` — bind the agent token to `entitle_agent_token` with the
   run form's **Use a secret**, or set `entitle_agent_token_secret` to a Password Safe
   path. The play hands it to helm in a 0600 values file, never `--set`.
4. `kubesolo-status.yml` again — the delta is your sizing number.

**Egress**: `agent.<region>.entitle.io` on 443 **and** 8080, plus DNS. 8080 is the
agent's primary channel and is plain HTTP, not TLS. A tenant onboarded before
2026-07-07 also needs `ghcr.io` and `gcr.io/datadoghq`.

The values in `ot/entitle-agent-install.yml` deliberately override three chart defaults
that are wrong for one node — three replicas with no anti-affinity, a Datadog sidecar
that `datadog.enabled: false` does *not* remove, and a cloud `platform.mode`. See
[docs/cloud-services/kubernetes/kubesolo.md](../../docs/cloud-services/kubernetes/kubesolo.md) for why each one, the two separate trust
stores TLS inspection breaks, and the hardcoded `imagePullPolicy: Always` that stops a
pod restarting while the WAN is down.

## OT demo: the DMZ broker's plays (`ot/`)

The [OT demo cell](../../docs/profiles/demo/ot-demo-cell.md)'s DMZ broker runs k3s with
the Entitle agent and an OpenFaaS function runtime, and the cell's deploy queues these
against it. Each finds the cluster itself (k3s first, then KubeSolo), so the agent plays
also serve a standalone KubeSolo host. See [`ot/README.md`](ot/README.md).

| File | Purpose |
|---|---|
| `entitle-agent-install.yml` | Install the Entitle agent chart with single-node values, after a pre-flight egress probe from a pod |
| `entitle-agent-uninstall.yml` | Remove the release (guarded; `confirm: true` required) |
| `openfaas-function-deploy.yml` | Deploy an Entitle REST adapter onto the broker's OpenFaaS runtime |
| `fuxa-admin-rotate.yml` | Rotate the cell HMI's admin password, from the broker |

## Windows (`windows/`)

WinRM playbooks using `ansible.windows` / `community.windows`. The static
connection settings live in each play's `vars:`; you supply the login at run time —
the admin password via **Use a secret** (recommended: bind `ansible_password` to a
stored secret or a Password Safe managed account, so it's never shown or logged), or
as a plaintext extra var:

```
ansible_user: azureuser
ansible_password: <bind via Use a secret, or the deploy-time admin password>
```

| File | Purpose |
|---|---|
| `win-updates.yml` | Install security/critical updates, reboot |
| `win-firewall-baseline.yml` | Ensure firewall profiles enabled; sample allow rule |
| `win-install-software.yml` | Install packages via Chocolatey (git, 7zip, …) |
| `win-create-local-admin.yml` | Create a local user + add to Administrators |
| `win-feature-iis.yml` | Install the IIS web server role |
| `adcs-pipeline-template.yml` | Create the certificate template + enrollment account on an existing AD CS CA, for the Password Safe [Certificate plugin](certificates/) |

### Running the Windows samples

**The local runner is the proven path.** Set `ansible_runner = local`, target the
Windows VM's IP, ensure **WinRM is reachable** (ports 5985/5986; open it in the
NSG), and supply `ansible_user` + the admin password (via **Use a secret**, or as
extra vars). On-prem Hyper-V Windows hosts work the same way and are already wired
into the dashboard inventory.

The **cloud runner** now injects named-variable / become secrets through each
provider's secret channel (it builds an `-e @file` inside the container), so it can
carry `ansible_password` too — for Windows that's the **Azure (ACI)** runner. A play
that sets `ansible_connection: winrm` in its `vars:` overrides the runner's default
SSH connection, so a WinRM run on ACI is now workable. It's newer than the local
path, so validate it end-to-end for your image before relying on it. (The ECS /
Cloud Run runners are for Linux SSH targets.)

## Certificates (`certificates/`)

The lab for the Password Safe **Certificate** custom plugin, which makes an x.509
certificate a managed credential: the managed account holds the PKCS#12 passphrase and
Secrets Safe holds the bundle it opens.

| File | Purpose |
|---|---|
| `nginx-mtls-endpoint.yml` | nginx on :8443 demanding a client certificate, echoing the presented subject DN |
| `ci-fetch-cert.yml` | Fetch both halves from Password Safe and authenticate to that endpoint |

The subject-DN echo is the point: `curl` succeeding proves TLS completed, but the endpoint
answering `CN=svc-deploy-pipeline` proves the plugin's certificate authenticated as the
right *identity*. See [`certificates/README.md`](certificates/README.md) for the order to
run them in and what each one proves.

## SPIFFE / SPIRE (`spire/`)

The lab for the Password Safe **SPIFFE SVID** custom plugin, which brings a SPIRE trust
domain into BeyondInsight as a Managed System. Cloud-agnostic — only the VM creation and
the network ACL differ between Azure, GCP and AWS.

| File | Purpose |
|---|---|
| `spire-server-install.yml` | SPIRE 1.16.0 under systemd: one trust domain, sqlite datastore, and `admin_ids` |
| `spire-open-ports.yml` | Open tcp/8081 on the host firewall — the cloud ACL is a separate gate |
| `spire-seed-entries.yml` | 11 registration entries, of which discovery should return 8 |
| `spire-admin-identity.yml` | Mint the admin X509-SVID and write its PKCS#12 into Password Safe |

Discovery returning **8 of 11** is the assertion, not "discovery succeeded": the three
exclusions are one node/agent entry and two privileged ones, and the plugin once shipped
with a filter bug that silently narrowed the inventory while still reporting success. The
admin credential moves one way only — into Password Safe under `no_log`, never back
through the job log. See [`spire/README.md`](spire/README.md) for the order to run them
in and what each one proves.

## Dex — one issuer for people (`dex/`)

Dex federates your existing IdP into one OIDC issuer that the dashboard's SSO and every
cluster's API server can trust, so a person and their groups mean the same thing everywhere.
**Required for on-prem clusters** (it is the only way people reach a k3s cluster);
**optional and not the default** for managed clusters and for dashboard sign-in.

| File | Purpose |
|---|---|
| `dex-helm.yml` | Dex 2.45.1 on k3s (chart and image pinned), HTTPS-only on the node address, lab CA or your certificate, `kubernetes` + `dashboard` clients; checks the advertised issuer |
| `dex-remove.yml` | Remove Dex and its authenticator, keeping SPIFFE's if present |

Then `k3s/k3s-dex-auth.yml` on each k3s server that should trust it. See
[`dex/README.md`](dex/README.md) for the order and what has been verified, and
[docs/design/agent-and-human-identity.md](../../docs/design/agent-and-human-identity.md) for
why Dex is for people and SPIRE for workloads.

## The agent cell (`agent/`)

A non-human principal that reads the estate through the dashboard's own MCP server, and
can be stopped while somebody watches. Cloud-agnostic, and it needs a host that is
already a SPIRE agent node — the `spire/` plays above are the prerequisite.

| File | Purpose |
|---|---|
| `agent-install.yml` | The worker, its 0600 token file and a systemd unit |
| `agent-spiffe-entry.yml` | One registration entry on the SPIRE **server**, so the worker can attest |
| `files/mcp_agent.py` | The worker itself |

**Two credentials, and they are not the same one.** The SVID is the worker's identity —
re-fetched every loop, stored nowhere. The PAT is its authorization to this dashboard —
scoped to a user's RBAC, expiring, revocable instantly. The SVID does **not** authenticate
to `/mcp`, which takes a Bearer PAT and has no mTLS path; bridging them would need the
Password Safe SPIFFE SVID plugin, whose configuration question the SPIRE lab records as
unresolved. The worker names both in one log line so the gap stays visible. See
[`agent/README.md`](agent/README.md).

## Kubernetes (`k8s/`)

Localhost plays (`- hosts: localhost`, `connection: local`) using `kubernetes.core`.
Pick a registered/provisioned cluster as the target (Config Management → target kind
**Kubernetes cluster**). The dashboard token-preps the cluster's kubeconfig and injects
it into the runner (`K8S_AUTH_KUBECONFIG` / `KUBECONFIG`) — you supply nothing for the
connection. These **always run on the in-cloud runner** (ECS / ACI / Cloud Run) so they
reach a private API server and bypass the corporate TLS-inspecting proxy; they use the
`chrweav/ansible-cloud` image (kubernetes.core + the helm CLI), not `ansible-winrm`.

| File | Purpose |
|---|---|
| `list-nodes.yml` | Read-only smoke test — list node names via `k8s_info` |
| `namespace-ensure.yml` | Create a namespace (`k8s_namespace`) |
| `deployment-apply.yml` | Apply a sample nginx Deployment + Service |
| `helm-install.yml` | `helm upgrade --install` a chart (`helm_release`/`helm_chart`/…) |
| `ci-deploy-with-ps-token.yml` | Deploy as a namespace-scoped Deployer, then assert another namespace is refused |
| `ci-read-with-ps-token.yml` | Read cluster-wide as a Reader, then assert reading a Secret is refused |

The last two are the odd ones out: they **blank** the injected kubeconfig and authenticate
with a bound ServiceAccount token they fetched from Password Safe themselves — the consumer
half of the Workload Lab's Kubernetes tab. See [`k8s/README.md`](k8s/README.md) for the
order to run them in and the two traps they encode.

## Databases (`database/`)

Localhost plays using `community.postgresql` / `community.mysql` / `community.general`
(mssql) / `community.mongodb`, and `python-oracledb` for Oracle (there is no official Oracle
Database collection, so that sample drives the driver directly). Pick a provisioned **or registered** database as the target (Config Management →
target kind **Databases**). The dashboard resolves the admin credential server-side — from
the provisioning job for a database it built, or a just-in-time Password Safe
managed-account checkout for a registered one — and injects
it as **scrubbed** extra-vars — `db_login_host`, `db_login_port`, `db_login_user`,
`db_login_password` (and `db_name`) — so you never see or type it. Like the k8s plays,
these use the `ansible-cloud` image: on the in-cloud runner for a cloud-hosted database
(in-subnet with line-of-sight to the private endpoint), or a sibling container on the
dashboard host for an on-premises one. For a new **role/user** password, bind a
Secrets-Management secret via **Use a secret** (mapped to `target_role_password` /
`target_user_password`) rather than a plaintext extra var.

| File | Purpose |
|---|---|
| `postgres-create-database.yml` | Create a PostgreSQL database (`target_db_name`) |
| `postgres-create-role.yml` | Create a PostgreSQL login role (`target_role` + secret pw) |
| `mysql-create-database.yml` | Create a MySQL database (`target_db_name`) |
| `mysql-create-user.yml` | Create a MySQL user (`target_user` + secret pw) |
| `sqlserver-create-database.yml` | Create a SQL Server database (`target_db_name`) |
| `oracle-create-user.yml` | Create or reset an Oracle user (`target_user` + secret pw, `target_user_grants`); `db_name` is the PDB service |
| `mongodb-create-database.yml` | Create a MongoDB database + collection by creating an index (`target_db_name`) — works on Atlas |
| `mongodb-create-user.yml` | Create a MongoDB user (`target_user` + secret pw, `target_roles`) — **self-hosted only**; refuses Atlas |

MongoDB targets also get `db_auth_source`, `db_tls` and `db_replica_set` (and `db_provider`)
alongside the `db_login_*` vars. **Atlas:** the run connects from the Config Management
runner, not the PRA tunnel, so the runner's egress IP must be on the cluster's access list
(Settings → Databases → MongoDB Atlas → extra access CIDRs); and Atlas denies `createUser`
over the wire, so users are made in Atlas, not by a play.

## Portainer (`portainer/`)

Localhost plays that reach **out** to the Portainer REST API with
`ansible.builtin.uri` — they configure your Docker hosts *through* Portainer rather
than SSHing to them, so nothing is installed on a host. Pick **Portainer** in the run
form's target list: it is its own target family, with no id and no SSH user, and it
appears whenever the integration is on and a URL + token are stored.

The one exception is `portainer-edge-env-ensure.yml`, which installs the Edge agent on
a Docker host and is therefore a **VM** run. Each sample's header names its target.

The connection is **auto-injected** when Portainer is configured — from Settings →
Integrations → Portainer CE, or written by a managed-node deploy. `PORTAINER_URL`,
`PORTAINER_PAT` and `PORTAINER_VERIFY_SSL` arrive as environment variables on the
runner (the same channel as the `PASSWORD_SAFE_*` vars), so you supply nothing for the
connection and the token never appears in a job's output — it's added to the scrub set.
Override `portainer_url` / `portainer_pat` as extra vars to target a different server.

`PORTAINER_VERIFY_SSL` is worth honouring rather than hard-coding `validate_certs: true`:
a dashboard-deployed node serves a **self-signed** certificate on :9443, so the deploy
turns verification off and these plays follow suit.

| File | Purpose |
|---|---|
| `list-endpoints.yml` | Read-only smoke test — list environments and their online status |
| `deploy-stack.yml` | Create **or update** a compose stack (`stack_name`, `endpoint_id`, `stack_file`/`stack_content`) |
| `stack-remove.yml` | Remove a stack; a missing stack is a no-op, not a failure |
| `prune-containers.yml` | Reclaim disk — prune stopped containers, optionally images/volumes |
| `portainer-team-ensure.yml` | Create the teams JIT access is granted through (`team_name` / `team_names`) |
| `portainer-env-access.yml` | Give a team standing access to an environment (`team_name` + `endpoint_id`/`endpoint_name`, `state`) |
| `portainer-jit-prereqs.yml` | Both of the above in one run — what the JIT adapter needs before it can be paired |
| `portainer-edge-env-ensure.yml` | Register a Docker host as an Edge environment **and** install the agent on it (a **VM** target) |

> `prune-containers.yml` is destructive, and `prune_volumes: true` deletes any volume
> not attached to a container. It is off by default; opt in deliberately.

The API tasks set `no_log: true` because the token rides the request headers — a
PS-fetched token is never seen by the dashboard, so it can't be scrubbed from job
output the way the injected one is. That also masks API error bodies; drop the
`no_log` on a single task temporarily if you need to debug a failing call.

## Password Safe (`password-safe/`)

Playbooks that fetch their **own** secrets from BeyondTrust Password Safe at runtime via the
`beyondtrust.secrets_safe` Ansible Galaxy collection's `secrets_safe_lookup` plugin — the
*in-playbook* counterpart to the dashboard's out-of-band **Use a secret → managed account**
checkout. When BeyondTrust is enabled, the dashboard **auto-injects** the OAuth credentials
as `PASSWORD_SAFE_*` env into every runner, so the lookups just work (no per-run setup, no
ephemeral-secrets gate). Both runner images ship the collection.

| File | Purpose |
|---|---|
| `lookup-managed-account.yml` | Retrieve a rotated managed-account password (`system/account`) |
| `lookup-secret.yml` | Retrieve a stored secret (`folder/title`) and write it to a `0600` file |
| `vm-secret-to-host.yml` | Fetch a secret on the runner, deliver it to a Linux VM target |
| `db-credential-from-ps.yml` | Fetch a DB role password from PS, then create the Postgres role |
| `onboard-safe-and-account.yml` | Management — create a safe/folder/secret via `beyondtrust.password_safe` |

See [password-safe/README.md](password-safe/README.md) for the credential contract, path
formats, and a standalone `docker run` smoke test.

## Directories: Active Directory and LDAP (`directory/`)

Plays that change an **on-premises directory** registered on the Directories page
through a remote agent (see [docs/preview/directories/on-premises.md](../../docs/preview/directories/on-premises.md#discover-register-and-change-them)).
In Config Management, pick the directory under **On-Prem Directories (via agent)** and
choose the transport:

- **LDAP** for the `ldap-*` plays: a `hosts: localhost` play on the agent's runner that
  connects to the directory with `community.general.ldap_*`. Works with OpenLDAP, 389-DS,
  FreeIPA and Active Directory.
- **WinRM** for the `ad-*` plays: `microsoft.ad` modules on a domain controller, or on a
  domain-joined management host you name, over HTTPS (5986).

You supply no credential. The run checks out the directory's **Password Safe managed
account** for that run only, and injects it with the connection as `dir_host`,
`dir_port`, `dir_use_ldaps`, `dir_base_dn`, `dir_domain`, `dir_bind_dn` and
`dir_bind_password`. A WinRM run also logs on as that account. Every task that touches
a password is `no_log`, and the agent redacts the bind password from the output.

To run these plays outside the dashboard, set the `dir_*` vars yourself, plus
`ansible_user` / `ansible_password` for WinRM.

**Changes (Active Directory, WinRM):**

| File | Purpose | Required vars |
|---|---|---|
| `ad-user.yml` | Create, update, disable or remove a user; add it to or take it out of groups | `ad_user_name` |
| `ad-group.yml` | Create a group; add, remove or set its members | `ad_group_name` |
| `ad-ou.yml` | Create an OU, protected from accidental deletion | `ad_ou_name` |
| `ad-reset-password.yml` | Reset a password, optionally forcing a change at next logon and unlocking the account | `ad_user_name`, `ad_new_password` or `ad_new_password_secret` |
| `ad-remove-computer.yml` | Delete computer objects, for example those left behind by destroyed servers | `ad_computers`, `confirm: true` |
| `ad-join-computer.yml` | Join a Windows server to the domain; WinRM logs on as the server's local administrator. The dashboard runs it after a GCE deploy that chose a GCP DNS link | `dir_domain`, `dir_bind_dn`, `dir_bind_password` (injected) |
| `ad-harden-posture.yml` | Report weak posture (stale or disabled admins, service accounts that still allow RC4, accounts without pre-authentication, the machine account quota, `krbtgt` age) and, with `confirm: true`, repair it for the accounts you name | none to report; `confirm: true` to change |
| `ad-insights-collector-prep.yml` | Check a member server against the BeyondTrust Insights collector's requirements and, with `confirm: true`, set up the collector account's groups and the domain controllers' firewall rules. Put the server in **WinRM host** | none to check; `confirm: true` to change |

**Changes (any LDAP directory):**

| File | Purpose | Required vars |
|---|---|---|
| `ldap-entry.yml` | Add or remove an entry (removing needs `confirm: true`) | `ldap_dn`, `ldap_object_class` |
| `ldap-attrs.yml` | Replace, add or remove attribute values | `ldap_dn`, `ldap_attributes` |
| `ldap-group-membership.yml` | Add or remove group members (`member`, `uniqueMember` or `memberUid`) | `ldap_group_dn`, `ldap_members` |
| `ldap-password.yml` | Set a password with the Password Modify operation; for AD use `ad-reset-password.yml` | `ldap_user_dn`, `ldap_new_password` or `ldap_new_password_secret` |

**Read-only reports:**

| File | Purpose |
|---|---|
| `ldap-search.yml` | Search with a filter and attributes; print the results |
| `ad-audit-stale-accounts.yml` | Enabled users with no logon in N days (default 90) or never logged on, plus "password never expires" and "password not required" |
| `ad-audit-privileged-groups.yml` | Recursive members of Domain Admins, Enterprise Admins, Schema Admins, Administrators and the other operator groups |
| `ad-audit-stale-computers.yml` | Enabled computer accounts with no logon in N days. Clean them up with `ad-remove-computer.yml` |
| `ad-dc-health.yml` | Domain controller health: replication, FSMO holders, and per DC its core services, clock offset, SYSVOL state and LDAPS certificate. The [Directory health](../../docs/preview/directories/health.md#the-domain-controller-check) page runs it as `builtin:ad-dc-health` and reads its report back |

The reports print a summary and record it with `set_stats`, so it is in the job's
output. Every play supports `--check`.

The runner image (`chrweav/ansible-cloud`) carries `python-ldap`, `pywinrm` and the
`microsoft.ad` collection. An agent picks it through `ansible.directory_image`, falling
back to `ansible.db_image`.

## Network: AD over a site-to-site VPN (`network/`)

| File | Purpose |
|---|---|
| `vyos-ad-site-vpn.yml` | Configure an **on-prem VyOS 1.4** router for the cloud's managed VPN, so cloud servers reach the domain controllers: two IKEv2 tunnels with BGP, only the DC subnets advertised and only the cloud networks accepted, and a forward firewall that allows only the AD ports to the DCs |

It runs against the router over SSH (`network_cli`), from the local runner or a remote
agent that reaches it, and refuses without `confirm: true`. The tunnel keys come from
`psk` (Use a secret) or `psk_secret` (a Password Safe path). They are applied in a
`no_log` task, and the configuration the play prints never contains them. Run it with
`--check` first. The runner needs the `vyos.vyos` and `ansible.netcommon` collections.

Why VyOS on-prem with the cloud's managed VPN, and what it costs: see
[Connecting on-prem AD to the cloud](../../docs/preview/directories/on-premises.md#connecting-on-prem-ad-to-the-cloud).

## Notes

- These are starting points — review and adapt before running against real hosts.
  `ssh-hardening.yml` disables SSH password auth, so confirm key access first.
- Playbooks use fully-qualified module names. The VM runner image
  (`chrweav/ansible-winrm` — upstream `willhallonline/ansible` + `pywinrm`) ships the
  `ansible.builtin`, `ansible.posix`, `ansible.windows`, and `community.windows`
  collections, so WinRM/Windows works out of the box. The **k8s/database** plays use a
  separate image (`chrweav/ansible-cloud`) carrying `kubernetes.core`,
  `community.postgresql`, `community.mysql`, and `community.general` (+ the helm CLI and
  DB client libs) — selected automatically for those target kinds.
- `tests/test_playbook_samples.py` validates every file here is a well-formed play
  list, so a malformed sample can't ship.
