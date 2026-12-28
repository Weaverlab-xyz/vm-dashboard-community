# Grafana governed by Entitle

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to stand up a self-hosted application and put it under just-in-time access in Entitle in one step.

Part of [Entitle Integration](../entitle.md).

Most Entitle registrations in this dashboard cover something the dashboard built for another
reason. This one is the other way round: the dashboard builds **Grafana** *for* Entitle to govern.
It is the first self-hosted application of that kind.

## What the button does

On the **Portainer** tab of **Containers**, **Grafana for Entitle** (one `grafana_entitle_deploy`
job):

1. **Deploys a Grafana stack** on the selected Portainer environment, with a generated admin
   password held only in the stack's environment.
2. **Registers it in Entitle** as a **Grafana** integration, using that admin login. Entitle needs
   Grafana Admin and Organization Admin rights to grant and revoke access, which the generated
   account has.

If registration fails, the stack is left running and the job says so, so you can fix the cause and
retry without losing a working Grafana. **Retire** (the `grafana_entitle_retire` job) removes the
integration and then the stack, and reports either half that did not go.

## Before you start

- **Entitle resource registration** is on (`entitle_registration_enabled`).
- A Portainer environment is connected.
- Only **one** Grafana can be registered at a time. A second would overwrite the stored state and
  orphan the first integration, so it is refused until you retire the first.

## Reachability is yours to arrange

The dashboard does not infer how Entitle reaches Grafana.

| Choice | What it means |
|---|---|
| Direct (default) | Entitle's cloud dials the host and port you enter, so that port must admit Entitle's [egress ranges](../entitle.md). The Portainer host's firewall is not edited for you. |
| Through the Entitle agent | Tick the agent box. This needs an Entitle agent token configured, and the agent is Kubernetes-only. |

A registration that succeeds with an unreachable port looks healthy in Entitle and fails on the
first grant, with a connect timeout.

## Not verified

This was built against Entitle's published connector documentation and has not been run against a
live tenant. The application name (`grafana`) and the connection keys (`host`, `port`, `username`,
`password`) are the likely points of failure. When Entitle matches no schema, the job error lists
the keys sent; compare them with **Integrations → Add Integration → Grafana** in your own tenant.

This needs an estate instance: a [POV instance](../../profiles/pov/README.md) does not provision
Portainer.
