# A SQL Server governed by Entitle

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to show a database login with `sysadmin` that exists only for the length of an Entitle grant, on a SQL Server.

Part of [Entitle Integration](../entitle.md).

Entitle's **Microsoft SQL Server** connector creates ephemeral logins, which needs a server-level
login that can grant `sysadmin`. The managed flavours (RDS, Azure SQL, Cloud SQL) refuse that, so the
dashboard keeps the connector off for them. A SQL Server the dashboard runs itself has no such limit.

## What the button does

On the **Portainer** tab of **Containers**, **SQL Server for Entitle** (one `sqlserver_entitle_deploy`
job):

1. **Deploys a SQL Server 2019 stack** on the selected Portainer environment. It uses the
   **Developer** edition and wants about 2 GB of memory. The `sa` password is generated and held only
   in the stack's environment.
2. **Registers it in Entitle** as a **Microsoft SQL Server** integration, with `sa` as the service
   login and version `2019`.

If registration fails, the stack is left running and the job says so, so you can fix the cause and
retry. **Retire** (`sqlserver_entitle_retire`) removes the integration and then the stack, and keeps
the stored state if either half fails so the retry has something to work from.

## The licence

The image starts only when the licence is accepted, and **the dashboard never accepts it for you**.
The form has a checkbox linking Microsoft's terms; with it unticked nothing is deployed, and the API
refuses the request too. **Developer edition is licensed for non-production use**, so this is a lab or
demo pattern. Do not put real data in it.

## Before you start

- **Entitle resource registration** is on (`entitle_registration_enabled`).
- A Portainer environment is connected, with room for about 2 GB.
- Only one can be registered at a time. A second would overwrite the stored state and orphan the
  first integration, so it is refused until you retire the first.

## Reachability is yours to arrange

As with [Grafana](grafana.md), the dashboard does not infer how Entitle reaches the database.
Direct registration needs the port you enter open to Entitle's egress ranges; the agent option needs
an Entitle agent, which is Kubernetes-only. A registration that succeeds with an unreachable port
looks healthy in Entitle and fails on the first grant with a connect timeout.

## Not verified

Built against Entitle's published connector page and not run against a live tenant or a live SQL
Server. The connector supports 2017 and 2019 only, which is why the image is pinned to 2019. Where
Entitle's Add Integration form differs from the keys sent (`server` as `host,port`, `user`,
`password`, `version`), the form wins.

This needs an estate instance: a [POV instance](../../profiles/pov/README.md) does not provision
Portainer.
