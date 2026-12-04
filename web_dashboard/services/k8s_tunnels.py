"""PRA and API tunnels, and the Rancher console jump, for managed Kubernetes clusters.

Split out of k8s_service.py: the native PRA `tunnel_type=k8s` jump (`register_pra_tunnel`,
`deregister_pra_tunnel`, `run_tunnel`), the direct-kubectl API TCP tunnel
(`register_api_tunnel`, `deregister_api_tunnel`, `run_api_tunnel`), the Rancher UI web jump
and `open_console`, with the kubeconfig and override parsers they share.

`_resolve_pra_sa_token` deliberately stays in k8s_service: tests replace it and the tunnel
registration here calls it, so it is reached as `_az._resolve_pra_sa_token`.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
import base64
import hashlib
from ..database import K8sCluster
from typing import Optional
from sqlalchemy.orm import Session
from urllib.parse import urlparse


def _parse_api_server(kubeconfig: str) -> str:
    """The current-context cluster's API server URL from a kubeconfig (or "")."""
    try:
        cfg = _az.yaml.safe_load(kubeconfig) or {}
        current = cfg.get("current-context")
        clusters = {c["name"]: c.get("cluster", {}) for c in cfg.get("clusters", [])}
        if current:
            for ctx in cfg.get("contexts", []):
                if ctx.get("name") == current:
                    cl = ctx.get("context", {}).get("cluster")
                    return clusters.get(cl, {}).get("server", "") or ""
        if cfg.get("clusters"):
            return cfg["clusters"][0].get("cluster", {}).get("server", "") or ""
    except Exception as exc:
        _az.logger.warning("kubeconfig parse failed: %s", exc)
    return ""


async def run_tunnel(db: Session, *, cluster_id: str, job_id: str, action: str = "register",
                     jump_group: str = None, jumpoint_name: str = None,
                     pra_credential_ref: str = None, vault_inject: bool = False,
                     vault_account_group_id: Optional[int] = None) -> None:
    """Worker entry for a ``k8s_tunnel`` job: provision/remove the cluster's
    ``tunnel_type=k8s`` PRA jump with Job tracking. Runs as a background job (not
    inline in the request) because the vault-inject path mints a cluster-admin SA
    token via the cluster runner — on a GCP Cloud Run runner that's several minutes,
    which would otherwise hang the request past the gunicorn worker timeout."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        if action == "remove":
            await broadcast_progress(job_id, 20, "Removing the PRA tunnel…")
            await deregister_pra_tunnel(db, cluster_id)
        else:
            await broadcast_progress(job_id, 20, "Provisioning the PRA tunnel…")
            await register_pra_tunnel(
                db, cluster_id, jump_group=jump_group, jumpoint_name=jumpoint_name,
                pra_credential_ref=pra_credential_ref, vault_inject=vault_inject,
                vault_account_group_id=vault_account_group_id)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("k8s tunnel job failed cluster=%s action=%s", cluster_id, action)
        return
    job_service.set_completed(db, job_id)


# ── Phase 3: brokered access ───────────────────────────────────────────────────


def console_url(db: Session, cluster_id: str) -> dict:
    """A link to the cluster's management console (Phase 3a). For Rancher (the only
    wired plane) ``mgmt_endpoint`` holds the Rancher dashboard URL — the server-url
    for the central cluster, a ``/dashboard/c/<id>`` deep-link for imported ones —
    so it's returned directly. Reaching that internal URL is brokered separately by
    :func:`open_console` (the PRA tcp-tunnel) — no public ingress."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    if not row.mgmt_kind or not row.mgmt_endpoint:
        raise _az.K8sError("no management plane launched yet — launch one first")
    ep = row.mgmt_endpoint
    if ep.startswith(("http://", "https://")):
        return {"url": ep, "kind": row.mgmt_kind}
    raise _az.K8sError(f"management plane {row.mgmt_kind!r} has no console URL (mgmt_endpoint is not a URL)")


def _parse_ca_cert(kubeconfig: str) -> str:
    """The current-context cluster's CA certificate (PEM) from a kubeconfig.
    Decodes ``certificate-authority-data``; "" when the kubeconfig uses an
    on-disk CA path or insecure-skip-tls (the k8s tunnel requires the inline cert)."""
    try:
        cfg = _az.yaml.safe_load(kubeconfig) or {}
        clusters = {c["name"]: c.get("cluster", {}) for c in cfg.get("clusters", [])}
        target = None
        current = cfg.get("current-context")
        if current:
            for ctx in cfg.get("contexts", []):
                if ctx.get("name") == current:
                    target = clusters.get(ctx.get("context", {}).get("cluster"))
                    break
        if target is None and cfg.get("clusters"):
            target = cfg["clusters"][0].get("cluster", {})
        data = (target or {}).get("certificate-authority-data")
        if data:
            return base64.b64decode(data).decode("utf-8", "replace")
    except Exception as exc:
        _az.logger.warning("kubeconfig CA parse failed: %s", exc)
    return ""


def _pra_configured() -> bool:
    """True when the sra provider creds + a Jumpoint name for the k8s tunnel are set."""
    return bool(_az._cfg("bt_api_host") and _az._cfg("bt_client_id")
                and (_az._cfg("bt_jumpoint_name")))


def _api_host_from_url(api_url: str) -> str:
    try:
        return urlparse(api_url).hostname or api_url
    except Exception:
        return api_url


def _apply_overrides(row, *, jump_group=None, jumpoint_name=None, pra_credential_ref=None) -> None:
    """Persist provided per-cluster overrides (blank clears, None leaves unchanged)."""
    if jump_group is not None:
        row.jump_group = jump_group.strip() or None
    if jumpoint_name is not None:
        row.jumpoint_name = jumpoint_name.strip() or None
    if pra_credential_ref is not None:
        row.pra_credential_ref = pra_credential_ref.strip() or None


async def register_pra_tunnel(db: Session, cluster_id: str, *, jump_group: str = None,
                              jumpoint_name: str = None, pra_credential_ref: str = None,
                              vault_inject: bool = False,
                              vault_account_group_id: Optional[int] = None) -> dict:
    """Provision the cluster's ``tunnel_type=k8s`` sra protocol-tunnel jump and
    record its id + Terraform state on the row. Idempotent: returns the existing
    ``pra_jump_id`` without recreating when one is already set.

    Per-cluster overrides (persisted; config is the fallback): ``jump_group`` (else
    ``bt_jump_group_name``), ``jumpoint_name`` (else ``bt_jumpoint_name`` — the
    Jumpoint the tunnel routes through), ``pra_credential_ref`` (a secret ref
    resolved to a bt_client_secret override for the apply).

    When ``vault_inject`` is set, a cluster-admin ServiceAccount bearer token is
    minted in the cluster and stored as a PRA Vault token account associated to the
    jump, so PRA injects the credential at session launch — PRA-only access with no
    Entitle. ``vault_account_group_id`` (else ``bt_vault_account_group_id``) places
    the Vault account in a group so a group policy grants it to users."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    if not _pra_configured():
        raise _az.K8sError(
            "PRA is not configured — set bt_api_host, bt_client_id/secret, and a "
            "Jumpoint name (bt_jumpoint_name, the Jumpoint the k8s tunnel routes through)"
        )
    _apply_overrides(row, jump_group=jump_group, jumpoint_name=jumpoint_name,
                     pra_credential_ref=pra_credential_ref)

    # Bring up the shared on-demand Jumpoint host so the tunnel has something to
    # route through (VM/DB deploys do the same). Best-effort; real clouds only —
    # a registered 'local' cluster has no cloud host to manage.
    if row.cloud in ("aws", "azure", "gcp"):
        try:
            from . import jumpoint_host_service
            await jumpoint_host_service.ensure_jumpoint_host(
                row.cloud, _az._cfg(row.cloud + "_region") or row.region or "")
        except Exception as exc:
            _az.logger.warning("k8s tunnel: ensure jumpoint host failed (non-fatal): %s", exc)

    if row.pra_jump_id:
        db.commit()
        return {"pra_jump_id": row.pra_jump_id, "already_registered": True}

    kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
    api_url = row.api_server or _parse_api_server(kubeconfig)
    if not api_url:
        raise _az.K8sError("cluster API URL is unknown — cannot register a k8s tunnel")
    ca = _parse_ca_cert(kubeconfig)
    if not ca:
        raise _az.K8sError(
            "could not extract a CA certificate from the kubeconfig — the k8s "
            "tunnel requires inline ca_certificates (certificate-authority-data)"
        )

    from . import config_service, terraform_pra_service as pra
    cred_ref = row.pra_credential_ref
    client_secret = config_service.resolve_reference(cred_ref) if cred_ref else ""

    # Optional PRA-Vault credential injection: mint a cluster SA bearer token and
    # hand it to the Vault token account associated with the jump.
    vault_account_name = ""
    sa_token = ""
    token_source = ""
    group_id = vault_account_group_id
    if vault_inject:
        sa_token, token_source = await _az._resolve_pra_sa_token(db, row, kubeconfig)
        vault_account_name = f"k8s-{row.name}-sa"
        if group_id is None:
            cfg_group = _az._cfg("bt_vault_account_group_id")
            group_id = int(cfg_group) if cfg_group.strip().isdigit() else None

    result = await pra.provision_k8s_tunnel(
        name=f"k8s-{row.name}",
        hostname=_api_host_from_url(api_url),
        api_url=api_url,
        ca_certificates=ca,
        jump_group_name=row.jump_group or _az._cfg("bt_jump_group_name"),
        jumpoint_name=row.jumpoint_name or _az._cfg("bt_jumpoint_name"),
        client_secret=client_secret,
        vault_account_name=vault_account_name,
        sa_token=sa_token,
        vault_account_group_id=group_id,
    )
    row.pra_jump_id = str(result.get("tunnel_jump_id") or "")
    row.pra_tunnel_state = result.get("tf_state_json")
    # Persist the Vault account id: the token sync needs a durable handle on it, and
    # until now this was computed and thrown away — only the (token-redacted) tunnel
    # state held it. Same precedent as rancher_ui_vault_account_id.
    if result.get("vault_account_id"):
        row.pra_vault_account_id = str(result["vault_account_id"])
    db.commit()
    _az.logger.info("Registered k8s PRA tunnel for cluster %s (jump id %s, vault account %s, "
                "token from %s)", row.name, row.pra_jump_id,
                row.pra_vault_account_id or "none", token_source or "n/a")
    return {"pra_jump_id": row.pra_jump_id, "jump_group_name": result.get("jump_group_name"),
            "vault_account_id": result.get("vault_account_id"),
            "token_source": token_source}


async def deregister_pra_tunnel(db: Session, cluster_id: str) -> dict:
    """Tear down the cluster's k8s tunnel jump (REST DELETE by id) + its Vault token
    account (TF destroy from stored state, if any) and clear ``pra_jump_id`` /
    ``pra_tunnel_state`` (best-effort)."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None or not row.pra_jump_id:
        return {"ok": True, "removed": False}
    from . import terraform_pra_service as pra
    try:
        await pra.remove_k8s_tunnel(row.pra_tunnel_state, row.pra_jump_id)
    except Exception as exc:
        _az.logger.warning("removing k8s tunnel for %s failed: %s", cluster_id, exc)

    # Revoke the in-cluster PRA ServiceAccount (the injected bearer token is
    # long-lived and would otherwise stay valid in the cluster after the Vault
    # account is gone). Deleting the dedicated namespace removes the SA + token
    # Secret; the ClusterRoleBinding is deleted by name. Best-effort, idempotent.
    #
    # NOT when the token is Password Safe-managed: the rotation plugin binds every
    # token it issues to the ServiceAccount's uid, so deleting and recreating the SA
    # invalidates all of them and leaves the managed account pointing at an object
    # that no longer exists. Removing the Password Safe registration (which revokes
    # properly) is the way to retire that ServiceAccount.
    if row.ps_token_account_id:
        _az.logger.warning(
            "k8s tunnel: cluster %s ServiceAccount token is Password Safe-managed "
            "(account %s) — skipping the in-cluster ServiceAccount revoke; remove the "
            "Password Safe registration to retire it.", cluster_id, row.ps_token_account_id)
    else:
        try:
            ns = _az._cfg("pra_k8s_namespace", "pra-access")
            sa = _az._cfg("pra_k8s_sa_name", "pra-access")
            await _az._delete_manifest_via_runner(
                _az.resolve_kubeconfig(db, cluster_id), _az._entitle_k8s_rbac_manifest(ns, sa, f"{sa}-token"),
                target_cloud=row.cloud, db=db, cluster=row)
        except Exception as exc:
            _az.logger.warning("k8s tunnel: PRA ServiceAccount revoke for %s failed (non-fatal): %s",
                           cluster_id, exc)

    row.pra_jump_id = None
    row.pra_tunnel_state = None
    row.pra_vault_account_id = None
    db.commit()
    # Nothing to clear on the Password Safe side, and deliberately so. The synced-account
    # link between the token account and the "PRA Vault Token" account is left in place:
    # that plugin resolves its PRA Vault account by NAME (a stable `k8s-<cluster>-sa`), so
    # re-provisioning the tunnel re-creates the account the link already points at and the
    # pair resumes on its own. Unlinking here would trade that self-healing for a manual
    # re-registration. The cost is that a rotation landing while no tunnel exists fails the
    # PRA half — visibly, in Password Safe's change log, which is the right place for it.

    # The cluster no longer needs the shared Jumpoint — tear it down if nothing
    # else (VM / DB / another tunneled cluster) is using it. Best-effort.
    if row.cloud in ("aws", "azure", "gcp"):
        try:
            from . import jumpoint_host_service
            await jumpoint_host_service.teardown_jumpoint_host_if_idle(
                db, row.cloud, _az._cfg(row.cloud + "_region") or row.region or "")
        except Exception as exc:
            _az.logger.warning("k8s tunnel: jumpoint idle-teardown failed (non-fatal): %s", exc)

    return {"ok": True, "removed": True}

# ── k8s API TCP tunnel (direct-kubectl, token-free kubeconfig) ────────────────
#
# A parallel action to the tunnel_type=k8s tunnel above. This one creates a
# GENERIC tunnel_type=tcp jump straight to the API endpoint (host:443) with a
# pinned local listen port, and hands back a kubeconfig that authenticates with
# the cluster's own (cloud-native, exec-plugin) auth — NO injected token. Because
# raw TCP forwards bytes only, kubectl's `--as` impersonation reaches the API
# intact, so an operator can consume per-user Entitle grants (unlike the k8s
# tunnel, whose proxy strips impersonation). Tracked in config_service keys
# (k8s_api_tunnel_jump_{cid} / k8s_api_tunnel_state_{cid}) — no DB column.


async def register_api_tunnel(db: Session, cluster_id: str, *, jump_group: str = None,
                              jumpoint_name: str = None, pra_credential_ref: str = None) -> dict:
    """Provision the cluster's ``tunnel_type=tcp`` API tunnel jump (pinned local
    port) and record its id + Terraform state in config_service. Idempotent:
    returns the existing jump id without recreating when one is already set."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    if not _pra_configured():
        raise _az.K8sError(
            "PRA is not configured — set bt_api_host, bt_client_id/secret, and a "
            "Jumpoint name (bt_jumpoint_name, the Jumpoint the tunnel routes through)"
        )
    _apply_overrides(row, jump_group=jump_group, jumpoint_name=jumpoint_name,
                     pra_credential_ref=pra_credential_ref)

    if row.cloud in ("aws", "azure", "gcp"):
        try:
            from . import jumpoint_host_service
            await jumpoint_host_service.ensure_jumpoint_host(
                row.cloud, _az._cfg(row.cloud + "_region") or row.region or "")
        except Exception as exc:
            _az.logger.warning("k8s API tunnel: ensure jumpoint host failed (non-fatal): %s", exc)

    from . import config_service, terraform_pra_service as pra
    jump_key = f"k8s_api_tunnel_jump_{cluster_id}"
    state_key = f"k8s_api_tunnel_state_{cluster_id}"
    if config_service.get(jump_key):
        return {"api_tunnel_jump_id": config_service.get(jump_key), "already_registered": True}

    kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
    api_url = row.api_server or _parse_api_server(kubeconfig)
    if not api_url:
        raise _az.K8sError("cluster API URL is unknown — cannot register an API tunnel")
    host = _api_host_from_url(api_url)
    remote_port = urlparse(api_url).port or 443
    local_port = int(_az._cfg("k8s_api_tunnel_local_port", "6443"))

    cred_ref = row.pra_credential_ref
    client_secret = config_service.resolve_reference(cred_ref) if cred_ref else ""

    result = await pra.provision_api_tunnel(
        name=f"k8s-{row.name}-api",
        hostname=host,
        jump_group_name=row.jump_group or _az._cfg("bt_jump_group_name"),
        jumpoint_name=row.jumpoint_name or _az._cfg("bt_jumpoint_name"),
        local_port=local_port,
        remote_port=remote_port,
        client_secret=client_secret,
    )
    config_service.set(jump_key, str(result.get("tunnel_jump_id") or ""))
    config_service.set(state_key, result.get("tf_state_json") or "")
    _az.logger.info("Registered k8s API TCP tunnel for cluster %s (jump id %s, local port %s)",
                row.name, result.get("tunnel_jump_id"), local_port)
    return {"api_tunnel_jump_id": str(result.get("tunnel_jump_id") or ""),
            "jump_group_name": result.get("jump_group_name"), "local_port": local_port}


async def deregister_api_tunnel(db: Session, cluster_id: str) -> dict:
    """Tear down the cluster's API TCP tunnel jump (TF destroy from stored state)
    and clear its config_service keys (best-effort). No in-cluster SA to revoke —
    this tunnel injects no credential."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    from . import config_service, terraform_pra_service as pra
    jump_key = f"k8s_api_tunnel_jump_{cluster_id}"
    state_key = f"k8s_api_tunnel_state_{cluster_id}"
    if row is None or not config_service.get(jump_key):
        return {"ok": True, "removed": False}
    state = config_service.get(state_key)
    if state:
        try:
            await pra.remove_api_tunnel(state)
        except Exception as exc:
            _az.logger.warning("removing k8s API tunnel for %s failed: %s", cluster_id, exc)
    config_service.set(jump_key, "")
    config_service.set(state_key, "")

    if row.cloud in ("aws", "azure", "gcp"):
        try:
            from . import jumpoint_host_service
            await jumpoint_host_service.teardown_jumpoint_host_if_idle(
                db, row.cloud, _az._cfg(row.cloud + "_region") or row.region or "")
        except Exception as exc:
            _az.logger.warning("k8s API tunnel: jumpoint idle-teardown failed (non-fatal): %s", exc)

    return {"ok": True, "removed": True}


async def run_api_tunnel(db: Session, *, cluster_id: str, job_id: str, action: str = "register",
                         jump_group: str = None, jumpoint_name: str = None,
                         pra_credential_ref: str = None) -> None:
    """Worker entry for a ``k8s_api_tunnel`` job: provision/remove the cluster's
    ``tunnel_type=tcp`` API tunnel with Job tracking (a background job because the
    terraform apply against the sra provider can take a minute or two)."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        if action == "remove":
            await broadcast_progress(job_id, 20, "Removing the API TCP tunnel…")
            await deregister_api_tunnel(db, cluster_id)
        else:
            await broadcast_progress(job_id, 20, "Provisioning the API TCP tunnel…")
            await register_api_tunnel(
                db, cluster_id, jump_group=jump_group, jumpoint_name=jumpoint_name,
                pra_credential_ref=pra_credential_ref)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("k8s API tunnel job failed cluster=%s action=%s", cluster_id, action)
        return
    job_service.set_completed(db, job_id)


async def _entitle_rancher_grant(cluster_id: str, username: str) -> dict:
    """Open a time-boxed Entitle request for Rancher RBAC (the JIT *authorization*
    layer; the PRA tunnel is the *connection*). Only meaningful for
    ``mgmt_kind=rancher`` — Entitle's only management-plane connector."""
    from . import config_service, entitle_service
    from ..config import settings
    bundle = _az._cfg("k8s_rancher_entitle_bundle")
    if not bundle:
        raise _az.K8sError(
            "k8s_rancher_entitle_bundle is not configured (the Entitle bundle/role "
            "id that grants the requested Rancher RBAC)"
        )
    email = (config_service.get("entitle_machine_identity_email")
             or getattr(settings, "entitle_machine_identity_email", "") or username)
    duration = int(_az._cfg("k8s_entitle_duration_minutes", "60") or 60)
    payload_hash = hashlib.sha256(f"{cluster_id}:{username}".encode()).hexdigest()
    rid = await entitle_service.submit_machine_request(
        operation="k8s_rancher_console",
        target={"bundle_id": bundle},
        duration_minutes=duration,
        payload_hash=payload_hash,
        behalf_of_email=email,
        justification=f"Rancher console access for {username} (cluster {cluster_id})",
    )
    payload = await entitle_service.get_machine_request(rid)
    category, reason = entitle_service.classify_machine_status(payload)
    return {"request_id": rid, "status": category, "reason": reason}


async def register_rancher_ui_web_jump(db: Session) -> dict:
    """Ensure a PRA **Web Jump** to the central Rancher UI exists — created ONCE
    and reused by every cluster's console (they all live in the same Rancher UI).
    Idempotent: returns the stored id if already provisioned, EXCEPT when the node has
    moved to a new URL, which is re-pointed (destroy + recreate). Requires the Rancher
    node running + PRA configured. OPT-IN (``rancher_ui_web_jump_enabled``): lets an
    operator whose IP isn't in ``rancher_allowed_source_cidrs`` reach the node's UI
    from the PRA representative console (brokered/recorded, no CIDR change).

    Re-ensures the dashboard-managed Jumpoint host and refreshes the node firewall
    on EVERY call (not just first provisioning): AWS/GCP jumpoint egress IPs are
    ephemeral, so a host reclaim/recreate changes the IP — re-syncing here keeps the
    firewall's jumpoint /32 current even when the Web Jump itself already exists."""
    from . import config_service, jumpoint_host_service, rancher_node_service, terraform_pra_service as pra
    server_url = _az._cfg("rancher_server_url")
    if not server_url:
        raise _az.K8sError("Rancher node is not running (no rancher_server_url)")
    if not _pra_configured():
        raise _az.K8sError("PRA is not configured (bt_api_host / bt_client_id / bt_jumpoint_name)")
    # Requirement 2: auto-manage the IP the Web Jump uses to reach the node. A Web
    # Jump connects THROUGH a Jumpoint host, so the source hitting the firewall is
    # that host's egress IP. Ensure the dashboard-managed Jumpoint is up, capture its
    # (possibly changed) egress IP, and refresh the firewall so its /32 is allowed —
    # BEFORE the reused early-return, so an ephemeral AWS/GCP jumpoint IP is re-synced
    # on every console open. Best-effort — a pre-existing operator Jumpoint can't be
    # auto-detected (manual CIDR then).
    try:
        await jumpoint_host_service.ensure_rancher_ui_jumpoint()
    except Exception as exc:
        _az.logger.warning("Rancher UI web-jump: jumpoint egress capture failed (non-fatal): %s", exc)
    try:
        await rancher_node_service.refresh_rancher_firewall(db)
    except Exception as exc:
        _az.logger.warning("Rancher UI web-jump: firewall refresh failed (non-fatal): %s", exc)

    existing = _az._cfg("rancher_ui_web_jump_id")
    if existing:
        # A Web Jump carries the URL it was created with, and the Rancher node is
        # EPHEMERAL: a stop/recreate (or a relocation to another region) gives it a new
        # public IP, and `rancher_server_url` follows while the jump item does not. Left
        # alone, the item keeps dialling an address nothing answers on and every session
        # dies with PRA's "internal timeout starting session" — indistinguishable from a
        # firewall problem, and no redeploy could ever converge it, because this
        # early-return is the only path a redeploy takes.
        prior_url = pra.web_jump_url_from_state(_az._cfg("rancher_ui_web_jump_tfstate"))
        if not prior_url or prior_url == server_url:
            # "" means the state couldn't tell us — reuse rather than destroy something
            # that is probably fine.
            return {"web_jump_id": existing, "reused": True}
        # provision_web_jump starts from empty state, so there is no in-place update to
        # make: re-pointing is destroy + recreate. The remove is best-effort inside, so
        # a PRA-side failure leaves the old item orphaned rather than blocking the new
        # one — the log line below is what ties the two together afterwards.
        _az.logger.info("Rancher UI web-jump: node URL moved %s -> %s — re-pointing the Web Jump",
                    prior_url, server_url)
        await remove_rancher_ui_web_jump()
    jump_group = _az._cfg("rancher_ui_jump_group") or _az._cfg("bt_jump_group_name")
    jumpoint = _az._cfg("rancher_ui_jumpoint_name") or _az._cfg("bt_jumpoint_name")
    # Vault the admin credential for injection when a Vault account group is chosen
    # (deploy form) — the operator never sees the password; PRA injects it into the
    # Rancher login. Falls back to a plain (non-injected) Web Jump when no group is
    # set. The generated/operator-set admin password comes from auto-first-run.
    vault_group = (_az._cfg("rancher_ui_vault_account_group_id")
                   or _az._cfg("bt_vault_account_group_id") or "").strip()
    admin_password = _az._cfg("rancher_admin_password") if vault_group else ""
    try:
        vault_group_id = int(vault_group) if vault_group else None
    except ValueError:
        vault_group_id = None
    result = await pra.provision_web_jump(
        name="rancher-ui", url=server_url,
        jump_group_name=jump_group, jumpoint_name=jumpoint,
        verify_certificate=config_service.get_bool("rancher_ui_verify_certificate", False),
        client_secret=_az._cfg("bt_client_secret"),
        admin_password=admin_password,
        vault_account_name="rancher-ui-admin" if (admin_password and vault_group_id) else "",
        vault_username="admin", vault_account_group_id=vault_group_id)
    config_service.set("rancher_ui_web_jump_id", str(result.get("web_jump_id") or ""))
    config_service.set("rancher_ui_vault_account_id", str(result.get("vault_account_id") or ""))
    if result.get("tf_state_json"):
        config_service.set("rancher_ui_web_jump_tfstate", result["tf_state_json"])
    return {"web_jump_id": result.get("web_jump_id"), "vault_account_id": result.get("vault_account_id"),
            "jump_group": jump_group, "jumpoint": jumpoint, "reused": False}


async def remove_rancher_ui_web_jump() -> None:
    """Destroy the Rancher-UI PRA Web Jump (best-effort) and clear its config.
    Called from Rancher node teardown."""
    from . import config_service, terraform_pra_service as pra
    state = _az._cfg("rancher_ui_web_jump_tfstate")
    if state:
        try:
            await pra.remove_web_jump(state)
        except Exception as exc:
            _az.logger.warning("Rancher UI web-jump removal failed (non-fatal): %s", exc)
    config_service.set("rancher_ui_web_jump_id", "")
    config_service.set("rancher_ui_web_jump_tfstate", "")
    config_service.set("rancher_ui_vault_account_id", "")


async def open_console(db: Session, cluster_id: str, username: str = "system", *,
                       jump_group: str = None, jumpoint_name: str = None,
                       pra_credential_ref: str = None, vault_inject: bool = False,
                       vault_account_group_id: Optional[int] = None) -> dict:
    """**Phase 3b** — broker access. Layers the PRA tunnel (connection) + the
    Entitle-Rancher JIT (authorization) over the Phase-3a console link:

      * **PRA configured** → ensure the sra ``tunnel_type=k8s`` jump exists and
        return a ``pra_tunnel`` descriptor (connect via the PRA representative
        console — no public ingress).
      * **otherwise** → the Phase-3a brokered ingress (``console_url``).
      * **mgmt_kind=rancher + entitle_enabled** → also open a time-boxed Entitle
        grant and report its status.

    The optional jump_group / jumpoint_name / pra_credential_ref are per-cluster
    overrides (config defaults are the fallback)."""
    from . import config_service
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    _apply_overrides(row, jump_group=jump_group, jumpoint_name=jumpoint_name,
                     pra_credential_ref=pra_credential_ref)
    db.commit()
    out: dict = {"cluster_id": cluster_id, "name": row.name, "mgmt_kind": row.mgmt_kind}

    if row.mgmt_kind == "rancher" and config_service.get_bool("entitle_enabled", True):
        out["entitle"] = await _entitle_rancher_grant(cluster_id, username)

    # Rancher UI reachability. The node is publicly reachable at its
    # source-restricted server-url, so by default we just hand back the direct
    # deep-link. When rancher_ui_web_jump_enabled is set, ALSO broker it via an
    # opt-in PRA Web Jump (created once, reused by every cluster's console) so an
    # operator not in the CIDR allowlist can reach it through the rep console. The
    # tunnel_type=k8s jump below stays for raw kubectl access.
    if row.mgmt_kind == "rancher" and _az._cfg("rancher_server_url"):
        server_url = _az._cfg("rancher_server_url")
        out["rancher_ui"] = {
            "console_deeplink": row.mgmt_endpoint or server_url,
            "server_url": server_url,
            "note": "Reach Rancher directly at its source-restricted server-url.",
        }
        if config_service.get_bool("rancher_ui_web_jump_enabled", False) and _pra_configured():
            try:
                wj = await register_rancher_ui_web_jump(db)
                out["rancher_ui"]["web_jump_id"] = wj.get("web_jump_id")
                out["rancher_ui"]["note"] = (
                    "Reach Rancher at its source-restricted server-url, or open the 'rancher-ui' "
                    "Web Jump from the BeyondTrust PRA representative console for brokered/recorded access.")
            except Exception as exc:
                _az.logger.warning("Rancher UI web-jump provisioning failed for %s: %s", cluster_id, exc)
                out["rancher_ui_error"] = str(exc)

    if _pra_configured():
        if not row.pra_jump_id:
            await register_pra_tunnel(db, cluster_id, vault_inject=vault_inject,
                                      vault_account_group_id=vault_account_group_id)
            db.refresh(row)
        out["access"] = "pra_tunnel"
        out["pra"] = {
            "tunnel_jump_id": row.pra_jump_id,
            "jump_group": row.jump_group or _az._cfg("bt_jump_group_name"),
            "jumpoint": row.jumpoint_name or _az._cfg("bt_jumpoint_name"),
            "note": "Connect through the BeyondTrust PRA representative console — no public ingress.",
        }
    else:
        out["access"] = "ingress"
        out.update(console_url(db, cluster_id))
    return out


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
