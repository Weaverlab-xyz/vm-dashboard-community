"""External Secrets Operator delivery for managed Kubernetes clusters.

Split out of k8s_service.py: the Helm coordinates, the credentials Secret and BeyondTrust
ClusterSecretStore manifests, `setup_secret_delivery` and its tracked-job wrapper
`run_secret_delivery`. No test patches a name defined here.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
from ..database import K8sCluster
from sqlalchemy.orm import Session


# Phase 4 (Feature D) — in-cluster Password Safe secret delivery. The dashboard
# installs BeyondTrust's own integration rather than proxying secrets itself.
# v1 ships the External Secrets Operator path: ESO (Helm) + a BeyondTrust
# ClusterSecretStore that syncs Password Safe → native K8s Secrets. Helm runs in
# a transient container (same throwaway-runner pattern as the kubectl apply).
_ESO_HELM_REPO_NAME = "external-secrets"
_ESO_HELM_REPO_URL = "https://charts.external-secrets.io"
_ESO_HELM_CHART = "external-secrets/external-secrets"


def _eso_credentials_secret_manifest(namespace: str, secret_name: str,
                                     client_id: str, client_secret: str) -> str:
    """Namespace + the K8s Secret the ESO BeyondTrust ClusterSecretStore reads its
    Password Safe OAuth client id/secret from (keys ClientId / ClientSecret)."""
    return (
        "apiVersion: v1\n"
        "kind: Namespace\n"
        "metadata:\n"
        f"  name: {namespace}\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Secret\n"
        "metadata:\n"
        f"  name: {secret_name}\n"
        f"  namespace: {namespace}\n"
        "type: Opaque\n"
        "stringData:\n"
        f"  ClientId: {_az._yaml_quote(client_id)}\n"
        f"  ClientSecret: {_az._yaml_quote(client_secret)}\n"
    )


def _eso_clustersecretstore_manifest(name: str, api_url: str, retrieval_type: str,
                                     secret_namespace: str, secret_name: str,
                                     bt_api_version: str = "3.1") -> str:
    """A BeyondTrust ClusterSecretStore (external-secrets.io/v1) that syncs Password
    Safe → K8s Secrets. Schema confirmed against the ESO BeyondTrust provider docs;
    OAuth client id/secret come from the ``secret_name`` Secret (ClusterSecretStore
    is cluster-scoped, so the secretRef carries an explicit namespace)."""
    return (
        "apiVersion: external-secrets.io/v1\n"
        "kind: ClusterSecretStore\n"
        "metadata:\n"
        f"  name: {name}\n"
        "spec:\n"
        "  provider:\n"
        "    beyondtrust:\n"
        "      server:\n"
        f"        apiUrl: {_az._yaml_quote(api_url)}\n"
        f"        retrievalType: {retrieval_type}\n"
        "        verifyCA: true\n"
        "        clientTimeOutSeconds: 45\n"
        f"        apiVersion: {_az._yaml_quote(bt_api_version)}\n"
        "      auth:\n"
        "        clientId:\n"
        "          secretRef:\n"
        f"            name: {secret_name}\n"
        f"            namespace: {secret_namespace}\n"
        "            key: ClientId\n"
        "        clientSecret:\n"
        "          secretRef:\n"
        f"            name: {secret_name}\n"
        f"            namespace: {secret_namespace}\n"
        "            key: ClientSecret\n"
    )


def _eso_bt_api_url() -> str:
    """The BeyondTrust public API URL for the ESO provider. Explicit override
    (eso_bt_api_url) wins; otherwise derive from the Password Safe URL."""
    override = _az._cfg("eso_bt_api_url")
    if override:
        return override
    base = (_az._cfg("pscli_api_url") or "").rstrip("/")
    return f"{base}/BeyondTrust/api/public/v3/" if base else ""


VALID_DELIVERY_KINDS = ("eso", "none")


async def setup_secret_delivery(cluster_id: str, kind: str) -> None:
    """**Phase 4 (Feature D)** — install BeyondTrust's in-cluster Password Safe
    secret delivery into a managed cluster. Background task. v1 supports the
    External Secrets Operator path:

      * ``kind=eso``  → Helm-install ESO, write the BeyondTrust OAuth credentials
        Secret, and apply a BeyondTrust ClusterSecretStore (Password Safe →
        native K8s Secrets). Records ``secrets_delivery_kind=eso``.
      * ``kind=none`` → remove the ClusterSecretStore + credentials and uninstall
        ESO (best-effort); clears ``secrets_delivery_kind``.

    The dashboard installs + configures only — ESO owns the sync; secrets are
    never proxied through the dashboard. (Secrets-Agent is a later kind.)"""
    from ..database import SessionLocal
    db = SessionLocal()
    try:
        row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
        if row is None:
            return
        kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
        namespace = _az._cfg("eso_namespace", "external-secrets")
        secret_name = _az._cfg("eso_bt_credentials_secret", "beyondtrust-credentials")
        css_name = _az._cfg("eso_bt_clustersecretstore", "beyondtrust-store")

        if kind == "none":
            try:
                await _az._delete_manifest_via_runner(kubeconfig, _eso_clustersecretstore_manifest(
                    css_name, _eso_bt_api_url() or "https://x/", _az._cfg("eso_bt_retrieval_type", "SECRET"),
                    namespace, secret_name), target_cloud=row.cloud, db=db, cluster=row)
                await _az._helm_via_runner(kubeconfig, ["uninstall", "external-secrets", "-n", namespace],
                                       add_eso_repo=False, target_cloud=row.cloud,
                                       db=db, cluster=row)
            except Exception as exc:
                _az.logger.warning("ESO teardown for %s partially failed: %s", cluster_id, exc)
            row.secrets_delivery_kind = None
            db.commit()
            return

        # kind == "eso"
        from . import config_service
        client_id = config_service.get("pscli_client_id")
        client_secret = config_service.get("pscli_client_secret")
        api_url = _eso_bt_api_url()
        if not (client_id and client_secret and api_url):
            raise _az.K8sError(
                "ESO secret delivery needs the Password Safe API URL + OAuth client "
                "(pscli_api_url, pscli_client_id, pscli_client_secret) configured"
            )
        row.secrets_delivery_kind = "installing"
        db.commit()
        try:
            ver = _az._cfg("eso_helm_version")
            helm_args = ["upgrade", "--install", "external-secrets", _ESO_HELM_CHART,
                         "--namespace", namespace, "--create-namespace", "--wait",
                         "--set", "installCRDs=true"]
            if ver:
                helm_args += ["--version", ver]
            await _az._helm_via_runner(kubeconfig, helm_args, target_cloud=row.cloud,
                                   db=db, cluster=row)
            await _az._apply_manifest_via_runner(kubeconfig, _eso_credentials_secret_manifest(
                namespace, secret_name, client_id, client_secret), target_cloud=row.cloud,
                db=db, cluster=row)
            await _az._apply_manifest_via_runner(kubeconfig, _eso_clustersecretstore_manifest(
                css_name, api_url, _az._cfg("eso_bt_retrieval_type", "SECRET"),
                namespace, secret_name, _az._cfg("eso_bt_api_version", "3.1")), target_cloud=row.cloud,
                db=db, cluster=row)
            row.secrets_delivery_kind = "eso"
            db.commit()
            _az.logger.info("ESO + Password Safe secret delivery installed on cluster %s", row.name)
        except Exception as exc:
            row.secrets_delivery_kind = "failed"
            db.commit()
            _az.logger.warning("ESO secret delivery install failed cluster=%s: %s", cluster_id, exc)
            raise  # surface to the job runner so the failure + reason land on the Job
    finally:
        db.close()


async def run_secret_delivery(db: Session, *, cluster_id: str, job_id: str,
                              kind: str) -> None:
    """Worker entry for a ``k8s_secret_delivery`` job: drive
    :func:`setup_secret_delivery` with Job tracking so an ESO install/removal
    failure is visible + durable instead of log-only."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        await broadcast_progress(job_id, 20, f"Configuring secret delivery ({kind})…")
        await setup_secret_delivery(cluster_id, kind)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("secret-delivery job failed cluster=%s", cluster_id)
        return
    job_service.set_completed(db, job_id)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
