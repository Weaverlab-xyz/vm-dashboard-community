"""The kubeconfigs people download for a managed Kubernetes cluster.

Split out of k8s_service.py: the API-tunnel kubeconfig (`build_api_tunnel_kubeconfig`,
`_repoint_kubeconfig_to_tunnel`, and `_embedded_credential_keys`, which refuses a
download that would hand out a stored credential), the on-prem Dex `oidc-login` kubeconfig
(`_onprem_dex_tunnel_kubeconfig`, `_dex_oidc_login_kubeconfig`, `_dex_settings`,
`dex_trust_key`), and the real-identity kubeconfigs (`build_entra_oidc_kubeconfig`, the
int128 `kubectl oidc-login` transform for EKS, the AKS kubelogin user-login flip and the
GKE Connect Gateway kubeconfig). Every one is token-free by construction.

These deliberately stay in k8s_service:
- `stored_kubeconfig` and `resolve_kubeconfig`: tests replace both, and the builders here
  call them as `_az.NAME`.
- The federation enable/disable flow and `_oidc_settings`, which it shares with
  `build_entra_oidc_kubeconfig`.
- The dashboard's own SPIFFE identity, which is what the cluster sees from the dashboard
  rather than a download.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
from sqlalchemy.orm import Session


def _repoint_kubeconfig_to_tunnel(kubeconfig: str, local_port: int) -> str:
    """Pure transform: return ``kubeconfig`` with the current-context cluster's
    ``server`` repointed at ``https://127.0.0.1:<local_port>`` and ``tls-server-name``
    set to the original API host (so its cert SAN still validates through localhost).
    The CA and the ``users`` (cloud-native exec-plugin) auth are kept verbatim — the
    result is token-free and carries no injected credential."""
    cfg = _az.yaml.safe_load(kubeconfig) or {}
    clusters = cfg.get("clusters") or []
    target = None
    cur = cfg.get("current-context")
    if cur:
        cl_name = next((c.get("context", {}).get("cluster")
                        for c in cfg.get("contexts", []) if c.get("name") == cur), None)
        target = next((c for c in clusters if c.get("name") == cl_name), None)
    if target is None and clusters:
        target = clusters[0]
    if target is None or "cluster" not in target:
        raise _az.K8sError("stored kubeconfig has no cluster entry to repoint")
    cl = target["cluster"]
    orig_host = _az._api_host_from_url(cl.get("server", ""))
    cl["server"] = f"https://127.0.0.1:{int(local_port)}"
    if orig_host:
        cl["tls-server-name"] = orig_host
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


# Keys under a kubeconfig `users[].user` that ARE a credential, or point at one on disk.
# An `exec` block is not among them: it names a command that authenticates the person
# running kubectl, which is the whole point of the tunnel download.
_EMBEDDED_CREDENTIAL_KEYS = ("token", "tokenFile", "client-certificate-data", "client-key-data",
                             "client-certificate", "client-key", "password", "username",
                             "auth-provider")


def _embedded_credential_keys(kubeconfig: str) -> list:
    """The credential-bearing keys present in ``kubeconfig``'s users, by NAME only.

    Pure, and never returns a value: the result goes into an error a person reads, and
    the values are exactly what must not leave the server."""
    try:
        cfg = _az.yaml.safe_load(kubeconfig) or {}
    except _az.yaml.YAMLError:
        return ["(unparseable kubeconfig)"]
    found = []
    for entry in (cfg.get("users") or []) if isinstance(cfg, dict) else []:
        user = (entry or {}).get("user") or {}
        if not isinstance(user, dict):
            continue
        for key in _EMBEDDED_CREDENTIAL_KEYS:
            if user.get(key) and key not in found:
                found.append(key)
    return found


def build_api_tunnel_kubeconfig(db: Session, cluster_id: str) -> str:
    """Return a kubeconfig for the cluster's API TCP tunnel: the STORED kubeconfig
    repointed at the local tunnel port (see ``_repoint_kubeconfig_to_tunnel``).

    Token-free — reuses the cluster's own cloud-native exec-plugin auth, and REFUSES
    (``K8sCredentialRefused``) when the stored kubeconfig carries a credential instead.
    That is not hypothetical: an on-prem k3s cluster is registered with the admin
    kubeconfig from k3s-kubeconfig.yml (client certificate and key inline), and an
    imported cluster can carry a static token. Returning either would hand a shared,
    unrevocable admin credential to anyone with k8s:read. The stored file keeps doing
    the dashboard's own work; it is just never a person's download."""
    kubeconfig = _az.stored_kubeconfig(db, cluster_id)
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is not None and row.cloud == "local":
        # On-prem: Dex is the ONLY way people get in, whatever the stored file holds.
        return _onprem_dex_tunnel_kubeconfig(cluster_id, kubeconfig)
    embedded = _embedded_credential_keys(kubeconfig)
    if embedded:
        keys = ", ".join(embedded)
        raise _az.K8sCredentialRefused(
            f"This cluster's stored kubeconfig embeds a static credential ({keys}), so a "
            f"download would hand that credential to whoever asks. Re-register the cluster "
            f"with a kubeconfig that authenticates through the cloud's exec plugin "
            f"(aws eks get-token, kubelogin, gke-gcloud-auth-plugin).")
    return _repoint_kubeconfig_to_tunnel(kubeconfig, int(_az._cfg("k8s_api_tunnel_local_port", "6443")))


# ── On-prem: people reach the cluster through Dex ──────────────────────────────
# docs/design/agent-and-human-identity.md, "On-prem: the one path that changes". An
# on-prem cluster has no cloud identity to be "native" to, and its stored kubeconfig is
# the admin one — so the download for a person is a Dex `oidc-login` kubeconfig, and
# nothing else. Whether the cluster's API server trusts Dex is an operator's assertion
# (`k8s_dex_trusted_<cid>`, set once k3s-dex-auth.yml has run): it cannot be probed
# without a person's token, and a kubeconfig for an issuer the API server ignores would
# fail at the first kubectl with an unhelpful 401.

def dex_trust_key(cluster_id: str) -> str:
    return f"k8s_dex_trusted_{cluster_id}"


def _dex_settings() -> dict:
    """The Dex issuer people sign in through (Settings → Kubernetes → Dex). Issuer
    blank → {} (not configured)."""
    issuer = _az._cfg("dex_issuer_url").strip().rstrip("/")
    if not issuer:
        return {}
    return {
        "issuer": issuer,
        "client_id": (_az._cfg("dex_k8s_client_id", "kubernetes") or "kubernetes").strip(),
        "ca_pem": _az._cfg("dex_ca_pem").strip(),
    }


def _dex_oidc_login_kubeconfig(kubeconfig: str, dex: dict) -> str:
    """Pure transform: replace EVERY user with int128 ``kubectl oidc-login`` against
    Dex. Users are replaced wholesale, not edited, so a client certificate, key or token
    in the stored file cannot survive into the result. Cluster CA and server are kept
    (the repoint to the tunnel happens before this).

    The default authorization-code grant, not device-code: dex-helm.yml registers the
    `kubernetes` client as public with kubelogin's localhost redirect URIs, which is
    exactly what that flow uses. A lab Dex with its own CA gets it inline, so the file
    works on a machine that has never seen that CA."""
    import base64 as _b64
    cfg = _az.yaml.safe_load(kubeconfig) or {}
    args = [
        "oidc-login", "get-token",
        f"--oidc-issuer-url={dex['issuer']}",
        f"--oidc-client-id={dex['client_id']}",
        "--oidc-extra-scope=email", "--oidc-extra-scope=profile", "--oidc-extra-scope=groups",
    ]
    if dex.get("ca_pem"):
        args.append("--certificate-authority-data="
                    + _b64.b64encode(dex["ca_pem"].encode()).decode())
    exec_user = {"exec": {
        "apiVersion": "client.authentication.k8s.io/v1beta1",
        "command": "kubectl",
        "args": args,
        "interactiveMode": "IfAvailable",
    }}
    users = cfg.get("users") or [{"name": "dex"}]
    cfg["users"] = [{"name": (u or {}).get("name") or "dex", "user": dict(exec_user)}
                    for u in users]
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


def _onprem_dex_tunnel_kubeconfig(cluster_id: str, stored: str) -> str:
    """The tunnel kubeconfig a PERSON gets for an on-prem cluster — through Dex, or a
    refusal that names the missing step. Never the stored (admin) kubeconfig."""
    dex = _dex_settings()
    if not dex:
        raise _az.K8sCredentialRefused(
            "People reach on-prem clusters through Dex, and no Dex issuer is configured. "
            "Stand Dex up (examples/playbooks/dex/dex-helm.yml), make this cluster's API "
            "server trust it (examples/playbooks/k3s/k3s-dex-auth.yml), then set the issuer "
            "under Settings → Kubernetes → Dex. The cluster's stored kubeconfig is its admin "
            "identity and is never handed to people.")
    if _az._cfg(dex_trust_key(cluster_id)) not in ("1", "true", "yes"):
        raise _az.K8sCredentialRefused(
            f"This on-prem cluster is not marked as trusting Dex ({dex['issuer']}). Run "
            f"examples/playbooks/k3s/k3s-dex-auth.yml on its servers, then turn on "
            f"'Trusts Dex' on the cluster's row. Until then there is no way for people "
            f"to reach it: the stored kubeconfig is its admin identity and is never handed out.")
    out = _dex_oidc_login_kubeconfig(
        _repoint_kubeconfig_to_tunnel(stored, int(_az._cfg("k8s_api_tunnel_local_port", "6443"))), dex)
    leaked = _embedded_credential_keys(out)
    if leaked:  # cannot happen with users replaced wholesale; refuse rather than leak if it ever does
        raise _az.K8sCredentialRefused(f"refusing: the Dex kubeconfig still carries {', '.join(leaked)}")
    return out


def _oidc_login_kubeconfig(kubeconfig: str, oidc: dict) -> str:
    """Pure transform: replace every user's exec block with int128 ``kubectl
    oidc-login`` against the federated IdP's app (``oidc`` from _oidc_settings).
    Token-free — no static credential (token / client-key-data) is written; the CA
    and cluster ``server`` are left untouched (repoint happens before this).

    Uses the ``device-code`` grant by default (not the authcode browser flow) so the
    downloaded file works unchanged on Entra-joined, cross-tenant and headless
    machines: the authcode flow SSOs the operator into the *machine's own* tenant,
    which is the wrong one for a lab/demo tenant. Device-code prints a URL + code the
    operator completes in any browser (InPrivate) as the correct account. Requires
    the app's public-client / device-authorization grant (the federation guide). Entra
    is always device-code; another IdP can set k8s_oidc_grant_type=authcode when its
    app cannot do device authorization, and then kubelogin's own default flow runs."""
    cfg = _az.yaml.safe_load(kubeconfig) or {}
    exec_args = [
        "oidc-login", "get-token",
        f"--oidc-issuer-url={oidc['issuer']}",
        f"--oidc-client-id={oidc['client_id']}",
        "--oidc-extra-scope=openid", "--oidc-extra-scope=email", "--oidc-extra-scope=profile",
    ]
    if oidc.get("grant_type", "device-code") == "device-code":
        exec_args.append("--grant-type=device-code")
    for u in (cfg.get("users") or []):
        u["user"] = {"exec": {
            "apiVersion": "client.authentication.k8s.io/v1beta1",
            "command": "kubectl",
            "args": exec_args,
            "interactiveMode": "IfAvailable",
        }}
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


# kubelogin login modes that authenticate as a *machine* identity rather than the
# person holding the file. `spn` is what _assemble_aks_kubeconfig writes for the
# runner (it reads AAD_SERVICE_PRINCIPAL_CLIENT_ID/_SECRET from the environment —
# the dashboard's SP); msi/workloadidentity are the same problem from a registered
# kubeconfig. Everything else (devicecode / interactive / azurecli / ropc) is
# already the user, and is left alone.
_KUBELOGIN_MACHINE_LOGINS = ("spn", "msi", "workloadidentity")


def _entra_aks_user_login_kubeconfig(kubeconfig: str) -> str:
    """Pure transform: rewrite an AKS ``kubelogin`` exec from service-principal mode
    to interactive **device-code** as the end user, preserving ``--server-id`` and
    adding the well-known AKS AAD client app id + the tenant. Token-free — no static
    credential is written, and the cluster block (CA / repointed server) is untouched.

    Without this the download carries ``--login spn``, which authenticates as whatever
    ``AAD_SERVICE_PRINCIPAL_CLIENT_ID``/``_SECRET`` are in the operator's environment:
    either nothing (the file just fails) or the *dashboard's* service principal, which
    defeats the real-identity/JIT story the download exists for.

    Device-code for the same reason as EKS (see ``_oidc_login_kubeconfig``): the
    browser authcode flow SSOs the operator into the *machine's own* tenant, the wrong
    one for a lab/demo tenant. A registered (user-uploaded) kubeconfig that already
    authenticates as a person — a user-mode exec, or the legacy ``azure``
    auth-provider — is left exactly as it is."""
    from . import azure_service
    cfg = _az.yaml.safe_load(kubeconfig) or {}
    tenant = ""
    for u in (cfg.get("users") or []):
        user = u.get("user") or {}
        if (user.get("auth-provider") or {}).get("name") == "azure":
            continue    # legacy authprovider — already an interactive user login
        exec_blk = user.get("exec") or {}
        if (exec_blk.get("command") or "") not in ("kubelogin", "kubelogin.exe"):
            continue
        args = list(exec_blk.get("args") or [])
        login = args[args.index("--login") + 1] if (
            "--login" in args and args.index("--login") + 1 < len(args)) else ""
        if login not in _KUBELOGIN_MACHINE_LOGINS:
            continue    # devicecode / azurecli / interactive (or kubelogin's default) — the user's own
        if not tenant:
            tenant = _az._cfg("azure_tenant_id")
            if not tenant:
                raise _az.K8sError("no Entra tenant — set azure_tenant_id on Settings (Azure "
                               "panel) so the AKS kubeconfig can sign the user in "
                               "interactively instead of as the dashboard's service principal")
        server_id = args[args.index("--server-id") + 1] if (
            "--server-id" in args and args.index("--server-id") + 1 < len(args)) \
            else azure_service.AKS_AAD_SERVER_APP_ID
        exec_blk["args"] = [
            "get-token",
            "--server-id", server_id,
            "--client-id", azure_service.AKS_AAD_CLIENT_APP_ID,
            "--tenant-id", tenant,
            "--login", "devicecode",
        ]
        exec_blk.setdefault("interactiveMode", "IfAvailable")
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


def _connect_gateway_kubeconfig(context_name: str, server: str) -> str:
    """A token-free Connect Gateway kubeconfig for GKE: server = the public gateway
    URL, auth = ``gke-gcloud-auth-plugin`` (picks up the active gcloud/workforce
    identity). No CA (the gateway serves a public cert). The user runs
    ``gcloud auth login --login-config`` as their Entra-federated workforce identity
    first; kubectl then reaches the private cluster through the gateway."""
    cfg = {
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": context_name, "cluster": {"server": server}}],
        "contexts": [{"name": context_name,
                      "context": {"cluster": context_name, "user": context_name}}],
        "current-context": context_name,
        "users": [{"name": context_name, "user": {"exec": {
            "apiVersion": "client.authentication.k8s.io/v1beta1",
            "command": "gke-gcloud-auth-plugin",
            "provideClusterInfo": True,
            "installHint": ("Install the gke-gcloud-auth-plugin: "
                            "https://cloud.google.com/kubernetes-engine/docs/how-to/cluster-access-for-kubectl"),
        }}}],
    }
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


def build_entra_oidc_kubeconfig(db: Session, cluster_id: str) -> str:
    """Return a token-free kubeconfig for real-identity access, authenticating as the
    USER's own IdP identity (not the dashboard's). EKS: the stored kubeconfig
    repointed at the API tunnel with the exec block replaced by ``kubectl oidc-login``
    (int128 kubelogin) against the federated IdP's app. AKS: the Azure kubelogin
    kubeconfig repointed at the tunnel, with its exec flipped out of service-principal
    mode into an interactive device-code sign-in. GKE: a **Connect Gateway** kubeconfig
    (NOT the tunnel) — the user's workforce identity reaches the private cluster
    through the gateway."""
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    if row.cloud == "gcp":
        from . import config_service, gcp_service
        project = _az._cfg("gcp_project_id")
        membership = (config_service.get(f"k8s_entra_fed_gke_{cluster_id}")
                      or _az._gke_name(f"k8s-{row.name}"))
        try:
            server = gcp_service.connect_gateway_server_url(membership, project, "global")
        except Exception as exc:
            raise _az.K8sError(f"could not build the Connect Gateway URL: {exc}")
        return _connect_gateway_kubeconfig(row.name, server)
    local_port = int(_az._cfg("k8s_api_tunnel_local_port", "6443"))
    kubeconfig = _repoint_kubeconfig_to_tunnel(_az.resolve_kubeconfig(db, cluster_id), local_port)
    if row.cloud == "azure":
        return _entra_aks_user_login_kubeconfig(kubeconfig)
    return _oidc_login_kubeconfig(kubeconfig, _az._oidc_settings(_az.cluster_oidc_provider(row)))


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
