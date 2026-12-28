"""Storage: file I/O on a share the dashboard cannot reach, and the shares.yaml that names them.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`log`, `SHARES_FILE`, `JobSecrets`, `_held`, ...) it reads THROUGH the
package (`_az.NAME`) at call time, so a test that patches one on the package still reaches
this code.

A storage job names a share, an optional subdirectory and a bare filename; never a path.
`_share_path` resolves the result and refuses anything outside the share's root."""
import base64
import os
import re
import yaml


class FileShares:
    """Parsed shares.yaml, keyed by name."""

    def __init__(self, by_name: dict):
        self.by_name = by_name

    @classmethod
    def load(cls, path: str = "") -> "FileShares":
        path = path or _az.SHARES_FILE
        if not os.path.exists(path):
            # Absent is fine — most agents broker no shares. A storage job then fails with
            # "unknown share", which names the missing thing rather than the missing file.
            return cls({})
        try:
            with open(path, "rb") as fh:
                doc = yaml.safe_load(fh.read()) or {}
        except OSError as exc:
            raise _az.AgentFatal(
                f"Cannot read the shares file at {path}: {exc}. Mount it :ro,Z — "
                f"see docs/platform/spiffe/remote-agents.md.")
        except yaml.YAMLError as exc:
            raise _az.AgentFatal(f"shares.yaml is not valid YAML: {exc}")
        if not isinstance(doc, dict):
            raise _az.AgentFatal("shares.yaml must be a mapping at the top level.")

        by_name = {}
        for entry in doc.get("shares") or []:
            if isinstance(entry, dict) and entry.get("name"):
                if not entry.get("path"):
                    raise _az.AgentFatal(
                        f"shares.yaml: share {entry['name']!r} has no `path:`. A share "
                        f"with no path is one every job against it fails on.")
                if not isinstance(entry.get("dashboard_secret", False), bool):
                    # A quoted "false" is truthy; guessing which was meant would decide
                    # where a credential comes from.
                    raise _az.AgentFatal(
                        f"shares.yaml: share {entry['name']!r} has `dashboard_secret: "
                        f"{entry['dashboard_secret']!r}` — it must be true or false, "
                        f"unquoted.")
                by_name[str(entry["name"])] = entry
        return cls(by_name)

    def names(self) -> list:
        return sorted(self.by_name)

    def get(self, name: str) -> dict:
        share = self.by_name.get(name)
        if share is None:
            known = ", ".join(self.names()) or "none"
            raise _az.PolicyRefusal(
                f"unknown share {name!r} — this agent's shares.yaml defines: {known}. "
                f"The dashboard holds no path for it; the name is the whole join between "
                f"the two.")
        return share

# ── Storage: file I/O on a share the dashboard cannot reach ──────────────────
#
# Four operations, matching the four the dashboard's storage abstraction already
# dispatches for S3, Azure Blob and GCS. The dashboard's own "Local Filesystem / UNC"
# backend does exactly this work, but from inside its own container — which is why it only
# works when the dashboard is on the same network as the share. Here that constraint goes
# away: the agent already is.
#
# WHAT A JOB MAY SAY, in full: which named share, an optional subdirectory, a bare
# filename, and for an upload its bytes. There is no path, no glob and no recursion. Two
# independent things would both have to fail for a job to reach a file outside the share:
# the dashboard's own validation (services/agent_storage_meta.py) and `_share_path` below,
# which resolves the result and refuses anything that lands outside the root.

# What a listing will show. Kept in step with storage_service._ASSET_EXTENSIONS on the
# dashboard side; a mismatch is invisible rather than loud, so the dashboard filters again.
_SHARE_EXTENSIONS = (".yml", ".yaml", ".sh", ".ps1", ".rpm", ".deb", ".exe", ".msi")

# A filename, and only a filename. The dashboard applies the same rule before it queues;
# this is the half that does not trust it.
_SHARE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")


def _share_is_unc(path: str) -> bool:
    return path.startswith("\\\\") or path.startswith("//")


def _share_root(share: dict) -> str:
    return str(share.get("path") or "").rstrip("/\\")


def _share_credential(share: dict, secrets: "_az.JobSecrets") -> dict:
    """The share entry with its SMB password resolved for this job.

    Unchanged unless the entry declares `dashboard_secret: true`. Then the password is the
    one the dashboard holds, fetched sealed for THIS job (``JobSecrets.dashboard_secret``,
    the same fetch a connection uses), and a password left in shares.yaml is ignored —
    never a fallback, because an operator who moved the credential to the dashboard must
    not be quietly authenticating with a stale copy. Called once per job, before any SMB
    operation, so one job is one fetch.
    """
    if not share.get("dashboard_secret"):
        return share
    name = share.get("name")
    if not _share_is_unc(_share_root(share)):
        raise _az.PolicyRefusal(
            f"share {name!r} declares 'dashboard_secret: true', but its path is local, so "
            f"no credential is used for it. Remove the key from shares.yaml.")
    if not share.get("username"):
        raise _az.PolicyRefusal(
            f"share {name!r} declares 'dashboard_secret: true' but has no `username:` in "
            f"shares.yaml. The dashboard holds only the password; the username stays here.")
    if share.get("password"):
        _az.log.warning(
            "share %r takes its SMB password from the dashboard; the 'password' left in "
            "shares.yaml is IGNORED and should be deleted", name)
    password = _az._held(secrets, secrets.dashboard_secret(share))
    return dict(share, password=password)


def _share_smb_session(share: dict) -> None:
    """Register SMB credentials for this share's server. Idempotent.

    The credential comes from shares.yaml and nowhere else. Nothing in a job envelope can
    influence which server it is offered to, because the server is parsed out of the path
    that lives beside it in the same file entry.
    """
    import smbclient
    user = str(share.get("username") or "")
    if not user:
        return
    domain = str(share.get("domain") or "")
    root = _share_root(share).replace("\\", "/").lstrip("/")
    server = root.split("/", 1)[0] if root else ""
    if server:
        smbclient.register_session(
            server,
            username=(f"{domain}\\{user}" if domain else user),
            password=str(share.get("password") or "") or None,
        )


def _share_dir(share: dict, subpath: str) -> str:
    """The directory a job operates in: the share root plus its configured subdirectory."""
    root = _share_root(share)
    if not root:
        raise _az.PolicyRefusal("this share has no path in shares.yaml")
    sep = "\\" if _share_is_unc(root) else "/"
    clean = (subpath or "").replace("\\", "/").strip("/")
    if not clean:
        return root
    return root + sep + clean.replace("/", sep)


def _share_path(share: dict, subpath: str, name: str) -> str:
    """The absolute path of one file, refusing anything that escapes the share root.

    The second of the two checks. The dashboard validated `name` before queueing, but an
    agent that trusts the dashboard's validation is an agent whose file access is only as
    good as the dashboard's — and the whole point of this file is that it is not.

    UNC paths are string-joined rather than resolved: `os.path` normalisation is a local
    filesystem concept, and there is nothing to resolve against on a remote share. The
    name check is what carries it, which is why that check refuses separators outright
    rather than trying to normalise them away.
    """
    if not _SHARE_NAME_RE.match(name or ""):
        raise _az.PolicyRefusal(
            f"{name!r} is not a plain file name. A storage job names a file inside the "
            f"share, never a path.")
    base = _share_dir(share, subpath)
    if _share_is_unc(base):
        return base + "\\" + name
    full = os.path.normpath(os.path.join(base, name))
    root = os.path.normpath(base)
    if full != os.path.join(root, name):
        raise _az.PolicyRefusal(
            f"refusing to touch {full!r}: it is outside the share root {root!r}")
    return full


def _share_list(share: dict, subpath: str) -> list:
    base = _share_dir(share, subpath)
    out = []
    if _share_is_unc(base):
        import smbclient
        _share_smb_session(share)
        for entry in smbclient.scandir(base):
            if not entry.is_file() or not entry.name.endswith(_SHARE_EXTENSIONS):
                continue
            try:
                size = entry.stat().st_size
            except Exception:  # noqa: BLE001 — a file we cannot stat still exists
                size = 0
            out.append({"name": entry.name, "size": size})
    else:
        if not os.path.isdir(base):
            raise _az.PolicyRefusal(f"{base} is not a directory on this host")
        for name in os.listdir(base):
            full = os.path.join(base, name)
            if not os.path.isfile(full) or not name.endswith(_SHARE_EXTENSIONS):
                continue
            out.append({"name": name, "size": os.path.getsize(full)})
    return sorted(out, key=lambda item: item["name"])


def _share_read(share: dict, path: str) -> bytes:
    if _share_is_unc(path):
        import smbclient
        _share_smb_session(share)
        with smbclient.open_file(path, mode="rb") as fh:
            return fh.read()
    with open(path, "rb") as fh:
        return fh.read()


def _share_write(share: dict, path: str, data: bytes) -> None:
    if _share_is_unc(path):
        import smbclient
        _share_smb_session(share)
        with smbclient.open_file(path, mode="wb") as fh:
            fh.write(data)
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def _share_remove(share: dict, path: str) -> None:
    if _share_is_unc(path):
        import smbclient
        _share_smb_session(share)
        smbclient.remove(path)
        return
    try:
        os.remove(path)
    except FileNotFoundError:
        # Deleting something already gone is the outcome the caller asked for. Reporting
        # it as a failure would leave the dashboard's asset list permanently showing a
        # file no operator can clear.
        pass


def run_storage(payload: dict, policy: "_az.Policy", emit, cancelled, job_id: str,
                dashboard) -> dict:
    """Perform one file operation on a granted share."""
    op = str(payload.get("op") or "")
    share_name = str(payload.get("share") or "")
    subpath = str(payload.get("subpath") or "")
    name = str(payload.get("name") or "")

    if op not in ("list", "fetch", "upload", "delete"):
        raise _az.PolicyRefusal(f"unknown storage operation {op!r}")
    # The grant is checked before the share is even looked up, so an ungranted name is
    # refused without confirming whether it exists on this host.
    policy.check_share(share_name, write=op in ("upload", "delete"))
    share = _share_credential(FileShares.load().get(share_name),
                              _az.JobSecrets(job_id=job_id, dashboard=dashboard, ref=share_name))

    where = share_name + (f"/{subpath}" if subpath else "")
    if op == "list":
        assets = _share_list(share, subpath)
        emit(f"listed {len(assets)} asset(s) in {where}")
        return {"assets": assets}

    path = _share_path(share, subpath, name)
    if op == "fetch":
        data = _share_read(share, path)
        emit(f"read {len(data)} bytes from {where}/{name}")
        return {"content_b64": base64.b64encode(data).decode(), "size": len(data)}

    if op == "upload":
        try:
            data = base64.b64decode(payload.get("content_b64") or "", validate=True)
        except Exception as exc:  # noqa: BLE001
            raise _az.PolicyRefusal(f"the upload payload is not valid base64: {exc}")
        _share_write(share, path, data)
        emit(f"wrote {len(data)} bytes to {where}/{name}")
        return {"size": len(data)}

    _share_remove(share, path)
    emit(f"deleted {where}/{name}")
    return {"deleted": name}


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
