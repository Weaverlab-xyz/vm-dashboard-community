"""Secrets this host keeps itself: the locally sealed values (`password_sealed:`, the `seal`
subcommand), the Password Safe just-in-time checkout, and the operator-written secret files.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`local_key`, `ENROLLMENT_CODE`, `PolicyRefusal`, `log`, ...) it reads
THROUGH the package (`_az.NAME`) at call time, so a test that patches one on the package
still reaches this code.

The sealing KEY stays in the core: `local_key` and its cache, the key file's path, and the
checks on where the state volume lives. Tests set those on the package, and `local_key` is
the only writer of `_LOCAL_KEY_CACHE`. The design of the local seal, and what it does and
does not defend against, is the comment above them in `__init__.py`."""
import base64
import getpass
import os
import requests
import sys
import yaml
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from urllib.parse import urlparse


def _read_secret_file(path: str) -> str:
    """Read one small operator-written secret — a code, a password — as text.

    ``utf-8-sig`` rather than plain ``utf-8`` for one reason: **a byte-order mark is not
    whitespace.** A UTF-8 BOM survives ``.strip()``, so the reads this replaced handed back
    ``"\\ufeffagte_…"`` and the only symptom was the dashboard rejecting a code that looks
    correct in every editor. ``utf-8-sig`` decodes ASCII and BOM-less UTF-8 byte for byte
    identically, so it costs nothing in the ordinary case.

    Raises ``ValueError`` — of which ``UnicodeDecodeError`` is a subclass — for a file
    that is not UTF-8 at all. In practice that means UTF-16, which is what PowerShell
    5.1's ``>`` and ``Out-File`` write by default and what Notepad's "Unicode" option
    saves. The two forms fail differently and both are handled here: a BOM'd UTF-16 file
    fails to decode on the ``\\xff\\xfe`` itself, while a BOM-less UTF-16LE one *decodes
    cleanly* — its high bytes are NUL, which is legal UTF-8 — and would otherwise be
    returned as an interleaved-NUL string that is rejected as invalid with nothing
    pointing at why. Callers turn either into :func:`_secret_file_undecodable`.
    """
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    if "\x00" in text:
        raise ValueError("embedded NUL: decoded as UTF-8 but is not UTF-8 text")
    return text.strip()


def _secret_file_undecodable(what: str, path: str) -> str:
    """Explain a secret file whose *encoding* is wrong, in terms of what wrote it.

    Worth its own message because both halves of this failure mislead, in opposite
    directions. ``UnicodeDecodeError`` is not an ``OSError``, so before this existed a
    UTF-16 file escaped the handler below and killed the container with a raw traceback —
    throwing away the one explanation the operator was ever going to get, since the agent
    reads this file before its first network call and nothing about it reaches the
    dashboard. The BOM case is the quiet opposite: it reads fine, enrolment is refused as
    a bad code, and the file looks perfect in every editor that hides the mark.

    Almost always Windows, and almost always PowerShell 5.1. The dashboard's emitted
    PowerShell command writes the file with ``Set-Content -Encoding ascii -NoNewline``
    precisely to avoid this, so a file in this state was written by hand — which is why
    the remedy names the encoding flags rather than telling the operator to re-copy the
    command.
    """
    return (
        f"{what} is set to {path}, and the file exists and is readable, but its contents "
        f"are not text this agent can decode. This is an encoding problem, not a "
        f"permissions one: it looks like UTF-16, which is what PowerShell 5.1's `>` and "
        f"`Out-File` write by default and what Notepad's \"Unicode\" option saves. Write "
        f"it as ASCII or UTF-8 with no byte-order mark — in PowerShell that is "
        f"`Set-Content -Encoding ascii -NoNewline -Path <file> -Value '<value>'`.")


def enrollment_code() -> str:
    """The one-time enrolment code, from a mounted file when one is configured.

    The file wins when both are set: an operator who went to the trouble of mounting one
    meant it, and silently preferring the environment variable would quietly undo the
    reason they did. Only read when there is no stored identity, so deleting the file
    after a successful enrolment — which is the point of using one — does not stop the
    agent from restarting.
    """
    if _az.ENROLLMENT_CODE_FILE:
        try:
            return _read_secret_file(_az.ENROLLMENT_CODE_FILE)
        except ValueError:
            raise _az.AgentFatal(
                _secret_file_undecodable(
                    "AGENT_ENROLLMENT_CODE_FILE", _az.ENROLLMENT_CODE_FILE)
                + " Or pass the code as AGENT_ENROLLMENT_CODE instead. Nothing has "
                  "reached the dashboard yet, so the code itself is still unspent.")
        except OSError as exc:
            raise _az.AgentFatal(
                f"AGENT_ENROLLMENT_CODE_FILE is set to {_az.ENROLLMENT_CODE_FILE} but it "
                f"cannot be read ({exc}). The container runs as uid 10001, so a file "
                f"mode 0600 owned by another user is unreadable inside it — mount it "
                f"world-readable, or pass AGENT_ENROLLMENT_CODE instead.")
    return _az.ENROLLMENT_CODE


LOCAL_SEAL_VERSION = 1
LOCAL_SEAL_PREFIX = f"sealed.v{LOCAL_SEAL_VERSION}."
LOCAL_PURPOSE_PASSWORD = "connection.password"
LOCAL_PURPOSE_PS_CLIENT = "passwordsafe.client_secret"

_LOCAL_KEY_BYTES = 32
_LOCAL_NONCE_BYTES = 12

# Two roles, two labels, one file. The bytes in `sealing.key` are never used directly as
# either the AES key or the fingerprint — both are HKDF'd out of them under distinct `info`
# strings, the same domain separation `SEAL_INFO` gives the transport seal. It costs two
# hash calls and buys the thing that matters once a customer has sealed a value: the key
# file's contents stop being load-bearing on their own, so the id derivation can change, and
# a future operator-supplied passphrase can go in the same file without either role
# borrowing the other's material.
_LOCAL_CIPHER_INFO = b"vm-dashboard/agent-local-seal/v1/cipher"
_LOCAL_KEYID_INFO = b"vm-dashboard/agent-local-seal/v1/keyid"


class LocalSealError(Exception):
    """A locally sealed value that could not be sealed or opened, and why.

    Separate from ``SealError`` — the dashboard-to-agent transport seal — because the two
    have nothing in common operationally: that one means "pull a newer image", this one
    means "you sealed against a different key, or moved the value, or changed the host".
    """


def _local_derive(material: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 one role out of the key file's bytes. See the two ``_INFO`` labels."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None,
                info=info).derive(material)


def _key_id(material: bytes) -> str:
    """A short fingerprint of the sealing key, derived under its own label.

    Carried in the token in the clear, and it earns its place: the mistake this feature
    will actually produce is running ``seal`` without mounting the same state volume, so
    the value is sealed against a key that dies with that container. Without an id the
    symptom is "decryption failed"; with one the agent can say which key sealed it and
    which key is here, which names the cause.

    Four bytes. It only has to distinguish two keys an operator might confuse, not resist
    a search — and it must not be a handle worth attacking, which is what the separate
    ``info`` guarantees: it shares no derivation with the key that does the encrypting.
    """
    return _local_derive(material, _LOCAL_KEYID_INFO, 4).hex()


def seal_host_key(host: str) -> str:
    """One address, one binding, however it was typed.

    Case and surrounding whitespace are obvious. The trailing dot is not: ``vc.lab.local.``
    is the same name as ``vc.lab.local`` to DNS, and a refusal over it would be
    indistinguishable from the relabelling this binding exists to catch.
    """
    return str(host or "").strip().rstrip(".").lower()


def bundle_ref(*, run_kind: str, transport: str, host: str, port) -> str:
    """The AAD ``ref`` for a Config-Management run bundle, bound to its target.

    Byte-identical to ``web_dashboard/services/agent_sealing.py::bundle_ref``, mirrored here
    because this file cannot import from that package; a parity test pins the two. If they
    ever disagree the symptom is "the sealed bundle did not authenticate", which points an
    operator at keys rather than at normalisation — so the mirror matters more than it looks.

    Rebuilt from the job envelope this agent has ALREADY signature-checked, never from the
    response that carried the ciphertext. That is the whole point: a dashboard which returned
    a bundle sealed for some other host cannot make the tag verify here. A bundle carries an
    SSH private key and a become password, so this is the most valuable instance in the
    protocol of the relabelling attack the ``ref`` binding exists to stop.
    """
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    return f"ansible:{run_kind}:{transport}:{seal_host_key(host)}:{port}"


def k8s_ref(*, host: str, port) -> str:
    """The AAD ``ref`` for an ``agent_k8s`` bundle, bound to the cluster's API endpoint.
    Mirrors ``web_dashboard/services/agent_sealing.py::k8s_ref``; a parity test pins them."""
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    return f"k8s:{seal_host_key(host)}:{port}"


def local_seal_aad(*, host: str, purpose: str) -> bytes:
    """Rebuilt from the config file on both sides, never carried in the token.

    ``purpose`` keeps a sealed hypervisor password from being pasted in as a Password Safe
    client secret; ``host`` is the anti-redirect binding. Uses the same canonical
    ``serialize`` as everything else here so the byte encoding cannot drift. ``v`` is
    ``LOCAL_SEAL_VERSION``, the same number the token prefix is built from —
    ``tests/test_agent_local_seal.py`` pins them equal, because two independent "version 1"s
    in one construction is how a format change ships half-applied.
    """
    return _az.serialize({"host": seal_host_key(host), "purpose": str(purpose),
                      "v": LOCAL_SEAL_VERSION})


def ps_seal_host(api_url: str) -> str:
    """The host component of a Password Safe ``api_url``, whichever form it was written in.

    passwordsafe.example.yaml accepts both the bare host and the full
    ``/BeyondTrust/api/public/v3`` path, and ``PasswordSafe.__init__`` normalises by
    appending. Binding the raw string would mean a value sealed against one form failing
    against the other for no reason the operator can see.

    ``hostname`` rather than ``netloc``, and the scheme is supplied when it is missing, for
    two failures that both look like tampering. ``netloc`` keeps the port, so
    ``https://ps:443`` and ``https://ps`` — the same server, written two legitimate ways —
    would not open each other's values. And with no scheme, ``urlparse`` reads
    ``ps.example.com:443/…`` as scheme ``ps.example.com``, leaving a *port number* as the
    binding: every such host would bind to ``443`` and the anti-relabel property would be
    gone for that form.
    """
    raw = str(api_url or "").strip()
    if raw and "://" not in raw:
        raw = "https://" + raw
    try:
        return seal_host_key(urlparse(raw).hostname or "")
    except ValueError:
        return ""  # an unparseable authority binds to nothing, and `local_seal` refuses it


def _generate_local_key() -> str:
    """Create the sealing key, once, refusing when it would not survive the container.

    ``O_EXCL`` rather than the write-temp-and-rename ``Identity.save`` uses, because this
    file is only ever created and never replaced: two ``seal`` runs racing must not have
    the second silently overwrite the key the first already sealed a value against. The
    loser re-reads instead. Nothing recovers a lost key — the values sealed with it are
    gone too — so this is worth four lines.

    Returns the key text, or ``""`` when another process created it first.
    """
    os.makedirs(_az.STATE_DIR, mode=0o700, exist_ok=True)
    if _az._state_dir_is_ephemeral() and not _az.SEAL_EPHEMERAL_OK:
        raise LocalSealError(
            f"{_az.STATE_DIR} is not on a volume that outlives this container — either nothing "
            f"is mounted there, or what is mounted is a tmpfs. A sealing key created here "
            f"would be destroyed when the container exits, and anything sealed with it "
            f"could never be opened again. Mount the SAME volume the agent uses and run "
            f"this again: -v dashboard_agent_state:{_az.STATE_DIR}. For a throwaway lab, set "
            f"AGENT_SEAL_EPHEMERAL_KEY_OK=1.")
    text = base64.b64encode(os.urandom(_LOCAL_KEY_BYTES)).decode("ascii")
    try:
        fd = os.open(_az._LOCAL_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return ""
    except OSError as exc:
        raise LocalSealError(
            f"cannot create the sealing key at {_az._LOCAL_KEY_FILE} ({exc}). The volume has "
            f"to be writable by uid 10001.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def local_seal(value: str, *, host: str, purpose: str) -> str:
    """Seal one operator-supplied value. Creates the key if this is the first one."""
    if not str(value):
        raise LocalSealError(
            "there is nothing to seal — the value read back empty. If you ran `docker run` "
            "without `-it`, the container had no stdin to read from and nothing was typed.")
    if not seal_host_key(host):
        # A seal bound to nothing has no anti-relabel property, which is most of the reason
        # to seal at all. Unreachable through `seal` (it requires an address) and through a
        # job (`_conn_endpoint` refuses a hostless connection first), so this is the guard
        # for a future caller rather than for today's.
        raise LocalSealError("a sealed value must be bound to an address, and none was "
                             "given.")
    material = _az.local_key(create=True)
    nonce = os.urandom(_LOCAL_NONCE_BYTES)
    ciphertext = AESGCM(_local_derive(material, _LOCAL_CIPHER_INFO)).encrypt(
        nonce, str(value).encode("utf-8"), local_seal_aad(host=host, purpose=purpose))
    blob = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{LOCAL_SEAL_PREFIX}{_key_id(material)}.{blob}"


def looks_locally_sealed(value) -> bool:
    """Is this a sealed token? Used to refuse one that is in the wrong field.

    A string starting with the prefix is not proof of anything, which is exactly why
    finding one somewhere it does not belong is answered with a refusal naming the right
    key rather than an attempt to open it.
    """
    return isinstance(value, str) and value.strip().startswith(LOCAL_SEAL_PREFIX)


def local_unseal(token: str, *, host: str, purpose: str, what: str = "value") -> str:
    """Open a sealed value, or say which of the five things went wrong."""
    text = str(token or "").strip()
    if not looks_locally_sealed(text):
        # The likeliest mistake in a paste-it-in workflow is pasting the wrong thing, so this
        # must not be reported as a truncated token. It used to say "starts with sealed.v1.
        # but is not a sealed value" about a value that plainly does not, and sent the
        # operator after a truncation that never happened.
        raise LocalSealError(
            f"this {what} is not a sealed value: it has to be the whole "
            f"{LOCAL_SEAL_PREFIX}… line that `seal` printed, on one line. If that is the "
            f"credential itself, either seal it — which is the point of this field — or put "
            f"it back in the plaintext field it belongs to.")
    sealed_id, _, blob = text[len(LOCAL_SEAL_PREFIX):].partition(".")
    if not sealed_id or not blob:
        raise LocalSealError(
            f"this {what} begins as a sealed value but is not a complete one — the form is "
            f"{LOCAL_SEAL_PREFIX}<key id>.<data>. Most likely it was truncated on the way "
            f"into the file.")
    try:
        raw = base64.urlsafe_b64decode(blob.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise LocalSealError(
            f"this sealed {what} is not valid base64 — most likely it was wrapped onto a "
            f"second line, or characters were dropped pasting it in. It has to be one "
            f"unbroken line.") from exc
    if len(raw) <= _LOCAL_NONCE_BYTES:
        raise LocalSealError(f"this sealed {what} is too short to be one.")

    material = _az.local_key()
    here = _key_id(material)
    if sealed_id != here:
        raise LocalSealError(
            f"this {what} was sealed with key {sealed_id}, but the key in "
            f"{_az._LOCAL_KEY_FILE} is {here}. Almost always that means `seal` was run "
            f"WITHOUT mounting the agent's state volume, so it sealed against a key that "
            f"no longer exists. Seal it again with "
            f"-v dashboard_agent_state:{_az.STATE_DIR} and paste the new value in.")
    try:
        plaintext = AESGCM(_local_derive(material, _LOCAL_CIPHER_INFO)).decrypt(
            raw[:_LOCAL_NONCE_BYTES], raw[_LOCAL_NONCE_BYTES:],
            local_seal_aad(host=host, purpose=purpose))
    except Exception as exc:  # noqa: BLE001
        raise LocalSealError(
            f"this sealed {what} did not authenticate. It is bound to "
            f"{seal_host_key(host)!r}, so either that address has changed "
            f"since it was sealed — in which case seal it again against the new one — or "
            f"the value was moved here from another entry, which is what the binding "
            f"exists to stop.") from exc
    return plaintext.decode("utf-8")

# ── Password Safe just-in-time checkout ───────────────────────────────────────
#
# The end state this design was always heading for. With `ps_managed_account:` in
# connections.yaml, the agent holds NO hypervisor credential at all — only a Password
# Safe OAuth client, whose single power is to ask Password Safe for one. Every checkout
# is then subject to Password Safe's own policy, approval workflow and session
# recording, and the credential exists on this host for the duration of one job.
#
# The OAuth client is mounted by the customer, exactly like the enrolment code and the
# policy file. The dashboard never issues it and never sees it — if it did, the
# dashboard would once again be a place from which every hypervisor could be reached,
# which is the thing all of this exists to prevent.

PS_CLIENT_FILE = os.environ.get("AGENT_PS_CLIENT_FILE",
                                "/etc/dashboard-agent/passwordsafe.yaml")


class PasswordSafe:
    """Minimal Password Safe REST client — enough to check one credential out and back.

    Mirrors services/ps_api_service's flow (OAuth client-credentials -> SignAppIn ->
    request -> credential -> check-in) rather than importing it: this runs in the agent
    image, which has `requests` and nothing else. ps-cli is not available here and
    neither is httpx.
    """

    def __init__(self, api_url: str, client_id: str, client_secret: str,
                 verify: bool = True):
        self.base = api_url.rstrip("/")
        if "/beyondtrust/api/public/" not in self.base.lower():
            self.base = f"{self.base}/BeyondTrust/api/public/v3"
        self._id = client_id
        self._secret = client_secret
        self._verify = verify
        self._session = requests.Session()

    @classmethod
    def from_file(cls, path: str = "") -> "PasswordSafe":
        path = path or PS_CLIENT_FILE
        try:
            with open(path, "rb") as fh:
                doc = yaml.safe_load(fh.read()) or {}
        except OSError as exc:
            raise _az.PolicyRefusal(
                f"a connection asks for a Password Safe checkout but {path} cannot be "
                f"read: {exc}. Mount it :ro,Z — see docs/platform/spiffe/remote-agents.md.")
        except yaml.YAMLError as exc:
            raise _az.PolicyRefusal(f"{path} is not valid YAML: {exc}")
        if not isinstance(doc, dict) or not doc.get("api_url"):
            raise _az.PolicyRefusal(f"{path} needs api_url, client_id and client_secret")

        # Same three-way precedence as a connection's credential, in the same order and for
        # the same reasons: sealed beats a leftover literal, and a sealed value found in a
        # plaintext field is refused rather than sent. This file is the remaining plaintext
        # credential on a host that has otherwise moved to `ps_managed_account` — the gap
        # docs/platform/spiffe/remote-agents.md names — so it gets the same treatment, or the strongest
        # local configuration still ships a secret in the clear.
        #
        # Sealed is checked FIRST rather than last, so an unreadable leftover
        # `client_secret_file` underneath it cannot raise before the value actually in use
        # is even looked at.
        api_url = str(doc["api_url"])
        secret = ""
        if doc.get("client_secret_sealed"):
            for stale in ("client_secret", "client_secret_file"):
                if doc.get(stale):
                    _az.log.warning(
                        "%s takes its client secret from 'client_secret_sealed'; the %r "
                        "left in it is IGNORED and is still plaintext on this host — "
                        "delete it", path, stale)
            try:
                secret = local_unseal(str(doc["client_secret_sealed"]),
                                      host=ps_seal_host(api_url),
                                      purpose=LOCAL_PURPOSE_PS_CLIENT,
                                      what=f"'client_secret_sealed' in {path}")
            except LocalSealError as exc:
                raise _az.PolicyRefusal(str(exc))
        elif doc.get("client_secret_file"):
            try:
                secret = _read_secret_file(doc["client_secret_file"])
            except ValueError:
                raise _az.PolicyRefusal(_secret_file_undecodable(
                    "client_secret_file", str(doc["client_secret_file"])))
            except OSError as exc:
                raise _az.PolicyRefusal(f"cannot read client_secret_file: {exc}")
            _refuse_sealed_in_the_wrong_place(
                secret,
                what=f"the contents of client_secret_file {doc['client_secret_file']}",
                belongs_in="client_secret_sealed")
        else:
            secret = str(doc.get("client_secret") or "")
            _refuse_sealed_in_the_wrong_place(
                secret, what=f"'client_secret' in {path}",
                belongs_in="client_secret_sealed")
        return cls(api_url, str(doc.get("client_id") or ""), secret,
                   verify=bool(doc.get("verify_ssl", True)))

    def _call(self, method: str, path: str, **kw):
        try:
            resp = self._session.request(
                method, f"{self.base}/{path}", timeout=30, verify=self._verify, **kw)
        except requests.RequestException as exc:
            raise _az.PolicyRefusal(f"Password Safe unreachable: {exc}")
        return resp

    def sign_in(self) -> None:
        resp = self._call("POST", "Auth/Connect/Token", data={
            "grant_type": "client_credentials",
            "client_id": self._id, "client_secret": self._secret})
        if resp.status_code != 200:
            raise _az.PolicyRefusal(
                f"Password Safe token request failed ({resp.status_code})")
        token = (resp.json() or {}).get("access_token") or ""
        if not token:
            raise _az.PolicyRefusal("Password Safe returned no access token")
        self._session.headers["Authorization"] = f"Bearer {token}"
        sign = self._call("POST", "Auth/SignAppIn")
        if sign.status_code not in (200, 201):
            raise _az.PolicyRefusal(f"Password Safe SignAppIn failed ({sign.status_code})")

    def sign_out(self) -> None:
        try:
            self._call("POST", "Auth/Signout")
        except Exception:  # noqa: BLE001 — best effort; the session expires anyway
            pass

    def _system_id(self, account_id: int) -> int:
        """The managed system that owns the account, or 0 when it cannot be read.

        Best-effort: this only fills in a request field, so a failed read must not turn
        a checkout that would have worked into a refusal."""
        try:
            resp = self._call("GET", f"ManagedAccounts/{int(account_id)}")
            body = resp.json() if resp.status_code == 200 else None
            if not isinstance(body, dict):
                # Some builds serve only the request-scoped collection, which is also
                # the one that lists what this identity may actually request.
                resp = self._call("GET", "ManagedAccounts")
                rows = resp.json() if resp.status_code == 200 else []
                rows = rows.get("Data") if isinstance(rows, dict) else rows
                body = next(
                    (r for r in (rows or []) if isinstance(r, dict) and str(
                        r.get("ManagedAccountID") or r.get("AccountId")
                        or r.get("AccountID") or "") == str(int(account_id))), None)
            if isinstance(body, dict):
                return int(body.get("ManagedSystemID") or body.get("SystemId")
                           or body.get("SystemID") or 0)
        except Exception:  # noqa: BLE001
            _az.log.debug("could not resolve the managed system for a Password Safe account")
        return 0

    def checkout(self, account_id: int, duration_min: int = 30) -> tuple:
        """(request_id, credential).

        `SystemID` is a REQUIRED field and Password Safe authorises the *pair* — the
        account has to be requestable on that system. Sending a hard-coded 0, which no
        managed system owns, 403s with 4031: the same code an ungranted Requestor role
        returns, so the grant looks like the cause and re-granting it changes nothing.
        Kept in step with `services/ps_api_service._checkout`.

        `ConflictOption=reuse` returns an existing active request instead of a 409 — the
        same reason btapi_service passes `-c-op reuse`, where a 409 body was once
        mis-parsed as a request id."""
        system_id = self._system_id(account_id)
        resp = self._call("POST", "Requests", json={
            "AccessType": "View", "SystemID": system_id, "AccountID": int(account_id),
            "DurationMinutes": int(duration_min), "Reason": "vm-dashboard agent",
            "ConflictOption": "reuse"})
        if resp.status_code not in (200, 201):
            raise _az.PolicyRefusal(
                f"Password Safe refused the credential request for account "
                f"{int(account_id)} on managed system "
                f"{system_id or 'UNRESOLVED (the account could not be read)'} "
                f"({resp.status_code}): {resp.text[:200]} — the code in that body says "
                f"which cause it is. 4031: the API identity needs the Requestor role and "
                f"an access policy granting View on a Smart Rule containing this account, "
                f"OR the account is not API-enabled, OR it is not requestable on that "
                f"system. 4034: awaiting approval. 4035: the concurrent-request cap.")
        body = resp.json()
        request_id = body if isinstance(body, int) else (
            body.get("RequestID") or body.get("id"))
        if not request_id:
            raise _az.PolicyRefusal("Password Safe returned no request id")

        got = self._call("GET", f"Credentials/{int(request_id)}")
        if got.status_code != 200:
            raise _az.PolicyRefusal(
                f"Password Safe would not release the credential ({got.status_code}) — "
                f"the request may be awaiting approval.")
        credential = got.json()
        if isinstance(credential, dict):
            credential = credential.get("Credentials") or credential.get("Password") or ""
        return int(request_id), str(credential)

    def checkin(self, request_id: int) -> None:
        """Best effort, and deliberately so: the credential is already used, the request
        expires on its own duration, and failing a completed job because the check-in
        was refused would be the wrong trade."""
        try:
            self._call("PUT", f"Requests/{int(request_id)}/Checkin",
                       json={"Reason": "vm-dashboard agent finished"})
        except Exception:  # noqa: BLE001 — never log the request id (CodeQL taints it)
            # The id is reachable from the same per-job object that holds a fetched
            # credential (see JobSecrets), so taint analysis treats it as secret-derived
            # and a `%s` here is a clear-text-logging error. It is no loss: the id is
            # worth nothing diagnostically, and the dashboard-side twin
            # (ps_api_service._checkin) dropped it for exactly this reason.
            _az.log.debug("a Password Safe credential check-in was refused")


def _refuse_sealed_in_the_wrong_place(value, *, what: str, belongs_in: str,
                                      name: str = "") -> None:
    """Refuse a sealed value found in a plaintext field, rather than using it as a literal.

    The one mistake the paste-it-in workflow invites. Sending the ciphertext as a password
    would be answered by the endpoint as a wrong password — the misleading failure this
    whole file works to avoid — and quietly opening it instead would create a second
    undocumented way to configure the same thing, with none of the ordering or leftover
    warnings that the declared key gets.
    """
    if not looks_locally_sealed(value):
        return
    where = f"connection {name!r}: " if name else ""
    raise _az.PolicyRefusal(
        f"{where}{what} is a sealed value, and this is not the field for one. Move it to "
        f"{belongs_in!r} — sent as a literal it would be rejected by the endpoint as a "
        f"wrong password, which reads as the wrong problem entirely.")


_SEAL_USAGE = """usage:
  seal --host <hypervisor address>        seal a connection's `password_sealed`
  seal --api-url <password safe url>      seal passwordsafe.yaml's `client_secret_sealed`

Mount the SAME state volume the agent runs with, or the key is thrown away with the
container and the value can never be opened:

  docker run --rm -it -v dashboard_agent_state:%(state)s \\
      chrweav/dashboard-agent:latest seal --host vcenter.lab.internal

The address matters: the sealed value is bound to it, so it cannot be moved onto an entry
pointing somewhere else. It must match the entry's `host:` (or `api_url:`), and changing that
address later means sealing the credential again. Seal once per connection ENTRY, not once
per credential — two entries sharing one password need two sealed values.

`-it` is not optional. Without `-i` the container has no stdin, and this reads an empty
value. A piped value has leading and trailing whitespace stripped; a typed one does not."""


def _seal_command(argv: list) -> int:
    """``seal`` — encrypt one credential against this host's key and print the result.

    A subcommand that PRINTS rather than a startup pass that rewrites connections.yaml,
    which is what "the agent encrypts it" would most obviously mean. Three reasons, and the
    first is the one that decides it: that file is mounted `:ro,Z` in every documented
    install command, and an agent able to write it is an agent able to rewrite its own
    `host:` and re-aim the connection — the single property the file exists to hold, and the
    stated difference between this design and a proxy. Also, a PyYAML round-trip would
    discard every comment in a file that is mostly comments; and `os.replace` onto a
    bind-mounted *file* does not work, because the mount is on the inode, so the rewrite
    could not even be atomic.

    Reads the value from a TTY without echo when there is one, and from stdin when there is
    not. Prompting is the point rather than a nicety: on Windows an editor or a prompt is
    the only way to keep the value out of the shell's on-disk history, which is already why
    the enrolment code has a file form.
    """
    host = ""
    purpose = ""
    flags = 0
    i = 0
    while i < len(argv):
        value = argv[i + 1] if i + 1 < len(argv) else ""
        if argv[i] == "--host" and value:
            host, purpose, flags = value, LOCAL_PURPOSE_PASSWORD, flags + 1
        elif argv[i] == "--api-url" and value:
            host, purpose, flags = (ps_seal_host(value), LOCAL_PURPOSE_PS_CLIENT,
                                    flags + 1)
        else:
            _az.log.error("%s", _SEAL_USAGE % {"state": _az.STATE_DIR})
            return 2
        i += 2
    if flags != 1 or not host:
        _az.log.error("%s", _SEAL_USAGE % {"state": _az.STATE_DIR})
        return 2

    what = ("hypervisor password" if purpose == LOCAL_PURPOSE_PASSWORD
            else "Password Safe client secret")
    try:
        if sys.stdin.isatty():
            value = getpass.getpass(f"{what} for {host}: ")
        else:
            value = sys.stdin.read().strip()
    except (EOFError, KeyboardInterrupt):
        _az.log.error("nothing was sealed.")
        return 2

    try:
        token = local_seal(value, host=host, purpose=purpose)
    except LocalSealError as exc:
        _az.log.error("%s", exc)
        return 2

    key = _az.local_key()
    _az.log.info("sealed for %s with key %s. Paste the line below into %s and delete the "
             "plaintext:", host, _key_id(key),
             "connections.yaml as `password_sealed:`"
             if purpose == LOCAL_PURPOSE_PASSWORD
             else "passwordsafe.yaml as `client_secret_sealed:`")
    # stdout, alone, so `seal ... > value.txt` yields the token and nothing else. Every
    # other line this command emits goes to stderr for exactly that reason.
    print(token)
    return 0


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
