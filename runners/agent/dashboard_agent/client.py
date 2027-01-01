"""The agent's side of the wire: request signing, sealed-response opening, the keys and SPIRE
attestation it proves itself with, and `Dashboard`, the client every job and lease goes
through.

The signing and sealing blocks are vendored copies of web_dashboard/services/agent_signing.py
and agent_sealing.py, pinned byte-for-byte by tests/test_agent_runner_contract.py.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`POLICY`, `HANDLERS`, `Identity`, `log`, `AgentFatal`, ...) it reads
THROUGH the package (`_az.NAME`) at call time, so a test that sets one on the package still
reaches this code."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from typing import Optional
from urllib.parse import urlparse

import requests
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ── Canonical signing (mirrors web_dashboard/services/agent_signing.py) ───────
# Vendored rather than imported: this container ships and versions independently of
# the dashboard, exactly like runners/promote/entrypoint.py. tests/test_agent_runner_
# contract.py asserts these produce bytes identical to the dashboard's implementation,
# so the copy cannot drift into a signature that silently never verifies.

HEADER_AGENT_ID = "X-Agent-Id"
HEADER_TIMESTAMP = "X-Agent-Timestamp"
HEADER_NONCE = "X-Agent-Nonce"
HEADER_SIGNATURE = "X-Agent-Signature"
HEADER_SIGNATURE_PQ = "X-Agent-Signature-PQ"
PQ_CONTEXT = b"vm-dashboard/agent-signing/v1"
KEYS_KIND = "agent-signing-keys"


def key_id(public_b64: str) -> str:
    return hashlib.sha256(public_b64.encode("ascii")).hexdigest()


def serialize(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_request(*, agent_id: str, timestamp: str, nonce: str, audience: str,
                      method: str, path: str, body: bytes) -> bytes:
    return serialize({
        "aud": audience,
        "id": agent_id,
        "method": method.upper(),
        "nonce": nonce,
        "path": path,
        "sha256": hashlib.sha256(body or b"").hexdigest(),
        "ts": str(timestamp),
    })


# ── Sealed credentials (mirrors web_dashboard/services/agent_sealing.py) ──────
# Vendored for the same reason the signing block above is, and pinned by the same
# contract test. Read that module's header for why a just-in-time credential is
# encrypted to a per-fetch key rather than trusted to TLS: an inspecting proxy sees
# response bodies, and this feature is sold on the property that it learns nothing.
#
# The ephemeral private half below never touches disk and dies with the fetch, so a
# stolen identity.json yields no decryption key for traffic captured earlier.

SEAL_VERSION = 1
SEAL_ALG = "X25519-HKDF-SHA256-AES256GCM"
SEAL_INFO = b"vm-dashboard/agent-secret-seal/v1"
SEAL_NONCE_BYTES = 12
_SEAL_KEY_BYTES = 32

# v2: HPKE with ML-KEM-768 + X25519, so a recording is not opened by a future quantum
# computer. Used when the SIGNED job envelope says the dashboard can seal it.
SEAL_VERSION_PQ = 2
SEAL_ALG_PQ = "HPKE-MLKEM768-X25519-HKDF-SHA256-AES256GCM"
SEAL_INFO_PQ = b"vm-dashboard/agent-secret-seal/v2"
_MLKEM_SEED_BYTES = 64
_SEAL_PQ_PRIVATE_BYTES = _MLKEM_SEED_BYTES + 32


class SealError(Exception):
    """A sealed credential that could not be opened, and why."""


def seal_aad(*, agent_id: str, audience: str, epk: str, job_id: str, ref: str) -> bytes:
    """Rebuilt locally from trusted state, never read off the wire — the binding is
    vacuous otherwise. `ref` is the load-bearing field: without it a credential can be
    relabelled as one for a connection pointing at a host the attacker controls."""
    return serialize({
        "agent_id": str(agent_id),
        "aud": str(audience),
        "epk": str(epk),
        "job_id": str(job_id),
        "ref": str(ref),
        "v": SEAL_VERSION,
    })


def seal_context(*, agent_id: str, audience: str, job_id: str, ref: str) -> bytes:
    """seal_aad's fields for v2, passed as HPKE's info. Rebuilt locally, never read off
    the wire, for the same reason."""
    return SEAL_INFO_PQ + b"\n" + serialize({
        "agent_id": str(agent_id),
        "aud": str(audience),
        "job_id": str(job_id),
        "ref": str(ref),
        "v": SEAL_VERSION_PQ,
    })


def generate_reply_keypair_pq() -> tuple:
    kem, dh = mlkem.MLKEM768PrivateKey.generate(), X25519PrivateKey.generate()
    return (base64.b64encode(kem.private_bytes_raw() + dh.private_bytes_raw()).decode("ascii"),
            base64.b64encode(kem.public_key().public_bytes_raw()
                             + dh.public_key().public_bytes_raw()).decode("ascii"))


def generate_reply_keypair() -> tuple:
    private = X25519PrivateKey.generate()
    raw_private = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())
    raw_public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    return (base64.b64encode(raw_private).decode("ascii"),
            base64.b64encode(raw_public).decode("ascii"))


def _seal_b64(envelope: dict, name: str, expect: int = 0) -> bytes:
    try:
        raw = base64.b64decode(str(envelope.get(name) or "").encode("ascii"),
                               validate=True)
    except Exception as exc:  # noqa: BLE001
        raise SealError(f"sealed envelope field {name!r} is not valid base64") from exc
    if not raw:
        raise SealError(f"sealed envelope field {name!r} is missing or empty")
    if expect and len(raw) != expect:
        raise SealError(
            f"sealed envelope {name!r} is {len(raw)} bytes, not {expect}")
    return raw


def open_sealed(private_b64: str, envelope: dict, *, agent_id: str, audience: str,
                job_id: str, ref: str) -> str:
    if not isinstance(envelope, dict):
        raise SealError("sealed envelope is not an object")
    # Chosen by OUR key's type, never by what the reply claims to be: a v1 answer to a v2
    # key is a downgrade, and is refused.
    if len(_seal_b64({"k": private_b64}, "k")) == _SEAL_PQ_PRIVATE_BYTES:
        return _open_sealed_pq(private_b64, envelope, agent_id=agent_id, audience=audience,
                               job_id=job_id, ref=ref)
    if envelope.get("v") != SEAL_VERSION:
        raise SealError(
            f"the dashboard sealed this credential as version {envelope.get('v')!r}, "
            f"but this agent only understands version {SEAL_VERSION} — pull a newer "
            f"chrweav/dashboard-agent image and restart")
    if envelope.get("alg") != SEAL_ALG:
        raise SealError(
            f"sealed envelope algorithm {envelope.get('alg')!r} is not {SEAL_ALG}")

    private_raw = _seal_b64({"k": private_b64}, "k", _SEAL_KEY_BYTES)
    epk_raw = _seal_b64(envelope, "epk", _SEAL_KEY_BYTES)
    nonce = _seal_b64(envelope, "nonce", SEAL_NONCE_BYTES)
    ciphertext = _seal_b64(envelope, "ct")

    try:
        private = X25519PrivateKey.from_private_bytes(private_raw)
        shared = private.exchange(X25519PublicKey.from_public_bytes(epk_raw))
    except Exception as exc:  # noqa: BLE001
        raise SealError("X25519 key agreement failed") from exc

    recipient_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=SEAL_INFO).derive(epk_raw + recipient_raw + shared)
    aad = seal_aad(agent_id=agent_id, audience=audience,
                   epk=base64.b64encode(epk_raw).decode("ascii"),
                   job_id=job_id, ref=ref)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:  # noqa: BLE001
        raise SealError(
            "the sealed credential did not authenticate — it was sealed to a different "
            "key, or for a different agent, job or connection") from exc
    return _sealed_payload(plaintext)


def _open_sealed_pq(private_b64: str, envelope: dict, *, agent_id: str, audience: str,
                    job_id: str, ref: str) -> str:
    if envelope.get("v") != SEAL_VERSION_PQ or envelope.get("alg") != SEAL_ALG_PQ:
        raise SealError(
            f"the dashboard sealed this credential as version {envelope.get('v')!r} "
            f"({envelope.get('alg')!r}), but this agent asked for version {SEAL_VERSION_PQ}")
    raw = _seal_b64({"k": private_b64}, "k", _SEAL_PQ_PRIVATE_BYTES)
    ciphertext = _seal_b64(envelope, "ct")
    try:
        private = hpke.MLKEM768X25519PrivateKey(
            mlkem.MLKEM768PrivateKey.from_seed_bytes(raw[:_MLKEM_SEED_BYTES]),
            X25519PrivateKey.from_private_bytes(raw[_MLKEM_SEED_BYTES:]))
        plaintext = hpke.Suite(
            hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM).decrypt(
            ciphertext, private,
            seal_context(agent_id=agent_id, audience=audience, job_id=job_id, ref=ref))
    except Exception as exc:  # noqa: BLE001
        raise SealError(
            "the sealed credential did not authenticate — it was sealed to a different "
            "key, or for a different agent, job or connection") from exc
    return _sealed_payload(plaintext)


def _sealed_payload(plaintext: bytes) -> str:
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise SealError("the sealed payload is not valid JSON") from exc
    if not isinstance(payload, dict) or "secret" not in payload:
        raise SealError("the sealed payload carries no 'secret' field")
    return str(payload["secret"])


# ── Keys and SPIRE attestation ────────────────────────────────────────────────

# Must match agent_service.ATTEST_PROOF_CONTEXT on the dashboard: the attesting key signs
# this prefix + the SVID, which proves the presenter of the SVID holds the key it binds.
ATTEST_PROOF_CONTEXT = b"vm-dashboard/agent-attest/v1\n"
# How long one start keeps trying to attest (covering one or two sidecar rotations)
# before giving up and letting the container's restart policy take over.
_ATTEST_PATIENCE_S = 360
# After a failed exchange of post-quantum signing keys; and after a good one, so two
# dashboard workers that briefly disagree about the setting cannot make it go in circles.
_PQ_RETRY_S = 600
_PQ_SETTLE_S = 60


def _new_keypair() -> tuple:
    """(private_b64, public_b64) for a fresh Ed25519 key."""
    private = Ed25519PrivateKey.generate()
    private_b64 = base64.b64encode(private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())).decode("ascii")
    public_b64 = base64.b64encode(private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)).decode("ascii")
    return private_b64, public_b64


def _new_keypair_pq() -> tuple:
    """(seed_b64, public_b64) for a fresh ML-DSA-65 key."""
    seed_b64 = base64.b64encode(
        mldsa.MLDSA65PrivateKey.generate().private_bytes_raw()).decode("ascii")
    return seed_b64, _public_pq(seed_b64)


def _public_pq(seed_b64: str) -> str:
    private = mldsa.MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(seed_b64))
    return base64.b64encode(private.public_key().public_bytes_raw()).decode("ascii")


def _parse_jwt_file(raw: str) -> str:
    """The compact JWT in a token file, or "". Accepts the token itself, or the token
    base64-encoded (spiffe-helper's docs describe its file as a base64 string)."""
    text = (raw or "").strip()
    if text.count(".") == 2 and " " not in text:
        return text
    try:
        decoded = base64.b64decode(text + "=" * (-len(text) % 4), validate=False).decode("ascii").strip()
    except Exception:  # noqa: BLE001 — not base64 either: not a token
        return ""
    return decoded if decoded.count(".") == 2 and " " not in decoded else ""


# The SPIRE agent attests in seconds when it can, so a minute with no token is worth saying
# out loud: otherwise the log is silent until _ATTEST_PATIENCE_S runs out.
_SVID_WAIT_HINT_S = 60

# The one cause the dashboard cannot see (ACA hides the client IP, and a refused join token
# names no agent row) and the operator cannot guess from a bare "no token": a join-token
# agent whose node SVID expired while the host was off, so it presents its spent token.
SPIRE_LOCKOUT_HINT = (
    "If the SPIRE agent container's log says 'join token does not exist or has already "
    "been used', this host was offline longer than its SPIRE identity lives: press New "
    "SPIRE token on this agent's row on the dashboard's Agents page, put the new "
    "SPIRE_JOIN_TOKEN in .env and run docker compose ... up -d --force-recreate (never "
    "down -v).")


def read_jwt_svid(path: str, *, wait_s: float = 60.0) -> str:
    """The JWT-SVID in ``path``, waiting up to ``wait_s`` for the sidecar to write it —
    on a cold start the agent can come up before SPIRE has issued anything."""
    started = time.time()
    deadline = started + wait_s
    hinted = False
    while True:
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                token = _parse_jwt_file(fh.read())
            if token:
                return token
        except OSError:
            pass
        if time.time() >= deadline:
            raise _az.AgentFatal(
                f"no JWT-SVID in {path} after {wait_s:.0f}s. Is the SPIRE sidecar running, "
                f"and does this agent's registration entry exist? {SPIRE_LOCKOUT_HINT}")
        if not hinted and time.time() - started >= _SVID_WAIT_HINT_S:
            _az.log.warning("still no JWT-SVID in %s after %ds. %s",
                        path, _SVID_WAIT_HINT_S, SPIRE_LOCKOUT_HINT)
            hinted = True
        time.sleep(2)


def _wait_for_new_token(path: str, used: str, deadline: float) -> None:
    """Sleep until ``path`` holds a token other than ``used``, or the deadline."""
    while time.time() < deadline:
        time.sleep(5)
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                if _parse_jwt_file(fh.read()) not in ("", used):
                    return
        except OSError:
            pass


# ── Dashboard client ──────────────────────────────────────────────────────────

# Guards Dashboard._held across the job threads. Module-level, so the test doubles that bind
# the real hold_secret/redact/release_secrets onto a plain object get it too.
_HELD_LOCK = threading.Lock()
# Which job the current thread is running, so hold_secret files a credential under it
# without every call site having to pass the job id. Set by `execute`.
_JOB_CONTEXT = threading.local()

class Dashboard:
    def __init__(self, base_url: str):
        self.base = base_url
        self._host = urlparse(base_url).netloc
        self.session = requests.Session()
        # trust_env picks up HTTP(S)_PROXY, NO_PROXY and SSL_CERT_FILE, which is how
        # this works behind a corporate proxy without any bespoke configuration.
        self.session.trust_env = True
        if _az.CA_BUNDLE:
            self.session.verify = _az.CA_BUNDLE
        elif _az.INSECURE_TLS:
            self.session.verify = False
        self.identity: Optional[_az.Identity] = None
        # Credentials fetched for the jobs in flight, held only to scrub them out of
        # anything sent back. `_held` is the union every outbound line is scrubbed against;
        # `_held_by_job` records which job fetched what, so a job that ends releases ITS
        # credentials only — with several runs at once, clearing everything when the first
        # finished would leave the others' secrets unredacted for the rest of their run.
        self._held: set = set()
        self._held_by_job: dict = {}
        # Jobs whose signed envelope said the dashboard can seal v2 (post-quantum).
        self._pq_jobs: set = set()
        # Whether the dashboard wants post-quantum signatures, from its last lease answer.
        # None: it is too old to say.
        self._pq_offered: Optional[bool] = None
        # The id of the signing key it wants agents to trust, likewise.
        self._key_offered: Optional[str] = None
        # One requests.Session per worker thread: Session is not documented as thread-safe,
        # and concurrent runs each stream Live Output and heartbeats on their own thread.
        self._tls = threading.local()

    def _url(self, path: str) -> str:
        url = f"{self.base}{path}"
        # An SSRF-shaped bug elsewhere in this process must not be able to turn the
        # agent into an open proxy into the customer's network.
        if urlparse(url).netloc != self._host:
            raise _az.AgentFatal(f"refusing to call a host other than {self._host}")
        return url

    def hold_secret(self, value: str) -> None:
        """Remember a fetched credential so it can be scrubbed from anything outbound.

        Registered here rather than at each use site because this object owns the only
        two channels back to the dashboard — Live Output and the job's error string — and
        filtering at the exit is the only approach that actually holds. The alternative is
        auditing every library's exception text, which cannot be done: a URL with embedded
        credentials, an XML-RPC fault echoing the request it failed on, or a driver that
        helpfully prints its connection string all arrive as `str(exc)`, and `execute`
        ships that verbatim into the job row where it renders as the failure reason.
        """
        if value and len(str(value)) >= 4:
            with _HELD_LOCK:
                self._held.add(str(value))
                job_id = getattr(_JOB_CONTEXT, "job_id", "")
                by_job = getattr(self, "_held_by_job", None)
                if job_id and by_job is not None:
                    by_job.setdefault(job_id, set()).add(str(value))

    def release_secrets(self, job_id: str = "") -> None:
        """Forget the credentials ``job_id`` fetched, or every one when no job is named.

        A value another job still holds stays: two runs against hosts sharing a key must
        not unredact it for the one still running."""
        with _HELD_LOCK:
            by_job = getattr(self, "_held_by_job", None)
            if not job_id or by_job is None:
                self._held.clear()
                if by_job is not None:
                    by_job.clear()
                return
            mine = by_job.pop(job_id, set())
            still_held = set().union(*by_job.values()) if by_job else set()
            self._held -= (mine - still_held)

    def _http(self):
        """This thread's HTTP session: the shared one on the main thread, or when a test
        has replaced it, and otherwise a per-thread copy with the same proxy and TLS
        settings."""
        base = self.session
        tls = getattr(self, "_tls", None)
        if (tls is None or threading.current_thread() is threading.main_thread()
                or not isinstance(base, requests.Session)):
            return base
        own = getattr(tls, "session", None)
        if own is None:
            own = requests.Session()
            own.trust_env = base.trust_env
            own.verify = base.verify
            tls.session = own
        return own

    def redact(self, text: str) -> str:
        """``text`` with every credential this job fetched replaced.

        Not a defence against a hostile process — it shares memory with the credential
        either way. It is a defence against the ordinary accident of a secret riding out
        inside somebody else's error message.
        """
        out = str(text)
        with _HELD_LOCK:
            held = list(self._held)
        for secret in held:
            if secret in out:
                out = out.replace(secret, "***redacted***")
        return out

    def _scrub(self, payload):
        if not self._held:
            return payload
        if isinstance(payload, dict):
            return {k: self._scrub(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self._scrub(v) for v in payload]
        if isinstance(payload, str):
            return self.redact(payload)
        return payload

    def _request(self, method: str, path: str, payload: dict, *, signed: bool = True):
        # Scrubbed BEFORE serialisation, so the signature covers the bytes actually sent.
        body = serialize(self._scrub(payload))
        headers = {"Content-Type": "application/json"}
        if signed:
            if not self.identity:
                raise _az.AgentFatal("cannot sign a request before enrolment")
            ts = str(int(time.time()))
            nonce = os.urandom(16).hex()
            message = canonical_request(
                agent_id=self.identity.agent_id, timestamp=ts, nonce=nonce,
                audience=self.identity.audience, method=method, path=path, body=body)
            headers.update({
                HEADER_AGENT_ID: self.identity.agent_id,
                HEADER_TIMESTAMP: ts,
                HEADER_NONCE: nonce,
                HEADER_SIGNATURE: self.identity.sign(message),
            })
            if self.identity.private_pq:
                headers[HEADER_SIGNATURE_PQ] = self.identity.sign_pq(message)
        # content=body, never json=payload: the signature covers these exact bytes, and
        # letting requests re-serialise would produce a signature over something else.
        resp = self._http().request(
            method, self._url(path), data=body, headers=headers,
            timeout=_az._HTTP_TIMEOUT, allow_redirects=False)
        if len(resp.content) > _az._MAX_RESPONSE_BYTES:
            raise _az.AgentFatal("dashboard response exceeded the size cap")
        return resp

    # ── protocol ──

    def enroll(self, code: str) -> _az.Identity:
        private_b64, public_b64 = _new_keypair()

        resp = self._request("POST", "/api/agent/enroll", {
            "enrollment_code": code,
            "public_key": public_b64,
            "agent_version": _az.AGENT_VERSION,
            "policy_hash": _az.POLICY.digest,
        }, signed=False)
        if resp.status_code == 429:
            wait = _az._retry_after_seconds(resp, 30)
            raise _az.AgentFatal(
                f"the dashboard is throttling enrolment and asked for a retry in "
                f"{wait:.0f}s. Nothing is wrong with this agent — exiting so the "
                f"container's restart policy retries.")
        if resp.status_code != 200:
            raise _az.AgentFatal(f"enrolment refused ({resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        identity = _az.Identity(data["agent_id"], private_b64,
                            data["dashboard_public_key"], data["audience"])
        identity.save()
        _az.log.info("enrolled as %s (%s)", data.get("name"), data["agent_id"])
        return identity

    def attest(self, jwt_file: str) -> _az.Identity:
        """Prove this agent's identity with a JWT-SVID and bind a key held ONLY in memory.

        The SVID is single-use at the dashboard, so if the file still holds the token a
        previous start already presented (a quick restart), wait for the sidecar to
        rotate it rather than fail. spiffe-helper rewrites the file at half the token's
        lifetime — about every two and a half minutes for SPIRE's default five.
        """
        private_b64, public_b64 = _new_keypair()
        deadline = time.time() + _ATTEST_PATIENCE_S
        last_error = ""
        while True:
            svid = read_jwt_svid(jwt_file, wait_s=max(1.0, deadline - time.time()))
            proof = _az.Identity("", private_b64, "", "").sign(ATTEST_PROOF_CONTEXT + svid.encode())
            resp = self._request("POST", "/api/agent/attest", {
                "svid": svid, "public_key": public_b64, "proof": proof,
                "agent_version": _az.AGENT_VERSION, "policy_hash": _az.POLICY.digest,
            }, signed=False)
            if resp.status_code == 200:
                data = resp.json()
                _az.log.info("attested through SPIRE as %s (%s); signing key held in memory only",
                         data.get("name"), data["agent_id"])
                # Deliberately NOT saved: a restart attests again. That is the point.
                return _az.Identity(data["agent_id"], private_b64,
                                data["dashboard_public_key"], data["audience"])
            if resp.status_code == 404:
                raise _az.AgentFatal(
                    "the dashboard does not accept SPIRE attestation (Settings → Remote "
                    "agents → 'Let agents attest through SPIRE' is off). Turn it on, or "
                    "unset AGENT_SPIFFE_JWT_FILE to enrol with a code instead.")
            if resp.status_code == 409:
                raise _az.AgentFatal(f"attestation refused: {resp.text[:300]}")
            if resp.status_code == 429:
                wait = _az._retry_after_seconds(resp, 30)
                raise _az.AgentFatal(
                    f"the dashboard is throttling attestation and asked for a retry in "
                    f"{wait:.0f}s — exiting so the container's restart policy retries.")
            last_error = f"{resp.status_code}: {resp.text[:200]}"
            if time.time() >= deadline:
                raise _az.AgentFatal(
                    f"attestation refused ({last_error}). Check that this agent's row is "
                    f"bound to the SPIFFE ID the sidecar fetches, that the dashboard has "
                    f"the trust domain registered, and that the token's audience is "
                    f"{self.base}/api/agent/attest.")
            _az.log.warning("attestation refused (%s); waiting for a fresh SVID", last_error)
            _wait_for_new_token(jwt_file, svid, deadline)

    def lease(self, want_job_types=None) -> Optional[dict]:
        # The lease body carries what this agent CURRENTLY is, not what it was when it
        # enrolled. agent_version was written once at enrolment, so an operator who
        # pulled a new image and restarted the container kept the old value forever —
        # and every compatibility decision the dashboard makes reads it. job_types is
        # the honest half: HANDLERS says what this build can run, policy.job_types says
        # what the customer allows, and only the intersection actually runs. The
        # dashboard can then say "granted, but this agent's policy refuses it" instead
        # of pretending a grant it cannot enforce.
        #
        # Free on the wire: _request already signs over the serialized body.
        #
        # `want_job_types` is narrower: what this agent has a FREE slot for right now. With
        # every Config-Management slot busy it asks only for the serial types, and with the
        # serial slot busy only for `agent_ansible`, so the dashboard never hands it a job it
        # would have to sit on. None means "anything", which is the serial agent's answer.
        body = {"agent_version": _az.AGENT_VERSION,
                "job_types": sorted(set(_az.HANDLERS) & _az.POLICY.job_types),
                "ansible_slots": _az.POLICY.ansible_max_concurrent,
                # Whether this host can be upgraded or restarted from the dashboard:
                # the operator's opt-in and a live updater beside it.
                "control": {"upgrades_enabled": bool(getattr(_az.POLICY, "upgrades", None)),
                            "updater_present": _az.updater_present(),
                            # 2.13: the updater's check of k8s.image's signature.
                            "k8s_signature": _az.k8s_signature_state(_az.POLICY)},
                # 2.11: the policy hash on every lease, so a changed file shows without
                # waiting for the next attestation, and how often this agent re-attests.
                "policy_hash": _az.POLICY.digest,
                "reattest_hours": int(_az.REATTEST_HOURS) if _az.SPIFFE_JWT_FILE else 0,
                # 2.21: which dashboard key this agent trusts, so a dashboard replacing its
                # key signs with the one that will verify here.
                "dashboard_key": key_id(self.identity.dashboard_public)}
        if want_job_types is not None:
            body["want_job_types"] = sorted(want_job_types)
        resp = self._request("POST", "/api/agent/lease", body)
        if resp.status_code == 401:
            raise _az.AgentFatal(
                "the dashboard rejected this agent's signature — it was probably "
                "revoked or unbound. " + (
                    "Restart the container to attest again." if _az.SPIFFE_JWT_FILE
                    else "Re-enrol with a fresh code."))
        if resp.status_code == 429:
            # Never conflated with the 401 above: one means stop for good, the other
            # means come back later, and treating a load spike as a revocation would
            # take a whole fleet down permanently.
            raise _az.Throttled(_az._retry_after_seconds(resp, 30))
        if resp.status_code == 503:
            _az.log.info("dashboard is not ready yet; backing off")
            return None
        resp.raise_for_status()
        data = resp.json()
        self._pq_offered = data.get("pq_signatures")
        self._key_offered = data.get("signing_key_id")
        job = data.get("job")
        if not job:
            return None

        # Provenance, checked BEFORE the payload is looked at. Someone who can write a
        # job row into the dashboard's database still cannot make this agent act.
        if not self.identity.verify_dashboard(serialize(job), data.get("signature") or "",
                                              data.get("signature_pq") or ""):
            raise _az.PolicyRefusal(
                "job envelope signature did not verify — refusing to run it" + (
                    ". It has no post-quantum signature, and this agent requires one. If the "
                    "dashboard was moved back to an older release, " + (
                        "restart this container." if _az.SPIFFE_JWT_FILE else
                        "issue a new enrolment code for this agent.")
                    if self.identity.dashboard_public_pq and not data.get("signature_pq")
                    else ""))
        if job.get("agent_id") != self.identity.agent_id:
            raise _az.PolicyRefusal("job envelope is addressed to a different agent")
        if job.get("audience") != self.identity.audience:
            raise _az.PolicyRefusal("job envelope carries the wrong audience")
        # Read only now, from the verified envelope: anything between here and the dashboard
        # that could edit an unsigned hint could strip post-quantum sealing. Absent on an
        # older dashboard, which would refuse a v2 key.
        if SEAL_VERSION_PQ in (job.get("seal_versions") or []):
            self._pq_jobs.add(str(job.get("job_id")))
        return job

    def sync_signing_keys(self) -> None:
        """Take the signing keys the dashboard wants: ML-DSA-65 beside Ed25519 or not, and
        its own new key when it is being replaced.

        Call with no job running: once the dashboard has this agent's second key it refuses
        a request that carries one signature, and a job's last report could be such a one.

        ``_pq_offered`` and ``_key_offered`` came unsigned, so they only start the
        conversation. The answer must be signed by the keys this agent already trusts, over a
        value it just made up. Safe to repeat at any point: the new private key is saved
        before it is offered, this agent says which dashboard key it trusts on every lease,
        and it switches only once the new ones are on disk.
        """
        ident, want = self.identity, self._pq_offered
        if ident is None or time.time() < ident.pq_next_try:
            return
        holds = key_id(ident.dashboard_public)
        # Going off counts as done only when this side has nothing left either: a lost
        # answer can leave a key on file at the dashboard that is not in use here.
        pq_done = want is None or bool(ident.dashboard_public_pq if want
                                       else not ident.private_pq)
        if pq_done and (self._key_offered or holds) == holds:
            return
        ident.pq_next_try = time.time() + _PQ_RETRY_S
        try:
            if want and not ident.private_pq:
                ident.private_pq = _new_keypair_pq()[0]
                self._keep(ident)
            public_pq = _public_pq(ident.private_pq) if ident.private_pq else ""
            challenge = os.urandom(16).hex()
            resp = self._request("POST", "/api/agent/signing-keys",
                                 {"public_key_pq": public_pq, "challenge": challenge,
                                  "dashboard_key": holds})
            if resp.status_code != 200:
                _az.log.warning("signing key exchange refused (%s): %s",
                                resp.status_code, resp.text[:200])
                return
            data = resp.json()
            said = data.get("statement") or {}
            offered = str(said.get("dashboard_key") or "")
            expected = {"kind": KEYS_KIND, "agent_id": ident.agent_id,
                        "audience": ident.audience, "challenge": challenge,
                        "agent_key": public_pq if offered else "", "dashboard_key": offered}
            signing_key = ident.dashboard_public
            if "dashboard_signing_key" in said:         # a dashboard that can rotate its key
                signing_key = expected["dashboard_signing_key"] = str(
                    said["dashboard_signing_key"])
            if said != expected or not ident.verify_dashboard(
                    serialize(said), data.get("signature") or "",
                    data.get("signature_pq") or ""):
                _az.log.error("REFUSED the dashboard's answer about signing keys: it is not "
                              "signed by the keys this agent trusts, or not an answer to "
                              "this request. Nothing changed.")
                return
            new = _az.Identity(ident.agent_id, ident.private_b64, signing_key, ident.audience,
                               ident.private_pq if offered else "", offered)
            new.check_dashboard_keys()
            new.pq_next_try = time.time() + _PQ_SETTLE_S
            # On disk first. Once the old key is destroyed there is no way back to it, and a
            # restart must not find it there after the dashboard was told of the new one.
            self._keep(new)
            self.identity = new
            _az.log.info("job envelopes and requests are signed with %s; dashboard key %s",
                         "Ed25519 and ML-DSA-65" if offered else "Ed25519 only",
                         key_id(signing_key)[:12])
        except (requests.RequestException, OSError, ValueError, AttributeError) as exc:
            # Never in the way of the work: what it had before still holds.
            _az.log.warning("signing key exchange failed (%s); trying again in %d min",
                            exc, _PQ_RETRY_S // 60)

    @staticmethod
    def _keep(identity) -> None:
        """Save, unless this identity is a SPIRE one, which never touches the disk."""
        if not _az.SPIFFE_JWT_FILE:
            identity.save()

    def _reply_keypair(self, job_id: str) -> tuple:
        """A fresh keypair of the strongest kind this job's dashboard can seal to."""
        if str(job_id) in self._pq_jobs:
            return generate_reply_keypair_pq()
        return generate_reply_keypair()

    def heartbeat(self, job_id: str, pct: int, message: str) -> bool:
        """Returns True when the operator has asked for this job to stop."""
        resp = self._request("POST", f"/api/agent/jobs/{job_id}/heartbeat",
                             {"progress_pct": pct, "message": message})
        if resp.status_code != 200:
            return False
        return bool(resp.json().get("cancel_requested"))

    def logs(self, job_id: str, lines: list) -> None:
        if lines:
            self._request("POST", f"/api/agent/jobs/{job_id}/logs", {"lines": lines})

    def complete(self, job_id: str, *, status: str, result: Optional[dict] = None,
                 error: str = "") -> None:
        self._pq_jobs.discard(str(job_id))
        self._request("POST", f"/api/agent/jobs/{job_id}/complete",
                      {"status": status, "result": result or {}, "error": error})

    def job_secret(self, job_id: str, ref: str) -> str:
        """Fetch this job's hypervisor credential from the dashboard, sealed.

        A fresh keypair per call (ML-KEM-768 + X25519, or X25519 for an older dashboard). The public half rides in the request body, which
        ``canonical_request`` already covers, so it is authenticated by this agent's
        Ed25519 identity with nothing new on the wire — and the private half exists only
        as a local for the length of this method, so there is no decryption key on this
        host for anyone to steal and use on captured traffic.

        The AAD is rebuilt from what this agent already knows — its own identity, and the
        job envelope it verified before running anything — never from the response. Reading
        any of it back out of the same reply that carried the ciphertext would make the
        binding meaningless.
        """
        private_b64, public_b64 = self._reply_keypair(job_id)
        resp = self._request("POST", f"/api/agent/jobs/{job_id}/secret",
                             {"connection_ref": ref, "reply_key": public_b64})
        if resp.status_code != 200:
            detail = ""
            try:
                detail = str((resp.json() or {}).get("detail") or "")
            except Exception:  # noqa: BLE001
                detail = (resp.text or "")[:400]
            # Says which of the three files is NOT the problem. Every other refusal this
            # agent produces points at policy.yaml or connections.yaml, so without this the
            # operator goes and re-reads their own configuration first.
            raise _az.PolicyRefusal(
                f"the dashboard refused to release the credential for {ref!r} "
                f"({resp.status_code}): {detail} — this is a dashboard-side authorization "
                f"or configuration refusal, not a policy.yaml or connections.yaml problem.")
        try:
            envelope = (resp.json() or {}).get("sealed") or {}
        except Exception as exc:  # noqa: BLE001
            raise _az.PolicyRefusal(
                f"the dashboard's credential response for {ref!r} was not JSON") from exc
        try:
            secret = open_sealed(
                private_b64, envelope, agent_id=self.identity.agent_id,
                audience=self.identity.audience, job_id=job_id, ref=ref)
        except SealError as exc:
            raise _az.PolicyRefusal(f"connection {ref!r}: {exc}") from exc
        self.hold_secret(secret)
        return secret

    def gateway_deploy_key(self, job_id: str) -> str:
        """Fetch this job's BeyondTrust Gateway deploy key from the dashboard, sealed.

        The same shape as :meth:`job_secret` — read that one first. The body carries only
        the ephemeral public key, because there is nothing here to select with: the
        dashboard derives the key from the job row, so a stolen agent identity cannot ask
        for another POV's Gateway.
        """
        private_b64, public_b64 = self._reply_keypair(job_id)
        resp = self._request("POST", f"/api/agent/jobs/{job_id}/gateway-key",
                             {"reply_key": public_b64})
        if resp.status_code != 200:
            detail = ""
            try:
                detail = str((resp.json() or {}).get("detail") or "")
            except Exception:  # noqa: BLE001
                detail = (resp.text or "")[:400]
            raise _az.PolicyRefusal(
                f"the dashboard refused to release this POV's Gateway deploy key "
                f"({resp.status_code}): {detail} — this is a dashboard-side refusal, not "
                f"a policy.yaml problem on this host.")
        try:
            envelope = (resp.json() or {}).get("sealed") or {}
        except Exception as exc:  # noqa: BLE001
            raise _az.PolicyRefusal(
                "the dashboard's Gateway deploy key response was not JSON") from exc
        try:
            secret = open_sealed(
                private_b64, envelope, agent_id=self.identity.agent_id,
                audience=self.identity.audience, job_id=job_id,
                ref=_az.GATEWAY_SEAL_REF)
        except SealError as exc:
            raise _az.PolicyRefusal(f"the Gateway deploy key: {exc}") from exc
        self.hold_secret(secret)
        return secret

    def k8s_bundle(self, job_id: str, *, host: str, port) -> dict:
        """Fetch an ``agent_k8s`` job's kubeconfig and steps, sealed to this agent, this job
        and the cluster endpoint the verified envelope named (:func:`k8s_ref`). The
        kubeconfig's credentials are held for redaction before anything can emit."""
        bundle, _scrub = self._sealed_bundle(
            f"/api/agent/jobs/{job_id}/k8s-bundle", job_id, _az.k8s_ref(host=host, port=port))
        return bundle

    def ui_robot_bundle(self, job_id: str) -> dict:
        """Fetch an ``agent_ui_robot`` job's logins and endpoints, sealed to this agent and
        this job. Every secret in it is held for redaction before anything can emit."""
        bundle, _scrub = self._sealed_bundle(
            f"/api/agent/jobs/{job_id}/ui-robot-bundle", job_id, _az.UI_ROBOT_SEAL_REF)
        for key, value in bundle.items():
            if ("PASSWORD" in key or "TOTP" in key) and value:
                self.hold_secret(str(value))
        return bundle

    def _sealed_bundle(self, path: str, job_id: str, ref: str) -> tuple:
        private_b64, public_b64 = self._reply_keypair(job_id)
        resp = self._request("POST", path, {"reply_key": public_b64})
        if resp.status_code != 200:
            detail = ""
            try:
                detail = str((resp.json() or {}).get("detail") or "")
            except Exception:  # noqa: BLE001
                detail = (resp.text or "")[:400]
            raise _az.PolicyRefusal(
                f"the dashboard refused to release this job's bundle ({resp.status_code}): "
                f"{detail} — this is a dashboard-side authorization or configuration "
                f"refusal, not a policy.yaml problem.")
        try:
            envelope = (resp.json() or {}).get("sealed") or {}
            plain = open_sealed(
                private_b64, envelope, agent_id=self.identity.agent_id,
                audience=self.identity.audience, job_id=job_id, ref=ref)
            payload = json.loads(plain)
            bundle, scrub = payload["bundle"], payload.get("scrub") or []
        except SealError as exc:
            raise _az.PolicyRefusal(f"bundle: {exc}") from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise _az.PolicyRefusal("the dashboard's bundle did not decode to the expected "
                                "shape") from exc
        for value in scrub:
            self.hold_secret(str(value))
        for value in _az.kubeconfig_secrets(bundle.get("kubeconfig") or ""):
            self.hold_secret(value)
        return bundle, scrub

    def ansible_bundle(self, job_id: str, *, run_kind: str, transport: str,
                       host: str, port) -> tuple:
        """Fetch this job's Config-Management run bundle, sealed. Returns ``(bundle, scrub)``.

        The same shape as :meth:`job_secret` — a fresh X25519 keypair per fetch, the public
        half riding a body the Ed25519 signature already covers, the private half living only
        as a local so there is no decryption key on this host for captured traffic.

        The difference is what the AAD binds. :func:`bundle_ref` names the *endpoint*, and it
        is rebuilt from the job envelope this agent already verified — so the dashboard cannot
        hand back a bundle sealed for a different target, which for a payload carrying an SSH
        private key is the attack worth closing.

        Every credential in the bundle is registered for redaction here, before the caller has
        a chance to emit anything. The dashboard also sends a ``scrub`` list, but it is treated
        as an addition rather than the source of truth: a list is exactly the thing that goes
        stale when a field is added, and the agent knows which of its own fields are secret.
        """
        ref = _az.bundle_ref(run_kind=run_kind, transport=transport, host=host, port=port)
        private_b64, public_b64 = self._reply_keypair(job_id)
        resp = self._request("POST", f"/api/agent/jobs/{job_id}/ansible-bundle",
                             {"reply_key": public_b64})
        if resp.status_code != 200:
            detail = ""
            try:
                detail = str((resp.json() or {}).get("detail") or "")
            except Exception:  # noqa: BLE001
                detail = (resp.text or "")[:400]
            # Says which files are NOT the problem, for the same reason job_secret does:
            # every other refusal this agent produces points at policy.yaml, so without this
            # the operator re-reads their own configuration first.
            raise _az.PolicyRefusal(
                f"the dashboard refused to release this run's playbook and credentials "
                f"({resp.status_code}): {detail} — this is a dashboard-side authorization or "
                f"configuration refusal, not a policy.yaml problem.")
        try:
            envelope = (resp.json() or {}).get("sealed") or {}
        except Exception as exc:  # noqa: BLE001
            raise _az.PolicyRefusal("the dashboard's run-bundle response was not JSON") from exc
        try:
            plain = open_sealed(
                private_b64, envelope, agent_id=self.identity.agent_id,
                audience=self.identity.audience, job_id=job_id, ref=ref)
        except SealError as exc:
            raise _az.PolicyRefusal(f"run bundle: {exc}") from exc
        try:
            payload = json.loads(plain)
            bundle = payload["bundle"]
            scrub = payload.get("scrub") or []
        except (ValueError, KeyError, TypeError) as exc:
            raise _az.PolicyRefusal(
                "the dashboard's run bundle did not decode to the expected shape") from exc

        for value in scrub:
            self.hold_secret(str(value))
        for key in ("login_password", "become_password", "ssh_private_key"):
            if bundle.get(key):
                self.hold_secret(str(bundle[key]))
        # A PEM is multi-line and `redact` replaces within ONE line, so a whole-key hold
        # never matches anything in the log. Hold each interior line as well, above the
        # 4-char floor, or the key's body would pass through unredacted if a play echoed it.
        for line in str(bundle.get("ssh_private_key") or "").splitlines():
            if len(line.strip()) >= 8:
                self.hold_secret(line.strip())
        for value in (bundle.get("db") or {}).values():
            if isinstance(value, str) and len(value) >= 4:
                self.hold_secret(value)
        for value in (bundle.get("env") or {}).values():
            if isinstance(value, str) and len(value) >= 4:
                self.hold_secret(value)
        # Only the password: holding the whole dict as the db loop does would redact the
        # domain and base DN out of every line an LDAP play prints, which is the output.
        if (bundle.get("directory") or {}).get("dir_bind_password"):
            self.hold_secret(str(bundle["directory"]["dir_bind_password"]))
        for value in _az.kubeconfig_secrets(bundle.get("kubeconfig") or ""):
            self.hold_secret(value)
        return bundle, scrub


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
