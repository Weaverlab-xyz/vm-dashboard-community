"""Request/envelope signing for the remote on-prem agent: Ed25519, and ML-DSA-65 with it.

Why signatures and not a bearer token
-------------------------------------
A remote agent polls this dashboard in a loop from inside a customer network, and in
the environments this feature exists for that traffic crosses a TLS-inspecting
corporate proxy. A bearer token in an ``Authorization`` header is replayable and lands
in that proxy's log in the clear on every single poll — the proxy becomes a credential
store. With a signature there is no replayable secret in the request at all: the proxy
sees a value that is valid for one method, one path, one body, and sixty seconds.

That property is also why mTLS is *not* the answer here. An inspecting proxy terminates
TLS and cannot forward a client certificate, so mandatory mTLS would break the agent at
exactly the enterprises it is aimed at. Application-layer signing is the substitute that
survives inspection.

Both directions are signed, with different keys and for different reasons:

* **agent -> dashboard** authenticates the caller.
* **dashboard -> agent** proves *provenance* of a job envelope. This is what makes a
  database-write-only compromise insufficient: an attacker who can ``INSERT`` a job row
  still cannot produce a signature the agent will accept, so the work is never run.
  Signing keys are asymmetric rather than a shared HMAC secret precisely so a leaked
  agent-side key cannot be used to forge work *for* that agent.

The second signature
--------------------
A quantum computer could compute an Ed25519 private key from its public half. Once an agent
has bound an ML-DSA-65 key (``POST /api/agent/signing-keys``), every request and every
envelope carries two signatures over the same bytes, and both must verify: forging one takes
breaking both. The Ed25519 half is unchanged, so an older agent or dashboard still reads it.

Pure and stdlib-only apart from ``cryptography`` (already a dependency —
``config_service`` imports Fernet from it), so the whole module is testable without
FastAPI, a database, or a network.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

# ── Wire constants ────────────────────────────────────────────────────────────

HEADER_AGENT_ID = "X-Agent-Id"
HEADER_TIMESTAMP = "X-Agent-Timestamp"
HEADER_NONCE = "X-Agent-Nonce"
HEADER_SIGNATURE = "X-Agent-Signature"
HEADER_SIGNATURE_PQ = "X-Agent-Signature-PQ"

# How far a request's timestamp may be from ours. Wide enough to absorb ordinary clock
# skew and a slow proxy hop, narrow enough that the nonce table stays small — the
# sweeper only has to retain nonces for this long.
SIGNATURE_WINDOW_SECONDS = 60

# Ed25519 raw keys are always 32 bytes; the signature is always 64.
_PUBLIC_KEY_BYTES = 32
_SIGNATURE_BYTES = 64
# ML-DSA-65 (FIPS 204). The private half is stored as its 32-byte seed.
_PQ_PUBLIC_KEY_BYTES = 1952
# FIPS 204's own domain separation, so this signature means nothing in another protocol.
PQ_CONTEXT = b"vm-dashboard/agent-signing/v1"

# Marks the signed answer of /api/agent/signing-keys. A job envelope never carries it.
KEYS_KIND = "agent-signing-keys"


class SignatureError(Exception):
    """Raised by :func:`verify_request` helpers that must explain *why* they refused."""


# ── Canonicalization ──────────────────────────────────────────────────────────

def serialize(payload: dict) -> bytes:
    """The exact bytes to sign, and the exact bytes to send.

    Byte-identical to ``notify_transports.serialize`` — deliberately re-stated here
    rather than imported, because that module pulls in ``httpx`` and this one must stay
    importable with nothing but the standard library plus ``cryptography``. A test pins
    the two against each other so they cannot drift.

    Signing a separately-serialised body and then posting with ``json=`` is the classic
    signing bug: the receiver verifies bytes that were never sent. Callers sign *this*
    and post it with ``content=``.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_request(*, agent_id: str, timestamp: str, nonce: str, audience: str,
                      method: str, path: str, body: bytes) -> bytes:
    """The canonical byte string covered by a request signature.

    Every field that decides what the request *does* is inside the signature:

    * ``method`` + ``path`` so a captured signature cannot be replayed against a
      different endpoint (a lease poll re-aimed at ``/complete``, say);
    * ``sha256(body)`` rather than the body itself, so the canonical form stays a fixed
      small size no matter how large the payload;
    * ``audience`` so a signature captured by one dashboard cannot be replayed against
      another — the classic confused-deputy move when an agent is pointed at a staging
      host that an attacker controls;
    * ``timestamp`` + ``nonce`` for freshness and single-use.

    Built as canonical JSON rather than a delimiter-joined string on purpose: JSON
    escapes the field values, so no value can inject the delimiter and shift the
    meaning of a neighbouring field.
    """
    return serialize({
        "aud": audience,
        "id": agent_id,
        "method": method.upper(),
        "nonce": nonce,
        "path": path,
        "sha256": hashlib.sha256(body or b"").hexdigest(),
        "ts": str(timestamp),
    })


# ── Keys ──────────────────────────────────────────────────────────────────────

def generate_keypair() -> tuple[str, str]:
    """A fresh Ed25519 keypair as ``(private_b64, public_b64)`` of the raw 32-byte
    halves. Raw rather than PEM because both halves are written to a file or a database
    column, and 44 characters beats a multi-line block for both."""
    private = Ed25519PrivateKey.generate()
    return private_key_b64(private), public_key_b64(private)


def private_key_b64(private: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return base64.b64encode(raw).decode("ascii")


def public_key_b64(private: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def load_private_key(private_b64: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_b64))


def load_public_key(public_b64: str) -> Ed25519PublicKey:
    """Parse a base64 raw public key, raising :class:`SignatureError` on anything that
    is not one. Callers store this value in a database column, so 'malformed' has to be
    a handled outcome rather than a 500."""
    try:
        raw = base64.b64decode(public_b64, validate=True)
    except Exception as exc:  # noqa: BLE001 — any decode failure is the same refusal
        raise SignatureError("public key is not valid base64") from exc
    if len(raw) != _PUBLIC_KEY_BYTES:
        raise SignatureError(
            f"public key must be {_PUBLIC_KEY_BYTES} raw bytes, got {len(raw)}")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:  # noqa: BLE001
        raise SignatureError("public key is not a valid Ed25519 key") from exc


# ── Signing / verification ────────────────────────────────────────────────────

def sign_bytes(private_b64: str, message: bytes) -> str:
    """Base64 Ed25519 signature over ``message``."""
    return base64.b64encode(load_private_key(private_b64).sign(message)).decode("ascii")


def verify_bytes(public_b64: str, signature_b64: str, message: bytes) -> bool:
    """``True`` iff the signature is valid. Never raises — a malformed key, a malformed
    signature and a wrong signature are all one answer, ``False``, because the caller's
    response to each is identical and distinguishing them in an error message would tell
    an attacker which part they got right."""
    try:
        public = load_public_key(public_b64)
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception:  # noqa: BLE001
        return False
    if len(signature) != _SIGNATURE_BYTES:
        return False
    try:
        public.verify(signature, message)
        return True
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 — defensive; verify() should only raise the above
        return False


# ── The post-quantum half ─────────────────────────────────────────────────────

def generate_keypair_pq() -> tuple[str, str]:
    """A fresh ML-DSA-65 keypair as ``(seed_b64, public_b64)``."""
    private = mldsa.MLDSA65PrivateKey.generate()
    seed_b64 = base64.b64encode(private.private_bytes_raw()).decode("ascii")
    return seed_b64, public_key_pq_b64(seed_b64)


def _load_private_pq(seed_b64: str) -> mldsa.MLDSA65PrivateKey:
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(seed_b64))


def public_key_pq_b64(seed_b64: str) -> str:
    return base64.b64encode(
        _load_private_pq(seed_b64).public_key().public_bytes_raw()).decode("ascii")


def load_public_key_pq(public_b64: str) -> mldsa.MLDSA65PublicKey:
    """:func:`load_public_key` for ML-DSA-65, with the same single failure type."""
    try:
        raw = base64.b64decode(public_b64, validate=True)
    except Exception as exc:  # noqa: BLE001 — any decode failure is the same refusal
        raise SignatureError("post-quantum public key is not valid base64") from exc
    if len(raw) != _PQ_PUBLIC_KEY_BYTES:
        raise SignatureError(f"post-quantum public key must be {_PQ_PUBLIC_KEY_BYTES} raw "
                             f"bytes, got {len(raw)}")
    return mldsa.MLDSA65PublicKey.from_public_bytes(raw)


def sign_bytes_pq(seed_b64: str, message: bytes) -> str:
    return base64.b64encode(
        _load_private_pq(seed_b64).sign(message, PQ_CONTEXT)).decode("ascii")


def verify_bytes_pq(public_b64: str, signature_b64: str, message: bytes) -> bool:
    """:func:`verify_bytes` for ML-DSA-65: ``False`` for every failure."""
    try:
        load_public_key_pq(public_b64).verify(
            base64.b64decode(signature_b64, validate=True), message, PQ_CONTEXT)
        return True
    except (InvalidSignature, SignatureError, TypeError, ValueError):
        return False


def key_id(public_b64: str) -> str:
    """Names one of the dashboard's Ed25519 public keys: how an agent says which it trusts."""
    return hashlib.sha256(public_b64.encode("ascii")).hexdigest()


def key_statement(*, agent_id: str, audience: str, challenge: str, agent_key: str,
                  dashboard_key: str) -> dict:
    """What the dashboard signs to give an agent its post-quantum key, or to end their use.

    ``challenge`` is the agent's own random value, so an old answer (the one that ended
    their use, above all) cannot be replayed to it. An empty ``dashboard_key`` ends it."""
    return {"kind": KEYS_KIND, "agent_id": agent_id, "audience": audience,
            "challenge": challenge, "agent_key": agent_key, "dashboard_key": dashboard_key}


def sign_request(private_b64: str, *, agent_id: str, audience: str, method: str,
                 path: str, body: bytes, timestamp: Optional[str] = None,
                 nonce: Optional[str] = None, private_pq_b64: str = "") -> dict:
    """Sign one request and return the headers to send with it.

    Returns the timestamp and nonce it used, so the caller sends exactly what was
    signed rather than regenerating them (a regenerated timestamp is a signature that
    can never verify, and it is a genuinely annoying bug to find).
    """
    ts = timestamp or str(int(time.time()))
    nonce = nonce or new_nonce()
    message = canonical_request(agent_id=agent_id, timestamp=ts, nonce=nonce,
                                audience=audience, method=method, path=path, body=body)
    headers = {
        HEADER_AGENT_ID: agent_id,
        HEADER_TIMESTAMP: ts,
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: sign_bytes(private_b64, message),
    }
    if private_pq_b64:
        headers[HEADER_SIGNATURE_PQ] = sign_bytes_pq(private_pq_b64, message)
    return headers


def verify_request(public_b64: str, *, agent_id: str, timestamp: str, nonce: str,
                   signature: str, audience: str, method: str, path: str,
                   body: bytes, now: Optional[float] = None,
                   window: int = SIGNATURE_WINDOW_SECONDS,
                   public_pq_b64: str = "", signature_pq: str = "") -> bool:
    """Verify a signed request, including its freshness window.

    With ``public_pq_b64`` BOTH signatures must verify; a missing second one is a refusal,
    or whoever forged the first would simply leave it out.

    Does **not** check nonce reuse — that needs storage, so it lives in
    ``agent_service`` next to the database. This function is the pure half.
    """
    if not timestamp_fresh(timestamp, now=now, window=window):
        return False
    message = canonical_request(agent_id=agent_id, timestamp=timestamp, nonce=nonce,
                                audience=audience, method=method, path=path, body=body)
    if not verify_bytes(public_b64, signature, message):
        return False
    return not public_pq_b64 or verify_bytes_pq(public_pq_b64, signature_pq, message)


def timestamp_fresh(timestamp: str, *, now: Optional[float] = None,
                    window: int = SIGNATURE_WINDOW_SECONDS) -> bool:
    """Freshness check, tolerant in both directions.

    A request from the *future* is rejected as firmly as a stale one: an agent whose
    clock runs fast would otherwise mint signatures that stay valid long after the
    window should have closed.
    """
    try:
        ts = int(str(timestamp).strip())
    except (TypeError, ValueError):
        return False
    return abs((time.time() if now is None else now) - ts) <= window


def new_nonce() -> str:
    """128 bits. Collision probability across the retention window is not a real risk;
    the length is chosen so the nonce is also unguessable, which matters because a
    predictable nonce would let an attacker pre-poison the replay table and deny an
    agent its own next request."""
    return secrets.token_hex(16)


# ── Job envelopes (dashboard -> agent) ────────────────────────────────────────

def sign_envelope(private_b64: str, envelope: dict) -> str:
    """Sign a job envelope. The signature covers the canonical serialization of the
    envelope itself, so the agent verifies the same structure it is about to act on."""
    return sign_bytes(private_b64, serialize(envelope))


def verify_envelope(public_b64: str, envelope: dict, signature: str) -> bool:
    return verify_bytes(public_b64, signature, serialize(envelope))
