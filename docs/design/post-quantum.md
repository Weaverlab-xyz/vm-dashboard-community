# Post-quantum readiness

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are changing how a secret is sealed, signed or encrypted, or someone asks whether the dashboard is ready for quantum computers.

A plan in four phases. **Status: phase 1 is built; phases 2 to 4 are not.** Phase 1
has not run against a live agent, cloud runner or VyOS router yet.

## The threat, and what it orders

Two different things break when a large quantum computer exists, at different times:

* **Key agreement breaks retroactively.** Traffic recorded today is decrypted later. The
  exposure starts now, for any secret that still matters then.
* **Signatures break only from that day on.** A signature checked today cannot be forged
  in the past, so signatures can wait for the ecosystem.

Symmetric cryptography survives. AES-128, AES-256, SHA-256, HMAC and bcrypt need no
urgent change.

So the order is: secrets in transit, then the connections that carry them, then stored
secrets, then signatures. CNSA 2.0 (US national security systems) is **not** a
requirement; ML-KEM-768 and ML-DSA-65 are the chosen sizes. Meeting it would mean
ML-KEM-1024, ML-DSA-87 and AES-256 throughout.

## Where the cryptography is

| Area | Today | Phase |
|---|---|---|
| Sealed agent and runner secrets (`agent_sealing.py` and its two copies) | was X25519 only | 1 |
| WireGuard site link (`vyos_link_service.py`) | was X25519, no preshared key | 1 |
| HTTPS, SPIRE and SSH connections | probably hybrid already on current versions; nothing checks | 2 |
| VyOS IPsec example (`vyos-ad-site-vpn.yml`) | DH group 20 | 2 |
| Function database drivers (`FN_VENDOR_DIR` in the `Dockerfile`) | `cryptography` 43.0.1, no ML-KEM | 2 |
| Stored secrets (`config_service.py`) | Fernet: AES-128-CBC with HMAC-SHA256 | 3 |
| Agent signatures, certificates, SSO tokens | Ed25519, RSA, ECDSA | 4 |
| Login tokens, audit chain, passwords | HS256, SHA-256, bcrypt | none |

## Phase 1: secrets in transit (built)

1. **Seal v2.** RFC 9180 HPKE from `cryptography`, with the hybrid KEM ML-KEM-768 +
   X25519: an attacker must break both. HPKE there takes no `aad`, so the agent, audience,
   job and ref that v1 authenticates as AAD are bound through `info` instead. The reply
   key's length says which version to seal with, and the agent's signature covers it.
2. **Negotiation.** The dashboard lists the versions it can seal in the **signed** job
   envelope (`seal_versions`), so a proxy cannot strip v2. An agent that sees no list is
   talking to an older dashboard and uses v1; an older agent sends a v1 key and gets v1.
   A private key opens only its own version.
3. **`dashboard_secrets_require_pq`** refuses v1 keys. Off by default for one release, so
   existing agents keep working; making it the default for new installs is a later decision.
4. **The cloud runner's reply key is bound into its identity proof.** The proof used to
   cover only the token, so a proxy that inspects TLS could swap in its own key and read
   the credential. This was a flaw regardless of quantum computers.
5. **`cryptography>=48`** for the dashboard and the agent. Version 47 has the HPKE API, but
   its published wheels refuse ML-KEM when called, so the runner tests for it by use.
6. **A WireGuard preshared key** on new site links. WireGuard mixes it into the handshake,
   which protects recorded traffic. It is a secret the operator must paste on their router,
   so it has its own audited reveal, and the on-prem commands carry only a placeholder.

## Phase 2: verify and enforce the connections

1. A CI check that the shipped gateway negotiates `X25519MLKEM768`. Caddy offers it by
   default from 2.10; pin the floating `caddy:2-alpine` in `docker-compose.agent.yml`.
2. SPIRE's `experimental.require_pq_kem` as an opt-in. It exists in the pinned 1.16.0.
3. ML-KEM in the IPsec example. VyOS added it in mid-2026; older releases have post-quantum
   preshared keys (PPK).
4. Newer function drivers, tested against each database engine.
5. Each agent's seal version on the Agents or Health page.
6. A preshared key for site links built before phase 1, without a rebuild.

## Phase 3: stored secrets

AES-256-GCM with a versioned prefix. `reencrypt_stored_secrets` already moves rows at
startup; `_looks_encrypted` and `scripts/config_migrate` must learn the new form. The README
and several pages say AES-256 today, while Fernet uses AES-128: correct them if this phase
is delayed.

## Phase 4: signatures

* Agent traffic signed with Ed25519 **and** ML-DSA-65, both required to verify. An ML-DSA
  public key is 2,604 base64 characters and `RemoteAgent.public_key` holds 64, so this needs
  a schema change, and enrolled agents need a way to pin the new dashboard key.
* ML-DSA as an option in `terraform/cert_ca/aws_pca`, once the provider is confirmed to
  accept it.

## Waiting on others

SPIRE 1.16 CA keys (RSA and EC only), PyJWT 2.15.1 (no ML-DSA), identity providers, and the
Password Safe plugins' RSA wrapping. Track these; do not work around them.
