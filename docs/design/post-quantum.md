# Post-quantum readiness

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are changing how a secret is sealed, signed or encrypted, or someone asks whether the dashboard is ready for quantum computers.

A plan in four phases. **Status: phases 1 to 3 are built, and so is
the agent half of phase 4; the rest of it waits on others.** None of them
has run against a live agent, cloud runner or VyOS router yet.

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
| HTTPS, SPIRE and SSH connections | hybrid by default; the gateways are now checked in CI | 2 |
| VyOS IPsec example (`vyos-ad-site-vpn.yml`) | DH group 20; ML-KEM optional on VyOS rolling | 2 |
| Function database drivers (`FN_VENDOR_DIR` in the `Dockerfile`) | updated; the database servers still choose classical groups | 2 |
| Stored secrets (`config_service.py`) | AES-256-GCM on new installs; older ones Fernet (AES-128) until switched | 3 |
| Agent signatures (`agent_signing.py` and its copy) | Ed25519, with ML-DSA-65 once switched on | 4 |
| Certificates, SPIRE identities, SSO tokens | RSA, ECDSA | 4, waiting |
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

## Phase 2: verify and enforce the connections (built)

1. **A CI gate on the gateways.** `scripts/ci/pq_tls_check.sh` starts every Caddy image the
   repository pins and fails unless the dashboard image's own OpenSSL negotiates
   `X25519MLKEM768` with it at default settings. `docker-compose.agent.yml` now pins Caddy
   by digest like the others. The gate cannot see a cloud load balancer or tunnel that
   terminates TLS in front of the dashboard: test that with `openssl s_client`.
2. **`SPIRE_REQUIRE_PQ_KEM=true`** makes the SPIRE server refuse a client with no
   post-quantum key exchange. Off by default. A SPIRE 1.16 agent on its default
   configuration still attests with it on.
3. **The IPsec example** documents `vpn_dh_group: "34"` (ML-KEM-768). Only VyOS **rolling**
   has it; 1.4 and 1.5 have neither ML-KEM nor post-quantum preshared keys (PPK). It
   replaces the elliptic-curve exchange, and the cloud's VPN must offer it too.
4. **Newer function drivers**, checked against MySQL 8.4 and SQL Server 2022 from a built
   package. They replace releases two years old, but **do not make those connections
   post-quantum**: MySQL chose P-256, and SQL Server TLS 1.2 with X25519. That waits on the
   database servers, so keep functions on a private network path.
5. **Which agents seal post-quantum** shows on the Agents page and as a Health check. It is
   read from the version the agent reports. Health turns amber only while
   `dashboard_secrets_require_pq` is on, because that agent's requests are then refused.
6. **Add preshared key** gives an older site link one without a rebuild. The tunnel is down
   until the on-prem router has the same key. The link never reads as up on the strength of
   that job, because WireGuard keeps an existing session for up to three minutes.

SSH needs nothing here: OpenSSH has preferred a hybrid key exchange since 9.0.

## Phase 3: stored secrets (built)

AES-128 is not broken by a quantum computer, so this is margin and policy, not urgency.

1. **AES-256-GCM tokens (v2)** in `config_service.py`, with keys from the same two secrets
   through HKDF-SHA256. Both formats always read; one setting decides which is written.
2. **A v2 token is shaped like a Fernet token.** A release that knows only Fernet hands back
   a string it does not recognise as the secret itself, so a plain `v2:` prefix would have
   made it use ciphertext as a password. This shape makes it read as empty instead.
3. **Existing installs are not switched automatically.** Empty is still harmful to an older
   process sharing the database: it reopens setup, and mints a new agent envelope key over
   the one agents have pinned. A new install starts on v2. An existing one is switched on
   the Secrets page once every container is updated, and can be switched back before a
   rollback. Switching existing installs at boot can follow in a later release, once nobody
   is expected to roll back past this one.
4. **The move replaces a value only if it is still the one it read**, so a password saved
   while it runs is kept. It also now covers the EPM install key, which a new
   `CONFIG_ENCRYPTION_KEY` used to leave behind.

Not bound to the row: a token copied from one row to another still decrypts, as with Fernet.

## Phase 4: signatures

**Agent traffic (built).** With `agent_pq_signatures_enabled` on, requests and job envelopes
carry an Ed25519 **and** an ML-DSA-65 signature over the same bytes, and both must verify.

1. **The second key is bound after enrolment**, on `POST /api/agent/signing-keys`, not in it.
   One path then serves new agents, enrolled ones and SPIRE ones, and nobody re-enrols. The
   Ed25519 keys the two already hold vouch for the new ones, so it has to happen before
   those can be broken.
2. **A lease says whether the dashboard wants it** (`pq_signatures`). That is unsigned and
   only a prompt: the answer that adds or drops a key is signed by every key the agent holds,
   over a value the agent chose. An agent's row, once bound, refuses a single signature.
3. **It is a setting, off for an existing install**, because an agent that requires the second
   signature refuses jobs from an older dashboard, which cannot make one. Turning it off is
   the way back: agents drop the key at their next idle poll.
4. **Exchanged between jobs, private key saved first**, so neither a job's last report nor a
   lost answer can leave the two sides disagreeing.

A new enrolment or attestation starts on Ed25519 and binds a new key at its first poll. An
older agent works as before and is marked on the Agents page; nothing refuses it yet.

**Replacing the dashboard's keys (built).** Both halves rotate together, from the Agents page.
The new pair waits beside the old one under its own config keys, so an older release sharing
the database goes on with the key it knows. An agent says on every lease which key it trusts
and is answered with that one; the same exchange hands it the next, signed by the current
pair. An operator destroys the old pair, never a timer, because an agent left behind refuses
every job. A stored key that no longer decrypts is reported, where it used to be replaced in
silence and every agent lost with it.

**AWS Private CA (not built).** Checked with `terraform validate`: provider 6.75.0 accepts
`ML_DSA_65` for the key and the signature, and 5.100.0, the last 5.x, does not. So
`terraform/cert_ca/aws_pca` would have to move to provider 6 first, which existing labs would
then be destroyed with, and nothing here shows that the Password Safe plugin can issue from
such a CA. Do both checks on a real account before adding the option.

## Waiting on others

SPIRE 1.16 CA keys (RSA and EC only), PyJWT 2.15.1 (no ML-DSA), identity providers, the managed
database engines (TLS key exchange), and the Password Safe
plugins' RSA wrapping. Track these; do not work around them.
