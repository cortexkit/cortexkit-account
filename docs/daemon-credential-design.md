# Standing daemon credentials (design)

The account service does not provide the exchange described here. This design defines
the token claims and consumer verification; each issuer profile defines its own
possession proof.

## 0. Problem

Unattended daemons need credentials for remote services. The 15-minute account
JWT is unsuitable by design: it encodes "a human authenticated recently,"
which a months-unattended scheduler cannot honestly claim — and caching one is a
stale-credential bug factory. The wrong fixes are all bearer-shaped: a long-lived
token on disk is a standing theft target with no possession proof.

The right shape, settled: the daemon's ENROLLED DEVICE KEY is the standing
credential; everything bearer-shaped is minted fresh at use time, short-lived,
and audience-scoped.

## 1. The contract's two layers

### 1.1 Wire shape (universal — every issuer and consumer conforms)

The NORMATIVE CORE is exactly two things:

- **Worker token**: a JWS (EdDSA) with claims exactly
  `{account, device, iat, exp, aud, jti}` — `account` = the account service ULID
  (26-char Crockford), `device` = the issuer-scoped device identifier, `exp` ≤
  iat + 900s (15 min, matching the account-JWT lifetime tier), `aud` =
  `cortexkit-<consumer>` (a token for one consumer is not valid for another).
- **Consumer verification**: JWKS + audience — exactly what every worker already
  does for account JWTs. No consumer grows device-verify or roster-read
  machinery. This uniformity is the payoff that makes the contract worth
  centralizing, and it is the real conformance property: a consumer cannot
  tell which issuer profile minted its token.

The **possession proof is PROFILE-DEFINED**, not normative: each issuer profile
specifies how the device key proves possession, because the strongest available
proof differs by workload. The principles every profile must satisfy: the proof
is signed by the enrolled device key, single-use (nonce or idempotency-key
discipline), short-lived, and bound to the issuing authority — but its FORMAT
belongs to the profile. The centralized profile (§1.2) uses a pinned pipe
transcript; the collapsed profile uses a canonical signed-operation
envelope (domain-separated binary, binding account + device key + control head +
account generation + nonce + signed expiry + idempotency key — strictly MORE
binding than a string transcript, which is the point of not flattening it).

### 1.2 Issuer topology (per-workload, pluggable profiles)

The liveness authority is a ROLE — "the workload's roster authority" — not a
fixed party. Two conforming profiles from day one:

- **COLLAPSED**: the workload maintains its own account control chain
  (RosterAdd/RosterRevoke, chain-verified on every signed operation), separate
  from transport identities. The workload is both liveness authority and
  consuming verifier: it verifies the possession proof against its own chain
  and mints the worker token without contacting another service.
- **CENTRALIZED**: consumers own no roster and have no device-verify machinery.
  The account service runs the exchange: the paired-device service sits in the
  SYNCHRONOUS mint path and emits a signed device-liveness attestation; the
  exchange verifies it and mints the worker token under the account-service
  signing key (the JWKS every worker already trusts). This profile's
  possession-proof challenge is the pinned transcript
  `cortexkit-device-auth|v1|<authority>|<account_ulid>|<device_id>|<nonce>`
  (CSPRNG nonce, single-use, 300s TTL).

Both profiles emit byte-identical tokens (same claims, same audience scheme); a
consuming worker cannot tell which issuer minted. The collapsed profile signs
under the workload's own JWKS-published key; the centralized profile under the
account-service kid.

## 2. Revocation

Only the roster authority decides revocation, which takes effect at the next mint
because that authority is in the synchronous path:

- Collapsed: RosterRevoke on the control chain makes the workload refuse the next challenge.
- Centralized: the paired-device service tombstones the device and stops attesting liveness.

An account merge/delete propagates the same way: dead account → devices
tombstoned/chain-frozen → mints stop. The account service keeps no separate revocation list —
that would be a second authority for a fact the roster already owns.

The rejected alternative (pushed roster views cached at the
issuer) trades revocation latency (the push interval) for mint latency. Wrong
trade for rare-minting daemons whose tokens authorize months of unattended
writes; a future high-frequency consumer can opt into a cached path as an
explicit contract amendment if one ever exists.

## 3. What this contract deliberately does not do

- No long-lived bearer anywhere: the only durable secret is the device private
  key, which never leaves the daemon's keystore and already exists.
- No account-service verification for the collapsed profile: the workload verifies
  its own chain, so calling the account service would add a network dependency
  without adding authority.
- No worker-to-worker use: same-Cloudflare-account services use service
  bindings (the usage-ledger emission path), which need no tokens at all.
- No provisioning/enrollment changes: each roster authority keeps its existing
  enrollment procedure.

## 4. Implementation and conformance

- The centralized profile requires an account-service exchange endpoint that verifies
  device-liveness attestations from the roster authority.
- Conformance vectors cover the token claim set, audience scheme, and per-profile
  challenge semantics. Include a same-credential replay pair proving the issuer
  refuses a second mint against a spent nonce/idempotency key via an EXPLICIT
  spent-check, never a unique index alone — a uniqueness constraint cannot
  refuse a replay that lands on the same row it originally wrote.

## 5. Open items

1. The roster authority's attestation claim shape (suggested mirror of the token
   shape with `aud: cortexkit-account:device-liveness`).
2. The proposed JWKS location for a collapsed-profile issuer is
   `/.well-known/jwks.json` on the workload's own serving domain (the exact
   convention the account service already uses), so "where do I fetch the JWKS
   for audience X" has one fleet-wide answer keyed by the consumer's domain.

## 6. Proof lifetime trade-off

The possession-proof envelope is valid for up to five minutes. Nothing in the
token binds issuance to a verifier-side challenge, so a captured proof can be
replayed for the rest of that window unless its identifier has already been spent.
The centralized profile can bind a verifier-issued nonce into the proof transcript.
The collapsed profile does not require that extra step because the issuer and
verifier run in the same process.
