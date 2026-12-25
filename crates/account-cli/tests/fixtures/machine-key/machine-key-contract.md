# Machine-key exchange contract

The account service's machine-key exchange lets `ck account` enroll a per-machine Ed25519 key
once, then mint short-lived worker tokens by possession proof instead of another ordinary login.
The existing GitHub browser ceremony is unchanged. Passkey, Apple, email and Google browser
adapters also implement enrollment and step-up, but refuse until their individual enable is
exactly `true`. Adapter implementation and passing server tests are **not cutover approval** or
evidence of real-browser or provider-console support. Google device-code machine enrollment is
unsupported. Verify client support separately before enabling a method.
Ordinary account login and rendezvous device-token renewal remain separate
protocols; the ordinary-login start intent refusals below do not change successful login flows.

The normative source is the reviewed revision 6 of
`.cortexkit/internal-docs/designs/device-credential-exchange.md`: B.1–B.9 define the protocol;
**“B.10 Required vectors and races”** defines its release obligations. Method enablement requires
the separate operator evidence in the account-service runbook, not just the server merge gate.
[account-service.md](account-service.md#machine-key-lifecycle) describes storage and deployment;
[webhook-relay.md](webhook-relay.md#machine-parents-permits-and-step-ups) describes consumers.

## Origins, authentication and formats

Account routes use `https://account.cortexkit.io`; relay routes use `https://hooks.cortexkit.io`.
Authenticated routes use `Authorization: Bearer <JWT>`. Dangerous human DELETEs additionally
use `CK-Step-Up: <attestation>` and have **no body**. No caller-supplied account/principal header
is trusted. Human actors are distinct from machine actors, even when the signing key is shared.

All Part B JSON bodies are exact: reject missing/unknown members, duplicate members (including
escaped spellings), wrong types and more than 8 KiB. Formats are checked before verifying a signature or spending any one-use authorization.
Do not normalize a noncanonical input into a value that verifies.

| Field | Format |
| --- | --- |
| Account, key id, flow id, request id, JTI | Canonical uppercase ULID, `[0-7][0-9A-HJKMNP-TV-Z]{25}`. |
| Ed25519 public key / signature | Raw 32 / 64 bytes as 64 / 128 lowercase hex characters. Invalid and small-order public keys refuse. |
| Key fingerprint | Lowercase SHA-256 hex of the decoded 32-byte public key, never its hex text. |
| Label | Nonempty valid UTF-8 in Unicode's composed form (NFC), at most 64 bytes, no controls or `\|`; label hash is SHA-256 of those exact UTF-8 bytes. |
| `replaces` | Required JSON `null` or canonical key id. Transcripts use `-` for null. |
| Nonce, open token, raw completion code, handoff secret | 32 random bytes as canonical unpadded base64url (43 characters). Hash decoded bytes, not encoded text. |
| Paste user code | Eight uppercase Crockford base32 characters displayed `XXXX-XXXX`; this is not a completion code. |
| Handoff | `paste` or `loopback`, immutable at start. Loopback port: integer 1024–65535; host is literal `127.0.0.1`. |
| Audience, purpose, relay source | Exact allowlisted case-sensitive literals. Relay mint and credential-revocation proofs allow `github` and `github-apps`, independent of authentication method. Installation unlink allows only `github`. |
| `_ms` times | Safe-integer Unix milliseconds, not date strings. |
| JWT `iat`, `exp`, `auth_time` | Safe-integer Unix seconds. No expiry grace; worker verification allows `iat` at most 60 seconds in the future. |
| Sequences / event heads | Positive safe integers; head may be zero. No counter wrap or reset. |

Transcripts are UTF-8 with literal ASCII `|` separators and **no trailing newline**. The sealed
challenge is signed exactly as returned, including its MAC. SHA-256 target/request hashes use
RFC 8785 JSON canonicalization (JCS), not ordinary JSON serialization. An absent DELETE body
hashes canonical `{}`: `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`.

## Enrollment and raw-code completion

Only existing linked, active human accounts are eligible; these adapters never create accounts,
identities or passkeys. GitHub uses its linked numeric subject, Google and Apple their linked
`sub`, and passkey a stored `webauthn_credentials` row (not `userHandle`). Email requires an
`identities` row with `provider = 'email'` and the normalized address as subject; an email column
on another provider is not a link. GitHub installation ownership is not a login identity.
The new methods' link must still hold after fresh authentication: if the passkey, or the
Google, Apple or email identity, is removed or moved to another account, the Confirm page,
Confirm, the completion challenge and completion refuse 401 `auth_failed`, even while the
account stays active.
Machine inventory is independent of rendezvous devices: retiring one does not remove the other.

1. Generate the key locally. For loopback, bind an exclusive listener **before** starting.
   `POST /v1/machine/enroll/start` takes
   `{method:"github"|"passkey"|"apple"|"email"|"google",ed25519_pubkey_hex,label,replaces,handoff_mode,loopback_port?,handoff_secret?,platform?,pair?}`.
   To register a computer key and Connected Devices together, send `pair:true`, `replaces:null`
   and `platform` set to `macos`, `linux` or `windows`. Otherwise omit `pair`.
   Paste forbids port/secret; loopback requires both. Reply:
   `{flow_id,open_token,approval_url,comparison_phrase,paste_user_code?,expires_at_ms}`.
2. Open `approval_url`, which is `GET /v1/machine/enroll?flow_id=…&open_token=…`.
   The first browser claims the flow with a Secure, HttpOnly, SameSite=Lax, host-only cookie.
   Flow id or poll knowledge alone cannot open/approve it; any second open after claim refuses.
   Open dispatches by stored method to GitHub, the first-party passkey/email page, or the Google/
   Apple authorize URL. The GitHub CortexKit App still uses client id `Iv23liYJYQDHNotesltr` and
   pins `https://account.cortexkit.io/v1/login/github/callback` at authorization and exchange.
   Those GitHub pins do not gate other methods.
3. Provider authentication alone is not confirmation. New methods reach the shared
   `GET /v1/machine/auth/confirm`; GitHub retains its inline callback Confirm page.
   Fresh authentication rotates the claiming cookie. The first-party page shows the computer label,
   account sign-in, persistent-access warning, replacement label, comparison phrase, start time,
   approval deadline and how the terminal will finish. For Google, the Account row shows the
   verified address from this sign-in or, if none is available, the CortexKit account ID.
   A native **Details** disclosure, closed by
   default and usable without JavaScript, shows the account identifier (ULID) and full proposed-key
   fingerprint; replacements also show the replaced key ID. Dangerous-action Details shows the key
   ID to remove, or relay credential ID with parent key ID and source, or installation binding
   generation (the version of that installation's relay link). The GitHub installation number
   remains in the readable action rows. Identifiers use wrapping
   monospace values. Compare these to the initiating terminal and explicitly Confirm or Cancel.
   Confirmation is a native form to `POST /v1/machine/enroll/confirm` with URL-encoded
   `{flow_id,csrf,action,paste_user_code?,mailbox_ack?}`, not JSON. It requires the fresh-auth
   browser session, CSRF and exact account Origin. Email Confirm also shows the verified address
   and mailbox-authorizer warning and requires `mailbox_ack=acknowledged`; other methods reject
   that field. Cancel does not require it. Paste reveals a completion code only after typing the
   terminal's short user code and confirming; five wrong attempts lock the ceremony.
4. Loopback Confirm returns a top-level 303 to
   `http://127.0.0.1:<port>/machine-enroll/complete?flow=<flow_id>&secret=<handoff_secret>&code=<completion_code>`.
   The CLI must check exact initiating port/path/flow/secret, refuse wrong/duplicate callbacks
   without consuming a later valid one, and scrub the successful local page's query/history.
   Use no-store, no-referrer, restrictive CSP, no scripts/assets or secret-bearing logs. Do not
   downgrade failed loopback to paste. Remote flows cannot hand back off-host. These listener
   protections are client obligations, not Worker tests; another local user's own listener is
   outside the loopback guarantee. Failed navigation may retain only bounded URL residue.
5. `POST /v1/machine/complete/challenge` takes `{flow_id,completion_code}` and returns
   `{challenge,expires_at_ms}`. The **raw** code is required here and at
   `POST /v1/machine/complete`, whose body is `{flow_id,completion_code,challenge,sig_hex}`.
   The readable, MAC-sealed challenge payload includes `signed_in_as`, with exactly
   `{method,github_login,email}`: GitHub uses `{method:"github",github_login:<login>,email:null}`;
   email uses `{method:"email",github_login:null,email:<verified address>}`; passkey uses
   `{method:"passkey",github_login:null,email:null}`. Apple and Google use
   `{method:"apple"|"google",github_login:null,email:<verified address or null>}`.
   Google requires boolean `true` for `email_verified` in the current ID token; Apple also
   accepts the string `"true"`. The address must be at most 254 UTF-8 bytes with exactly one
   `@` and non-empty sides. Keep the original spelling, including any Apple private-relay
   address. If the address is missing, invalid or unverified, use null, never a stored email.
   A GitHub login is 1–39 ASCII letters or
   digits with optional single internal hyphens, never leading, trailing or consecutive hyphens.
   The identity is sealed only: there is no top-level `signed_in_as` in the reply. Clients can
   display it and ask for consent before signing the whole challenge. For Google, show the
   same address or account ID as the browser. When `email` is null, only the account ID can
   match an explicit account selection. An email selection must fail. Unsupported methods and
   older GitHub flows without a recorded login refuse the challenge with `auth_failed` rather
   than issue an identity the client cannot validate. Completion checks the sealed identity
   against the current flow; challenges lacking it also fail `auth_failed`.
   Canonical JSON sorts payload members as `account,completion_code_hash,expires_at_ms,flow_id,
   issued_at_ms,key_fingerprint,kid,nonce,purpose,signed_in_as,v`; within `signed_in_as`, the order
   is `email,github_login,method`.
   Possessing the proposed private key, all start/poll secrets and a captured code hash/challenge
   still cannot complete without the raw code. Sign:

   ```text
   cortexkit-machine-complete|v1|account.cortexkit.io|<account>|<flow_id>|<key_fingerprint>|<completion_code_hash>|<challenge>
   ```

   Read the account ULID from the sealed payload. Completion spends raw-code authority and proof
   in one transaction. Step-up and ordinary enrollment return `{jwt,attestation}`. Enrollment
   on accounts enforcing device approval and all paired enrollments return
   `{enrollment_authorization,attestation}` instead. For a pair, use this authorization at
   the rendezvous (`POST /v1/device/pair/challenge`, then `POST /v1/device/pair`), not step 6.
   The attestation's `iat` is fresh-auth time,
   `exp = iat + 300`; neither confirmation nor handoff resets it. The completion deadline is the
   earlier of confirmation +300 seconds and fresh authentication +300 seconds, and caps its
   challenge. If the completion reply is lost, obtain a new purpose-bound login and first-party confirmation
   rather than replaying the completion request.
6. For enrollment of a computer key alone, `POST /v1/machine/keys` uses the returned human JWT
   or the [enrollment authorization](device-approval.md#machine-enrollment-and-actions) as its bearer and takes
   `{attestation,ed25519_pubkey_hex,label,replaces,sig_hex}`. Sign:

   ```text
   cortexkit-machine-enroll|v1|account.cortexkit.io|<account>|<ed25519_pubkey_hex>|<attestation_jti>|<replaces_or_dash>|<label_hash>
   ```

   The attestation is `ck-machine-enroll+jwt`, audience `cortexkit-account:machine-enroll`, with
   exact claims `{iss,aud,account,purpose,flow,key_fingerprint,label_hash,replaces,iat,exp,jti}`;
   `purpose` is `machine_enroll`. The tuple cannot change after approval or signing. Reply:
   `{key_id,created_at_ms}`. At most 20 live keys are allowed; exact replacement provides one
   slot credit only for its winner. A concurrent loser leaves no successor, spend, result,
   fingerprint, fence or outbox event. Retrying the successful `POST /v1/machine/keys` with the same signed attestation/key/label/replacement
   tuple returns the original result.
   Retired fingerprints are permanent across revocation, replacement, cleanup, merge and deletion,
   and cannot re-enroll under any account. A merge retires secondary keys, never transfers them.

Possession transcripts, hand-back and the enrollment and step-up attestation claim sets are
unchanged across methods. The same `signed_in_as` rules apply to ordinary and paired computer
enrollment and to all three step-up operations. Stored flow kind, method and
successful attempt bind the ceremony; method and kind are not new attestation claims. There is
no second completion endpoint.

### Browser authentication routes (B.8)

All inputs are exact, including GET query members: reject unknown/duplicate members and more
than 8 KiB. Except for Apple's cross-site receipt ingress, browser POSTs require the exact
first-party Origin, claiming session and current CSRF token. Pre-auth pages rotate
`preauth_csrf_hash`; only after fresh auth does Confirm GET rotate `csrf_hash`. A pre-auth
token cannot approve a machine. `confirm_url` is always
`/v1/machine/auth/confirm?flow_id=<flow_id>`, never a caller-selected redirect.

| Endpoint | Exact input and result |
| --- | --- |
| `GET /v1/machine/auth/confirm` | Query `{ flow_id }`; fresh-authenticated claimed flow only. Render script-free Confirm posting to existing `/v1/machine/enroll/confirm`; stored kind selects enrollment or step-up wording. |
| `GET /v1/machine/auth/passkey` | Query `{ flow_id }`; claimed flow only, isolated WebAuthn page with per-response-nonce CSP. |
| `POST /v1/machine/auth/passkey/options` | JSON `{ flow_id, csrf }`; return `{ auth_attempt_id, publicKey }`, authentication options only. For step-up, `allowCredentials` lists only the authenticated human actor's stored passkeys. |
| `POST /v1/machine/auth/passkey/verify` | JSON `{ flow_id, csrf, auth_attempt_id, credential }`; return `{ confirm_url }` only after guarded fresh-auth success. |
| `GET /v1/machine/auth/email` | Query `{ flow_id }`; claimed-browser address/code forms without identity disclosure. |
| `POST /v1/machine/auth/email/send` | Form `{ flow_id, csrf, email }`, also for explicit resend; recipient must equal the first normalized input. Return 303 to the fixed email page with that flow id and the same generic “If eligible, a code was sent” form, even for ineligible identities or delivery failure. Rate limits still return 429. |
| `POST /v1/machine/auth/email/verify` | Form `{ flow_id, csrf, code }`; check the current server-selected attempt, then 303 to `confirm_url`. Failure does not reveal account existence. |
| `GET /v1/login/google/callback` | Query `{ state, code }` or denial `{ state, error }`, plus only the optional provider fields below. Require pinned URL, method/kind and claiming session before state use. Success 303 to `confirm_url`; denial is `consent_denied`. |
| `POST /v1/machine/auth/apple/callback` | URL-encoded success `{ state, code }` with optional unsigned `user`, or denial `{ state, error }` with optional `error_description`. Store an encrypted receipt and return 303 to resume; no authentication or token exchange yet. |
| `GET /v1/machine/auth/apple/resume` | Query `{ receipt }`; require original claiming browser and render only a Continue form, with no exchange. |
| `POST /v1/machine/auth/apple/resume` | Form `{ flow_id, csrf, auth_attempt_id, receipt }`; exact tuple match, one receipt/state reserve and exchange. Success 303 to `confirm_url`. |

Google success additionally permits only `scope` (ASCII, at most 2048 bytes), `authuser` (1–3
decimal digits), `prompt` (ASCII, at most 64 bytes), `hd` (ASCII, at most 253 bytes) and `iss`
(`accounts.google.com` or `https://accounts.google.com`). Verify `iss` when present; otherwise
these fields are ignored, never identity, authority, redirects or HTML. Denial additionally
permits only `error_description` (at most 1024 UTF-8 bytes) and `error_uri` (at most 2048 ASCII
bytes), neither rendered nor followed. Passkey `credential` is a bounded standard WebAuthn
AuthenticationResponseJSON, not registration data; `userHandle` never selects the account.
The browser can add fields inside the signed `clientDataJSON` (at most 2,048 decoded bytes).
The service checks the type, challenge and origin, rejects cross-origin requests, `topOrigin`
and duplicate members, and verifies the signature over the original data. It ignores other
fields inside that JSON. The surrounding credential and response formats remain closed.

Google uses `GOOGLE_BROWSER_CLIENT_ID` and `GOOGLE_BROWSER_CLIENT_SECRET`, the pinned
`https://account.cortexkit.io/v1/login/google/callback`, S256 PKCE and an OIDC nonce, not device
login credentials. Apple uses `https://account.cortexkit.io/v1/machine/auth/apple/callback`,
`response_mode=form_post` and `response_type=code`, not `code id_token`. New OAuth state is
`ck-machine-auth.v1.<flow_kind>.<method>.<flow_id>.<random>`; GitHub retains
`ck-machine-enroll.v1.<flow_id>.<random>` for both kinds.

Google and Apple have one authorization attempt per flow, created at open. Denial or a failed
exchange/verification in the claiming browser terminates it; restart with a new flow id rather
than replaying a callback. A verified ID token must also still be unexpired when fresh
authentication is recorded; one that expires in between refuses 401 `auth_failed` and ends the
attempt. A cookie-less Google callback cancels nothing. Apple ingress needs
no claim cookie, Origin or CSRF, spends no state and sets no fresh auth or completion code;
only resume POST in the claiming browser can authenticate. At most three receipts are accepted
per attempt; the fourth is 429 `rate_limited` without changing the attempt.

Passkey options and email send allow up to three attempts per flow. Machine email codes are
exactly eight decimal digits as a string, expire after at most 300 seconds (also capped by the
flow deadline), and lock the flow on the fifth wrong guess. Ten failed guesses per address in
15 minutes lock machine verification for 15 minutes; a new flow cannot bypass that lock.
Machine and ordinary email sends count toward the same limits: twenty per IP in 15 minutes, five
in 15 minutes and ten in a rolling day per address and client network, and over all networks
fifteen per address in a rolling hour and fifty in a rolling day. A client network is an IPv4
address or an IPv6 /64. One that redeemed a code mailed to the address in the last 90 days isn't
held to the two limits over all networks.
An ineligible identity receives the same generic page and non-authorizing attempt, with no mail
sent. Machine codes are not ordinary login codes, paste user codes or completion codes.

The five ordinary-login start routes refuse `machine_enroll`, `step_up` and unknown intents
with 403 `enrollment_method_unsupported`, regardless of the master switch. Omitted intent, `link`
and `link_primary` keep their existing behavior. `mint_service`, `catalog_key` and
`raise_ceiling` work only in the GitHub and Google flow (`/v1/login/start`), and `engram_enable`
there and at the email start; every other start refuses them with 400 `bad_request`, because it
can't give out their attestation. People turn on backup with the computer's own check and
`POST /v1/machine/backup-enable` ([below](#turning-on-cloud-backup)), whichever sign-in method their
account has. Poll, verify and the ordinary Apple/passkey callbacks are unchanged.

## A sign-in in the app that also adds the computer

A person signs in inside the app. If the account never had a computer, that one sign-in may also add the
computer that the app runs on, with any of the five methods, an emailed code included. Every further
computer takes the browser ceremony above. The browser page protects a computer's key against a person
who is tricked into signing in for somebody else; an account that never had a computer has nothing yet
that such a key would open.

`POST /v1/machine/enroll/first`, with `Authorization: Bearer <account_jwt>` and exactly
`{signin_context,ed25519_pubkey_hex,label,platform}`:

- `signin_context` is the member that the sign-in returned together with this `account_jwt`. It belongs
  to that token alone and counts for five minutes from the sign-in.
- `ed25519_pubkey_hex` and `label` follow the formats above. `platform` is `macos`, `linux` or `windows`.

The reply is `{enrollment_authorization,attestation}`, the same two members that `POST /v1/machine/complete`
returns for a pair, with the same claims; `iat` is the time of the sign-in and everything ends five
minutes after it. From here on the computer goes the way of every pair: `POST /v1/device/pair/challenge`,
`POST /v1/device/pair`, then each half collects ([device-approval.md](device-approval.md)).
`POST /v1/machine/keys` refuses this attestation with 401 `auth_failed`, whatever the bearer.

**Asking again.** The request uses nothing up. Until a computer is registered, the same sign-in may ask
again after a lost reply, or with another key, for example after `key_retired`. The app joins afterwards as a
device of its own with the same `account_jwt` and `signin_context`. Let the computer go first: on an account
that asks for approval, the first device is in at once and can then approve the app.

**Never had a computer** means: no account key was ever installed for this account, not even one that was
removed since, and no computer with another account key is waiting or about to collect its key. A computer that was
cancelled before it got a key doesn't count. The account service checks this for the reply and again in the
transaction that registers the computer. So two computers may both get a reply, but only the one that
registers first joins; `POST /v1/device/pair` answers the other with exactly 409 `not_first_computer`.

| Code | HTTP | What the program does |
| --- | --- | --- |
| `invalid_request` | 400 | Its own fault: a missing or unknown member, a wrong type, or a malformed key or name. |
| `label_invalid` | 400 | Normalize the name to Unicode's composed form (NFC) and send it again. |
| `invalid_platform` | 400 | Its own fault: `platform` isn't one of the three names. |
| `auth_failed` | 401 | The bearer isn't a valid account JWT of a person. A computer's own token never works here. Let the person sign in again. |
| `signin_context_required` | 403 | The sign-in is older than five minutes, or the context belongs to another token. Let the person sign in again, or go on with the browser ceremony. |
| `not_first_computer` | 409 | Final for this way. Go on with the browser ceremony by itself, with the same key. Also from `POST /v1/device/pair`. |
| `account_not_active`, `account_deleted` | 403 | Stop and tell the person. The browser ceremony refuses this account too. |
| `account_deletion_pending` | 409 | Tell the person. No computer can join until the deletion is cancelled. |
| `sequence_exhausted` | 409 | Stop and tell the person to write to help@cortexkit.io. An internal counter of the account is used up, and only we can repair that. |
| `rate_limited` | 429 | Wait for `Retry-After`. The limits are 30 requests per client network and 10 per account in 15 minutes. |
| `exchange_disabled`, `approval_unavailable`, `account_check_unavailable` | 503 | Try again after `Retry-After`, while the sign-in is fresh. `approval_unavailable` also means that the account is being switched to approval or merged. |

This route doesn't say whether the key is known, because the request doesn't prove it. The registration does,
once the key has signed: `POST /v1/device/pair` answers `key_retired` (make a new account key and ask this
route again with the same sign-in), `enrolled_elsewhere` or `enroll_conflict` as for every pair.

When a computer that joined this way and was let in at once collects its account key, the account's
addresses get a mail that names it, once per account. If the computer has to wait for an approval, the
approval notices are the warning instead.

[`test-vectors/first-computer/`](../test-vectors/first-computer/README.md) holds the whole way from the
emailed code to the app's own join, the refusals, and both mails.

## Lost enrollment reply recovery

`POST /v1/machine/keys/recover/challenge` takes exactly
`{account,key_fingerprint,jti,replaces,label_hash}`. It returns `{challenge,expires_at_ms}`.
`POST /v1/machine/keys/recover` adds `ed25519_pubkey_hex`, `challenge`, `sig_hex`. Sign:

```text
cortexkit-machine-recover|v1|account.cortexkit.io|<account>|<key_fingerprint>|<jti>|<replaces_or_dash>|<label_hash>|<challenge>
```

Each recovery requires fresh possession and a new one-use proof; no human JWT is required.
It returns exactly the committed `{key_id,created_at_ms}`, even after enrollment attestation
expiry or with issuance disabled, **only while the originally enrolled key and its original active-human account remain live**. It never
re-enrolls, extends authority, re-revokes a replacement or substitutes the merged account.
Missing results refuse `enrollment_not_found`; a retired original key refuses `machine_revoked`.

## Worker exchange and closed allowlist

`POST /v1/machine/token/challenge` takes `{key_id,aud}` and returns `{challenge,expires_at_ms}`.
`POST /v1/machine/token` takes `{key_id,aud,challenge,sig_hex}`. Neither requires a JWT.
Sign:

```text
cortexkit-device-auth|v1|account.cortexkit.io|<account>|<key_id>|<challenge>|<aud>
```

Challenges are stateless and cannot reserve a key's slots or authenticated budget. Invalid
proofs do not debit the per-key budget. The current possession budget is 60 valid proofs per key
per 60 seconds, shared with relay authorization; challenge issuance has separate IP policy.
Redemption atomically requires current live account/key/sequences, statement-time expiry and a
fresh spend. A lost mint reply uses a new challenge, never recovers the old worker token.

Reply is `{jwt}`. Protected header is `{alg:"EdDSA",kid,typ:"ck-worker+jwt"}`, signed by the
account JWKS key. Payload has **exactly** `{account,device,iat,exp,aud,jti}`, no issuer or class
claim. `device` is key id; `iat` is D1 commit milliseconds floored to seconds; `exp = iat + 900`,
or `iat + 300` for `cortexkit-account:backup-enable`.
`aud` is one string from the table below, never an array.
Delayed signing/delivery never starts a new lifetime. Refuse at expiry. The verifier requires
trusted unambiguous kid, EdDSA, exact claim inventory, canonical ids and safe integer times.
Human and worker verifier paths refuse the other kind; legacy human JWTs remain human.

| Audience | Entire machine-token allowlist |
| --- | --- |
| `cortexkit-account` | `GET /v1/machine/keys`; `GET /v1/machine/account`; `PUT /v1/machine/keys/self/label` only for its own key; bodyless `DELETE /v1/machine/keys/{key_id}` only for its own device; the relay proof routes below only for that same device. For an active computer also the routes of [device approval](device-approval.md) under `/v1/machine/approvals`, `/v1/machine/removals`, `/v1/machine/notices` and `/v1/machine/merges`; `GET /v1/machine/deletion` and `POST /v1/machine/deletion/cancel` ([account deletion](account-deletion.md)); `GET /v1/machine/credit`. |
| `cortexkit-webhook-relay` | `POST /v1/relay/github/connect`; `GET /v1/relay/github/connect/{attempt_id}`; `GET /v1/relay/github/status`; permit-gated `POST /v1/relay/github/credentials`; bodyless `DELETE /v1/relay/github/credentials/{id}` only for its own child. |
| `cortexkit-runners` | `POST /v1/leases`; `POST /v1/leases/{job_id}/reattach`; `GET /v1/tenant`. |
| `cortexkit-hub` | `POST /v1/hub/leaf-credential`. The hosted hub is switched off. |
| `cortexkit-account:backup-read` | `GET /v1/machine/credit`; `GET /v1/machine/backup-enable`. For the page that offers cloud backup, before the person decides. |
| `cortexkit-account:backup-enable` | `POST /v1/machine/backup-enable`. |

List reply: `{keys:[{key_id,public_key,fingerprint,label,created_at_ms,last_used_at_ms,revoked_at_ms}]}`.

`GET /v1/machine/account` uses the same Bearer authentication, refusals and rate limit as
`GET /v1/machine/keys`. It reads only the authenticated account and returns
`{"account_id":"<ULID>","created_at_ms":<int>,"methods":[{"kind":"github","label":"..."}]}` in that
member order. `created_at_ms` is the account's creation time. Methods are ordered GitHub, Google,
Apple, email, passkey (wire kinds `github`, `google`, `apple`, `email`, `passkey`), and within each
kind by identity creation time, then subject. Labels preserve stored email addresses exactly,
including Apple private-relay addresses. Null or empty addresses use `GitHub account`, `Google account`,
`Apple account` or `Email`. Passkey rows are combined into one entry labeled `Passkey` for one or
`<n> passkeys` for more. Subjects and credential IDs are not returned. A revoked key cannot
exchange for a fresh bearer, but one already issued can still read until it expires.

`PUT /v1/machine/keys/self/label` takes exactly `{"label":"<name>"}`. It requires the calling
computer's machine worker token and a live key. A human token cannot rename a key. The label
must be 1 to 64 UTF-8 bytes in Unicode's composed form (NFC) with no controls, surrogates or `|`. The route has the same rate
limit as `GET /v1/machine/account`. It returns `{"key_id":"<ULID>","label":"<name>"}` with
`Cache-Control: no-store`. If the label is unchanged, it returns success without updating the
key. It needs no approval from another device and no fresh sign-in, whether or not the account
requires device approval. The name on an existing approval
request does not change.

Self machine retirement reply: `{revoked:true,relay_propagation:"pending"}`. Own relay-child
retirement reply: `{revoked:true}`, without a fresh human login or `CK-Step-Up`, even when issuance is off. Another machine's
child is 404; any DELETE body is 400. The relay WebSocket uses the standing relay credential,
not a worker JWT. Public setup/result pages and provider callbacks gain no machine privilege.

## Turning on cloud backup

The first record of an account's cloud backup decides whose keys own that backup. A person turns
backup on in the app. The computer's credential vault asks "Verify it's you" and only then exchanges
the machine key for a token with the audience `cortexkit-account:backup-enable`. The account service
cannot see that check. It gives a permission for one first record, limits how often, and tells the
person by email.

`POST /v1/machine/backup-enable` takes that token as `Authorization: Bearer` and exactly
`{wrapper_locator,wrapper_ct_hash,genesis_hash}`. Each value is 32 bytes as unpadded base64url. The
reply is:

```json
{"attestation":"<JWT>","expires_at_ms":1797936000000,"notified":"email"}
```

- `attestation` is the `engram-enable` attestation: audience `cortexkit-account:engram-enable`, purpose
  `engram-enable`, the account in `sub` and `account_id`, the three values of the request, and five
  minutes of life. The backup service accepts it alone, for uploading exactly that recovery copy and
  that first record. **The reply never contains an account JWT.** An account JWT can add and remove
  devices, so it comes only from a person's sign-in, never from a machine key.
- `expires_at_ms` is the attestation's expiry.
- `notified` is `email` when an email to the person is queued or already went out for the same three
  values, and `none` when the account has no address that takes mail. With `none`, the app tells the
  person on their other devices.

**Before the person presses.** `GET /v1/machine/backup-enable`, with a token for
`cortexkit-account:backup-read` and no request body, answers:

```json
{"refusal":"backup_exists","first_computer":{"name":"Study computer","at_ms":1797936000000}}
```

`refusal` is `null`, or `out_of_credit` or `backup_exists` as the refusal that the `POST` would give
now. So the page can offer the right next step, and nobody confirms for nothing. `first_computer` is
set only with `backup_exists`: the name that the computer had when it made the first record, and the
time. It is `null` when that is not known, for example for a backup from before this route. A computer
that joins the backup can be read by that first computer, so the page shows both to the person. The
token needs no confirmation by the person. The route refuses with `401 auth_failed`, also for a computer
that was removed from the account, and with `403 account_deleted` or `403 account_not_active`. Unlike
the `POST`, it still answers when machine credentials are switched off.

**What the backup service reports.** After it has stored an account's first record, the backup service
calls `EngramUsageIngest.backupStarted(accountId, genesisHash)` over its service binding. The account
service finds the permission with that `genesis_hash` from the last 24 hours and remembers the
computer's name and the time. It returns `{"ok":true,"known":true}`, or `known: false` when no such
permission exists, and changes nothing then. Repeating the call is harmless. A later first record,
after the backup was erased, replaces the remembered one. Errors are `{ok:false,status,code}` as for
`creditState`.

**Repeating.** A token belongs to the three values it was first accepted with. The same token with the
same values gets a new attestation until the token expires, without counting again and without
checking the credit or an existing backup again. With other values it is refused. So a lost reply can
be repeated, and nothing secret is stored for it.

Checks run in this order. Every error body is `{"error":"<code>"}`; `429` and `503` add
`retry_after_s` and the `Retry-After` header.

| Status | `error` | When |
| --- | --- | --- |
| `503` | `exchange_disabled` | Machine credentials are switched off |
| `401` | `auth_failed` | No bearer, an expired one, or any other kind of token, including an account JWT and a worker token for another audience |
| `400` | `invalid_request` | The body is not exactly the three values |
| `401` | `machine_revoked` | The computer was removed from the account after the token was issued |
| `403` | `account_deleted` | Account deletion has started |
| `403` | `account_not_active` | The account is suspended |
| `409` | `token_bound` | The token was already used with other values |
| `403` | `out_of_credit` | The account's credit state is `out_of_credit` (usage metering contract, section 16.2) |
| `409` | `backup_exists` | In the last three hours, the backup service reported a backup for this account, or its first record |
| `429` | `rate_limited` | The account already got ten permissions in 24 hours. `retry_after_s` is the time until the oldest of them is 24 hours old |

`backup_exists` is an early answer, not the deciding one: the backup service reports every hour, and it
refuses a second first record itself. When its reports stop, this check passes.

The email goes to the addresses that credit notices use (usage metering contract, section 16.5). It
names the computer and the time, contains no link, and says what to do if the person did not expect
it. It is sent when the permission is given, before the first record exists, because a permission that
the person did not ask for is already worth knowing about. If every address refuses the email, it is
tried again for 24 hours, until one address accepts it.

## Relay credential permits

With a human JWT or account-audience worker JWT, call
`POST /v1/machine/relay-credential/challenge` with `{key_id,source,request_id}`, where
`source` is `github` or `github-apps`;
reply is `{challenge,expires_at_ms}`. The principal must own that live key, and a machine
principal's device must equal key id. `POST /v1/machine/relay-credential/authorize` adds
`challenge` and `sig_hex`. Sign:

```text
cortexkit-relay-credential-mint|v1|account.cortexkit.io|<account>|<key_id>|<source>|<request_id>|<challenge>
```

Reply is `{permit}`. Protected header is `typ: ck-relay-mint+jwt`, EdDSA and trusted kid;
exact claims are `{iss,aud,account,device,purpose,source,request_id,account_seq,key_seq,iat,exp,jti}`.
`iss` is `https://account.cortexkit.io`, `aud` is `cortexkit-webhook-relay:credential-mint`,
`purpose` is `relay_credential_mint`, and `exp = iat + 60` from D1 commit, not delivery.
This is not a worker JWT. Send it to `POST /v1/relay/github/credentials` with exact body
`{permit,request_id}` and a human or relay-audience worker bearer. The relay verifies trusted
account JWKS and principal equality, makes a new primary authority read and installs higher account/key revocation sequences
then atomically checks current fences/expiry, spends JTI and inserts a parented child. No internal
call can bypass that gate. Higher fences install even if cap/old permit refuses without spending.

There are four live credentials per source, no automatic eviction. A permit replay cannot recover
plaintext from a lost bearer response: inspect the machine's children, revoke the lost one, then
get a new proof. Minting alone never supersedes a connected consumer. Consent/connect/callback/
poll/status never mint a credential. Installed revocation fences permanently refuse affected
children; delayed events cannot roll back fences. During an account outage forwarding/admission
can fail open only from trusted local state until fence arrival; new mint fails closed. There is
no forwarding lease. The relay account DO's alarm retries a failed authority lookup for a
connected credential's parent machine in five minutes.

## Purpose-bound human step-ups

Machine enrollment is the dedicated `machine_enroll` ceremony above. The other three implemented
operations start at `POST /v1/machine/step-up/start` with a **human** bearer and
`{method:"github"|"passkey"|"apple"|"email"|"google",ed25519_pubkey_hex,operation,target,mutation_body,handoff_mode,loopback_port?,handoff_secret?}`.
The ephemeral public key binds only the hand-back channel, never enters the roster and consumes
no machine slot. For bodyless DELETE, `mutation_body` is `{}`. Browser claim, fresh linked-method login,
first-party Confirm and raw-code completion are the enrollment flow, not a recent ordinary JWT.
The returned `{jwt,attestation}` contains `ck-step-up+jwt`, never an enrollment attestation.

| Operation | Exact target | Consumer and mutation-local spend |
| --- | --- | --- |
| `machine_revoke_other` | `{account,key_id}` | Account `DELETE /v1/machine/keys/{key_id}`, D1 `machine_attestation_spends`. |
| `relay_credential_revoke_other` | `{account,source,credential_id,parent_key_id}`, with `source` equal to `github` or `github-apps` | Relay `DELETE /v1/relay/{source}/credentials/{credential_id}`, account-DO `relay_step_up_spends`. |
| `relay_installation_unbind` | `{account,source:"github",installation_id,binding_gen}` | Relay `DELETE /v1/relay/github/installations/{installation_id}`, installation-DO `installation_step_up_spends`. |

The attestation has exactly `{iss,aud,account,purpose,operation,target,request_hash,auth_time,iat,exp,jti}`,
EdDSA and a trusted kid. `purpose` is `step_up`, `iss` the account issuer, `aud` is
`cortexkit-<consumer>:step-up:<operation>` (`account` or `webhook-relay`),
`iat = auth_time`, `exp = auth_time + 300`. Actor account, exact URL target, operation, audience
and canonical request hash must all match. The target cannot be changed at redemption.

Send `CK-Step-Up` alongside the human bearer. Missing or invalid binding refuses
`step_up_required`; a machine cannot use the human proof. Expiry and a fresh JTI spend are checked
in the store where the guarded mutation commits, **after** RPC awaits. No D1 pre-spend can
substitute for relay/installation SQLite. A failed mutation or RPC before commit burns nothing;
a lost reply after commit leaves one spend/mutation. Unlink compares authoritative generation
again, and confirmation warns that incoming unbound events **drop, not pause**. Seven-day buffered
events do not recover those drops. These controls apply even with issuance disabled.

Other dangerous routes (account merge/delete, rendezvous admin, org administration, billing and
login-method changes) are not added to the machine allowlist and are outside this step-up rollout.
Existing organization service-key create/rotate controls still bind the authenticated admin,
organization and one-use authorization; these govern organization daemons, not machine enrollment.

## Sealed challenges and deadlines

A challenge is `<payload_b64url>.<mac_b64url>`, exact JCS UTF-8 JSON and a versioned HMAC-SHA-256
under an issuer key separate from JWT signing. Reject unknown/extra members, wrong purpose or
bindings, version/kid, noncanonical payload/MAC encoding and invalid MAC. Common fields:
`{v,kid,purpose,account,key_fingerprint,nonce,issued_at_ms,expires_at_ms}`, with `v = 1`,
`kid` matching `[A-Za-z0-9_-]{1,32}`. The deadline is issuance +300000 ms, except `machine_complete`, capped by the earlier
confirmation +300 seconds and fresh-auth +300 seconds deadline.

| Purpose | Exact additional members |
| --- | --- |
| `machine_complete` | `flow_id`, `completion_code_hash` |
| `machine_recover` | Enrollment attestation `jti`, exact replaced key id or null in `replaces`, and SHA-256 of the approved label bytes in `label_hash`. |
| `worker_token` | `key_id`, `key_seq`, `account_seq`, `aud` |
| `relay_credential_mint` | `key_id`, `key_seq`, `account_seq`, `source`, `request_id` |

The proof spend key hashes the **entire sealed challenge**. Possession verification precedes
spending; only a newly inserted spend under the current ownership, liveness, expiry and replay checks
may authorize dependent mutation writes. Required zero-row writes
roll back the batch. Spend records remain through expiry +60 seconds. Old MAC keys remain only
through their configured retention (at least last challenge deadline +60 seconds); retaining a
key never makes expired challenges timeless. D1/DO statement clocks, not client or request-start
clocks, authorize mutations and expiry.

## Refusals and retry policy

Part B errors are `{"error":"<code>"}`. Retry responses additionally carry `retry_after_s` and
an equal `Retry-After` header. Existing provider/relay-consent codes keep their own envelope.

| Code | HTTP | Client action |
| --- | --- | --- |
| `invalid_request` | 400 | Fix format, tuple, unsupported audience/source. |
| `label_invalid` | 400 | The computer's name is valid but not in Unicode's composed form (NFC). Normalize it and send it again. |
| `auth_failed`, `signature_invalid`, `principal_mismatch` | 401 | Wrong credential, proof or actor; do not retry the same proof. |
| `machine_revoked`, `machine_not_found` | 401 | Enroll a new key with fresh login; missing keys reveal no other account. |
| `account_not_active` | 403 | Terminal. |
| `machine_action_forbidden` | 403 | Principal not allowed on this action. |
| `step_up_required` | 403 | New operation-bound human login, not a JWT refresh. |
| `enrollment_method_unsupported` | 403 | Unknown/unsupported method (including `github_device`) or method enable off. No `Retry-After`; choose an enabled method or cancel, never ordinary-login fallback. |
| `consent_denied` | 403 | Cancel this ceremony. Google/Apple require a new flow for another authorization attempt. |
| `auth_method_mismatch` | 400 | Stored method/kind differs from callback or attempt. Cancel and start a new flow; no method substitution or ordinary-login fallback. |
| `browser_session_required` | 401 | Resume only in the originally claimed browser. Missing and foreign claims share this code; no state-only recovery or claim transfer. |
| `auth_attempt_expired`, `auth_attempt_spent`, `apple_receipt_expired` | 409 | New same-method attempt within the original flow's deadline and remaining attempt/identity budgets, or new flow. Google/Apple allow only one authorization attempt per flow. Never replay a code or assertion. |
| `email_code_expired` | 409 | Explicit resend within remaining deadline/budgets; the old code stays unusable. |
| `email_code_locked` | 429 | Flow terminal after five wrong guesses. Honor any address cooldown in equal `Retry-After`/`retry_after_s`; a new flow cannot bypass it. |
| `authentication_unavailable` | 503 | Enabled method is misconfigured, or provider/JWKS unavailable. Retry after equal `Retry-After`/`retry_after_s`; missing/wrong config needs operator repair. No downgrade or fresh-auth reset. Start a new flow if a Google/Apple exchange was already reserved. |
| `attestation_expired`, `attestation_spent`, `completion_expired`, `completion_spent` | 409 | New ceremony, except exact committed enrollment recovery. |
| `challenge_expired`, `challenge_spent`, `issuance_expired`, `permit_expired` | 409 | New challenge and proof immediately. |
| `permit_spent` | 409 | Inspect children, revoke any lost-result child, then new proof; never replay. |
| `key_already_enrolled`, `replacement_conflict`, `enrollment_conflict` | 409 | Recover an exact winner or new ceremony with a new key. |
| `key_retired` | 409 | Only `POST /v1/machine/keys`, after the key has signed the request: the key belonged to a computer that was removed or replaced, and no account has it as a live key. A key is never enrolled twice. Make a new key and start a new ceremony with it. A key that is live in some account gets `key_already_enrolled`. |
| `enrollment_not_found` | 404 | No committed result; recovery cannot create one. |
| `key_limit`, `credential_limit` | 409 | Free a slot explicitly; no eviction. |
| `revocation_fence` | 409 | Re-read account/key status; never replay the old permit. A retired parent key cannot regain authority. |
| `sequence_exhausted` | 409 | Operator repair; never reset/wrap a counter. |
| `rate_limited` | 429 | Retry after the stated delay. |
| `exchange_disabled` | 503 | Retry after stated delay, no new login. |
| `account_check_unavailable`, `relay_security_unavailable` | 503 | Retry after stated delay, fail closed, no new login. |

The master switch is `MACHINE_CREDENTIALS_ENABLED`, enabled only by literal `true` (production
sets it). Missing/false blocks enrollment start and every stored `machine_enroll` route,
including auth pages, callbacks, Apple ingress/resume, Confirm and completion, with 503
`exchange_disabled`, `Retry-After: 60` and `retry_after_s: 60`, before any provider exchange.
Stored kind, not pathname, selects this gate. Worker exchange and relay authorization are also
blocked. Step-up start and every stored `step_up` route remain available for GitHub and each
enabled new method; a disabled step-up method returns the 403 even with the master off.
Listing, recovery, revoke, lifecycle/outbox, admission and alarm remain available. Existing JWTs
expire normally and parented relay credentials obey permanent account/key revocation fences.

Each new adapter separately requires `MACHINE_PASSKEY_ENABLED`, `MACHINE_APPLE_ENABLED`,
`MACHINE_EMAIL_ENABLED` or `MACHINE_GOOGLE_ENABLED` exactly `true`; absent or any other value is
off. Enable-off is 403 `enrollment_method_unsupported`, without `Retry-After`. Enable-on with
missing/wrong required configuration is instead 503 `authentication_unavailable`, with equal
`Retry-After` and `retry_after_s`. Start and every later stored-flow route recheck configuration
before claims, attempts, verifiers, receipts or provider calls; no account, identity or credential
is inserted. That recheck applies to the stored flow the route actually acts on: it reads the
request with the route's own parser, so a body's Content-Type label (a JSON completion body sent
as form data, or a form type with `charset` or spacing variants) cannot steer it to another flow
or past the check. A stored-flow request whose flow cannot be found is refused with that
parser's own refusal (for example 400 `invalid_request`) before any other route check; it never
skips the method check. Completion and challenge bodies are still read as JSON whatever their label.
See [per-method enablement](account-service.md#per-method-enablement-and-rollback)
for the configuration and independent release prerequisites. No adapter is enabled by this change.

After the master/issuer gate (step-up is exempt from the master gate), start strictly parses
the body and requires a string `method`: missing/unknown/duplicate members or a non-string
`method` are 400 `invalid_request`. Unknown or disabled string methods return 403 before validating the
public key or hand-back tuple; enabled methods check configuration (503) before those fields
(400). Step-up authenticates the actor and validates its target during strict parsing.

## Vectors and release evidence

[`test-vectors/machine-key/vectors.json`](../test-vectors/machine-key/vectors.json) is generated
from registered account routes with real D1. It pins enroll, complete, recover, both worker
audiences, relay permit and each implemented step-up, with exact requests/replies, transcript
UTF-8 hex, signatures and JWT headers/claims. This original GitHub corpus and its README SHA-256
cell remain byte-identical. New-method evidence lives in
[`r6-methods.json`](../test-vectors/machine-key/r6-methods.json) (each method's enrollment and
three step-ups through auth, Confirm, completion and attestation) and
[`refusals.json`](../test-vectors/machine-key/refusals.json) (new refusal codes/statuses). The
[README](../test-vectors/machine-key/README.md) lists purpose, SHA-256, update command, proof names
and the full B.10 evidence/follow-up table. Sequential wire bytes are pinned; races remain
assertions, not pinned scheduler output. No generator rewrites
[`test-vectors/rendezvous/renewal.json`](../test-vectors/rendezvous/renewal.json), Part A's corpus.
The public seeds and credentials in vectors are test material only. Method/client integration
follow-ups and operator callback/cutover checks remain release obligations, not implied approvals.
