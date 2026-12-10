# Webhook relay wire vectors

Recorded webhook relay service replies. See `SOURCE` for the SHA-256 pins.

WebSocket JSONL lines are `{ "name", "frame", "expect" }`. `frame` is the JSON object
in a text WebSocket message; serialize it without whitespace in the property order
shown to recover the pinned bytes. `expect` is `"emitted"` for server frames,
`"valid"` for accepted client frames, or the integer close code for refused frames.
Only `<account_id>`, `<stream_id>`, and `<received_at>` are placeholders. They stand
for the account ULID, the buffer's 128-bit base64url stream identity, and the receipt
instant (`YYYY-MM-DDTHH:MM:SS.sssZ`). They do not permit substitution of other fields.

| File | Direction and cases |
|---|---|
| `hello.jsonl` | Server: empty and buffered accounts; a last ack of 1 ahead of a client's committed 0 (reconcile); a recreated buffer with a changed stream id (reset and reconcile); the safe-integer sequence boundary. In the changed-stream case, the test first observes the original id and proves the recreated id differs. |
| `event.jsonl` | Server: full GitHub event; oversized, rate-limited, and overflow stubs; `cortexkit_installation_bound` with a repository list and with null (reconcile the whole installation); maximum safe seq. Synthetic binding bodies are the durable output expected of the separate binding producer. |
| `ack.jsonl` | Client: zero, cumulative, equal, lower, and maximum-safe acks; above highest sent, negative, fractional, above safe-integer maximum, string, null, and missing sequence refusals. Equal/lower cases start with the account already acked through 2. Other cases have seqs 1 and 2 sent, except zero (empty) and max-safe (only the maximum seq sent). |
| `unknown-type.jsonl` | Client: unknown/future type, server-only hello/event types, and a missing type all close 4400. Unknown types are not ignored. |
| `unknown-source.jsonl` | HTTP: real mint, revoke and ws requests for an unregistered source, each with status 404 and exact body text `{"error":"unknown_source"}`. Lines contain `name`, `request` (`method`, `path`), `status` and `body` (the exact response text). No credential refusal is interchangeable with this response. |
| `hello-source-mismatch.jsonl` | Client-side refusal: `dialled_source` is `github`, but the hello's `source` is `stripe`; `expect` is `"client_protocol_error"`. Generated from an observed empty hello with only its source replaced. This is not a frame the server emits, nor a client-to-server frame; clients must refuse it before processing events or acks. |
| `connect.jsonl` | HTTP: 201 connect reply, with a fixed test clock/account and deterministic random input for attempt id and signed state on the GitHub user-authorization URL (`client_id`, `redirect_uri` pinned to `https://hooks.cortexkit.io/v1/github/setup`, and `state`). |
| `attempt-pending.jsonl`, `attempt-connected.jsonl`, `attempt-refused.jsonl`, `attempt-expired.jsonl` | HTTP: one reply for each attempt state, with a sorted `installations` array (empty unless connected), replacing the legacy single-installation fields. Only random refused/expired public ids are substituted with `<attempt_id>` in body and request path. |
| `attempt-refused-binding-pending.jsonl` | HTTP: the reply of an attempt that ended `refused` with reason `binding_pending`: the sign-in succeeded, but an installation could not be confirmed as bound. A client prints the message and stops polling; the person repeats the connect. `<attempt_id>` is substituted as in `attempt-refused.jsonl`. |
| `status.jsonl` | HTTP: bound installation after a real client close, with credentials belonging to the calling machine, another machine on the same account, and a parent-less credential. Only their observed random public credential ids are substituted with `<credential_id>`, `<other_credential_id>`, and `<legacy_credential_id>`, respectively. Parent key ids and request ids stay literal; both are null for the parent-less credential. |
| `attempt-not-found.jsonl`, `github-not-linked.jsonl` | HTTP: 404 unknown attempt and 409 early unlinked refusal, including the shared message. |
| `github-apps-frames.jsonl` | Server: `github-apps` hello, a full App event with an installation, and an App event without an installation (`installation_id:null`). Both events carry the decimal string `app_id`. |
| `github-apps-routes.jsonl` | HTTP: allocation, pending/active status, completion, App-id mismatch, intake with/without an installation, deletion and subsequent refusal; `credential-mint`, `status-with-credential`, and `credential-revoke` cover the machine's credential lifecycle. Substitutions: `<slot>` for the tagged slot in paths and replies; `<credential>`, `<credential_id>`, and `<created_at>` for the plaintext, public id, and mint timestamp. |

Connections use `/v1/relay/<source>/ws`; credentials are minted/revoked at
`/v1/relay/<source>/credentials[/<id>]`. `github-apps` is registered only when enabled. Every valid hello
includes `source`, exactly matching the dialled source. Sequences, stream identity,
acknowledgments and the delivery window belong to an account-and-source stream.

GitHub connect signs in first and links every installation administered by the verified,
linked GitHub user. With no admin installations, only the callback that consumed the previous
nonce can replace it with a fresh nonce on the same pending attempt, at the original deadline.
The relay redirects to install; that callback runs the same linking routine.
Direct GitHub installations without state get neutral `result=installed` CLI guidance, not a
binding. Partial bindings refuse `binding_pending` but the bound installations remain in status.
Poll clients must switch to `installations` with this release; the three single-installation
fields are removed without compatibility aliases. No other HTTP reply format changes.
Storage retains the three unused old summary columns for rollback and adds nullable TEXT
`installations` once to existing account objects; no legacy fields return on the new wire.

Binding contract change: same-owner reconnects with unchanged sorted repository ids no longer
emit duplicate bound events or bump the generation. A changed id set emits a fresh event, so
Plexus receives refreshed repositories; pending announcements still retry. Tests retain the
pinned first event and separately prove both branches. These event-vector bytes are unchanged.

The worker sends at most 64 unacked events and preserves the verified body bytes,
including whitespace/escapes. The vector bodies use canonical whitespace; the real
WebSocket tests separately prove verbatim noncanonical body delivery at exactly
1,048,576 bytes, and stubbing at one byte over. Acks are cumulative. Stub handling
does not depend on sniffing body keys: use the envelope's explicit `stub` value.

## Regeneration and verification

From `workers/webhook-relay`, after `bun run pretest` has built the account fixture:

```sh
node scripts/update-vectors.mjs
bun run vitest run test/vectors.test.ts test/consent.test.ts --max-workers=1 --no-isolate
```

Use `node scripts/update-vectors.mjs --github-apps` and
`bun run vitest run test/github-apps.test.ts --max-workers=1 --no-isolate` for only the two
Agent App files. That generator does not write any `github` vector.

Ordinary tests compare pinned bytes and client behavior without emitting or writing
vectors. The update script explicitly sets `UPDATE_RELAY_VECTORS=1` and selects the
`generate worker replies` Workers-pool test, observes real
account Durable Object WebSockets and HTTP replies, and writes only the fifteen named files. HTTP cases in
`test/consent.test.ts` traverse real consent routes and DO storage with stubbed GitHub responses.
Server bytes are never
authored by a parallel serializer: the verifier compares the actual message text to
the pinned bytes after the three allowed substitutions. Client cases are each sent
to a real socket and checked for durable acknowledgment or their exact close code.
The source-mismatch fixture is the sole deliberately altered server frame; ordinary
tests compare it with the observed hello after changing only `source`. No client
implementation lives here, so the fixture declares the consumer's required refusal.
Do not regenerate merely to make a failing comparison pass: a wire change requires
coordination with the Plexus client owner first.

At sequence exhaustion, `next_seq` is saturated at 2^53 - 1 to keep the hello within
the declared integer range and the final event deliverable; further ingest fails rather than wrapping. No control
frame ping vector exists: the Workers-pool client exposes only data-message `send`,
so runtime control-frame pong/hibernation is not observed by these tests. No
application auto-response pair is registered.
