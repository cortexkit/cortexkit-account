# GitHub relay integration

The reusable operation is in `cortexkit_account_cli::relay`, not the CLI entry
point. A desktop app can call the library directly to connect GitHub:

```rust,ignore
let relay = Relay::new(Config::from_env()?)?;
let outcome = relay.connect("github", ConnectOptions::default(), |event| {
    // Send typed progress events to the desktop UI.
}).await?;
```

Public operation signatures:

```rust,ignore
pub fn Relay::new(config: Config) -> Result<Relay, Error>;
pub async fn Relay::connect(
    &self, source: &str, options: ConnectOptions, progress: impl FnMut(Progress),
) -> Result<ConnectOutcome, Error>;
pub async fn Relay::status(
    &self, source: &str, progress: impl FnMut(Progress),
) -> Result<StatusOutcome, Error>;
pub async fn Relay::disconnect(
    &self, source: &str, progress: impl FnMut(Progress),
) -> Result<DisconnectOutcome, Error>;
pub async fn Relay::unbind(
    &self, installation_id: u64, paste: bool, no_browser: bool,
) -> Result<(), Error>;
pub fn StatusOutcome::with_consumer(self, consumer: Consumer) -> StatusOutcome;
pub fn StatusOutcome::with_plexus(self, status: plexus_relay::Status) -> StatusOutcome;
```

`ConnectOptions` contains `rotate`, `add_repositories` and `restart` booleans, all false
by default. `Config` supplies the relay and account origins, machine/state paths,
poll interval, poll timeout and a browser callback. Defaults are
`https://hooks.cortexkit.io`, `https://account.cortexkit.io`, non-secret `machine.json`, adjacent
`relay.json`, two seconds and fifteen minutes. The CLI runs the checked `ck-auth` binary
beside the installed `ck-account` and sends relay credentials on stdin, not through a file.
The browser callback uses the existing platform opener without printing.
Only `test-seam` builds support `--relay-base-url`, `--base-url`, `CK_AUTH_BIN`,
or loopback HTTP. A browser link must point to GitHub over
HTTPS or to the configured relay origin.

Use `ck account relay connect github-apps` to provision the relay credential
for agent GitHub App events. There is no browser authorization or installation
binding for this source. The credential lives at `relay:github-apps` with an
exact `read` grant for `reserved:plexus`. Use `status github-apps` and
`disconnect github-apps` to inspect or remove this machine's connection. Both
sources support `--rotate`; `--add-repositories` and `--restart` apply only to
GitHub installation authorization. A `github-apps` status reply without a
`credentials` array stops credential provisioning rather than minting blindly.

Every ordinary command obtains a worker JWT by vault-signed machine possession
proof. No human JWT file is read, and tokens are never persisted. Relay credential
mint additionally requires an account-audience worker exchange and a signed
one-use relay permit. A mid-poll unauthorized response preserves the
attempt id and RFC 3339 expiry. Rerunning connect obtains a new token and resumes that attempt;
expired or unretained attempts start fresh. Required reply fields, including
nullable fields, are decoded strictly in `src/relay_wire.rs`. Status replies
tolerate unknown fields from newer relays. The CortexKit webhook relay's account-facing API uses numeric
GitHub installation ids, UTC millisecond timestamps and a nested consumer socket
status. These shapes are pinned in that module rather than inferred by callers.

All six relay route templates are in `relay::ROUTES`: connect, attempt, status,
credential mint, credential revoke and installation unbind. Tests use recorded
service replies without contacting the live relay or vault.

A bound installation without a locally usable live credential resumes local
setup without a new browser attempt. A provisioned connection reuses its
credential and exact Plexus read grant. `--add-repositories` authorizes again
without minting. A rerun after an interrupted connect resumes the saved attempt
and says so. Finish in the original browser tab or use `--restart` to start a new
attempt. Authorization URLs are not saved or included in progress. If a browser
does not open, the CLI prints the link once; with `--json` that line goes to
stderr so the JSON stays free of authorization URLs. Do not retain the link in logs.
`--rotate` replaces the vault payload before revoking the old
recorded id. Local state journals owned ids before calling ck-auth so failed
cleanup can be retried by disconnect; the current id changes only after put
succeeds. The state lock is an OS advisory lock, released even after a crash.
Before the mint POST, state also journals its request id and parent machine key id.
A lost or malformed reply keeps that indeterminate entry: neither another mint nor
a successful disconnect is allowed until ownership and cleanup can be confirmed.
An explicit mint refusal clears the entry. Automatic reconciliation requires an
account-service contract that reports authoritative child ownership; the current
account-wide status ids are not sufficient. This recovery needs the account service,
not a permit replay or deletion of unknown ids. `ck account relay status` remains
available to check the reported connection state.
Each newly journaled credential id also records its parent machine key id in
`parent_key_ids`; older string-id journals remain readable with unknown parentage.
Disconnect never revokes a credential id belonging to another machine. A not-found
reply confirms absence only when the recorded parent matches the key that obtained
the current request's token. Otherwise disconnect retains that id, attempts cleanup
of every other journaled id, and returns an unconfirmed refusal naming the retained
ids. Rotation uses the same parent-bound not-found rule.
It never unbinds installations. The separate `relay unbind <installation_id>`
reads the authoritative binding generation and performs a fresh human step-up,
using a per-ceremony signing key generated only in memory to prove possession of
the browser's completion code without enrolling another machine key. Its private
key is wiped on drop; the ceremony never mints or removes a vault key. It sends a
bodyless DELETE with the human bearer and `CK-Step-Up` attestation. Missing
generation refuses before login. A `revocation_fence` means the installation
changed: it is reported once, never retried with the old attestation. Unbinding
affects every machine; incoming unbound events drop, not pause.

Connect's already-connected result confirms a live credential in the vault and
a Plexus vault grant, plus at least one installation for `github`. It does not
confirm whether events are flowing. The library's
`Relay::status` also includes the account service's consumer socket view;
`with_consumer` can replace that snapshot without a bus call.

## `ck account relay status [SOURCE]`

The CLI additionally asks Plexus itself whether events are flowing for the
selected source, which defaults to `github`. Installation lines are shown only
for `github`. A connected Plexus adds an absolute RFC 3339 timestamp, for example:

```text
Plexus: connected (last event 2026-10-08T21:00:00Z)
GitHub: connected (3 repositories)
```

If Plexus has not recorded an event yet, the last event is `not recorded`. Any
other reported state produces `GitHub needs attention (<message>)`, using
Plexus's own sentence rather than the account service's socket state. Supported
states are `connected`, `reconnecting`, `not_home`, `no_credential`,
`credential_rejected` and `source_not_served`. A future state remains visible
as `GitHub needs attention (<state>: <message>)` instead of failing decoding.
Plexus's reported state takes precedence over the account service's consumer
socket view; provisioning checks still apply to a connected result.

If Plexus cannot be asked, one additional plain line explains why its status
isn't available. The account-service result is retained, not treated as proof of
Plexus connectivity. An older Plexus gets `Plexus status isn't available: Plexus
doesn't report relay status yet`. A malformed reply gets `Plexus status isn't
available: Plexus sent an unreadable status`. Bus failures, a stopped Plexus and
timeouts are also non-fatal: a successfully checked relay credential still exits
0, and JSON still has `ok: true`.

The adapter uses the published `subc-transport` 0.14 and `subc-protocol` 0.33
libraries for discovery, authentication and frame I/O, with `subc-control` 0.33
for typed route-open messages. This keeps a one-shot operator call small without
an SDK reconnect loop or inheriting a parent module's launch identity (its
`SUBC_MODULE_ID` and `SUBC_LAUNCH_NONCE` environment variables).
`connection_file::discover` uses the shared connection-file lookup,
including `SUBC_CONNECTION_FILE`. The CLI opens Plexus's
management surface as a direct caller and sends exactly one `relay.status`
request with `{}` params. One three-second deadline covers connection,
authentication, route opening and the reply. No envelope bytes or authentication
handshake are encoded by the CLI.

Plexus replies are decoded only in `src/plexus_relay.rs`. Required fields,
including nullable `last_event_at`, must be present and correctly typed. RFC 3339
timestamps retain their offset and precision; unknown fields are tolerated.
Relay and Plexus use CLI-owned messages for refusals and consumer status. An
unrecognized Plexus state is reported as `unknown`, not as server-supplied text.

## CLI JSON schema

All three verbs accept `--json`. Standard output contains one JSON object, with
progress collected rather than printed. Errors retain the usual nonzero exit
and plain stderr diagnostic.

```text
Success = { ok: true, outcome: Connect | Status | Disconnect, progress: Progress[] }
Failure = { ok: false, error: Error, message: string, progress: Progress[] }
Progress = { event: "message", message: string }
Source = "github" | "github-apps"
Connect = {
  source: Source, state: "connected" | "already_connected", message: string,
  installation_count: integer, repository_count: integer,
  installations: Installation[]
}
Installation = {
  installation_id: integer, account_login: string, repository_count: integer,
  binding_gen?: integer
}
Status = {
  source: Source, state: "connected" | "needs_attention" | "not_connected",
  message: string, credential_recorded: boolean, credential_present: boolean,
  credential_live: boolean, live_credential_ids: string[], plexus_grant: boolean,
  installation_count: integer, repository_count: integer, consumer: Consumer,
  plexus: PlexusStatus
}
PlexusStatus = {
  availability: "reported", source: Source,
  state: "connected" | "reconnecting" | "not_home" | "no_credential"
    | "credential_rejected" | "source_not_served" | "unknown",
  last_event_at: RFC3339 | null, message: string | null
} | {
  availability: "unavailable", reason: "bus_unreachable" | "not_running"
    | "starting" | "unknown_method" | "timed_out" | "unreadable" | "request_failed",
  message: string
}
Consumer = {
  connected: boolean, connected_at: RFC3339 | null,
  last_close: { code: integer, reason: string, at: RFC3339 } | null
}
Disconnect = { source: Source, message: string }
Error = { error: ErrorKind, ...variant_fields }
ErrorKind = "no_session" | "unauthorized" | "machine" | "refused" | "retryable"
          | "transport" | "invalid_response" | "state" | "auth_unavailable"
          | "helper" | "vault" | "payload" | "unsafe_url" | "cleanup" | "busy"
          | "resume_login" | "timed_out" | "attempt_ended" | "unsupported"
          | "missing_credentials" | "add_repositories_unsupported" | "github_apps_cleanup"
```

`refused`, `retryable`, and `attempt_ended` carry `reason` and `message`.
`machine`, `helper`, `vault`, `cleanup` and `github_apps_cleanup` carry `message`;
`unsupported` carries `source_name`.
Other error variants have only the discriminant. The envelope's `message` is
always the plain user-facing `Display` text. Status outcomes include all live
credential ids reported for the account in `live_credential_ids`; when more than
one is live, text progress also lists them for cleanup diagnostics. These ids are
identifiers, not bearer credentials. Connect and disconnect outcomes omit credential
ids; attempt ids and secret payloads never appear in outcomes. Refusal reasons and
messages redact the current request's bearer. Consumer timestamps retain the wire's
RFC 3339 UTC millisecond representation.

`plexus` is always present in CLI status JSON. Library-only `Relay::status`
outcomes omit it until merged with `with_plexus`.

Example already-connected JSON from the offline CLI test:

```json
{"ok":true,"outcome":{"source":"github","state":"already_connected","message":"Already connected GitHub: example-org (3 repositories)","installation_count":1,"repository_count":3,"installations":[{"installation_id":123,"account_login":"example-org","repository_count":3}]},"progress":[]}
```

## Exact help text

Captured from a `test-seam` binary by `cli_help_and_json_outcome_are_machine_readable`.
Release help omits `--base-url` and `--relay-base-url`.

### `ck account relay --help`

```text
Connect a relay event source, check its status, or disconnect it

Usage: ck account relay [OPTIONS] <COMMAND>

Commands:
  connect     Connect a relay event source to this machine
  status      Show whether events from a relay source can reach this machine
  disconnect  Disconnect a relay event source from this machine without uninstalling any GitHub Apps

Options:
      --base-url <BASE_URL>
          Account-service origin. HTTP is accepted only on loopback for tests [default: https://account.cortexkit.io]
      --relay-base-url <RELAY_BASE_URL>
          Webhook relay origin. HTTP is accepted only on loopback for tests [default: https://hooks.cortexkit.io]
      --no-browser
          Print browser URLs instead of attempting to open them
  -h, --help
          Print help
```

### `ck account relay connect --help`

```text
Connect a relay event source to this machine

Usage: ck account relay connect [OPTIONS] <SOURCE>

Arguments:
  <SOURCE>  Event source: github or github-apps

Options:
      --base-url <BASE_URL>
          Account-service origin. HTTP is accepted only on loopback for tests [default: https://account.cortexkit.io]
      --rotate
          Replace this machine's credential, then revoke its previous credential
      --add-repositories
          Open GitHub authorization even when already connected (github only)
      --relay-base-url <RELAY_BASE_URL>
          Webhook relay origin. HTTP is accepted only on loopback for tests [default: https://hooks.cortexkit.io]
      --no-browser
          Print browser URLs instead of attempting to open them
      --restart
          Abandon an unfinished GitHub authorization and start a new one (github only)
      --json
          Emit a machine-readable outcome instead of progress lines
  -h, --help
          Print help
```

### `ck account relay status --help`

```text
Show whether events from a relay source can reach this machine

Usage: ck account relay status [OPTIONS] [SOURCE]

Arguments:
  [SOURCE]  Event source: github or github-apps [default: github]

Options:
      --base-url <BASE_URL>
          Account-service origin. HTTP is accepted only on loopback for tests [default: https://account.cortexkit.io]
      --json
          Emit a machine-readable outcome instead of progress lines
      --relay-base-url <RELAY_BASE_URL>
          Webhook relay origin. HTTP is accepted only on loopback for tests [default: https://hooks.cortexkit.io]
      --no-browser
          Print browser URLs instead of attempting to open them
  -h, --help
          Print help
```

### `ck account relay disconnect --help`

```text
Disconnect a relay event source from this machine without uninstalling any GitHub Apps

Usage: ck account relay disconnect [OPTIONS] <SOURCE>

Arguments:
  <SOURCE>  Event source: github or github-apps

Options:
      --base-url <BASE_URL>
          Account-service origin. HTTP is accepted only on loopback for tests [default: https://account.cortexkit.io]
      --json
          Emit a machine-readable outcome instead of progress lines
      --relay-base-url <RELAY_BASE_URL>
          Webhook relay origin. HTTP is accepted only on loopback for tests [default: https://hooks.cortexkit.io]
      --no-browser
          Print browser URLs instead of attempting to open them
  -h, --help
          Print help
```

## Actual offline run transcript

Captured by `cli_connect_prints_actual_sample_transcript_without_secrets`. The
fake service reports pending on the first poll, then connected on the second.
`--no-browser` exercises the fallback without opening any real page.

```text
$ ck account --no-browser relay connect github
Connect GitHub: opening GitHub authorization...
Open this URL manually: <one-time GitHub authorization URL>
Saving this machine's relay credential in the vault...
Granting Plexus read access to the relay credential...
Connected GitHub: cortexkit (3 repositories)
```

## Verification

All Rust gates ran on the Linux runner with Cargo 1.99.0, Rust 1.99.0,
Clippy 0.1.99 and rustfmt 1.10.0. `cargo fetch --locked` succeeded; adding the
explicit library target changed no dependency or lockfile.

- `cargo test --locked -p cortexkit-account-cli`: 47 tests passed, including
  26 relay integration tests, with no real relay or vault access.
- `cargo clippy --locked --all-targets -- -D warnings`: passed for the one
  workspace package (library, binary and two integration-test targets).
- `cargo fmt --check`: passed.
- The workspace gates with the `test-seam` feature (format, clippy and
  `cargo test --workspace --features test-seam`): passed, 48 tests.

Two temporary mutations exercised the guards. The live state was staged first,
then each mutated source diff was captured, run and restored from that staged
content; the unstaged diff was empty after each restore.

1. Minting before the GitHub authorization check made
   `github_not_linked_stops_before_mint` fail. The fake service saw
   `POST /v1/relay/github/credentials HTTP/1.1` where it expected
   `POST /v1/relay/github/connect HTTP/1.1`. The accompanying
   `unknown_source_is_refused_without_http_or_vault` remained green.
2. Removing the revoke on failed put made
   `put_failure_revokes_new_credential` fail with
   `newly minted credential was not revoked after put failed`. The accompanying
   `already_connected_never_mints_or_opens_browser` remained green.

The mint-before-authorization and skipped-rollback mutations were removed before
the workspace gates passed. Payload
file permissions are asserted by the fake ck-auth process while put runs, and
post-operation tests check that the paths no longer exist. Fake put deliberately
prints the credential to stdout and echoes it in failure stderr, so suppression
and redaction are tested rather than assumed. Grant fixtures follow the actual
claustrum renderer, including its date/time pair and the distinction between
category and exact selectors; malformed rows fail closed.
