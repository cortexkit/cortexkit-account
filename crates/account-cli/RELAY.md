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

`ConnectOptions` contains the booleans `rotate`, `add_repositories` and `restart`, all false by
default, and `saved`: what Service Connections says about the credential in the vault.
`Refused` makes a new one like `rotate` does. `Works` makes none, also on a computer that didn't
make the saved one. `Unknown`, the default, goes by the relay's list and this computer's journal.
The CLI asks for it before every connect.
`Config` supplies the relay and account origins, machine/state paths,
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
`disconnect github-apps` to inspect or remove the connection. Both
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

## One connection for all computers

The vault syncs `relay:github` and `relay:github-apps` to the person's other computers, also
when the record is replaced or removed. So all computers that share their keys use one
credential, whichever computer made it, and one of them at a time watches GitHub. The others
report `not_home` and are healthy. The credential is a child of the account key of the
computer that made it, and ends when that key is removed. Therefore:

- `status` doesn't ask who made the credential or which grant exists if Service Connections
  reports `connected` or `not_home`.
- `disconnect` ends the events of all these computers. It revokes only this computer's own
  credentials.
- `ck account devices remove` looks, after a confirmed decision to remove another computer,
  whether any other credential is live for a source in this vault. It does this even when
  other devices are still being told. If no credential is live, it names the command that
  connects the source again. A failure of this check is silent and never changes the outcome.
  On a supported account service the removal takes one sign-in and can also remove linked
  Connected Devices entries. On an older service, the person signs in and then confirms
  the specific removal in a second sign-in before the command sends DELETE. A pending
  removal does not trigger the reconnect check.
- Removing `this-computer` or its own key ID removes only its account key and keeps the local
  GitHub hint rather than checking other credentials. If no device would be able to approve
  a new one afterward, the command warns and requires a yes in a terminal before it signs.

All six relay route templates are in `relay::ROUTES`: connect, attempt, status,
credential mint, credential revoke and installation unbind. Tests use recorded
service replies without contacting the live relay or vault.

A bound installation without a locally usable live credential resumes local
setup without a new browser attempt. A provisioned connection reuses its
credential and exact Plexus read grant. Read access that Service Connections declares itself
(`ck auth grants --declared`) counts like a grant that somebody made, so no second grant is
made beside it. A `ck-auth` that doesn't know the option counts as "not declared". `--add-repositories` authorizes again
without minting. A rerun after an interrupted connect resumes the saved attempt
and says so. Finish in the original browser tab or use `--restart` to start a new
attempt, also when the connection already works. If an earlier request to add
repositories has ended, plain connect keeps the working connection and the
terminal tells you to use `--add-repositories` for a new request. The terminal
clears the ended attempt after showing that advice; a JSON caller leaves it saved.
Authorization URLs are never saved in `relay.json`, and never appear in
`Progress` events either, so serializing `Progress` values cannot leak the link.
In addition to human `Progress::Message` lines, the library emits typed `Progress`
milestones (`Waiting`, `Resumed`, `Saving`) for stream callers; the text CLI ignores
them, so without `--json` text output is unchanged. If a browser does not open in
text mode, the CLI prints the link once to stdout. With `connect --json` the
program never opens a browser and never writes the URL to stderr: its
`Config::open_browser` callback emits the `link` event on stdout instead (before
`waiting` and before the first poll). Never log that link.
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
reply confirms absence when the recorded parent is the key that obtained the current
request's token, or an earlier key of this computer in the same account: a credential
ends with its key. `GET /v1/machine/keys` tells which keys the account has or had. If it
doesn't list the recorded parent, this computer was in another account then, and that
credential may still work there. Disconnect and connect then finish their work in this
account, drop the id and say so (`old_connection`). If the list can't be read, disconnect
retains the id, attempts cleanup of every other journaled id, and returns an unconfirmed
refusal naming the retained ids. Rotation uses the same not-found rule.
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
Plexus read access, plus at least one installation for `github`. The CLI doesn't give it if
Service Connections reports the saved credential as refused. It does not
confirm whether events are flowing. In text mode, `github` adds a line that names
`--add-repositories` for another GitHub account or an organization. The library's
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

If Plexus has not recorded an event yet, the last event is `not recorded`. With a record in
the vault, `connected` and `not_home` both mean connected; `not_home` adds that another of the
person's computers watches GitHub. Only a missing GitHub installation still needs attention
then. `credential_rejected` says that the saved connection doesn't work any more and names the
connect command. Any
other reported state produces `GitHub needs attention (<message>)`, using
a sentence about that state rather than the account service's socket state. Supported
states are `connected`, `reconnecting`, `not_home`, `no_credential`,
`credential_rejected` and `source_not_served`. A future state remains visible
as `GitHub needs attention (<state>: <message>)` instead of failing decoding.
Plexus's reported state takes precedence over the account service's consumer
socket view.

If Plexus cannot be asked, one additional plain line explains why its status
isn't available. The account-service result is retained, not treated as proof of
Plexus connectivity. A record in the vault is fine then if any credential of the account is
live, also one that another computer made. An older Plexus gets `Plexus status isn't available: Plexus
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

`relay status <source> --json` and `relay disconnect <source> --json` keep printing
one JSON object on standard output, with progress collected in `progress` rather
than streamed. Errors keep the usual nonzero exit code and plain stderr diagnostic.
(`relay unbind` has no `--json` flag.)

`relay connect <source> --json` instead streams one flushed JSON object per stdout
line as `ck account login --pair --json` does. Its last line is `done` or `refused`
(unless stdout itself closes early). It replaces the earlier single connect object.

```text
# connect --json: one flushed JSON object per line
ConnectEvent =
  { event: "link", url: string, sensitive: true } |
  { event: "waiting", for: "github", reason?: string, causes?: Cause[] } |
  { event: "resumed" } |
  { event: "saving" } |
  { event: "done", state: "connected" | "already_connected",
    installations: Installation[], repositories: integer,
    old_connection?: "in_another_account" } |
  { event: "refused", code: ConnectRefusalCode, message: string, causes?: Cause[] }
Cause = { code: string, group: string, started?: "no" | "unknown" | "yes" }

# status / disconnect --json (single object):
Success = { ok: true, outcome: Status | Disconnect, progress: Progress[] }
Failure = { ok: false, error: ConnectRefusalCode, message: string, progress: Progress[] }
Progress = { event: "message", message: string }
Source = "github" | "github-apps"
Installation = {
  installation_id: integer, account_login: string, repository_count: integer,
  binding_gen?: integer
}
Status = {
  source: Source, state: "connected" | "needs_attention" | "not_connected",
  message: string, credential_recorded: boolean, credential_present: boolean,
  credential_live: boolean, live_credential_ids: string[], plexus_grant: boolean,
  installation_count: integer, repository_count: integer,
  installations: Installation[], consumer: Consumer,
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
Disconnect = {
  source: Source, message: string, state: "not_connected",
  installations: Installation[], old_connection?: "in_another_account"
}
```

### `connect --json` stream rules

- **Browser and link:** with `--json` the program never opens a browser and never
  writes the URL to stderr. `link` is written and flushed before the first poll of
  a new attempt. Its URL is one-time and marked `sensitive: true`; never log it.
  Account tokens, relay credentials and machine keys never appear in any line.
- **`waiting` and `reason`:** plain `waiting` (`for: "github"`) follows `link` and
  `resumed`. After a `pending` poll carries a `reason` matching `[a-z_]{1,64}` that
  was not the previous poll's reason, `waiting` carries `reason` too. A person who
  cancels on GitHub stays `pending` with `reason: "missing_code"`: they came back
  without finishing and can open the same `link` again.
- **`causes`:** `waiting` with `reason: "binding_pending"` carries a cause. A
  `refused` event carries a cause when `ck account --causes` lists a matching fact.
  The existing `reason`, `code` and `message` remain unchanged. Other events and
  the status/disconnect objects do not gain this member.
- **`resumed`:** an earlier saved attempt is picked up; no new `link` is emitted
  because its URL is not kept (offer `--restart`). If the saved attempt gets
  `attempt_not_found` from the service, a new attempt starts in the same run and
  emits `link` and `waiting` when there is no working connection. Otherwise plain
  connect ends with `done` (`already_connected`) and no new `link`.
- **`saving`:** emitted right before minting/storing the relay credential in the
  vault. Omitted when the existing vault credential is reused (for example
  `already_connected` or `--add-repositories` with a live vault credential). A credential
  that the relay refuses is replaced, so `saving` is emitted then.
- **`done`:** `installations` uses the outcome's `installations` members.
  `repositories` is the total repository count across those installations — the
  same number `relay status --json` reports as `outcome.repository_count`, computed
  from the installation replies without an extra call. `old_connection` is there only if this
  computer made a connection earlier that this account can't end. `in_another_account` means
  that it may still work in another CortexKit account, until this computer is removed there.
  It is reported once.
- **`refused`:** `message` is the text a person sees today (`relay::Error` display,
  keeping its line break escaped as `\n` and stripping other control characters).
  Exit code is today's: 5 for `account_deleted`, 6 for `account_deletion_pending`,
  1 otherwise. `account_login_required` comes from `no_session` (this computer is
  not signed in / enrolled); the app offers `ck account login`. For `github-apps`,
  there is no browser step: `saving` (if storing) then `done`/`refused`.
- **Signals and pipes:** Ctrl-C and SIGTERM terminate the process by default
  disposition, as in pair login. The attempt was saved in `relay.json` before
  `link`, so a later run resumes it (`--restart` abandons it). Closed stdin is
  never read and does not interrupt the attempt. Closed stdout on any line ends
  the process immediately with exit code 1 and no panic or stderr output.

`status` lets the app read `outcome.state` (`connected`, `needs_attention`,
`not_connected`) and `outcome.installations`; `needs_attention` means part of the
connection needs attention. After a successful `disconnect`, `outcome.state` is
`not_connected` and `outcome.installations` lists the GitHub installations that
still exist on GitHub. Neither this computer nor the ones that share their keys with it
receive their events any more (disconnect does not uninstall GitHub Apps). All pre-existing members of `status` and
`disconnect` objects are unchanged.

### `connect --json` refusal codes

All 38 codes (also listed in the `src/relay_connect_output.rs` module comment and
`relay connect --help`, pinned by tests): `account_deleted`,
`account_deletion_pending`, `account_inactive`, `account_login_required`,
`account_status_unavailable`, `account_unavailable`,
`add_repositories_unsupported`, `attempt_not_found`, `auth_unavailable`,
`binding_pending`, `busy`, `cleanup_unconfirmed`, `consent_unavailable`,
`credential_configuration`, `credential_limit`, `credential_unconfirmed`, `declined`,
`exchange_disabled`, `expired`, `github_not_linked`, `github_unavailable`,
`helper_error`, `installation_not_authorized`, `invalid_response`,
`machine_error`, `mint_unconfirmed`, `missing_credentials`, `relay_refused`,
`relay_security_unavailable`, `resume_login`, `state_error`, `timed_out`,
`transport_error`, `unauthorized`, `unknown_source`, `unsafe_url`,
`unsupported_source`, `vault_error`.

`refused`/`retryable`/`attempt_ended` errors use their `reason` as the code when it
is one of the known relay reasons above (including `installation_not_authorized`,
which tells a non-owner of a GitHub organization to ask one of its owners to
connect it); an unknown reason becomes `relay_refused`. `Vault` and `Payload` use
`vault_error`, `Cleanup` and `GithubAppsCleanup` use `cleanup_unconfirmed`, and
Windows `LocalAppDataUnavailable` uses `state_error`, so the code list is the same
on every platform.

The `error` of a failed `status` or `disconnect` is one of the same codes, and its
`message` is always the plain user-facing `Display` text. Status outcomes include all live
credential ids reported for the account in `live_credential_ids`; when more than
one is live, text progress also lists them for cleanup diagnostics. These ids are
identifiers, not bearer credentials. Status and disconnect outcomes omit credential
ids; attempt ids and secret payloads never appear in them. Refusal reasons and
messages redact the current request's bearer. Consumer timestamps retain the wire's
RFC 3339 UTC millisecond representation.

`plexus` is always present in CLI status JSON. Library-only `Relay::status`
outcomes omit it until merged with `with_plexus`.

Recorded examples of every connect stream case plus the `status`/`disconnect`
single-object replies are in `tests/fixtures/relay-connect-json-v1.1/` (real runs
checked byte-for-byte by `recorded_samples_match_real_cli_runs`). Example
`already-connected.jsonl` line:

```json
{"event":"done","installations":[{"account_login":"example-org","installation_id":123,"repository_count":3}],"repositories":3,"state":"already_connected"}
```

Example `status` `--json` shape (see `status-connected.json` in that fixture set for a
real complete single-line object):

```json
{"ok":true,"outcome":{"source":"github","state":"connected","installation_count":1,"repository_count":3,"installations":[{"installation_id":123,"account_login":"example-org","repository_count":3}]},"progress":[]}
```
(The abbreviated example above omits the other `Status` members listed earlier for
brevity; `status-connected.json` has the complete real object with two installations.)

## Exact help text

Captured from a `test-seam` binary by `cli_help_and_json_outcome_are_machine_readable`.
Release help omits `--base-url` and `--relay-base-url`.

### `ck account relay --help`

```text
Connect a relay event source, check its status, or disconnect it

Usage: ck account relay [OPTIONS] <COMMAND>

Commands:
  connect     Connect a relay event source to your computers
  status      Show whether events from a relay source can reach your computers
  disconnect  Disconnect a relay event source from your computers without uninstalling any GitHub Apps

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
Connect a relay event source to your computers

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
Show whether events from a relay source can reach your computers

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
Disconnect a relay event source from your computers without uninstalling any GitHub Apps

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
