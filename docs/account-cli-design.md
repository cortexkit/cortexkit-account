# `ck account` CLI and Secure Account-Link Design

The original human-token `login` interface was superseded by machine enrollment.
The account-link protocol below retains its original design context.

## 1. Goal

Provide a first-party native `ck account` CLI for CortexKit human identity. It replaces hand-written login scripts, writes short-lived CortexKit account JWTs safely to files, and orchestrates one sender-constrained account merge at a time.

The account service remains the only provider-token holder. The CLI receives only CortexKit artifacts.

## 2. Binary and ownership

- Binary: `ck-account`; the fleet dispatcher exposes `ck account` by executing `ck-<domain>` from `PATH`.
- Owner: `cortexkit-account`, never the provider-credential vault.
- Implementation: native Rust crate `crates/account-cli` in a root Cargo workspace.
- Install: see the README for signed releases. The macOS program is Developer ID signed and its ZIP is notarized by Apple. The `ck` dispatcher discovers the binary on `PATH`.
- CI: Rust format, clippy, tests and a release-build install smoke.

A Node wrapper is rejected because the command must work outside a configured mise shell and project checkout.

## 3. Machine login and explicit human tokens

```text
ck account login [--method github|google|apple|passkey|email] [--paste]
                 [--no-browser] [--base-url URL]
                 [--pair [--resume] [--json [--signed-in | --sign-in]] | --no-pair]
ck account login --pair --json --new [--name NAME]
ck account login --methods [--new]
ck account human-token [--method github|google|email|apple|passkey]
                       [--email ADDRESS] --output PATH
                       [--signin-context-output PATH]
                       [--no-browser] [--base-url URL]
```

- `login --methods` prints one JSON line and exits 0. It uses no network, vault, or state files,
  and cannot be combined with any other login option but `--new`. The lists are in menu order:
  `{"v":1,"computer":["github","google","apple","passkey","email"],"confirm":["github","google","apple","passkey"]}`.
  They describe the CLI version, not the methods available on any particular account.
- `login --methods --new` prints the same line, with `"new_computer":1` if a new computer may show a
  code (`login --pair --json --new`) that works for everybody. It asks `GET /v1/adds` of the account
  service for that, for at most two seconds and without a credential, and only the answer `on` counts.
  A new computer is in no account, so a person whose account doesn't have this way would learn it only
  after scanning. `CK_ACCOUNT_ADD_TRIAL=1` also takes `some`, for our trials.
  This is an option of its own because apps wait only a second for the plain line.
  An older CLI reports a usage error, which is how an app can detect that it lacks this probe.
- `login` defaults to GitHub, enrolls or recovers a persistent vault-backed machine key,
  and waits for device approval when necessary. It does not write a human JWT or accept
  `--email`, `--register-passkey`, or `--output`. By default, the browser returns its
  single-use completion code to the CLI's numeric loopback listener; `--paste` instead
  asks the person to paste that code. A printed loopback link must be opened on this computer;
  use `--paste` to open it on another device. On Linux without a graphical display, terminal login
  acts as if both `--no-browser` and `--paste` were set. It prints the link without waiting
  for Enter. If the service confirms that an earlier request was cancelled, the command
  stops. Run it again to sign in after any waiting period set by the service.
- After a cancellation, decline, or refusal asking this computer to wait, a terminal login
  warns before it makes a new sign-in link and asks whether to continue. The reminder is advisory:
  an explicitly different account ID, a pending request being resumed, or a noninteractive or
  JSON login does not ask. The service still decides whether the computer can join.
- In a terminal (stdin and stdout), a new sign-in asks two questions after the checks of
  this computer's saved state and before any new vault key, Connected Devices staging step,
  enrollment request or browser launch: first "Open browser here" or
  "Show link to copy", then GitHub, Google, Apple, Passkey or Email. Email can add a computer
  only if the account asks one of its devices for approval. The CLI does not know this before
  sign-in; the browser explains any refusal. A computer added by email waits for approval. If
  nobody answers, it gets in after 48 hours, or up to 7 days, as determined by the service.
  The copied link uses `--no-browser --paste` behaviour, and before it starts the CLI explains
  checking the comparison phrase, typing the terminal user code into the page, and pasting
  the completion code back into the original terminal. Choosing "Open browser here" opens
  the browser without a second "Press Enter" prompt. `--paste` or `--no-browser` skips the
  first question with its usual meaning, and `--method` skips the second. At either menu, an empty
  answer, end of input or an unlisted number cancels without starting a new enrollment. At the
  completion code prompt a blank line stops the current sign-in without sending a code. Resuming a pending
  request and an already enrolled computer ask nothing. Without a terminal, and with
  `--pair --json`, nothing is asked and GitHub stays the default. A new sign-in then needs
  `--account`, `--signed-in` or `--sign-in`, and without them it is refused before any link is made.
- A terminal sign-in whose browser this program opened asks nothing afterwards. It says who
  signed in and that this computer joins that account. Other users of this computer can read the
  arguments of the browser's process, and with the real sign-in address one of them could sign
  this computer in to his own account. So the browser gets only `http://127.0.0.1:<port>/open/<secret>`,
  which the loopback listener serves:
  - The first request gets a redirect to the sign-in page and a cookie. A repeat with the cookie,
    for example a reload, gets the same.
  - A request with the secret but without the cookie comes from a second browser. It ends the
    sign-in, and no result is accepted any more. A wrong secret, a HEAD request or an open
    connection without a request changes nothing.
  - A result is accepted 10 seconds after the address was handed out at the earliest. Until then
    the listener goes on answering, so that a slower browser of the owner still comes second.

  What is left: another user can ask for the address first and finish a sign-in while the owner's
  browser doesn't ask for it at all, or only after those 10 seconds. The account that the
  terminal or the app shows is then the only sign of it. `ck account status` shows it later, too.
- The question "Join this computer to this account?" stays for a code from `--paste`, for
  `--no-browser`, for a browser that couldn't be started (the real address is on the screen then),
  and for a computer whose saved record names another account. That record can also name an
  account that this computer only asked to join.
- After a sign-in the listener sends the browser to `/signed-in` on the account service, and to
  `/sign-in-stopped` if the person ended the sign-in in the browser. The start asks for that
  answer with `accepts_decline: true`, which only an account service that knows this member
  accepts. The confirmation of a removal or of a relay change keeps its own pages here.
- After the menus, terminal `login` can offer to join Connected Devices in the same sign-in.
  It asks only for a new sign-in and if a read-only `join status` check within three seconds
  confirms Connected Devices is not joined and no request is waiting. Enter or yes does the
  same as `--pair`; no keeps the login plain. `--no-pair` skips the question and conflicts with
  `--pair`. If setting up an offered pair fails before the account sign-in request is sent,
  login explains why, drops any staged keys, and goes on with a plain login.
- After a browser sign-in that also connects this computer, a terminal login shows who signed in and the previous account,
  if different. If Connected Devices says it will ask about keeping shared permissions, its
  question replaces the account CLI's join question. The answer is required before the CLI
  sends signed completion. Otherwise the account CLI asks its usual question, if one is needed. An explicit
  `--account` already names the intended account and does not use this check.
- `--pair` on a computer whose Connected Devices is in an account already adds only the account
  key, if Connected Devices names its account and the person signs in to the same one. Otherwise
  it stops with exit code 3 and nothing is registered or saved.
  `crates/account-cli/tests/fixtures/login-pair-account-key-v1` holds recorded runs.
- `--pair` on a computer that has only its account key says `done` only if Connected Devices is in
  the same account. In a terminal it can sign in Connected Devices separately, without changing
  the account key. With Credential Vault 0.9.0 or later, the computer can approve its own pending
  Connected Devices request: the account's request must match the ID and comparison code reported
  by Connected Devices here, and the vault asks the person before signing. If approval can't be
  given here, the person can still wait. Only `join status` can confirm that Connected Devices has
  joined. Without a terminal or with `--json`, login doesn't sign in or approve the missing half.
- `--resume`, only with `--pair`, goes on with a request this computer already made and never
  starts a sign-in. Without one it refuses with `nothing_to_resume`.
- While a request for the account key alone waits, human `login` (including a resumed wait)
  and `status` show `ck callosum devices approve join <enrollment-id>` on its own line before
  the automatic-activation time, but only if plain `ck callosum join status` reports `active`
  and names the same account. That command lets the person verify on this computer; `ck account`
  never runs the approval. If the bounded status read fails or cannot confirm the same account,
  the wait text is unchanged. Pairs waiting for both halves, ended or approved requests, and
  JSON output do not get the hint.
- `--signed-in`, only with `--pair --json` and never with `--account`, is for an app that has
  just signed the person in. It reads `{account, account_jwt, signin_context}` as one line of
  JSON from stdin (at most 16 KiB, within 10 seconds) and adds the account's first computer
  with that sign-in. On an account that has or had a computer the run goes on in the browser
  for the same account. `ck account login --help` describes the lines and refusal codes, and
  `crates/account-cli/tests/fixtures/login-pair-signed-in-v1` holds recorded runs.
- `--sign-in`, only with `--pair --json`, is for an app in which the person signs in with the
  browser without naming the account before. It conflicts with `--account`, `--signed-in`,
  `--resume`, `--paste` and `--no-pair`. The `link` line has the one-time address as `open`, and
  the app opens that one. After the browser part, `signed_in` says who signed in, and nobody is
  asked. A sign-in that came without `open` ends with `join_not_confirmed`. If Connected Devices
  is in another account than the sign-in, the run ends with `in_other_account` before anything is
  registered. A saved record of an account that this computer isn't in stops nobody. A computer
  whose account key works gets `done` with its account at once, without a sign-in.
  `crates/account-cli/tests/fixtures/login-pair-sign-in-json-v1` holds recorded runs.
- `--new`, only with `--pair --json`, adds this computer with a code that another device of the
  person scans. See "Adding a computer with a code" below.
- Machine metadata and the owner-only pending enrollment token live under
  `$XDG_STATE_HOME/cortexkit/account/`, else `~/.local/state/cortexkit/account/`.
  Ordinary commands never silently fall back to a saved human JWT.
  The local wait reminder is in a separate owner-only `enrollment-cooldown.json`, not in
  `machine.json`. Successful login to the noted account or expiry discards the reminder. An
  unreadable reminder or one more than 48 hours ahead is also discarded.
  Pending tokens are bound to their issuing account-service origin and are not sent
  to another `--base-url`. Older records without an origin must be recovered by
  `login` with the enrolling machine key, rather than reusing an unbound bearer.
- `human-token` defaults to GitHub and explicitly writes a short-lived human token to the required `--output`.
  Its optional sign-in context is bound to that token, expires after five minutes, and
  must use a distinct output path. JWTs are never printed; `--output -` refuses.
- No supported CLI command exposes passkey registration. Passkey authentication uses
  an existing passkey through the account service's browser page.
- Output traverses every path component with descriptor-relative `openat(..., O_NOFOLLOW)`, creates missing directories as 0700 without chmodding existing ancestors, and writes through a same-directory 0600 temporary file followed by file sync, atomic `renameat`, and parent-directory sync. Symlink ancestors, parent traversal, foreign destinations, and non-regular destinations refuse.
- The initial binary supports macOS and Linux only. Other targets fail at compilation, before an authentication ceremony can begin. Windows remains disabled until native browser launch and ACL-equivalent secret persistence are implemented and tested.

Human-token and account-link authentication drivers (not machine enrollment):

1. GitHub/Google: `/v1/login/start`, then `/v1/login/poll`, respecting initial interval and every `retry_after`. GitHub uses a GitHub App user token, which does not use OAuth scopes. The App registration carries **Email addresses: Read-only**, allowing link ceremonies to fetch the verified primary address required for explicit merge confirmation.
2. Email: `/v1/login/email/start`, prompt code, `/v1/login/verify`.
3. Apple: `/v1/login/apple/start`, browser, paste code, verify with the CLI-held handle.
4. Passkey: `/v1/login/passkey/prepare` returns a CLI-held handle and fragment URL; the page runs the fixed mode and displays only the code.

Browser-open failure is non-terminal. Every server-returned browser URL is origin- and path-pinned before display or launch: GitHub and Google device pages, Apple's authorization endpoint, or the account service's own passkey page with the exact prepared-handle fragment. Production requires HTTPS; only the account-service base URL may use HTTP on loopback during tests.

### Computer names

Both lists and removal lookup ask for `GET /v1/machine/keys?linked=1`. On HTTP
400 or 404 they retry once without the query. The CLI asks the local
`ck callosum devices list --json` only when a key has a recognized link. It
matches `linked.device_id` to `public_key`, never to a name or fingerprint.
The helper is read-only and has a two-second limit. If it fails or cannot report
a name, only the account name is known. Two different names for one public key
also count as unknown. Both names are cleaned before display or comparison.

The text list shows the Connected Devices name first, with the account name in
parentheses if it differs: `Beech (host-name)`. Removal notices use the same
names when their account key is in the list and the Connected Devices name is known.
Text status uses the same display when its existing key reply includes the link.

### Adding a computer with a code

`ck account login --pair --json --new` needs no sign-in and no browser. It is for a page that an app
or `ck setup` draws, and never prompts. `new_computer.rs` runs it; the help page lists its lines, and
`crates/account-cli/tests/fixtures/login-pair-new-computer-v1` holds recorded runs.

- **Division of work.** Connected Devices holds the secrets of the exchange and runs it in the steps
  `ck callosum join new-…`, with JSON on stdin and stdout. The account CLI draws the request's ID and
  its bearer, talks to the account service (`/v1/adds`), and carries five opaque messages. It sees
  only the digits and the QR text, writes them in the `add` line and wipes them.
- **Codes.** A code lives ten minutes. A new one replaces it 15 seconds before its end, counted with
  a monotonic clock from the time of the request, unless a device has taken it. A wrong code or an
  exchange that broke off also gives a new code. Connected Devices counts them and can refuse more.
- **The last message.** The other device approves only after this computer's last message. The run is
  saved in `enrollment.json` before that message leaves. An end of the program before then withdraws
  the request and leaves nothing. A later run sends the saved message again if needed, and asks the
  service what became of the request. A lost reply is always recovered with the same bytes.
- **`enrollment.json` in two forms.** With such a run it is `{"new_computer":{…},"sign_in":{…}}`, where
  `sign_in` is a sign-in that waits, if there is one. Otherwise it is that sign-in alone, as before.
  Each side changes only its own part, in one step under the folder's lock. An older `ck account`
  refuses the new form as unreadable.
- **Connected Devices** stores the approval too, and makes no new code while it has one. Only
  `join new-stop` with `ended: true` drops it, and only after the service called the request declined,
  ended or gone, or confirmed that it was withdrawn. A missing answer never counts as that.
- **The account.** The service and the approving device each name it. If they differ, nothing is
  joined.
- **The join.** The service's approval carries what a completed sign-in gives a computer, so the
  registration, both halves and their recovery are those of `--pair`.
- **Another network.** This computer then has to wait. The service holds the credentials back, and
  only their absence decides that, never the clock here. The run ends with `done`. The credential
  vault runs `ck account login --finish` while `enrollment.json` exists: `waiting` with
  `by_itself_at_ms` before the time, then it joins. `login --pair --resume` does the same for a
  person. If the approval was taken back, `--finish` says `cancelled`, the run is dropped and nothing
  joins. `ck account status` shows the wait in `joining`.
- **Accepting.** Somebody else could have scanned the screen first. So the computer connects with
  nobody until `ck account devices accept` is run on it, after the page has named the account and the
  device. Until then `new-computer.json`, without any secret, keeps what that page says. Until then,
  too, `ck account status` says so, and `ck account status --json` has `added_not_used`:
  `by`, the name of the device that allowed this computer, and `at_ms`, when this computer heard of
  it (each can be `null`), and `by_fingerprint` if it is known. `ck account login --pair --json
  --new` shows the page again.
- **A waiting sign-in** of this computer doesn't stop a code and isn't withdrawn. It stays in `enrollment.json`
  beside the run and is alone there again if the run ends without an approval. An approval ends it,
  also at the service. If it was approved first, that one is finished instead.

### Checking a saved pair request

For a saved pair request in `approved` or `waiting`, `ck account status` asks
Connected Devices once where its half stands. The call has the same three-second
limit as the optional local-approval check, and can finish the Connected Devices
half when it has been approved. The account CLI does not collect the account key or
save the result of this check. `devices list --json` does not ask Connected Devices
about the request.

If Connected Devices explicitly refuses the join, `status --json` adds
`joining.causes` (one entry in the shared `cortexkit.causes/v1` form) and
`joining.message` (the same explanation and next step as text status).
The cause is `account_key_mismatch` (`sign_in`), `account_key_unproven`
(`connection`), or `connected_devices_refused` (`connection`). Neither the helper's
message nor its raw detail is included. These members do not change `joining.state`
or the exit status, and are absent whenever the current check doesn't return a
refusal for this request. Ended account requests keep their existing status.

### Listing computers for an app

`ck account devices list --json` prints one UTF-8 JSON document and a newline to
stdout. It does not open a browser, prompt, collect a sign-in request, acknowledge
notices or write the account file. It may read the status of an unfinished sign-in
or let the vault sign for a machine token. `--json` and `--all` cannot be combined.

The document has `v: 1`, `account` (the saved account ID, or `null`),
`computers`, and `error`. On success `error` is `null`, and `computers` contains
only active keys, in service order. Each computer has `key_id`, the cleaned account
`name`, `this_computer`, `added_at_ms`, and `last_used_at_ms` (`null` if unknown).

- A `rendezvous` link with a 64-character lowercase hex device ID yields
  `connected: true` and `pairing_fingerprint`: the first 16 bytes of the SHA-256
  digest of the 32 decoded key bytes, as lowercase hex. `connected_name` is present
  only if the local helper reported a usable name for that public key.
- An explicit `linked: null` yields `connected: false`, without a fingerprint.
- A missing or unrecognized link yields neither field. If the service refuses the
  query with HTTP 400 or 404, the CLI retries once without it, and all links are unknown.

If the list is unavailable, `computers` is `null` and `error` has `code` and
`message`. Operational errors use the same code, message and exit status as
`ck account status --json`: for example, `vault_error` for a locked or unavailable
vault, `unreachable` for a connection failure, and `machine_revoked` for a key
the service refuses as revoked. Ordinary errors exit 1; `account_deleted` exits 5.
Two additional codes describe states that status already reports without an error:
`not_signed_in` means there is no usable sign-in, and `waiting_for_approval`
reports an unfinished sign-in request with the same message as status. Both exit 0.

### Approving a computer

`ck account devices approve <enrollment-id>` asks for the code on the joining computer. It
checks a fresh challenge against the request it showed before asking the Credential Vault to
verify the person and sign. Ctrl-C during verification ends and reaps the vault helper and
prints `Nothing was approved.` to stderr. Once submission of the signed approval has started,
Ctrl-C instead reports that the result is unconfirmed. Both exits use the platform's usual
interrupted-process status.

### Adding a computer with its code

`ck account devices add [<code>…]` takes the 12 digits that a new computer shows. Connected
Devices does the work: the command runs `ck callosum computer-add open`, `confirm`, `decline`,
`read` and `take-back`, with JSON on stdin and stdout, and keeps nothing itself. The code goes
over stdin. The command needs a terminal and has no `--json`; an app asks Connected Devices
directly. Without a code, it first checks that Connected Devices can do this, then asks for one.

- The question names the new computer, its system, everything that it gets, and every computer
  that it will work with. The list is never shortened. Names are foreign text: they lose their
  control characters, line breaks and quotation marks and stand in quotation marks.
- The network counts as another one unless Connected Devices clearly says it is the same. Then
  a paragraph of its own warns, with the place that CortexKit sees, and the person has to type
  `add`. In the same network `y` is enough.
- `confirm` carries exactly what was shown. If something changed, Connected Devices refuses with
  the new state, and the command asks again from the start.
- Every other end of the question is a no and is passed on with `decline`: another answer, the
  end of the input, Ctrl-C, or a check that failed. If the answer to `confirm` got lost, only
  the answer to `decline` decides what the command says.
- After the yes the command only watches. Ctrl-C then ends the watching and says that adding
  goes on. It ends once the computer is added and doesn't wait for "Continue" there.
- `--take-back <id>` takes a new computer back before it has joined. It asks nothing and works
  without a terminal.

New steps, members and reasons can come: an unknown step counts as in progress, and an unknown
reason shows the message that came with it. Refusals exit 1.

### Leaving the account

`ck account devices leave [--json]` takes this computer out of its account. It asks the account
service for the challenge for this computer's own removal first, so nothing is half done if the
service can't be reached. Then it runs `ck callosum join leave`, in which Connected Devices asks
the person once, and then it signs the removal of the account key without another question. A
half that is out already counts as done. A challenge that ran out during the check is replaced once.

If Connected Devices is out and the key isn't, the command ends with `leave_incomplete` (exit 1),
and the next call finishes it without a question. `leaving.json` beside `machine.json` remembers
the yes, with the account and the key ID. It is written before `join leave`, counts only for the
same key, and is deleted after a no and at the end.

If only the account key is in an account, Connected Devices has nothing to ask about. A terminal
then asks here. With `--json` the command goes on, as `devices remove this-computer` does in a
script, but refuses with `needs_terminal` if no other device could approve a new one afterwards.

A computer that was allowed with a code, or still can be, and hasn't joined yet has no account key.
After `join leave`, its request is withdrawn at the service, the approval ended in Connected Devices
and the saved run dropped. A sign-in that waits beside it stays. The yes is saved in the run first:
if the service doesn't answer, the command ends with `leave_incomplete`, and from then on
`login --finish`, `--resume`, `--new` and the next `devices leave` withdraw the request instead of
joining. If Connected Devices has no approval, nobody was asked, so a terminal asks here and `--json`
goes on. A join that broke off after the service let the computer in is finished first, because only
the account key can take itself out. `new-computer.json` is deleted in every case.

The command holds the lock of the sign-in from before the question, so that no `login --finish` joins
the computer between the yes and the withdrawal. While another command has it, it changes nothing.

`--json` prints one JSON object per line:

| `event` | Members |
| --- | --- |
| `confirm` | Connected Devices asks the person now. `last_approver: true` if none of the other devices can approve a new one afterwards. Missing if nothing is asked |
| `done` | `left`: the account's id |
| `refused` | `code`, `message`, sometimes `retry_after_s` and `causes` |

| `code` | Exit | |
| --- | --- | --- |
| `not_confirmed` | 3 | the person said no, or nobody answered; nothing was changed |
| `not_in_account` | 3 | neither half is in an account |
| `already_waiting` | 3 | a sign-in of this computer still waits, and there is no code; `ck account devices cancel` withdraws it |
| `leave_incomplete` | 1 | one half is out, or the request of a code isn't withdrawn yet; the same call finishes it |
| `enrollment_busy` | 1 | another command works on this computer's sign-in; nothing was changed |
| `needs_terminal` | 1 | only the account key is left, and it is the last that can approve; a person has to confirm it in a terminal |
| `connected_devices_unsupported` | 3 | this Connected Devices can't do it yet; run `ck upgrade` |
| `connected_devices_refused` | 3 | it refused for another reason |
| `connected_devices_unavailable` | 4 | it isn't ready or didn't answer |
| `account_deleted`, `account_deletion_pending` | 5, 6 | as for every command |
| `service_refused`, `transport_error`, `malformed_response`, `response_too_large`, `invalid_machine_response`, `vault_error`, `state_error`, `leave_failed` | 1 | the account service, the vault or a saved file |

### Removing a computer

`ck account devices remove <name-or-key-id>` resolves the target before asking for
confirmation. Either cleaned name can match. If more than one computer matches,
the CLI lists the candidates, their key IDs and when they were added. It removes
nothing. Names only affect lookup and display. The selected account key still
determines what is signed and sent. For another computer, the CLI checks the
account once for `removals-other`, the feature that allows removal with one
sign-in. It checks even when `--method` is set.

- With the feature, the CLI shows what will be removed before opening or showing
  a sign-in link. One sign-in confirms only this removal. It can use any linked
  method that the CLI supports, including email. After sign-in, the CLI uses
  this computer's account key to obtain a fresh access token. It then asks for
  a removal challenge and checks it against the selected account key. If the
  scope, entries, or last-approver warning changed, a new yes in a terminal is
  required before signing. An unchanged removal needs no second confirmation.
- On an older service without the feature, the CLI signs the person in to get
  an access token for that sign-in rather than using this computer's token. It
  then asks for a second sign-in to confirm this specific removal before sending
  one DELETE. Email is not available for this flow, and the service can return
  a pending removal. A failed discovery request does not trigger the older flow:
  only a valid account reply without the feature or the service's exact
  endpoint-not-found reply does.
- `this-computer` and this computer's own key ID remove only its account key,
  without a sign-in or feature check. `devices leave` takes out Connected Devices, too. If a name resolves to this computer, the
  CLI asks to confirm the target. Independently, if the service says that no
  device could approve a new one after removal, the CLI warns that a new device
  will have to wait and requires a yes in a terminal before signing. That question
  still applies after the person confirms the name; scripts are refused.

The account service decides whether a confirmation came too late. In the
one-sign-in flow, if the signed decision's reply is lost, the CLI can resend the
same signed request once. If it cannot verify the result, it asks the person to
run `ck account devices list` before trying again. A verified decision is final
even when other devices are still being told.

After the service confirms a new removal of another computer, the CLI shows a
checklist of keys and passwords when the Credential Vault has reported copies
for that computer's pairing. It asks the vault about the pairing during sign-in
and reads the reported names only after confirmation. A missing list, an older
vault, or a failed check does not affect the removal. The list may be incomplete;
change those keys and passwords where they come from. Removing a computer does
not erase its copies. The CLI can't see the cloud backup: Backup and Restore on the
remaining computers shuts the removed one out by itself if its version can, so the
CLI sends the person to the Backup page to look. Without another computer in the
backup, nothing shuts the removed one out.

### GitHub relay keys

For `github` and `github-apps`, the Credential Vault makes and replaces a key that stays on
this computer. `ck account relay` checks support with `ck auth relay-key <source> status --json`.
Only a usage error or `not_declared` (Service Connections does not read own keys yet) selects
the existing shared-key workflow. Other vault failures do not fall back to minting a shared key.

- `connect` finishes any required GitHub authorization, switches the source back on if necessary,
  and asks the vault to `ensure` the local key. If the vault cannot finish, the saved GitHub attempt
  remains available for a retry. If there is no shared entry for this account, the CLI checks the
  active machine keys and reads relay status after `ensure`. It makes a shared key only if another
  active computer has no key for this source. An unavailable machine-key list suppresses this
  compatibility mint; the next `connect` can check again. The vault retires the shared key after the
  other computers move to their own keys.
- `connect --rotate` asks the vault to `replace` this computer's own key. It also replaces a live
  shared key if the vault still has one and the CLI's journal records this computer made it. The
  CLI's recovery and cleanup in this workflow are limited to saved credential IDs and its own
  pending mint request, not every child of this computer's account key.
- `disconnect` first asks the relay to switch the source off for the whole account. With a supported
  vault it leaves the keys in place and asks the vault to `ensure`, which observes that the source is
  off. With an older vault or Service Connections it also performs the previous shared-key removal.
  If the relay has no switch route, only a computer with an older vault or Service Connections falls back to removal; otherwise
  the CLI exits 4 without removing a key or reporting that the source is off. None of these commands
  uninstalls an app at GitHub.
- `status` reports a good own key or the shared connection, but the relay's off switch takes
  precedence over both. `outcome.state` and `outcome.installations` keep their existing meanings;
  optional `own_key`, `shared_key`, and `disconnected` describe the new state.

The switch uses the current computer's relay token for both directions and does not take a body.
The credential endpoint refuses new keys while switched off without spending their permits.
The local relay journal stores IDs, not key values, tokens, or the GitHub authorization link.

## 4. One merge per invocation

```text
ck account link --primary METHOD --secondary METHOD
                [--primary-email ADDRESS]
                [--secondary-email ADDRESS]
                [--output PATH]
                [--no-browser]
                [--base-url URL]
```

There is no `--primary-jwt-file`, multi-secondary transaction claim, or `--yes` bypass.

Before authentication, the CLI explains that the primary survives, the secondary's identities/passkeys move, the emptied secondary is deleted, and stateful secondaries refuse. After both proofs, it shows the signed display summaries and requires a real TTY plus literal `LINK`.

## 5. Sender-constrained preparation

Before primary login, the CLI:

1. creates an ephemeral Ed25519 keypair in memory;
2. POSTs `/v1/account/link/prepare`:

```json
{
  "secondary_method": "google",
  "client_pubkey": "<base64url 32-byte Ed25519 public key>"
}
```

Response:

```json
{
  "link_handle": "<32-byte CSPRNG base64url>",
  "expires_in": 600
}
```

The server stores phase-tagged pending state in `CodeChallengeDO(link_handle)`:

```json
{
  "phase": "link_prepared",
  "secondary_method": "google",
  "client_pubkey": "...",
  "expires_at_ms": 0
}
```

This handle is fixed before either identity authenticates. It is the exact secondary login handle. The ephemeral private key is never persisted, exported, or placed in argv.

### 5.1 Client-proof transcript

Every privileged transition carries:

```json
{
  "client_nonce": "<base64url 32 random bytes>",
  "client_signature": "<base64url Ed25519 signature>"
}
```

Signature bytes are:

```text
"cortexkit-account/link-client-proof/v1\0"
|| action_u8
|| u32be(len(token_jti)) || token_jti
|| u32be(len(link_handle)) || link_handle
|| u32be(len(method)) || method
|| client_nonce_32
```

Actions: `1=secondary_start`, `2=secondary_confirm`, `3=merge_commit`. The transcript fields are exact per action:

- action 1: `token_jti = link_authorization.jti`, `method = link_authorization.secondary_method`;
- action 2: `token_jti = stored primary_authorization_jti`, `method = stored secondary_method`;
- action 3: `token_jti = link_token.jti`, `method = link_token.secondary_method`.

Any request/stored/token mismatch refuses before a phase transition or code consume. All strings must be ASCII, newline-free, and length-bounded before transcript construction. Verification uses the public key bound into the signed primary authorization and link token.

The prepared handle is single-use for secondary start, confirmation code is single-use, and merge is idempotent, so a nonce ledger is unnecessary. Domain/action separation prevents cross-transition replay. Stealing either token without the ephemeral private key is insufficient.

## 6. Fresh primary authorization

Every primary login starts with:

```json
{
  "intent": "link_primary",
  "link_primary_binding": { "link_handle": "..." }
}
```

Surfaces: device `/v1/login/start`, email start, Apple start, and passkey prepare. The start handler peeks the prepared state and stores the binding through the exact method-specific flow/challenge state.

Completion returns `link_authorization`:

```text
typ: JWT
iss: https://account.cortexkit.io
aud: cortexkit-account:link-primary
purpose: link_primary
sub/account_id: primary account ULID
primary_method/email: display-only authenticated-session metadata
secondary_method: from prepared state
link_handle: exact prepared handle
client_pubkey: exact prepared key
jti: CSPRNG
exp: now + 5 minutes
```

The token is memory-only. It cannot be substituted for a general account JWT or link token.

## 7. Exact secondary-start DTO and transition

The secondary begins through its normal method endpoint with:

```json
{
  "link_authorization": "<JWT>",
  "link_handle": "...",
  "client_nonce": "...",
  "client_signature": "...",
  "method_specific_fields": "..."
}
```

The server:

1. verifies link-authorization issuer/audience/purpose/expiry;
2. requires handle, method, and client key to equal its claims and prepared state;
3. verifies action-1 client proof;
4. atomically consumes `phase=link_prepared` and transitions to the method's started state before any provider network call;
5. on provider-start failure, records `phase=link_failed`; retry requires a new prepare and primary login (fail-closed, no ambiguous live authorization);
6. on success, uses this exact `link_handle` as the login/challenge DO address.

The old poll-time/verify-time unbound `intent:"link"` path is deleted.

## 8. Method state propagation

Every stored state carries the immutable link binding `{primary account/summary, primary authorization jti, link_handle, secondary_method, client_pubkey}`.

- Device `LoginFlowDO.FlowState`: binding stored by `init`, never selected at poll.
- Email/Apple `CodeChallengeDO.Challenge`: binding survives code issuance.
- Passkey prepared state transitions to WebAuthn challenge state and then code challenge state without dropping binding.

Each surface has a propagation test that fails if a conditional spread passes a value not declared/stored by the target type.

Known regression to fix in the same server batch: `handleStart` currently passes `raiseCeilingBinding`, but `LoginFlowDO.InitArgs/init` do not declare/store it. The device-flow `raise_ceiling` path silently degrades to a plain account JWT. Add the field to `InitArgs`, `FlowState`, and `init`, and prove an end-to-end device-flow test returns an attestation.

## 9. Secondary confirmation and protocol vocabulary

Closed statuses become:

```text
pending | slow_down | confirmation_required | complete | expired | denied | provider_error
```

`confirmation_required` response:

```json
{
  "status": "confirmation_required",
  "confirmation": "email",
  "email_hint": "u***@example.com",
  "retry_after": 0
}
```

### 9.1 Device-flow primary and secondary confirmations

A device-flow primary authorization also requires a provider-verified email and an explicit code naming the requested secondary method before `link_authorization` is issued. This closes attacker-initiated device-flow fixation: ownership of the ephemeral CLI key is not enough if a victim is tricked into approving the provider user code; the victim must also read a first-party merge warning and return its code.

After GitHub/Google secondary identity extraction, the service requires a provider-verified email. It writes a code challenge under the same `link_handle` carrying identity + immutable link binding, sends an email naming the primary display summary, and returns `confirmation_required`. Missing email returns terminal `link_confirmation_unavailable` and no link token.

The CLI submits to existing `POST /v1/login/verify`:

```json
{
  "login_handle": "...",
  "code": "12345678",
  "client_nonce": "...",
  "client_signature": "..."
}
```

The handler verifies action-2 proof before consuming the code. Success returns `{status:"complete", link_token}`.

### 9.2 Email/Apple/passkey secondary

Their existing victim-controlled code/page is the explicit confirmation channel. Copy names the primary summary. Verify requires action-2 proof and returns `link_token`.

Display emails are signed, escaped, and explicitly non-authoritative. Apple unsigned first-login user metadata may be shown only as untrusted display text and never participates in authority or routing.

## 10. CLI-held passkey outer binding

Normal passkey CLI login uses `/v1/login/passkey/prepare` with `{mode}`. Link primary uses `{mode,intent:"link_primary",link_handle}`. Link secondary uses the sender-constrained DTO from §7.

Prepare returns:

```json
{
  "login_handle": "...",
  "browser_url": "https://account.cortexkit.io/login/passkey#<handle>",
  "expires_in": 600
}
```

The fragment is removed immediately with `history.replaceState` before any network call and never appears in referrers or server logs. The CSP allows no third-party scripts/loads. On user gesture, the page POSTs the handle to passkey start. Start consumes the expected phase, fixes mode/binding, and stores the WebAuthn challenge. Callback consumes it and writes the code challenge.

Direct browser mode may retain standalone buttons, but CLI mode uses only a pre-held prepared handle. Competing handle/code cross-redemption must fail.

## 11. Bound link token

Secondary completion issues:

```text
aud: cortexkit-account:link
purpose: link
sub/account_id: secondary account ULID
target_account_id: primary account ULID
primary_authorization_jti
link_handle
client_pubkey
primary_method/email (display only)
secondary_method/email (display only)
jti: merge operation id
exp: now + 5 minutes
```

All authority fields are checked before merge. Display fields never drive database selection.

## 12. Idempotently recoverable merge

`POST /v1/account/link` accepts:

```json
{
  "link_token": "...",
  "client_nonce": "...",
  "client_signature": "..."
}
```

It verifies action-3 proof. General account JWTs are absent from the contract.

Replace `consumed_link_tokens` with:

```sql
CREATE TABLE account_link_operations (
  jti                  TEXT PRIMARY KEY,
  primary_account_id   TEXT NOT NULL,
  secondary_account_id TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status = 'committed'),
  committed_at         INTEGER NOT NULL,
  result_expires_at    INTEGER NOT NULL
);
CREATE INDEX idx_account_link_result_expiry ON account_link_operations(result_expires_at);

CREATE TABLE account_link_notices (
  jti              TEXT PRIMARY KEY REFERENCES account_link_operations(jti) ON DELETE CASCADE,
  account_id       TEXT NOT NULL,
  secondary_method TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  sent_at          INTEGER,
  attempt_count    INTEGER NOT NULL DEFAULT 0,
  lease_token      TEXT,
  lease_until      INTEGER,
  last_error       TEXT
);
```

Response for a first commit or an unexpired duplicate recovery:

```json
{
  "status": "committed",
  "operation_id": "<jti>",
  "account_id": "<primary>",
  "absorbed_account_id": "<secondary>",
  "primary_method": "github",
  "secondary_method": "google",
  "account_jwt": "<fresh primary JWT>"
}
```

The signed link-token JTI is the operation ID. Before any commit batch, the endpoint verifies the JWT and action-3 client proof, then SELECTs `account_link_operations` by JTI. If a committed row exists and its primary/secondary IDs exactly equal the signed claims, it takes a READ-ONLY recovery path and never re-runs the commit batch into the JTI primary key. Otherwise, operation insert, exact-account guards, stateful-secondary guard, identity/passkey moves, secondary deletion, and committed result occur in one D1 batch. Every mutation is guarded on the exact operation/account tuple.

### 12.1 Retry and expiry

- Duplicate request with the same signed token returns the retained committed result through the read-only path.
- Valid action-3 client proof under the token's `client_pubkey` is mandatory for BOTH ordinary commit and duplicate/expired recovery. Token possession alone never retrieves a result.
- Verification first checks signature/issuer/audience/purpose and extracts authority claims without relaxing them. If expired, it may only read a matching committed row whose primary/secondary/jti equal the signed claims and whose `result_expires_at` is live. It cannot execute statements.
- An uncommitted expired token refuses.
- Recovery reconstructs display methods from the signed link-token claims. An unexpired duplicate may receive a fresh `account_jwt` only when the primary remains active and class=human. Once the link token expires, recovery returns committed metadata without a JWT and `fresh_login_required`; it never extends a five-minute merge authority into a 24-hour login capability. An inactive primary returns `primary_not_active`.
- Result rows retain 24 hours and sweep opportunistically.
- If a link commit reply is lost or unreadable, or the service returns a 5xx, the CLI sends the same body once more. If that reply does not establish what happened, the CLI tells the person the link may have succeeded and asks them to check their sign-in methods.
- Only a recovery refusal of `401 auth_failed` or `409 account_in_use` rules out a link. An expired result or a change in account state does not.

## 13. Normative stateful-secondary manifest

Both accounts must be active human accounts. The primary may own arbitrary state. The current operation row cannot disqualify itself because the state guard is evaluated by the `INSERT ... SELECT` before that row exists. Any prior merge operation or forensic-notice row naming the secondary blocks absorption, preserving historical attribution. The secondary must be absent from every account-bearing column outside identity/passkey rows:

```text
orgs.org_daemon_account_id
orgs.created_by
membership_grants.account_id
membership_grants.minted_by
delegation_grants.gateway_principal
delegation_grants.subject_account
delegation_grants.approved_by
intent_first_seen.subject_account
intent_first_seen.gateway_principal
service_principals.account_id
service_principals.created_by
service_challenges.service_account
mint_anomaly_counters.gateway_principal
link_records.account_id
link_audit.account_id
account_link_operations.primary_account_id
account_link_operations.secondary_account_id
account_link_notices.account_id
usage_emissions.account_id
usage_chain_heads.account_id
usage_facts.account_id
usage_watermarks.account_id
usage_limits.account_id
```

`mint_anomaly_counters` is diagnostics-only but still blocks, preserving attribution rather than silently orphaning it. The S1 operation predicate is generated from this manifest and tests enumerate it, so a schema addition requires updating both.

### 13.1 Stale writer closure

Usage tables have no foreign keys. EVERY writer to them must include `EXISTS active human account(account_id)` in its guarded authority statement, including batch ingest, direct fact/watermark/head upserts, corrections, and usage-limit PUT/clear; every dependent statement keys off that guard. Ordering then converges:

- usage first creates state, link S1 refuses;
- link first deletes the identity-only secondary, later usage guard refuses.

Foreign-key account tables already reject writes after deletion. Non-FK diagnostics/link-audit writers are structurally downstream of service/link rows that block the merge.

## 14. Post-commit notification

The guarded merge batch also inserts `account_link_notices`. After commit, `waitUntil` claims that row with a 60-second lease and sends the forensic notice to known account emails. Each notice includes the immutable operation JTI as a security-event ID, so at-least-once retries are visibly the same merge. Success records `sent_at`; failure clears the lease and records `delivery_failed`. An idempotent operation recovery retries a pending row, while `/status` exposes the pending count. This remains detective control and never rolls back a committed merge, but delivery failure is durable and observable rather than discarded.

## 15. Security invariants

1. No provider token reaches the CLI.
2. General account JWTs cannot authorize merges.
3. Primary authorization binds exact pre-created handle, method, and ephemeral client key.
4. Every privileged transition proves possession of that key with a domain-separated signature.
5. Secondary authentication is bound to the exact primary before provider auth.
6. Device secondaries require provider-verified email confirmation naming the target.
7. Link-token authority claims are signed and exact-match checked.
8. Merge outcome is recoverable after response loss.
9. Stateful secondary accounts are never partially migrated.
10. Secrets never appear in argv/stdout/panic/browser query/logs.
11. Merge requires TTY plus literal `LINK`, with no bypass.
12. Passkey registration is prepare-time fixed and never defaults from authentication.

Residual: compromise of the live CLI process can steal both ephemeral key and tokens. That process is the active user agent and is in the trusted computing base; token-only theft is structurally insufficient.

## 16. Test gate

Authoritative Worker tests:

- token-only primary authorization theft fails without client-key proof;
- wrong key, action, handle, method, target, nonce length, or transcript encoding refuses;
- prepared handle is one-use; start failure burns it; no ambiguous live flow remains;
- all four start surfaces preserve primary/secondary binding end to end;
- device confirmation is closed-vocabulary, attempt-capped, target-naming, and email-required;
- passkey fragment is erased before fetch; competing prepared flow cannot redeem;
- target mismatch refuses;
- response-loss retry returns exact committed result; expired token can read only matching retained result;
- every manifest column independently produces `account_in_use` and zero row movement;
- concurrent usage-vs-link orderings converge as §13.1;
- `raiseCeilingBinding` device-flow regression test returns a raise attestation, not account JWT;
- D1 batch fault injection proves all statements roll back together.

Rust tests:

- all normal login flows and closed poll statuses;
- ephemeral key never persisted and token-only retry cannot sign;
- exact proof transcript vectors shared with Worker;
- link prepares the operation, signs in to both accounts using that operation, asks for confirmation, and retries the same commit body at most once if the first reply is unclear;
- TTY/LINK gate cannot be bypassed by redirected stdin;
- output symlink/non-regular refusal, old-file preservation, Unix 0600, and durability-unknown classification;
- captured output never contains artifacts.

Full gate:

```text
cargo fmt --check --manifest-path crates/account-cli/Cargo.toml
cargo clippy --manifest-path crates/account-cli/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/account-cli/Cargo.toml
```

## 17. Rollout

1. Build/install `ck-account`; verify dispatcher help.
2. Live GitHub login to a disposable JWT path and verify claims without printing token.
3. Live passkey proves CLI-held outer binding.
4. Deploy server/client without merging production identities.
5. Before any merge, check which account holds state and choose it as the primary.
