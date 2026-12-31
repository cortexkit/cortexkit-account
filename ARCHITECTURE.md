# Architecture

`ck-account` (run as `ck account`) is the native client for the CortexKit account service. It
joins a computer to a person's CortexKit account, approves or removes other computers, merges
accounts, connects event sources such as GitHub through the webhook relay, and writes
short-lived sign-in tokens for other tools.

This repository contains the CLI, not the account service (`account.cortexkit.io`) or the
webhook relay (`hooks.cortexkit.io`).

## Trust model

- **The account service authenticates people to CortexKit.** The credential vault (claustrum)
  authenticates CortexKit to providers. They are separate and can be compromised separately.
- **A computer is a machine key.** Joining an account generates an Ed25519 key inside this
  computer's vault (`signing:ck-account-machine:<n>`, minted with `--operator-sign`) and
  registers its public half. The private key never leaves the vault: `ck-account` asks
  `ck auth sign` for each signature (`machine_signer.rs`). Afterwards the computer proves
  itself with signed challenges instead of a stored session. Short-lived per-ceremony keys
  (step-up) are generated in memory and never stored.
- **Another user of this computer cannot finish a browser sign-in with his own account
  unasked.** He can read the arguments of the browser's process, so the browser gets only a
  one-time address of the loopback listener (`machine_listener.rs`), and a second browser that
  asks for it stops the sign-in. Before signing the completion, the
  CLI decodes the signed-in identity from the service's sealed challenge (GitHub login,
  verified email or Apple address, or the account id for a passkey) and shows it. If the result
  came through the one-time address, the computer joins. Otherwise, and for a changed account,
  the CLI asks `Join this computer to this account? [y/N]` (`machine_identity.rs`). A browser
  of the owner that never opens the page can still be missed (`docs/account-cli-design.md`,
  section 3). Without a terminal, `--account` must name the same
  identity, or the app opens the one-time address (`--sign-in`). Another exception is an account's first computer
  with `--signed-in`: there the app's own sign-in is the proof, the account it names must be
  the token's, and the service refuses it once the account has or had a computer. Removing another computer and unbinding a relay
  installation refuse to sign when the sign-in's account differs from the enrolled one.
- **Replies are checked against what was asked.** Each signed operation is bound to the
  challenge, account, target and generation the person saw, and success is reported only when
  the service's reply shows exactly that state (`approval.rs`, `devices.rs`). Decoders refuse
  duplicate keys and unknown variants where the contract is closed.
- **Device approval.** On an account that enforces it, a new computer stays pending until an
  existing device approves it or 48 hours pass. `ck account devices` lists requests and
  approves, cancels or removes a computer, or cancels a pending removal. An approved request can
  be cancelled until one of its halves is in, and the service then refuses the cancellation. The
  list can't know that exactly: a computer with an account key is in, but one without a key may
  have its Connected Devices half already. So the list offers the cancellation and names the
  removal for the case that it is refused.
  On a computer that waits itself, `devices cancel` withdraws its own request. Each signed action
  shows a verification code derived from the keys involved, for the person to compare.

## Flows

- **`login`:** machine enrollment by GitHub (default without a terminal), Google, Apple or
  passkey. In a terminal, a new sign-in first asks whether to open the browser here or show
  a link to copy to another device, then which method to use; `--paste`/`--no-browser` skip
  the first question and `--method` the second, and no new enrollment starts until both are
  answered (checks of the computer's saved state run first). For a new terminal sign-in,
  a bounded Connected Devices status check can also lead to an offer to join it with the
  same sign-in. `--pair` or `--no-pair` answers that question in advance.
  The browser hands a
  single-use completion code back to a listener on numeric IPv4 loopback, or the person
  pastes it (`--paste`, or the copied link, which also explains the comparison phrase and
  terminal user code first). A computer that already holds a working machine key stops at
  "already in your account" without asking; one whose key was revoked enrolls a new key `<n+1>`.
- **`login --pair` on a copied computer:** before a new pair challenge the command asks
  Connected Devices (`join copy`) which copy is signing in. Only the challenge carries
  `CK-Device-Copy`, never a saved request or a retry of the registration. An older helper
  that does not know this step, or a reply of `{}`, means no header. Other errors stop the
  sign-in. A `409 device_replaced` at the challenge stops before registration and leaves
  the staged keys alone. It does not shut down CortexKit on this computer.
- **`login --pair` after a lost reply:** the request is saved before it is sent, and a later
  login sends the same bytes again (`pair_login.rs`). The service answers a repeat of an
  accepted request for 24 hours. If it refuses the repeat for good,
  the saved request is dropped and the same run starts one new sign-in, except where a sign-in
  can't help either, as with a full account or 429 `pending_limit`. A temporary fault (no
  connection, 5xx, 429 `rate_limited`) and an account whose deletion waits keep it. After
  24 hours nobody can tell whether the first try arrived. The new sign-in therefore uses the same
  vault key and the same Connected Devices keys, because the service then goes on with the first
  request, if it has one. The saved request stays until the new one replaces it. Meanwhile no
  join of Connected Devices is dropped, and a refusal of the new sign-in alone (`auth_failed`,
  a waiting deletion) settles neither: the new request is then saved with the age of the first.
  `enrollment_cancelled` and `enroll_conflict` move on to key `<n+1>`. A cancelled request ends
  the run: the next one starts the new sign-in.
- **`login --pair` when one half left:** both halves are approved together, but each can be
  removed by itself, also between the collection of the account key and the end of the join.
  Before a collected key is dropped with its request, or called a success, the account service
  is asked for a token with it (`machine.rs`). A key that works is saved first, and the run
  says that Connected Devices is missing, unless that has joined in another way meanwhile. A
  removed key makes this a removed computer. While the run waits for Connected Devices, it asks
  about the key after every pause. The request notes that the key was asked for only right before
  that question is sent; a clear refusal of the first one takes the note back. If
  Connected Devices has no such join although the account approved the request, the run collects
  the account key and then says the same.
- **`login --pair` with Connected Devices already joined:** a computer that removed itself with
  `devices remove` has lost only its account key, because each half leaves with its own key.
  Connected Devices then refuses `join material` with `already_joined` before the browser
  opens. If `detail.account_id` names its account, the run adds only the vault key, as `login`
  without `--pair` does. The sign-in must be for that account: this is checked against the
  sealed completion challenge, before the CLI signs, registers or saves anything
  (`machine_identity.rs`). Connected Devices' account is only compared; it never replaces
  `--account` or the question to the person. Without a valid `account_id`, and with
  `--signed-in`, the run stops.
- **`login --pair` with only the account key here:** the run is done only if Connected Devices is
  in the same account, also right after a sign-in that added the key. No answer is exit code 4. `join status` knows only joins that ran together with an account key, so
  another answer than `active` is checked with `join material`, which names the account of a
  computer that joined in another way; keys that it stages are dropped again. The service
  refuses a pair for an account key that it already has. Without a terminal, a missing half
  therefore ends with exit code 3 and says how to sign in Connected Devices alone.
- **`login --pair` signs in Connected Devices alone (`join_enroll.rs`):** in a terminal, the run
  takes one ordinary sign-in, as `human-token` does, and hands its token and context through a
  pipe to `ck callosum join enroll`. Before that it compares the account of the token with the
  account of the account key, because Connected Devices doesn't know the latter. The key itself
  is never touched. Whether Connected Devices has the command is asked before the sign-in, with
  an empty object, which it refuses without saving anything; an older version leaves the way by
  hand. If another device has to approve, the code, the time and the ids are kept in
  `connected-devices-request.json`, because `join status` doesn't repeat them. That file is never
  a proof: `join status` says whether a request waits, and it is also what installs an approved
  sign-in. So the vault starts `login --finish` for this file, too. `devices cancel` and
  `forget` stop such a request, if `join status` names the one in the file.
- **`login --pair --json --signed-in`:** an app that has just signed the person in, such as
  Alfonso, writes `{account, account_jwt, signin_context}` as one line to stdin. In place of
  the browser step the CLI calls `POST /v1/machine/enroll/first` (`first_computer.rs`), and
  the registration is the same as after a browser sign-in. A lost reply or a 5xx is asked for
  again with the same body, at most three times. On `not_first_computer`, also at the
  registration, the same run goes on in the browser with the same key. After `key_retired` the
  new key uses the app's sign-in once more, unless less than 30 seconds of its five minutes
  are left. The two secrets are never stored or shown.
- **A key that an account already has:** a computer with no saved key id can sign in with a
  vault key that belongs to another account. The service then answers `enrollment_conflict`
  or `key_already_enrolled`, also when the computer was removed there. The run stops, and the
  next sign-in uses key `<n+1>`. With `key_retired` the computer is in no account any more:
  the same run moves on to key `<n+1>` and signs in once more. With `enrolled_elsewhere` the
  run stops and keeps the key, because the Connected Devices key can be the one in use.
- **Computer names** are put into Unicode's Normalization Form C wherever they enter
  (`machine::nfc_name`), because the service refuses any other form.
- **`human-token`:** an interactive sign-in that writes a 15-minute account JWT (and,
  optionally, the sealed sign-in context) to an owner-only file. It never prints the token.
  Callosum device enrollment uses it.
- **`link`:** merges a second account into the main one.
- **`devices list | remove`:** lists live account keys, then requests, removals and merges
  that are waiting or in progress, then what ended recently. A finished removal is left out
  after 7 days, other finished things after 30; `--all` shows them. The service reports no
  end time, so the latest of the planned time and the notice's own time counts. Only notices
  that the list shows are acknowledged. Remove
  takes an exact name or key ID from the list, or this computer's public key. If a name is
  shared, use a key ID. A name needs the list; a key ID also works if the list can't be read.
  `this-computer` needs the list, too, because another computer can have that name.
  Removing this computer uses its own key. Removing another computer requires a fresh sign-in.
- **`devices add`:** adds a new computer with the code that it shows. Connected Devices does the
  work and asks for the person's check; the command shows the question and passes the answer on.
- **`devices leave`:** takes out both halves of this computer's sign-in: the challenge for the
  key's removal first, then `ck callosum join leave`, which asks the person, then the key. For a
  computer that was added with a code and hasn't joined yet, it withdraws the request instead.
- **`relay connect | status | disconnect | unbind`:** connects the GitHub webhook relay. The
  relay credential is stored in the local vault as `relay:github` (`ck auth put --replace`,
  so Plexus keeps its read grant). Each mint is journaled before it is sent, so a lost reply
  is reconciled by request id and this computer's key, never by deleting another computer's
  credential. `status` also reports Plexus's own relay state. `unbind` needs a fresh sign-in.
- **Fresh sign-in for removal and unbind:** both parts of the confirmation use the same
  method. Use `--method` to choose it directly. Otherwise they use the account's only
  supported method or ask in a terminal. Enter cancels. Without a terminal, they take the
  first available method in this order: GitHub, Google, Apple, passkey, email. If the account
  methods cannot be read, they offer all five in a terminal or use GitHub without one.
  When the account methods are known, email is only offered if no other supported method
  is available.

## Local state

On Unix, `$XDG_STATE_HOME/cortexkit/account/` (default `~/.local/state/cortexkit/account/`),
and on Windows, `%LOCALAPPDATA%\cortexkit\account\` (XDG and HOME are ignored), hold
`machine.json` (account, key id, vault key name), `enrollment.json` (a pending enrollment,
or the run of a computer that is added with a code), `new-computer.json` (what the page of such a
computer says until somebody accepts the account there),
`connected-devices-request.json` (the code of a request to sign in only Connected Devices),
`leaving.json` (while `devices leave` has a yes but isn't finished: the account and the key id)
and the relay's journal of minted and pending relay credentials (`relay.rs`). Each
file about the account has at most 64 KiB, checked before it is replaced; the relay's
journal has its own limit. Secret-bearing
files are written owner-only through `secret_file.rs`: exclusive temporary creation,
no symlinks followed, mode 0600 with missing directories created 0700 on Unix (existing
directory modes are unchanged). Windows uses `subc-os` protected current-user-only
discretionary access control lists (DACLs)
from creation, verifies publication directories and opened state handles, refuses reparse
points, and pins ancestors against replacement with no-delete-sharing handles. Windows
creates missing directories private and may tighten the default account state directory.
An existing user-chosen output directory is verified without changing its access controls;
an unsafe directory is refused with its path and an explanation. Windows publication,
state reads and enrollment cleanup share an exclusive file lock. Pending
enrollment saves carry fresh random write generations, so cleanup preserves successors
even when their enrollment fields are identical. Windows readers close file handles
before releasing the lock because MoveFileEx cannot replace open destinations. Atomic
replacement uses the existing rename/directory-fsync writer on Unix and
`cortexkit_lease::durable_replace` (MoveFileExW with write-through) on Windows. The relay
bearer's temporary vault payload also has its private DACL before any bearer bytes are
written and is removed on drop. The vault's machine-state lookup must use the same
Windows account directory. Windows requires LOCALAPPDATA; it never guesses a HOME fallback.

## Contracts and fixtures

The CLI tests replay recorded service replies under
`crates/account-cli/tests/fixtures/` (`machine-key/`, `device-approval-server/`,
`webhook-relay/`). When replacing a recording, update its `SOURCE` and SHA-256 pins
together. `test-vectors/device-approval/machine.json` is the client's own test vector set.

## Rules that bite

- **Gate before landing:** `cargo fmt --all -- --check`, `cargo clippy --locked --workspace
  --all-targets --features test-seam -- -D warnings`, `cargo test --locked --workspace
  --features test-seam`, and the release-build install smoke, on the Mac and in a clean Linux
  container built from `git archive` (run `bash`, not a login shell, or PATH resets).
- **No token on stdout.** Anything that writes a JWT requires an output file.
