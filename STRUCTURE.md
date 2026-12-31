# Structure

One Rust crate, `crates/account-cli`, which builds the `ck-account` binary. This file is a map;
search the code for a specific symbol.

```text
crates/account-cli/src/
  main.rs                 command line (clap) and the login / human-token / link commands
  login_choice.rs         sign-in questions for login, device removal and relay unbind
  pair_login.rs           `login --pair`: vault key and Connected Devices keys in one request
  join_enroll.rs          `login --pair` with a working account key: signs in Connected Devices alone
  new_computer.rs         `login --pair --json --new`: a device adds this computer by its code
  new_computer/           its service routes, Connected Devices steps, lines, refusals and saved run
  first_computer.rs       `login --signed-in`: the account's first computer joins with an app's sign-in
  login_output.rs         the JSON lines of `login --pair --json` and the login help page
  flow.rs                 browser sign-in flows per method (GitHub, Google, email, Apple, passkey)
  client.rs               HTTP client for the account service
  machine.rs              machine.json, enrollment, recovery, purpose-bound proofs and exchanges
  machine_identity.rs     decoding the signed-in identity and the join confirmation
  machine_listener.rs     loopback listener for the browser's one-time address and completion code
  machine_signer.rs       signing through the vault (ck auth sign) and in-memory step-up keys
  enrollment_state.rs     the pending enrollment (enrollment.json)
  approval.rs             device-approval routes and completion checks
  devices.rs, devices_cli.rs   `ck account devices` and `link cancel`
  devices_add.rs, computer_add.rs   `devices add`: the flow, and what a person reads about the new computer
  devices_leave.rs        `devices leave`: takes out the account key and Connected Devices
  callosum_step.rs        runs one `ck callosum` step that Ctrl-C can end
  device_list.rs          the text of `devices list` and the sentence for each state
  device_scalar.rs, device_transcript.rs   device-approval grammar and signed transcripts
  notice.rs               device-approval views and the machine notice inbox
  status.rs               read account methods and computer keys; show account status
  proof.rs                link client proofs
  relay.rs, relay_cli.rs, relay_wire.rs     webhook relay operations, commands and reply decoding
  relay_vault.rs, relay_secret.rs           storing the relay credential in the vault
  vault_grants.rs         reading the grants table that the vault prints
  plexus_relay.rs         Plexus's own relay status
  private_group.rs        whether a group-writable folder is still private (Unix)
  secret_file.rs          owner-only atomic file writes (Unix); secret_file/windows.rs (Windows access controls and pinned handles)
crates/account-cli/tests/      integration tests; support/ (stand-in servers); fixtures/ (vendored service vectors)
crates/account-cli/examples/   generate_device_approval_vectors (writes test-vectors/device-approval)
crates/account-cli/RELAY.md    the relay client's design notes
test-vectors/device-approval/  the client's published device-approval vectors
docs/                          CLI design notes
```

## Where to add new code

- **A new account-service route:** its request and strict reply decoding in the module for
  that area (`approval.rs`, `machine.rs`, `relay_wire.rs`), the command in its `*_cli.rs` or
  `main.rs`, and a test against the service's recorded vector, vendored with its `SOURCE`
  and SHA-256 pin.
- **A sign-in method:** `LoginMethod` and its flow in `flow.rs`; machine enrollment also needs
  the method in `login_choice.rs` `ENROLLMENT_METHODS` and its identity case in `machine_identity.rs`.
  `CONFIRMATION_METHODS` lists only methods that can also confirm an account change.
- **Anything that writes a secret file:** `secret_file.rs`, never a plain `fs::write`.
- **Tests:** integration tests in `crates/account-cli/tests/` drive the real binary against
  stand-in servers that replay the recorded exchanges (`tests/support/standin.rs`, and the
  server in `tests/machine.rs`).
