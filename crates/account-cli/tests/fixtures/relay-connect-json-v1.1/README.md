# What `ck account relay connect --json` (and status/disconnect `--json`) print

For apps that show GitHub connection to a person, such as the Alfonso desktop app.
Each `.jsonl` file is the exact stdout of one run of the real `ck-account` binary,
one JSON object per line, flushed as soon as it is written. Each `.json` file is the
exact stdout of one real `relay status --json` or `relay disconnect --json` run:
the single JSON object those commands keep (one line with a trailing newline).
The test `connect_json_stream::recorded_samples_match_real_cli_runs` in `tests/relay.rs`
runs the real program against a local stand-in service and a stand-in vault and
compares every byte of stdout with these files; the test
`connect_json_stream::recorded_samples_sha256sums_cover_readme_and_every_jsonl`
checks `SHA256SUMS` (which pins `README.md` and all sixteen sample files).

Every name, login, URL state, installation and token here is synthetic test data. The
GitHub URL is a test authorization link whose `state` is `one-use` (or `two-use` for
the new attempt in `restarted.jsonl`), and the GitHub logins are `example-org` and
`example-user`. No real credential, account token, relay credential or machine key
appears in any file, and tests assert that none of the stand-in's secrets appear in
any recorded line. Public credential ids reported by `relay status` (for example in
`outcome.live_credential_ids`) are identifiers, not bearer secrets.

Version 1.1 differs from version 1 in `disconnected.json`: `outcome.message` now says
that the computers that share their keys with this one get no GitHub events any more either,
and that GitHub goes on sending events to CortexKit while the GitHub App is installed. The
progress line before it no longer says "this machine's connection". Two samples
are new: `status-shared.json` and `status-standing-by.json`, the latter with the new member
`outcome.watched_by_other_computer`. All other samples are unchanged.

Rules the `.jsonl` files show:

- `link` (`url`, `sensitive: true`) comes before `waiting` and before the first poll.
  The program never opens a browser and never prints this URL to stderr with `--json`;
  the app opens it. Never log a `link` line.
- `waiting` has `for: "github"`. When a `pending` poll reports a `reason` of 1 to 64
  lowercase letters or underscores that wasn't the previous poll's reason, `waiting`
  also carries that `reason`. A person who cancels on GitHub stays `pending` with
  `reason: "missing_code"`: they came back without finishing and can open the same
  `link` URL again.
- `resumed` means an earlier saved attempt is being picked up, followed by `waiting`.
  There is no `link` for a resumed attempt because the program does not keep its URL:
  offer to start again with `ck account relay connect github --restart`. (If the
  service no longer knows the saved attempt, a fresh attempt starts in the same run and
  emits `link` and `waiting` when there is no working connection. With a working
  connection, plain connect emits `done` with `already_connected` and no new `link`.)
- `saving` means GitHub is done and the relay credential is being stored in the vault.
  It is absent when no mint/store runs (`already-connected.jsonl`, and
  `added-repositories.jsonl` where `--add-repositories` reuses the vault credential). It is
  there, also for a connection that looks complete, if the relay refuses the saved credential.
- The last line is `done` or `refused`. `done` carries `state` (`connected` or
  `already_connected`), `installations` (each with `account_login`, `installation_id`,
  `repository_count`, and `binding_gen` when the service reports one), and
  `repositories` (the total repository count across those installations, the same
  number `relay status --json` reports as `outcome.repository_count`).
- `refused` carries `code` and `message`, and the process exits with its usual code (1
  except `account_deleted` = 5 and `account_deletion_pending` = 6). `message` contains
  `\n` where the terminal prints a new line. `account_login_required` means this
  computer is not signed in: offer `ck account login`.

Files:

- `new-connection.jsonl`: fresh GitHub authorization, one pending poll, then connected
  and saved. `link`, `waiting`, `saving`, `done` (`connected`).
- `already-connected.jsonl`: a live vault credential and grant are already present, so
  nothing is opened or stored. Only `done` with `state: "already_connected"`.
- `resumed.jsonl`: an earlier attempt saved in `relay.json` is resumed without a new
  `link`. `resumed`, `waiting`, `saving`, `done` (`connected`).
- `added-repositories.jsonl`: `--add-repositories` on a connected machine links a second
  installation (`example-user`) alongside `example-org` without minting a new
  credential. `link`, `waiting`, `done` (`connected`, `repositories` 5, no `saving`).
- `cancelled-then-connected.jsonl`: after `link` and the first `waiting`, the person
  cancels on GitHub; a poll reports `pending` with `missing_code`, so a `waiting` line
  with `reason: "missing_code"` is written once (the repeated `missing_code` poll after
  it writes nothing), and when the person finishes through the same link the run ends
  with `saving` and `done`.
- `expired.jsonl`: the attempt expired before it was finished. `link`, `waiting`,
  `refused` with code `expired`; exit code 1.
- `not-signed-in.jsonl`: this computer has no enrolled machine key. The single line is
  `refused` with code `account_login_required`; exit code 1.
- `vault-unavailable.jsonl`: GitHub authorized, but storing the credential in the vault
  failed (the stand-in vault also prints the secret to its own output, which the program
  suppresses). `link`, `waiting`, `saving`, `refused` with code `vault_error`; exit 1.
- `installation-not-authorized.jsonl`: `state: "refused"` with reason
  `installation_not_authorized` — the person signed in to GitHub, but their GitHub
  account does not own/manage that GitHub organization. `link`, `waiting`, `refused`
  with code `installation_not_authorized`; exit code 1.
- `github-not-linked.jsonl`: `POST /connect` answers HTTP 409 `github_not_linked` (a
  different GitHub login than the one linked to the CortexKit account). It is refused
  before any authorization URL exists, so the run is a single `refused` line with code
  `github_not_linked`; exit code 1.
- `restarted.jsonl`: `ck account relay connect github --restart --json` while an
  unfinished attempt (`old_attempt`) is saved in `relay.json`. `--restart` abandons the
  saved attempt and starts a new one on the service: there is NO `resumed` line and a
  new `link` IS written (here with the new `state=two-use` URL). The lines are `link`,
  `waiting`, `saving`, `done` (`connected`); exit code 0.

The `.json` single-object replies (`{ok: true, outcome, progress}` on success,
`{ok: false, error, message, progress}` on failure, where `error` is one of the codes
that `refused` carries as `code`):

- `status-not-connected.json`: `relay status github --json` when this computer has no
  connection. `outcome.state` is `"not_connected"`, `outcome.installations` is `[]`;
  `ok` is `true`, exit code 0, stderr empty. Existing members (`credential_recorded`,
  `installation_count`, `repository_count`, etc.) are all still present.
- `status-after-disconnect.json`: `relay status github --json` after a disconnect, or on
  a computer that never connected while the GitHub App is still installed at GitHub.
  `outcome.state` is `"not_connected"` here too, and `outcome.installations` lists what
  is still installed (`example-org`).
- `status-connected.json`: `relay status github --json` when connected, with TWO
  GitHub installations (`example-org` id 123 with 3 repositories and `example-user`
  id 124 with 2 repositories). `outcome.state` is `"connected"`,
  `outcome.installations` lists both installations, `installation_count` is 2 and
  `repository_count` is 5; `ok` is `true`, exit code 0, stderr empty. (`plexus` is
  `availability: "unavailable"` in this offline run because no local Plexus bus is
  connected, and `outcome.state` is still `connected` because the relay credential,
  grant and installations are all in place.)
- `status-shared.json`: the same on a computer that didn't make the connection itself and
  got it from the vault. `credential_recorded` and `credential_live` are `false`, and
  everything works: `outcome.state` is `"connected"`.
- `status-standing-by.json`: the same while another computer receives the events.
  `outcome.state` is `"connected"`, `outcome.watched_by_other_computer` is `true`, and
  `outcome.message` ends with a sentence that says so. Without the member nobody else is
  known to receive them; it is never `false`.
- `status-no-answer.json`: `relay status github --json` when the relay service cannot
  be reached (connection drops without an answer). `stdout` is one object with `ok`
  `false`, `error` `"transport_error"` and `message` `"Could not reach the webhook
  relay. Please try again."`; exit code 1. Unlike connect, status `--json` also writes
  `ck account: Could not reach the webhook relay. Please try again.` to stderr on
  failure; that stderr line is not in the `.json` file.
- `disconnected.json`: `relay disconnect github --json` after disconnecting. `ok` is
  `true`, `outcome.state` is `"not_connected"`, `outcome.message` is the usual
  disconnect sentence, and `outcome.installations` lists the GitHub installations that
  still exist on GitHub (`example-org` here). Neither this computer nor the computers that
  share their keys with it receive their events any more. Exit code 0, stderr empty.
