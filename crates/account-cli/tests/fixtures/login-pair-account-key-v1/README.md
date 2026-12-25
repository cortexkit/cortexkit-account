# What `ck account login --pair --json` prints when only the account key is missing

For apps that show the sign-in to a person. A computer has two entries in an account: its
account key and its Connected Devices entry. `ck account devices remove` on the computer
itself takes only the first. `ck account login --pair` then adds only the account key.

Each file is the output of one run, one JSON object per line. The tests in
`tests/pair_login/account_key.rs` run the real program against a stand-in for the account
service and compare every line. Only the service's address differs there. The tokens and
codes are made up and open nothing. There are no new events, members or codes.

- `joined.jsonl`: the person signs in to the account that Connected Devices is in. `done`
  means the same as after any other pair sign-in: the account key and Connected Devices are
  both in `account`. Exit code 0.
- `waiting-for-approval.jsonl`: the same, but a device has to approve the account key first.
  Show `code`, as in every pair sign-in. Exit code 0.
- `another-account.jsonl`: the person signed in to another account than the one Connected
  Devices is in. Nothing was registered or saved. Exit code 3.
- `no-account-named.jsonl`: Connected Devices is signed in, but doesn't say in which account.
  Versions before the one that names it always end this way, and so does every run with
  `--signed-in`. Nothing was sent. Exit code 3.

`connected_devices_refused` is also the code of every other refusal by Connected Devices, so
show `message`.
