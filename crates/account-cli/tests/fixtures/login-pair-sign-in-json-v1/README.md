# What `ck account login --pair --json --sign-in` prints

For apps in which the person signs in with the browser on this computer, without naming the
account before. Each file is the output of one run, one JSON object per line. The tests in
`tests/pair_login/sign_in.rs` run the real program against a stand-in for the account service
and compare every line. Only the service's address, and the port and the secret in `open`,
differ there. The tokens and codes are made up and open nothing.

Open `open` in the browser, never `url`: other users of this computer can see what a browser is
started with, and could use `url` to add this computer to their own account. `open` works for
one browser. `url` is for a person who wants to read or copy it.

- `joined.jsonl`: the person signed in, and another device allowed this computer. Show
  `signed_in`; no answer is needed. Exit code 0.
- `joined-without-a-name.jsonl`: the same after a sign-in that told no name or address, so
  `account_name` is null. Exit code 0.
- `cancelled.jsonl`: the person ended the sign-in in the browser. Exit code 1.
- `stopped.jsonl`: a second browser asked for `open`. Exit code 1.
- `opened-url.jsonl`: somebody signed in with `url`. Exit code 1.
- `in-another-account.jsonl`: Connected Devices on this computer is in another account than the
  one of the sign-in. `account` names that other account. `account_name` is null, because this
  program doesn't know its name. Exit code 3.

Nothing was registered or changed after the last four. `signed_in` comes 10 seconds after
`link` at the earliest, so that a second browser is noticed. An older version of `ck account`
doesn't know `--sign-in` and ends with exit code 2 and no line.
