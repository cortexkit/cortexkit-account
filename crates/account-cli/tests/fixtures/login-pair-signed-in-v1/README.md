# What `ck account login --pair --json --signed-in` prints

For apps that have just signed a person in and add the computer they run on with that sign-in.
Each file is the output of one run, one JSON object per line. The tests in
`tests/pair_login/signed_in.rs` run the real program against a stand-in for the account service
and compare every line. Only the service's address differs there. The tokens are made up and
open nothing. The events are the same as without `--signed-in`; there
are no new ones.

The app writes one line to stdin, and may keep stdin open:

    {"account":"01K00000000000000000000F02","account_jwt":"<token>","signin_context":"<context>"}

- `joined.jsonl`: the account never had a computer, and this one is in it at once. Exit code 0.
- `waiting-for-approval.jsonl`: the same, but a device has to approve the computer first. Show
  `code`, as without `--signed-in`. Exit code 0.
- `not-first-computer.jsonl`: the account has or had a computer. The run goes on with the
  browser without a `refused` line. Open the link and show the phrase, as without
  `--signed-in`. Exit code 0.
- `not-first-computer-at-registration.jsonl`: another computer joined between this program's
  two requests. The lines are the same as before.
- `retired-key.jsonl`: this computer's key was removed from another account, and the service
  says so at the registration. The program makes a new key and uses the same sign-in for it,
  so nothing of this shows. Exit code 0.
- `bad-input.jsonl`: the line was not the JSON object above. If none comes within 10 seconds,
  the code is the same and the message says so. Exit code 1.
- `other-account.jsonl`: the token belongs to another account than `account`. Exit code 1.

After the last two nothing was sent and nothing changed on the computer. An older version of
`ck account` doesn't know `--signed-in` and ends with exit code 2 and no line.
