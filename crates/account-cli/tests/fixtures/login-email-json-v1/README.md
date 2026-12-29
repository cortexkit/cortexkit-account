# Email sign-in with `ck account login --pair --json`

Each JSONL file shows stdout for a run. The data are synthetic: the link and code open nothing.
`approved.jsonl` starts at the sign-in link and ends after the computer and Connected Devices
finish joining. `declined.jsonl` ends with exit 3 after the account declines the request while
the command waits. `resume.jsonl` shows what `login --pair --json --resume` prints for a saved
request before the caller stops waiting. It never gives a new sign-in link. `methods.jsonl`
is a separate offline probe: `login --methods` prints the methods this version offers and exits
0. Do not combine it with login options. An older version gives a usage error for the probe.
`cooldown.jsonl` shows a new attempt during the pause after a request ended. After sign-in, the
service returns HTTP 429 `enrollment_cooldown`. The CLI exits 1 with a `refused` event, a
top-level `retry_after_s` in seconds, and `enrollment_cooldown` in `causes`. Use the reported
seconds to decide when to try again.

Start a browser sign-in with `login --pair --json --method email --account EXPECTED`. The caller
opens the `link` URL and shows the comparison phrase. The person compares it with the phrase
in the browser, then enters the address and the emailed sign-in code **on the browser page**.
`--account` matches the verified email address or the account ID (ULID); it does not fill in
the address or choose where the code is sent. The browser returns the completion code to the
CLI's local listener; the caller does not read or paste it. If the CLI emits a `code` event,
show that code to the person to enter on an approving device. Do not log sensitive events.

If the account does not allow an emailed code to add this computer, the browser explains why.
That refusal does not reach the CLI. Its last event is `waiting` for `sign_in` until the caller
stops it or it ends with `refused` and `sign_in_timeout`. Stop this run before starting another.

An app that has signed the person in by email can also use `--signed-in` to supply the sign-in
on stdin, including the account ID, its human account token and its matching sign-in context.
The service can use that sign-in without a browser to add the account's first computer. If the
account has or had a computer and needs the browser flow, `--method email` chooses email for
that fallback. `--signed-in` is used instead of `--account`.
