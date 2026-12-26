# Saved enrollment command samples

`cases.json` records exact stdout lines (including their final newline) and
process exit codes for `ck account login --finish` and `ck account status --json`
while a computer joins. `status_` names identify the status command samples.
The identifier and activation time are synthetic. The executable tests compare
the complete stdout bytes to these samples, and expect no stderr.

The quiet login finishes only requests the computer has already saved. It can
be run again after `busy`, `waiting`, `unreachable`, or `unfinished` without
starting a new request. `cancelled` does not remove the saved request, and does not say
that an account key which this computer already collected stopped working: the login
finds that out. `failed` has a short client-defined code and no service message or credential.

When present, `joining` describes a saved request, not a signed-in account.
`approved` means the service has let the computer in but local completion is
not done, `cancelled` means the request is no longer eligible, and `unknown`
means the client could not read its state. `by_itself_at_ms` is a Unix time in
milliseconds and is present for `waiting` when the service can name a time. If it has passed,
the computer is let in at any moment. It is missing when nobody can say when the computer is
let in without an approval, for example because something holds the request back.

`resume.json` holds every line of `ck account login --pair --json --resume`, in order, with
the exit code. The command goes on with a request that this computer already made, for
example to show its code again after a restart. It takes no `--method`, and there is never a
`link`. `nothing` also stands for a first try that never reached the account. `busy` means
that another command works on this computer's sign-in. `login --finish` is done after at most
90 seconds, but a login that waits for a person or for the approval has no time limit, and the
sample does not tell which one it is.
`cancelled_account_key` is a request for the account key alone, `cancelled_before_it_waited` a
pair request whose first answer was lost, and `missing` a pair request that the account does not
find any more. All three have the code `enrollment_cancelled`; only a request that was really
cancelled makes the next one wait. The code is synthetic.
