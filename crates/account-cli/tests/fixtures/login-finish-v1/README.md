# Saved enrollment command samples

`cases.json` records exact stdout lines (including their final newline) and
process exit codes for `ck account login --finish` and `ck account status --json`
while a computer joins. `status_` names identify the status command samples.
The identifier and activation time are synthetic. The executable tests compare
the complete stdout bytes to these samples, and expect no stderr.

The quiet login finishes only requests the computer has already saved. It can
be run again after `busy`, `waiting`, `unreachable`, or `unfinished` without
starting a new request. `cancelled` does not remove the saved request. `failed`
has a short client-defined code and no service message or credential.

When present, `joining` describes a saved request, not a signed-in account.
`approved` means the service has let the computer in but local completion is
not done, `cancelled` means the request is no longer eligible, and `unknown`
means the client could not read its state. `by_itself_at_ms` is a Unix time in
milliseconds and is present for `waiting` when the service can name a time.

`resume.json` holds every line of `ck account login --pair --json --resume`, in order, with
the exit code. The command goes on with a request that this computer already made, for
example to show its code again after a restart. It takes no `--method`, and there is never a
`link`. `nothing` also stands for a first try that never reached the account. `busy` means
that another program is finishing the request right now, which can take up to 90 seconds.
The code is synthetic.
