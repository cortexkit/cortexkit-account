# What `ck account login --pair --json --new` prints

For apps that show the page on a new computer. Each file is the output of one run, one JSON object
per line. The test `every_recorded_run_is_what_the_program_prints` in `tests/new_computer.rs` runs
the real program and compares every byte. All names, ids and codes are made up.

`methods.jsonl` is what `ck account login --methods` prints. A program without `new_computer` in it
doesn't know this way.

`two-computers-with-one-name.jsonl` has `fingerprint` beside each name in `works_with`, and
`by_fingerprint` beside `by`: 32 hex digits that tell two computers with the same name apart. Both
are missing with an older Connected Devices.

`status-before-continue.jsonl` is `ck account status --json` on a computer that was added but on
which nobody pressed "Continue" yet: `added_not_used` has `by`, `by_fingerprint` if it is known, and
`at_ms`. It is missing as soon as somebody has continued, undone it, or removed the computer. Then
`ck account login --pair --json --new` gives the page again.

The files that begin with `continue-pressed` are runs of `ck account devices accept --json`.

`add` comes again whenever a code was used up or is about to run out: draw only the newest one.
`digits` and `qr` are secret while they live, so never write them into a log. The last line is
always `done` or `refused`. `ck account login --help` describes every line.
