# What `ck account login --pair --json` prints

For apps that show the sign-in to a person. Each file is the output of one run, one JSON
object per line. The test `a_key_retired_at_the_join_shows_a_second_link` in
`tests/pair_login/start_again.rs` runs the real program and compares every line. Only the
service's address differs there. The tokens are made up and open nothing.

`two-links.jsonl`: the account has retired this computer's key, and says so only after the
person signed in. The program makes a new key. A sign-in is bound to its key, so a second
`link` with a new comparison phrase follows in the same run. Show it like the first one, for
example with "This computer gets a new key, so please sign in once more." In this run nobody
finishes the second sign-in, so it ends with `refused` and `sign_in_timeout`. After a finished
one, the usual lines follow: `code`, `waiting` for `approval`, `done`.

`shared-permissions-declined.jsonl`: Connected Devices did not confirm that the computer should
keep its data and permissions in the account. The join never starts. The test
`declining_shared_permissions_withdraws_staging_and_keeps_stdout_json` replays this sample and
checks that the question stays on standard error.
