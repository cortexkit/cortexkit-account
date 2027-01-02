# `ck account publisher-key --json` samples

These are complete stdout streams from CLI tests with stand-in account, catalog and
vault services. The names, sign-in codes and URLs are synthetic. Links are sensitive
in real runs; the app, not the CLI, opens them. Each line is a separate JSON object.

- `first-claim.jsonl`: a new scope, including the GitHub authorization link.
- `first-key.jsonl`: a claimed scope that has no keys yet.
- `already-registered.jsonl`: the vault key is already registered, so no sign-in occurs.
- `other-key-exists.jsonl`: another key publishes for the scope; no link or catalog write.
- `replace.jsonl`: the same scope with `--replace`; the local key takes over publishing.
- `github-refused.jsonl`: GitHub could not prove that the name belongs to the person.
- `sign-in-cancelled.jsonl`: the person cancels at the account sign-in step.
- `former-key.jsonl`: this computer's key used to publish for the scope but is no longer valid.
- `rate-limited.jsonl`: the catalog asks the caller to wait 37 seconds.
- `catalog-unreachable.jsonl`: the catalog connection fails without an HTTP reply.
- `unsupported-method.jsonl`: the chosen sign-in method cannot be used in a window.

The publisher-key tests compare these bytes with actual command output and check
`SHA256SUMS`. To record intentional changes from the repository root:

```sh
CK_ACCOUNT_RECORD_PUBLISHER_JSON=1 cargo test --locked -p cortexkit-account-cli --features test-seam --test publisher_key json_output:: -- --skip json_samples_match_their_checksums
cd crates/account-cli/tests/fixtures/publisher-key-json-v1
sha256sum *.jsonl > SHA256SUMS
```
