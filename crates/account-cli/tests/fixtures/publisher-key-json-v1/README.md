# `ck account publisher-key --json` samples

These are complete stdout streams from CLI tests with stand-in account, catalog and
vault services. The names, comparison phrases and URLs are synthetic; the local
test account server's ephemeral origin is shown as `https://account.example.test`.
Links are sensitive in real runs; the app, not the CLI, opens them. Each line is
a separate JSON object. The first link names the browser sign-in method and the
comparison phrase. There's no device code to copy. If the listener supplies a
local `open` URL, that field is also part of the link.

- `direct-claim.jsonl`: a new personal scope claimed with GitHub sign-in alone.
- `first-claim.jsonl`: a new scope that still needs a second GitHub authorization link.
- `direct-refusal.jsonl`: a claim refused without a second link or key write.
- `first-key.jsonl`: a claimed scope that has no keys yet.
- `already-registered.jsonl`: the vault key is already registered, so no sign-in occurs.
- `other-key-exists.jsonl`: another key publishes for the scope; no link or catalog write.
- `replace.jsonl`: the same scope with `--replace`; the local key takes over publishing.
- `github-refused.jsonl`: GitHub could not prove that the name belongs to the person.
- `sign-in-cancelled.jsonl`: the person cancels at the account sign-in step.
- `not-signed-in.jsonl`: this computer is not signed in, so the vault is never asked.
- `not-confirmed.jsonl`: the person declines the vault's verification question.
- `other-account.jsonl`: the completion challenge names a different account, so the
  CLI refuses to sign it. Normally the browser itself catches the wrong account
  and lets the person choose again before it sends anything to the CLI.
- `email-sign-in.jsonl`: first-key registration with an emailed code as the browser
  sign-in method.
- `former-key.jsonl`: this computer's key used to publish for the scope but is no longer valid.
- `rate-limited.jsonl`: the catalog asks the caller to wait 37 seconds.
- `catalog-unreachable.jsonl`: the catalog connection fails without an HTTP reply.

The publisher-key tests compare these bytes with actual command output and check
`SHA256SUMS`. To record intentional changes from the repository root:

```sh
CK_ACCOUNT_RECORD_PUBLISHER_JSON=1 cargo test --locked -p cortexkit-account-cli --features test-seam --test publisher_key json_output:: -- --skip json_samples_match_their_checksums
cd crates/account-cli/tests/fixtures/publisher-key-json-v1
sha256sum *.jsonl > SHA256SUMS
```
