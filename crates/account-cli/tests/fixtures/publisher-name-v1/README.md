# Browser publisher-name wire recordings

`account.json`, `catalog.json` and `SHA256SUMS` are copied byte for byte from
`cortexkit-cloud`, branch `land/publisher-name`, commit `efb09551`, directory
`test-vectors/publisher-name-v1`. Verify the SHA-256 sums in this directory with
`sha256sum -c SHA256SUMS`. In a checkout of `cortexkit-cloud`, the source bytes can
also be compared with each vendored file:

```sh
for file in account.json catalog.json SHA256SUMS; do
  git show "efb09551:test-vectors/publisher-name-v1/$file" | cmp - "<fixture-dir>/$file" || exit 1
done
```

The recorded tokens, keys and names are synthetic. Do not send the requests to
live services. The Account recording includes pasted and loopback handoffs; the
app uses only the loopback variant. The Account recording also covers human
authorization as a service capability; the app always uses a computer token
to start the sign-in.
