# The account service and a computer that is added with a code

Recorded by the account service's own tests (`test-vectors/add-computer-v1` of the service, with its
contract `docs/add-computer-contract.md`). All keys, names, addresses and accounts are invented, and
the credentials open nothing.

These are the parts of the service's two files that the new computer takes part in. The entries are
unchanged; the requests of the other devices are left out, except `message 3`, whose body the new
computer reads.

- `whole-way.json`: three complete runs, every request with its reply in order. From the file with
  the SHA-256 `22212409f0e423f60a4747843d76291022072626420ed81cf6b7784bb76b5a8c`.
- `rendezvous.json`: the refusals and the last states that a new computer can meet. From the file
  with the SHA-256 `6ee2ae52a52b020db3fca1cd11b1bfd57ad37b99b424d3a2eacbbe678ee8f416`.

The tests in `tests/new_computer/recorded.rs` replay them through the real program. Its vault has the
recorded computers' test keys (the seeds are one byte, repeated), and it draws the recorded id and
secret. The recordings come from a Mac: on another system only the platform, its hash and the
signature over that hash differ.
