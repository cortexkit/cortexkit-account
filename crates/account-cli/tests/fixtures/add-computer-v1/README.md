# The account service and a computer that is added with a code

Recorded by the account service's own tests (`test-vectors/add-computer-v1` of the service, with its
contract `docs/add-computer-contract.md`). The files name no commit, so the hashes below say which
recording it is. All keys, names, addresses and accounts are invented, and the credentials open
nothing.

These are the parts of the service's two files that the new computer takes part in. The entries are
unchanged; the requests of the other devices are left out, except `message 3`, whose body the new
computer reads.

- `whole-way.json`: five complete runs, every request with its reply in order. From the file with
  the SHA-256 `c95df03ac8b26298b77a89214880e0995e143d08f7ee72cbced4704da37f02f2`.
- `rendezvous.json`: the refusals and the last states that a new computer can meet. From the file
  with the SHA-256 `96e6146b44c9a26f99552e6b3732cf638e9f5bd3e9a05e911ab36c6169ad2250`.

The tests in `tests/new_computer/recorded.rs` replay them through the real program. Its vault has the
recorded computers' test keys (the seeds are one byte, repeated), and it draws the recorded id and
secret. The recordings come from a Mac: on another system only the platform, its hash and the
signature over that hash differ.
