# Linked computer keys

`replies.json` holds one reply to `GET /v1/machine/keys?linked=1` with three computers: one with its Connected
Devices entry, one that certainly has none (`null`), and one for which the service can't tell (no member).
The rules are in `docs/machine-key-contract.md`.

`workers/account/test/machine-linked-keys.test.ts` records it with `UPDATE_MACHINE_KEY_VECTORS=1` and compares it otherwise.
