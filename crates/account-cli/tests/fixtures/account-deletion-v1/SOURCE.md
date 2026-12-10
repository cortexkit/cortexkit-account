# Account deletion observations

`account.json` and `catalog.json` contain recorded service replies.

- `account.json` SHA-256: `30fdb48bbcb91f52439990e7788865392b69bc58f11d2d3a1617a02ea3639d08`
- `catalog.json` SHA-256: `e0c41bf32a861f3e3f88e9feafc61aa4e273f571915522e6685d606accdc5062`

The recorded credentials and attestations are test fixtures, not credentials
for the live service. Replay the reply bodies as recorded; the account service
uses flat errors while the catalog uses an error envelope.
