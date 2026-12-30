# `ck account devices list --json` v1

Each JSON file is exact stdout, including its final newline. The real CLI tests in
`tests/device_approval/list_json.rs` run with a temporary account state, a vault
stand-in and an HTTP stand-in. The account and keys are synthetic.

| File | Scenario | Exit |
| --- | --- | --- |
| `computers.json` | Replays `../machine-linked-keys-v1/replies.json` without changing the service reply. Study is linked, Server is this computer and unlinked, and Laptop's link is unknown. | 0 |
| `not-signed-in.json` | No saved account state. | 0 |
| `vault-locked.json` | The vault refuses to sign because it is locked. | 1 |
| `unreachable.json` | The service closes the connection before answering the machine token challenge. | 1 |
