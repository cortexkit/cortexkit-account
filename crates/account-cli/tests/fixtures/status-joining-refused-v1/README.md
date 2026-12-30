# `ck account status --json` joining refusals v1

Each JSON file is exact stdout, including its final newline. The real CLI test
`joining_pair_refusal_is_current_and_has_recorded_stdout` in
`tests/device_approval/status_joining.rs` runs with a temporary account state,
a local Connected Devices stand-in and an HTTP stand-in. The account and keys
are synthetic.

| File | Scenario | Exit |
| --- | --- | --- |
| `approved-refused.json` | The account approved the request; Connected Devices could not verify the service's answer. | 0 |
| `waiting-refused.json` | The account request still waits for approval; Connected Devices reports the same refusal. | 0 |
| `approved.json` | The next Connected Devices check succeeds, so the refusal is gone. The account key still needs to be collected. | 0 |
