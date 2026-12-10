# Account-status response vectors

`account-self.json` contains recorded account service replies for account status.

| File | SHA-256 |
| --- | --- |
| `account-self.json` | `210b445aae4c9422bd1e3e897a200537d1f62db578e11c815f94c8133adae8af` |

The account-status integration tests hash these exact bytes, round-trip every successful
account reply byte for byte, and exercise both expired-bearer refusals and the refusal
returned when this computer's revoked signing key asks for a short-lived worker token.
