# "Continue" on a computer that was in another account before

What `ck account devices accept --json` prints, from `ck account` 0.1.14 on, when this computer has
chats, saved keys or permissions of an earlier account. Every other computer prints what
`login-pair-new-computer-v1` has.

- `accepted` with `asks: true`: the computer counts as accepted, but a question comes. Stay on the page.
- `confirm` with `for: "earlier_work"`: now Connected Devices asks "Verify it's you".
- `done` as always. `work_stays_apart: true` after a no, or without an answer: the computer works in
  the new account, and its earlier work isn't in it.

The tests compare these files with what the program prints.
