# CortexKit Account CLI

**Alpha:** Commands and output may change between releases.

`ck-account` signs this computer in to the CortexKit account service, manages
connected devices and sign-in methods, and connects GitHub events to this computer.

## Install

See the [releases page](https://github.com/cortexkit/cortexkit-account/releases) for
signed releases. The macOS program is signed with Developer ID and its ZIP is
notarized by Apple, so browser downloads can pass Gatekeeper's notarization check.
Download the build for your platform and follow the release's verification and
installation instructions.

| System | Package |
| --- | --- |
| macOS 15 or later, Apple silicon | `ck-account-darwin-arm64.zip` |
| macOS 15 or later, Intel | `ck-account-darwin-x64.zip` |
| Linux, x86-64 | `ck-account-linux-x64.zip` |
| Linux, Arm64 | `ck-account-linux-arm64.zip` |
| Windows, x86-64 | `ck-account-windows-x64.zip` |
| Windows, Arm64 | `ck-account-windows-arm64.zip` |

If you're unsure which Mac you have, open **Apple menu → About This Mac**. A
**Chip** entry names Apple silicon; an Intel **Processor** entry means you need
the Intel package.

`ck-account` runs from the CortexKit installation that `ck setup` creates
(`<root>/bin/ck-account`). It runs `ck-auth` and `ck` only from that same
installation, after checking their ownership and permissions, and never searches
`PATH` for them. Use it as `ck account` through the CortexKit dispatcher.

## Commands

| Command | What it does |
| --- | --- |
| `ck-account login [--pair \| --no-pair]` | Sign in and enroll this computer. `--pair` also joins it to Connected Devices. If Connected Devices is signed in here already, `--pair` adds only the account key, to the same account. |
| `ck-account status` | Show the signed-in account and this computer. |
| `ck-account devices list [--all]` | Show the computers in your account, then what is waiting or changed recently. When known, the Connected Devices name comes first: `Beech (host-name)`. `--all` also shows older changes. |
| `ck-account devices list --json` | Print one [read-only JSON report of active computers](docs/account-cli-design.md#listing-computers-for-an-app). It includes `connected_name` when known. Cannot be combined with `--all`. |
| `ck-account devices add [<code>]` | Add a new computer with the 12 digits that it shows. It works in a terminal, also without a screen. You see what the computer will get before you agree, and Connected Devices asks you once to verify it's you. |
| `ck-account devices leave [--json]` | Take this computer out of its account: its account key and Connected Devices. |
| `ck-account devices cancel [<id>]` | Cancel the request of a device that wants to join your account, also after it was approved, as long as it isn't in yet. A device that is in already has to be removed. Without an id, withdraw the request that this computer itself waits with. |
| `ck-account devices remove <name-or-key-id> [--method <method>]` | Remove a computer by either exact name from the list. If the name matches more than one computer, use the key ID. Removing another computer needs a fresh sign-in. For this very computer, use `this-computer`. |
| `ck-account rename <name>` | Rename this computer. |
| `ck-account link` | Add another way to sign in to your account, or merge a second account into it. |
| `ck-account relay connect github` | Connect GitHub event delivery for this computer and the computers that share their keys with it. |
| `ck-account relay unbind <installation-id> [--method <method>]` | Unbind a GitHub installation for every computer on the account. This needs a fresh sign-in. |
| `ck-account publisher-key --scope <name>` | Register or recover a catalog publisher key. |
| `ck-account delete` | Request account deletion. |

Run `ck-account --help` for all commands and options.

To add this computer, choose GitHub, Google, Apple, Passkey or Email, or set
`--method` (`github` is the default without a terminal). An emailed code can add
a computer only if the account asks one of its devices for approval. The computer
then waits for approval. If nobody answers, it gets in after 48 hours, or up to
7 days. If the account can't add a computer by email, the browser explains why.

On a new terminal sign-in, if Connected Devices is available and not signed in,
login offers to connect this computer to your other devices with the same sign-in.
Press Enter to do both, answer no to sign in only, or use `--no-pair` to skip the
question. When login waits for the browser to send back the code, open the link on
this computer. Add `--paste` to open it on another device instead.

If this computer's account key already works but Connected Devices needs to sign
in again, run `ck account login --pair` in a terminal. If approval is needed,
Credential Vault 0.9.0 or later can ask you to verify it's you and connect this
computer right away. If you don't allow it here, another device can still approve
the request, or it can join by itself after the waiting period.

A new computer can show a code of 12 digits instead. On a computer that is in your
account, run `ck account devices add` and type them. Add only a computer that you're
setting up yourself: if somebody sent you the code, don't. A computer in another network
works only after ten minutes. Until then you can take it back with the command that
`devices add` shows.

For apps that drive GitHub connection, `ck account relay connect github --json`
streams one flushed JSON object per line (`link` with `sensitive: true` for the app
to open, `waiting`, `resumed`, `saving`, then `done` or `refused`) without opening a
browser itself; never log the `link` URL. `relay status` and `relay disconnect`
with `--json` print one object whose `outcome` carries `state` and `installations`.

To confirm a removal or an unbind, choose a method from your account or give `--method` with
`github`, `google`, `apple` or `passkey`. An email code can't confirm them. For Connected Devices rather than account
computers, use `ck callosum devices remove`.

After you remove another computer, `ck account devices remove` lists the keys and
passwords the Credential Vault knows that computer had, when a list is available.
It may be incomplete. Change those keys and passwords where they come from:
removing the computer does not erase its copies.

Removing this very computer with `ck account devices remove` takes only its account key.
Connected Devices stays signed in here. To take out both, run `ck account devices leave`: Connected
Devices asks you once to verify it's you. Sign-ins and keys that were copied to your other computers
stay there. If something breaks off in between, run the same command again.

On networks that inspect connections, CortexKit uses the certificates your computer trusts.
If your computer reaches the internet through a proxy, CortexKit uses it: the one in
`HTTPS_PROXY`, or the one in the macOS or Windows network settings.

## Security

Report suspected vulnerabilities privately through GitHub: open this repository's
**Security** tab and choose [Report a vulnerability](https://github.com/cortexkit/cortexkit-account/security/advisories/new).
Do not post them in public issues or discussions.

Licensed under the [MIT License](LICENSE).
