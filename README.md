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

`ck-account` runs from the CortexKit installation that `ck setup` creates
(`<root>/bin/ck-account`). It runs `ck-auth` and `ck` only from that same
installation, after checking their ownership and permissions, and never searches
`PATH` for them. Use it as `ck account` through the CortexKit dispatcher.

## Commands

| Command | What it does |
| --- | --- |
| `ck-account login` | Sign in and enroll this computer. |
| `ck-account status` | Show the signed-in account and this computer. |
| `ck-account devices` | Review approvals and manage connected devices. |
| `ck-account rename <name>` | Rename this computer. |
| `ck-account link` | Merge a second account into your main account. |
| `ck-account relay connect github` | Connect GitHub event delivery. |
| `ck-account publisher-key --scope <name>` | Register or recover a catalog publisher key. |
| `ck-account delete` | Request account deletion. |

Run `ck-account --help` for all commands and options.

## Security

Report suspected vulnerabilities privately through GitHub: open this repository's
**Security** tab and choose [Report a vulnerability](https://github.com/cortexkit/cortexkit-account/security/advisories/new).
Do not post them in public issues or discussions.

Licensed under the [MIT License](LICENSE).
