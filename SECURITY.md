# Security policy

Report vulnerabilities privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/cortexkit/cortexkit-account/security/advisories/new>). Do not open a public
issue, pull request or discussion for a suspected vulnerability.

Include what you found, the commit or release it affects, and the steps or a proof of concept
that reproduces it. Please test only with your own account and your own computers.

This repository holds the `ck account` command. The computer's key it signs with is kept by the
credential vault, whose policy and threat model are in
[its own repository](https://github.com/cortexkit/claustrum/blob/master/SECURITY.md).
