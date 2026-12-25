# Security Policy

`p12-keystore` parses PKCS#12 files that may come from untrusted sources, and handles passwords, private keys and secret
keys. Security reports are welcome.

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security vulnerability.**

Report it privately in one of these ways:

1. Preferred: [GitHub private vulnerability reporting](https://github.com/ancwrd1/p12-keystore/security/advisories/new).
2. Email: dmitry@pankratov.net, with `[p12-keystore security]` in the subject line.

Please include the affected version, the enabled features, steps to reproduce or the affected code, and the impact you
believe it has. A small file that shows the problem helps, but do not send real keystores, private keys or passwords.

## What to expect

The library is maintained by a single volunteer, so these are best effort:

* acknowledgement of the report within 7 days;
* an initial assessment within 14 days;
* a fix released as soon as practical, depending on severity and complexity.

Fixed vulnerabilities are disclosed through a GitHub security advisory and noted in the [changelog](CHANGELOG.md).
Reporters are credited unless they ask not to be. Please keep the details private until the fix is released or 90 days
have passed, whichever comes first; the deadline can be extended by agreement.

## Scope

Examples of issues that are in scope:

* panics, memory-safety bugs or excessive use of time or memory caused by a crafted file, within the default limits;
* a file accepted although its MAC is present and does not match;
* private keys, secret keys or passwords in error messages or `Debug` output;
* weak or predictable salts, initialization vectors or generated secret keys;
* written files that are not protected with the algorithms and iteration counts that the caller asked for.

Out of scope:

* the acceptance of files without a MAC, and the lack of certificate validation, which are documented behavior;
* the consequences of raising the limits in `Pkcs12Limits`;
* the weakness of the legacy algorithms (Triple DES, 40-bit RC2, SHA-1), which are supported for compatibility;
* vulnerabilities in the PKCS#12 format itself;
* vulnerabilities in dependencies that do not affect this library.
