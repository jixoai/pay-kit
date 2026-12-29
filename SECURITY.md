# Security Policy

## Supported versions

Security fixes are provided for the latest tagged release on `main`.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on the repository page
(`https://github.com/jixoai/pay-kit/security/advisories/new`). This creates a
private GitHub Security Advisory visible to the maintainers.

Include:

- the package and function involved;
- a minimal reproduction or failing test;
- the impact (for example signature bypass, parsing ambiguity, or overflow);
- any suggested fix.

You should receive an acknowledgement within a few business days. Please allow
time for a fix and coordinated disclosure before publishing details.

## Scope

In scope: protocol signature verification (`sign`, `webhook`, `epay`), strict
parsing and encoding, QR payload validation, integer amount handling, and any
behavior that could lead to accepting tampered or malformed input.

Out of scope: vulnerabilities in applications that assemble these packages,
network or storage layers outside this repository, and social engineering.

## Hardening notes for users

- Verify signatures over exact raw bytes; never re-serialize JSON before
  verifying a webhook.
- Keep signing secrets at least 32 bytes and load them from a secret store.
- Perform replay detection (nonce/timestamp/event_id) in your service; these
  packages are stateless.
- Treat amounts as integer cents and reject values outside documented bounds.
