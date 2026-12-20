# Security Policy

## Reporting a vulnerability

Please report security issues **privately**, not in a public issue.

Use GitHub's private vulnerability reporting for this repository:
**Security → Report a vulnerability** (the "Report a vulnerability" button on
the repo's Security tab). That opens a private channel visible only to the
maintainers.

Please include enough to reproduce: what you did, what happened, and what you
expected. If you have a proof of concept, attach it. You can expect an initial
response within a few days.

## Scope

CryptBox protects **data at rest and in transit**. It deliberately does **not**
defend against a compromised endpoint — malware already running as you, a
keylogger, or a process reading this program's memory while it is unlocked can
defeat any local encryption tool. Reports in that category are documented
limitations rather than vulnerabilities; see "What this does not protect
against" in the README.

In scope, and very much wanted:

- Any way to recover vault contents without the password or recovery key.
- Any way to bypass authentication, or to open an account file on a machine it
  was TPM-bound away from.
- Weaknesses in the container format, key derivation, or the hybrid
  post-quantum key establishment.
- Key material persisting in memory or on disk when it should not.
- Integrity / tamper-evidence checks that can be defeated silently.

## Supported versions

This is pre-1.x in spirit; only the latest `main` is supported. Please test
against the current code before reporting.
