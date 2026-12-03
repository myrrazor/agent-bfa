# Security Policy

## Supported versions

ActionGate is pre-1.0. There are no tagged releases yet. Only the latest
commit on `main` (currently versioned `0.1.0` in `pyproject.toml`) is
supported. Older snapshots of this repository are unsupported.

| Version | Supported |
| --- | --- |
| 0.1.0 on `main` | Yes |
| Any earlier commit | No |

## Reporting a vulnerability

Please report security issues through GitHub's private vulnerability reporting
on this repository:

https://github.com/myrrazor/actiongate/security/advisories/new

Do not open a public issue, pull request, or discussion for a vulnerability.
Do not post exploit details in chat, email, or other public channels.

We aim to acknowledge a report within 5 business days, and to share an
initial assessment or remediation plan within 14 days. Fixes for confirmed
issues will ship as a pull request or coordinated advisory, depending on
whether the repository is public at the time.

## Scope

This policy covers the software in this repository:

- The local broker, operator CLI, and loopback operator console
- The optional MCP adapter (`actiongate-mcp`)
- The Linux fingerprint helper and the macOS LocalAuthentication helper
- Policy storage, approval state, and the Unix-socket agent protocol

The following are out of scope unless they are caused by a bug in ActionGate
itself:

- Compromise of the operator account, OS, browser profile, or device
- Physical access to the machine, or a compromised authenticator or biometric
  sensor
- Behavior of an executable the operator has chosen to approve, including
  interpreters or tools that later read untrusted input
- Bugs in a third-party agent, MCP client, or harness
- Deployments that run the broker and the agent under the same account
  (including `--development`) and treat that as production isolation

## Threat model

ActionGate is a fail-closed approval layer. An agent may submit a
preconfigured action name and later read status and bounded output. It cannot
supply the command, arguments, environment, or working directory. Approval
requires the configured human factor (password, TOTP, and/or a native
biometric match). The broker checks kernel peer credentials on the agent
socket (`SO_PEERCRED` on Linux, `getpeereid` on macOS). Same-UID agent access
is refused unless `--development` is set explicitly.

Before execution, the broker re-checks that the configured executable is still
the trusted, non-setuid file recorded in the policy. Identity is the file's
device, inode, size, ctime, mtime, and mode — not a content hash. A policy change
invalidates pending requests. The loopback console uses a short-lived,
single-use launch link and requires operator proof for policy edits.

The trust boundary ends at the operator account, the operating system, the
authentication device, the installed ActionGate code, the operator's browser
or terminal, and the approved executables. ActionGate does not sandbox those
executables. Operators must keep the agent on a separate unprivileged account
without direct access to the protected resource, and must protect the state
directory, socket, native helpers, and approved binaries from the agent.
