# Verification

The final Linux host run passed 52 tests. Two cases selected other environments. The distinct-UID test passed separately in the disposable Linux container below. The native Darwin ACL test requires macOS.

To run the suite yourself, open a terminal in the source folder and run `python3 -m unittest discover -v`. Tests that need the optional MCP package, another OS or a separate-user environment explain why they were skipped.

## Separate Linux accounts

The integration test passed in an ephemeral Debian container running Python 3.11.18 with networking disabled and a read-only root filesystem. Its test driver started the broker as UID 12001, the agent as UID 12002, and a third client as UID 12003. Each process used the same socket access group. Development mode was off.

- The agent received a filesystem permission error when it tried to read an operator-owned report directly. The operator dashboard launch file was also inaccessible.
- The third client connected to the socket and received an explicit UID denial from the broker. This exercised the kernel peer-credential check after filesystem access succeeded.
- The authorized agent submitted a named action through the CLI. Before approval, it received a pending status and empty output. The operator HTTP interface showed the exact executable, arguments and requested factors.
- The operator supplied the gate password and a six-digit code calculated from the enrolled seed by an independent test implementation. The broker read the protected report. The agent retrieved its exact contents and exit code 0 through the status CLI.
- A web policy change from password-plus-authenticator to password-only supplied a valid session and the correct password but omitted the code. The broker returned HTTP 400. The next agent request still required both factors. An attempt to approve it with the previously consumed code failed. The operator denied the request. Its final status contained no output.

The test uses a disposable fixture containing the text `authorized fixture output`. To reproduce it from the repository root on a machine with Docker, run the following command. The temporary copy makes the source readable to all three test UIDs without changing the host checkout.

```sh
tar -cf - actiongate tests | docker run --rm -i --network=none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777 \
  -e PYTHONDONTWRITEBYTECODE=1 -e ACTIONGATE_UID_TEST=1 python:3.11-slim \
  sh -euc 'mkdir /tmp/suite && cd /tmp/suite && tar xf - && chmod -R a+rX . && python -m unittest -v tests.test_integration'
```

## Browser and terminal

The Linux workspace ran Python 3.12.14 and headless Chromium 156.0.8078.79. The browser interacted with a live operator console over the loopback interface. For this run the kernel exposed one UID, so the broker explicitly enabled development mode. Both runs used fresh temporary state and disposable credentials.

- A pseudo-terminal exercised the interactive CLI password setup, authenticator enrollment and setup-code confirmation.
- Chromium opened the private launch link and created a password-plus-authenticator rule using the gate password and a fresh code. The UI displayed the request ID and each argument for `["/usr/bin/printf", "%s", "quarterly report"]`. The operator entered the password and another fresh code, and the agent CLI retrieved `quarterly report` and exit code 0.
- The editor required a code for an attempted change to password-only. Submitting the previously used code with the correct password produced an authentication error. An independent CLI read confirmed that the stored rule still required both factors.
- While the edit dialog was open, the trusted operator CLI revised the same rule. The browser refused to save its stale revision even with valid factors. Reopening the dialog showed the CLI's change.
- The operator selected and denied a second request. Editing and deleting the rule through the UI each succeeded with a password and a fresh authenticator code. Reopening the consumed link in a fresh browser page displayed a denial. The Linux rule editor disabled the biometric choices. The approval screen fit both the desktop layout and a 390-pixel-wide viewport.
- The noninteractive service wrote its launch URL to a mode-0600 file. Its standard output and error contained no launch token.
- A separate password-only CLI approval displayed the command and review digest, required typed confirmation and prompted for the gate password. The waiting agent CLI returned the exact output and exit status.

## Platform coverage

The optional MCP stdio adapter completed real client handshakes using versions 1.29.0 and 1.30.0 of the official Python SDK. Clients listed the two agent tools, submitted a request and retrieved the approved command's output. Submitting an action or reading results outside the configured adapter allowlist returned a tool error. A clean virtual environment installed the package and its console entry points.

The Linux fingerprint helper compiled against Linux-PAM and passed its native checks for the exact fingerprint-only policy, refusal of password prompts and rejection of unsafe paths. Invoking the helper without its provisioned service failed closed. An independent check using the packaged fingerprint module returned `PAM_AUTHINFO_UNAVAIL` without a reader service. The available Linux computer could not compile or run Apple LocalAuthentication or exercise native macOS peer credentials and ACLs. The platform CI workflow includes macOS compilation and tests. Physical fingerprint or Touch ID checks still require compatible hardware. The [hardware acceptance procedure](../native/README.md) covers successful matches, cancellation or timeout, and unavailable or unenrolled sensors.
