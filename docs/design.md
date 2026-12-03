# How ActionGate enforces approval

An agent asks for a named action. The operator reviews the stored command and authenticates for that request. The component with permission to run the command verifies the approval and performs the action. The agent receives a request ID to check its progress. Execution credentials stay with the operator.

## Where enforcement lives

| Component | Runs as | Authority |
| --- | --- | --- |
| Agent and its harness adapter | A dedicated unprivileged agent account | Submit action names and read results through the Unix socket |
| Broker and operator tools | A separate trusted operator account with access to the protected resource | Own policies, factor enrollment, approval state and execution |
| Local operator console | Browser in the operator's trusted session | Review requests, submit factors and administer policies using a private launch link |
| Protected command | The operator account | Perform one preconfigured operation using the operator's access |

For example, an agent might need a report from an operator-readable file. Grant read access to the broker account and configure a fixed command that produces the intended summary. Give the agent access to the socket and the summary. If the agent can also read the original file, the OS has already given it a route around approval. The same rule applies to an API token, an alternate connector and a writable script that the operator later runs. Protect the operator's browser profile, terminal, desktop automation, process control, state directory and installation from the agent.

The Model Context Protocol recommends human confirmation for sensitive tools and showing their inputs. A harness can implement this by exposing an action-specific tool which calls the agent socket. A callback in an agent-controlled process can present the user interaction. Enforcement requires exclusive control of the underlying resource. A shell alias or a wrapper around the agent also depends on OS isolation of alternative credentials and entry points. The explicit same-UID development mode demonstrates the workflow. It gives processes the same account-level authority. [MCP tools specification, user interaction and security considerations](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

## What the operator authorizes

1. The agent submits an existing action name. The broker resolves the policy to an absolute executable, an ordered argument array and the required factors. An unknown name fails closed. Caller-supplied command text, environment variables and working directories are outside the request format.
2. The operator sees the request and its argument boundaries. The decision refers to the request ID and its review digest. A policy change invalidates a pending approval for the old definition. The digest identifies the stored review data. The selected factor authenticates the operator. The runner separately checks the executable’s owner, permissions and saved filesystem identity, including inode and timestamps.
3. The approval path verifies the factors, freshness and pending state, then claims the request before starting a child process. Concurrent approvals cannot both claim the same request. Denial and expiry leave the command unexecuted.
4. The operator-side runner launches the saved argument vector directly. The agent can retrieve bounded output and exit status. Design actions so that their output is intended for the agent. Keep secrets out of arguments and diagnostic output.

This follows the transaction-authorization principles of displaying significant data, rejecting changed data and applying the check at execution. A process crash after launch may leave the external outcome uncertain. Retrying a new request for a non-idempotent action requires first checking the protected system. [OWASP transaction authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)

An approved path and arguments can still act on changing data. Put executables, their parent directories, libraries, configuration, plugins and scripts under trusted ownership. A shell or interpreter that reads agent-controlled content can turn a narrow-looking action into arbitrary operator work. For a deployment or document submission, have a trusted program bind the operation to a specific revision or content digest and check it at execution. A directory name, a movable tag or a file path alone can identify different content between review and execution.

On macOS, extended access control entries can grant rights in addition to the ordinary owner and group mode bits. ActionGate checks the protected state, socket, native helper and executable paths. It rejects extended allow entries, unknown entry types and ACL inspection failures on the components it checks. Deny-only ACLs are permitted. The author of each action must also protect any auxiliary files that its program will open. [Apple file system security and ACL evaluation](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)

## Choosing authentication

| Policy | Linux | macOS | What approval requires |
| --- | --- | --- | --- |
| Password | Yes | Yes | A dedicated ActionGate password, verified against a salted scrypt hash |
| Password and TOTP | Yes | Yes | The gate password and a fresh code from the enrolled authenticator |
| Biometric | fprintd-compatible reader, enrolled operator and installed PAM helper | Touch ID hardware, enrolled operator and installed Swift helper | One native match initiated from the operator's review session |
| Biometric and TOTP | Same fingerprint prerequisites | Same Touch ID prerequisites | Successful native match and a fresh authenticator code |

**Apple LocalAuthentication.** Apple's biometric-only policy fails when biometry is unavailable, enrollment is missing, the user cancels or the sensor is locked. It is distinct from the broader device-owner policy that can accept a login password. The macOS path targets Touch ID on a compatible Mac or Magic Keyboard. Apple's Face ID compatibility list covers iPhone and iPad. Phone-based Face ID approval would require a separate, authenticated phone-to-broker protocol. [Apple biometric policy](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthenticationwithbiometrics) · [Touch ID on Mac](https://support.apple.com/guide/mac-help/use-touch-id-mchl16fbf90a/mac) · [Face ID device list](https://support.apple.com/en-us/102854)

**Linux fingerprint authentication.** After the operator reviews the action in the CLI or browser and selects approval, the broker launches an unprivileged C helper as the operator. The helper selects its own service directory with `pam_start_confdir`. It verifies the exact contents of its service file, including the compiled-in absolute path to `pam_fprintd.so`, one attempt and a 30-second timeout. The service file, module and their parent directories must be canonical, root-owned and protected from group and other writes. The PAM conversation rejects all prompts for typed responses, including passwords. A successful PAM transaction requires a fingerprint match for the effective operator account. [Linux-PAM transaction and configuration API](https://man7.org/linux/man-pages/man3/pam_start.3.html) · [pam_fprintd manual](https://manpages.debian.org/trixie/libpam-fprintd/pam_fprintd.8.en.html)

The CLI or browser shows the command. The fingerprint sensor performs a separate interaction after review. Touch the reader only for the scan just initiated in the trusted operator session. A busy reader, missing enrollment or insufficient permission to use the local fprintd service can cause the request to fail. Host policy can govern reader access, and polkit can retain some authorizations across requests. ActionGate starts a fresh PAM transaction for each biometric approval and checks the reviewed request again after the sensor returns. The sandbox checks cover software behavior. Successful matches on a physical Linux fingerprint reader and a Mac Touch ID sensor remain unverified. [polkit authorization and authentication agents](https://polkit.pages.freedesktop.org/polkit/polkit.8.html) · [Native installation and hardware acceptance tests](../native/README.md)

**Authenticator codes.** RFC 6238 derives the code from a shared secret and time step, with a default step of 30 seconds. A verifier must reject reuse after successful validation. The broker persists the accepted counter across requests, including concurrent approvals. The provisioning secret can generate future codes. Keep it, the operator state and its backups private. Manually entered codes can be phished and have no cryptographic binding to the command. The request binding comes from the trusted operator interface and broker state. [RFC 6238 §§4–6](https://www.rfc-editor.org/rfc/rfc6238) · [NIST SP 800-63B-4, OTP and phishing resistance](https://pages.nist.gov/800-63-4/sp800-63b.html)

## Local channels

Policy administration affects every capability the broker account holds. For a web change, the broker requires the gate password, an authenticator code if enrolled, and a fresh biometric match if any existing or proposed rule uses biometrics. The same checks apply to new action names so that renaming a capability cannot weaken its protection. The private operator CLI relies on the OS account boundary for administration.

The agent socket accepts a configured UID. Linux supplies peer credentials through `SO_PEERCRED`, and macOS supplies the peer's effective UID through `getpeereid`. Both refer to the connected peer. Filesystem controls protect the socket path, and the server checks the kernel's peer identity on each connection. Provide the trusted broker UID to the agent client in deployment configuration. Treat every process running under the agent UID as the same requester. [Linux unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html) · [Apple getpeereid(3)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/getpeereid.3.html)

The browser console binds to IPv4 loopback. The operator gets a short-lived, single-use link from a trusted terminal. The secret is in the URL fragment, which browsers omit from HTTP requests. The console exchanges it for session credentials, checks the exact host and origin, validates a separate request token and serves its own assets. Keep the link out of agent chats, tool results, logs and shared terminal sessions. A local process can generate HTTP requests with arbitrary headers, so confidentiality of the launch link and session is essential. [OWASP CSRF prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

## Deployment limits

The trust boundary ends at the operator account, OS, authentication device, installed ActionGate code, browser and approved executables. An administrator or compromised operator process can alter local state. A subprocess timeout limits how long the runner waits, while the target service controls external side effects. This release protects the finite set of configured actions. OS policy and the permissions granted to the broker account determine the reach of the approved executable.
