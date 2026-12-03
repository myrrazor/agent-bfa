# Native biometric approval

To approve actions with your fingerprint, enroll it in the operator's OS account on the broker computer. Install the helper for your platform, then enable biometrics on a permission rule. Build from a trusted checkout in the operator's terminal. Administrator access is required for installation. The installed helper runs with the operator's ordinary privileges.

## Install on macOS

You need a Mac with Touch ID, the Xcode Command Line Tools and an active graphical login for the operator. Enroll Touch ID in System Settings. From the repository root, run the following commands.

```sh
(
  set -eu
  build_dir=$(mktemp -d)
  trap 'rm -rf "$build_dir"' EXIT
  xcrun swiftc -O -framework LocalAuthentication native/Biometric.swift -o "$build_dir/helper"
  /usr/bin/codesign --force --sign - --identifier org.actiongate.biometric --options runtime "$build_dir/helper"
  /usr/bin/codesign --verify --strict "$build_dir/helper"
  if [ ! -d /Library/PrivilegedHelperTools ]; then
    sudo /usr/bin/install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools
  fi
  sudo /usr/bin/install -o root -g wheel -m 755 "$build_dir/helper" /Library/PrivilegedHelperTools/org.actiongate.biometric
)
```

Keep the helper and its parent directories root-owned and protected from group and other writes. The broker rejects extended macOS ACL grants on this path. Each approval starts a fresh Touch ID prompt showing the requested action. Cancellation, lockout and unavailable hardware prevent execution. [Apple LocalAuthentication policy](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthenticationwithbiometrics)

## Install on Linux

You need a reader supported by `fprintd`, its PAM module, Linux-PAM development headers with `pam_start_confdir` and a C compiler. On Debian, install `fprintd`, `libpam-fprintd`, `libpam0g-dev` and `build-essential`. Enroll your fingerprint in the system settings and use the broker from a local login session with permission to access the reader.

Run the following commands from the repository root. The module lookup uses Debian's multiarch path. On other distributions, set `module` to the canonical packaged module path, for example with `realpath -e /usr/lib64/security/pam_fprintd.so`. Rebuild if a package update moves the module.

```sh
(
  set -eu
  build_dir=$(mktemp -d)
  trap 'rm -rf "$build_dir"' EXIT
  module=$(realpath -e "/usr/lib/$(cc -print-multiarch)/security/pam_fprintd.so")
  cc -std=c11 -O2 -fPIE -pie -Wl,-z,relro,-z,now "-DFPRINTD_MODULE=\"$module\"" native/fingerprint.c -o "$build_dir/fingerprint" -lpam
  cc -std=c11 -O2 "-DFPRINTD_MODULE=\"$module\"" native/test-fingerprint.c -o "$build_dir/test" -lpam
  "$build_dir/test"
  "$build_dir/fingerprint" --print-policy > "$build_dir/actiongate-fingerprint"
  sudo install -d -o root -g root -m 755 /opt/actiongate/libexec /etc/actiongate/pam.d
  sudo install -o root -g root -m 644 "$build_dir/actiongate-fingerprint" /etc/actiongate/pam.d/actiongate-fingerprint
  sudo install -o root -g root -m 755 "$build_dir/fingerprint" /opt/actiongate/libexec/fingerprint
  /opt/actiongate/libexec/fingerprint --check
)
```

The final `--check` verifies the installation. Keep the helper, module, dedicated PAM service file and their parent directories root-owned and protected from group and other writes. The service must contain the exact fingerprint rule generated above. Each request allows one match attempt within 30 seconds. [Linux-PAM startup API](https://man7.org/linux/man-pages/man3/pam_start.3.html) · [pam_fprintd manual](https://manpages.debian.org/trixie/libpam-fprintd/pam_fprintd.8.en.html)

## Enable a rule

In the operator console, open **Permission rules**, edit a harmless action such as `report`, choose **Device biometrics**, and save. Choose **Device biometrics + authenticator code** if you also want a fresh code from an enrolled authenticator app. Complete the device check when saving the rule. The operator guide includes the sample `report` command and the equivalent CLI options. [Manage actions and approvals](../docs/operator.md)

## Check your reader

1. Have the agent request the test action. Open **Approval queue** or run `actiongate approve ID` on the operator computer. Review the command and arguments, then approve.
2. On macOS, check the action shown in the system prompt, then use Touch ID. On Linux, the CLI or browser shows the action. Touch the reader only for the scan you just initiated and avoid overlapping scans from other applications.
3. Confirm that the action ran once and returned the expected output. Submit it again. Cancel the Mac prompt or let the Linux scan time out. Confirm that the second request produced no execution. On a test host, repeat with an unavailable or unenrolled sensor and confirm the same outcome.

## Test coverage

The Linux helper compiled and passed its policy and failure-path tests. A probe with the packaged fingerprint module confirmed denial when the reader service was unavailable. Building the Swift helper on macOS and verifying successful matches on physical Mac and Linux sensors remain outstanding. [Verification results](../docs/verification.md)

For background on host authorization, passphrases and authenticator codes, see the [design notes](../docs/design.md), [polkit rules](https://polkit.pages.freedesktop.org/polkit/polkit.8.html), [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238).
