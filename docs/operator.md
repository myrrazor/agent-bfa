# Manage actions and approvals

This guide is for the person who decides what the agent may run. You can do most of that work in the browser. If you’ve just finished the [first approval](../README.md#try-your-first-approval), you can try the steps below in the same dashboard.

## Add an action in the browser

Choose **Permission rules** → **New permission**. For a small example, fill in these four fields.

| Field | What to enter |
| --- | --- |
| Action name | `report` |
| Description | Show the account that runs the command |
| Command arguments | `["/usr/bin/id", "-u"]` |
| Required authentication | **Gate password** |

Enter your gate password and click **Save permission**. The first string in **Command arguments** is the full path to a program. Each following string is one argument. Here, the agent can request `report`, and an approval runs `/usr/bin/id -u`.

Every rule change needs your gate password. If you enrolled an authenticator app, enter a fresh code too. If any existing rule or the new rule uses biometrics, saving or removing a rule also requires a biometric check.

## Approve or deny a request

1. Have the agent request the action. If you’re using the README demo, run this in Terminal 2.

   ```sh
   python3 -m actiongate request report --socket "$HOME/.actiongate-demo/agent.sock" --wait
   ```

2. In **Approval queue**, select the request and read the command and arguments.
3. To run it once, enter the requested factors and click **Approve and run**. The agent receives the command’s result. For this example, `stdout` contains the numeric ID of your account. To decline, click **Deny**.

For your own actions, choose a program with a specific job. It runs as the operator, starts in `/`, and cannot ask for interactive input. Keep credentials out of its arguments and output. Protect any scripts, settings and input files it relies on. [Set up the operator and agent accounts](deployment.md)

## Use an authenticator app

1. In a private operator terminal, run `actiongate enroll-totp`. Enter your gate password. In the README demo, use `python3 -m actiongate --state "$HOME/.actiongate-demo" enroll-totp` from the source folder.
2. In your authenticator app, add a time-based entry using the setup key from the terminal. Enter the app’s six-digit code in the terminal to finish. Keep the setup key private.
3. In **Permission rules**, edit the action and select **Gate password + authenticator code**. Wait for the app to show a new code before saving. Each successful enrollment, policy change or approval that uses a code consumes it.

To replace your authenticator, run the enrollment command again with the current authenticator available. For fingerprint approval, install the helper for your computer, then select **Device biometrics** or **Device biometrics + authenticator code**. [Set up biometrics](../native/README.md)

## Get back into the dashboard

A launch link opens once and expires after five minutes. The session lasts up to one hour. If you refresh or close the tab, start a fresh dashboard in another operator terminal while the broker keeps running.

| Setup | Command for a fresh link |
| --- | --- |
| README demo, from the source folder | `python3 -m actiongate --state "$HOME/.actiongate-demo" ui` |
| Installed setup with the default settings | `actiongate ui` |

Open the new link on the broker computer and keep it private. When the process runs with output redirected to a file or log, it prints the path to a private file that contains the link.

## Understand an unexpected result

| What you see | What to do |
| --- | --- |
| A request expired | Ask the agent to request it again if you still want it. Pending requests expire after three minutes. |
| A rule changed | Reopen it and review the current version. Saving or removing a rule cancels its pending requests. |
| The executable changed | Inspect the updated program, then save the rule again if you trust it. |
| An action was interrupted | Check the target system before requesting it again. The command may already have taken effect. |

## Use the terminal instead

With the [installed setup](deployment.md), the operator can use these commands. Replace `ID` with a request ID and `NAME` with an action name.

| Task | Command |
| --- | --- |
| List actions | `actiongate policy list` |
| Add or update the example rule | `actiongate policy set report --description "Show the executing account" --factor password -- /usr/bin/id -u` |
| Remove a rule | `actiongate policy remove NAME` |
| Find waiting requests | `actiongate pending` |
| Inspect one request | `actiongate review ID` |
| Approve or deny | `actiongate approve ID` or `actiongate deny ID` |

By default, the operator’s settings and request results live in `~/.actiongate`. Keep this directory and its backups private. For a different location, put `--state /absolute/private/directory` before the subcommand each time. For a fixed dashboard port, add `--port` and the port number to `ui` or `serve --web`.
