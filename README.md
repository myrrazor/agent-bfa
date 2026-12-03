# ActionGate

ActionGate lets an AI agent ask your permission to run a command on Linux or macOS. You choose the command and its arguments in advance. Each time the agent asks, you see exactly what will run and can approve or deny it from your browser or terminal.

For example, you could let an agent request a private report. ActionGate runs the report under your account after you approve, then gives the agent the result. To protect a real report, the agent needs its own account without direct access to the file. [Set up separate accounts](docs/deployment.md)

## Try your first approval

You’ll need **Python 3.11 or newer**, two terminal windows, and a browser on the same computer. This demo uses your own account in both terminals and runs directly from the source folder. It prints a greeting and keeps its settings in `~/.actiongate-demo`.

If you downloaded `actiongate.bundle`, run `git clone actiongate.bundle actiongate` beside the download. Open **both terminals** in the `actiongate` folder that contains this README.

### 1. Choose a demo password

In **Terminal 1**, run this once. Choose a new passphrase of at least 15 characters. The terminal hides what you type.

```sh
python3 -m actiongate --state "$HOME/.actiongate-demo" init
```

### 2. Start the approval dashboard

Still in **Terminal 1**, create an action called `hello` and start ActionGate.

```sh
python3 -m actiongate --state "$HOME/.actiongate-demo" policy set hello \
  --description "Print a greeting" --factor password -- /bin/echo "Hello from ActionGate"

python3 -m actiongate --state "$HOME/.actiongate-demo" serve \
  --socket "$HOME/.actiongate-demo/agent.sock" --agent-uid "$(id -u)" --development --web
```

Open the one-time link printed in Terminal 1 in your browser. Leave Terminal 1 running. If the link expires, you can [get a fresh link](docs/operator.md#get-back-into-the-dashboard).

### 3. Ask, then approve

In **Terminal 2**, make the same request an agent would make.

```sh
python3 -m actiongate request hello --socket "$HOME/.actiongate-demo/agent.sock" --wait
```

Terminal 2 waits for you. In the browser, open **Approval queue**, select **hello**, and check the command. Enter your demo password and click **Approve and run**. Terminal 2 should show `"state": "succeeded"` and the greeting in `stdout`.

To try a denial, run the Terminal 2 command again, select the new **hello** request, and click **Deny**. To stop the demo, press **Ctrl+C** in Terminal 1 and close the browser tab.

![The hello request in the approval queue, with its command, the gate password field, and the Approve and run and Deny buttons](docs/console.png)

## Use it with your agent

| What you want to do | Guide |
| --- | --- |
| Give a real agent access to selected actions | [Set up the operator and agent accounts](docs/deployment.md) |
| Add an action, approve from the terminal, or use an authenticator app | [Manage actions and approvals](docs/operator.md) |
| Connect Codex or another agent that supports MCP | [Connect your agent](docs/mcp.md) |
| Approve with Mac Touch ID or a Linux fingerprint reader | [Set up biometrics](native/README.md) |
| Understand the security model or see what was tested | [Design and sources](docs/design.md) · [Verification results](docs/verification.md) |
