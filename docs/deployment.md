# Set up a real agent

Use two local accounts on the same computer. The **operator** runs ActionGate, holds the protected file or credential, and approves requests. The **agent** runs under its own login and sends requests through a local connection called a socket.

For approval to protect a resource, the agent must have no other way to reach it. Check direct file access, credentials, other connectors and sudo access. Keep the operator's terminal, browser and installed software private. [Security model](design.md)

## Install the command

In **each account**, open a terminal in its own trusted copy of the source folder. Run these commands with Python 3.11 or newer.

```sh
python3 -m venv "$HOME/.venvs/actiongate"
. "$HOME/.venvs/actiongate/bin/activate"
python -m pip install .
```

Activate that environment again in each new terminal where you use the `actiongate` command.

## Give the agent a place to send requests

Ask your administrator for a group containing both accounts. The examples use the logins `operatoruser` and `agentuser` and the group `actiongate`. Replace those names with yours. If either account just joined the group, sign in again and run `id` to check its membership.

Have the administrator create the directory. On **Linux**, use this command.

```sh
sudo /usr/bin/install -d -o operatoruser -g actiongate -m 0750 /run/actiongate
```

On **macOS**, use this command.

```sh
sudo /usr/bin/install -d -o operatoruser -g actiongate -m 0750 /private/var/run/actiongate
```

The group can traverse the directory. Only the operator can create or replace the socket there. The broker creates the socket with mode `0660` and checks the connecting process's UID. Use the real directory path throughout, including the `/private` prefix on macOS. Recreate volatile runtime directories at boot.

## Start the broker and verify a request

In the **operator terminal**, initialize private state once and define a harmless action that reports the executing UID.

```sh
actiongate init
actiongate policy set report --description "Show the executing account's UID" \
  --factor password -- /usr/bin/id -u
```

In **each terminal** below, set `socket_path=/run/actiongate/agent.sock` on Linux or `socket_path=/private/var/run/actiongate/agent.sock` on macOS. Start the broker in the operator terminal.

```sh
actiongate serve --socket "$socket_path" --agent-uid "$(id -u agentuser)" --web
```

Open the one-use link in the operator's browser. For terminal approval, omit `--web` and use `actiongate pending` and `actiongate approve REQUEST_ID` in a second operator terminal. Operator commands use private state in `~/.actiongate` by default. Keep its contents and dashboard login link accessible only to the operator.

In the **agent terminal**, send one request. The `--broker-uid` option makes the agent check that it connected to the operator’s account.

```sh
actiongate request report --socket "$socket_path" --broker-uid "$(id -u operatoruser)" --wait
```

Approve the request in the operator session. Check for `"state": "succeeded"` and the operator's numeric UID in `stdout`. For a real action, register a purpose-built executable with fixed arguments. Protect its libraries, scripts, configuration and inputs against agent writes. Its output goes back to the agent, so choose what the command may disclose.

## Register the harness tool

A CLI-based harness can submit once with `actiongate request` and poll `actiongate status REQUEST_ID` using the same socket and pinned UID. Save the request ID across retries. For an MCP harness, run the stdio adapter under the agent account, configure its socket path and numeric broker UID, and list the action names to expose. Every process sharing the authorized agent UID can submit any name configured on that broker. [MCP configuration](mcp.md) · [Python harness example](../examples/harness.py)

## Troubleshooting

- **Socket unavailable or unexpected owner.** Check the broker is running, both terminals use the same absolute path, and the directory belongs to the operator. Inspect the directory and socket with `ls -ld`. The agent needs traversal through every ancestor and active membership in the shared group.
- **Agent UID is not allowed.** Run `id -u` in the actual harness session and compare it with the broker's configured `--agent-uid`. The harness pins the operator's UID with `--broker-uid`.
- **Request expired or interrupted.** Pending requests expire after three minutes. Submit a fresh request for an expired action. An interrupted execution may already have affected the target system. Check the original request and the target before resubmitting.
