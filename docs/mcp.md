# Use ActionGate from an agent

Connect your agent to ActionGate and try asking, “Use ActionGate to request the report and tell me its request ID.” The agent can submit the request while you review it in your local console.

## Set up the two accounts

1. **Operator account.** Set up the sample `report` action and start the broker. After approval, the command `/usr/bin/id -u` prints the operator’s numeric account ID. Keep that ID and the socket path handy for the next step. [Set up a real agent](deployment.md)
2. **Agent account.** From this account’s copy of the source folder, install the MCP adapter in the Python environment from the setup guide. Run Codex or your other MCP client under this same account.

   ```sh
   "$HOME/.venvs/actiongate/bin/python" -m pip install '.[mcp]'
   ```

## Connect Codex

Run this in the **agent account**. Replace `1001` with the operator's numeric UID and `/run/actiongate/agent.sock` with the broker's actual socket path. On macOS that path might be `/private/var/run/actiongate/agent.sock`.

```sh
codex mcp add actiongate -- "$HOME/.venvs/actiongate/bin/actiongate-mcp" \
  --socket /run/actiongate/agent.sock --broker-uid 1001 --action report
codex mcp get actiongate
```

The second command displays the saved settings. Start a new Codex session to use the tools.

## Connect a client that uses JSON

Add this entry to the client's MCP configuration and restart the client. Replace the executable with its **absolute path** in the agent account. Use the same socket path and operator UID as above.

```json
{
  "mcpServers": {
    "actiongate": {
      "command": "/home/agent/.venvs/actiongate/bin/actiongate-mcp",
      "args": ["--socket", "/run/actiongate/agent.sock", "--broker-uid", "1001", "--action", "report"]
    }
  }
}
```

## Try an approval

1. Ask the agent, **“Use ActionGate to request the report once and give me its request ID.”** The `request_action` tool returns an ID and the current state, normally `pending`.
2. In the operator console, check the command and approve it. Enter your authentication details there.
3. Ask the agent, **“Check that request ID and tell me which user ID the report returned.”** The `action_status` tool returns the state, exit code and captured output. A successful report has state `succeeded` and the broker's numeric UID in `stdout`. Keep using the same ID to check progress. Submitting again creates another request.

To expose another saved action, add another `--action NAME` to the adapter arguments. This list limits what the adapter offers. A process with direct socket access can request every policy on that broker, so give each agent access only to brokers whose policies it may request.
