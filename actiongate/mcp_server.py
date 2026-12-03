"""Agent-side MCP adapter. All authority and execution stay in the local broker."""

import argparse
import asyncio
from typing import Any

from .protocol import ACTION_NAME
from .transport import AgentClient


def create_server(client: AgentClient, actions: list[str]):
    if not actions or any(not ACTION_NAME.fullmatch(name) for name in actions):
        raise ValueError("Configure at least one valid broker action name.")
    allowed = frozenset(actions)
    if len(actions) != len(allowed):
        raise ValueError("Each --action must name a distinct policy.")

    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise ValueError("Install the ActionGate MCP extra using 'pip install .[mcp]'.") from exc

    server = FastMCP("ActionGate", log_level="WARNING")
    names = ", ".join(sorted(allowed))

    @server.tool(description=f"Submit an action for operator review. Allowed action names: {names}. "
                             "Returns a request ID immediately. Use action_status to check progress.")
    async def request_action(name: str) -> dict[str, Any]:
        if name not in allowed:
            raise ValueError("Action is outside this adapter's configured allowlist.")
        return await asyncio.to_thread(client.submit, name)

    @server.tool()
    async def action_status(request_id: str) -> dict[str, Any]:
        """Check the state and available result of one allowed action using its request ID."""
        result = await asyncio.to_thread(client.get, request_id)
        if result.get("name") not in allowed:
            raise ValueError("Request is outside this adapter's configured allowlist.")
        return result

    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, help="absolute path to the broker Unix socket")
    parser.add_argument("--broker-uid", required=True, type=int, help="expected UID of the broker process")
    parser.add_argument("--action", required=True, action="append", help="allowed broker policy name (repeatable)")
    args = parser.parse_args(argv)
    if not 0 <= args.broker_uid < 2**32 - 1:
        parser.error("--broker-uid must be a valid numeric UID")
    try:
        client = AgentClient(args.socket, broker_uid=args.broker_uid)
        server = create_server(client, args.action)
    except ValueError as exc:
        parser.error(str(exc))
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
