import asyncio
from importlib.util import find_spec
import os
from pathlib import Path
import sys
import tempfile
import unittest

from actiongate.core import Store
from actiongate.mcp_server import create_server
from actiongate.transport import AgentClient, AgentServer


class AdapterConfigurationTests(unittest.TestCase):
    def test_invalid_or_empty_allowlist_is_rejected(self):
        client = AgentClient("/unused", broker_uid=os.geteuid())
        for values in ([], ["report", "report"], ["report with spaces"], ["."], ["/usr/bin/id"]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                create_server(client, values)


@unittest.skipUnless(find_spec("mcp") is not None, "install the optional mcp extra")
class StdioTests(unittest.TestCase):
    def test_stdio_review_and_result(self):
        asyncio.run(self._stdio_review_and_result())

    async def _stdio_review_and_result(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "agent.sock"
            uid = os.geteuid()
            password = "temporary test password"
            store = Store(root / "state")
            store.initialize(password)
            for name in ("report", "unexposed"):
                store.set_policy(name, "Report the broker user ID", ["/usr/bin/id", "-u"], "password")
            other = store.submit("unexposed")
            args = ["-m", "actiongate.mcp_server", "--socket", str(path), "--broker-uid", str(uid),
                    "--action", "report"]
            parameters = StdioServerParameters(command=sys.executable, args=args,
                                              cwd=Path(__file__).resolve().parents[1])

            with AgentServer(store, path, agent_uid=uid, development=True), tempfile.TemporaryFile(mode="w+") as log:
                async with asyncio.timeout(30), stdio_client(parameters, errlog=log) as (reader, writer):
                    async with ClientSession(reader, writer) as session:
                        hello = await session.initialize()
                        self.assertEqual(hello.serverInfo.name, "ActionGate")
                        listed = await session.list_tools()
                        self.assertEqual({tool.name for tool in listed.tools}, {"request_action", "action_status"})

                        denied = await session.call_tool("request_action", {"name": "unexposed"})
                        self.assertTrue(denied.isError)
                        hidden = await session.call_tool("action_status", {"request_id": other["id"]})
                        self.assertTrue(hidden.isError)
                        self.assertEqual(len(store.pending()), 1)

                        submitted = await session.call_tool("request_action", {"name": "report"})
                        self.assertFalse(submitted.isError)
                        record = submitted.structuredContent
                        self.assertEqual(record["state"], "pending")
                        self.assertNotIn("digest", record)
                        request_id = record["id"]
                        review = store.get(request_id)
                        store.approve(request_id, review["digest"], password=password)
                        status = await session.call_tool("action_status", {"request_id": request_id})
                        self.assertFalse(status.isError)
                        self.assertEqual(status.structuredContent["state"], "succeeded")
                        self.assertEqual(status.structuredContent["stdout"].strip(), str(uid))
