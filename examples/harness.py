"""Expose the operator-defined 'report' action as one agent tool.

Configure 'report' with the exact argv ["/usr/bin/id", "-u"] in the operator UI.
Install ActionGate into the harness environment before running this example:
    python examples/harness.py /absolute/path/to/agent.sock BROKER_UID

Run the harness as the configured agent UID. Its sandbox and credentials must
exclude direct access to protected resources; register only this function for
the approved capability. The broker executes the action and returns its result.
"""

import argparse
import time

from actiongate.transport import AgentClient, TransportError


def run_report(client: AgentClient):
    request = client.submit("report")
    deadline = time.monotonic() + 300
    while request["state"] in {"pending", "running"}:
        if time.monotonic() >= deadline:
            raise TransportError(f"Review is still outstanding. Check status with ID {request['id']}.")
        time.sleep(1)
        request = client.get(request["id"])
    if request["state"] != "succeeded":
        raise TransportError(f"Report ended in state {request['state']}.")
    return request["stdout"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Request an operator-approved identity report.")
    parser.add_argument("socket")
    parser.add_argument("broker_uid", type=int)
    args = parser.parse_args()
    try:
        print(run_report(AgentClient(args.socket, broker_uid=args.broker_uid)), end="")
    except TransportError as error:
        parser.exit(1, f"{error}\n")
