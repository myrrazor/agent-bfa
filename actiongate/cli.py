"""Operator console, service lifecycle and unprivileged agent client."""
import argparse
import contextlib
import fcntl
import getpass
import json
import os
from pathlib import Path
import signal
import sqlite3
import sys
import tempfile
import threading
import time
import warnings

from .core import FACTORS, GateError, Store
from .factors import totp_uri
from .pathsecurity import require_safe_acl
from .transport import AgentClient, AgentServer, TransportError


def parser():
    base = argparse.ArgumentParser(prog="actiongate", description=__doc__)
    base.add_argument("--state", type=Path, default=Path.home() / ".actiongate",
                      help="private operator state directory (default ~/.actiongate)")
    commands = base.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create operator state and enroll a gate password")
    commands.add_parser("enroll-totp", help="enroll or rotate an authenticator")
    policies = commands.add_parser("policy", help="manage named actions").add_subparsers(
        dest="operation", required=True)
    policies.add_parser("list")
    rule = policies.add_parser("set", help="create or replace a rule; follow options with -- /absolute/tool arg ...")
    rule.add_argument("name")
    rule.add_argument("--description", required=True)
    rule.add_argument("--factor", choices=FACTORS, required=True)
    policies.add_parser("remove").add_argument("name")
    daemon = commands.add_parser("serve", help="serve the agent socket")
    daemon.add_argument("--socket", type=Path, required=True)
    daemon.add_argument("--agent-uid", type=int, required=True)
    daemon.add_argument("--development", action="store_true",
                        help="allow the operator UID as the agent for local development")
    daemon.add_argument("--web", action="store_true", help="also start the loopback operator dashboard")
    ui = commands.add_parser("ui", help="start an operator dashboard with a fresh login link")
    for command in (ui, daemon):
        command.add_argument("--port", default=0, type=int, help="dashboard TCP port (0 chooses a free port)")
    for item in ("request", "status"):
        client = commands.add_parser(item, help="submit a named action" if item == "request" else "read request status")
        client.add_argument("name" if item == "request" else "id")
        client.add_argument("--socket", required=True, type=Path)
        client.add_argument("--broker-uid", type=int, help="require a specific peer UID")
        if item == "request":
            client.add_argument("--wait", action="store_true", help="poll until terminal, up to five minutes")
    commands.add_parser("pending", help="list requests awaiting approval")
    for item in ("review", "approve", "deny"):
        commands.add_parser(item).add_argument("id")
    return base


def output(value):
    print(json.dumps(value, ensure_ascii=True, indent=2), flush=True)


def secret(prompt):
    # getpass otherwise falls back to echoed input when /dev/tty is unavailable.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise GateError("a private terminal is required for authentication") from None


@contextlib.contextmanager
def daemon_lock(directory):
    path = directory / ".daemon.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        require_safe_acl(path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GateError("another broker is already running for this state directory") from None
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def dashboard(store, directory, port, *, combined):
    from .web import create_server
    server, url = create_server(store, port=port)
    link_path = None
    thread = threading.Thread(target=server.serve_forever, name="operator-dashboard", daemon=True)
    try:
        thread.start()
        if sys.stdout.isatty():
            print(f"Open this one-use link in your local operator browser:\n{url}", flush=True)
        else:
            # Avoid leaking a login link into service logs. A standalone UI may
            # coexist with the broker's own dashboard, so it gets its own path.
            with tempfile.NamedTemporaryFile(mode="w", dir=directory, prefix=".operator-url-", delete=False) as stream:
                link_path = Path(stream.name)
                require_safe_acl(link_path)
                stream.write(url + "\n")
            if combined:
                fixed_path = directory / "operator-url"
                os.replace(link_path, fixed_path)
                link_path = fixed_path
            print(f"Dashboard login link saved to {link_path}", flush=True)
        yield
    finally:
        if thread.is_alive():
            server.shutdown()
            thread.join()
        server.server_close()
        if link_path:
            link_path.unlink(missing_ok=True)


def serve(store, args):
    if not 0 <= args.port <= 65535:
        raise GateError("port must be between 0 and 65535")
    stop = threading.Event()
    with contextlib.ExitStack() as stack:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(sig, lambda *_: stop.set())
            stack.callback(signal.signal, sig, previous)
        if args.command == "serve":
            if args.port and not args.web:
                raise GateError("--port requires --web")
            stack.enter_context(daemon_lock(store.state_dir))
            store.recover()
            stack.enter_context(AgentServer(store, args.socket, agent_uid=args.agent_uid,
                                           development=args.development))
            print(f"Agent socket ready at {args.socket}", flush=True)
        if args.command == "ui" or args.web:
            stack.enter_context(dashboard(store, store.state_dir, args.port, combined=args.command == "serve"))
        stop.wait()


def run_client(args):
    client = AgentClient(args.socket, broker_uid=args.broker_uid)
    if args.command == "status":
        output(client.get(args.id))
        return 0
    request = client.submit(args.name)
    if args.wait:
        deadline = time.monotonic() + 300
        try:
            while request["state"] in ("pending", "running") and time.monotonic() < deadline:
                time.sleep(1)
                request = client.get(request["id"])
        except (OSError, TransportError, KeyboardInterrupt):
            print(f'Request already submitted. Check status using ID {request["id"]}.', file=sys.stderr)
            raise
    output(request)
    return 0 if not args.wait or request["state"] == "succeeded" else 1


def operate(store, args, argv):
    if args.command == "init":
        password = secret("Choose an ActionGate password (at least 15 characters): ")
        if password != secret("Repeat the password: "):
            raise GateError("passwords did not match")
        store.initialize(password)
        print(f"Initialized private state at {args.state}")
        return
    store.ensure_initialized()
    if args.command in ("serve", "ui"):
        serve(store, args)
    elif args.command == "enroll-totp":
        if not sys.stdout.isatty():
            raise GateError("enrollment must display the setup key in a private terminal")
        password = secret("ActionGate password: ")
        current_code = secret("Current authenticator code: ") if store.capabilities()["totp"] else None
        seed = store.begin_totp(password, current_code)
        print(f"Authenticator setup key: {seed}")
        print(totp_uri(seed, getpass.getuser()))
        store.confirm_totp(seed, secret("Code from the new authenticator: "))
        print("Authenticator enrolled. The confirmation code has been consumed.")
    elif args.command == "policy":
        if args.operation == "list":
            output(store.policies())
        elif args.operation == "remove":
            store.delete_policy(args.name)
            print("Policy removed.")
        else:
            store.set_policy(args.name, args.description, argv, args.factor)
            print("Policy saved.")
    elif args.command == "pending":
        output(store.pending())
    elif args.command == "review":
        output(store.get(args.id))
    elif args.command == "deny":
        output(store.deny(args.id))
    elif args.command == "approve":
        record = store.get(args.id)
        if record["state"] != "pending":
            raise GateError(f'request is {record["state"]}')
        output(record)
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise GateError("approval requires an interactive operator terminal")
        if input("Run this exact action? Type approve to continue: ") != "approve":
            print("No approval recorded.")
            return 1
        factor = record["factor"]
        password = secret("ActionGate password: ") if factor.startswith("password") else None
        code = secret("Authenticator code: ") if factor.endswith("+totp") else None
        if factor.startswith("biometric"):
            print("Complete the device biometric check now. On Linux, touch your enrolled fingerprint sensor.",
                  flush=True)
        result = store.approve(args.id, record["digest"], password=password, code=code)
        output(result)
        return 0 if result["state"] == "succeeded" else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # argparse.REMAINDER would consume policy options that follow the name.
    tail = None
    if "--" in argv:
        split = argv.index("--")
        argv, tail = argv[:split], argv[split + 1:]
    argparser = parser()
    args = argparser.parse_args(argv)
    is_set = args.command == "policy" and args.operation == "set"
    if is_set and not tail:
        argparser.error("policy set requires -- /absolute/executable [fixed arguments...]")
    if not is_set and tail is not None:
        argparser.error("unexpected command arguments")
    try:
        if args.command in ("request", "status"):
            return run_client(args)
        return operate(Store(args.state), args, tail) or 0
    except (ValueError, OSError, EOFError, sqlite3.Error) as exc:
        print(f"actiongate: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
