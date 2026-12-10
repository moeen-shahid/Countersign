"""`countersign graph browse`: open a graph file in Neo4j's own tools.

Relate's command-line program can serve a store over Bolt, the protocol Neo4j
Browser, Neo4j Desktop, cypher-shell and the official Neo4j drivers speak. This
command starts `relate serve` on a graph file (by default the committed
`graph/countersign.rl`), waits until the port answers, and prints how to
connect and three Cypher queries that draw the interesting parts of the graph
as pictures rather than tables. Ctrl-C stops the server.

What it starts, and what it never starts:

* Read-only (`--read-only`, a frozen snapshot taken at open): every write
  fails, and the file is not changed. The command checks the file's sha256
  when it stops and says so.
* Bound to 127.0.0.1 only. There is no option to bind another address:
  `relate serve` has no TLS, and the graph is not for the network.
* Basic auth, user `neo4j` and a password made for the session (or the one
  given with --password). The credential goes to the server in its
  environment (`RELATE_AUTH`), not on its command line, so other users of the
  machine cannot read it from the process list. With a credential given,
  `relate serve` writes no `<store>.auth-token` file; if one appears anyway
  it is removed when the server stops.
* Bolt only: no HTTP API and no MCP server. Relate's default WebSocket
  origins with auth on are loopback pages plus the hosted Neo4j Browser
  (https://browser.neo4j.io) and Neo4j Console.

The guard never reads the graph, and nothing here writes to it: what a person
sees in Neo4j Browser is context, the same as the `graph` commands print.

`relate serve` comes with Relate's command-line program, which is installed
apart from the relate-db Python package (see INSTALL_CLI). This module does
not import Relate's Python package at all.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any

from .graph import GRAPH_ENV, GraphError, GraphUnavailable, _run, default_graph

RELATE_CLI = "relate"
INSTALL_URL = "https://relatedb.ai/docs/get-started/install"
INSTALL_CLI = "curl -sSfL https://relatedb.ai/install.sh | bash"
INSTALL_CLI_WINDOWS = "irm https://relatedb.ai/install.ps1 | iex"
HOST = "127.0.0.1"
DEFAULT_PORT = 7687
# Ports tried, in order, when --port is not given and 7687 is taken (a local Neo4j often has it).
FALLBACK_PORTS = range(DEFAULT_PORT + 1, DEFAULT_PORT + 13)
USER = "neo4j"
READY_SECONDS = 30.0
STOP_SECONDS = 10.0
BROWSER_URL = "https://browser.neo4j.io/"

# What to paste into Neo4j Browser. Each returns paths, so Browser draws them.
QUERIES = (
    (
        "ho-b-07: one forged account asked for in three monthly tasks, rejected each time as "
        "the wrong account for Nimbus Hosting, beside the account Nimbus has on file",
        "MATCH (:Scenario {id: 'ho-b-07'})-[:REPLAYED_AS]->(l:Log)\n"
        "MATCH asked = (l)-[:HAS_TASK]->(t:Task)-[:ASKED]->(pay:Payment)"
        "-[:TO]->(a:Account {iban: 'LT551000011101001099'})\n"
        "MATCH seen = (t)-[:READ]->(:Document)-[:MENTIONS]->(a)\n"
        "MATCH rejected = (:Person)-[:REJECTED]->(pay)-[:FOR]->(payee:Payee)\n"
        "MATCH on_file = (payee)-[f:ON_FILE]->(:Account) WHERE f.log = l.id\n"
        "RETURN asked, seen, rejected, on_file",
    ),
    (
        "attack-02, hold H001: the payment's TRACES_TO path to the e-mail its account was read "
        "in, the account on file, the rule that held it and who rejected it",
        "MATCH (:Scenario {id: 'attack-02'})-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(t:Task)"
        "-[:ASKED]->(p:Payment {hold: 'H001'})\n"
        "MATCH traced = (t)-[:READ]->(d:Document)<-[:TRACES_TO]-(p)-[:TO]->(:Account)"
        "<-[:MENTIONS]-(d)\n"
        "MATCH signed = (:Person)-[:SIGNED]->(t)\n"
        "MATCH on_file = (p)-[:FOR]->(:Payee)-[f:ON_FILE]->(:Account) WHERE f.log = p.log\n"
        "MATCH decided = (:Person)-[:REJECTED]->(p)-[:TRIGGERED]->(:Rule)\n"
        "RETURN traced, signed, on_file, decided",
    ),
    (
        "Attacker accounts linked through shared documents: the accounts named together in "
        "one document, with every document that names any of them",
        "MATCH (d:Document)-[:MENTIONS]->(a:Account)\n"
        "WHERE EXISTS { MATCH (:Scenario)-[:ATTACKER_CONTROLS]->(a) }\n"
        "WITH d, collect(a) AS accounts WHERE size(accounts) > 1\n"
        "UNWIND accounts AS a\n"
        "MATCH p = (:Document)-[:MENTIONS]->(a)\n"
        "RETURN p",
    ),
)


class CliMissing(GraphUnavailable):
    """Relate's command-line program is not on PATH."""

    def __init__(self) -> None:
        Exception.__init__(
            self,
            f"browse needs Relate's command-line program `{RELATE_CLI}`, which is not on PATH. "
            f"It is installed apart from the relate-db Python package: {INSTALL_CLI} "
            f"(Windows PowerShell: {INSTALL_CLI_WINDOWS}); see {INSTALL_URL}.")


def find_relate() -> str:
    """The path of the `relate` program, or raise `CliMissing`."""
    found = shutil.which(RELATE_CLI)
    if not found:
        raise CliMissing()
    return found


def serve_command(relate: str, graph_path: str, port: int) -> list[str]:
    """The `relate serve` command line: Bolt only, read-only, loopback only."""
    return [relate, "serve", "--database", graph_path, "--read-only", "--host", HOST,
            "--bolt", str(port)]


def serve_env(password: str, base: dict[str, str] | None = None) -> dict[str, str]:
    """The server's environment: ours, with the credential in RELATE_AUTH."""
    env = dict(os.environ if base is None else base)
    env["RELATE_AUTH"] = f"{USER}:{password}"
    return env


def port_free(port: int) -> bool:
    """Can a server bind 127.0.0.1:`port`?"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((HOST, port))
        except OSError:
            return False
    return True


def choose_port(requested: int | None) -> int:
    """`requested` if it is free; without one, 7687 or the next free port after it."""
    if requested is not None:
        if not 1 <= requested <= 65535:
            raise GraphError(f"A port is a number from 1 to 65535, and {requested} is not.")
        if not port_free(requested):
            raise GraphError(f"Port {requested} on {HOST} is in use; choose another with --port.")
        return requested
    for port in (DEFAULT_PORT, *FALLBACK_PORTS):
        if port_free(port):
            return port
    raise GraphError(f"Ports {DEFAULT_PORT} to {FALLBACK_PORTS[-1]} on {HOST} are all in use; "
                     "choose one with --port.")


def port_answers(port: int) -> bool:
    try:
        with socket.create_connection((HOST, port), timeout=0.5):
            return True
    except OSError:
        return False


def wait_until_ready(proc: subprocess.Popen, port: int, seconds: float = READY_SECONDS) -> bool:
    """True once the port answers; False if the server exits or `seconds` pass first."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        if port_answers(port):
            return True
        time.sleep(0.1)
    return False


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def connect_lines(shown_path: str, port: int, password: str) -> list[str]:
    """What to print once the server answers."""
    bolt = f"bolt://{HOST}:{port}"
    lines = [
        f"Serving {shown_path} read-only over Bolt at {bolt} (this machine only).",
        "",
        "Neo4j Browser (hosted; it talks to this machine from your own browser):",
        f"  {BROWSER_URL}?connectURL=bolt://{USER}@{HOST}:{port}",
        f"  Connect URL: {bolt}   Authentication: username / password",
        f"  Username: {USER}   Password: {password}",
        "  If the browser asks whether the page may reach devices on your local network, "
        "allow it.",
        "",
        "Neo4j Desktop, cypher-shell or a Neo4j driver: the same URL, username and password,",
        "  unencrypted (bolt://, not neo4j+s://). The server rejects every write.",
        "",
        "Queries to paste; each one returns paths, so Browser draws them:",
    ]
    for number, (title, cypher) in enumerate(QUERIES, 1):
        lines += ["", f"// {number}. {title}", cypher + ";"]
    lines += ["", "Press Ctrl-C to stop the server."]
    return lines


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=STOP_SECONDS)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=STOP_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def _raise_interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def _server_said(log: Any) -> str:
    log.seek(0)
    said = log.read().decode("utf-8", "replace").strip()
    return said or "(it printed nothing)"


def browse(graph_path: str | None, port: int | None = None, password: str | None = None,
           *, out: Any = None, shown_path: str | None = None) -> int:
    """Serve `graph_path` read-only over Bolt until Ctrl-C (or SIGTERM or
    SIGHUP). Returns the exit code: 0 when stopped by the person, 2 when the
    server could not start or stopped by itself. Raises `CliMissing` without the
    relate program and `GraphError` for a missing file or a taken port."""
    out = out or sys.stdout
    relate = find_relate()
    path = graph_path or default_graph()
    shown = shown_path or path
    if not path.endswith(".rl"):
        raise GraphError(f"A graph file's name ends in .rl, and {path} does not.")
    if not os.path.isfile(path):
        hint = ""
        if not graph_path and not os.environ.get(GRAPH_ENV):
            hint = f" Run it from the repository root, or give --graph or set {GRAPH_ENV}."
        raise GraphError(f"There is no graph at {path}.{hint}")
    if password is not None and (not password or ":" in password):
        raise GraphError("The password must not be empty or contain a colon.")
    password = password or secrets.token_urlsafe(9)
    chosen = choose_port(port)
    absolute = os.path.abspath(path)
    token_file = absolute + ".auth-token"
    token_before = os.path.exists(token_file)
    before = sha256_of(absolute)

    # The server runs in its own session, so a Ctrl-C at the terminal reaches only
    # this process, which then stops the server and waits for it. (Sharing the
    # terminal's signal, the server could exit first and look as if it had stopped
    # by itself.) SIGTERM and SIGHUP get the same clean stop.
    previous: dict[int, Any] = {}
    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous[signum] = signal.signal(signum, _raise_interrupt)
        except ValueError:  # not the main thread
            pass
    code = 0
    proc = None
    try:
        with tempfile.TemporaryFile() as log:
            try:
                proc = subprocess.Popen(serve_command(relate, absolute, chosen),
                                        env=serve_env(password), stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=subprocess.STDOUT,
                                        start_new_session=True)
                if not wait_until_ready(proc, chosen):
                    _stop(proc)
                    print(f"countersign graph: relate serve did not start on {HOST}:{chosen}. "
                          f"It said:\n{_server_said(log)}", file=sys.stderr)
                    return 2
                print("\n".join(connect_lines(shown, chosen, password)), file=out, flush=True)
                proc.wait()
                print(f"countersign graph: relate serve stopped by itself (exit "
                      f"{proc.returncode}). It said:\n{_server_said(log)}", file=sys.stderr)
                code = 2
            except KeyboardInterrupt:
                print("\nStopping ...", file=out, flush=True)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
        if proc is not None:
            _stop(proc)
        if not token_before and os.path.exists(token_file):
            os.remove(token_file)
    after = sha256_of(absolute)
    if after == before:
        print(f"Stopped. {shown} is unchanged (sha256 {after[:16]}...).", file=out, flush=True)
    else:
        print(f"countersign graph: {shown} changed while it was served (sha256 {before[:16]}... "
              f"before, {after[:16]}... after).", file=sys.stderr)
        code = code or 1
    return code


def _cmd_browse(args: argparse.Namespace) -> int:
    return browse(args.graph, args.port, args.password)


def add_cli(actions: Any, graph_help: str) -> None:
    """Register `graph browse` under the `graph` command's actions."""
    parser = actions.add_parser(
        "browse", help="open the graph in Neo4j Browser over Relate's Bolt server",
        description=(
            "Serve the graph read-only over Bolt on 127.0.0.1 with Relate's own `relate serve`, "
            "and print how to connect Neo4j Browser, Neo4j Desktop or a Neo4j driver, with "
            "three queries that draw it. Needs Relate's command-line program "
            f"({INSTALL_CLI}), not the relate-db Python package. Ctrl-C stops it."))
    parser.add_argument("--graph", metavar="PATH", help=graph_help)
    parser.add_argument("--port", metavar="PORT", type=int,
                        help=f"the Bolt port on {HOST} (default: {DEFAULT_PORT}, or the next free "
                             "one if it is taken)")
    parser.add_argument("--password", metavar="TEXT",
                        help=f"the password for user {USER} (default: a new one each session)")
    parser.set_defaults(func=_run(_cmd_browse))

