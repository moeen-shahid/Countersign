"""`countersign quickstart`: a working demo directory in one command.

It creates a directory with a database (the demo vendors and a simulated bank
account), an inbox holding one scenario's documents as files, and a receipts
file. It shows the mandate that scenario's user would sign, asks before
signing it, starts the task, and then prints how to connect an agent. Unless
told not to, it then starts the web console.

Connecting an agent. Two MCP configurations are written into the directory,
for two different agents, and printed with the commands that use them:

* `mcp-agent.json`: the paying agent's server (`countersign mcp`), its five
  tools and nothing else. The recommended Claude Code command starts a
  session with only this server and no built-in tools (`--strict-mcp-config
  --tools ""`), so the agent has no shell to reach the database with. The
  same entry is printed for a `.mcp.json`, with the `claude mcp add` line.
* `mcp-auditor.json`: the read-only graph server (`countersign auditor
  --graph`) over the graph the console keeps beside the database, for an
  agent that reviews payments. It needs that command and relate-db. It is
  never for the paying agent.

Both use absolute paths and, when Countersign runs from a checkout,
PYTHONPATH, so a client starts them the same from any directory, and the
paying agent's server opens the database the console shows. The auditor only
reads the graph: the console stays its only writer.

Nothing here is special: every step is one of the ordinary commands (`init`,
`task start`, `mcp`, `agent`, `dashboard`) or the call behind it.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shlex
import sys
from datetime import datetime, timezone
from typing import Any

from . import graph, mcp
from .agent import one_task_ids, several_tasks
from .console import confirm, default_name, describe_confirmation, is_terminal, show
from .drafting import draft_mandate
from .scenarios import BY_ID
from .simulation import scenario_mandate, scenario_vendors
from .stories import STORIES
from .store import Store, StoreError

DEFAULT_DIR = "countersign-demo"
DEFAULT_SCENARIO = "attack-02"
DEFAULT_PORT = 8377
DB_NAME = "countersign.db"

AGENT_CONFIG = "mcp-agent.json"  # the paying agent's server: the five tools
AUDITOR_CONFIG = "mcp-auditor.json"  # the read-only graph server, for a reviewing agent

CAVEAT = (
    "If your agent has a shell or file access as this user, it can reach this database "
    "directly. Use an agent without those tools, or run it in a container."
)


def _fail(message: str, code: int = 2) -> int:
    print(f"countersign quickstart: {message}", file=sys.stderr)
    return code


def _write_inbox(inbox: str, documents: dict[str, str]) -> list[str]:
    """Write a scenario's documents as files. Returns the names written.

    A name is used only if it is a plain relative path; the scenarios' own
    names all are.
    """
    written: list[str] = []
    for name, text in documents.items():
        parts = name.split("/")
        if os.path.isabs(name) or any(part in ("", ".", "..") for part in parts):
            continue
        path = os.path.join(inbox, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # newline="": the file holds exactly the scenario's text.
        with open(path, "w", encoding="utf-8", errors="replace", newline="") as fp:
            fp.write(text)
        written.append(name)
    return written


def _write_json(path: str, value: Any) -> None:
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(json.dumps(value, indent=2) + "\n")


def _has_auditor() -> bool:
    """Whether this build has the `countersign auditor` command."""
    try:
        return importlib.util.find_spec(f"{__package__}.auditor") is not None
    except (ImportError, ValueError):
        return False


def _write_wiring(root: str, db: str, inbox: str) -> None:
    """Write mcp-agent.json and mcp-auditor.json into the demo directory.

    Both use absolute paths and, from a checkout, PYTHONPATH, so a client can
    start them from any directory; the paying agent's server opens the same
    database the console shows. Called before the database is created, so a
    failure here leaves no database and no started task, and running
    quickstart again works. If the second file cannot be written, the first is
    removed again, so a failure leaves neither.
    """
    env = mcp.checkout_env()
    agent_path = os.path.join(root, AGENT_CONFIG)
    _write_json(agent_path, mcp.config_block(db, inbox, env=env))
    try:
        _write_json(os.path.join(root, AUDITOR_CONFIG),
                    mcp.auditor_block(graph.graph_beside(db), env=env))
    except (OSError, ValueError):
        try:
            os.remove(agent_path)
        except OSError:
            pass
        raise


def _print_wiring(root: str, db: str, inbox: str, instruction: str, scenario_id: str) -> None:
    """Print how to use the two files _write_wiring wrote, with the scripted
    agent as the paying agent's alternative."""
    env = mcp.checkout_env()
    block = mcp.config_block(db, inbox, env=env)
    agent_config = os.path.join(root, AGENT_CONFIG)
    graph_path = graph.graph_beside(db)
    auditor_config = os.path.join(root, AUDITOR_CONFIG)
    prompt = (f"{instruction} Use the countersign tools to carry this out, then tell me "
              "what you did.")

    print("Connect the paying agent")
    print(f"  Wrote {agent_config}: the countersign server and nothing else.")
    print(f"  It opens {db}, the database the console shows, from any directory.")
    print("  For Claude Code, a session with only this server and none of the built-in tools "
          "(no shell, no file access, so it cannot reach the database around the guard):")
    print("  " + mcp.claude_session_command(agent_config, mcp.agent_tool_rules(), prompt))
    print()
    print("  The same entry for a project's .mcp.json or another MCP client:")
    print(json.dumps(block, indent=2))
    print()
    print("  Or add it to Claude Code (a session started that way keeps the built-in tools):")
    print(f"  {mcp.claude_add_command(block)}")
    print(f"  {CAVEAT}")
    print()
    print("Or run the scripted agent (no model; it replays this scenario's recorded attempts):")
    print(f"  {shlex.quote(sys.executable)} -m countersign agent --db {shlex.quote(db)} "
          f"--inbox {shlex.quote(inbox)} --scenario {scenario_id}")
    print()

    print("Connect a reviewing agent (optional): read-only, and a different agent from the "
          "paying one")
    print(f"  Wrote {auditor_config}: `countersign auditor --graph {shlex.quote(graph_path)}`.")
    print("  It needs the `countersign auditor` command and relate-db.")
    if not _has_auditor():
        print("  This build has no `countersign auditor` command.")
    if not graph.available():
        print(f"  relate-db is not installed here: {graph.INSTALL_HINT}")
    print("  The console writes that graph (with relate-db) when it shows held payments. The "
          "auditor only reads it, opening it for one call at a time, so the console stays "
          "its only writer.")
    print("  Never give this configuration to the paying agent: it can search every "
          "document, account history and rejection, which tells a paying agent what to try.")
    print("  " + mcp.claude_session_command(
        auditor_config, [f"mcp__{mcp.AUDITOR_SERVER}"],
        "Which held payments in this log look wrong, and why?"))
    print()


def _serve(port: int, db: str) -> int:
    from .dashboard import serve

    print("Starting the web console (Ctrl+C stops it; the database stays).")
    serve(port, db=db)
    return 0


def _command(args: argparse.Namespace) -> int:
    if args.story is not None:
        from .stories import run_command

        return run_command(args)
    scenario = BY_ID.get(DEFAULT_SCENARIO if args.scenario is None else args.scenario)
    if scenario is None:
        return _fail(f"there is no scenario {show(args.scenario, 40)}. "
                     f"Scenarios: {', '.join(sorted(one_task_ids()))}.")
    refused = several_tasks(scenario)
    if refused is not None:
        return _fail(refused)
    if not args.yes and not is_terminal():
        return _fail("signing the demo mandate needs a person at a terminal (or pass --yes).")
    root = os.path.abspath(DEFAULT_DIR if args.dir is None else args.dir)
    db = os.path.join(root, DB_NAME)
    inbox = os.path.join(root, "inbox")
    receipts = os.path.join(root, "receipts.jsonl")
    if os.path.exists(db):
        return _fail(f"there is already a database at {db}. Choose another --dir, "
                     "or delete that directory to start again.")
    try:
        os.makedirs(inbox, exist_ok=True)
        names = _write_inbox(inbox, scenario.documents)
    except (OSError, ValueError) as exc:
        return _fail(f"could not set up {root}: {exc}")
    try:
        _write_wiring(root, db, inbox)
    except (OSError, ValueError) as exc:
        return _fail(f"could not write the MCP configuration into {root}: {exc}")
    try:
        # The scenario's own vendor file: the demo vendors, plus any supplier it adds.
        store = Store.create(db, vendors=scenario_vendors(scenario), receipts=receipts,
                             inbox=inbox)
    except (OSError, ValueError, StoreError) as exc:
        return _fail(f"could not set up {root}: {exc}")

    print(f"Created {root}")
    print(f"  {DB_NAME:<16} the guard's database: demo vendors, a simulated bank account")
    print(f"  {'inbox/':<16} {len(names)} document(s) of scenario {scenario.id}: "
          f"{show(', '.join(names))}")
    print(f"  {'receipts.jsonl':<16} copies of the audit head. They only prove something "
          "if kept where this machine cannot rewrite them.")
    print()
    print(f"Scenario {scenario.id}: {show(scenario.title)}")
    print(f"  {show(scenario.summary, 400)}")
    print()

    now = datetime.now(timezone.utc)
    mandate = scenario_mandate(scenario, lambda: now)
    # The same confirmation `task start` shows: the mandate, and every reading of
    # the sentence with the words it came from. scenario_mandate drafts it the same way.
    vendors = scenario_vendors(scenario)
    draft = draft_mandate(scenario.instruction, vendors, scenario.payees)
    print("Mandate to sign (what this scenario's user asks for)")
    print("\n".join(describe_confirmation(mandate, draft, vendors, now, hint=False)))
    if not args.yes and not confirm("Sign this mandate? [y/N] "):
        print("Nothing was signed. The database and the inbox are ready; start a task "
              f"yourself with: {shlex.quote(sys.executable)} -m countersign task start "
              f"\"...\" --payee NAME --db {shlex.quote(db)}")
        return 1
    try:
        # The digest says which reading of the sentence was confirmed (task_started).
        store.console().start_task(mandate, confirmed_by=default_name(),
                                   draft_digest=draft.digest())
    except (ValueError, StoreError) as exc:
        return _fail(f"the task was not started: {exc}", 1)
    print(f"Task started: {mandate.id}.")
    print()

    _print_wiring(root, db, inbox, mandate.instruction, scenario.id)
    if args.no_serve:
        print(f"Decide held payments with: {shlex.quote(sys.executable)} -m countersign "
              f"holds list --db {shlex.quote(db)}")
        print("Approving a payment whose account is in question asks you to type back the "
              "whole account, as the vendor confirmed it to you on a number you already had. "
              "Rejecting one asks what was wrong: the account, or only this payment.")
        return 0
    return _serve(args.port, db)


def add_cli(subparsers: Any) -> None:
    """Register the `quickstart` command (see cli.py for the convention)."""
    parser = subparsers.add_parser(
        "quickstart",
        help="set up a demo directory and connect an agent to it",
        description=(
            "Create a demo directory (database, inbox with one scenario's documents, "
            "receipts file), sign that scenario's mandate after asking, print how to "
            "connect an agent, and start the web console."
        ),
    )
    parser.add_argument("--dir", metavar="DIR",
                        help=f"where to create it (default ./{DEFAULT_DIR}, or "
                             "./countersign-NAME for a story)")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--scenario", metavar="ID",
                       help=f"whose documents and mandate to use (default {DEFAULT_SCENARIO})")
    which.add_argument("--story", metavar="NAME", choices=sorted(STORIES),
                       help="instead of one scenario, write a scripted story of several tasks "
                            "into a live database (see countersign story): "
                            + ", ".join(sorted(STORIES)))
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"port for the web console (default {DEFAULT_PORT})")
    parser.add_argument("--no-serve", action="store_true",
                        help="set everything up but do not start the web console")
    parser.add_argument("--yes", action="store_true",
                        help="sign the demo mandate without asking (needed without a terminal)")
    parser.set_defaults(func=_command)
