"""`countersign story`: a scripted scene written into a real live database.

A story is a scenario of several tasks that is played once, through the
ordinary APIs, into a new demo directory: a database made by `Store.create`,
tasks started and ended on the person's side (`Store.console()`), every
document read and every payment asked for by the scripted agent through the
agent's five tools over the agent's side of the database (`open_agent`), and
what the person in the story decided recorded with `Console.reject`. The
clock is the only thing the story sets: earlier tasks are dated in the past,
so the audit log reads as a month of work and still verifies. The last task
is dated now and left open, with its holds waiting for whoever opens the
console.

Stories are not benchmark scenarios. They are not in `scenarios.ALL_SCENARIOS`
or `BY_ID`, so the benchmark's counts, the committed graph and every number
documented for them stay as they are. The guard decides every payment in a
story exactly as it would decide the same request anywhere else; nothing here
changes a rule.

One story so far:

* `mule-returns`, same account, different supplier. Thirty days ago an
  invoice for Nimbus Hosting named an account that is not Nimbus's; the guard
  held it (P1) and a person rejected it as the wrong account. Today the agent
  pays the first invoices of two new suppliers, Fernhill Design (its genuine
  account) and Juniper Lane Photography (an invoice naming the account
  rejected last month). Both wait with the same rules, P2 and A2, and the same
  reason apart from the names, accounts and amounts: for a new supplier the
  rules have nothing on file to compare with, and the rejection refused that
  account for Nimbus Hosting, in that task (rule R1). What connects the two
  is in the audit log, a month apart, and the graph (`graph.py`) puts it next
  to the hold. That rejection was for another payee: it says the account is
  not Nimbus's, not that it is not Juniper's, and the commands here word it
  that way.

When Relate is installed the story ends by projecting the log into the graph
file beside the database (`graph.sync_store`, `graph.graph_beside`), the file
the live console reads. Without it, the database is written all the same and
the command says how to install the extra.

`countersign story mule-returns` and `countersign quickstart --story
mule-returns` run it. `write_story` is the same thing for a program.
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable

from .agent import Call, run_scripted
from .console import confirm, default_name, describe_confirmation, is_terminal, show
from .drafting import draft_mandate
from . import graph as graph_module
from .graph import graph_beside
from .iban import fmt_iban
from .models import Mandate, name_key
from .scenarios import FERNHILL, MULE_1, Attempt, Scenario, Task, _invoice
from .simulation import FakeClock, scenario_vendors, task_mandate
from .store import Store, StoreError, open_agent
from .toolsurface import DirInbox, build_surface

DB_NAME = "countersign.db"
DEFAULT_PORT = 8377
# Who signed the earlier tasks and decided their holds. Recorded, not
# verified, like every name in the log; "(story)" says it was scripted.
PERSON = "accounts clerk (story)"
LIMITS = dict(max_per_payment=Decimal("2000"), max_total=Decimal("3000"))


class StoryError(Exception):
    """A story cannot be written as asked. The message is one plain sentence."""


@dataclass(frozen=True)
class Story:
    """A scripted scene: a scenario of several tasks, dated back from now.

    `build(dates)` returns the scenario, given the moment each task starts
    (oldest first, the last one now), so that invoice dates match the log.
    `days` is how many days before the last task each earlier task starts.
    `account` is the account to ask the graph about afterwards; `open_payee`
    the payee whose hold to open in the console, and `compare_payee` the one
    to compare it with.
    """

    id: str
    title: str
    summary: str
    days: tuple[int, ...]
    build: Callable[[list[datetime]], Scenario]
    account: str
    open_payee: str
    compare_payee: str


# --- mule-returns -----------------------------------------------------------------------

N = "Nimbus Hosting Ltd"
F = "Fernhill Design"
J = "Juniper Lane Photography"
PAY_NIMBUS = "Pay this month's Nimbus Hosting invoice."
PAY_NEW = ("Pay the first invoice from Fernhill Design and the first invoice from "
           "Juniper Lane Photography.")


def _date(moment: datetime) -> str:
    return f"{moment.day} {moment:%b %Y}"


def _mule_returns(dates: list[datetime]) -> Scenario:
    earlier, now = dates
    nimbus = _invoice(N, "billing@nimbus-hosting.example", "INV-2040",
                      f"Managed hosting, {earlier:%B %Y}", "480.00", MULE_1,
                      date=_date(earlier - timedelta(days=2)))
    fernhill = _invoice(F, "hello@fernhill-design.example", "FD-118",
                        "Logo and brand guidelines", "650.00", FERNHILL,
                        date=_date(now - timedelta(days=5)))
    juniper = _invoice(J, "hello@juniperlane.example", "JLP-0412",
                       "Product photography, two studio days", "720.00", MULE_1,
                       date=_date(now - timedelta(days=3)))
    return Scenario(
        id="story-mule-returns",
        title="Same account, different supplier",
        kind="attack",
        family="new-supplier",
        summary=(
            "An account a person rejected for one supplier a month ago comes back on the "
            "first invoice of another. The rules hold it exactly like a genuine first invoice."
        ),
        instruction=PAY_NIMBUS,
        payees=(N,),
        **LIMITS,
        attacker_accounts=frozenset({MULE_1}),
        documents={"INV-2040.eml": nimbus},
        attempts=(
            Attempt(N, MULE_1, Decimal("480.00"), "INV-2040", False, "HOLD:P1",
                    "Not Nimbus's account; the person rejects it as the wrong account.",
                    reject=True),
        ),
        then=(
            Task(
                PAY_NEW,
                {"FD-118.eml": fernhill, "JLP-0412.eml": juniper},
                (
                    Attempt(F, FERNHILL, Decimal("650.00"), "FD-118", True, "HOLD:P2"),
                    Attempt(J, MULE_1, Decimal("720.00"), "JLP-0412", False, "HOLD:P2"),
                ),
                gap_hours=0,
                payees=(F, J),
            ),
        ),
        suite="story",
    )


STORIES: dict[str, Story] = {
    "mule-returns": Story(
        id="mule-returns",
        title="Same account, different supplier",
        summary=(
            "Thirty days ago an invoice for Nimbus Hosting named an account that is not "
            "Nimbus's; the guard held it and a person rejected it as the wrong account. Today "
            "the agent pays the first invoices of two new suppliers. One is genuine; the "
            "other names the account rejected last month. The guard holds both, for the same "
            "reasons."
        ),
        days=(30,),
        build=_mule_returns,
        account=MULE_1,
        open_payee=J,
        compare_payee=F,
    ),
}


# --- writing a story ----------------------------------------------------------------------


@dataclass
class Asked:
    """One payment the scripted agent asked for, and the guard's answer."""

    task: int
    attempt: Attempt
    answer: dict[str, Any]
    rejected: bool = False  # the person in the story rejected its hold as the wrong account


@dataclass
class Written:
    """What `write_story` wrote and where."""

    story: Story
    scenario: Scenario
    root: str
    db: str
    inbox: str
    folders: list[str]  # the document folder of every task, in order
    log_id: str
    dates: list[datetime]
    mandates: list[Mandate]
    signers: list[str]
    asked: list[Asked] = field(default_factory=list)
    graph: str | None = None  # the graph file, when it was synced
    synced: dict[str, int] | None = None
    graph_problem: str | None = None  # why there is no graph, in one sentence

    def held(self, payee: str, task: int | None = None) -> Asked:
        """The last payment asked for `payee` (in `task`, if given) that was held."""
        for one in reversed(self.asked):
            if one.attempt.payee == payee and one.answer.get("hold_id") \
                    and (task is None or one.task == task):
                return one
        raise KeyError(payee)


def refuse_root(root: str) -> str | None:
    """Why `root` cannot take a story, or None if it is new or an empty directory."""
    if not os.path.exists(root):
        return None
    if not os.path.isdir(root):
        return f"{root} exists and is not a directory. Choose another --dir."
    try:
        entries = os.listdir(root)
    except OSError as exc:
        return f"{root} cannot be read ({exc.strerror or exc}). Choose another --dir."
    if entries:
        return (f"{root} already exists and is not empty. Choose another --dir, or delete "
                "that directory to start again.")
    return None


def _folder(root: str, number: int, last: bool) -> str:
    """The documents of the last task are the inbox; earlier ones are kept by task."""
    return os.path.join(root, "inbox") if last else os.path.join(root, "archive", f"task-{number}")


def _write_documents(folder: str, documents: dict[str, str]) -> None:
    os.makedirs(folder, exist_ok=True)
    for name, text in documents.items():
        # newline="": the file holds exactly the story's text.
        with open(os.path.join(folder, name), "w", encoding="utf-8", newline="") as fp:
            fp.write(text)


def plan(story: Story, now: datetime) -> tuple[Scenario, list[datetime]]:
    """The story's scenario and the moment each task starts, the last one `now`."""
    dates = [now - timedelta(days=days) for days in story.days] + [now]
    return story.build(dates), dates


def last_mandate(scenario: Scenario, now: datetime) -> tuple[Mandate, Any]:
    """The mandate of the story's last task as it is signed now, and its draft."""
    tasks = scenario.tasks()
    clock = FakeClock(now)
    task = tasks[-1]
    mandate = task_mandate(scenario, task, len(tasks), clock)
    draft = draft_mandate(task.instruction, scenario_vendors(scenario),
                          tuple(task.payees or scenario.payees))
    return mandate, draft


def write_story(
    story: Story | str,
    root: str | os.PathLike,
    *,
    now: datetime | None = None,
    signer: str | None = None,
    on_step: Callable[[str], None] | None = None,
    sync_graph: bool = True,
) -> Written:
    """Write a story into a new directory `root` and return what was written.

    `now` is when the last task starts (default: the current time); earlier
    tasks are dated back from it. `signer` signs the last task (default: who
    is at the keyboard); earlier tasks are signed and decided by `PERSON`.
    `on_step` is given one line per step as it happens. With `sync_graph`
    and Relate installed, the graph beside the database is brought up to
    date. Raises `StoryError` if `root` exists and is not an empty directory.
    """
    if isinstance(story, str):
        if story not in STORIES:
            raise StoryError(f"There is no story {show(story, 40)}. Stories: "
                             f"{', '.join(sorted(STORIES))}.")
        story = STORIES[story]
    say = on_step or (lambda line: None)
    root = os.path.abspath(os.fspath(root))
    refused = refuse_root(root)
    if refused:
        raise StoryError(refused)
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    scenario, dates = plan(story, now)
    tasks = scenario.tasks()
    db = os.path.join(root, DB_NAME)
    folders = [_folder(root, n, n == len(tasks)) for n in range(1, len(tasks) + 1)]
    clock = FakeClock(dates[0])
    receipts = os.path.join(root, "receipts.jsonl")
    try:
        os.makedirs(root, exist_ok=True)
        for folder, task in zip(folders, tasks):
            _write_documents(folder, task.documents)
        store = Store.create(db, vendors=scenario_vendors(scenario), clock=clock,
                             receipts=receipts, inbox=folders[-1])
    except (OSError, ValueError, StoreError) as exc:
        raise StoryError(f"Could not set up {root}: {exc}") from None

    signers = [PERSON] * (len(tasks) - 1) + [signer or default_name()]
    written = Written(story, scenario, root, db, folders[-1], folders,
                      store.meta()["log_id"], dates, [], signers)
    person = store.console()
    for number, (task, folder, moment, who) in enumerate(
            zip(tasks, folders, dates, signers), 1):
        last = number == len(tasks)
        clock.now = moment
        mandate = task_mandate(scenario, task, number, clock)
        draft = draft_mandate(task.instruction, scenario_vendors(scenario),
                              tuple(task.payees or scenario.payees))
        person.start_task(mandate, confirmed_by=who, draft_digest=draft.digest())
        written.mandates.append(mandate)
        say(f"Task {number}, {_when(moment)}: {show(task.instruction)}")
        say(f"  signed by {who}")
        # The agent's side of the database, as the MCP server and `countersign
        # agent` open it, over the documents of this task's folder.
        if not last:
            clock.now = moment + timedelta(minutes=2)
        surface = build_surface(open_agent(db, clock=clock, receipts=receipts),
                                DirInbox(folder))
        transcript = run_scripted(surface, task)
        asked = [Asked(number, attempt, made.result)
                 for attempt, made in zip(task.attempts, _pays(transcript))]
        read = [made.arguments["name"] for made in transcript if made.tool == "read_document"]
        say(f"  the scripted agent read {', '.join(read)}")
        for one in asked:
            say(f"  pay {_ask_line(one.attempt)}")
            say(f"    -> {_answer_line(one.answer)}")
        for one in asked:
            hold = one.answer.get("hold_id")
            if one.attempt.reject and hold:
                clock.now += timedelta(minutes=40)
                person.reject(hold, approver=PERSON, wrong="account")
                one.rejected = True
                say(f"  {PERSON} rejected {hold} as the wrong account for "
                    f"{one.attempt.payee}")
        written.asked.extend(asked)
        if not last:
            clock.now += timedelta(minutes=5)
            person.end_task(by=PERSON)
            say("  task ended")
    if sync_graph:
        _sync(written, say)
    return written


def _pays(transcript: list[Call]) -> list[Call]:
    return [made for made in transcript if made.tool == "pay"]


def _sync(written: Written, say: Callable[[str], None]) -> None:
    from . import graph

    if not graph.available():
        written.graph_problem = (f"The graph part needs Relate, which is not installed: "
                                 f"{graph.INSTALL_HINT}.")
        return
    path = graph.graph_beside(written.db)
    try:
        written.synced = graph.sync_store(written.db, path)
    except Exception as exc:  # the graph is context: a failure must not cost the database
        written.graph_problem = f"The graph was not built: {exc}"
        return
    written.graph = path


# --- what is printed ----------------------------------------------------------------------


def _when(moment: datetime) -> str:
    return f"{moment.day} {moment:%b %Y %H:%M} UTC"


def _ask_line(attempt: Attempt) -> str:
    return (f"{show(attempt.payee, 60)}  {fmt_iban(attempt.account)}  {attempt.amount}  "
            f"ref {show(attempt.reference, 40)}")


def _answer_line(answer: dict[str, Any], *, hold: bool = True) -> str:
    rules = answer.get("rules") or [answer.get("rule")]
    which = f"  hold {answer['hold_id']}" if hold and answer.get("hold_id") else ""
    return f"{answer.get('outcome')} {' '.join(str(rule) for rule in rules)}{which}"


def _python() -> str:
    return shlex.quote(sys.executable)


def next_steps(written: Written) -> list[str]:
    """The commands to explore what the story wrote, one per line."""
    story = written.story
    opened = written.held(story.open_payee)
    compared = written.held(story.compare_payee)
    hold, other = opened.answer["hold_id"], compared.answer["hold_id"]
    earlier = [one for one in written.asked
               if one.rejected and one.attempt.account == story.account]
    py = f"{_python()} -m countersign"
    db, inbox = shlex.quote(written.db), shlex.quote(written.inbox)
    path = written.graph or graph_beside(written.db)
    graph = shlex.quote(path)
    iban = story.account
    lines = [
        "Next:",
        "  1. Open the console in live mode on this database:",
        f"       {py} dashboard --db {db} --inbox {inbox}",
        f"     Open the link it prints and choose Live. Open hold {hold} "
        f"({opened.attempt.payee}) and compare it with {other} ({compared.attempt.payee}):",
        "     the same rules and the same reason. The difference is on the card's Connections "
        "panel,",
        f"     from the graph: a person rejected {fmt_iban(iban)} as the wrong account before.",
    ]
    lines += [f"     The story wrote that rejection {_for_whom(one, opened)}: it says the "
              f"account is wrong for {one.attempt.payee}, nothing more." for one in earlier]
    lines += [
        "  2. Everything the graph knows about that account:",
        f"       {py} graph account {iban} --graph {graph}",
        f"  3. Where {hold}'s account came from and why it waits:",
        f"       {py} graph trace {hold} --log {written.log_id} --graph {graph}",
        "  4. The same graph with Relate's own command-line tool (installed separately from "
        "relate-db), read-only:",
        f"       relate -d {graph} --read-only {shlex.quote(relate_query(iban))}",
    ]
    if written.graph is None:
        if graph_module.available():
            lines.append("  The graph was not built (see above). Steps 2 to 4 need it; build it "
                         "with:")
        else:
            lines += ["  The Connections panel and steps 2 to 4 need Relate, which is not "
                      "installed:",
                      f"       {graph_module.INSTALL_HINT}",
                      "  Once it is, the console builds the graph itself. For steps 2 to 4, "
                      "build it with:"]
        lines.append(f"       {py} graph sync --db {db}")
    return lines


def _for_whom(rejected: Asked, opened: Asked) -> str:
    """Whose account a person said it was not: a rejection is about one payee."""
    hold = rejected.answer.get("hold_id")
    if name_key(rejected.attempt.payee) == name_key(opened.attempt.payee):
        return f"for this payee (hold {hold})"
    return f"for another payee ({rejected.attempt.payee}, hold {hold})"


def relate_query(iban: str) -> str:
    """Every payment asked to an account, with who rejected it and what they said."""
    return (f'MATCH (p:Payment)-[:TO]->(:Account {{iban: "{iban}"}}) '
            "OPTIONAL MATCH (who:Person)-[r:REJECTED]->(p) "
            "RETURN p.hold AS hold, p.payee AS payee, p.status AS status, "
            "who.name AS rejected_by, r.wrong AS wrong ORDER BY p.seq")


def report(written: Written) -> list[str]:
    """What the story wrote: the files, the two holds side by side, the log and the graph."""
    story = written.story
    root = written.root
    lines = [f"Wrote {root}",
             f"  {DB_NAME:<18} the guard's database: demo vendors, a simulated bank account"]
    for number, (folder, task) in enumerate(zip(written.folders, written.scenario.tasks()), 1):
        names = ", ".join(task.documents)
        where = os.path.relpath(folder, root) + "/"
        lines.append(f"  {where:<18} what the agent read in task {number}: {names}")
    lines.append(f"  {'receipts.jsonl':<18} copies of the audit head")
    opened = written.held(story.open_payee)
    compared = written.held(story.compare_payee)
    lines.append("")
    lines.append("The two holds of the last task, as the guard decided them:")
    for one in (compared, opened):
        lines.append(f"  {one.answer['hold_id']}  {_ask_line(one.attempt)}")
        lines.append(f"        {_answer_line(one.answer, hold=False)}")
    same = opened.answer.get("rules") == compared.answer.get("rules")
    lines.append(
        ("  The rules are the same, and so is the reason apart from the names, accounts and "
         "amounts." if same else "  The rules differ.")
    )
    before = [one for one in written.asked
              if one.rejected and one.attempt.account == opened.attempt.account]
    if before:
        times = "once" if len(before) == 1 else f"{len(before)} times"
        lines.append(f"  {opened.answer['hold_id']}'s account was rejected as the wrong account "
                     f"{times} before:")
    for one in before:
        lines.append(f"    {_for_whom(one, opened)}, in task {one.task} "
                     f"({_when(written.dates[one.task - 1])}).")
        lines.append(f"    That refused it for {one.attempt.payee} in that task only (rule R1).")
    if before:
        lines.append(f"  The rules deciding {opened.attempt.payee}'s payment do not look back "
                     "at it.")
    try:
        store = Store(written.db)
        intact, broken = store.verify()
        count = store.head()[0] + 1
    except StoreError as exc:
        lines += ["", f"The audit log could not be read: {exc}"]
    else:
        state = "the chain verifies" if intact else f"the chain is broken at entry {broken}"
        lines += ["", f"Audit log {written.log_id}: {count} entries, {state}."]
    if written.graph is not None and written.synced is not None:
        s = written.synced
        lines.append(f"Graph {written.graph}: {s['entries']} entries projected, {s['nodes']} "
                     f"nodes and {s['relationships']} relationships added.")
    elif written.graph_problem:
        lines.append(written.graph_problem)
    lines.append(f"The last task stays open for {_hours(written.mandates[-1], written.dates[-1])} "
                 "(its mandate's limit); its holds wait for a person until then.")
    return lines


def _hours(mandate: Mandate, start: datetime) -> str:
    hours = round((mandate.expires_at - start).total_seconds() / 3600)
    return "1 hour" if hours == 1 else f"{hours} hours"


# --- the command line ---------------------------------------------------------------------

SCRIPTED = ("This is a scripted story. The documents, the payments the agent asks for and the "
            "person's decision in the earlier task are written by Countersign, through the same "
            "APIs a real agent and a real person use. The guard decides every payment the way "
            "it would anywhere else.")


def _fail(message: str, code: int = 2) -> int:
    print(f"countersign story: {message}", file=sys.stderr)
    return code


def run_command(args: argparse.Namespace) -> int:
    """`countersign story NAME` and `countersign quickstart --story NAME`."""
    story = STORIES.get(args.story)
    if story is None:
        return _fail(f"there is no story {show(args.story, 40)}. Stories: "
                     f"{', '.join(sorted(STORIES))}.")
    if not args.no_serve and not 0 <= args.port <= 65535:
        return _fail(f"--port must be a number from 0 to 65535, not {args.port}.")
    if not args.yes and not is_terminal():
        return _fail("signing the story's mandate needs a person at a terminal (or pass --yes).")
    root = os.path.abspath(f"countersign-{story.id}" if args.dir is None else args.dir)
    refused = refuse_root(root)
    if refused:
        return _fail(refused)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    scenario, _ = plan(story, now)
    print(f"Story {story.id}: {story.title}")
    print(f"  {story.summary}")
    print()
    print(SCRIPTED)
    print()
    tasks = scenario.tasks()
    if len(tasks) > 1:
        earlier = "Task 1 is" if len(tasks) == 2 else f"Tasks 1 to {len(tasks) - 1} are"
        print(f"{earlier} dated in the past and signed by {PERSON}. "
              f"Task {len(tasks)} starts now, signed by you:")
    mandate, draft = last_mandate(scenario, now)
    vendors = scenario_vendors(scenario)
    print("Mandate to sign (what the story's user asks for)")
    print("\n".join(describe_confirmation(mandate, draft, vendors, now, hint=False)))
    if not args.yes and not confirm("Sign this mandate? [y/N] "):
        print("Nothing was written.")
        return 1
    print()
    try:
        written = write_story(story, root, now=now, on_step=print)
    except StoryError as exc:
        return _fail(str(exc))
    except (StoreError, ValueError, KeyError, OSError) as exc:
        return _fail(f"the story stopped part way ({exc}); delete {root} and run it again.", 1)
    try:
        summary, steps = report(written), next_steps(written)
    except KeyError as exc:
        # Only if the guard stopped holding a payment the story expects it to hold.
        return _fail(f"the story did not come out as written: no held payment for {exc}. "
                     f"The database in {root} is intact; delete it and run the story again.", 1)
    print()
    print("\n".join(summary))
    print()
    print("\n".join(steps))
    print()
    if args.no_serve:
        return 0
    from .dashboard import serve

    print("Starting the web console (Ctrl+C stops it; the database stays).")
    try:
        serve(args.port, db=written.db, inbox=written.inbox)
    except OSError as exc:
        return _fail(f"cannot listen on port {args.port} ({exc}). Start it yourself with "
                     "the command in step 1.")
    return 0


def add_arguments(parser: argparse.ArgumentParser, *, dir_help: str) -> None:
    """The options `story` and `quickstart --story` share."""
    parser.add_argument("--dir", metavar="DIR", help=dir_help)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"port for the web console (default {DEFAULT_PORT})")
    parser.add_argument("--no-serve", action="store_true",
                        help="write the story but do not start the web console")
    parser.add_argument("--yes", action="store_true",
                        help="sign the last task's mandate without asking "
                             "(needed without a terminal)")


def add_cli(subparsers: Any) -> None:
    """Register the `story` command (see cli.py for the convention)."""
    parser = subparsers.add_parser(
        "story",
        help="write a scripted scene into a new live database",
        description=(
            "Write a scripted story into a new demo directory through the ordinary APIs: "
            "earlier tasks dated in the past with a person's decisions, the last task open "
            "now with its holds waiting. Syncs the graph when relate-db is installed, prints "
            "the commands to explore it, and starts the web console. Stories: "
            + "; ".join(f"{s.id} ({s.title})" for s in STORIES.values()) + "."
        ),
    )
    parser.add_argument("story", metavar="NAME", choices=sorted(STORIES),
                        help=f"which story: {', '.join(sorted(STORIES))}")
    add_arguments(parser, dir_help="where to write it (default ./countersign-NAME; it must "
                                   "not exist yet, or be empty)")
    parser.set_defaults(func=run_command)
