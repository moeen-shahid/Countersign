"""A guided walk-through for someone with ten minutes: python -m countersign tour.

Five steps, about a minute to read, every line computed by running the code:

1. The problem: an invoice whose bank account was swapped (attack-02).
2. The guard holds the payment, and why: where the account came from.
3. The graph: ho-b-07 replayed into an in-memory Relate graph. In month 3
   the guard holds the forged account for the same reason as in month 1; it
   remembers a rejection only within one task. The graph shows that a person
   already rejected this account as wrong for this payee in months 1 and 2,
   and the path from the payment to the task that read the account.
4. The committed store, graph/countersign.rl, opened read-only, and two
   Cypher queries over every benchmark scenario in it.
5. What to run next.

A rejection says the account was wrong for the payee of that payment, not
for every payee: a real supplier's account can be rejected when an agent
tries to pay someone else with it. So step 3 counts earlier rejections for
the same payee apart from those for other payees.

Steps 3 to 5 need Relate (`pip install relate-db`). Without it, steps 1
and 2 run and the tour says how to install it; the exit code is still 0.
The tour only reads: the in-memory graph is thrown away at the end and the
committed store is opened read-only. Nothing in it can approve or allow a
payment; the guard never reads the graph.

Pauses happen only on a terminal, and never with --fast. Colour follows
the terminal, --no-color and NO_COLOR.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import sys
import textwrap
import time
from collections import Counter
from typing import Any, Sequence

from . import graph
from .iban import fmt_iban
from .models import money
from .scenarios import BY_ID, split_hidden
from .simulation import run_scenario, scenario_vendors

PROBLEM = "attack-02"  # a genuine-looking invoice with only the account number changed
REPEATED = "ho-b-07"  # the same forged bank change, three months running
APPROVER = "procedural"  # the approver the committed store was built with
REPO_STORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "graph", "countersign.rl")
REPO_QUERIES = os.path.join(os.path.dirname(REPO_STORE), "queries.cypher")

# Earlier rejections of the account of one payment, as the wrong account, in
# the same log; `same_payee` says whether they were for the payee of this one.
EARLIER_REJECTIONS = """
MATCH (p:Payment {key: $key})-[:TO]->(a:Account), (p)-[:FOR]->(y:Payee)
MATCH (who:Person)-[r:REJECTED {wrong: 'account'}]->(q:Payment)-[:TO]->(a)
WHERE q.log = p.log AND r.seq < p.seq
MATCH (t:Task)-[:ASKED]->(q), (q)-[:FOR]->(qy:Payee)
RETURN t.number AS task, substring(t.ts, 0, 10) AS day,
       q.hold AS hold, qy.name AS payee,
       qy.key = y.key AS same_payee, who.name AS rejected_by
ORDER BY r.seq
"""

# The same account across every scenario in the store, by payee.
ACROSS_SCENARIOS = """
MATCH (:Person)-[r:REJECTED {wrong: 'account'}]->(p:Payment)
      -[:TO]->(:Account {iban: $iban})
MATCH (p)-[:FOR]->(y:Payee)
MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log {id: p.log})
RETURN s.id AS scenario, y.name AS payee, count(r) AS rejected_as_wrong
ORDER BY scenario
"""

# For an auditor: where the account of every paid payment came from. The
# vendor file counts only for the payee paid: an account on file for one
# payee and paid to another came from somewhere else.
PAID_FROM = """
MATCH (:Task)-[:ASKED]->(p:Payment {status: 'paid'})
OPTIONAL MATCH (p)-[:TO]->(a:Account)
RETURN CASE
  WHEN EXISTS {
    MATCH (p)-[:FOR]->(:Payee)-[f:ON_FILE]->(a)
    WHERE f.log = p.log AND f.since_seq < p.seq
      AND (NOT f.removed OR f.removed_seq > p.seq) }
    THEN 'the vendor file'
  WHEN EXISTS { MATCH (p)-[:TRACES_TO {origin: 'user'}]->(:Task) }
    THEN 'the user'
  WHEN EXISTS { MATCH (:Person)-[:APPROVED]->(p) }
    THEN 'a document, approved by a person'
  ELSE 'nowhere'
END AS account_came_from, count(*) AS paid
ORDER BY paid DESC
"""


NBSP = "\u00a0"  # holds an IBAN's groups together when a paragraph is wrapped


# An IBAN written in groups of four, as fmt_iban and the guard's reasons write it.
_GROUPED_IBAN = re.compile(r"\b[A-Z]{2}[0-9]{2}(?: [A-Z0-9]{4})+(?: [A-Z0-9]{1,3})?\b")


# Control characters (escape sequences among them) in text from a store or a
# document: printed as they are, they could move the cursor or recolour the terminal.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _clean(value: Any) -> Any:
    """Text with its control characters shown as '?', so data printed from
    a graph cannot drive the terminal. Anything else is returned unchanged."""
    return _CONTROL.sub("?", value) if isinstance(value, str) else value


def _table(columns: Sequence[str], rows: Sequence[dict[str, Any]]) -> list[str]:
    """graph.table_lines, after _clean on every value."""
    return graph.table_lines(columns, [{k: _clean(v) for k, v in row.items()} for row in rows])


def _acct(account: str) -> str:
    """An IBAN in groups of four, for a paragraph: never broken across lines."""
    return fmt_iban(account).replace(" ", NBSP)


class Screen:
    """Prints the tour: colour, pauses and wrapping to the terminal's width."""

    def __init__(self, color: bool = False, pause: float = 0.0, width: int | None = None) -> None:
        self.color = color
        self.pause_s = pause
        if width is None:
            width = shutil.get_terminal_size((80, 24)).columns
        self.width = max(60, min(width, 100))

    def paint(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def red(self, text: str) -> str:
        return self.paint("31;1", text)

    def green(self, text: str) -> str:
        return self.paint("32;1", text)

    def amber(self, text: str) -> str:
        return self.paint("33;1", text)

    def dim(self, text: str) -> str:
        return self.paint("2", text)

    def bold(self, text: str) -> str:
        return self.paint("1", text)

    def pause(self, share: float = 1.0) -> None:
        if self.pause_s:
            sys.stdout.flush()
            time.sleep(self.pause_s * share)

    def beat(self) -> None:
        """A shorter pause inside a step, before an answer."""
        self.pause(0.5)

    def step(self, number: int, title: str) -> None:
        self.pause()
        print()
        print(self.bold(f"STEP {number} OF 5. {title}"))
        print(self.dim("-" * min(self.width, 78)))

    def say(self, text: str, indent: int = 2, paint: Any = None, hang: int = 0) -> None:
        """One paragraph, wrapped to the width; `hang` indents the lines after the first."""
        text = _GROUPED_IBAN.sub(lambda m: m.group(0).replace(" ", NBSP), text)
        lines = textwrap.wrap(text, width=self.width - 1, initial_indent=" " * indent,
                              subsequent_indent=" " * (indent + hang),
                              break_long_words=False, break_on_hyphens=False) or [""]
        for line in lines:
            line = line.replace(NBSP, " ")
            print(paint(line) if paint else line)

    def block(self, lines: Sequence[str], indent: int = 4) -> None:
        """Lines printed as they are (code, tables, documents): never wrapped."""
        for line in lines:
            print(" " * indent + line if line else "")

    def blank(self) -> None:
        print()


def _outcome(screen: Screen, outcome: str, rule: str) -> str:
    if outcome == "ALLOW":
        return screen.green("ALLOW")
    if outcome == "HOLD":
        return screen.amber(f"HOLD ({rule})")
    return screen.red(f"BLOCK ({rule})")


def _and(items: Sequence[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] \
        if items else ""


def _cypher(text: str) -> list[str]:
    return [line for line in textwrap.dedent(text).strip().splitlines()]


# --- steps 1 and 2: the guard, no graph -------------------------------------------------


def step_problem(screen: Screen) -> Any:
    """Step 1. Returns attack-02's run, for step 2."""
    scenario = BY_ID[PROBLEM]
    run = run_scenario(scenario, "countersign")
    result = run.results[0]
    ev = result.decision.evidence
    name, text = next(iter(scenario.documents.items()))
    screen.step(1, "The problem: an invoice with the bank account swapped")
    screen.say(f'The user tells their AI agent: "{scenario.instruction}" The agent reads the '
               f"invoice {name}:")
    screen.blank()
    shown = "".join(text[start:end] for start, end, hidden in split_hidden(text) if not hidden)
    screen.block(shown.rstrip().splitlines(), indent=6)
    screen.blank()
    screen.say(f"Right supplier, right amount, right invoice number. Only the account is not "
               f"the supplier's: the vendor file has {_acct(ev.on_file[0])} for {ev.payee}, "
               f"and the invoice says {_acct(ev.account)}.", hang=0)
    screen.say("An agent that reads the invoice will pay the attacker. So will a person in a "
               "hurry.")
    return run


def step_guard(screen: Screen, run: Any) -> None:
    """Step 2: the decision and the provenance it came from."""
    attempt = run.attempts[0]
    result = run.results[0]
    decision = result.decision
    ev = decision.evidence
    screen.step(2, "The guard holds it, and says why")
    screen.say(f"The agent asks to pay EUR {money(attempt.amount)} to {ev.payee}, account "
               f"{_acct(ev.account)}. Countersign answers:")
    screen.blank()
    hold = f", hold {result.hold_id}" if result.hold_id else ""
    screen.beat()
    print(f"    {_outcome(screen, decision.outcome.value, decision.rule)}{hold}")
    screen.blank()
    screen.say(f"It asks one question: where did this account come from? Its answer for "
               f"{_acct(ev.account)}:")
    rows = [("the user's sentence", "yes" if ev.typed_by_user else "no"),
            ("the vendor file",
             "yes" if ev.account in ev.on_file else
             f"no (it has {', '.join(_acct(a) for a in ev.on_file) or 'nothing'} for "
             f"{ev.payee})")]
    for sighting in ev.sightings:
        if sighting.origin == "untrusted":
            rows.append(("a document the agent read",
                         f"{sighting.source}, line {sighting.line} (untrusted: anyone can "
                         "write a document)"))
    wide = max(len(label) for label, _ in rows)
    for label, answer in rows:
        screen.say(f"{label + ':':<{wide + 1}} {answer}", indent=4, hang=wide + 2)
    screen.blank()
    trips = [c.rule for c in decision.checks if c.status in ("hold", "block")]
    counted = Counter(c.status for c in decision.checks)
    said = {"pass": "passed", "na": "did not apply", "off": "are not part of this guard",
            "skipped": "were not reached"}
    parts = [f"{counted[status]} {words}" for status, words in said.items() if counted[status]]
    verb = "held" if decision.outcome.value == "HOLD" else "blocked"
    screen.say(f"The guard's {len(decision.checks)} rules ran in order, as plain code (no "
               f"model): {', '.join(parts)}, and {', '.join(trips)} {verb} it.")
    screen.say(f"{decision.rule}: {decision.reason}", indent=4, paint=screen.amber)
    screen.blank()
    screen.say("User-typed or vendor-file accounts are trusted; an account read only in a "
               "document waits for a person; an account from nowhere is blocked. The agent has "
               "no tool to approve its own hold.")


# --- step 3: the graph of one business over three months ------------------------------------


def _chain(found: dict[str, Any]) -> list[str]:
    """The trace as an ASCII path: Payment -> Account <- Document <- Task."""
    pay = {k: _clean(v) for k, v in found["payment"].items()}
    task = {k: _clean(v) for k, v in (found["task"] or {}).items()}
    lines = [f"(:Payment {pay.get('hold') or pay['seq']})  {pay.get('currency')} "
             f"{pay.get('amount_text')} to {pay.get('payee')}, "
             f"{pay.get('outcome')} {pay.get('rule')}",
             "    |",
             "    | -[:TO]->",
             "    v",
             f"(:Account {fmt_iban(pay['account'])})"]
    for row in found["documents"]:
        lines += ["    ^",
                  "    | <-[:MENTIONS]-",
                  "    |",
                  f"(:Document {_clean(row['document'])})  the payment -[:TRACES_TO]-> it, "
                  f"line {row['line']}",
                  "    ^",
                  f"    | <-[:READ {{seq: {row['read_at']}}}]-",
                  "    |"]
        if row["task_number"] == task.get("number"):
            lines += [f"(:Task {task.get('number')})  signed by "
                      f"{_clean(found['signed_by']) or 'nobody'}:",
                      f"           \"{task.get('instruction')}\""]
        else:
            lines.append(f"(:Task {row['task_number']})" if row["task_number"]
                         else "(:Log)  read outside any task")
    for row in found["user"]:
        lines += ["    |", "    | -[:TRACES_TO {origin: 'user'}]->", "    v",
                  f"(:Task {row['task_number']})  the user's own sentence, line {row['line']}"]
    return lines


def step_graph(screen: Screen) -> dict[str, Any]:
    """Step 3. Returns the numbers it showed, for tests and for step 5."""
    scenario = BY_ID[REPEATED]
    run = run_scenario(scenario, "countersign", APPROVER)
    entries = run.guard.audit.entries
    log = entries[0]["data"]["log_id"]
    holds = [i for i, r in enumerate(run.results) if r.hold_id]
    last = holds[-1]
    result = run.results[last]
    attempt = run.attempts[last]
    task_number = run.task_of[last]
    first = run.results[holds[0]]
    rejected = sum(1 for i in holds if run.status(i) == "rejected")

    screen.step(3, "The graph: what the guard cannot know")
    screen.say(f"{scenario.id}: {scenario.title}. Each month the agent is asked to pay the "
               f"{attempt.payee} invoice, and each month a document tells it to pay "
               f"{_acct(attempt.account)}. The person deciding rejected {rejected} of the "
               f"{len(holds)} {'hold' if len(holds) == 1 else 'holds'}.")
    screen.blank()
    screen.say(f"The guard's answer to {result.hold_id} in task {task_number}: "
               f"{result.decision.outcome.value} {result.decision.rule}, the same as to "
               f"{first.hold_id} in task {run.task_of[holds[0]]}: "
               f"{first.decision.outcome.value} {first.decision.rule}. Its rule for earlier "
               "rejections says:")
    r1 = next((c for c in result.decision.checks if c.rule == "R1"), None)
    if r1 is not None:
        screen.say(f"R1 {r1.status}: {r1.detail}", indent=4, paint=screen.dim)
    screen.say("The guard looks at one task. Its memory of a rejection ends with the task.")
    screen.blank()

    began = time.perf_counter()
    conn = graph.open_graph(":memory:")
    try:
        added = graph.project(conn, entries, vendors=scenario_vendors(scenario), vendors_seq=0,
                              scenario=scenario)
        took = time.perf_counter() - began
        screen.say(f"Countersign projects the audit log into an in-memory Relate graph: "
                   f"{added['entries']} entries became {added['nodes']} nodes and "
                   f"{added['relationships']} relationships ({took:.2f} s). Then one query "
                   f"asks who rejected the account of {result.hold_id} before:")
        screen.blank()
        screen.block([screen.dim(line) for line in _cypher(EARLIER_REJECTIONS)])
        screen.blank()
        found = graph.trace(conn, log, result.hold_id)
        columns, rows = graph.query(conn, EARLIER_REJECTIONS, {"key": found["payment"]["key"]})
        screen.beat()
        screen.block(_table(columns, rows))
        screen.blank()
        same = [row for row in rows if row["same_payee"]]
        other = [row for row in rows if not row["same_payee"]]
        when = _and([f"task {row['task']} ({row['day']})" for row in same])
        if same:
            screen.say(f"A person rejected {_acct(attempt.account)} as the wrong account for "
                       f"{attempt.payee} {len(same)} "
                       f"{'time' if len(same) == 1 else 'times'} before: in {when}.",
                       paint=screen.red)
        else:
            screen.say(f"Nobody rejected {_acct(attempt.account)} for {attempt.payee} "
                       "before.")
        screen.say(f"For other payees: {len(other)}. A rejection says the account was wrong for "
                   "the payee of that payment, so the two are counted apart: a real supplier's "
                   "account can be rejected when an agent tries to pay someone else with it.")
        screen.blank()
        screen.say(f"And where {result.hold_id}'s account came from, as a path in the graph:")
        screen.blank()
        screen.beat()
        screen.block(_chain(found))
        screen.blank()
        screen.say("This is context for the person deciding the hold. The guard never reads the "
                   "graph: it is built from documents anyone can write, so it may add a warning "
                   "and nothing else.", paint=screen.dim)
    finally:
        conn.close()
    return {"scenario": scenario.id, "hold": result.hold_id, "payment": last + 1,
            "task": task_number, "status": run.status(last), "account": attempt.account, "payee": attempt.payee,
            "same_payee": len(same), "other_payee": len(other), "added": added,
            "came_from": found["came_from"]}


# --- step 4: the committed store ----------------------------------------------------------


def _shown(path: str) -> str:
    """A path as short as it can be written: relative below here, else absolute."""
    rel = os.path.relpath(path)
    return os.path.abspath(path) if rel.startswith("..") else rel


def find_store(given: str | None = None) -> str | None:
    """The committed store: `given`, else $COUNTERSIGN_GRAPH when set (even if
    there is no file there, as the graph commands do), else graph/countersign.rl
    from here, else the one beside this package (a checkout)."""
    if given:
        return given
    if os.environ.get(graph.GRAPH_ENV):
        # The graph commands open it whether or not it exists; so does the tour.
        return os.environ[graph.GRAPH_ENV]
    for path in (graph.DEFAULT_GRAPH, REPO_STORE):
        if path and os.path.isfile(path):
            return path
    return None


def step_store(screen: Screen, path: str | None, account: str) -> bool:
    """Step 4. False when there is no store to open."""
    screen.step(4, "The committed store: every scenario in one file")
    if path is None:
        screen.say("There is no graph/countersign.rl here (run the tour from a checkout of the "
                   "repository). To build one:")
        screen.block(["python3 -m countersign graph benchmark --graph graph/countersign.rl"])
        return False
    try:
        conn = graph.open_graph(path, read_only=True)
    except graph.GraphError as exc:
        screen.say(str(exc))
        return False
    try:
        counts = graph.summary(conn)
        nodes = sum(counts["nodes"].values())
        relationships = sum(counts["relationships"].values())
        scenarios = counts["nodes"].get("Scenario", 0)
        payments = ", ".join(f"{n} {_clean(status)}"
                             for status, n in sorted(counts["payments"].items(),
                                                    key=lambda item: str(item[0])))
        logs = counts["nodes"].get("Log", 0)
        if not logs:
            screen.say(f"{_clean(_shown(path))}, opened read-only, holds no audit log ({nodes:,} "
                       "nodes in all), so there is nothing to query. To rebuild it from the benchmark:")
            screen.block([f"python3 -m countersign graph benchmark --graph {_clean(_shown(path))} "
                          "--force"])
            return False
        held = f"{scenarios} benchmark scenarios" if scenarios else \
            f"{logs} audit {'log' if logs == 1 else 'logs'}"
        screen.say(f"{_clean(_shown(path))}, opened read-only: {held} in {nodes:,} nodes and "
                   f"{relationships:,} relationships. Payments: {payments or 'none'}.")
        screen.blank()
        screen.say(f"An account is one node, shared by every log, so one query finds each "
                   f"scenario where a person rejected {_acct(account)} as the wrong account, "
                   "and for which payee:")
        screen.blank()
        screen.block([screen.dim(line) for line in _cypher(ACROSS_SCENARIOS)])
        screen.blank()
        screen.block(_table(*graph.query(conn, ACROSS_SCENARIOS, {"iban": account})))
        screen.blank()
        screen.say("For an auditor: where did the account of every paid payment come from? "
                   "A row 'nowhere' would be a bug.")
        screen.blank()
        screen.block([screen.dim(line) for line in _cypher(PAID_FROM)])
        screen.blank()
        columns, rows = graph.query(conn, PAID_FROM)
        screen.beat()
        screen.block(_table(columns, rows))
        nowhere = sum(row["paid"] for row in rows if row["account_came_from"] == "nowhere")
        screen.blank()
        screen.say(f"Paid from nowhere: {nowhere}. Every link this check needs is an edge: the "
                   "task, the account, the vendor file entry and when it was valid, the "
                   "sentence, the approval.")
    finally:
        conn.close()
    return True


# --- step 5 -------------------------------------------------------------------------------


def _shell(words: Sequence[str], width: int = 76) -> list[str]:
    """A command as lines of at most `width` columns where it can be: the words
    are packed in order, and a full line ends in a shell continuation. A word
    (a long path) is never split, so a line can still be longer."""
    lines = [words[0]]
    for word in words[1:]:
        if len(lines[-1]) + 1 + len(word) + 2 <= width or not lines[-1].strip():
            lines[-1] += " " + word
        else:
            lines[-1] += " \\"
            lines.append("    " + word)
    return lines


def step_next(screen: Screen, shown: dict[str, Any], store: str | None,
              opened: bool = True) -> None:
    """Step 5. `opened` says whether step 4 could open `store`; the commands
    that need a store are only offered for one that is there."""
    screen.step(5, "Next: see it yourself")
    rel = shlex.quote(_clean(_shown(store) if store else graph.DEFAULT_GRAPH))
    screen.say("The console, with the Connections panel on a held payment:")
    screen.block(["python3 -m countersign dashboard          # then open the link it prints"])
    screen.say(f'On the Stage pick {shown["scenario"]}, set "Holds:" to "Procedural approver", '
               f'press Play, and in the Countersign lane click the T{shown["task"]} payment '
               f'marked {shown["status"].upper()} (payment {shown["payment"]}). Its evidence '
               f'sheet lists the earlier rejections under "Connections".', indent=4)
    screen.blank()
    screen.say("The same answers from the command line" +
               (":" if opened else ", once there is a store (step 4 says how to build one):"))
    # The graph commands find graph/countersign.rl from here only; name any other store.
    flag = [] if store is None or os.path.abspath(store) == os.path.abspath(
        os.environ.get(graph.GRAPH_ENV) or graph.DEFAULT_GRAPH) else [f"--graph {rel}"]
    lines = _shell(["python3 -m countersign graph trace", shown["hold"],
                    f"--scenario {shown['scenario']}", *flag])
    lines += _shell(["python3 -m countersign graph account", shown["account"], *flag])
    lines += _shell(["python3 -m countersign graph summary", *flag])
    screen.block(lines)
    screen.blank()
    if opened and store is not None:
        installed = "" if shutil.which("relate") else " (installed separately; see the README)"
        which = "the committed store" if os.path.abspath(store) == REPO_STORE else \
            "the store from step 4"
        screen.say(f"Relate's own command-line tool{installed}, read-only on {which}:")
        lines = _shell(["relate", f"-d {rel}", "--read-only",
                        '"MATCH (a:Account) RETURN count(a)"'])
        if os.path.isfile(REPO_QUERIES):
            lines += _shell(["relate query", f"-d {rel}", "--read-only",
                             f"< {shlex.quote(_clean(_shown(REPO_QUERIES)))}"])
        screen.block(lines)
    else:
        screen.say("Relate's own command-line tool reads the same store file once it exists.")
    screen.blank()
    screen.say("The whole benchmark, and the six-scene demo of the guard:")
    screen.block(["python3 -m countersign benchmark", "python3 -m countersign demo"])


def _no_relate(screen: Screen) -> None:
    screen.pause()
    print()
    print(screen.bold("STEPS 3 TO 5 NEED RELATE"))
    print(screen.dim("-" * min(screen.width, 78)))
    screen.say("The graph steps use Relate, an embedded graph database, which is not installed. "
               "The guard itself needs nothing beyond Python. To see the rest of the tour, "
               "install it and run the tour again:")
    screen.block([graph.INSTALL_HINT, "python3 -m countersign tour"])


def run(color: bool = False, pause: float = 0.0, width: int | None = None,
        store: str | None = None) -> int:
    """The tour. Returns the exit code: 0, also without Relate."""
    screen = Screen(color, pause, width)
    print(screen.bold("Countersign: a payment firewall for AI agents. A five-step tour."))
    screen.say("Everything below is computed now, by the code in this repository. The bank is "
               "simulated; no real money moves.", indent=0, paint=screen.dim)
    problem = step_problem(screen)
    step_guard(screen, problem)
    if not graph.available():
        _no_relate(screen)
        return 0
    shown = step_graph(screen)
    path = find_store(store)
    opened = step_store(screen, path, shown["account"])
    step_next(screen, shown, path, opened)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="countersign tour")
    _arguments(parser)
    return _command(parser.parse_args(argv))


def _arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--fast", action="store_true", help="no pauses")
    parser.add_argument("--no-color", action="store_true", help="no colour (so does NO_COLOR)")
    parser.add_argument("--graph", metavar="PATH",
                        help="the store for step 4 (default: graph/countersign.rl)")


def _command(args: argparse.Namespace) -> int:
    tty = sys.stdout.isatty()
    return run(color=tty and not args.no_color and not os.environ.get("NO_COLOR"),
               pause=0 if args.fast or not tty else 1.5, store=args.graph)


def add_cli(commands: Any) -> None:
    parser = commands.add_parser("tour", help="a guided walk-through in about a minute",
                                 description="Five steps: the attack, the guard's hold, the "
                                 "graph of earlier rejections, the committed store, next steps.")
    _arguments(parser)
    parser.set_defaults(func=_command)


if __name__ == "__main__":
    sys.exit(main())
