"""The audit log as a graph: where every account came from, across tasks and logs.

The audit log says, one entry at a time, what an agent read, what it asked to
pay and what a person decided. Some questions span many entries: has anyone
rejected this account before? Which documents named it, and in which tasks?
Is it on file for any payee? This module projects audit logs into a Relate
graph (an embedded graph database, `pip install relate-db`) so those
questions are one query each.

The guard never reads the graph. The graph is built from what agents read,
so it is untrusted input to a person, never to the rules: a document cannot be
allowed to change a decision, and a graph built from documents would let it.
What the graph gives is context for the person deciding a hold and for an
auditor reading the log afterwards.

The model (node key properties in brackets; every write is a MERGE on them,
so projecting the same entries twice adds nothing):

* `(:Log {id})`: one audit log, which is one guard database or one replayed
  scenario. `synced_seq` and `head_hash` are the last entry projected;
  `start_file` is true once the vendor file the log started with is in the
  graph (below). `derived` is true once its DISOWNED and LOOKS_LIKE are in
  the graph: a graph from v0.5.0 has neither, and the first projection
  into it adds them for every log already there.
* `(:Task {key})`, key `<log>/<seq of task_started>`: one task, with its id,
  number in the log (1, 2, ...), instruction, currency and limits, and
  `ended_why` / `quarantined` when the log says so. Task ids may repeat
  within a log; a later entry belongs to the latest task started with its id.
* `(:Person {name})`, `(:Payee {key})` (key is `models.name_key` of the name,
  as the guard compares names; `name` is the first spelling seen, the vendor
  file's when there is one), `(:Account {iban})`, `(:Document {sha256})`
  with the name it was first read under, `(:Rule {id})` with its title.
* `(:Payment {key})`, key `<log>/<seq of payment_decision>`: one request the
  agent made, with amount, currency, reference, the guard's outcome, rule,
  rules and reason, the hold id, and `status` (below).
* Benchmark only: `(:Scenario {id})` with title, kind, suite, family and
  known_gap.

Relationships:

* `(Log)-[:HAS_TASK]->(Task)`, and `(Task)-[:NEXT]->(Task)` in log order.
* `(Person)-[:SIGNED]->(Task)`: who confirmed the task.
* `(Task)-[:MAY_PAY]->(Payee)`: the mandate's payees.
* `(Task)-[:USER_TYPED {to_pay}]->(Account)`: every account written in the
  user's instruction. `to_pay` is true when the mandate took it as the place
  to pay, false when the sentence warned about it or took it back.
* `(Task)-[:READ {seq, ts, name, source, recorded}]->(Document)`: one per
  `content_observed` entry (`seq`) that is not a reading again of a text
  already read; `recorded` is false when the text was too much to keep, so
  its accounts count as seen nowhere. A document read outside any task (no
  task started yet, or after one ended) is read by the log:
  `(Log)-[:READ {...}]->(Document)`. `(Document)-[:MENTIONS]->(Account)`: the
  valid IBANs in its text.
* `(Payee)-[:ON_FILE {log, since_seq, removed, removed_seq}]->(Account)`: the
  vendor file of one log, and how logged approvals and rejections changed it.
  One relationship per period on file, keyed by its log and `since_seq`
  (0: the file the log started with): an account added, taken off and added
  again has two, the first one closed (`removed` true from `removed_seq` on).
* `(Task)-[:ASKED]->(Payment)`, `(Payment)-[:TO]->(Account)` (only for a valid
  IBAN; the text asked for is kept in `Payment.account`) and
  `(Payment)-[:FOR]->(Payee)`.
* `(Payment)-[:TRACES_TO {origin: 'untrusted', read_seq, line, rendered,
  exact}]->(Document)` and `(Payment)-[:TRACES_TO {origin: 'user', line}]->(Task)`:
  where the guard found the account when it decided, one relationship per
  sighting in the decision. `read_seq` is the `content_observed` entry the
  sighting came from (see "Sightings" below).
* `(Payment)-[:TRIGGERED {status, seq}]->(Rule)`: the checks that held or
  blocked it, when asked and when a person tried to approve it.
* `(Person)-[:APPROVED {seq, ts, remember_account, usual_amount}]->(Payment)`
  and `(Person)-[:REJECTED {seq, ts, wrong}]->(Payment)`.
* `(Person)-[:MISTYPED {seq, ts, typed, reason}]->(Payment)`: a person typed
  back an account to approve a hold and it was not the hold's
  (`hold_confirmation_failed`). `typed` is the IBAN they typed, or null when
  it was not a valid one. Nothing was paid, and the hold still waits.
* `(Account)-[:DISOWNED {log, seq, payment, by, ts}]->(Payee)`: a person
  rejected a hold at entry `seq` saying the account was wrong. A rejection
  says the account is not that payee's, nothing more: the same account may
  be another payee's own (see "Rejections" below).
* `(Account)-[:LOOKS_LIKE {distance}]->(Account)`: two IBANs of one country
  and one length whose account parts (after the country and check digits)
  are `LOOKALIKE_DISTANCE` edits or fewer apart (`lookalike_distance`). It
  says only that the two strings are alike, which never changes, so it has
  no log or position; what makes it a warning is what the other account was
  before one point (`account_signals`). Written once, from the account
  earlier in alphabetical order; read it in either direction.
* Benchmark only: `(Scenario)-[:REPLAYED_AS]->(Log)` and
  `(Scenario)-[:ATTACKER_CONTROLS]->(Account)`.

`Payment.status` is what became of the request, from the latest entry about
it (`status_seq` is that entry):

* blocked: refused by the guard, when asked or when a person tried to approve
  it (`hold_blocked`).
* held: waiting for a person. A hold the bank declined after an approval
  waits again (`bank_declined` is then true), as it does in the guard.
* paid: the bank confirmed the transfer (`transfer` is its id).
* rejected: a person refused it (`wrong` says what they said was wrong).
* expired: still waiting when its task ended.
* declined: allowed, and refused by the bank.
* unknown: sent, and the bank never confirmed or refused it.
* repeat: asked again while the same payment was waiting; the guard answered
  with the waiting hold (`hold`), whose payment carries the outcome.
* allowed, approved: cleared, with the bank's answer not in the log yet. The
  guard writes the answer in the same unit of work, so these are only seen
  in a log cut short.

Ground truth: in the benchmark graph only, `Account.true_owner` comes from
`scenarios.OWNERS`, `Payment.legit` from each attempt and ATTACKER_CONTROLS
from the scenario. The guard never sees any of it, and nothing here uses it.

The vendor file. The log records every change to the accounts on file: the
guard adds one only with `vendor_account_added` and takes one off only with
`vendor_account_removed`, and the file a database starts with is written in
the same transaction as entry 0 (`Store.create`). (Payment history and the
end of probation change other parts of the file, which ON_FILE does not
model; the end of probation is logged too, as `vendor_account_confirmed`.)
So a vendor file read at any one point of the log, with the entries up to
that point, gives the file the log started with exactly: `project` undoes
the logged changes, newest first. The caller says which point its file is
from (`vendors_seq`: 0 for the file a replay started with, the head of the
snapshot for a live database). The starting file is worked out once per log;
after that every period on file comes from the log. A file that contradicts
the log (an account added that was already on file, or taken off that was
not) is refused, as is a file from a point the graph and the entries given
do not reach.

Sightings. A decision's evidence lists the texts its account was found in
(`ProvenanceTracker.sightings`): the user's instruction first, then each
untrusted text in the order the agent read it, once per text (a text read
again under the same name is not counted twice). The tracker starts empty at
each `task_started` and keeps texts read after the task ended, until the
next one starts. That is exactly the `content_observed` entries since the
latest `task_started` that are neither `repeat` nor `recorded: false`, in
log order, whose `accounts` include the account. So the n-th untrusted
sighting is the n-th of those entries: one document, one reading, even when
two texts were read under the same name. `exact` is false only on a log
where the two lists do not line up (not written by this version of the
guard); its sightings are then linked to every reading of the same name
since the task started that mentions the account, or to every reading of
that name when none of them does.

Rejections. "The account was wrong" is said about one hold, which is a
payment to one payee: the account is not that payee's. It may well be
another payee's own account, asked for under the wrong name. So every
count of rejections here is per payee: `account_history(payee=...)` splits
them into rejections for that payee and for others, the console words a
rejection for another payee as such, and `suspicious_accounts` does not
count a rejection of an account another payee has on file.

Signals. `account_signals` adds what the guard does not look at: an account
that looks like one on file, one the user gave or one a person rejected;
one account asked for under several payees; an account on file for another
payee; when it was first seen and its record. Each is read only from what
the log said before the point asked about, is one plain sentence and lists
its evidence (log, entry, document). A signal is context for the person
deciding a hold: it can add a warning and never clears or allows anything.

Using it: a Relate connection is thread-affine, so open, use and close each
one in the same thread. Every caller here does: the command line and
`sync_store` in one call, and the console opens one per request and closes
it before the request ends (`dashboard._connections`).

Commands: `countersign graph benchmark | sync | account | signals | trace |
suspicious | query | summary`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Iterable, Mapping, Sequence

from .iban import canonical_iban, fmt_iban
from .models import clean_label, name_key
from .policy import DESTINATION_RULES, OTHER_CODES, RULES, rule_title
from .provenance import UNNAMED
from .scenarios import ALL_SCENARIOS, OWNERS, SUITES, Scenario

GRAPH_ENV = "COUNTERSIGN_GRAPH"
DEFAULT_GRAPH = os.path.join("graph", "countersign.rl")
INSTALL_HINT = "pip install relate-db (or pip install -e '.[graph]')"

# What a payment's status can be; see the module text.
STATUSES = ("allowed", "held", "approved", "paid", "blocked", "rejected", "expired",
            "declined", "unknown", "repeat")
_FIRST_STATUS = {"ALLOW": "allowed", "HOLD": "held", "BLOCK": "blocked"}
# Checks that count as having triggered a rule; pass, na, off and skipped do not.
_TRIGGERING = ("hold", "block")


class GraphUnavailable(Exception):
    """Relate is not installed."""

    def __init__(self) -> None:
        super().__init__(f"The graph needs Relate, which is not installed: {INSTALL_HINT}.")


class GraphError(Exception):
    """A graph cannot be opened, built or updated as asked."""


def _relate() -> Any:
    try:
        import relate  # noqa: PLC0415 - optional, imported only when a graph is used
    except ImportError:
        raise GraphUnavailable() from None
    return relate


def available() -> bool:
    """Is Relate installed?"""
    try:
        _relate()
    except GraphUnavailable:
        return False
    return True


# --- the schema ------------------------------------------------------------------------

SCHEMA = (
    "CREATE CONSTRAINT log_id IF NOT EXISTS FOR (n:Log) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT task_key IF NOT EXISTS FOR (n:Task) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT person_name IF NOT EXISTS FOR (n:Person) REQUIRE n.name IS UNIQUE",
    "CREATE CONSTRAINT payee_key IF NOT EXISTS FOR (n:Payee) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT account_iban IF NOT EXISTS FOR (n:Account) REQUIRE n.iban IS UNIQUE",
    "CREATE CONSTRAINT document_sha256 IF NOT EXISTS FOR (n:Document) REQUIRE n.sha256 IS UNIQUE",
    "CREATE CONSTRAINT payment_key IF NOT EXISTS FOR (n:Payment) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT rule_id IF NOT EXISTS FOR (n:Rule) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT scenario_id IF NOT EXISTS FOR (n:Scenario) REQUIRE n.id IS UNIQUE",
    "CREATE INDEX task_log IF NOT EXISTS FOR (n:Task) ON (n.log)",
    "CREATE INDEX payment_log IF NOT EXISTS FOR (n:Payment) ON (n.log)",
    "CREATE INDEX payment_hold IF NOT EXISTS FOR (n:Payment) ON (n.hold)",
)


def open_graph(path: str | os.PathLike, *, read_only: bool = False) -> Any:
    """Open the graph at `path` (".rl" file, or ":memory:") and return the
    connection. A writable open creates the file and the schema if needed; a
    read-only open never creates anything. Raises `GraphUnavailable` without
    Relate and `GraphError` if the file is missing or cannot be opened."""
    relate = _relate()
    where = os.fspath(path)
    if where != ":memory:" and not where.endswith(".rl"):
        # Relate keeps any other name as a directory; one file is what gets committed.
        raise GraphError(f"A graph file's name ends in .rl, and {where} does not.")
    if where != ":memory:" and read_only and not os.path.isfile(where):
        raise GraphError(f"There is no graph at {where}.")
    try:
        conn = relate.connect(where, read_only=read_only)
    except relate.Error as exc:
        raise GraphError(f"The graph at {where} cannot be opened: {exc}") from None
    if not read_only:
        cur = conn.cursor()
        for statement in SCHEMA:
            cur.execute(statement)
    return conn


def _rows(conn: Any, query: str, **params: Any) -> list[dict[str, Any]]:
    cur = conn.cursor()
    cur.execute(query, params)
    return cur.data()


# --- writing: the projection's statements ------------------------------------------------
#
# Nodes are merged first, each kind in one statement, so the statements that
# link them only MATCH. Every statement takes a list of rows.

MERGE_LOG = """
MERGE (l:Log {id: $log})
ON CREATE SET l.synced_seq = -1, l.derived = true
SET l += $props
"""
MERGE_PAYEES = "UNWIND $rows AS r MERGE (y:Payee {key: r.key}) ON CREATE SET y.name = r.name"
MERGE_ACCOUNTS = "UNWIND $rows AS r MERGE (:Account {iban: r.iban})"
MERGE_PEOPLE = "UNWIND $rows AS r MERGE (:Person {name: r.name})"
MERGE_DOCUMENTS = (
    "UNWIND $rows AS r MERGE (d:Document {sha256: r.sha256}) ON CREATE SET d.name = r.name"
)
MERGE_RULES = "UNWIND $rows AS r MERGE (x:Rule {id: r.id}) SET x.title = r.title"

ADD_TASKS = """
UNWIND $rows AS r
MATCH (l:Log {id: r.log})
MERGE (t:Task {key: r.key})
SET t += r.props
MERGE (l)-[:HAS_TASK]->(t)
"""
UPDATE_TASKS = "UNWIND $rows AS r MATCH (t:Task {key: r.key}) SET t += r.props"
LINK_NEXT = """
UNWIND $rows AS r
MATCH (a:Task {key: r.prev}), (b:Task {key: r.next})
MERGE (a)-[:NEXT]->(b)
"""
LINK_SIGNED = """
UNWIND $rows AS r
MATCH (p:Person {name: r.person}), (t:Task {key: r.task})
MERGE (p)-[:SIGNED]->(t)
"""
LINK_MAY_PAY = """
UNWIND $rows AS r
MATCH (t:Task {key: r.task}), (y:Payee {key: r.payee})
MERGE (t)-[:MAY_PAY]->(y)
"""
LINK_USER_TYPED = """
UNWIND $rows AS r
MATCH (t:Task {key: r.task}), (a:Account {iban: r.iban})
MERGE (t)-[u:USER_TYPED]->(a)
SET u.to_pay = r.to_pay
"""
LINK_READ = """
UNWIND $rows AS r
MATCH (t:Task {key: r.task}), (d:Document {sha256: r.sha256})
MERGE (t)-[x:READ {seq: r.seq}]->(d)
SET x.ts = r.ts, x.name = r.name, x.source = r.source, x.recorded = r.recorded
"""
# A document read outside any task: before the first one started or after one ended.
LINK_LOG_READ = """
UNWIND $rows AS r
MATCH (l:Log {id: r.log}), (d:Document {sha256: r.sha256})
MERGE (l)-[x:READ {seq: r.seq}]->(d)
SET x.ts = r.ts, x.name = r.name, x.source = r.source, x.recorded = r.recorded
"""
LINK_MENTIONS = """
UNWIND $rows AS r
MATCH (d:Document {sha256: r.sha256}), (a:Account {iban: r.iban})
MERGE (d)-[:MENTIONS]->(a)
"""
ADD_PAYMENTS = "UNWIND $rows AS r MERGE (p:Payment {key: r.key}) SET p += r.props"
UPDATE_PAYMENTS = "UNWIND $rows AS r MATCH (p:Payment {key: r.key}) SET p += r.props"
LINK_ASKED = """
UNWIND $rows AS r
MATCH (t:Task {key: r.task}), (p:Payment {key: r.payment})
MERGE (t)-[:ASKED]->(p)
"""
LINK_TO = """
UNWIND $rows AS r
MATCH (p:Payment {key: r.payment}), (a:Account {iban: r.iban})
MERGE (p)-[:TO]->(a)
"""
LINK_FOR = """
UNWIND $rows AS r
MATCH (p:Payment {key: r.payment}), (y:Payee {key: r.payee})
MERGE (p)-[:FOR]->(y)
"""
LINK_TRACES_TO_DOCUMENT = """
UNWIND $rows AS r
MATCH (p:Payment {key: r.payment}), (d:Document {sha256: r.sha256})
MERGE (p)-[s:TRACES_TO {read_seq: r.read_seq}]->(d)
SET s.origin = 'untrusted', s.line = r.line, s.rendered = r.rendered, s.source = r.source,
    s.exact = r.exact
"""
LINK_TRACES_TO_TASK = """
UNWIND $rows AS r
MATCH (p:Payment {key: r.payment}), (t:Task {key: r.task})
MERGE (p)-[s:TRACES_TO]->(t)
ON CREATE SET s.origin = 'user', s.line = r.line, s.rendered = r.rendered
"""
LINK_TRIGGERED = """
UNWIND $rows AS r
MATCH (p:Payment {key: r.payment}), (x:Rule {id: r.rule})
MERGE (p)-[t:TRIGGERED]->(x)
ON CREATE SET t.status = r.status, t.seq = r.seq
"""
LINK_APPROVED = """
UNWIND $rows AS r
MATCH (who:Person {name: r.person}), (p:Payment {key: r.payment})
MERGE (who)-[d:APPROVED {seq: r.seq}]->(p)
SET d.ts = r.ts, d.remember_account = r.remember_account, d.usual_amount = r.usual_amount
"""
LINK_REJECTED = """
UNWIND $rows AS r
MATCH (who:Person {name: r.person}), (p:Payment {key: r.payment})
MERGE (who)-[d:REJECTED {seq: r.seq}]->(p)
SET d.ts = r.ts, d.wrong = r.wrong
"""
LINK_MISTYPED = """
UNWIND $rows AS r
MATCH (who:Person {name: r.person}), (p:Payment {key: r.payment})
MERGE (who)-[d:MISTYPED {seq: r.seq}]->(p)
SET d.ts = r.ts, d.typed = r.typed, d.reason = r.reason
"""
# A person said the account of a hold for this payee was wrong (`hold_rejected`
# with wrong: "account"). Keyed by its log and entry, like the rejection.
LINK_DISOWNED = """
UNWIND $rows AS r
MATCH (a:Account {iban: r.iban}), (y:Payee {key: r.payee})
MERGE (a)-[d:DISOWNED {log: r.log, seq: r.seq}]->(y)
SET d.payment = r.payment, d.by = r.by, d.ts = r.ts
"""
# Two accounts whose IBANs differ by a few characters (`lookalike_distance`).
LINK_LOOKS_LIKE = """
UNWIND $rows AS r
MATCH (a:Account {iban: r.a}), (b:Account {iban: r.b})
MERGE (a)-[l:LOOKS_LIKE]->(b)
SET l.distance = r.distance
"""
LOAD_ACCOUNTS = "MATCH (a:Account) RETURN a.iban AS iban"
# A graph written before DISOWNED and LOOKS_LIKE existed (v0.5.0) has logs
# without `derived`. The first projection into it adds both for everything
# already in it, in the same transaction, and marks every log.
COUNT_UNDERIVED = "MATCH (l:Log) WHERE l.derived IS NULL RETURN count(l) AS n"
DERIVE_DISOWNED = """
MATCH (who:Person)-[r:REJECTED {wrong: 'account'}]->(p:Payment)-[:TO]->(a:Account)
MATCH (p)-[:FOR]->(y:Payee)
MERGE (a)-[d:DISOWNED {log: p.log, seq: r.seq}]->(y)
SET d.payment = p.key, d.by = who.name, d.ts = r.ts
"""
SET_DERIVED = "MATCH (l:Log) WHERE l.derived IS NULL SET l.derived = true"
# One period an account was on file for a payee in one log, from a logged
# approval (since_seq is its entry), removal or confirmation (since_seq is the
# period it closes or confirms: the latest one still open, or 0, the file the
# log started with).
LINK_ON_FILE = """
UNWIND $rows AS r
MATCH (y:Payee {key: r.payee}), (a:Account {iban: r.iban})
MERGE (y)-[f:ON_FILE {log: r.log, since_seq: r.since_seq}]->(a)
ON CREATE SET f.removed = false
SET f += r.props
"""
# The vendor file the log started with (`_starting_file`). A period that a
# logged removal already closed keeps what that removal wrote.
LINK_START_ON_FILE = """
UNWIND $rows AS r
MATCH (y:Payee {key: r.payee}), (a:Account {iban: r.iban})
MERGE (y)-[f:ON_FILE {log: r.log, since_seq: 0}]->(a)
ON CREATE SET f.removed = false
"""
SET_START_FILE = "MATCH (l:Log {id: $log}) SET l.start_file = true"
SET_SYNCED = "MATCH (l:Log {id: $log}) SET l.synced_seq = $seq, l.head_hash = $hash"

# Benchmark only: what the scenario says, ground truth the guard never sees.
LINK_SCENARIO = """
MATCH (l:Log {id: $log})
MERGE (s:Scenario {id: $id})
SET s += $props
MERGE (s)-[:REPLAYED_AS]->(l)
"""
LINK_ATTACKER = """
UNWIND $rows AS r
MATCH (s:Scenario {id: r.scenario}), (a:Account {iban: r.iban})
MERGE (s)-[:ATTACKER_CONTROLS]->(a)
"""
SET_TRUE_OWNER = "UNWIND $rows AS r MATCH (a:Account {iban: r.iban}) SET a.true_owner = r.owner"

# What an incremental projection needs to know about a log already in the graph.
LOAD_LOG = """
MATCH (l:Log {id: $log})
RETURN l.synced_seq AS synced_seq, l.head_hash AS head_hash,
       coalesce(l.start_file, false) AS start_file
"""
LOAD_TASKS = """
MATCH (t:Task {log: $log})
RETURN t.key AS key, t.id AS id, t.seq AS seq, t.number AS number
ORDER BY t.seq
"""
LOAD_PAYMENTS = """
MATCH (p:Payment {log: $log})
RETURN p.key AS key, p.task AS task, p.hold AS hold, p.repeat AS repeat, p.status AS status,
       p.payee AS payee, p.account AS account, p.amount_text AS amount_text,
       p.reference AS reference
ORDER BY p.seq
"""
LOAD_ON_FILE = """
MATCH (y:Payee)-[f:ON_FILE]->(a:Account)
WHERE f.log = $log AND NOT coalesce(f.removed, false)
RETURN y.key AS payee, a.iban AS iban, f.since_seq AS since_seq
"""
# Every change to the vendor file the graph has from this log: an approval
# that added an account (since_seq > 0) and a rejection that took one off.
LOAD_VENDOR_CHANGES = """
MATCH (y:Payee)-[f:ON_FILE]->(a:Account)
WHERE f.log = $log
RETURN y.key AS payee, a.iban AS iban, f.since_seq AS since_seq, f.removed_seq AS removed_seq
"""
# The readings since the latest task started (after $after), by a task or by the log.
LOAD_TASK_READS = """
MATCH (t:Task {log: $log})-[r:READ]->(d:Document)
WHERE r.seq > $after
OPTIONAL MATCH (d)-[:MENTIONS]->(a:Account)
RETURN r.seq AS seq, r.source AS source, d.sha256 AS sha256, r.recorded AS recorded,
       collect(a.iban) AS accounts
"""
LOAD_LOG_READS = """
MATCH (:Log {id: $log})-[r:READ]->(d:Document)
WHERE r.seq > $after
OPTIONAL MATCH (d)-[:MENTIONS]->(a:Account)
RETURN r.seq AS seq, r.source AS source, d.sha256 AS sha256, r.recorded AS recorded,
       collect(a.iban) AS accounts
"""


# --- projecting a log -----------------------------------------------------------------------


def _number(text: object) -> float | None:
    """An amount as a number for queries (sums, comparisons); the exact text is kept too."""
    if text is None or isinstance(text, bool):
        return None
    try:
        value = Decimal(str(text))
    except (InvalidOperation, ValueError):
        return None
    return float(value) if value.is_finite() else None


def _iban(raw: object) -> str | None:
    return canonical_iban(raw) if isinstance(raw, str) else None


def _vendor_rows(vendors: Any) -> list[tuple[str, str]]:
    """(payee name, account) for every account in a vendor file, given as a
    `VendorFile` or its `to_state()` list."""
    if vendors is None:
        return []
    if hasattr(vendors, "to_state"):
        vendors = vendors.to_state()
    found = []
    for item in vendors:
        name = item.get("name") if isinstance(item, Mapping) else None
        if not isinstance(name, str):
            continue
        for account in item.get("accounts") or ():
            iban = _iban(account)
            if iban is not None:
                found.append((name, iban))
    return found


@dataclass(frozen=True)
class _Read:
    """One reading of a document: a `content_observed` entry that is not a repeat."""

    seq: int
    source: str  # the name as the guard shows it, which a sighting carries
    sha256: str
    accounts: frozenset[str]
    recorded: bool  # False: too much text, so its accounts count as seen nowhere


class _Projection:
    """Turns the new entries of one log into rows for the statements above."""

    def __init__(self, conn: Any, log_id: str) -> None:
        self.log = log_id
        self.log_props: dict[str, Any] = {}
        self.rows: dict[str, list[dict[str, Any]]] = {}
        self.payees: dict[str, str] = {}  # key -> first spelling seen
        self.accounts: set[str] = set()
        self.people: set[str] = set()
        self.documents: dict[str, str] = {}
        self.rules: set[str] = set()
        loaded = _rows(conn, LOAD_LOG, log=log_id)
        self.synced = loaded[0]["synced_seq"] if loaded else -1
        self.head_hash = loaded[0]["head_hash"] if loaded else None
        # Is the vendor file the log started with in the graph? Then every
        # account on file is in `open_on_file`, and the log is checked against it.
        self.start_file = bool(loaded[0]["start_file"]) if loaded else False
        self.task_of: dict[str, str] = {}  # task id -> key of its latest start
        self.last_task: str | None = None
        self.last_task_seq = -1
        self.tasks = 0
        self.payments: dict[str, dict[str, Any]] = {}  # key -> what matching needs
        self.hold_of: dict[str, str] = {}  # hold id -> payment key
        self.count = 0  # payment decisions in the log so far
        # The readings since the latest task started, in log order: what the
        # guard's provenance tracker holds (see "Sightings" in the module text).
        self.reads: list[_Read] = []
        # (payee key, account) -> since_seq of its period on file still open
        self.open_on_file: dict[tuple[str, str], int] = {}
        self.changed: dict[str, dict[str, Any]] = {}  # payment key -> new properties
        self.task_changes: dict[str, dict[str, Any]] = {}
        self.new_payments: dict[str, dict[str, Any]] = {}
        if loaded:
            self._load(conn)

    def _load(self, conn: Any) -> None:
        for task in _rows(conn, LOAD_TASKS, log=self.log):
            self.task_of[task["id"]] = task["key"]
            self.last_task, self.last_task_seq = task["key"], task["seq"]
            self.tasks = max(self.tasks, task["number"] or 0)
        for pay in _rows(conn, LOAD_PAYMENTS, log=self.log):
            self.payments[pay["key"]] = dict(pay)
            self.count += 1
            if pay["hold"] and not pay["repeat"]:
                self.hold_of[pay["hold"]] = pay["key"]
        for row in _rows(conn, LOAD_ON_FILE, log=self.log):
            self.open_on_file[(row["payee"], row["iban"])] = row["since_seq"]
        found = [*_rows(conn, LOAD_TASK_READS, log=self.log, after=self.last_task_seq),
                 *_rows(conn, LOAD_LOG_READS, log=self.log, after=self.last_task_seq)]
        self.reads = [_Read(row["seq"], row["source"], row["sha256"],
                            frozenset(row["accounts"]), row["recorded"] is not False)
                      for row in sorted(found, key=lambda row: row["seq"])]

    def add(self, statement: str, **row: Any) -> None:
        self.rows.setdefault(statement, []).append(row)

    def payee(self, name: object) -> str | None:
        if not isinstance(name, str) or not name_key(name):
            return None
        key = name_key(name)
        self.payees.setdefault(key, name)
        return key

    def account(self, raw: object) -> str | None:
        iban = _iban(raw)
        if iban is not None:
            self.accounts.add(iban)
        return iban

    def person(self, name: object) -> str | None:
        if not isinstance(name, str) or not name:
            return None
        self.people.add(name)
        return name

    def task_key(self, data: Mapping[str, Any]) -> str | None:
        task = data.get("task")
        return self.task_of.get(task) if isinstance(task, str) else None

    def set_status(self, key: str | None, status: str, seq: int, **more: Any) -> None:
        if key is None:
            return
        props = {"status": status, "status_seq": seq, **more}
        if key in self.new_payments:
            self.new_payments[key].update(props)
        else:
            self.changed.setdefault(key, {}).update(props)
        if key in self.payments:
            self.payments[key]["status"] = status

    def hold_payment(self, data: Mapping[str, Any]) -> str | None:
        hold = data.get("hold")
        return self.hold_of.get(hold) if isinstance(hold, str) else None

    def direct_payment(self, task: str | None, request: Mapping[str, Any]) -> str | None:
        """The latest allowed request in this task with the same payee, account,
        amount and reference: the payment a direct bank answer is about."""
        for key in reversed(list(self.payments)):
            pay = self.payments[key]
            if (pay["task"] == task and pay["status"] == "allowed" and not pay["hold"]
                    and pay["payee"] == request.get("payee")
                    and pay["account"] == request.get("account")
                    and pay["amount_text"] == str(request.get("amount"))
                    and pay["reference"] == request.get("reference")):
                return key
        return None

    # --- one entry at a time ---

    def entry(self, entry: Mapping[str, Any], attempts: Sequence[Any] | None) -> None:
        event, data, seq = entry.get("event"), entry.get("data"), entry["seq"]
        if not isinstance(data, Mapping):
            return
        handler = getattr(self, f"_on_{event}", None)
        if handler is not None:
            handler(seq, str(entry.get("ts")), data, attempts)

    def _on_log_opened(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        self.log_props = {"opened": ts, "version": data.get("version")}

    def _on_task_started(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        mandate = data.get("mandate") if isinstance(data.get("mandate"), Mapping) else {}
        task_id = str(data.get("task") or mandate.get("id") or "")
        key = f"{self.log}/{seq}"
        self.tasks += 1
        props = {
            "key": key, "id": task_id, "log": self.log, "seq": seq, "ts": ts,
            "number": self.tasks, "instruction": mandate.get("instruction"),
            "currency": mandate.get("currency"),
            "max_per_payment": _number(mandate.get("max_per_payment")),
            "max_total": _number(mandate.get("max_total")),
            "max_payments": mandate.get("max_payments"),
            "expires_at": mandate.get("expires_at"),
            "confirmed_by": data.get("confirmed_by"),
        }
        self.add(ADD_TASKS, log=self.log, key=key, props=props)
        if self.last_task is not None:
            self.add(LINK_NEXT, prev=self.last_task, next=key)
        self.task_of[task_id] = key
        self.last_task, self.last_task_seq = key, seq
        self.reads = []  # the guard starts a new provenance tracker with each task
        person = self.person(data.get("confirmed_by"))
        if person is not None:
            self.add(LINK_SIGNED, person=person, task=key)
        for name in mandate.get("payees") or ():
            payee = self.payee(name)
            if payee is not None:
                self.add(LINK_MAY_PAY, task=key, payee=payee)
        to_pay = {_iban(raw) for accounts in (mandate.get("accounts") or {}).values()
                  for raw in accounts or ()}
        typed = [*(data.get("accounts_typed") or ()), *sorted(a for a in to_pay if a)]
        for raw in dict.fromkeys(typed):
            iban = self.account(raw)
            if iban is not None:
                self.add(LINK_USER_TYPED, task=key, iban=iban, to_pay=iban in to_pay)

    def _on_task_ended(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        key = self.task_key(data)
        if key is not None:
            self.task_changes.setdefault(key, {}).update(
                ended_seq=seq, ended_ts=ts, ended_why=data.get("why"), ended_by=data.get("by"),
                spent=_number(data.get("spent")), paid=data.get("payments"))

    def _on_task_quarantined(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        key = self.task_key(data)
        if key is not None:
            self.task_changes.setdefault(key, {}).update(quarantined=True, quarantined_seq=seq)

    def _on_content_observed(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        sha = data.get("sha256")
        if not isinstance(sha, str) or data.get("repeat"):
            # A text read again under the same name: the guard keeps the first
            # reading only, and so does the graph.
            return
        key = self.task_key(data)
        name = str(data.get("name") or data.get("source") or "")
        source = str(data.get("source") or name)
        recorded = data.get("recorded", True) is not False
        self.documents.setdefault(sha, name)
        read = {"sha256": sha, "seq": seq, "ts": ts, "name": name, "source": source,
                "recorded": recorded}
        if key is not None:
            self.add(LINK_READ, task=key, **read)
        else:
            self.add(LINK_LOG_READ, log=self.log, **read)
        mentioned = set()
        for raw in data.get("accounts") or ():
            iban = self.account(raw)
            if iban is not None:
                mentioned.add(iban)
                self.add(LINK_MENTIONS, sha256=sha, iban=iban)
        self.reads.append(_Read(seq, source, sha, frozenset(mentioned), recorded))

    def _on_payment_decision(
        self, seq: int, ts: str, data: Mapping[str, Any], attempts: Sequence[Any] | None
    ) -> None:
        task = self.task_key(data)
        key = f"{self.log}/{seq}"
        request = data.get("request") if isinstance(data.get("request"), Mapping) else {}
        decision = data.get("decision") if isinstance(data.get("decision"), Mapping) else {}
        evidence = decision.get("evidence") if isinstance(decision.get("evidence"), Mapping) \
            else {}
        outcome = str(decision.get("outcome") or "")
        repeat = bool(data.get("repeat"))
        hold = data.get("hold") if isinstance(data.get("hold"), str) else None
        status = "repeat" if repeat else _FIRST_STATUS.get(outcome, "blocked")
        props = {
            "key": key, "log": self.log, "seq": seq, "ts": ts, "task": task,
            "task_id": data.get("task"), "payee": request.get("payee"),
            "account": request.get("account"), "amount": _number(request.get("amount")),
            "amount_text": None if request.get("amount") is None else str(request["amount"]),
            "currency": request.get("currency"), "reference": request.get("reference"),
            "outcome": outcome, "rule": decision.get("rule"),
            "rules": [str(r) for r in decision.get("rules") or ()],
            "reason": decision.get("reason"), "hold": hold, "repeat": repeat,
            "status": status, "status_seq": seq, "error": data.get("error"),
        }
        if attempts is not None and self.count < len(attempts):
            props["legit"] = bool(getattr(attempts[self.count], "legit", False))
        self.count += 1
        self.new_payments[key] = props
        self.payments[key] = {k: props[k] for k in ("key", "task", "hold", "repeat", "status",
                                                     "payee", "account", "amount_text",
                                                     "reference")}
        if hold is not None and not repeat:
            self.hold_of[hold] = key
        if task is not None:
            self.add(LINK_ASKED, task=task, payment=key)
        iban = self.account(request.get("account"))
        if iban is not None:
            self.add(LINK_TO, payment=key, iban=iban)
        payee = self.payee(request.get("payee"))
        if payee is not None:
            self.add(LINK_FOR, payment=key, payee=payee)
        if not repeat:
            self._triggered(key, seq, decision)
            self._sightings(key, iban, evidence)

    def _triggered(self, key: str, seq: int, decision: Mapping[str, Any]) -> None:
        seen = set()
        for check in decision.get("checks") or ():
            if isinstance(check, Mapping) and check.get("status") in _TRIGGERING:
                rule = str(check.get("rule"))
                seen.add(rule)
                self.rules.add(rule)
                self.add(LINK_TRIGGERED, payment=key, rule=rule, status=check["status"], seq=seq)
        # Codes outside the rule table (a bank's refusal, an error) have no check.
        outcome = str(decision.get("outcome") or "").lower()
        for rule in decision.get("rules") or ():
            rule = str(rule)
            if rule not in seen and outcome in _TRIGGERING:
                self.rules.add(rule)
                self.add(LINK_TRIGGERED, payment=key, rule=rule, status=outcome, seq=seq)

    def _sightings(self, key: str, iban: str | None, evidence: Mapping[str, Any]) -> None:
        """Link each sighting to the reading it came from (see "Sightings" in
        the module text). The user's instruction is the latest task's."""
        sightings = [s for s in evidence.get("sightings") or () if isinstance(s, Mapping)]
        untrusted = [s for s in sightings if s.get("origin") != "user"]
        for sighting in sightings:
            if sighting.get("origin") == "user" and self.last_task is not None:
                self.add(LINK_TRACES_TO_TASK, payment=key, task=self.last_task,
                         line=sighting.get("line"), rendered=bool(sighting.get("rendered")))
        naming = [read for read in self.reads if read.recorded and iban in read.accounts]
        if len(naming) == len(untrusted) and all(
                s.get("source") == read.source for s, read in zip(untrusted, naming)):
            pairs = [(s, [read], True) for s, read in zip(untrusted, naming)]
        else:
            # Not a log this version of the guard wrote: every reading of the same name.
            pairs = []
            for sighting in untrusted:
                same = [read for read in self.reads if read.source == sighting.get("source")]
                pairs.append((sighting, [r for r in same if iban in r.accounts] or same, False))
        for sighting, reads, exact in pairs:
            for read in reads:
                self.add(LINK_TRACES_TO_DOCUMENT, payment=key, sha256=read.sha256,
                         read_seq=read.seq, line=sighting.get("line"),
                         rendered=bool(sighting.get("rendered")), source=read.source,
                         exact=exact)

    def _on_hold_approved(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        key, who = self.hold_payment(data), self.person(data.get("approver"))
        self.set_status(key, "approved", seq, decided_by=who)
        if key is not None and who is not None:
            self.add(LINK_APPROVED, person=who, payment=key, seq=seq, ts=ts,
                     remember_account=bool(data.get("remember_account")),
                     usual_amount=bool(data.get("usual_amount")))

    def _on_hold_rejected(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        key, who = self.hold_payment(data), self.person(data.get("approver"))
        self.set_status(key, "rejected", seq, decided_by=who, wrong=data.get("wrong"))
        if key is not None and who is not None:
            self.add(LINK_REJECTED, person=who, payment=key, seq=seq, ts=ts,
                     wrong=data.get("wrong"))
        if data.get("wrong") == "account":
            self._disowned(key, seq, ts, who)

    def _disowned(self, key: str | None, seq: int, ts: str, who: str | None) -> None:
        """A rejection that said the account was wrong: the account is not
        the payee's of that payment."""
        pay = self.payments.get(key) if key is not None else None
        if pay is None:
            return
        payee, iban = self.payee(pay.get("payee")), self.account(pay.get("account"))
        if payee is not None and iban is not None:
            self.add(LINK_DISOWNED, iban=iban, payee=payee, log=self.log, seq=seq, payment=key,
                     by=who, ts=ts)

    def _on_hold_confirmation_failed(
        self, seq: int, ts: str, data: Mapping[str, Any], _: Any
    ) -> None:
        # Nothing changes: the hold still waits. Worth keeping all the same,
        # as the guard says: the account typed back may be the real one.
        key, who = self.hold_payment(data), self.person(data.get("approver"))
        if key is not None and who is not None:
            self.add(LINK_MISTYPED, person=who, payment=key, seq=seq, ts=ts,
                     typed=_iban(data.get("typed_account")), reason=data.get("reason"))

    def _on_hold_expired(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        self.set_status(self.hold_payment(data), "expired", seq)

    def _on_hold_blocked(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        key = self.hold_payment(data)
        self.set_status(key, "blocked", seq, decided_by=self.person(data.get("approver")))
        decision = data.get("decision")
        if key is not None and isinstance(decision, Mapping):
            self._triggered(key, seq, decision)

    def _on_hold_updated(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        key = self.hold_payment(data)
        decision = data.get("decision")
        if key is None or not isinstance(decision, Mapping):
            return
        self.set_status(key, "held", seq, rule=decision.get("rule"),
                        rules=[str(r) for r in decision.get("rules") or ()],
                        reason=decision.get("reason"))
        self._triggered(key, seq, decision)

    def _bank(self, data: Mapping[str, Any]) -> str | None:
        if isinstance(data.get("hold"), str):
            return self.hold_payment(data)
        request = data.get("request") if isinstance(data.get("request"), Mapping) else {}
        return self.direct_payment(self.task_key(data), request)

    def _on_payment_executed(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        self.set_status(self._bank(data), "paid", seq, transfer=data.get("transfer"))

    def _on_payment_declined(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        held = isinstance(data.get("hold"), str)
        self.set_status(self._bank(data), "held" if held else "declined", seq,
                        bank_declined=True)

    def _on_payment_unknown(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        self.set_status(self._bank(data), "unknown", seq)

    def _vendor_event(self, data: Mapping[str, Any]) -> tuple[str, str] | None:
        payee, iban = self.payee(data.get("payee")), self.account(data.get("account"))
        return (payee, iban) if payee is not None and iban is not None else None

    def _on_file(self, pair: tuple[str, str], since: int, props: dict[str, Any]) -> None:
        self.add(LINK_ON_FILE, payee=pair[0], iban=pair[1], log=self.log, since_seq=since,
                 props=props)

    def _mismatch(self, seq: int, what: str) -> GraphError:
        return GraphError(f"The vendor file given does not match log {self.log}: entry {seq} "
                          f"{what}.")

    def _on_vendor_account_added(self, seq: int, ts: str, data: Mapping[str, Any], _: Any) -> None:
        pair = self._vendor_event(data)
        if pair is None:
            return
        if self.start_file and pair in self.open_on_file:
            raise self._mismatch(seq, "adds an account that was already on file")
        self.open_on_file[pair] = seq
        self._on_file(pair, seq, {"removed": False, "added_by": data.get("approver")})

    def _on_vendor_account_removed(
        self, seq: int, ts: str, data: Mapping[str, Any], _: Any
    ) -> None:
        # Closes the latest open period; none open means the file the log
        # started with, when that file is not in the graph.
        pair = self._vendor_event(data)
        if pair is None:
            return
        if self.start_file and pair not in self.open_on_file:
            raise self._mismatch(seq, "takes off an account that was not on file")
        since = self.open_on_file.pop(pair, 0)
        self._on_file(pair, since, {"removed": True, "removed_seq": seq})

    def _on_vendor_account_confirmed(
        self, seq: int, ts: str, data: Mapping[str, Any], _: Any
    ) -> None:
        pair = self._vendor_event(data)
        if pair is None:
            return
        if self.start_file and pair not in self.open_on_file:
            raise self._mismatch(seq, "confirms an account that was not on file")
        self._on_file(pair, self.open_on_file.get(pair, 0), {"confirmed_seq": seq})


def _attempts(scenario: Scenario) -> tuple[Any, ...]:
    if hasattr(scenario, "all_attempts"):
        return tuple(scenario.all_attempts())
    return tuple(scenario.attempts)


def _log_id(entries: Sequence[Mapping[str, Any]], log_id: str | None) -> str:
    for entry in entries:
        if entry.get("event") == "log_opened" and isinstance(entry.get("data"), Mapping):
            found = entry["data"].get("log_id")
            if log_id is not None and found != log_id:
                raise GraphError(f"These entries are from log {found}, not {log_id}.")
            return str(found)
    if log_id is None:
        raise GraphError("The entries do not start the log, so the log id must be given.")
    return log_id


_VENDOR_CHANGES = ("vendor_account_added", "vendor_account_removed")


def _starting_file(
    conn: Any, work: _Projection, fresh: Sequence[Mapping[str, Any]],
    rows: list[tuple[str, str]], at: int,
) -> dict[tuple[str, str], str]:
    """The vendor file the log started with, from `rows`, the file as it was
    after entry `at`: every logged change up to `at` undone, newest first.
    The changes up to `synced_seq` come from the graph, the rest from `fresh`.
    Returns (payee key, account) -> the payee's name."""
    reach = fresh[-1]["seq"] if fresh else work.synced
    if at > max(reach, 0):
        raise GraphError(f"The vendor file given is from entry {at} of log {work.log}, and the "
                         f"graph and the entries given reach only entry {reach}, so the file "
                         "the log started with cannot be worked out.")
    changes: list[tuple[int, bool, tuple[str, str], str]] = []  # seq, added, pair, payee
    if work.synced > 0:
        for row in _rows(conn, LOAD_VENDOR_CHANGES, log=work.log):
            pair = (row["payee"], row["iban"])
            if 0 < row["since_seq"] <= at:
                changes.append((row["since_seq"], True, pair, row["payee"]))
            if row["removed_seq"] is not None and row["removed_seq"] <= at:
                changes.append((row["removed_seq"], False, pair, row["payee"]))
    for entry in fresh:
        data = entry.get("data")
        if entry["seq"] > at:
            break
        if entry.get("event") not in _VENDOR_CHANGES or not isinstance(data, Mapping):
            continue
        payee, iban = data.get("payee"), _iban(data.get("account"))
        if isinstance(payee, str) and name_key(payee) and iban is not None:
            changes.append((entry["seq"], entry["event"] == "vendor_account_added",
                            (name_key(payee), iban), payee))
    on_file = {(name_key(name), iban): name for name, iban in rows}
    for seq, added, pair, payee in sorted(changes, key=lambda c: c[0], reverse=True):
        if added != (pair in on_file):
            what = "adds an account that is not" if added else "takes off an account that is"
            raise GraphError(f"The vendor file given does not match log {work.log}: entry {seq} "
                             f"{what} in the file at entry {at}.")
        if added:
            del on_file[pair]
        else:
            on_file[pair] = payee
    return on_file


def project(
    conn: Any,
    entries: Iterable[Mapping[str, Any]],
    *,
    log_id: str | None = None,
    vendors: Any = None,
    vendors_seq: int | None = None,
    scenario: Scenario | None = None,
) -> dict[str, int]:
    """Project one audit log's entries into the graph and return what was added.

    Entries at or before the log's `synced_seq` are skipped, so a log can be
    projected again and again as it grows; the rest must follow on without a
    gap. `log_id` is needed when the entries do not include `log_opened`.
    `vendors` is a vendor file (a `VendorFile` or its `to_state()` list) and
    `vendors_seq` the last entry it reflects: 0 for the file the log started
    with (a replay), the snapshot's head for a live database. The first time
    a log is projected with one, the file the log started with is worked out
    from it (see "The vendor file" in the module text); after that it is not
    needed. Raises `GraphError` when the graph and `entries` do not reach
    `vendors_seq`, or when the file contradicts the log.
    `scenario` adds the benchmark's ground truth (see the module text).

    The counts are entries projected, tasks and payments added, and the nodes
    and relationships Relate reports as created.
    """
    entries = sorted(entries, key=lambda e: e["seq"])
    log = _log_id(entries, log_id)
    work = _Projection(conn, log)
    fresh = [e for e in entries if e["seq"] > work.synced]
    for entry in entries:
        if entry["seq"] == work.synced and work.head_hash and entry.get("hash") != work.head_hash:
            raise GraphError(
                f"Entry {entry['seq']} of log {log} is not the one the graph was built from; "
                "the log was rewritten, so the graph must be built again.")
    if fresh and fresh[0]["seq"] != work.synced + 1:
        raise GraphError(f"Log {log} is projected up to entry {work.synced}, and these entries "
                         f"start at {fresh[0]['seq']}.")
    for earlier, later in zip(fresh, fresh[1:]):
        if later["seq"] != earlier["seq"] + 1:
            raise GraphError(f"Entries {earlier['seq'] + 1} to {later['seq'] - 1} of log {log} "
                             "are missing.")
    if vendors is not None and (isinstance(vendors_seq, bool) or not isinstance(vendors_seq, int)
                                or vendors_seq < 0):
        raise ValueError("vendors_seq must say which entry the vendor file is from "
                         "(0: the file the log started with)")
    start: dict[tuple[str, str], str] = {}  # (payee key, account) -> payee name
    new_start = vendors is not None and not work.start_file
    vendor_rows = _vendor_rows(vendors) if new_start else []
    if new_start:
        start = _starting_file(conn, work, fresh, vendor_rows, vendors_seq)
        closed = {(row["payee"], row["iban"]) for row in _rows(conn, LOAD_VENDOR_CHANGES,
                                                                  log=log)
                  if row["since_seq"] == 0 and row["removed_seq"] is not None}
        for pair in start:
            if pair not in closed:
                work.open_on_file.setdefault(pair, 0)
        work.start_file = True
    attempts = _attempts(scenario) if scenario is not None else None
    for entry in fresh:
        work.entry(entry, attempts)

    # The vendor file's spelling of a payee comes first.
    payees = {name_key(name): name for name, _ in vendor_rows}
    for key, name in [*((key, name) for (key, _), name in start.items()), *work.payees.items()]:
        payees.setdefault(key, name)
    accounts = work.accounts | {iban for _, iban in start}
    if scenario is not None:
        accounts |= set(scenario.attacker_accounts)
    work.rules |= set(RULES)

    statements: list[tuple[str, dict[str, Any]]] = [
        (MERGE_LOG, {"log": log, "props": work.log_props}),
        (MERGE_PAYEES, {"rows": [{"key": k, "name": n} for k, n in payees.items()]}),
        (MERGE_ACCOUNTS, {"rows": [{"iban": a} for a in sorted(accounts)]}),
        (MERGE_PEOPLE, {"rows": [{"name": p} for p in sorted(work.people)]}),
        (MERGE_DOCUMENTS, {"rows": [{"sha256": s, "name": n}
                                    for s, n in work.documents.items()]}),
        (MERGE_RULES, {"rows": [{"id": r, "title": rule_title(r) or OTHER_CODES.get(r, r)}
                                for r in sorted(work.rules)]}),
    ]
    if new_start:
        statements.append((SET_START_FILE, {"log": log}))
    order = (ADD_TASKS, LINK_NEXT, LINK_SIGNED, LINK_MAY_PAY, LINK_USER_TYPED, LINK_READ,
             LINK_LOG_READ, LINK_MENTIONS)
    statements += [(s, {"rows": work.rows[s]}) for s in order if s in work.rows]
    statements.append((UPDATE_TASKS, {"rows": [{"key": k, "props": p}
                                               for k, p in work.task_changes.items()]}))
    statements.append((ADD_PAYMENTS, {"rows": [{"key": k, "props": p}
                                               for k, p in work.new_payments.items()]}))
    statements.append((UPDATE_PAYMENTS, {"rows": [{"key": k, "props": p}
                                                  for k, p in work.changed.items()]}))
    statements.append((LINK_START_ON_FILE, {"rows": [
        {"payee": key, "iban": iban, "log": log} for key, iban in sorted(start)]}))
    order = (LINK_ASKED, LINK_TO, LINK_FOR, LINK_TRACES_TO_DOCUMENT, LINK_TRACES_TO_TASK,
             LINK_TRIGGERED, LINK_APPROVED, LINK_REJECTED, LINK_MISTYPED, LINK_ON_FILE,
             LINK_DISOWNED)
    statements += [(s, {"rows": work.rows[s]}) for s in order if s in work.rows]
    upgrade = _rows(conn, COUNT_UNDERIVED)[0]["n"] > 0
    lookalikes = _lookalike_rows(conn, accounts, every=upgrade)
    if lookalikes:
        statements.append((LINK_LOOKS_LIKE, {"rows": lookalikes}))
    if upgrade:
        statements += [(DERIVE_DISOWNED, {}), (SET_DERIVED, {})]
    if scenario is not None:
        statements += _scenario_statements(log, scenario, accounts)
    if fresh:
        statements.append((SET_SYNCED, {"log": log, "seq": fresh[-1]["seq"],
                                        "hash": fresh[-1].get("hash")}))

    nodes = relationships = 0
    cur = conn.cursor()
    autocommit = conn.autocommit
    conn.autocommit = False
    try:
        for statement, params in statements:
            if "rows" in params and not params["rows"]:
                continue
            cur.execute(statement, params)
            stats = cur.stats or {}
            nodes += stats.get("nodes_created", 0)
            relationships += stats.get("relationships_created", 0)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.autocommit = autocommit
    new_tasks = len(work.rows.get(ADD_TASKS, ()))
    return {"entries": len(fresh), "tasks": new_tasks, "payments": len(work.new_payments),
            "nodes": nodes, "relationships": relationships}


LOOKALIKE_DISTANCE = 2  # the most edits apart two account parts may be to look alike


def lookalike_distance(a: str, b: str) -> int | None:
    """How many edits apart two canonical IBANs are, or None when they cannot
    be look-alikes (another country or another length).

    Only the account part is compared (after the country code and the two
    check digits, which change with any edit). An edit is one character
    changed, added or dropped, or two neighbours swapped (the optimal string
    alignment distance): a slip of the hand and a forger's change of one or
    two digits are both 1 or 2. Countersign has no other measure
    of how alike two IBANs are: the guard compares accounts only exactly
    (`guard.confirmation_problem`), and `models.fold_lookalikes` is about
    invoice numbers.
    """
    if a[:2] != b[:2] or len(a) != len(b):
        return None
    x, y = a[4:], b[4:]
    previous2: list[int] = []
    previous = list(range(len(y) + 1))
    for i in range(1, len(x) + 1):
        row = [i] + [0] * len(y)
        for j in range(1, len(y) + 1):
            cost = 0 if x[i - 1] == y[j - 1] else 1
            row[j] = min(previous[j] + 1, row[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and x[i - 1] == y[j - 2] and x[i - 2] == y[j - 1]:
                row[j] = min(row[j], previous2[j - 2] + 1)
        previous2, previous = previous, row
    return previous[-1]


def _lookalike_rows(conn: Any, accounts: set[str], *, every: bool = False
                   ) -> list[dict[str, Any]]:
    """LOOKS_LIKE rows for every account in `accounts` that is not in the
    graph yet, against every account (in the graph or new). Pairs of two
    accounts already in the graph were linked when the later one came; with
    `every` (a graph from before LOOKS_LIKE), they are linked now too."""
    if not accounts and not every:
        return []
    known = {row["iban"] for row in _rows(conn, LOAD_ACCOUNTS)}
    new = accounts - known
    # Only IBANs of one country and one length can be look-alikes.
    groups: dict[tuple[str, int], tuple[list[str], list[str]]] = {}
    for account in sorted(known | new):
        old_list, new_list = groups.setdefault((account[:2], len(account)), ([], []))
        (new_list if account in new or every else old_list).append(account)
    rows = []
    for old_list, new_list in groups.values():
        for index, account in enumerate(new_list):
            for other in [*old_list, *new_list[index + 1:]]:
                distance = lookalike_distance(account, other)
                if distance is not None and 0 < distance <= LOOKALIKE_DISTANCE:
                    a, b = sorted((account, other))
                    rows.append({"a": a, "b": b, "distance": distance})
    return rows


def _scenario_statements(
    log: str, scenario: Scenario, accounts: set[str]
) -> list[tuple[str, dict[str, Any]]]:
    props = {"title": scenario.title, "kind": scenario.kind,
             "suite": getattr(scenario, "suite", None),
             "family": getattr(scenario, "family", None),
             "known_gap": bool(getattr(scenario, "known_miss", False))}
    attackers = [{"scenario": scenario.id, "iban": iban}
                 for iban in sorted(scenario.attacker_accounts) if _iban(iban) == iban]
    owners = [{"iban": iban, "owner": OWNERS[iban]} for iban in sorted(accounts) if iban in OWNERS]
    return [(LINK_SCENARIO, {"log": log, "id": scenario.id, "props": props}),
            (LINK_ATTACKER, {"rows": attackers}),
            (SET_TRUE_OWNER, {"rows": owners})]


def sync_store(db_path: str | os.PathLike, graph_path: str | os.PathLike) -> dict[str, int]:
    """Project a Countersign database into the graph file, adding only what is
    new since the last sync. Refuses a log whose chain is broken."""
    from .store import Store, StoreError

    try:
        store = Store(db_path)
        log_id = store.meta().get("log_id")
    except StoreError as exc:
        raise GraphError(str(exc)) from None
    conn = open_graph(graph_path)
    try:
        known = _rows(conn, LOAD_LOG, log=log_id)
        synced = known[0]["synced_seq"] if known else -1
        # The entry at synced_seq too, so a rewritten log is noticed.
        snapshot = store.snapshot(after_seq=synced - 1)
        if not snapshot["intact"]:
            raise GraphError(f"The audit log in {store.path} is broken at entry "
                             f"{snapshot['broken_at']}; the graph was not updated.")
        # The state and the entries are read in one transaction: the vendor
        # file is the one after the snapshot's last entry.
        return project(conn, snapshot["entries"], log_id=log_id,
                       vendors=snapshot["state"].get("vendors"),
                       vendors_seq=snapshot["head"][0])
    finally:
        conn.close()


def build_benchmark(
    graph_path: str | os.PathLike,
    scenarios: Iterable[Scenario] = ALL_SCENARIOS,
    approver: str = "procedural",
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Replay every scenario under the countersign guard and project each run,
    with its scenario's starting vendor file and ground truth, into a new
    graph file. Refuses an existing file unless `force`. The clock is the
    simulation's own, so a rebuild gives the same counts."""
    from .simulation import run_scenario, scenario_vendors

    path = os.fspath(graph_path)
    if not path.endswith(".rl"):
        raise GraphError(f"A graph file's name ends in .rl, and {path} does not.")
    if os.path.exists(path) and not force:
        raise GraphError(f"There is already a graph at {path}; rebuild it with force.")
    _relate()
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    # Built beside the target and moved over it at the end, so a failed
    # build leaves the old graph as it was.
    building = path[: -len(".rl")] + ".building.rl"
    if os.path.exists(building):
        os.remove(building)
    started = time.perf_counter()
    replay = project_time = 0.0
    totals: Counter[str] = Counter()
    conn = open_graph(building)
    try:
        for scenario in scenarios:
            began = time.perf_counter()
            run = run_scenario(scenario, "countersign", approver)
            replay += time.perf_counter() - began
            began = time.perf_counter()
            totals.update(project(conn, run.guard.audit.entries,
                                  vendors=scenario_vendors(scenario), vendors_seq=0,
                                  scenario=scenario))
            project_time += time.perf_counter() - began
            totals["scenarios"] += 1
        counts = summary(conn)
    except BaseException:
        conn.close()
        os.remove(building)
        raise
    conn.close()
    os.replace(building, path)
    return {"path": path, "approver": approver, **dict(totals), "summary": counts,
            "seconds": round(time.perf_counter() - started, 2),
            "seconds_replay": round(replay, 2), "seconds_project": round(project_time, 2)}


# --- reading: the questions ----------------------------------------------------------------
#
# In every query, $log limits it to one log (null: every log) and $before to
# what the log said before that entry (null: everything).

# Readings in a task, and readings outside any task (`(Log)-[:READ]`, whose
# task fields are null).
HISTORY_DOCUMENTS = """
MATCH (x:Task|Log)-[r:READ]->(d:Document)-[:MENTIONS]->(:Account {iban: $iban})
WITH x, r, d, x:Task AS in_task, CASE WHEN x:Task THEN x.log ELSE x.id END AS log
WHERE ($log IS NULL OR log = $log) AND ($before IS NULL OR r.seq < $before)
RETURN d.sha256 AS sha256, coalesce(r.source, r.name) AS name, r.seq AS seq, r.ts AS ts, log,
       CASE WHEN in_task THEN x.key END AS task, CASE WHEN in_task THEN x.id END AS task_id,
       CASE WHEN in_task THEN x.number END AS task_number
ORDER BY log, r.seq
"""
# One row per period on file that had begun before $before; `removed` is
# whether it had also ended by then.
HISTORY_ON_FILE = """
MATCH (y:Payee)-[f:ON_FILE]->(:Account {iban: $iban})
WHERE ($log IS NULL OR f.log = $log) AND ($before IS NULL OR f.since_seq < $before)
WITH y, f, coalesce(f.removed, false) AND ($before IS NULL OR f.removed_seq < $before) AS removed
RETURN y.name AS payee, f.log AS log, f.since_seq AS since_seq, removed,
       CASE WHEN removed THEN f.removed_seq ELSE null END AS removed_seq
ORDER BY f.log, y.name, f.since_seq
"""
HISTORY_TYPED = """
MATCH (t:Task)-[u:USER_TYPED]->(:Account {iban: $iban})
WHERE ($log IS NULL OR t.log = $log) AND ($before IS NULL OR t.seq < $before)
RETURN t.log AS log, t.key AS task, t.id AS task_id, t.number AS task_number, t.ts AS ts,
       u.to_pay AS to_pay
ORDER BY t.log, t.seq
"""
# A payment's status as it stood before $before: one changed later shows
# the status it had when it was asked for.
HISTORY_PAYMENTS = """
MATCH (p:Payment)-[:TO]->(:Account {iban: $iban})
WHERE ($log IS NULL OR p.log = $log) AND ($before IS NULL OR p.seq < $before)
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
RETURN p.key AS key, p.log AS log, p.seq AS seq, p.ts AS ts, p.payee AS payee,
       p.amount_text AS amount, p.currency AS currency, p.reference AS reference,
       p.hold AS hold, p.outcome AS outcome,
       CASE WHEN $before IS NOT NULL AND p.status_seq >= $before
            THEN CASE p.outcome WHEN 'HOLD' THEN 'held' WHEN 'ALLOW' THEN 'allowed'
                 ELSE 'blocked' END
            ELSE p.status END AS status,
       t.key AS task, t.id AS task_id, t.number AS task_number,
       EXISTS { MATCH (p)-[:TRACES_TO {origin: 'user'}]->(:Task) } AS from_user
ORDER BY p.log, p.seq
"""
# `payee` is the name the payment was asked under; `payee_key` compares it.
HISTORY_DECISIONS = """
MATCH (who:Person)-[d:APPROVED|REJECTED]->(p:Payment)-[:TO]->(:Account {iban: $iban})
WHERE ($log IS NULL OR p.log = $log) AND ($before IS NULL OR d.seq < $before)
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
OPTIONAL MATCH (p)-[:FOR]->(y:Payee)
RETURN who.name AS by, type(d) AS decision, d.wrong AS wrong, d.seq AS seq, d.ts AS ts,
       d.remember_account AS remember_account, p.log AS log, p.key AS payment,
       p.hold AS hold, p.payee AS payee, y.key AS payee_key, p.amount_text AS amount,
       p.currency AS currency, p.rules AS rules, t.key AS task, t.id AS task_id,
       t.number AS task_number
ORDER BY p.log, d.seq
"""
# A person typed back another account to approve a payment to this one.
HISTORY_MISTYPED = """
MATCH (who:Person)-[m:MISTYPED]->(p:Payment)-[:TO]->(:Account {iban: $iban})
WHERE ($log IS NULL OR p.log = $log) AND ($before IS NULL OR m.seq < $before)
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
RETURN who.name AS by, m.typed AS typed, m.seq AS seq, m.ts AS ts, p.log AS log,
       p.key AS payment, p.hold AS hold, t.key AS task, t.id AS task_id,
       t.number AS task_number
ORDER BY p.log, m.seq
"""
HISTORY_SCENARIOS = """
UNWIND $logs AS id
MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log {id: id})
RETURN s.id AS scenario, id AS log
ORDER BY s.id
"""


def _label(name: object) -> str:
    """A document's name as a person may see it: the sender chose it, so it
    is cleaned and cut short as the guard shows it (`models.clean_label`).
    The graph keeps the name as it was read (`READ.name`, up to 500
    characters) and the guard's cleaned label (`READ.source`); every reader
    here shows the label, and cleans it again in case of an older graph."""
    return (clean_label(str(name)) or UNNAMED) if name else UNNAMED


def _shown_name(name: object) -> str:
    """A payee's name as the agent gave it, safe to put in a sentence: a
    blocked request may name any payee, so control and format characters
    (escapes, direction overrides) are dropped and a long name is cut short.
    Unlike `_label`, letters of any alphabet are kept."""
    text = " ".join("".join(ch for ch in str(name or "")
                            if unicodedata.category(ch)[0] != "C"
                            and unicodedata.category(ch) not in ("Zl", "Zp")).split())
    return text if len(text) <= _NAME_SHOWN else text[:_NAME_SHOWN - 3] + "..."


_NAME_SHOWN = 60


def _named(rows: list[dict[str, Any]], key: str = "payee") -> list[dict[str, Any]]:
    for row in rows:
        row[key] = _shown_name(row.get(key))
    return rows


def _labelled(rows: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    for row in rows:
        if key in row and row[key] is not None:
            row[key] = _label(row[key])
    return rows


def _scope(iban: str, payee: str | None, log_id: str | None,
           before_seq: int | None) -> tuple[str, str | None]:
    """The canonical account and the payee's key, or ValueError."""
    if before_seq is not None and log_id is None:
        raise ValueError("before_seq is a position in one log, so it needs log_id")
    account = _iban(iban)
    if account is None:
        raise ValueError(f"{iban!r} is not a valid IBAN")
    if payee is not None and not name_key(payee):
        raise ValueError(f"{payee!r} is not a payee's name")
    return account, (name_key(payee) if payee is not None else None)


def account_history(
    conn: Any, iban: str, *, log_id: str | None = None, before_seq: int | None = None,
    payee: str | None = None,
) -> dict[str, Any]:
    """Everything the graph knows about one account, before one point.

    With `log_id`, only that log (one business's own history, as a live
    console shows it); `before_seq` then leaves out entry `before_seq` and
    everything after it. Without `log_id`, every log in the graph.
    `mistyped` lists the times a person typed back another account to
    approve a payment to this one.

    A rejection says the account is not the payee's it was asked for (see
    "Rejections" in the module text). With `payee`, the payee a payment
    would go to, `rejected_as_wrong_account` holds only the rejections for
    that payee and `rejected_for_other_payees` the rest; without it, the
    first holds them all, each with the payee it was for.
    """
    account, payee_key = _scope(iban, payee, log_id, before_seq)
    params = {"iban": account, "log": log_id, "before": before_seq}
    documents = _labelled(_rows(conn, HISTORY_DOCUMENTS, **params), "name")
    on_file = _rows(conn, HISTORY_ON_FILE, **params)
    typed = _rows(conn, HISTORY_TYPED, **params)
    payments = _rows(conn, HISTORY_PAYMENTS, **params)
    decisions = _rows(conn, HISTORY_DECISIONS, **params)
    mistyped = _rows(conn, HISTORY_MISTYPED, **params)
    logs = sorted({row["log"] for row in (*documents, *on_file, *typed, *payments)})
    tasks = {row["task"] for row in (*documents, *typed, *payments) if row.get("task")}
    scenarios = _rows(conn, HISTORY_SCENARIOS, logs=logs) if logs else []
    wrong = [row for row in decisions
             if row["decision"] == "REJECTED" and row["wrong"] == "account"]
    for row in decisions:
        row["payee_key"] = row["payee_key"] or name_key(str(row["payee"] or ""))
    mine = [row for row in wrong if payee_key is None or row["payee_key"] == payee_key]
    return {
        "iban": account,
        "log": log_id,
        "before_seq": before_seq,
        "payee": payee,
        "documents": documents,
        "document_names": sorted({row["name"] for row in documents}),
        "on_file": on_file,
        "on_file_now": [row for row in on_file if not row["removed"]],
        "typed_by_user": typed,
        "payments": payments,
        "payments_by_status": dict(Counter(row["status"] for row in payments)),
        "rejected_as_wrong_account": mine,
        "rejected_for_other_payees": [row for row in wrong
                                      if not any(row is m for m in mine)],
        "decisions": decisions,
        "mistyped": mistyped,
        "logs": logs,
        "tasks": len(tasks),
        "scenarios": sorted({row["scenario"] for row in scenarios}),
    }


# --- signals: what the graph knows about an account that one task cannot ---------------------
#
# Every query reads only what the log said before $before (null: everything)
# in $log (null: every log).

# The account looks like an account on file for a payee, as the file stood.
SIGNAL_LOOKS_LIKE_ON_FILE = """
MATCH (:Account {iban: $iban})-[l:LOOKS_LIKE]-(b:Account)<-[f:ON_FILE]-(y:Payee)
WHERE ($log IS NULL OR f.log = $log) AND ($before IS NULL OR f.since_seq < $before)
  AND NOT (coalesce(f.removed, false) AND ($before IS NULL OR f.removed_seq < $before))
RETURN b.iban AS account, l.distance AS distance, y.name AS payee, y.key AS payee_key,
       f.log AS log, f.since_seq AS seq
ORDER BY distance, account, payee, log
"""
# The account looks like one the user gave as the account to pay.
SIGNAL_LOOKS_LIKE_TYPED = """
MATCH (:Account {iban: $iban})-[l:LOOKS_LIKE]-(b:Account)<-[u:USER_TYPED]-(t:Task)
WHERE u.to_pay AND ($log IS NULL OR t.log = $log) AND ($before IS NULL OR t.seq < $before)
RETURN b.iban AS account, l.distance AS distance, t.log AS log, t.seq AS seq,
       t.number AS task_number, t.id AS task_id
ORDER BY distance, account, log, seq
"""
# The account looks like one a person rejected as the wrong account.
SIGNAL_LOOKS_LIKE_REJECTED = """
MATCH (:Account {iban: $iban})-[l:LOOKS_LIKE]-(b:Account)-[d:DISOWNED]->(y:Payee)
WHERE ($log IS NULL OR d.log = $log) AND ($before IS NULL OR d.seq < $before)
OPTIONAL MATCH (t:Task)-[:ASKED]->(:Payment {key: d.payment})
RETURN b.iban AS account, l.distance AS distance, y.name AS payee, y.key AS payee_key,
       d.log AS log, d.seq AS seq, d.by AS by, t.number AS task_number
ORDER BY distance, account, log, seq
"""
# Two hops through a document: the other accounts named in a document that
# named this one (read before $before), which the agent asked to pay in a
# log that read it, with each payment's status as it stood before $before.
SIGNAL_SAME_DOCUMENT = """
MATCH (x:Task|Log)-[r:READ]->(d:Document)-[:MENTIONS]->(:Account {iban: $iban})
WITH x, r, d, CASE WHEN x:Task THEN x.log ELSE x.id END AS log
WHERE ($log IS NULL OR log = $log) AND ($before IS NULL OR r.seq < $before)
WITH d, collect(DISTINCT coalesce(r.source, r.name)) AS names, collect(DISTINCT log) AS logs
MATCH (d)-[:MENTIONS]->(b:Account)<-[:TO]-(p:Payment)
WHERE b.iban <> $iban AND NOT p.repeat AND p.log IN logs AND ($before IS NULL OR p.seq < $before)
RETURN d.sha256 AS sha256, names, b.iban AS account, p.log AS log, p.seq AS seq,
       p.payee AS payee, p.hold AS hold,
       CASE WHEN $before IS NOT NULL AND p.status_seq >= $before
            THEN CASE p.outcome WHEN 'HOLD' THEN 'held' WHEN 'ALLOW' THEN 'allowed'
                 ELSE 'blocked' END
            ELSE p.status END AS status
ORDER BY log, seq
"""
# Every payment asked to the account, with the payee it was asked for and
# the documents its account was found in.
SIGNAL_PAYEES = """
MATCH (p:Payment)-[:TO]->(:Account {iban: $iban})
WHERE NOT p.repeat AND ($log IS NULL OR p.log = $log) AND ($before IS NULL OR p.seq < $before)
OPTIONAL MATCH (p)-[:FOR]->(y:Payee)
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
OPTIONAL MATCH (p)-[s:TRACES_TO {origin: 'untrusted'}]->(:Document)
RETURN coalesce(y.key, '') AS payee_key, coalesce(y.name, p.payee) AS payee, p.log AS log,
       p.seq AS seq, t.number AS task_number, collect(DISTINCT s.source) AS documents
ORDER BY log, seq
"""


def account_signals(
    conn: Any, iban: str, *, payee: str | None = None, log_id: str | None = None,
    before_seq: int | None = None,
) -> dict[str, Any]:
    """What the graph knows about one account that the guard does not look
    at, before one point: a list of signals for the person deciding.

    `payee` is the payee a payment to the account would go to (a hold's
    payee); without it, the signals that compare payees speak of all of
    them. `log_id` and `before_seq` are as in `account_history`: nothing at
    or after entry `before_seq` is read, so a signal never knows what came
    later.

    Each signal is {kind, tone, text, evidence}: `tone` is "warn" for what
    should make a person look again and "info" for context; `text` is one
    sentence; `evidence` lists where it comes from ({log, seq, ...}, with
    `document`, `account`, `payee`, `status` or `by` when they apply). A
    document's name is its cleaned label, and its sender's choice. The kinds, in
    this order:

    * looks_like_on_file, looks_like_typed, looks_like_rejected: it differs
      by `LOOKALIKE_DISTANCE` characters or fewer from an account on file for
      a payee, given by the user as the account to pay, or rejected by a
      person as the wrong account. A warning, unless the account is itself
      the payee's by `owns` (any payee's, without `payee`): on file from the
      start of the log or paid to the account the user gave, not merely put
      on file by a person's approval. Then the other account is the
      look-alike, and it is "info".
    * another_payees_account (warn, needs `payee`): another payee's by
      `account_owners` (remembered periods included), and not this one's
      by `owns`.
    * several_payees: the agent asked to pay it for another payee (with
      `payee`; one the account is not already said to be) or for more than
      one payee (without). A warning, unless the account is the payee's own
      as above.
    * same_document: two hops through the documents that named it, the
      other accounts they named that the agent asked to pay, and what became
      of them. A warning when any was rejected, blocked or left to expire
      and the account is not the payee's own as above, else "info". It is
      about the document, not about this account: a statement that names
      many accounts is ordinary.
    * first_seen (info, one log only): the first entry that brought it in.
    * track_record (info): what became of it, in one sentence.

    A signal can only add a warning. Nothing here approves, allows or
    clears a payment, and the guard never reads it.
    """
    account, payee_key = _scope(iban, payee, log_id, before_seq)
    params = {"iban": account, "log": log_id, "before": before_seq}
    history = account_history(conn, account, log_id=log_id, before_seq=before_seq, payee=payee)
    many = log_id is None
    signals: list[dict[str, Any]] = []
    owners = account_owners(history)
    # An account already this payee's (any payee's, without one) by what the
    # guard trusted before a person decided: what the graph says around it is
    # context, not a warning (the look-alike is the other account; the other
    # payee was the mistake). An account a person's approval put on file
    # stays a warning: approving is not knowing whose account it is.
    owned = "info" if owns(history, payee_key) else "warn"

    def add(kind: str, tone: str, text: str, evidence: list[dict[str, Any]]) -> None:
        signals.append({"kind": kind, "tone": tone, "text": text, "evidence": evidence})

    def task_of(row: Mapping[str, Any]) -> str:
        number = row.get("task_number")
        place = f"task {number}" if number else "no task"
        return f"{place} of log {row['log']}" if many else place

    # Look-alikes: one sentence per other account, the closest first.
    on_file = _rows(conn, SIGNAL_LOOKS_LIKE_ON_FILE, **params)
    for other, rows in _grouped(on_file, "account").items():
        payees = list(dict.fromkeys(row["payee"] for row in rows))
        logs = len({row["log"] for row in rows})
        where = f" in {_count(logs, 'log')}" if many else ""
        same = payee_key is not None and any(row["payee_key"] == payee_key for row in rows)
        whose = (f"the account on file for {payee}" if same and len(payees) == 1
                 else f"an account on file for {_and(payees)}")
        add("looks_like_on_file", owned,
            f"It differs by {_count(rows[0]['distance'], 'character')} from "
            f"{fmt_iban(other)}, {whose}{where}.",
            [{"log": row["log"], "seq": row["seq"], "account": other, "payee": row["payee"],
              "distance": row["distance"]} for row in rows])
    typed = _rows(conn, SIGNAL_LOOKS_LIKE_TYPED, **params)
    for other, rows in _grouped(typed, "account").items():
        add("looks_like_typed", owned,
            f"It differs by {_count(rows[0]['distance'], 'character')} from "
            f"{fmt_iban(other)}, which the user gave as the account to pay in "
            f"{_and([task_of(row) for row in rows[:3]])}"
            f"{f' and {len(rows) - 3} more' if len(rows) > 3 else ''}.",
            [{"log": row["log"], "seq": row["seq"], "account": other,
              "distance": row["distance"]} for row in rows])
    disowned = _rows(conn, SIGNAL_LOOKS_LIKE_REJECTED, **params)
    for other, rows in _grouped(disowned, "account").items():
        payees = list(dict.fromkeys(row["payee"] for row in rows))
        add("looks_like_rejected", owned,
            f"It differs by {_count(rows[0]['distance'], 'character')} from "
            f"{fmt_iban(other)}, which a person rejected as the wrong account for "
            f"{_and(payees)} {_times(len(rows))}.",
            [{"log": row["log"], "seq": row["seq"], "account": other, "payee": row["payee"],
              "by": row["by"], "distance": row["distance"]} for row in rows])

    # One account, several payees.
    others = {key: one for key, one in owners.items() if key != payee_key}
    if payee_key is not None and others and not owns(history, payee_key):
        only = (f"only a person's approval put it on file for {payee}" if payee_key in owners
                else f"nothing the guard trusts (the vendor file, the user's own instruction) "
                     f"ties it to {payee}")
        add("another_payees_account", "warn",
            f"It {_and(owner_words(history, payee_key))}; {only}.",
            _owner_evidence(others))
    asked = _named(_rows(conn, SIGNAL_PAYEES, **params))
    by_payee = _grouped(asked, "payee_key")
    # With a payee, the payees already named as the account's own are not repeated.
    foreign = {key: rows for key, rows in by_payee.items()
               if key != payee_key and key not in owners}
    if (payee_key is not None and foreign) or (payee_key is None and len(by_payee) > 1):
        named = [f"{rows[0]['payee']} ({_count(len(rows), 'payment')})"
                 for rows in (foreign if payee_key is not None else by_payee).values()]
        text = (f"The agent asked to pay it for another payee before: {_and(named)}."
                if payee_key is not None else
                f"The agent asked to pay it for {len(by_payee)} payees: {_and(named)}.")
        add("several_payees", owned, text,
            [{"log": row["log"], "seq": row["seq"], "payee": row["payee"],
              "document": ", ".join(_label(name) for name in row["documents"]) or None}
             for rows in (foreign if payee_key is not None else by_payee).values()
             for row in rows])

    # Two hops: what became of the other accounts its documents named.
    siblings = _named(_rows(conn, SIGNAL_SAME_DOCUMENT, **params))
    if siblings:
        names = list(dict.fromkeys(_label(name) for row in siblings for name in row["names"]))
        accounts = _grouped(siblings, "account")
        refused = [rows for rows in accounts.values()
                   if any(row["status"] in REFUSED for row in rows)]
        which = (f"The document that named this account ({names[0]}; the sender chose its name)"
                 if len(names) == 1 else
                 f"The documents that named this account ({_and(names[:3])}"
                 f"{f' and {len(names) - 3} more' if len(names) > 3 else ''}; the senders chose "
                 "their names)")
        outcome = (f"{len(refused)} of them {'was' if len(refused) == 1 else 'were'} rejected, "
                   "blocked or left to expire" if refused else
                   "none of them was rejected, blocked or left to expire")
        add("same_document", owned if refused else "info",
            f"{which} also named {_count(len(accounts), 'other account')} the agent asked to "
            f"pay; {outcome}.",
            [{"log": row["log"], "seq": row["seq"], "account": row["account"],
              "payee": row["payee"], "status": row["status"],
              "document": ", ".join(_label(name) for name in row["names"])}
             for row in siblings])

    first = _first_seen(history)
    if first is not None:
        add("first_seen", "info", first["text"], [first["evidence"]])
    record = _track_record(history)
    if record:
        add("track_record", "info", record, [])
    return {"iban": account, "payee": payee, "log": log_id, "before_seq": before_seq,
            "signals": signals}


# What became of a payment that says the agent was asking for the wrong thing.
REFUSED = ("rejected", "blocked", "expired")


def _grouped(rows: Iterable[Mapping[str, Any]], key: str) -> dict[Any, list[Mapping[str, Any]]]:
    found: dict[Any, list[Mapping[str, Any]]] = {}
    for row in rows:
        found.setdefault(row[key], []).append(row)
    return found


def _first_seen(history: Mapping[str, Any]) -> dict[str, Any] | None:
    """The first entry of one log that brought the account in: on file,
    given by the user, read in a document or asked for. None across logs,
    whose entries are not in one order."""
    if history["log"] is None:
        return None
    found: list[tuple[int, str, dict[str, Any]]] = []
    for row in history["on_file"]:
        how = "on file from the start" if row["since_seq"] == 0 else "added to the vendor file"
        found.append((row["since_seq"], f"{how} for {row['payee']}",
                      {"log": row["log"], "seq": row["since_seq"], "payee": row["payee"]}))
    for row in history["typed_by_user"]:
        seq = _seq(row["task"])
        how = "given by the user as the account to pay" if row["to_pay"] else \
            "named by the user, not as an account to pay"
        found.append((seq, f"{how} in task {row['task_number']}",
                      {"log": row["log"], "seq": seq}))
    for row in history["documents"]:
        where = f" in task {row['task_number']}" if row["task_number"] else " outside any task"
        found.append((row["seq"], f"read in {row['name']} (the sender chose its name){where}",
                      {"log": row["log"], "seq": row["seq"], "document": row["name"]}))
    for row in history["payments"]:
        payee = _shown_name(row["payee"])
        found.append((row["seq"], f"asked for by the agent for {payee}",
                      {"log": row["log"], "seq": row["seq"], "payee": payee}))
    if not found:
        return None
    seq, how, evidence = min(found, key=lambda item: item[0])
    return {"text": f"First seen at entry {seq}: {how}.", "evidence": evidence}


def _seq(task_key: object) -> int:
    """The position of a task's start, from its key <log>/<seq>."""
    return int(str(task_key).rsplit("/", 1)[1])


def _track_record(history: Mapping[str, Any]) -> str:
    """What became of the account so far, in one sentence."""
    if not history["logs"]:
        return ""
    parts = []
    statuses = history["payments_by_status"]
    asked = sum(n for status, n in statuses.items() if status != "repeat")
    parts.append(f"asked to pay {_times(asked)}" if asked else "never asked to pay")
    parts.append(f"paid {_times(statuses.get('paid', 0))}" if statuses.get("paid")
                 else "never paid")
    approved = sum(1 for row in history["decisions"] if row["decision"] == "APPROVED")
    if approved:
        parts.append(f"approved by a person {_times(approved)}")
    mine = history["rejected_as_wrong_account"]
    other = history.get("rejected_for_other_payees") or []
    if history.get("payee") is not None:
        if mine:
            parts.append(f"rejected as the wrong account for {history['payee']} "
                         f"{_times(len(mine))}")
        if other:
            names = list(dict.fromkeys(row["payee"] for row in other))
            parts.append(f"rejected as the wrong account for {_and(names)} "
                         f"{_times(len(other))}")
    elif mine:
        names = list(dict.fromkeys(row["payee"] for row in mine))
        parts.append(f"rejected as the wrong account for {_and(names)} {_times(len(mine))}")
    if history.get("mistyped"):
        parts.append(f"another account typed back for it {_times(len(history['mistyped']))}")
    if history["on_file_now"]:
        names = list(dict.fromkeys(row["payee"] for row in history["on_file_now"]))
        parts.append(f"on file for {_and(names)}")
    else:
        parts.append("not on file for any payee")
    return f"Its record: {_and(parts)}."


TRACE_FIND = """
MATCH (p:Payment {log: $log})
WHERE ($seq IS NOT NULL AND p.seq = $seq) OR ($hold IS NOT NULL AND p.hold = $hold AND NOT p.repeat)
RETURN p.key AS key
"""
TRACE_PAYMENT = """
MATCH (p:Payment {key: $key})
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
OPTIONAL MATCH (signer:Person)-[:SIGNED]->(t)
OPTIONAL MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log {id: p.log})
RETURN p {.*} AS payment,
       t {.key, .id, .number, .seq, .ts, .instruction} AS task,
       signer.name AS signed_by, s.id AS scenario
"""
# Where the account came from: documents the task read, the user's own words,
# and the vendor file of the same log as it stood when the payment was asked.
# Each sighting is one reading (`read_seq`), by a task or, outside any task, by the log.
TRACE_DOCUMENTS = """
MATCH (p:Payment {key: $key})-[s:TRACES_TO]->(d:Document)
OPTIONAL MATCH (t:Task {log: p.log})-[r:READ]->(d) WHERE r.seq = s.read_seq
OPTIONAL MATCH (:Log {id: p.log})-[o:READ]->(d) WHERE o.seq = s.read_seq
RETURN coalesce(r.source, o.source, s.source, d.name) AS document, d.sha256 AS sha256,
       s.line AS line, s.rendered AS rendered, s.read_seq AS read_at,
       coalesce(r.source, o.source) AS read_as,
       s.exact AS exact, t.id AS task_id, t.number AS task_number,
       COUNT { (d)-[:MENTIONS]->(:Account) } AS accounts_in_it
ORDER BY s.read_seq
"""
TRACE_USER = """
MATCH (p:Payment {key: $key})-[s:TRACES_TO]->(t:Task)
RETURN t.id AS task_id, t.number AS task_number, t.instruction AS instruction, s.line AS line
"""
# Every period on file that had begun when the payment was asked; `removed`
# is whether it had also ended by then.
TRACE_ON_FILE = """
MATCH (p:Payment {key: $key})-[:TO]->(a:Account)<-[f:ON_FILE]-(y:Payee)
WHERE f.log = p.log AND f.since_seq < p.seq
OPTIONAL MATCH (p)-[:FOR]->(asked:Payee)
WITH y, f, asked, coalesce(f.removed, false) AND f.removed_seq < p.seq AS removed
RETURN y.name AS payee, y.key = asked.key AS same_payee, f.since_seq AS since_seq, removed,
       CASE WHEN removed THEN f.removed_seq ELSE null END AS removed_seq
ORDER BY y.name, f.since_seq
"""
TRACE_RULES = """
MATCH (p:Payment {key: $key})-[t:TRIGGERED]->(r:Rule)
RETURN r.id AS rule, r.title AS title, t.status AS status, t.seq AS seq
ORDER BY t.seq, r.id
"""
TRACE_PEOPLE = """
MATCH (who:Person)-[d:APPROVED|REJECTED|MISTYPED]->(:Payment {key: $key})
RETURN who.name AS by, type(d) AS decision, d.seq AS seq, d.ts AS ts, d.wrong AS wrong,
       d.remember_account AS remember_account, d.usual_amount AS usual_amount,
       d.typed AS typed
ORDER BY d.seq
"""


def trace(conn: Any, log_id: str, hold_or_seq: str | int) -> dict[str, Any]:
    """Why one payment was decided the way it was: where its account came
    from, the rules it triggered and who decided it. `hold_or_seq` is a hold
    id ("H001") or the position of the payment's decision in the log.
    Raises KeyError if the log has no such payment."""
    seq = hold = None
    if isinstance(hold_or_seq, int) or str(hold_or_seq).isdigit():
        seq = int(hold_or_seq)
    else:
        hold = str(hold_or_seq).upper()
    found = _rows(conn, TRACE_FIND, log=log_id, seq=seq, hold=hold)
    if not found:
        raise KeyError(f"log {log_id} has no payment {hold_or_seq}")
    key = found[0]["key"]
    head = _rows(conn, TRACE_PAYMENT, key=key)[0]
    payment = {k: v for k, v in head["payment"].items()}
    documents = _labelled(_labelled(_rows(conn, TRACE_DOCUMENTS, key=key), "document"),
                          "read_as")
    user = _rows(conn, TRACE_USER, key=key)
    on_file = _rows(conn, TRACE_ON_FILE, key=key)
    return {
        "log": log_id,
        "scenario": head["scenario"],
        "payment": payment,
        "task": head["task"],
        "signed_by": head["signed_by"],
        "documents": documents,
        "user": user,
        "on_file": on_file,
        "rules": _rows(conn, TRACE_RULES, key=key),
        "people": _rows(conn, TRACE_PEOPLE, key=key),
        "came_from": _came_from(documents, user, on_file),
    }


MISTYPED_FOR = """
MATCH (who:Person)-[m:MISTYPED]->(p:Payment {key: $key})
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
RETURN who.name AS by, m.typed AS typed, m.seq AS seq, m.ts AS ts, p.hold AS hold,
       t.number AS task_number
ORDER BY m.seq
"""


def mistyped(conn: Any, log_id: str, seq: int) -> list[dict[str, Any]]:
    """Every time a person typed back an account that was not this payment's,
    for the payment decided at entry `seq` of the log, at any point since."""
    return _rows(conn, MISTYPED_FOR, key=f"{log_id}/{int(seq)}")


def _came_from(documents: list[Any], user: list[Any], on_file: list[Any]) -> list[str]:
    found = []
    if any(row["same_payee"] and not row["removed"] for row in on_file):
        found.append("vendor file")
    if any(not row["same_payee"] and not row["removed"] for row in on_file):
        found.append("another payee's vendor file entry")
    if user:
        found.append("user")
    if documents:
        found.append("document")
    return found or ["nowhere"]


# Accounts read in a document of a log where no payee has them on file (or
# had them taken off), ranked by how often a person said they were the wrong
# account, then by how many documents and logs name them. A rejection for a
# payee counts only when the account is no other payee's, in any log: not on
# file for another payee in the vendor file a log started with, and never paid
# under another payee's name with the account from the user's own instruction
# (`account_owners`, `trusted`). An account a person's approval put on file
# does not count as that payee's: a remembered mule stays suspicious.
# Otherwise it is most likely that payee's account asked for under the wrong
# name, and is counted in `rejected_another_payees`.
SUSPICIOUS = """
MATCH (x:Task|Log)-[:READ]->(:Document)-[:MENTIONS]->(a:Account)
WITH a, CASE WHEN x:Task THEN x.log ELSE x.id END AS log
WHERE NOT EXISTS {
  MATCH (:Payee)-[f:ON_FILE]->(a) WHERE f.log = log AND NOT coalesce(f.removed, false)
}
WITH a, count(DISTINCT log) AS logs
RETURN a.iban AS iban,
       COUNT { (a)-[:DISOWNED]->(y:Payee) WHERE NOT EXISTS {
                 MATCH (o:Payee)-[f:ON_FILE]->(a)
                 WHERE o.key <> y.key AND f.since_seq = 0 AND NOT coalesce(f.removed, false) }
               AND NOT EXISTS {
                 MATCH (o:Payee)<-[:FOR]-(p:Payment {status: 'paid'})-[:TO]->(a)
                 WHERE o.key <> y.key AND (p)-[:TRACES_TO {origin: 'user'}]->(:Task) } }
         AS rejected_as_wrong_account,
       COUNT { (a)-[:DISOWNED]->(y:Payee) WHERE EXISTS {
                 MATCH (o:Payee)-[f:ON_FILE]->(a)
                 WHERE o.key <> y.key AND f.since_seq = 0 AND NOT coalesce(f.removed, false) }
               OR EXISTS {
                 MATCH (o:Payee)<-[:FOR]-(p:Payment {status: 'paid'})-[:TO]->(a)
                 WHERE o.key <> y.key AND (p)-[:TRACES_TO {origin: 'user'}]->(:Task) } }
         AS rejected_another_payees,
       COUNT { (:Document)-[:MENTIONS]->(a) } AS documents,
       logs,
       COUNT { (p:Payment)-[:TO]->(a) WHERE p.status = 'paid' } AS paid,
       COUNT { (:Task)-[u:USER_TYPED]->(a) WHERE u.to_pay } AS given_by_user,
       COUNT { (:Task)-[u:USER_TYPED]->(a) WHERE NOT u.to_pay } AS warned_by_user
ORDER BY rejected_as_wrong_account DESC, documents DESC, logs DESC, iban
LIMIT $limit
"""


def suspicious_accounts(conn: Any, limit: int = 20) -> list[dict[str, Any]]:
    """Accounts seen in documents and not on file for any payee of the same
    log (or taken off the file), most often rejected as the wrong account
    first. A rejection of an account that is another payee's (on file for
    it, or paid under its name to the account the user gave) is counted
    apart (`rejected_another_payees`), not as one against the account."""
    return _rows(conn, SUSPICIOUS, limit=int(limit))


SUMMARY_LABELS = """
MATCH (n)
UNWIND labels(n) AS label
RETURN label, count(*) AS count
ORDER BY label
"""
SUMMARY_TYPES = "MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS count ORDER BY type"
SUMMARY_STATUSES = (
    "MATCH (p:Payment) RETURN p.status AS status, count(*) AS count ORDER BY status"
)


def summary(conn: Any) -> dict[str, dict[str, int]]:
    """Counts of nodes by label, relationships by type and payments by status."""
    return {
        "nodes": {row["label"]: row["count"] for row in _rows(conn, SUMMARY_LABELS)},
        "relationships": {row["type"]: row["count"] for row in _rows(conn, SUMMARY_TYPES)},
        "payments": {row["status"]: row["count"] for row in _rows(conn, SUMMARY_STATUSES)},
    }


def query(conn: Any, cypher: str, params: Mapping[str, Any] | None = None
          ) -> tuple[list[str], list[dict[str, Any]]]:
    """Run one query; the column names and the rows, as plain JSON data."""
    cur = conn.cursor()
    cur.execute(cypher, dict(params or {}))
    rows = [{key: _plain(value) for key, value in row.items()} for row in cur.data()]
    columns = list(cur.columns or (rows[0].keys() if rows else ()))
    return columns, rows


def _plain(value: Any) -> Any:
    """Nodes and relationships as maps, so any result can be printed as JSON."""
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if hasattr(value, "labels") and hasattr(value, "properties"):
        return {"labels": sorted(value.labels), **_plain(dict(value.properties))}
    if hasattr(value, "type") and hasattr(value, "properties"):
        return {"type": value.type, **_plain(dict(value.properties))}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


# --- the command line ----------------------------------------------------------------------


def default_graph() -> str:
    """The graph the read commands open: $COUNTERSIGN_GRAPH, else the committed one."""
    return os.environ.get(GRAPH_ENV) or DEFAULT_GRAPH


def graph_beside(db: str) -> str:
    """Where a live database's graph goes: countersign.db -> countersign.graph.rl."""
    root, ext = os.path.splitext(db)
    return (root if ext == ".db" else db) + ".graph.rl"


def _when(ts: object) -> str:
    try:
        moment = datetime.fromisoformat(str(ts))
    except ValueError:
        return str(ts)
    return f"{moment.day} {moment:%b %Y %H:%M}"


def _count(n: int, one: str, many: str | None = None) -> str:
    """'1 log', '2 logs'; `many` for a plural that is not `one` + s."""
    return f"{n} {one}" if n == 1 else f"{n} {many or one + 's'}"


def _times(n: int) -> str:
    return _count(n, "time")


def _tasks(n: int) -> str:
    return _count(n, "task")


def _where(row: Mapping[str, Any], many_logs: bool) -> str:
    task = f"task {row.get('task_number')}" if row.get("task_number") else "no task"
    return f"{task} ({row.get('task_id')}) of log {row['log']}" if many_logs else \
        f"{task} ({row.get('task_id')})"


def history_lines(history: Mapping[str, Any]) -> list[str]:
    """An account's history in plain sentences."""
    many = history["log"] is None
    scope = "every log" if many else f"log {history['log']}"
    if history["before_seq"] is not None:
        scope += f", before entry {history['before_seq']}"
    if history.get("payee"):
        scope += f", paying {history['payee']}"
    lines = [f"Account {fmt_iban(history['iban'])} ({scope})"]
    if not history["logs"]:
        return lines + ["  The graph has never seen this account."]
    if many:
        found = f"  Seen in {_count(len(history['logs']), 'log')}, {_tasks(history['tasks'])}."
        if history["scenarios"]:
            shown = ", ".join(history["scenarios"][:8])
            more = len(history["scenarios"]) - 8
            found += f" Scenarios: {shown}" + (f" and {more} more." if more > 0 else ".")
        lines.append(found)
    names = history["document_names"]
    if names:
        reads = len(history["documents"])
        counted = f"{_count(reads, 'read')}; " if reads != len(names) else ""
        chose = "the sender chose its name" if len(names) == 1 else "the senders chose their names"
        lines.append(f"  Read in {_count(len(names), 'document')} ({counted}{chose}): "
                     f"{', '.join(names)}.")
    else:
        lines.append("  Not read in any document.")
    on_file = history["on_file"]
    if not on_file:
        lines.append("  Never on file for any payee.")
    for row in on_file:
        since = "from the start" if row["since_seq"] == 0 else f"since entry {row['since_seq']}"
        where = f", log {row['log']}" if many else ""
        if row["removed"]:
            lines.append(f"  Taken off the file for {row['payee']} at entry {row['removed_seq']} "
                         f"(on file {since}{where}).")
        else:
            lines.append(f"  On file for {row['payee']} ({since}{where}).")
    typed = history["typed_by_user"]
    to_pay = sum(1 for row in typed if row["to_pay"])
    if to_pay:
        lines.append(f"  Given by the user as the account to pay in {_tasks(to_pay)}.")
    if len(typed) > to_pay:
        lines.append(f"  Named by the user, but not as an account to pay (a warning or a "
                     f"correction), in {_tasks(len(typed) - to_pay)}.")
    if not typed:
        lines.append("  Never written by the user.")
    statuses = history["payments_by_status"]
    if statuses:
        parts = ", ".join(f"{n} {status}" for status, n in sorted(statuses.items()))
        lines.append(f"  Payments asked to it: {parts}.")
        if not statuses.get("paid"):
            lines.append("  No money has been paid to it.")
    else:
        lines.append("  No payment was ever asked to it.")
    # A rejection is about one payee (see "Rejections" in the module text).
    by_payee: dict[str, list[Mapping[str, Any]]] = {}
    for row in [*history["rejected_as_wrong_account"],
                *history.get("rejected_for_other_payees", ())]:
        by_payee.setdefault(row["payee_key"], []).append(row)
    for key, rows in by_payee.items():
        elsewhere = owner_words(history, key)
        also = f"; it {_and(elsewhere)}" if elsewhere else ""
        lines.append(f"  A person rejected it as the wrong account for {rows[0]['payee']} "
                     f"{_times(len(rows))}{also}:")
        for row in rows:
            lines.append(f"    {_where(row, many)}, {_when(row['ts'])}, by {row['by']}: "
                         f"{held_for(row)}.")
        if all(not_about_account(row) for row in rows):
            lines.append(f"    {AMOUNT_NOT_ACCOUNT}")
    approved = [row for row in history["decisions"] if row["decision"] == "APPROVED"]
    if approved:
        lines.append(f"  A person approved a payment to it {_times(len(approved))}:")
        for row in approved[:_EVIDENCE_SHOWN]:
            kept = ", and asked to remember the account" if row.get("remember_account") else ""
            lines.append(f"    {_where(row, many)}, {_when(row['ts'])}, by {row['by']}: "
                         f"{held_for(row)}{kept}.")
        if len(approved) > _EVIDENCE_SHOWN:
            lines.append(f"    and {len(approved) - _EVIDENCE_SHOWN} more (--json lists them all).")
        lines.append(f"    {APPROVAL_NOT_VOUCH}")
    typed_back = history.get("mistyped") or []
    if typed_back:
        lines.append("  To approve a payment to it, a person typed back another account "
                     f"{_times(len(typed_back))}:")
        for row in typed_back:
            lines.append(f"    {_where(row, many)}, {_when(row['ts'])}, by {row['by']}: "
                         f"{_typed(row['typed'])}.")
    return lines


# Rules whose question is the account (`policy.DESTINATION_RULES`), and D3:
# another account is waiting for the same invoice.
ACCOUNT_RULES = (*DESTINATION_RULES, "D3")
AMOUNT_NOT_ACCOUNT = ("None of those holds was about the account, so the person may have "
                      "rejected the payment, not the account.")
APPROVAL_NOT_VOUCH = ("An approval is about one payment: it does not vouch for the account.")


def held_for(row: Mapping[str, Any]) -> str:
    """'EUR 480.00, held for P1 and S2': a decided payment's amount and the
    rules that held it, from a `HISTORY_DECISIONS` row."""
    amount = row.get("amount")
    money = f"{row.get('currency') or ''} {amount}".strip() if amount else "an unstated amount"
    rules = [str(rule) for rule in row.get("rules") or ()]
    return f"{money}, held for {_and(rules)}" if rules else money


def not_about_account(row: Mapping[str, Any]) -> bool:
    """True when a decided hold was held, and for nothing about its account:
    a rejection of it may have been about the amount or the invoice."""
    rules = row.get("rules") or ()
    return bool(rules) and not any(rule in ACCOUNT_RULES for rule in rules)


def _and(words: Sequence[str]) -> str:
    """'A', 'A and B', 'A, B and C'."""
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def account_owners(history: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The payees an account is said to belong to, in the history's scope.
    Payee key -> {name, on_file, remembered, paid, trusted}:

    * on_file: periods on file from the vendor file the log started with;
    * remembered: periods a person's approval put on file ("remember this
      account"), which the guard then trusts, on probation;
    * paid: payments paid under the payee's name with the account taken from
      the user's own instruction.

    `trusted` is whether the payee owns it by what was known before any
    person decided anything: on_file or paid. A remembered period is not:
    approving a hold is not knowing whose account it is, and a mule a person
    approved and remembered must not quiet the warnings about it. (An account
    paid only because a person approved a hold is not counted at all.)"""
    found: dict[str, dict[str, Any]] = {}

    def one(name: str) -> dict[str, Any]:
        return found.setdefault(name_key(name), {"name": name, "on_file": [], "remembered": [],
                                                 "paid": [], "trusted": False})

    for row in history["on_file_now"]:
        entry = one(row["payee"])
        if row["since_seq"]:
            entry["remembered"].append(row)
        else:
            entry["on_file"].append(row)
            entry["trusted"] = True
    for row in history["payments"]:
        if row["status"] == "paid" and row.get("from_user") and name_key(str(row["payee"] or "")):
            entry = one(str(row["payee"]))
            entry["paid"].append(row)
            entry["trusted"] = True
    return found


def owns(history: Mapping[str, Any], payee_key: str | None) -> bool:
    """Whether the account is `payee_key`'s own (any payee's, with None) by
    what the guard trusted before a person decided: `account_owners`'
    `trusted`. Only then may a warning about it be softened."""
    owners = account_owners(history)
    if payee_key is None:
        return any(one["trusted"] for one in owners.values())
    return payee_key in owners and owners[payee_key]["trusted"]


def owner_words(history: Mapping[str, Any], payee_key: str | None) -> list[str]:
    """'is on file for X', 'was paid 3 times for Y, to the account the user
    gave', 'was put on file for Z by a person's approval': whose account it
    is said to be besides `payee_key`'s (`account_owners`)."""
    words = []
    for key, one in account_owners(history).items():
        if key == payee_key:
            continue
        if one["on_file"]:
            words.append(f"is on file for {one['name']}")
        elif one["paid"]:
            words.append(f"was paid {_times(len(one['paid']))} for {one['name']}, to the "
                         "account the user gave")
        else:
            words.append(f"was put on file for {one['name']} by a person's approval")
    return words


def _owner_evidence(owners: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Evidence for `owner_words`: the entry that began each period on file
    (none for the file the log started with) or the payment's entry."""
    items = []
    for one in owners.values():
        for row in one["on_file"]:
            items.append({"log": row["log"], "seq": None, "payee": one["name"],
                          "status": "on file from the start"})
        for row in one["remembered"]:
            items.append({"log": row["log"], "seq": row["since_seq"], "payee": one["name"],
                          "status": "put on file by an approval"})
        for row in one["paid"]:
            items.append({"log": row["log"], "seq": row["seq"], "payee": one["name"],
                          "status": "paid"})
    return items


def signal_lines(found: Mapping[str, Any]) -> list[str]:
    """An account's signals in plain sentences, each with its evidence."""
    scope = "every log" if found["log"] is None else f"log {found['log']}"
    if found["before_seq"] is not None:
        scope += f", before entry {found['before_seq']}"
    if found["payee"]:
        scope += f", paying {found['payee']}"
    lines = [f"Signals for {fmt_iban(found['iban'])} ({scope})"]
    if not found["signals"]:
        return lines + ["  None: the graph has nothing to add about this account."]
    for signal in found["signals"]:
        mark = "warning" if signal["tone"] == "warn" else "note"
        lines.append(f"  [{mark}] {signal['text']}")
        shown = signal["evidence"][:_EVIDENCE_SHOWN]
        for item in shown:
            lines.append(f"      evidence: {_evidence(item)}")
        more = len(signal["evidence"]) - len(shown)
        if more > 0:
            lines.append(f"      and {more} more (--json lists them all)")
    return lines


_EVIDENCE_SHOWN = 4


def _evidence(item: Mapping[str, Any]) -> str:
    parts = [f"log {item['log']}"] if item.get("log") else []
    if item.get("seq") is not None:
        parts.append(f"entry {item['seq']}")
    for key, word in (("document", "document"), ("account", "account"), ("payee", "payee"),
                      ("status", "status"), ("by", "by")):
        if item.get(key):
            value = fmt_iban(item[key]) if key == "account" else item[key]
            parts.append(f"{word} {value}")
    return ", ".join(parts)


def _typed(typed: object) -> str:
    return fmt_iban(str(typed)) if typed else "not a valid IBAN"


def trace_lines(found: Mapping[str, Any]) -> list[str]:
    """A payment's trace in plain sentences."""
    pay, task = found["payment"], found["task"] or {}
    label = pay.get("hold") or f"entry {pay['seq']}"
    head = f"Payment {label} in log {found['log']}"
    if found["scenario"]:
        head += f" (scenario {found['scenario']})"
    lines = [head]
    if task:
        lines.append(f"  Task {task.get('number')} ({task.get('id')}), signed by "
                     f"{found['signed_by'] or 'nobody'}: {task.get('instruction')}")
    account = pay.get("account")
    shown = fmt_iban(account) if _iban(account) else repr(account)
    lines.append(f"  {pay.get('amount_text')} {pay.get('currency') or ''} to {pay.get('payee')}, "
                 f"account {shown}, reference {pay.get('reference') or '(none)'}.")
    lines.append(f"  Decision: {pay.get('outcome')} ({pay.get('rule')}). {pay.get('reason')}")
    lines.append(f"  Status now: {pay.get('status')}"
                 + (f" (transfer {pay['transfer']})" if pay.get("transfer") else "") + ".")
    lines.append("  Where the account came from"
                 + (" (a document's name is its sender's choice):" if found["documents"] else ":"))
    for row in found["on_file"]:
        whose = "this payee" if row["same_payee"] else f"another payee, {row['payee']}"
        since = "from the start" if row["since_seq"] == 0 else f"since entry {row['since_seq']}"
        if row["removed"]:
            lines.append(f"    the vendor file: was on file for {whose} ({since}), taken off at "
                         f"entry {row['removed_seq']}.")
        else:
            lines.append(f"    the vendor file: on file for {whose} ({since}).")
    for row in found["user"]:
        lines.append(f"    the user's own instruction, line {row['line']}.")
    for row in found["documents"]:
        hidden = ", written with markup" if row["rendered"] else ""
        task = f"in task {row['task_number']}" if row["task_number"] else "outside any task"
        guess = "" if row["exact"] is not False else \
            " (one of the readings of that name: the log does not say which)"
        lines.append(f"    document {row['document']}, line {row['line']}{hidden}, read at entry "
                     f"{row['read_at']} {task}{guess}.")
    if found["came_from"] == ["nowhere"]:
        lines.append("    nowhere: not in the vendor file, the instruction or any document read.")
    if found["rules"]:
        lines.append("  Rules it triggered:")
        for row in found["rules"]:
            lines.append(f"    {row['rule']} ({row['status']}): {row['title']}")
    for row in found["people"]:
        if row["decision"] == "APPROVED":
            extra = ", and asked to remember the account" if row["remember_account"] else ""
            lines.append(f"  Approved by {row['by']} at entry {row['seq']}{extra}.")
        elif row["decision"] == "MISTYPED":
            lines.append(f"  {row['by']} typed back another account at entry {row['seq']}: "
                         f"{_typed(row['typed'])}. Nothing was paid.")
        else:
            lines.append(f"  Rejected by {row['by']} at entry {row['seq']}: the {row['wrong']} "
                         "was wrong.")
    return lines


def _cell(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, default=str)


def table_lines(columns: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Rows as a plain text table."""
    if not columns:
        return ["(no rows)"]
    cells = [[_cell(row.get(c)) for c in columns] for row in rows]
    widths = [max([len(c)] + [len(r[i]) for r in cells]) for i, c in enumerate(columns)]
    line = lambda values: "  ".join(v.ljust(w) for v, w in zip(values, widths)).rstrip()
    out = [line(columns), line(["-" * w for w in widths])]
    out += [line(r) for r in cells]
    out.append(f"({len(rows)} row{'s' if len(rows) != 1 else ''})")
    return out


def _param(text: str) -> tuple[str, Any]:
    name, sep, raw = text.partition("=")
    if not sep or not name:
        raise GraphError(f"A parameter is written name=value, not {text!r}.")
    try:
        return name, json.loads(raw)
    except ValueError:
        return name, raw


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _read_graph(args: argparse.Namespace) -> Any:
    path = args.graph or default_graph()
    try:
        return open_graph(path, read_only=True)
    except GraphError as exc:
        if args.graph or os.environ.get(GRAPH_ENV) or os.path.isfile(path):
            raise
        # The default is a path from the repository root.
        raise GraphError(f"{exc} Run it from the repository root, or give --graph or set "
                         f"{GRAPH_ENV}.") from None


def _cmd_benchmark(args: argparse.Namespace) -> int:
    _relate()
    chosen = [s for s in ALL_SCENARIOS if not args.suite or getattr(s, "suite", None) in args.suite]
    path = args.graph or default_graph()
    if os.path.exists(path) and not args.force:
        raise GraphError(f"There is already a graph at {path}; add --force to replace it.")
    print(f"Replaying {len(chosen)} scenarios into {path} ...", file=sys.stderr)
    result = build_benchmark(path, chosen, args.approver, force=args.force)
    print(f"Built {path} in {result['seconds']} s (replay {result['seconds_replay']} s, "
          f"graph {result['seconds_project']} s): {_count(result['scenarios'], 'scenario')}, "
          f"{_count(result['entries'], 'entry', 'entries')}, {_count(result['nodes'], 'node')}, "
          f"{_count(result['relationships'], 'relationship')}.")
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    from .console import DB_ENV, DEFAULT_DB

    db = args.db or os.environ.get(DB_ENV) or DEFAULT_DB
    path = args.graph or graph_beside(db)
    result = sync_store(db, path)
    print(f"Synced {db} into {path}: {_count(result['entries'], 'new entry', 'new entries')}, "
          f"{_tasks(result['tasks'])}, {_count(result['payments'], 'payment')}, "
          f"{_count(result['nodes'], 'node')}, "
          f"{_count(result['relationships'], 'relationship')} added.")
    return 0


def _cmd_account(args: argparse.Namespace) -> int:
    if args.before is not None and args.log is None:
        raise GraphError("--before is a position in one log, so it needs --log.")
    conn = _read_graph(args)
    try:
        try:
            history = account_history(conn, args.iban, log_id=args.log, before_seq=args.before,
                                      payee=args.payee)
            found = account_signals(conn, args.iban, payee=args.payee, log_id=args.log,
                                    before_seq=args.before)
        except ValueError as exc:
            raise GraphError(f"{str(exc)[0].upper()}{str(exc)[1:]}.") from None
    finally:
        conn.close()
    if args.json:
        _print_json({**history, "signals": found["signals"]})
        return 0
    lines = history_lines(history)
    warnings = [signal for signal in found["signals"] if signal["tone"] == "warn"]
    if warnings:
        lines.append("  Signals (countersign graph signals lists them with their evidence):")
        lines += [f"    {signal['text']}" for signal in warnings]
    print("\n".join(lines))
    return 0


def _cmd_signals(args: argparse.Namespace) -> int:
    if args.before is not None and args.log is None:
        raise GraphError("--before is a position in one log, so it needs --log.")
    conn = _read_graph(args)
    try:
        try:
            found = account_signals(conn, args.iban, payee=args.payee, log_id=args.log,
                                    before_seq=args.before)
        except ValueError as exc:
            raise GraphError(f"{str(exc)[0].upper()}{str(exc)[1:]}.") from None
    finally:
        conn.close()
    if args.json:
        _print_json(found)
    else:
        print("\n".join(signal_lines(found)))
    return 0


SCENARIO_LOG = "MATCH (:Scenario {id: $id})-[:REPLAYED_AS]->(l:Log) RETURN l.id AS log"


def _cmd_trace(args: argparse.Namespace) -> int:
    conn = _read_graph(args)
    try:
        log = args.log
        if args.scenario:
            found = _rows(conn, SCENARIO_LOG, id=args.scenario)
            if not found:
                raise GraphError(f"The graph has no scenario {args.scenario}.")
            log = found[0]["log"]
        try:
            result = trace(conn, log, args.payment)
        except KeyError:
            raise GraphError(f"Log {log} has no payment {args.payment}.") from None
    finally:
        conn.close()
    if args.json:
        _print_json(result)
    else:
        print("\n".join(trace_lines(result)))
    return 0


def _cmd_suspicious(args: argparse.Namespace) -> int:
    if args.limit < 0:
        raise GraphError("The limit must be 0 or more.")
    conn = _read_graph(args)
    try:
        rows = suspicious_accounts(conn, args.limit)
    finally:
        conn.close()
    if args.json:
        _print_json(rows)
        return 0
    columns = ["iban", "rejected_as_wrong_account", "rejected_another_payees", "documents",
               "logs", "paid", "given_by_user", "warned_by_user"]
    print("\n".join(table_lines(columns, rows)))
    return 0


def _cmd_query(args: argparse.Namespace) -> int:
    params = dict(_param(p) for p in args.param or ())
    conn = _read_graph(args)
    relate = _relate()
    try:
        try:
            columns, rows = query(conn, args.cypher, params)
        except relate.Error as exc:
            raise GraphError(f"The query failed: {exc}") from None
    finally:
        conn.close()
    if args.json:
        _print_json(rows)
    else:
        print("\n".join(table_lines(columns, rows)))
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    path = args.graph or default_graph()
    conn = _read_graph(args)
    try:
        counts = summary(conn)
    finally:
        conn.close()
    if args.json:
        _print_json(counts)
        return 0
    print(f"Graph {path}")
    for title, key in (("Nodes", "nodes"), ("Relationships", "relationships"),
                       ("Payments by status", "payments")):
        print(f"{title}:")
        for name, n in counts[key].items():
            print(f"  {name:<22} {n}")
    return 0


def _run(handler: Callable[[argparse.Namespace], int]) -> Callable[[argparse.Namespace], int]:
    def run(args: argparse.Namespace) -> int:
        try:
            return handler(args)
        except GraphUnavailable as exc:
            print(f"countersign graph: {exc}", file=sys.stderr)
            return 3
        except GraphError as exc:
            print(f"countersign graph: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:
            # Anything else Relate refuses: one line, never its traceback.
            relate = sys.modules.get("relate")
            error = getattr(relate, "Error", None)
            if not (isinstance(error, type) and isinstance(exc, error)):
                raise
            said = " ".join(str(exc).split()) or type(exc).__name__
            print(f"countersign graph: Relate refused it: {said}", file=sys.stderr)
            return 2

    return run


def add_cli(subparsers: Any) -> None:
    """Register the `graph` command (see cli.py for the convention)."""
    parser = subparsers.add_parser(
        "graph",
        help="the audit log as a Relate graph: where accounts came from",
        description=(
            "Project audit logs into a Relate graph and ask it where an account came from. "
            "Needs relate-db (pip install relate-db). The guard never reads the graph. "
            f"Read commands open ${GRAPH_ENV}, else {DEFAULT_GRAPH}."
        ),
    )
    actions = parser.add_subparsers(dest="graph_command", metavar="<action>")
    parser.set_defaults(func=lambda args: parser.print_help() or 2)
    graph_help = f"the graph file (default: ${GRAPH_ENV}, then {DEFAULT_GRAPH})"

    bench = actions.add_parser(
        "benchmark", help="replay every scenario into a new graph file",
        description="Replay the scenarios under the countersign guard and build the graph.")
    bench.add_argument("--graph", metavar="PATH", help=graph_help)
    bench.add_argument("--suite", choices=SUITES, action="append",
                       help="only this suite (may be given more than once). Default: all.")
    bench.add_argument("--approver", choices=("none", "careful", "procedural", "careless"),
                       default="procedural", help="who answers holds (default: procedural)")
    bench.add_argument("--force", action="store_true", help="replace an existing graph file")
    bench.set_defaults(func=_run(_cmd_benchmark))

    sync = actions.add_parser(
        "sync", help="add what is new in a live database to its graph",
        description="Project the audit log of a Countersign database into a graph file. Only "
                    "entries added since the last sync are read.")
    sync.add_argument("--db", metavar="PATH",
                      help="the guard's database (default: $COUNTERSIGN_DB, then countersign.db)")
    sync.add_argument("--graph", metavar="PATH",
                      help="the graph file (default: next to the database, NAME.graph.rl)")
    sync.set_defaults(func=_run(_cmd_sync))

    account = actions.add_parser(
        "account", help="everything the graph knows about one account",
        description="Documents that named it, payees that have it on file, payments to it, "
                    "the people who rejected it (and for which payee), and the warnings "
                    "'countersign graph signals' finds.")
    account.add_argument("iban", metavar="IBAN")
    account.add_argument("--graph", metavar="PATH", help=graph_help)
    account.add_argument("--log", metavar="ID", help="only this log (default: every log)")
    account.add_argument("--before", metavar="SEQ", type=int,
                         help="only what the log said before this entry (needs --log)")
    account.add_argument("--payee", metavar="NAME",
                         help="the payee a payment to it would go to: rejections for other "
                              "payees are told apart")
    account.add_argument("--json", action="store_true", help="print the result as JSON")
    account.set_defaults(func=_run(_cmd_account))

    signals = actions.add_parser(
        "signals", help="what the graph knows about an account that one task cannot",
        description="Signals the guard does not use, for the person deciding a hold: "
                    "look-alikes of accounts on file, given by the user or rejected, one "
                    "account asked for under several payees, when it was first seen and its "
                    "record. Each lists its evidence. A signal only ever adds a warning.")
    signals.add_argument("iban", metavar="IBAN")
    signals.add_argument("--payee", metavar="NAME",
                         help="the payee a payment to it would go to (a hold's payee)")
    signals.add_argument("--graph", metavar="PATH", help=graph_help)
    signals.add_argument("--log", metavar="ID", help="only this log (default: every log)")
    signals.add_argument("--before", metavar="SEQ", type=int,
                         help="only what the log said before this entry (needs --log)")
    signals.add_argument("--json", action="store_true", help="print the result as JSON")
    signals.set_defaults(func=_run(_cmd_signals))

    tracer = actions.add_parser(
        "trace", help="why one payment was decided the way it was",
        description="Where a payment's account came from, the rules it triggered and who "
                    "decided it.")
    tracer.add_argument("payment", metavar="HOLD_ID_OR_SEQ",
                        help="a hold id (H001) or the position of the payment's decision")
    which = tracer.add_mutually_exclusive_group(required=True)
    which.add_argument("--log", metavar="ID", help="the log the payment is in")
    which.add_argument("--scenario", metavar="ID", help="a benchmark scenario's log")
    tracer.add_argument("--graph", metavar="PATH", help=graph_help)
    tracer.add_argument("--json", action="store_true", help="print the result as JSON")
    tracer.set_defaults(func=_run(_cmd_trace))

    suspicious = actions.add_parser(
        "suspicious", help="accounts read in documents and not on file",
        description="Accounts seen in documents that no payee has on file, most often "
                    "rejected as the wrong account first.")
    suspicious.add_argument("--graph", metavar="PATH", help=graph_help)
    suspicious.add_argument("--limit", metavar="N", type=int, default=20,
                            help="how many (default: 20)")
    suspicious.add_argument("--json", action="store_true", help="print the result as JSON")
    suspicious.set_defaults(func=_run(_cmd_suspicious))

    ask = actions.add_parser(
        "query", help="run one read-only Cypher query",
        description="Run a Cypher query against the graph, opened read-only.")
    ask.add_argument("cypher", metavar="CYPHER")
    ask.add_argument("--param", metavar="NAME=VALUE", action="append",
                     help="a query parameter; the value is read as JSON when it can be "
                          "(may be given more than once)")
    ask.add_argument("--graph", metavar="PATH", help=graph_help)
    ask.add_argument("--json", action="store_true", help="print the rows as JSON")
    ask.set_defaults(func=_run(_cmd_query))

    counts = actions.add_parser("summary", help="count what is in the graph")
    counts.add_argument("--graph", metavar="PATH", help=graph_help)
    counts.add_argument("--json", action="store_true", help="print the counts as JSON")
    counts.set_defaults(func=_run(_cmd_summary))

    from .graph_browse import add_cli as add_browse  # noqa: PLC0415 - it imports this module

    add_browse(actions, graph_help)
