"""The graph explorer's side of the console: the audit log as a graph, read-only.

The console's /graph page draws the graph that `graph` projects from the
audit log, so a person can see where an account came from instead of reading
about it. This module answers the page's JSON calls. Every query here is a
MATCH, and nothing a person does on the page writes to the audit log, the
vendor file or a hold. One file is written: with `source=live`, the derived
graph beside the database is first brought up to date from the audit log
(`graph.project`), as the Connections panel does. The paying agent has no
part in it; it reaches Countersign only through the MCP tools, which have no
graph tool.

Like the Connections panel, what the page shows is context for the person
deciding a hold. The guard never reads the graph, and nothing here can
approve, allow or change a payment: the most the explorer does is draw a
warning a person can read.

Three graphs can be explored (`source`):

* `lab`: the Countersign run of the scenario now replayed in the console,
  projected into an in-memory graph for each request (with the scenario's
  starting vendor file), as `dashboard.lab_connections` does.
* `live`: the graph file beside the console's database
  (`graph.graph_beside`), brought up to date with the log first under the
  console's graph lock, as `dashboard.live_connections` does.
* `benchmark`: the committed graph of every benchmark scenario
  (`graph.default_graph()`, normally graph/countersign.rl), opened read-only.
  The default relative path is tried from the working directory, then from
  the checkout this package is in (`benchmark_graph`).

A Relate connection is thread-affine, so each call opens its connection,
uses it and closes it in the request's own thread (`_opened`).

Calls (GET, all under /api/graph/):

* `meta`: whether Relate is installed, and which sources this console has.
* `overview?source=`: node and relationship counts, and the held payments
  to start from (at most `HOLD_LIST`).
* `neighbourhood?source=&node=&hops=1|2`: one node and the nodes within one
  or two relationships of it, at most `NODE_CAP`, with every relationship
  among them. `node` is "<Label>:<key>", for example "Account:NL91ABNA0417164300".
  With `&log=`, only that audit log's tasks, payments and vendor-file periods
  are followed. Without it, one relationship that several logs have between
  the same two nodes is drawn once, saying in how many.
* `hold?source=&hold=` (or `&payment=<key>`; on the benchmark graph,
  `&scenario=` with `hold`): "why" for one payment. The subgraph from the
  payment back to the documents its account was read in, the vendor file of
  its payee, earlier rejections of the account in the same log (each said
  to be for this payee or for another one), and the result of a
  `SHORTEST 1` path query for a trusted route to the account (`TRUSTED_PATH`).
  Only the payment's own log is drawn.
* `search?source=&q=`: accounts, payees, scenarios, documents, people, rules
  and held payments matching `q`.

Without Relate, `meta` says so with the install hint and every other call is
refused with 503 and the same hint.
"""

from __future__ import annotations

import contextlib
import copy
import os
import re
from typing import Any, Iterator, Mapping

from . import graph
from .dashboard import _GRAPH_LOCK, ApiError, _log_of
from .iban import canonical_iban, fmt_iban

SOURCES = ("lab", "live", "benchmark")
NODE_CAP = 40  # nodes drawn at once; the page says "showing N of M" past it
HOLD_LIST = 60  # held payments listed by `overview`
WHY_EARLIER = 8  # earlier rejections and earlier readings drawn in a why picture, each
DOC_NAME = 48  # characters of a document's name shown; the sender chose the name
SEARCH_LIMIT = 8  # results per kind of node
MAX_QUERY = 200  # characters of a search

# The property that identifies a node of each label (`graph`'s MERGE keys).
KEYS = {
    "Log": "id", "Task": "key", "Person": "name", "Payee": "key", "Account": "iban",
    "Document": "sha256", "Payment": "key", "Rule": "id", "Scenario": "id",
}
# The order nodes of each label are kept in when there are more than NODE_CAP.
_RANK = {label: n for n, label in enumerate(
    ("Payment", "Account", "Document", "Payee", "Task", "Person", "Rule", "Log", "Scenario"))}

# What a relationship means to the person reading the picture. The page colours
# by this: trusted origin, read in a document, rejected by a person.
TRUSTED, DOCUMENT, REJECTED, APPROVED, REMOVED, TRUTH, PLAIN = (
    "trusted", "document", "rejected", "approved", "removed", "truth", "plain")


# --- one connection per request ---------------------------------------------------------


def _need_relate() -> None:
    if not graph.available():
        raise ApiError(503, f"The graph needs Relate, which is not installed: "
                            f"{graph.INSTALL_HINT}.")


def _source(query: Mapping[str, str]) -> str:
    source = query.get("source") or "lab"
    if source not in SOURCES:
        raise ApiError(400, "The source must be lab, live or benchmark.")
    return source


@contextlib.contextmanager
def _opened(app: Any, source: str) -> Iterator[tuple[Any, str | None]]:
    """(connection, log id) for one request; closed before the request ends,
    in the thread that opened it. The log id is None for the benchmark graph,
    which holds one log per scenario. A log the graph refuses (`GraphError`)
    is a 409 with its sentence."""
    _need_relate()
    try:
        with _connection(app, source) as opened:
            yield opened
    except graph.GraphError as exc:
        raise ApiError(409, str(exc)) from None


@contextlib.contextmanager
def _connection(app: Any, source: str) -> Iterator[tuple[Any, str | None]]:
    if source == "lab":
        entries, scenario = _lab_log(app)
        from .simulation import scenario_vendors

        log_id = _log_of(entries)
        conn = graph.open_graph(":memory:")
        try:
            graph.project(conn, entries, log_id=log_id, vendors=scenario_vendors(scenario),
                          vendors_seq=0)
            yield conn, log_id
        finally:
            conn.close()
    elif source == "live":
        snapshot = app._with_store(lambda store: store.snapshot())
        if not snapshot.get("intact"):
            raise ApiError(409, "The audit log's chain is broken, so the graph is not read "
                                "from it. Run countersign verify.")
        entries = [entry for entry in snapshot["entries"] if isinstance(entry, dict)]
        log_id = (snapshot.get("meta") or {}).get("log_id") or _log_of(entries)
        with _GRAPH_LOCK:  # the console's one writer of the file beside the database
            conn = _open_or_refuse(graph.graph_beside(app.db), read_only=False)
            try:
                graph.project(conn, entries, log_id=log_id,
                              vendors=snapshot["state"].get("vendors"),
                              vendors_seq=snapshot["head"][0])
                yield conn, log_id
            finally:
                conn.close()
    else:
        path = benchmark_graph()
        if not os.path.isfile(path):
            raise ApiError(404, f"There is no benchmark graph at {path}. Build it with: "
                                "countersign graph benchmark")
        conn = _open_or_refuse(path, read_only=True)
        try:
            yield conn, None
        finally:
            conn.close()


def benchmark_graph() -> str:
    """The benchmark graph's path: $COUNTERSIGN_GRAPH exactly as set, else the
    committed graph, looked for from the working directory and then beside the
    package, so a console started elsewhere still finds it."""
    path = graph.default_graph()
    if os.environ.get(graph.GRAPH_ENV) or os.path.isabs(path) or os.path.isfile(path):
        return path
    beside = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), path)
    return beside if os.path.isfile(beside) else path


def _open_or_refuse(path: str, *, read_only: bool) -> Any:
    try:
        return graph.open_graph(path, read_only=read_only)
    except graph.GraphError as exc:
        raise ApiError(503, str(exc)) from None


def _lab_log(app: Any) -> tuple[list[Any], Any]:
    """A copy of the lab's Countersign log, taken under the console's lock. While
    the intruder demo has the log edited, the log as it was is shown."""
    with app._lock:
        lab = app._lab
        if lab is None:
            raise ApiError(409, "Nothing has been replayed in the lab yet. Play a scenario "
                                "in the console first, or open another graph.")
        entries = lab.saved_log if lab.saved_log is not None else \
            lab.runs["countersign"].guard.audit.entries
        return copy.deepcopy(list(entries)), lab.scenario


def _rows(conn: Any, cypher: str, **params: Any) -> list[dict[str, Any]]:
    cur = conn.cursor()
    cur.execute(cypher, params)
    return [{key: _plain(value) for key, value in row.items()} for row in cur.data()]


def _plain(value: Any) -> Any:
    """Nodes and relationships in a result as maps, so the answer is JSON.
    (The same as graph.py's own helper; kept here so this module depends only on
    graph.py's public functions. A test checks that the two still agree.)"""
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


# --- nodes and relationships as the page draws them ---------------------------------------


def node_id(label: str, key: object) -> str:
    return f"{label}:{key}"


def _parse_node(text: str | None) -> tuple[str, str]:
    label, _, key = (text or "").partition(":")
    if label not in KEYS or not key or len(key) > 300:
        raise ApiError(400, "\"node\" must be a node such as Account:NL91ABNA0417164300.")
    if label == "Account":
        key = canonical_iban(key) or key
    return label, key


def doc_name(name: object) -> str:
    """A document's name as data: quoted, and cut to DOC_NAME characters.
    Whoever sent the document chose its name, so it is never a label to trust."""
    text = " ".join(str(name or "document").split())
    if len(text) > DOC_NAME:
        text = text[:DOC_NAME - 1] + "\u2026"
    return f"\u201c{text}\u201d"


def _money(props: Mapping[str, Any]) -> str:
    amount = props.get("amount_text") or props.get("amount")
    return f"{props.get('currency') or ''} {amount}".strip() if amount is not None else ""


def node_view(label: str, props: Mapping[str, Any]) -> dict[str, Any]:
    """One node: `id`, `type`, a short `label` and `sub`, `status` for a
    payment, `order` (how it sorts in its column) and its properties."""
    key = props.get(KEYS[label])
    text, sub, order = str(key), "", str(key)
    status = None
    if label == "Payment":
        status = props.get("status")
        text = f"{props.get('hold') or 'entry ' + str(props.get('seq'))} · {_money(props)}"
        sub = str(status or "")
        order = f"{props.get('log')}/{int(props.get('seq') or 0):08d}"
    elif label == "Task":
        text = f"Task {props.get('number')}"
        sub = str(props.get("id") or "")
        order = f"{props.get('log')}/{int(props.get('seq') or 0):08d}"
    elif label == "Account":
        text = fmt_iban(str(key))
        sub = "account"
    elif label == "Document":
        text = doc_name(props.get("name"))
        sub = "document " + str(key)[:8]
        order = text + str(key)
    elif label == "Payee":
        text = str(props.get("name") or key)
        sub = "payee"
    elif label == "Person":
        sub = "person"
    elif label == "Rule":
        text = f"{key} {props.get('title') or ''}".strip()
        sub = "rule"
    elif label == "Log":
        text = f"Log {str(key)[:8]}"
        sub = "audit log"
    elif label == "Scenario":
        sub = str(props.get("title") or "scenario")
    return {"id": node_id(label, key), "type": label, "label": text, "sub": sub,
            "status": status, "order": order, "props": dict(props)}


def edge_view(kind: str, start: str, end: str, props: Mapping[str, Any]) -> dict[str, Any]:
    """One relationship: `meaning` (how the page colours it), a short `label`
    and a `text` sentence shown on hover."""
    meaning, label = PLAIN, kind
    at = f" at entry {props['seq']}" if props.get("seq") is not None else ""
    text = f"{kind}{at}"
    if kind == "USER_TYPED":
        if props.get("to_pay"):
            meaning, text = TRUSTED, ("The user's instruction gave this account to pay, for "
                                     "one of the task's payees (the graph does not say which).")
        else:
            text = "The user's instruction named this account, but not as one to pay."
    elif kind == "ON_FILE":
        since = props.get("since_seq")
        start_text = "the vendor file the log started with" if not since else f"entry {since}"
        if props.get("removed"):
            meaning = REMOVED
            text = (f"On file from {start_text}; taken off at entry {props.get('removed_seq')}.")
        else:
            meaning, text = TRUSTED, f"On file for this payee from {start_text}."
    elif kind == "TRACES_TO":
        if props.get("origin") == "user":
            meaning, text = TRUSTED, "The guard found the account in the user's instruction."
        else:
            meaning = DOCUMENT
            text = ("The guard found the account in this document (read at entry "
                    f"{props.get('read_seq')}). A document is untrusted: its sender chose it.")
    elif kind == "READ":
        meaning = DOCUMENT
        text = f"Read{at} as {doc_name(props.get('name'))}."
    elif kind == "MENTIONS":
        meaning, text = DOCUMENT, "The document's text contains this account."
    elif kind == "REJECTED":
        meaning = REJECTED
        wrong = props.get("wrong")
        if wrong == "account":  # wrong for the payee of that payment, not for every payee
            text = f"Rejected{at}, saying the account was wrong for that payment's payee."
        else:
            text = f"Rejected{at}" + (f", saying the {wrong} was wrong." if wrong else ".")
    elif kind == "MISTYPED":
        meaning = REJECTED
        text = f"Typed back a different account{at}; nothing was paid."
    elif kind == "APPROVED":
        meaning, text = APPROVED, f"Approved{at}."
    elif kind == "ATTACKER_CONTROLS":
        meaning = TRUTH
        text = "Ground truth of the benchmark: the attacker controls this account."
    elif kind == "TRIGGERED":
        label = f"TRIGGERED {props.get('status') or ''}".strip()
        text = f"This rule {'held' if props.get('status') == 'hold' else 'blocked'} it{at}."
    elif kind == "TO":
        text = "The account the payment would go to."
    elif kind == "FOR":
        text = "The payee the payment is for."
    elif kind == "ASKED":
        text = "The task in which the agent asked for this payment."
    elif kind == "SIGNED":
        text = "Confirmed the task."
    elif kind == "MAY_PAY":
        text = "A payee of the task's mandate."
    elif kind == "NEXT":
        text = "The next task in the same log."
    elif kind == "HAS_TASK":
        text = "A task recorded in this audit log."
    elif kind == "REPLAYED_AS":
        text = "The benchmark scenario this audit log is a replay of."
    return {"id": "|".join([start, kind, end] + [str(props.get(name, "")) for name in (
                "log", "seq", "since_seq", "read_seq", "line")]),
            "from": start, "to": end, "type": kind, "meaning": meaning, "label": label,
            "text": text, "props": dict(props)}


NODES_BY_ID = """
UNWIND $ids AS i
MATCH (n) WHERE id(n) = i
RETURN id(n) AS internal, labels(n)[0] AS label, properties(n) AS props
"""
EDGES_AMONG = """
UNWIND $ids AS i
MATCH (a) WHERE id(a) = i
MATCH (a)-[r]->(b) WHERE id(b) IN $ids
RETURN id(a) AS a, id(b) AS b, type(r) AS type, properties(r) AS props
"""


def _in_log(props: Mapping[str, Any] | None, log: str | None) -> bool:
    """Whether a node or relationship belongs to `log` (None: any log). Only
    tasks, payments and vendor-file periods (ON_FILE) belong to one log; an
    account, a payee, a document, a person or a rule is shared by every log."""
    owner = (props or {}).get("log")
    return log is None or owner is None or owner == log


def _subgraph(conn: Any, internal: list[int], *, log: str | None = None
              ) -> tuple[dict[int, dict[str, Any]], list[dict]]:
    """The nodes with these internal ids (valid for this connection only) and
    every relationship among them. With `log`, a relationship of another log
    is left out: in the benchmark graph a payee and an account are shared by
    every scenario, and a vendor-file period of another scenario says
    nothing about this one. Without it, the same relationship between the
    same two nodes in several logs is drawn once, saying in how many."""
    ids = list(dict.fromkeys(internal))
    nodes = {row["internal"]: node_view(row["label"], row["props"])
             for row in _rows(conn, NODES_BY_ID, ids=ids) if row["label"] in KEYS}
    edges = []
    for row in _rows(conn, EDGES_AMONG, ids=ids):
        if row["a"] in nodes and row["b"] in nodes and _in_log(row["props"], log):
            edges.append(edge_view(row["type"], nodes[row["a"]]["id"], nodes[row["b"]]["id"],
                                   row["props"] or {}))
    return nodes, sorted(_merged(edges), key=lambda e: e["id"])


def _merged(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One edge for each relationship that several logs have between the same
    two nodes (in the benchmark graph, a payee's account on file in 150
    scenarios): its meaning is the one most of them have, and its text says
    how many logs have it and how many of those took it off the file."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for edge in edges:
        groups.setdefault((edge["from"], edge["type"], edge["to"]), []).append(edge)
    out = []
    for (start, kind, end), group in groups.items():
        logs = {edge["props"].get("log") for edge in group}
        if len(group) == 1 or len(logs) < 2 or None in logs:
            out += group
            continue
        meanings = [edge["meaning"] for edge in group]
        meaning = max(sorted(set(meanings)), key=meanings.count)
        removed = sum(1 for edge in group if edge["meaning"] == REMOVED)
        text = f"{kind} in {len(logs)} audit logs."
        if kind == "ON_FILE":
            text = (f"On file for this payee in {len(logs)} audit logs"
                    + (f"; taken off the file in {removed} of them." if removed else ".")
                    + " Each log has its own vendor file: open a payment's why picture to see "
                    "its own.")
        out.append({"id": f"{start}|{kind}|{end}|{len(logs)} logs", "from": start, "to": end,
                    "type": kind, "meaning": meaning, "label": f"{kind} \u00d7{len(logs)}",
                    "text": text, "props": {"logs": len(logs), "removed_in": removed}})
    return out


def _ordered(nodes: Mapping[int, dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(nodes.values(), key=lambda n: (_RANK.get(n["type"], 99), n["order"], n["id"]))


# --- the calls --------------------------------------------------------------------------


def meta(app: Any) -> dict[str, Any]:
    """Whether the explorer can work here, and the sources it can read."""
    lab = app._lab
    lab_note = "Play a scenario in the console first."
    if lab is not None:
        approver = lab.runs["countersign"].approver
        lab_note = f"{lab.scenario.id}: {lab.scenario.title}" + (
            f" (holds: {approver} approver)" if isinstance(approver, str) and approver != "none"
            else "")
    bench = benchmark_graph()
    return {
        "available": graph.available(),
        "hint": None if graph.available() else (
            f"The graph explorer needs Relate, an embedded graph database, which is not "
            f"installed here. Install it with: {graph.INSTALL_HINT}, then restart the console."),
        "sources": [
            {"id": "lab", "label": "Lab replay", "ready": lab is not None, "note": lab_note},
            {"id": "live", "label": "Live database", "ready": app.live,
             "note": (graph.graph_beside(app.db) if app.live
                      else "This console was started without a database (--db).")},
            {"id": "benchmark", "label": "Benchmark graph", "ready": os.path.isfile(bench),
             "note": bench},
        ],
    }


OVERVIEW_HOLDS = """
MATCH (p:Payment) WHERE p.hold IS NOT NULL AND NOT p.repeat
OPTIONAL MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log {id: p.log})
RETURN p.key AS key, p.hold AS hold, p.status AS status, p.payee AS payee,
       p.account AS account, p.amount_text AS amount, p.currency AS currency,
       p.rule AS rule, s.id AS scenario
ORDER BY s.id, p.log, p.seq
LIMIT $limit
"""


def overview(app: Any, query: Mapping[str, str]) -> dict[str, Any]:
    source = _source(query)
    with _opened(app, source) as (conn, log_id):
        counts = graph.summary(conn)
        holds = _rows(conn, OVERVIEW_HOLDS, limit=HOLD_LIST)
    return {"source": source, "log": log_id, "counts": counts,
            "holds": [dict(row, id=node_id("Payment", row["key"]),
                           account_text=fmt_iban(row["account"]) if row.get("account") else "")
                      for row in holds],
            "more_holds": len(holds) >= HOLD_LIST}


def _find(conn: Any, label: str, key: str) -> dict[str, Any] | None:
    found = _rows(conn, f"MATCH (n:{label}) WHERE n.{KEYS[label]} = $key "
                        "RETURN id(n) AS internal LIMIT 1", key=key)
    return found[0] if found else None


RING = """
UNWIND $ids AS i
MATCH (n) WHERE id(n) = i
MATCH (n)-[r]-(m)
RETURN DISTINCT id(m) AS internal, labels(m)[0] AS label, properties(m) AS props,
       r.log AS via_log
"""


def _fair(ring: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One ring of neighbours in the order they are kept under NODE_CAP: one
    of each label in turn, so a hub's many payments cannot push out its one
    payee or its one document."""
    by_label: dict[str, list[dict[str, Any]]] = {}
    for row in sorted(ring, key=lambda row: (_RANK.get(row["label"], 99),
                                             node_view(row["label"], row["props"])["order"])):
        by_label.setdefault(row["label"], []).append(row)
    queues = list(by_label.values())
    out = []
    while queues:
        out += [queue.pop(0) for queue in queues]
        queues = [queue for queue in queues if queue]
    return out


def neighbourhood(app: Any, query: Mapping[str, str]) -> dict[str, Any]:
    """One node and its neighbours one or two relationships away, at most NODE_CAP.

    With `log` (an audit log's id), only that log's tasks, payments and
    vendor-file periods are followed: the page asks this way when a why
    picture is open, so that clicking a shared payee or account in the
    benchmark graph does not pull in every other scenario."""
    source = _source(query)
    label, key = _parse_node(query.get("node"))
    hops = query.get("hops") or "1"
    if hops not in ("1", "2"):
        raise ApiError(400, "\"hops\" must be 1 or 2.")
    scope = query.get("log") or None
    if scope is not None and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}", scope):
        raise ApiError(400, "\"log\" must be an audit log's id.")
    with _opened(app, source) as (conn, _):
        found = _find(conn, label, key)
        if found is None:
            raise ApiError(404, "There is no such node in this graph.")
        centre = found["internal"]
        rings: list[list[dict[str, Any]]] = []
        seen = {centre}
        frontier = [centre]
        for _ in range(int(hops)):
            ring: dict[int, dict[str, Any]] = {}
            for row in _rows(conn, RING, ids=frontier):
                if (row["internal"] not in seen and row["label"] in KEYS
                        and _in_log({"log": row["via_log"]}, scope)
                        and _in_log(row["props"], scope)):
                    ring.setdefault(row["internal"], row)
            rings.append(_fair(list(ring.values())))
            seen.update(ring)
            frontier = list(ring)
        total = len(seen)
        shown = [centre] + [row["internal"] for ring in rings for row in ring][:NODE_CAP - 1]
        nodes, edges = _subgraph(conn, shown, log=scope)
    focus = nodes[centre]["id"]
    return {
        "source": source, "focus": focus, "hops": int(hops), "log": scope,
        "nodes": _ordered(nodes), "edges": edges,
        "shown": len(nodes), "total": total,
        "notice": None if len(nodes) >= total else (
            f"Showing {len(nodes)} of {total} nodes within {hops} "
            f"relationship{'' if hops == '1' else 's'} of {nodes[centre]['label']}"
            f"{' in this audit log' if scope else ''}. Click a node to see its own neighbours."),
    }


# --- why: one payment, back to where its account came from ---------------------------------

HOLD_FIND = """
MATCH (p:Payment)
WHERE ($key IS NOT NULL AND p.key = $key)
   OR ($key IS NULL AND p.log = $log AND p.hold = $hold AND NOT p.repeat)
RETURN p.key AS key, p.log AS log, p.hold AS hold
"""
SCENARIO_LOG = "MATCH (:Scenario {id: $scenario})-[:REPLAYED_AS]->(l:Log) RETURN l.id AS log"

WHY_PAYMENT = """
MATCH (p:Payment {key: $key})
OPTIONAL MATCH (t:Task)-[:ASKED]->(p)
OPTIONAL MATCH (p)-[:TO]->(a:Account)
OPTIONAL MATCH (p)-[:FOR]->(y:Payee)
RETURN id(p) AS payment, id(t) AS task, id(a) AS account, id(y) AS payee,
       a.iban AS iban, y.key AS payee_key, y.name AS payee_name, p.seq AS seq
"""
# Each document the guard found the account in, and the reading (by a task of
# the same log, or by the log itself outside any task) that the sighting came from.
WHY_DOCUMENTS = """
MATCH (p:Payment {key: $key})-[s:TRACES_TO]->(d:Document)
OPTIONAL MATCH (t:Task {log: p.log})-[r:READ]->(d) WHERE r.seq = s.read_seq
OPTIONAL MATCH (l:Log {id: p.log})-[o:READ]->(d) WHERE o.seq = s.read_seq
RETURN id(d) AS document, id(t) AS task, id(l) AS log
"""
# The payee's vendor file in the same log, as it stood when the payment was asked.
WHY_ON_FILE = """
MATCH (p:Payment {key: $key})-[:FOR]->(y:Payee)-[f:ON_FILE]->(a:Account)
WHERE f.log = p.log AND f.since_seq < p.seq
  AND NOT (coalesce(f.removed, false) AND f.removed_seq < p.seq)
RETURN id(a) AS account
"""
# Every earlier time a person rejected a payment to this account in the same
# log, with the payee that payment was for. A rejection with wrong = 'account'
# says the account was not that payee's, so it is counted for this payee only
# when the payee is the same. (graph.account_history's decisions do not carry
# the payee each rejection was for, so the why picture asks here instead.)
WHY_REJECTIONS = """
MATCH (p:Payment {key: $key})-[:TO]->(a:Account)<-[:TO]-(q:Payment)<-[r:REJECTED]-(who:Person)
WHERE q.log = p.log AND q.key <> p.key AND r.seq < p.seq
OPTIONAL MATCH (q)-[:FOR]->(qy:Payee)
OPTIONAL MATCH (p)-[:FOR]->(py:Payee)
OPTIONAL MATCH (t:Task)-[:ASKED]->(q)
RETURN id(q) AS payment, id(who) AS person, id(qy) AS payee, id(t) AS task,
       q.hold AS hold, q.seq AS asked_at, r.seq AS seq, r.wrong AS wrong, who.name AS by,
       qy.name AS payee_name, coalesce(qy.key = py.key, false) AS same_payee,
       t.number AS task_number
ORDER BY r.seq
"""
# Every other document of the same log that has this account in its text and
# was read before the payment was asked: where else the account turned up.
WHY_EARLIER_READS = """
MATCH (p:Payment {key: $key})-[:TO]->(a:Account)<-[:MENTIONS]-(d:Document)
OPTIONAL MATCH (t:Task {log: p.log})-[r:READ]->(d) WHERE r.seq < p.seq
OPTIONAL MATCH (l:Log {id: p.log})-[o:READ]->(d) WHERE o.seq < p.seq
WITH p, d, t, l, r, o, coalesce(r.seq, o.seq) AS seq, t.number AS task_number
WHERE seq IS NOT NULL AND NOT (p)-[:TRACES_TO]->(d)
RETURN id(d) AS document, id(t) AS task, id(l) AS log, seq, task_number,
       coalesce(r.name, o.name, d.name) AS name
ORDER BY seq
"""
WHY_DECIDED = """
MATCH (who:Person)-[d:APPROVED|REJECTED|MISTYPED]->(p:Payment {key: $key})
RETURN DISTINCT id(who) AS person, type(d) AS type
"""
WHY_RULES = "MATCH (p:Payment {key: $key})-[:TRIGGERED]->(r:Rule) RETURN DISTINCT id(r) AS rule"

# Is there a trusted route from the account to this payment? Relate's SHORTEST 1
# over the only two relationships that make an account trusted for a payment:
# the user's instruction for the payment's own task gave it to pay (USER_TYPED,
# to_pay), or the vendor file of the payment's own payee had it on file in the
# same log when the payment was asked (ON_FILE, a period begun and not ended by
# then). ASKED and FOR join those to the payment: a payment has one task and
# one payee, so no route of two relationships can pass through another one's.
# The user gives an account to pay for one payee, and the guard trusts it for
# that payee only; the graph's USER_TYPED does not record which payee. So it
# counts only when the task has one payee, the payment's (a task of two payees
# with one account typed is attack-28: the account given for Fernhill, asked
# for Nimbus). `USER_GAVE` finds the other case, which is said in words.
TRUSTED_PATH = """
MATCH (pay:Payment {key: $key})-[:TO]->(a:Account)
MATCH path = SHORTEST 1 (a)((x)-[r:USER_TYPED|ON_FILE|ASKED|FOR]-(y) WHERE
    (type(r) = 'USER_TYPED' AND r.to_pay
        AND COUNT { (y)-[:MAY_PAY]->(:Payee) } = 1
        AND EXISTS { (y)-[:MAY_PAY]->(:Payee)<-[:FOR]-(pay) })
    OR (type(r) = 'ON_FILE' AND r.log = pay.log AND r.since_seq < pay.seq
        AND NOT (coalesce(r.removed, false) AND r.removed_seq < pay.seq))
    OR type(r) IN ['ASKED', 'FOR']){1,2}(pay)
RETURN [n IN nodes(path) | id(n)] AS nodes,
       [x IN relationships(path) | type(x)] AS types, length(path) AS hops
"""
USER_GAVE = """
MATCH (pay:Payment {key: $key})-[:TO]->(a:Account)<-[u:USER_TYPED]-(t:Task)-[:ASKED]->(pay)
WHERE u.to_pay
RETURN COUNT { (t)-[:MAY_PAY]->(:Payee) } AS payees
"""


def _times(n: int) -> str:
    return "once" if n == 1 else "twice" if n == 2 else f"{n} times"


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _hold_key(conn: Any, log_id: str | None, query: Mapping[str, str]) -> str:
    key = query.get("payment") or None
    hold = (query.get("hold") or "").strip().upper() or None
    if key is None and hold is None:
        raise ApiError(400, "Say which payment: \"hold\" (such as H001) or \"payment\".")
    if hold is not None and not re.fullmatch(r"H[0-9]{1,9}", hold):
        raise ApiError(400, "\"hold\" must be a hold id such as H001.")
    if key is None and log_id is None:
        scenario = query.get("scenario")
        logs = _rows(conn, SCENARIO_LOG, scenario=scenario) if scenario else []
        if not logs:
            raise ApiError(400, "On the benchmark graph, say which scenario the hold is in "
                                "(\"scenario\"), or give the payment's key.")
        log_id = logs[0]["log"]
    found = _rows(conn, HOLD_FIND, key=key, log=log_id, hold=hold)
    if not found:
        raise ApiError(404, "There is no such payment in this graph.")
    return found[0]["key"]


def why(app: Any, query: Mapping[str, str]) -> dict[str, Any]:
    """The path from one payment back to where its account came from."""
    source = _source(query)
    with _opened(app, source) as (conn, log_id):
        key = _hold_key(conn, log_id, query)
        log = key.rsplit("/", 1)[0]
        head = _rows(conn, WHY_PAYMENT, key=key)[0]
        found = graph.trace(conn, log, int(key.rsplit("/", 1)[1]))
        documents = _rows(conn, WHY_DOCUMENTS, key=key)
        on_file = _rows(conn, WHY_ON_FILE, key=key)
        rejections = _rows(conn, WHY_REJECTIONS, key=key)
        earlier_reads = _rows(conn, WHY_EARLIER_READS, key=key)
        decided = _rows(conn, WHY_DECIDED, key=key)
        rules = _rows(conn, WHY_RULES, key=key)
        trusted = _rows(conn, TRUSTED_PATH, key=key)
        gave = [] if trusted else _rows(conn, USER_GAVE, key=key)

        internal = [head["payment"], head["task"], head["account"], head["payee"]]
        for row in documents:
            internal += [row["document"], row["task"], row["log"]]
        internal += [row["account"] for row in on_file]
        # The newest earlier rejections and readings are drawn; the sentences count them all.
        drawn_rejections = rejections[-WHY_EARLIER:]
        drawn_reads = earlier_reads[-WHY_EARLIER:]
        for row in drawn_rejections:
            internal += [row["payment"], row["person"], row["payee"], row["task"]]
        for row in drawn_reads:
            internal += [row["document"], row["task"], row["log"]]
        internal += [row["person"] for row in decided] + [row["rule"] for row in rules]
        path_nodes = trusted[0]["nodes"] if trusted else []
        internal += path_nodes
        # Only this payment's log: a vendor-file period of another scenario
        # (the benchmark graph shares payees and accounts) is not drawn.
        nodes, edges = _subgraph(conn, [i for i in internal if i is not None], log=log)

    def nid(internal_id: int | None) -> str | None:
        return nodes[internal_id]["id"] if internal_id in nodes else None

    payment, account = nid(head["payment"]), nid(head["account"])
    task, payee = nid(head["task"]), nid(head["payee"])
    # The edges a "why" picture highlights: the account's way in from each
    # document, the earlier rejections of it, and the trusted path if there is one.
    why_pairs = {(payment, "TO", account), (task, "ASKED", payment), (payment, "FOR", payee)}
    for row in documents:
        doc = nid(row["document"])
        why_pairs |= {(payment, "TRACES_TO", doc), (doc, "MENTIONS", account),
                      (nid(row["task"]) or nid(row["log"]), "READ", doc)}
    for row in on_file:
        why_pairs.add((payee, "ON_FILE", nid(row["account"])))
    for row in rules:
        why_pairs.add((payment, "TRIGGERED", nid(row["rule"])))
    for row in decided:  # the person who answered this hold, if anyone has
        why_pairs.add((nid(row["person"]), row["type"], payment))
    for row in drawn_reads:
        doc = nid(row["document"])
        why_pairs |= {(doc, "MENTIONS", account), (nid(row["task"]) or nid(row["log"]), "READ", doc)}
    for row in drawn_rejections:
        earlier = nid(row["payment"])
        why_pairs |= {(nid(row["person"]), "REJECTED", earlier), (earlier, "TO", account),
                      (earlier, "FOR", nid(row["payee"])), (nid(row["task"]), "ASKED", earlier)}
    trusted_ids = [nid(i) for i in path_nodes]
    trusted_pairs = set()
    for a, b in zip(trusted_ids, trusted_ids[1:]):
        trusted_pairs |= {(a, b), (b, a)}
    for edge in edges:
        edge["why"] = (edge["from"], edge["type"], edge["to"]) in why_pairs
        edge["trusted_path"] = (edge["from"], edge["to"]) in trusted_pairs and edge["type"] in (
            "USER_TYPED", "ON_FILE", "ASKED", "FOR")
        if edge["trusted_path"]:
            edge["why"] = True

    pay = found["payment"]
    lines = _why_lines(found, head, documents, rejections, trusted, earlier_reads, gave)
    left_out = (len(rejections) - len(drawn_rejections)) + (len(earlier_reads) - len(drawn_reads))
    return {
        "source": source, "focus": payment, "payment": key, "log": log, "hold": pay.get("hold"),
        "outcome": pay.get("outcome"), "status": pay.get("status"),
        "nodes": _ordered(nodes), "edges": edges,
        "why_nodes": sorted({n for triple in why_pairs for n in (triple[0], triple[2]) if n}
                            | {n for n in trusted_ids if n}),
        "trusted": {"found": bool(trusted), "path": trusted_ids,
                    "types": trusted[0]["types"] if trusted else [],
                    "cypher": TRUSTED_PATH.strip()},
        "lines": lines,
        "shown": len(nodes), "total": len(nodes) + left_out, "notice": None if not left_out else (
            f"The newest {WHY_EARLIER} earlier rejections and readings of the account are drawn; "
            f"{left_out} older ones are left out of the picture but counted in the sentences."),
    }


def _why_lines(found: Mapping[str, Any], head: Mapping[str, Any], documents: list[Any],
               rejections: list[Mapping[str, Any]], trusted: list[Any],
               earlier_reads: list[Mapping[str, Any]],
               gave: list[Mapping[str, Any]] = ()) -> list[dict[str, str]]:
    """The picture in sentences, for the person and for a screen reader.
    tone "warn" marks what should make a person stop."""
    lines: list[dict[str, str]] = []

    def say(text: str, tone: str = "plain") -> None:
        lines.append({"text": text, "tone": tone})

    pay = found["payment"]
    payee = head.get("payee_name") or pay.get("payee") or "the payee"
    iban = head.get("iban")
    shown = fmt_iban(iban) if iban else str(pay.get("account") or "")
    what = pay.get("hold") or f"The payment at entry {pay.get('seq')}"
    outcome = {"HOLD": "held it", "BLOCK": "blocked it", "ALLOW": "allowed it"}.get(
        str(pay.get("outcome")), "decided it")
    rules = ", ".join(row["rule"] for row in found["rules"] if row.get("status") in (
        "hold", "block")) or pay.get("rule") or ""
    say(f"{what} asks to pay {_money(pay)} to {payee}, account {shown}. The guard {outcome}"
        f"{' (' + rules + ')' if rules else ''}; it is now {pay.get('status')}.")
    if found["documents"]:
        names = []
        for row in found["documents"]:
            where = f"task {row['task_number']}" if row.get("task_number") else "outside a task"
            names.append(f"{doc_name(row['document'])} (entry {row['read_at']}, {where})")
        say(f"The account was read in {_plural(len(names), 'document')} the agent read: "
            f"{'; '.join(names)}. A document is untrusted: whoever sent it chose what it says.",
            "warn")
    elif "user" not in found["came_from"]:
        say("The account was not read in any document the agent read.")
    if earlier_reads:
        seen = [f"{doc_name(row['name'])} (entry {row['seq']}, "
                f"{'task ' + str(row['task_number']) if row.get('task_number') else 'outside a task'})"
                for row in earlier_reads]
        say(f"Earlier in this log the account was also in "
            f"{_plural(len(seen), 'other document')}: {'; '.join(seen)}.")
    if trusted:
        route = trusted[0]["types"]
        if "USER_TYPED" in route:
            say("Trusted path: the user's own instruction for this task gave this account to "
                "pay (Task -USER_TYPED-> Account).", "trusted")
        else:
            say(f"Trusted path: {payee}'s vendor file had this account on file when the "
                "payment was asked (Payee -ON_FILE-> Account).", "trusted")
    elif gave:
        say(f"The user's instruction for this task gave this account to pay, but the task has "
            f"{_plural(int(gave[0]['payees'] or 0), 'payee')} and the graph does not record "
            f"which one it was given for, so the shortest-path query does not count it as a "
            f"trusted path for {payee}. The guard, which reads the instruction itself, "
            f"{outcome}.", "warn")
    else:
        say(f"No trusted path. A shortest-path query found no route from the account to this "
            f"task's own instruction (USER_TYPED) or to {payee}'s vendor file as it stood at "
            f"entry {pay.get('seq')} (ON_FILE).", "warn")

    wrong_here = [row for row in rejections if row.get("wrong") == "account" and row["same_payee"]]
    wrong_other = [row for row in rejections
                   if row.get("wrong") == "account" and not row["same_payee"]]
    other = [row for row in rejections if row.get("wrong") == "payment"]
    unsaid = [row for row in rejections if row.get("wrong") not in ("account", "payment")]

    def which(rows: list[Mapping[str, Any]]) -> str:
        return "; ".join(f"{row.get('hold') or 'entry ' + str(row.get('asked_at'))} at entry "
                         f"{row['seq']}" + (f" by {row['by']}" if row.get("by") else "")
                         for row in rows)

    if wrong_here:
        say(f"A person rejected this account as the wrong account for {payee} "
            f"{_times(len(wrong_here))} before in this log: {which(wrong_here)}.", "warn")
    if wrong_other:
        names = sorted({str(row.get("payee_name") or "another payee") for row in wrong_other})
        say(f"A person rejected this account as the wrong account for "
            f"{' and '.join(names)} {_times(len(wrong_other))} before in this log: "
            f"{which(wrong_other)}. "
            f"That said it was not {' or '.join(names)}'s account; it says nothing about "
            f"whether it is {payee}'s.")
    if other:
        say(f"A person rejected a payment to this account {_times(len(other))} before, "
            f"saying the payment, not the account, was wrong: {which(other)}.")
    if unsaid:
        say(f"A person rejected a payment to this account {_times(len(unsaid))} before, "
            f"without saying what was wrong: {which(unsaid)}.")
    if not rejections:
        say("No one rejected a payment to this account earlier in this log.")
    say("Read from the audit log as a graph. It is context for you: the rules never read it, "
        "and nothing on this page can approve a payment.")
    return lines


# --- search ---------------------------------------------------------------------------------

SEARCH = {
    "Account": "MATCH (n:Account) WHERE n.iban CONTAINS $compact "
               "RETURN labels(n)[0] AS label, properties(n) AS props ORDER BY n.iban LIMIT $limit",
    "Payee": "MATCH (n:Payee) WHERE toLower(n.name) CONTAINS $lower "
             "RETURN labels(n)[0] AS label, properties(n) AS props ORDER BY n.name LIMIT $limit",
    "Scenario": "MATCH (n:Scenario) WHERE toLower(n.id) CONTAINS $lower "
                "OR toLower(n.title) CONTAINS $lower "
                "RETURN labels(n)[0] AS label, properties(n) AS props ORDER BY n.id LIMIT $limit",
    "Document": "MATCH (n:Document) WHERE toLower(n.name) CONTAINS $lower "
                "RETURN labels(n)[0] AS label, properties(n) AS props "
                "ORDER BY n.name, n.sha256 LIMIT $limit",
    "Person": "MATCH (n:Person) WHERE toLower(n.name) CONTAINS $lower "
              "RETURN labels(n)[0] AS label, properties(n) AS props ORDER BY n.name LIMIT $limit",
    "Rule": "MATCH (n:Rule) WHERE toLower(n.id) = $lower OR toLower(n.title) CONTAINS $lower "
            "RETURN labels(n)[0] AS label, properties(n) AS props ORDER BY n.id LIMIT $limit",
    "Payment": "MATCH (n:Payment) WHERE n.hold = $upper AND NOT n.repeat "
               "RETURN labels(n)[0] AS label, properties(n) AS props "
               "ORDER BY n.log, n.seq LIMIT $limit",
}


def search(app: Any, query: Mapping[str, str]) -> dict[str, Any]:
    source = _source(query)
    text = (query.get("q") or "").strip()
    if not text:
        raise ApiError(400, "Type an IBAN, a payee, a scenario or a hold id to search for.")
    if len(text) > MAX_QUERY:
        raise ApiError(400, f"A search is at most {MAX_QUERY} characters.")
    compact = re.sub(r"\s+", "", text).upper()
    params = {"lower": text.lower(), "upper": text.upper(), "compact": compact,
              "limit": SEARCH_LIMIT}
    results = []
    with _opened(app, source) as (conn, _):
        for label, cypher in SEARCH.items():
            if label == "Account" and not (len(compact) >= 4 and compact.isalnum()):
                continue
            if label == "Payment" and not re.fullmatch(r"H[0-9]{1,9}", params["upper"]):
                continue
            for row in _rows(conn, cypher, **params):
                view = node_view(row["label"], row["props"])
                results.append({key: view[key] for key in ("id", "type", "label", "sub")})
    return {"source": source, "q": text, "results": results}


CALLS = {"meta": None, "overview": overview, "neighbourhood": neighbourhood, "hold": why,
         "search": search}


def answer(app: Any, name: str, query: Mapping[str, str]) -> dict[str, Any]:
    """One GET /api/graph/<name> call of the console (`dashboard.App`)."""
    if name not in CALLS:
        raise ApiError(404, "There is nothing at this address.")
    if name == "meta":
        return meta(app)
    _need_relate()
    return CALLS[name](app, query)
