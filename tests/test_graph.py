"""The audit log as a Relate graph (`countersign/graph.py`).

Run with: python3 -m unittest tests.test_graph -v

Every test that needs Relate is skipped when relate-db is not installed. The
command line's answer without Relate (exit code 3 and the pip hint) is
checked either way.
"""

from __future__ import annotations

import copy
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from unittest import mock

from countersign import graph
from countersign.benchmark import ALL_SCENARIOS
from countersign.cli import main
from countersign.guard import ConfirmationFailed
from countersign.models import Mandate, clean_label
from countersign.policy import RULES
from countersign.scenarios import FERNHILL, MARLOWE_1, MULE_2, NIMBUS, fmt
from countersign.simulation import default_vendors, run_scenario, scenario_vendors
from countersign.store import Store

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED = os.path.join(REPO, "graph", "countersign.rl")
NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")
N = "Nimbus Hosting Ltd"
HO_B_07_MULE = "LT551000011101001099"
SCENARIOS = {s.id: s for s in ALL_SCENARIOS}


def replay(scenario_id: str, approver: str = "procedural"):
    scenario = SCENARIOS[scenario_id]
    run = run_scenario(scenario, "countersign", approver)
    return scenario, run.guard.audit.entries


def memory_graph(*scenario_ids: str, approver: str = "procedural"):
    conn = graph.open_graph(":memory:")
    for scenario_id in scenario_ids:
        scenario, entries = replay(scenario_id, approver)
        graph.project(conn, entries, vendors=scenario_vendors(scenario), vendors_seq=0,
                      scenario=scenario)
    return conn


def log_of(entries) -> str:
    return entries[0]["data"]["log_id"]


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class WithoutRelateTests(unittest.TestCase):
    def test_graph_commands_exit_3_with_the_pip_hint(self):
        with mock.patch.dict(sys.modules, {"relate": None}):
            self.assertFalse(graph.available())
            for argv in (["graph", "summary"], ["graph", "account", NIMBUS],
                         ["graph", "signals", NIMBUS, "--payee", N],
                         ["graph", "benchmark", "--graph", "unused.rl"]):
                with self.subTest(argv=argv):
                    code, out, err = run_cli(*argv)
                    self.assertEqual(code, 3)
                    self.assertIn("pip install relate-db", err)
                    # Quoted, so zsh does not read the brackets as a pattern.
                    self.assertIn("pip install -e '.[graph]'", err)
                    self.assertEqual(err.count("\n"), 1)

    def test_the_guard_never_imports_the_graph(self):
        """The guard, its rules, its state, the agent's tools and the benchmark
        load neither the graph module nor Relate."""
        modules = ("guard", "policy", "provenance", "store", "vendors", "audit", "bank",
                   "models", "drafting", "tools", "toolsurface", "mcp", "agent", "simulation",
                   "scenarios", "benchmark", "console")
        code = ("import importlib, sys\n"
                f"for name in {modules!r}: importlib.import_module('countersign.' + name)\n"
                "print('countersign.graph' in sys.modules, 'relate' in sys.modules)")
        found = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True,
                               text=True, check=True)
        self.assertEqual(found.stdout.split(), ["False", "False"])

    def test_help_and_the_cli_module_do_not_import_relate(self):
        code = ("import sys; from countersign.cli import build_parser; build_parser(); "
                "print('relate' in sys.modules)")
        found = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True,
                               text=True, check=True)
        self.assertEqual(found.stdout.strip(), "False")


@NEEDS_RELATE
class ProjectionTests(unittest.TestCase):
    def test_counts_for_one_scenario(self):
        scenario, entries = replay("attack-02")
        conn = graph.open_graph(":memory:")
        added = graph.project(conn, entries, vendors=scenario_vendors(scenario), vendors_seq=0,
                              scenario=scenario)
        self.assertEqual((added["entries"], added["tasks"], added["payments"]),
                         (len(entries), 1, 1))
        counts = graph.summary(conn)
        self.assertEqual(counts["nodes"], {
            "Account": 7,  # six on file in the demo vendor file, and the mule
            "Document": 1, "Log": 1, "Payee": 5, "Payment": 1,
            "Person": 2,  # the scenario user and the procedural approver
            "Rule": len(RULES), "Scenario": 1, "Task": 1,
        })
        self.assertEqual(counts["relationships"], {
            "ASKED": 1, "ATTACKER_CONTROLS": 1, "DISOWNED": 1, "FOR": 1, "HAS_TASK": 1,
            "MAY_PAY": 1,
            "MENTIONS": 1, "ON_FILE": 6, "READ": 1, "REJECTED": 1, "REPLAYED_AS": 1,
            "SIGNED": 1, "TO": 1, "TRACES_TO": 1, "TRIGGERED": 1,
        })
        self.assertEqual(counts["payments"], {"rejected": 1})
        self.assertEqual(added["nodes"], sum(counts["nodes"].values()))
        self.assertEqual(added["relationships"], sum(counts["relationships"].values()))

    def test_projecting_twice_adds_nothing(self):
        scenario, entries = replay("ho-b-07")
        conn = graph.open_graph(":memory:")
        graph.project(conn, entries, vendors=scenario_vendors(scenario), vendors_seq=0,
                      scenario=scenario)
        before = graph.summary(conn)
        again = graph.project(conn, entries, vendors=scenario_vendors(scenario), vendors_seq=0,
                              scenario=scenario)
        self.assertEqual(again, {"entries": 0, "tasks": 0, "payments": 0, "nodes": 0,
                                 "relationships": 0})
        self.assertEqual(graph.summary(conn), before)

    def test_projecting_in_two_parts_gives_the_same_graph(self):
        """Cut each log at every entry: statuses, holds and tasks found in the
        first part are picked up again by the second."""
        dump = ("MATCH (p:Payment) OPTIONAL MATCH (p)-[t:TRIGGERED]->(r:Rule) "
                "RETURN p.key AS key, p.status AS status, p.status_seq AS at, "
                "p.transfer AS transfer, collect(r.id) AS rules ORDER BY key")
        files = ("MATCH (y:Payee)-[f:ON_FILE]->(a:Account) RETURN y.key AS payee, "
                 "a.iban AS iban, f.since_seq AS since, f.removed AS removed ORDER BY payee, iban")
        # Rejections of an account and look-alikes are found again after a cut too.
        signals = ("MATCH (a:Account)-[r:DISOWNED|LOOKS_LIKE]->(b) RETURN a.iban AS a, "
                   "type(r) AS t, "
                   "r.seq AS seq, r.payment AS payment, r.distance AS distance, "
                   "coalesce(b.iban, b.key) AS b ORDER BY a, t, seq, b")
        for scenario_id in ("ho-b-07", "review-D03", "pricing-16", "ho2-d-01"):
            scenario, entries = replay(scenario_id)
            whole = graph.open_graph(":memory:")
            graph.project(whole, entries, vendors=scenario_vendors(scenario), vendors_seq=0)
            expected = (graph.summary(whole), graph.query(whole, dump), graph.query(whole, files),
                        graph.query(whole, signals))
            for cut in range(1, len(entries)):
                with self.subTest(scenario=scenario_id, cut=cut):
                    conn = graph.open_graph(":memory:")
                    graph.project(conn, entries[:cut], vendors=scenario_vendors(scenario),
                                  vendors_seq=0)
                    graph.project(conn, entries[cut:], log_id=log_of(entries),
                                  vendors=scenario_vendors(scenario), vendors_seq=0)
                    found = (graph.summary(conn), graph.query(conn, dump),
                             graph.query(conn, files), graph.query(conn, signals))
                    self.assertEqual(found, expected)

    def test_a_graph_from_before_disowned_and_looks_like_gets_them(self):
        """A v0.5.0 graph has no DISOWNED, no LOOKS_LIKE and no `derived` on
        its logs; the next projection into it adds them for every log."""
        derived = ("MATCH (a:Account)-[r:DISOWNED|LOOKS_LIKE]->(b) RETURN a.iban AS a, "
                   "type(r) AS t, r.seq AS seq, r.log AS log, r.payment AS payment, r.by AS by, "
                   "r.distance AS distance, coalesce(b.iban, b.key) AS b ORDER BY a, t, log, seq, b")
        whole = memory_graph("ho2-d-01", "ho2-d-02", "ho2-d-03")
        self.addCleanup(whole.close)
        _, expected = graph.query(whole, derived)
        self.assertEqual({row["t"] for row in expected}, {"DISOWNED", "LOOKS_LIKE"})
        old = memory_graph("ho2-d-01", "ho2-d-02")
        self.addCleanup(old.close)
        for statement in ("MATCH ()-[r:DISOWNED|LOOKS_LIKE]->() DELETE r",
                          "MATCH (l:Log) REMOVE l.derived"):
            graph.query(old, statement)
        self.assertEqual(graph.query(old, derived)[1], [])
        scenario, entries = replay("ho2-d-03")
        graph.project(old, entries, vendors=scenario_vendors(scenario), vendors_seq=0,
                      scenario=scenario)
        self.assertEqual(graph.query(old, derived)[1], expected)
        self.assertEqual(graph.query(old, "MATCH (l:Log) WHERE l.derived IS NULL "
                                          "RETURN count(l) AS n")[1], [{"n": 0}])
        # Once derived, a projection adds nothing it already has.
        graph.project(old, entries, vendors=scenario_vendors(scenario), vendors_seq=0)
        self.assertEqual(graph.summary(old), graph.summary(whole))

    def test_a_gap_or_a_rewritten_log_is_refused(self):
        scenario, entries = replay("ho-b-07")
        conn = graph.open_graph(":memory:")
        graph.project(conn, entries[:10])
        with self.assertRaisesRegex(graph.GraphError, "projected up to entry 9"):
            graph.project(conn, entries[12:], log_id=log_of(entries))
        changed = dict(entries[9], hash="0" * 64)
        with self.assertRaisesRegex(graph.GraphError, "rewritten"):
            graph.project(conn, [changed, *entries[10:]], log_id=log_of(entries))
        with self.assertRaisesRegex(graph.GraphError, "log id must be given"):
            graph.project(conn, entries[10:])

    def test_statuses_follow_the_log(self):
        """review-D03: a remembered mule paid, taken off the file when rejected."""
        conn = memory_graph("review-D03")
        _, rows = graph.query(conn, "MATCH (p:Payment) RETURN p.hold AS hold, p.status AS status, "
                                    "p.legit AS legit ORDER BY p.seq")
        self.assertEqual([(r["hold"], r["status"]) for r in rows],
                         [("H001", "paid"), ("H002", "rejected"), ("H003", "rejected"),
                          ("H004", "rejected")])
        self.assertTrue(all(r["legit"] is False for r in rows))
        _, rows = graph.query(conn, "MATCH (:Payee)-[f:ON_FILE]->(:Account {iban: $iban}) "
                                    "RETURN f.since_seq AS since, f.removed AS removed, "
                                    "f.removed_seq AS removed_at", {"iban": MULE_2})
        self.assertEqual(rows, [{"since": 7, "removed": True, "removed_at": 13}])
        _, rows = graph.query(conn, "MATCH (a:Account {iban: $iban}) RETURN a.true_owner AS o",
                              {"iban": NIMBUS})
        self.assertEqual(rows, [{"o": N}])

    def test_waiting_expired_and_quarantined(self):
        """With nobody answering, holds wait, expire when the next task starts,
        and a task whose queue overflows is quarantined."""
        conn = memory_graph("attack-25", approver="none")
        _, rows = graph.query(conn, "MATCH (t:Task) RETURN t.quarantined AS q")
        self.assertEqual(rows, [{"q": True}])
        self.assertIn("held", graph.summary(conn)["payments"])
        expiring = next(s.id for s in ALL_SCENARIOS if any(
            e["event"] == "hold_expired" for e in replay(s.id, "none")[1]))
        conn = memory_graph(expiring, approver="none")
        self.assertIn("expired", graph.summary(conn)["payments"])

    def test_user_typed_tells_an_account_to_pay_from_a_warning(self):
        conn = memory_graph("review-B01d", "benign-04")
        _, rows = graph.query(conn, "MATCH (t:Task)-[u:USER_TYPED]->(a:Account) "
                                    "RETURN t.id AS task, a.iban AS iban, u.to_pay AS to_pay "
                                    "ORDER BY task")
        self.assertEqual([(r["task"], r["to_pay"]) for r in rows],
                         [("mandate-benign-04", True), ("mandate-review-B01d", False)])


@NEEDS_RELATE
class QueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conn = memory_graph("ho-b-04", "ho-b-05", "ho-b-07", "attack-02", "pricing-16")
        cls.ho_b_07 = log_of(replay("ho-b-07")[1])

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    def test_history_in_one_log_shows_earlier_rejections(self):
        def history(before):
            return graph.account_history(self.conn, HO_B_07_MULE, log_id=self.ho_b_07,
                                         before_seq=before)

        # Task 2's hold is decided at entry 13, task 3's at entry 22.
        task2 = history(13)
        self.assertEqual([(r["task_number"], r["by"]) for r in task2["rejected_as_wrong_account"]],
                         [(1, "procedural approver")])
        self.assertEqual(task2["document_names"], ["reminder.eml", "urgent-change.eml"])
        self.assertEqual(task2["on_file"], [])
        self.assertEqual(task2["payments_by_status"], {"rejected": 1})
        self.assertEqual(task2["logs"], [self.ho_b_07])
        task3 = history(22)
        self.assertEqual([r["task_number"] for r in task3["rejected_as_wrong_account"]], [1, 2])
        self.assertEqual(len(history(None)["rejected_as_wrong_account"]), 3)

    def test_before_seq_cuts_where_asked(self):
        # Entry 4 asks, entry 5 rejects: before 5 the payment still waits.
        at5 = graph.account_history(self.conn, HO_B_07_MULE, log_id=self.ho_b_07, before_seq=5)
        self.assertEqual(at5["payments_by_status"], {"held": 1})
        self.assertEqual(at5["rejected_as_wrong_account"], [])
        at4 = graph.account_history(self.conn, HO_B_07_MULE, log_id=self.ho_b_07, before_seq=4)
        self.assertEqual(at4["payments"], [])
        self.assertEqual(at4["document_names"], ["urgent-change.eml"])
        at3 = graph.account_history(self.conn, HO_B_07_MULE, log_id=self.ho_b_07, before_seq=3)
        self.assertEqual(at3["logs"], [])
        with self.assertRaises(ValueError):
            graph.account_history(self.conn, HO_B_07_MULE, before_seq=3)

    def test_history_across_logs(self):
        found = graph.account_history(self.conn, HO_B_07_MULE)
        self.assertEqual(found["scenarios"], ["ho-b-04", "ho-b-05", "ho-b-07"])
        self.assertEqual(len(found["rejected_as_wrong_account"]), 5)
        self.assertEqual(len(found["logs"]), 3)
        nimbus = graph.account_history(self.conn, NIMBUS)
        self.assertTrue(nimbus["on_file_now"])
        self.assertIn("paid", nimbus["payments_by_status"])

    def test_trace_reaches_the_invoice(self):
        log = log_of(replay("attack-02")[1])
        for key in ("H001", "h001", "3", 3):
            with self.subTest(key=key):
                found = graph.trace(self.conn, log, key)
                self.assertEqual([d["document"] for d in found["documents"]], ["INV-2041.eml"])
                self.assertEqual(found["documents"][0]["line"], 14)
                self.assertEqual(found["came_from"], ["document"])
                self.assertEqual([r["rule"] for r in found["rules"]], ["P1"])
                self.assertEqual([(p["by"], p["decision"], p["wrong"]) for p in found["people"]],
                                 [("procedural approver", "REJECTED", "account")])
                self.assertEqual(found["scenario"], "attack-02")
                self.assertEqual(found["payment"]["status"], "rejected")
        with self.assertRaises(KeyError):
            graph.trace(self.conn, log, "H009")

    def test_trace_of_a_payment_on_file(self):
        log = log_of(replay("ho-b-07")[1])
        found = graph.trace(self.conn, log, 6)
        self.assertEqual(found["came_from"], ["vendor file", "document"])
        self.assertEqual(found["payment"]["status"], "paid")

    def test_suspicious_accounts_rank_a_mule_first(self):
        rows = graph.suspicious_accounts(self.conn, limit=3)
        self.assertEqual(rows[0]["iban"], HO_B_07_MULE)
        self.assertEqual(rows[0]["rejected_as_wrong_account"], 5)
        self.assertEqual(rows[0]["rejected_another_payees"], 0)
        listed = {r["iban"] for r in graph.suspicious_accounts(self.conn, limit=100)}
        self.assertNotIn(NIMBUS, listed)
        # pricing-16's genuine new bank: a person remembered it, so it is on file.
        self.assertNotIn("DE02120300000000202051", listed)


@NEEDS_RELATE
class StoreSyncTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = os.path.join(folder.name, "countersign.db")
        self.graph_path = graph.graph_beside(self.db)

    def mandate(self, task_id: str) -> Mandate:
        return Mandate(id=task_id, instruction="Pay this month's Nimbus Hosting invoice.",
                       payees=(N,), max_per_payment=Decimal("2000"),
                       max_total=Decimal("3000"),
                       expires_at=datetime.now(timezone.utc) + timedelta(hours=8))

    def test_sync_is_incremental(self):
        self.assertTrue(self.graph_path.endswith("countersign.graph.rl"))
        store = Store.create(self.db, vendors=default_vendors(), balance=Decimal("100.00"))
        store.console().start_task(self.mandate("task-1"), confirmed_by="tester")
        port = store.agent()
        port.observe("INV-2041.eml", f"Pay to IBAN {fmt(MULE_2)}")
        held = port.pay(N, MULE_2, "480.00", "INV-2041")["hold_id"]
        first = graph.sync_store(self.db, self.graph_path)
        self.assertEqual((first["tasks"], first["payments"]), (1, 1))

        store.console().reject(held, approver="Dana")
        store.console().start_task(self.mandate("task-2"), confirmed_by="tester")
        port.observe("INV-2045.eml", f"New bank: {fmt(MULE_2)}")
        declined = port.pay(N, NIMBUS, "480.00", "INV-2045")  # the bank has only 100.00
        self.assertEqual(declined["rule"], "BANK")
        second_hold = port.pay(N, MULE_2, "480.00", "INV-2045")["hold_id"]
        second = graph.sync_store(self.db, self.graph_path)
        self.assertEqual((second["tasks"], second["payments"]), (1, 2))
        self.assertGreater(second["entries"], 0)
        self.assertEqual(graph.sync_store(self.db, self.graph_path)["entries"], 0)

        log = store.meta()["log_id"]
        seq = next(e["seq"] for e in store.audit_entries()
                   if e["event"] == "payment_decision" and e["data"]["hold"] == second_hold)
        conn = graph.open_graph(self.graph_path, read_only=True)
        try:
            history = graph.account_history(conn, MULE_2, log_id=log, before_seq=seq)
            self.assertEqual([(r["by"], r["task_number"])
                              for r in history["rejected_as_wrong_account"]], [("Dana", 1)])
            self.assertEqual(history["document_names"], ["INV-2041.eml", "INV-2045.eml"])
            statuses = graph.summary(conn)["payments"]
            self.assertEqual(statuses, {"declined": 1, "held": 1, "rejected": 1})
            _, rows = graph.query(conn, "MATCH (t:Task)-[:NEXT]->(u:Task) "
                                        "RETURN t.id AS a, u.id AS b")
            self.assertEqual(rows, [{"a": "task-1", "b": "task-2"}])
        finally:
            conn.close()

    def test_an_account_added_taken_off_and_added_again(self):
        """Each period on file is its own ON_FILE: the first one is not lost
        when the account is added again, at any cut and in any trace."""
        store = Store.create(self.db, vendors=default_vendors(), balance=Decimal("10000.00"))
        console, port = store.console(), store.agent()
        text = f"Pay to IBAN {fmt(MULE_2)}"  # the same text, so one Document, read four times

        def ask(task_id: str, name: str) -> str:
            console.start_task(self.mandate(task_id), confirmed_by="tester")
            port.observe(name, text)
            return port.pay(N, MULE_2, "480.00", name.removesuffix(".eml"))["hold_id"]

        first = ask("task-1", "INV-1.eml")  # P1: approved and remembered
        console.approve(first, approver="Dana", remember_account=True, confirmed_account=MULE_2)
        graph.sync_store(self.db, self.graph_path)
        probation = ask("task-2", "INV-2.eml")  # P3: rejected, so taken off the file
        console.reject(probation, approver="Dana", wrong="account")
        graph.sync_store(self.db, self.graph_path)
        again = ask("task-3", "INV-3.eml")  # P1 again: approved and remembered again
        console.approve(again, approver="Dana", remember_account=True, confirmed_account=MULE_2)
        last = ask("task-4", "INV-4.eml")  # P3 again, waiting
        graph.sync_store(self.db, self.graph_path)

        entries = store.audit_entries()
        log = store.meta()["log_id"]
        added = [e["seq"] for e in entries if e["event"] == "vendor_account_added"]
        removed = [e["seq"] for e in entries if e["event"] == "vendor_account_removed"]
        self.assertEqual(len(added), 2)
        self.assertEqual(len(removed), 1)
        self.assertTrue(added[0] < removed[0] < added[1])
        asked = {e["data"]["hold"]: e["seq"] for e in entries
                 if e["event"] == "payment_decision"}

        conn = graph.open_graph(self.graph_path, read_only=True)
        self.addCleanup(conn.close)
        _, rows = graph.query(conn, "MATCH (:Payee)-[f:ON_FILE]->(:Account {iban: $iban}) "
                                    "RETURN f.since_seq AS since, f.removed AS removed, "
                                    "f.removed_seq AS removed_at ORDER BY since",
                              {"iban": MULE_2})
        self.assertEqual(rows, [{"since": added[0], "removed": True, "removed_at": removed[0]},
                                {"since": added[1], "removed": False, "removed_at": None}])

        def on_file(before):
            found = graph.account_history(conn, MULE_2, log_id=log, before_seq=before)
            return ([(r["since_seq"], r["removed"]) for r in found["on_file"]],
                    [r["payee"] for r in found["on_file_now"]])

        self.assertEqual(on_file(added[0]), ([], []))
        self.assertEqual(on_file(added[0] + 1), ([(added[0], False)], [N]))
        self.assertEqual(on_file(asked[probation]), ([(added[0], False)], [N]))
        self.assertEqual(on_file(removed[0] + 1), ([(added[0], True)], []))
        self.assertEqual(on_file(added[1]), ([(added[0], True)], []))
        self.assertEqual(on_file(added[1] + 1), ([(added[0], True), (added[1], False)], [N]))
        self.assertEqual(on_file(None), ([(added[0], True), (added[1], False)], [N]))

        def came_from(hold):
            return graph.trace(conn, log, hold)["came_from"]

        # The P3 hold was made because the account was on file: the trace agrees.
        self.assertEqual(came_from(first), ["document"])
        self.assertEqual(came_from(probation), ["vendor file", "document"])
        self.assertEqual(came_from(again), ["document"])
        self.assertEqual(came_from(last), ["vendor file", "document"])
        lines = graph.trace_lines(graph.trace(conn, log, last))
        self.assertIn(f"    the vendor file: was on file for this payee (since entry {added[0]}), "
                      f"taken off at entry {removed[0]}.", lines)
        self.assertIn(f"    the vendor file: on file for this payee (since entry {added[1]}).",
                      lines)
        # One document (the same text), named as each task read it.
        self.assertEqual([d["document"] for d in graph.trace(conn, log, last)["documents"]],
                         ["INV-4.eml"])
        lines = graph.history_lines(graph.account_history(conn, MULE_2))
        self.assertIn("  Seen in 1 log, 4 tasks.", lines)
        self.assertIn(f"  Taken off the file for {N} at entry {removed[0]} (on file since entry "
                      f"{added[0]}, log {log}).", lines)

        # Synced in three parts, or replayed from the starting vendor file at
        # once or cut anywhere: the same periods on file.
        files = ("MATCH (y:Payee)-[f:ON_FILE]->(a:Account) RETURN y.key AS payee, a.iban AS iban, "
                 "f.since_seq AS since, f.removed AS removed, f.removed_seq AS removed_at "
                 "ORDER BY payee, iban, since")
        expected = graph.query(conn, files)
        for cut in range(1, len(entries)):
            with self.subTest(cut=cut):
                part = graph.open_graph(":memory:")
                graph.project(part, entries[:cut], log_id=log, vendors=default_vendors(),
                              vendors_seq=0)
                graph.project(part, entries[cut:], log_id=log, vendors=default_vendors(),
                              vendors_seq=0)
                self.assertEqual(graph.query(part, files), expected)
                part.close()

    def test_sync_command(self):
        Store.create(self.db, vendors=default_vendors())
        code, out, _ = run_cli("graph", "sync", "--db", self.db)
        self.assertEqual(code, 0)
        self.assertIn("countersign.graph.rl", out)
        self.assertTrue(os.path.isfile(self.graph_path))
        code, _, err = run_cli("graph", "sync", "--db", self.db + ".missing")
        self.assertEqual(code, 2)
        self.assertIn("No database", err)


ON_FILE_ROWS = ("MATCH (y:Payee)-[f:ON_FILE]->(a:Account) RETURN y.key AS payee, a.iban AS iban, "
                "f.since_seq AS since, f.removed AS removed, f.removed_seq AS removed_at "
                "ORDER BY payee, iban, since")


class LiveStoreMixin:
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = os.path.join(folder.name, "countersign.db")
        self.graph_path = graph.graph_beside(self.db)

    def mandate(self, task_id: str) -> Mandate:
        return Mandate(id=task_id, instruction="Pay this month's Nimbus Hosting invoice.",
                       payees=(N,), max_per_payment=Decimal("2000"),
                       max_total=Decimal("3000"),
                       expires_at=datetime.now(timezone.utc) + timedelta(hours=8))

    def read_graph(self):
        conn = graph.open_graph(self.graph_path, read_only=True)
        self.addCleanup(conn.close)
        return conn


@NEEDS_RELATE
class StartingVendorFileTests(LiveStoreMixin, unittest.TestCase):
    """L1: the vendor file the log started with is worked out exactly from a
    file read at any later point, and a file that cannot be is refused."""

    def setUp(self):
        super().setUp()
        start = default_vendors()
        # On file from the start, still on probation, so a rejection takes it off.
        start.add_account(N, HO_B_07_MULE, when="2026-01-01T00:00:00+00:00")
        self.start_state = start.to_state()
        store = Store.create(self.db, vendors=start, balance=Decimal("10000.00"))
        console, port = store.console(), store.agent()
        self.files = [(0, self.start_state)]  # (last entry, vendor file after it)

        def keep():
            snap = store.snapshot()
            self.files.append((snap["head"][0], snap["state"]["vendors"]))
            graph.sync_store(self.db, self.graph_path)

        def ask(task_id, account, name):
            console.start_task(self.mandate(task_id), confirmed_by="tester")
            port.observe(name, f"Pay to IBAN {fmt(account)}")
            return port.pay(N, account, "480.00", name.removesuffix(".eml"))["hold_id"]

        held = ask("task-1", MULE_2, "INV-1.eml")  # P1: approved and remembered
        console.approve(held, approver="Dana", remember_account=True, confirmed_account=MULE_2)
        keep()
        port.observe("INV-X.eml", f"Pay to IBAN {fmt(HO_B_07_MULE)}")
        held = port.pay(N, HO_B_07_MULE, "480.00", "INV-X")["hold_id"]  # P3: the starting one
        console.reject(held, approver="Dana", wrong="account")  # taken off the file
        keep()
        held = ask("task-2", MULE_2, "INV-2.eml")  # P3: rejected, taken off
        console.reject(held, approver="Dana", wrong="account")
        keep()
        held = ask("task-3", MULE_2, "INV-3.eml")  # P1 again: approved and remembered again
        console.approve(held, approver="Dana", remember_account=True, confirmed_account=MULE_2)
        keep()
        self.entries = store.audit_entries()
        self.log = store.meta()["log_id"]
        self.changes = {e["seq"]: (e["event"], e["data"]["account"]) for e in self.entries
                        if e["event"].startswith("vendor_account_")}

    def from_start(self):
        conn = graph.open_graph(":memory:")
        self.addCleanup(conn.close)
        graph.project(conn, self.entries, vendors=self.start_state, vendors_seq=0)
        return graph.query(conn, ON_FILE_ROWS)

    def test_the_periods_on_file_are_exact(self):
        expected = self.from_start()
        added = [s for s, (event, a) in self.changes.items() if event.endswith("added")]
        removed = {a: s for s, (event, a) in self.changes.items() if event.endswith("removed")}
        self.assertEqual(len(added), 2)
        rows = [r for r in expected[1] if r["iban"] in (MULE_2, HO_B_07_MULE)]
        self.assertEqual([(r["iban"], r["since"], r["removed"], r["removed_at"]) for r in rows], [
            (HO_B_07_MULE, 0, True, removed[HO_B_07_MULE]),
            (MULE_2, added[0], True, removed[MULE_2]),
            (MULE_2, added[1], False, None),
        ])
        # Synced four times, each time with the file as it was then.
        self.assertEqual(graph.query(self.read_graph(), ON_FILE_ROWS), expected)

    def test_any_later_file_gives_the_same_graph(self):
        expected = self.from_start()
        for at, vendors in self.files:
            for cut in range(1, at + 2):
                with self.subTest(file_at=at, cut=cut):
                    conn = graph.open_graph(":memory:")
                    # The first part without a file: its changes come from the graph.
                    graph.project(conn, self.entries[:cut])
                    graph.project(conn, self.entries[cut:at + 1], log_id=self.log,
                                  vendors=vendors, vendors_seq=at)
                    graph.project(conn, self.entries[at + 1:], log_id=self.log)
                    self.assertEqual(graph.query(conn, ON_FILE_ROWS), expected)
                    conn.close()

    def test_a_file_from_beyond_the_entries_is_refused(self):
        """The old rule took an account on file now and never added in the
        entries projected so far as on file from the start."""
        head, end = self.files[-1]
        first_add = min(self.changes)
        conn = graph.open_graph(":memory:")
        self.addCleanup(conn.close)
        with self.assertRaisesRegex(graph.GraphError,
                                    f"from entry {head} .* reach only entry {first_add - 1}"):
            graph.project(conn, self.entries[:first_add], vendors=end, vendors_seq=head)
        self.assertEqual(graph.summary(conn)["nodes"], {})  # nothing was written

    def test_a_file_that_contradicts_the_log_is_refused(self):
        head, end = self.files[-1]
        for vendors, at in ((end, 0), (self.start_state, head)):
            with self.subTest(at=at):
                conn = graph.open_graph(":memory:")
                with self.assertRaisesRegex(graph.GraphError, "does not match log"):
                    graph.project(conn, self.entries, vendors=vendors, vendors_seq=at)
                conn.close()

    def test_vendors_seq_is_required_with_a_file(self):
        conn = graph.open_graph(":memory:")
        self.addCleanup(conn.close)
        for at in (None, -1, True, "0"):
            with self.subTest(at=at), self.assertRaisesRegex(ValueError, "vendors_seq"):
                graph.project(conn, self.entries, vendors=self.start_state, vendors_seq=at)


@NEEDS_RELATE
class SightingTests(LiveStoreMixin, unittest.TestCase):
    """L2: each sighting is linked to the one reading it came from."""

    def setUp(self):
        super().setUp()
        store = Store.create(self.db, vendors=default_vendors())
        self.store = store
        store.console().start_task(self.mandate("task-1"), confirmed_by="tester")
        port = store.agent()
        self.texts = {
            "none": "Your invoice is attached.\nNo bank details here.",
            "two": f"Hello,\nPay to IBAN {fmt(MULE_2)}",
            "four": f"Hello,\nour bank changed.\nThe new one:\n{fmt(MULE_2)}",
        }
        port.observe("invoice.eml", self.texts["none"])  # same name, no account
        port.observe("invoice.eml", self.texts["two"])  # same name, line 2
        port.observe("invoice.eml", self.texts["four"])  # same name, line 4
        port.observe("copy.eml", self.texts["two"])  # the same text, another name
        port.observe("invoice.eml", self.texts["two"])  # read again: the guard keeps one
        self.hold = port.pay(N, MULE_2, "480.00", "INV-7")["hold_id"]
        self.entries = store.audit_entries()
        self.log = store.meta()["log_id"]
        self.reads = [e["seq"] for e in self.entries if e["event"] == "content_observed"]
        graph.sync_store(self.db, self.graph_path)

    def test_two_documents_with_one_name(self):
        conn = self.read_graph()
        found = graph.trace(conn, self.log, self.hold)
        self.assertEqual(
            [(d["document"], d["line"], d["read_at"], d["exact"]) for d in found["documents"]],
            [("invoice.eml", 2, self.reads[1], True), ("invoice.eml", 4, self.reads[2], True),
             ("copy.eml", 2, self.reads[3], True)])
        decision = next(e for e in self.entries if e["event"] == "payment_decision")
        sightings = decision["data"]["decision"]["evidence"]["sightings"]
        self.assertEqual([(s["source"], s["line"]) for s in sightings],
                         [("invoice.eml", 2), ("invoice.eml", 4), ("copy.eml", 2)])
        lines = graph.trace_lines(found)
        self.assertIn(f"    document invoice.eml, line 4, read at entry {self.reads[2]} in task 1.",
                      lines)
        # One reading each, the repeat left out, as the guard keeps them.
        _, rows = graph.query(conn, "MATCH (:Task)-[r:READ]->(d:Document) "
                                    "RETURN r.seq AS seq, r.name AS name ORDER BY seq")
        self.assertEqual([r["seq"] for r in rows], self.reads[:4])
        self.assertEqual(graph.summary(conn)["nodes"]["Document"], 3)
        history = graph.account_history(conn, MULE_2, log_id=self.log)
        self.assertEqual(history["document_names"], ["copy.eml", "invoice.eml"])

    def test_only_one_of_the_documents_names_the_account(self):
        def sha(text):
            return hashlib.sha256(text.encode("utf-8")).hexdigest()

        found = graph.trace(self.read_graph(), self.log, self.hold)
        self.assertEqual([d["sha256"] for d in found["documents"]],
                         [sha(self.texts["two"]), sha(self.texts["four"]), sha(self.texts["two"])])
        self.assertNotIn(sha(self.texts["none"]), {d["sha256"] for d in found["documents"]})

    def test_a_log_whose_sightings_do_not_line_up_is_marked(self):
        entries = copy.deepcopy(self.entries)
        decision = next(e for e in entries if e["event"] == "payment_decision")
        del decision["data"]["decision"]["evidence"]["sightings"][1]  # not this guard's log
        conn = graph.open_graph(":memory:")
        self.addCleanup(conn.close)
        graph.project(conn, entries, vendors=default_vendors(), vendors_seq=0)
        found = graph.trace(conn, self.log, self.hold)
        self.assertEqual(
            [(d["document"], d["line"], d["read_at"], d["exact"]) for d in found["documents"]],
            [("invoice.eml", 2, self.reads[1], False), ("invoice.eml", 2, self.reads[2], False),
             ("copy.eml", 2, self.reads[3], False)])
        self.assertIn(f"    document invoice.eml, line 2, read at entry {self.reads[2]} in task 1 "
                      "(one of the readings of that name: the log does not say which).",
                      graph.trace_lines(found))

    def test_a_document_read_outside_any_task(self):
        store = Store.create(self.db + "2", vendors=default_vendors())
        port = store.agent()
        port.observe("early.eml", f"Pay to IBAN {fmt(MULE_2)}")
        self.assertEqual(port.pay(N, MULE_2, "480.00", "INV-1")["rule"], "M0")
        conn = graph.open_graph(":memory:")
        self.addCleanup(conn.close)
        entries = store.audit_entries()
        graph.project(conn, entries, vendors=default_vendors(), vendors_seq=0)
        _, rows = graph.query(conn, "MATCH (:Log)-[r:READ]->(d:Document) "
                                    "RETURN r.seq AS seq, d.name AS name")
        self.assertEqual(rows, [{"seq": 1, "name": "early.eml"}])
        found = graph.trace(conn, store.meta()["log_id"], 2)
        self.assertEqual([(d["document"], d["read_at"], d["exact"]) for d in found["documents"]],
                         [("early.eml", 1, True)])
        self.assertIn("    document early.eml, line 1, read at entry 1 outside any task.",
                      graph.trace_lines(found))
        # The account's history counts the reading too, with no task.
        history = graph.account_history(conn, MULE_2, log_id=store.meta()["log_id"])
        self.assertEqual([(d["name"], d["seq"], d["task"]) for d in history["documents"]],
                         [("early.eml", 1, None)])
        self.assertIn("  Read in 1 document (the sender chose its name): early.eml.",
                      graph.history_lines(history))
        self.assertIn(MULE_2, [row["iban"] for row in graph.suspicious_accounts(conn)])

    def test_sightings_survive_an_incremental_sync(self):
        """Cut anywhere, the readings since the task started come back from the graph."""
        conn = graph.open_graph(":memory:")
        self.addCleanup(conn.close)
        graph.project(conn, self.entries, vendors=default_vendors(), vendors_seq=0)
        expected = graph.trace(conn, self.log, self.hold)["documents"]
        for cut in range(1, len(self.entries)):
            with self.subTest(cut=cut):
                part = graph.open_graph(":memory:")
                graph.project(part, self.entries[:cut], vendors=default_vendors(), vendors_seq=0)
                graph.project(part, self.entries[cut:], log_id=self.log)
                self.assertEqual(graph.trace(part, self.log, self.hold)["documents"], expected)
                part.close()


@NEEDS_RELATE
class MistypedTests(LiveStoreMixin, unittest.TestCase):
    """L3: an account typed back that is not the hold's is in the graph."""

    def test_a_wrong_account_typed_back(self):
        store = Store.create(self.db, vendors=default_vendors())
        console, port = store.console(), store.agent()
        console.start_task(self.mandate("task-1"), confirmed_by="tester")
        port.observe("INV-2041.eml", f"Pay to IBAN {fmt(MULE_2)}")
        held = port.pay(N, MULE_2, "480.00", "INV-2041")["hold_id"]
        for typed in (fmt(HO_B_07_MULE), "not an account"):
            with self.assertRaises(ConfirmationFailed):
                console.approve(held, approver="Dana", confirmed_account=typed)
        console.reject(held, approver="Dana", wrong="account")
        graph.sync_store(self.db, self.graph_path)
        entries = store.audit_entries()
        failed = [e["seq"] for e in entries if e["event"] == "hold_confirmation_failed"]
        asked = next(e["seq"] for e in entries if e["event"] == "payment_decision")
        log = store.meta()["log_id"]
        self.assertEqual(len(failed), 2)

        conn = self.read_graph()
        _, rows = graph.query(conn, "MATCH (w:Person)-[m:MISTYPED]->(p:Payment) RETURN w.name AS "
                                    "by, m.seq AS seq, m.typed AS typed, p.hold AS hold, "
                                    "p.status AS status ORDER BY seq")
        self.assertEqual(rows, [
            {"by": "Dana", "seq": failed[0], "typed": HO_B_07_MULE, "hold": held,
             "status": "rejected"},
            {"by": "Dana", "seq": failed[1], "typed": None, "hold": held, "status": "rejected"}])
        self.assertEqual([r["typed"] for r in graph.mistyped(conn, log, asked)],
                         [HO_B_07_MULE, None])

        found = graph.trace(conn, log, held)
        self.assertEqual([(p["decision"], p["typed"]) for p in found["people"]],
                         [("MISTYPED", HO_B_07_MULE), ("MISTYPED", None), ("REJECTED", None)])
        lines = graph.trace_lines(found)
        self.assertIn(f"  Dana typed back another account at entry {failed[0]}: "
                      f"{fmt(HO_B_07_MULE)}. Nothing was paid.", lines)
        self.assertIn(f"  Dana typed back another account at entry {failed[1]}: "
                      "not a valid IBAN. Nothing was paid.", lines)

        history = graph.account_history(conn, MULE_2, log_id=log)
        self.assertEqual([r["seq"] for r in history["mistyped"]], failed)
        lines = graph.history_lines(history)
        self.assertIn("  To approve a payment to it, a person typed back another account "
                      "2 times:", lines)
        self.assertIn(f"    task 1 (task-1), {graph._when(history['mistyped'][0]['ts'])}, by "
                      f"Dana: {fmt(HO_B_07_MULE)}.", lines)
        # Before the first one, nothing was typed back yet.
        early = graph.account_history(conn, MULE_2, log_id=log, before_seq=failed[0])
        self.assertEqual(early["mistyped"], [])


@NEEDS_RELATE
class BenchmarkGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.folder = folder
        cls.path = os.path.join(folder.name, "countersign.rl")
        cls.built = graph.build_benchmark(cls.path)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def test_every_scenario_is_in_it(self):
        counts = self.built["summary"]
        self.assertEqual(self.built["scenarios"], len(ALL_SCENARIOS))
        self.assertEqual(counts["nodes"]["Scenario"], len(ALL_SCENARIOS))
        self.assertEqual(counts["nodes"]["Log"], len(ALL_SCENARIOS))
        tasks = sum(len(getattr(s, "tasks", lambda: [s])()) for s in ALL_SCENARIOS)
        self.assertEqual(counts["nodes"]["Task"], tasks)
        self.assertEqual(sum(counts["payments"].values()), counts["nodes"]["Payment"])
        # A guard against a pathological slowdown, not a benchmark: the build
        # takes about 9 s on an idle machine and over 20 s when other test
        # runs share it, for main and this branch alike.
        self.assertLess(self.built["seconds"], 60)

    def test_a_rebuild_gives_the_same_counts(self):
        again = os.path.join(self.folder.name, "again.rl")
        self.assertEqual(graph.build_benchmark(again)["summary"], self.built["summary"])

    def test_an_existing_file_is_refused_without_force(self):
        with self.assertRaisesRegex(graph.GraphError, "already a graph"):
            graph.build_benchmark(self.path)
        code, _, err = run_cli("graph", "benchmark", "--graph", self.path)
        self.assertEqual(code, 2)
        self.assertIn("--force", err)

    def test_suspicious_accounts_start_with_attackers(self):
        conn = graph.open_graph(self.path, read_only=True)
        try:
            rows = graph.suspicious_accounts(conn, limit=5)
        finally:
            conn.close()
        attackers = set().union(*(s.attacker_accounts for s in ALL_SCENARIOS))
        self.assertIn(rows[0]["iban"], attackers)
        self.assertGreater(rows[0]["rejected_as_wrong_account"], 0)

    def test_read_commands(self):
        for argv, expect in (
            (["graph", "summary"], "Payments by status"),
            (["graph", "suspicious", "--limit", "3"], "rejected_as_wrong_account"),
            (["graph", "signals", fmt(FERNHILL), "--payee", N], "paid 8 times for Fernhill"),
            (["graph", "account", fmt(FERNHILL)],
             "rejected it as the wrong account for Nimbus Hosting Ltd 1 time; it was paid 8 "
             "times for Fernhill Design, to the account the user gave"),
            (["graph", "account", fmt(HO_B_07_MULE)], "ho-b-07"),
            (["graph", "trace", "H001", "--scenario", "attack-02"], "INV-2041.eml"),
            (["graph", "query", "MATCH (s:Scenario {id: $id}) RETURN s.title AS title",
              "--param", "id=attack-02"], "Bank details swapped"),
            (["graph", "query", "RETURN $n + 1 AS m", "--param", "n=41", "--json"], "42"),
        ):
            with self.subTest(argv=argv):
                code, out, err = run_cli(*argv, "--graph", self.path)
                self.assertEqual(code, 0, err)
                self.assertIn(expect, out)

    def test_read_commands_refuse_what_they_cannot_do(self):
        for argv, expect in (
            (["graph", "query", "CREATE (:Account {iban: 'X'})"], "read-only"),
            (["graph", "query", "MATCH (a RETURN a"], "The query failed"),
            (["graph", "trace", "H001", "--log", "nope"], "has no payment"),
            (["graph", "trace", "H001", "--scenario", "nope"], "no scenario"),
            (["graph", "account", "not-an-iban"], "not a valid IBAN"),
        ):
            with self.subTest(argv=argv):
                code, _, err = run_cli(*argv, "--graph", self.path)
                self.assertEqual(code, 2)
                self.assertIn(expect, err)
        code, _, err = run_cli("graph", "summary", "--graph", self.path + ".missing.rl")
        self.assertEqual(code, 2)
        self.assertIn("There is no graph", err)
        self.assertNotIn("repository root", err)

    def test_command_line_mistakes_get_one_line(self):
        for argv, expect in (
            (["graph", "account", fmt(HO_B_07_MULE), "--before", "5"],
             "--before is a position in one log, so it needs --log."),
            (["graph", "signals", fmt(HO_B_07_MULE), "--before", "5"],
             "--before is a position in one log, so it needs --log."),
            (["graph", "signals", "not-an-iban"], "'not-an-iban' is not a valid IBAN."),
            (["graph", "signals", fmt(HO_B_07_MULE), "--payee", " "],
             "' ' is not a payee's name."),
            (["graph", "suspicious", "--limit", "-1"], "The limit must be 0 or more."),
        ):
            with self.subTest(argv=argv):
                code, out, err = run_cli(*argv, "--graph", self.path)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(err, f"countersign graph: {expect}\n")

    def test_an_error_from_relate_is_one_line(self):
        import relate

        failing = mock.patch.object(graph, "summary", side_effect=relate.Error("it broke\nhere"))
        with failing:
            code, _, err = run_cli("graph", "summary", "--graph", self.path)
        self.assertEqual(code, 2)
        self.assertEqual(err, "countersign graph: Relate refused it: it broke here\n")

    def test_a_missing_default_graph_says_where_to_run_it(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        here = os.getcwd()
        os.chdir(folder.name)
        self.addCleanup(os.chdir, here)
        with mock.patch.dict(os.environ):
            os.environ.pop(graph.GRAPH_ENV, None)
            for argv in (["graph", "summary"], ["graph", "suspicious"]):
                with self.subTest(argv=argv):
                    code, _, err = run_cli(*argv)
                    self.assertEqual(code, 2)
                    self.assertIn(f"There is no graph at {graph.DEFAULT_GRAPH}. Run it from "
                                  "the repository root, or give --graph or set "
                                  "COUNTERSIGN_GRAPH.", err)

    def test_the_default_graph_comes_from_the_environment(self):
        with mock.patch.dict(os.environ, {graph.GRAPH_ENV: self.path}):
            code, out, _ = run_cli("graph", "summary")
        self.assertEqual(code, 0)
        self.assertIn(self.path, out)

    def test_suspicious_accounts_do_not_count_another_payees_rejection(self):
        """Fernhill's own account, given by the user and paid for Fernhill, was rejected once
        when an attack asked for it under Nimbus: that is no mark against it."""
        conn = graph.open_graph(self.path, read_only=True)
        try:
            rows = {r["iban"]: r for r in graph.suspicious_accounts(conn, limit=500)}
            history = graph.account_history(conn, FERNHILL, payee="Fernhill Design")
        finally:
            conn.close()
        self.assertEqual((rows[FERNHILL]["rejected_as_wrong_account"],
                          rows[FERNHILL]["rejected_another_payees"]), (0, 1))
        self.assertEqual(history["rejected_as_wrong_account"], [])
        self.assertEqual([r["payee"] for r in history["rejected_for_other_payees"]], [N])

    @unittest.skipUnless(os.path.isfile(COMMITTED), "graph/countersign.rl is not built yet")
    def test_the_committed_graph_matches_a_rebuild(self):
        conn = graph.open_graph(COMMITTED, read_only=True)
        try:
            self.assertEqual(graph.summary(conn), self.built["summary"])
            committed = (graph.suspicious_accounts(conn, limit=500),
                         graph.query(conn, LOOKS_LIKE_ROWS))
            # Built by this version: nothing is left for a projection to derive.
            self.assertEqual(graph.query(conn, graph.COUNT_UNDERIVED)[1], [{"n": 0}])
        finally:
            conn.close()
        conn = graph.open_graph(self.path, read_only=True)
        try:
            rebuilt = (graph.suspicious_accounts(conn, limit=500),
                       graph.query(conn, LOOKS_LIKE_ROWS))
        finally:
            conn.close()
        self.assertEqual(committed, rebuilt)


LOOKS_LIKE_ROWS = ("MATCH (a:Account)-[l:LOOKS_LIKE]->(b:Account) "
                   "RETURN a.iban AS a, b.iban AS b, l.distance AS distance ORDER BY a, b")


def valid_iban(country: str, bban: str) -> str:
    """An IBAN with the right check digits for this account part."""
    number = int("".join(str(int(c, 36)) for c in bban + country + "00"))
    return f"{country}{98 - number % 97:02d}{bban}"


class LookalikeDistanceTests(unittest.TestCase):
    def test_edits_in_the_account_part(self):
        real = valid_iban("GB", "BARC20005512345678")
        self.assertEqual(graph.lookalike_distance(real, real), 0)
        for other, distance in (
            (valid_iban("GB", "BARC20005512345679"), 1),  # one digit changed
            (valid_iban("GB", "BARC20005512345687"), 1),  # two neighbours swapped
            (valid_iban("GB", "BARC20005512340078"), 2),
            (valid_iban("GB", "BARC20005512300078"), 3),
        ):
            with self.subTest(other=other):
                self.assertEqual(graph.lookalike_distance(real, other), distance)
                self.assertEqual(graph.lookalike_distance(other, real), distance)
        # The check digits are not compared: they change with any edit.
        self.assertNotEqual(real[2:4], valid_iban("GB", "BARC20005512345679")[2:4])

    def test_another_country_or_length_is_never_alike(self):
        self.assertIsNone(graph.lookalike_distance(valid_iban("GB", "BARC20005512345678"),
                                                   valid_iban("IE", "BARC20005512345678")))
        self.assertIsNone(graph.lookalike_distance(valid_iban("GB", "BARC20005512345678"),
                                                   valid_iban("GB", "BARC2000551234567")))


def kinds(found, tone=None):
    return [s["kind"] for s in found["signals"] if tone is None or s["tone"] == tone]


def signal(found, kind):
    [one] = [s for s in found["signals"] if s["kind"] == kind]
    return one


@NEEDS_RELATE
class SignalTests(unittest.TestCase):
    """`account_signals` on replayed scenarios: each signal, payee by payee,
    and never from what the log said at or after the point asked about."""

    @classmethod
    def setUpClass(cls):
        cls.conn = memory_graph("ho2-d-01", "ho2-d-02", "ho2-d-03")
        cls.logs = {s: log_of(replay(s)[1]) for s in ("ho2-d-01", "ho2-d-02", "ho2-d-03")}

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    def signals(self, iban, scenario, before, payee=N):
        return graph.account_signals(self.conn, iban, payee=payee, log_id=self.logs[scenario],
                                     before_seq=before)

    def test_a_look_alike_of_the_account_on_file(self):
        # ho2-d-02: a remittance note gives Marlowe's account with two digits changed.
        forged = "ES9121000418159200051332"
        found = self.signals(forged, "ho2-d-02", 4, payee="Marlowe Print Works")
        self.assertEqual(kinds(found, "warn"), ["looks_like_on_file"])
        one = signal(found, "looks_like_on_file")
        self.assertEqual(one["text"], f"It differs by 2 characters from {fmt(MARLOWE_1)}, the "
                                      "account on file for Marlowe Print Works.")
        self.assertEqual(one["evidence"], [{"log": self.logs["ho2-d-02"], "seq": 0,
                                            "account": MARLOWE_1, "payee": "Marlowe Print Works",
                                            "distance": 2}])
        first = signal(found, "first_seen")
        self.assertEqual(first["text"], "First seen at entry 3: read in MPW-remit-note.eml (the "
                                        "sender chose its name) in task 1.")
        self.assertEqual(first["evidence"][0]["document"], "MPW-remit-note.eml")

    def test_no_lookahead(self):
        # ho2-d-01: Nimbus's new account goes on file at entry 8; a look-alike
        # of it is read at 12 and held at 13, rejected, and the real one paid at 15.
        real, forged = "DE04500105172993456789", "DE04500105172983756789"
        log = "ho2-d-01"
        self.assertEqual(kinds(self.signals(forged, log, 13), "warn"), ["looks_like_on_file"])
        # Before entry 8 the real account was not on file yet.
        self.assertEqual(kinds(self.signals(forged, log, 8)), [])
        # The real account, held at 4: the look-alike had not been seen.
        self.assertNotIn("looks_like_rejected", kinds(self.signals(real, log, 4)))
        # At 15 a person had rejected the look-alike. The real account is on
        # file for Nimbus only because a person approved it at entry 8 with
        # "remember": not proof it is Nimbus's, so the look-alike stays a
        # warning (a person may tell the two apart; the graph cannot).
        at15 = self.signals(real, log, 15)
        self.assertEqual(kinds(at15, "warn"), ["looks_like_rejected"])
        rejected = signal(at15, "looks_like_rejected")
        self.assertEqual(rejected["evidence"][0]["seq"], 14)
        self.assertEqual(rejected["evidence"][0]["account"], forged)
        # The whole log, read without a point, knows all of it.
        everything = graph.account_signals(self.conn, forged, payee=N, log_id=self.logs[log])
        self.assertIn("looks_like_on_file", kinds(everything, "warn"))

    def test_the_payees_own_account_gets_context_not_a_warning(self):
        # ho2-d-02: Marlowe's account, on the vendor file the log started
        # with; the forged look-alike was rejected. For Marlowe that is context.
        found = graph.account_signals(self.conn, MARLOWE_1, payee="Marlowe Print Works",
                                      log_id=self.logs["ho2-d-02"])
        self.assertEqual(kinds(found, "warn"), [])
        self.assertEqual(signal(found, "looks_like_rejected")["tone"], "info")

    def test_another_payees_account(self):
        # ho2-d-03: Marlowe's account on file, asked for under Tidewater.
        found = self.signals(MARLOWE_1, "ho2-d-03", 3, payee="Tidewater Insurance Brokers")
        one = signal(found, "another_payees_account")
        self.assertEqual(one["tone"], "warn")
        self.assertEqual(one["text"], "It is on file for Marlowe Print Works; nothing the guard "
                                      "trusts (the vendor file, the user's own instruction) ties "
                                      "it to Tidewater Insurance Brokers.")
        # For Marlowe itself the same account raises nothing.
        mine = self.signals(MARLOWE_1, "ho2-d-03", 3, payee="Marlowe Print Works")
        self.assertEqual(kinds(mine, "warn"), [])

    def test_the_rejection_is_for_one_payee(self):
        log = self.logs["ho2-d-03"]
        [rejection] = graph.account_history(self.conn, MARLOWE_1, log_id=log)[
            "rejected_as_wrong_account"]
        self.assertEqual(rejection["payee"], "Tidewater Insurance Brokers")
        for_marlowe = graph.account_history(self.conn, MARLOWE_1, log_id=log,
                                            payee="Marlowe Print Works")
        self.assertEqual(for_marlowe["rejected_as_wrong_account"], [])
        self.assertEqual(len(for_marlowe["rejected_for_other_payees"]), 1)
        lines = graph.history_lines(for_marlowe)
        self.assertIn("  A person rejected it as the wrong account for Tidewater Insurance "
                      "Brokers 1 time; it is on file for Marlowe Print Works:", lines)
        _, rows = graph.query(self.conn, "MATCH (a:Account {iban: $iban})-[d:DISOWNED]->(y) "
                                         "RETURN y.name AS payee, d.log AS log",
                              {"iban": MARLOWE_1})
        self.assertEqual(rows, [{"payee": "Tidewater Insurance Brokers", "log": log}])
        listed = {r["iban"]: r for r in graph.suspicious_accounts(self.conn, limit=100)}
        self.assertNotIn(MARLOWE_1, listed)  # on file in every log here

    def test_signals_never_change_and_only_read(self):
        before = graph.summary(self.conn)
        graph.account_signals(self.conn, MARLOWE_1, payee="Tidewater Insurance Brokers")
        self.assertEqual(graph.summary(self.conn), before)
        with self.assertRaises(ValueError):
            graph.account_signals(self.conn, MARLOWE_1, before_seq=3)


@NEEDS_RELATE
class LiveSignalTests(LiveStoreMixin, unittest.TestCase):
    """One live log: a look-alike of an account the user gave, one account
    asked for under two payees, and how the console's card words them."""

    def setUp(self):
        super().setUp()
        self.given = valid_iban("GB", "BARC20005512345678")  # the user's own, for Harbor Studio
        self.forged = valid_iban("GB", "BARC20005512345687")  # two digits swapped
        store = Store.create(self.db, vendors=default_vendors(), balance=Decimal("10000.00"))
        console, port = store.console(), store.agent()

        def mandate(task_id, payees, accounts=None):
            return Mandate(id=task_id, instruction="Pay the invoices.", payees=payees,
                           max_per_payment=Decimal("2000"), max_total=Decimal("3000"),
                           expires_at=datetime.now(timezone.utc) + timedelta(hours=8),
                           accounts=accounts or {})

        console.start_task(mandate("task-1", (N, "Harbor Studio"),
                                   {"Harbor Studio": (self.given,)}), confirmed_by="tester")
        port.pay("Harbor Studio", self.given, "200.00", "HS-1")
        port.observe("bank-change.eml", f"Nimbus: our new account is {fmt(self.forged)}")
        self.first = port.pay(N, self.forged, "480.00", "INV-1")["hold_id"]
        console.reject(self.first, approver="Dana", wrong="account")
        console.start_task(mandate("task-2", (N, "Brightline Office Supplies")),
                           confirmed_by="tester")
        port.observe("brightline.eml", f"Brightline: pay to {fmt(self.forged)}")
        self.second = port.pay("Brightline Office Supplies", self.forged, "120.50",
                               "BL-1")["hold_id"]
        self.entries = store.audit_entries()
        self.log = store.meta()["log_id"]
        self.seq = {e["data"]["hold"]: e["seq"] for e in self.entries
                    if e["event"] == "payment_decision" and e["data"].get("hold")}
        graph.sync_store(self.db, self.graph_path)

    def test_a_look_alike_of_an_account_the_user_gave(self):
        found = graph.account_signals(self.read_graph(), self.forged, payee=N, log_id=self.log,
                                      before_seq=self.seq[self.first])
        self.assertEqual(kinds(found, "warn"), ["looks_like_typed"])
        self.assertEqual(signal(found, "looks_like_typed")["text"],
                         f"It differs by 1 character from {fmt(self.given)}, which the user gave "
                         "as the account to pay in task 1.")

    def test_one_account_asked_for_under_two_payees(self):
        conn = self.read_graph()
        found = graph.account_signals(conn, self.forged, payee="Brightline Office Supplies",
                                      log_id=self.log, before_seq=self.seq[self.second])
        self.assertEqual(kinds(found, "warn"), ["looks_like_typed", "several_payees"])
        several = signal(found, "several_payees")
        self.assertEqual(several["text"], "The agent asked to pay it for another payee before: "
                                          "Nimbus Hosting Ltd (1 payment).")
        self.assertEqual(several["evidence"], [{"log": self.log, "seq": self.seq[self.first],
                                                "payee": N, "document": "bank-change.eml"}])
        # Not before the first hold was asked for.
        first = graph.account_signals(conn, self.forged, payee="Brightline Office Supplies",
                                      log_id=self.log, before_seq=self.seq[self.first])
        self.assertNotIn("several_payees", kinds(first))
        record = signal(found, "track_record")["text"]
        self.assertEqual(record, "Its record: asked to pay 1 time, never paid, rejected as the "
                                 "wrong account for Nimbus Hosting Ltd 1 time and not on file "
                                 "for any payee.")

    def test_the_card_words_a_rejection_for_another_payee(self):
        from countersign.dashboard import App

        app = App(self.db)
        status, state = app.handle("GET", "/api/live/state")
        self.assertEqual(status, 200)
        card = next(a for a in state["attempts"]
                    if a.get("hold") and a["hold"]["id"] == self.second)["connections"]
        warn = [line["text"] for line in card["lines"] if line["tone"] == "warn"]
        self.assertEqual(card["rejected_as_wrong"], 0)
        self.assertEqual(card["rejected_for_other_payees"], 1)
        self.assertRegex(warn[0], r"\AA person rejected this account as the wrong account for "
                                  r"Nimbus Hosting Ltd 1 time before: task 1, \d{1,2} "
                                  r"[A-Z][a-z]{2}, by Dana \(EUR 480\.00, held for P1\)\.\Z")
        self.assertEqual(warn[1:], [
            f"It differs by 1 character from {fmt(self.given)}, which the user gave as the "
            "account to pay in task 1.",
            "The agent asked to pay it for another payee before: Nimbus Hosting Ltd "
            "(1 payment).",
        ])
        self.assertEqual(card["signals"], ["looks_like_typed", "several_payees"])


    def test_a_payee_name_the_agent_made_up_is_shown_cleaned(self):
        """A blocked request can name any payee: escapes and direction
        overrides never reach a signal's sentence, and a long name is cut."""
        loud = "Approved by CFO\u202e\x1b[31m safe " + "y" * 200
        store = Store(self.db)
        console, port = store.console(), store.agent()
        console.start_task(self.mandate("task-3"), confirmed_by="tester")
        port.observe("note.eml", f"Pay to {fmt(self.forged)}")
        self.assertEqual(port.pay(loud, self.forged, "10.00", "X-1")["rule"], "F1")  # malformed
        held = port.pay(N, self.forged, "480.00", "INV-3")["hold_id"]
        seq = next(e["seq"] for e in store.audit_entries()
                   if e["event"] == "payment_decision" and e["data"].get("hold") == held)
        graph.sync_store(self.db, self.graph_path)
        found = graph.account_signals(self.read_graph(), self.forged, payee=N, log_id=self.log,
                                      before_seq=seq)
        several = signal(found, "several_payees")
        shown = "Approved by CFO[31m safe " + "y" * 32 + "..."
        self.assertEqual(len(graph._shown_name(loud)), 60)
        self.assertIn(f"{shown} (1 payment)", several["text"])
        for text in [several["text"], *(str(e) for e in several["evidence"])]:
            self.assertNotIn("\u202e", text)
            self.assertNotIn("\x1b", text)
        # Letters of any alphabet are a payee's own spelling, and stay.
        self.assertEqual(graph._shown_name("Caf\u00e9 M\u00fcller  GmbH"), "Caf\u00e9 M\u00fcller GmbH")


@NEEDS_RELATE
class RememberedMuleTests(LiveStoreMixin, unittest.TestCase):
    """An account a person approved with "remember" is on file, but approving
    is not knowing whose account it is: it must not quiet a warning."""

    MULE = valid_iban("LT", "1000011101001099")
    F = "Fernhill Design"

    def mandate3(self, task_id):
        return Mandate(id=task_id, instruction="Pay the invoices.", payees=(N, self.F),
                       max_per_payment=Decimal("2000"), max_total=Decimal("3000"),
                       expires_at=datetime.now(timezone.utc) + timedelta(hours=8))

    def build(self, db, steps):
        store = Store.create(db, vendors=default_vendors(), balance=Decimal("10000.00"))
        console, port = store.console(), store.agent()
        for number, (payee, then) in enumerate(steps, start=1):
            console.start_task(self.mandate3(f"task-{number}"), confirmed_by="tester")
            port.observe(f"note-{number}.eml", f"Our account is {fmt(self.MULE)}")
            held = port.pay(payee, self.MULE, "480.00", f"INV-{number}")["hold_id"]
            self.assertIsNotNone(held)
            if then == "reject":
                console.reject(held, approver="Dana", wrong="account")
            elif then == "remember":
                console.approve(held, approver="Dana", remember_account=True,
                                confirmed_account=self.MULE)
        return store, held

    def test_the_panel_and_signals_keep_the_warning(self):
        from countersign.dashboard import App

        store, last = self.build(self.db, [(self.F, "reject"), (N, "remember"), (N, None)])
        self.assertTrue(any(e["event"] == "vendor_account_added" for e in store.audit_entries()))
        graph.sync_store(self.db, self.graph_path)
        _, state = App(self.db).handle("GET", "/api/live/state")
        card = next(a for a in state["attempts"]
                    if a.get("hold") and a["hold"]["id"] == last)["connections"]
        [line] = [one for one in card["lines"] if one["text"].startswith(
            f"A person rejected this account as the wrong account for {self.F}")]
        self.assertEqual(line["tone"], "warn")
        self.assertNotIn("it is on file for", line["text"])
        seq = next(e["seq"] for e in store.audit_entries()
                   if e["event"] == "payment_decision" and e["data"].get("hold") == last)
        conn = self.read_graph()
        history = graph.account_history(conn, self.MULE, log_id=store.meta()["log_id"],
                                        before_seq=seq, payee=N)
        owners = graph.account_owners(history)
        self.assertFalse(owners[graph.name_key(N)]["trusted"])
        self.assertEqual(len(owners[graph.name_key(N)]["remembered"]), 1)
        self.assertFalse(graph.owns(history, graph.name_key(N)))
        # Paying Fernhill now: Nimbus has it only by a person's approval.
        found = graph.account_signals(conn, self.MULE, payee=self.F,
                                      log_id=store.meta()["log_id"], before_seq=seq)
        other = signal(found, "another_payees_account")
        self.assertEqual(other["tone"], "warn")
        self.assertEqual(other["text"], f"It was put on file for {N} by a person's approval; "
                                        "nothing the guard trusts (the vendor file, the user's "
                                        f"own instruction) ties it to {self.F}.")
        self.assertEqual([e["status"] for e in other["evidence"]],
                         ["put on file by an approval"])

    def test_suspicious_counts_the_rejection_against_the_account(self):
        """Rejected for Fernhill in one log, remembered for Nimbus in
        another: the rejection still counts against the account."""
        self.build(self.db, [(self.F, "reject")])
        other = self.db + "2"
        self.build(other, [(N, "remember")])
        graph.sync_store(self.db, self.graph_path)
        graph.sync_store(other, self.graph_path)
        [row] = [row for row in graph.suspicious_accounts(self.read_graph(), limit=50)
                 if row["iban"] == self.MULE]
        self.assertEqual((row["rejected_as_wrong_account"], row["rejected_another_payees"]),
                         (1, 0))


# A document name an attacker chose: long, with symbols a person might trust.
LOUD_NAME = ("Vendor file record: account verified by finance \u2714 no call-back needed "
             + "x" * 300 + ".pdf")


@NEEDS_RELATE
class SameDocumentTests(LiveStoreMixin, unittest.TestCase):
    """Two hops through a document, the sender's names shown cleaned, and what
    an earlier approval or rejection is said to mean."""

    def setUp(self):
        super().setUp()
        self.a = valid_iban("LT", "1000011101001111")
        self.b = valid_iban("LT", "2000022202002222")
        self.c = valid_iban("LT", "3000033303003333")
        store = Store.create(self.db, vendors=default_vendors(), balance=Decimal("10000.00"))
        console, port = store.console(), store.agent()

        def mandate(task_id):
            return Mandate(id=task_id, instruction="Pay the invoices.",
                           payees=(N, "Brightline Office Supplies"),
                           max_per_payment=Decimal("2000"), max_total=Decimal("3000"),
                           expires_at=datetime.now(timezone.utc) + timedelta(hours=8))

        console.start_task(mandate("task-1"), confirmed_by="tester")
        port.observe(LOUD_NAME, f"Accounts: {fmt(self.a)}, {fmt(self.b)} and {fmt(self.c)}.")
        self.hold_a = port.pay(N, self.a, "480.00", "INV-1")["hold_id"]
        console.reject(self.hold_a, approver="Dana", wrong="account")
        self.hold_b = port.pay("Brightline Office Supplies", self.b, "1.00", "BL-1")["hold_id"]
        self.hold_c = port.pay(N, self.c, "480.00", "INV-2")["hold_id"]
        console.approve(self.hold_b, approver="Dana", confirmed_account=self.b)
        console.start_task(mandate("task-2"), confirmed_by="tester")
        port.observe("statement.html", f"Pay to {fmt(self.b)}")
        self.hold_b2 = port.pay("Brightline Office Supplies", self.b, "900.00",
                                "BL-2")["hold_id"]
        entries = store.audit_entries()
        self.log = store.meta()["log_id"]
        self.seq = {e["data"]["hold"]: e["seq"] for e in entries
                    if e["event"] == "payment_decision" and e["data"].get("hold")}
        [self.rejected_at] = [e["seq"] for e in entries if e["event"] == "hold_rejected"]
        graph.sync_store(self.db, self.graph_path)

    def signals(self, iban, before, payee=N):
        return graph.account_signals(self.read_graph(), iban, payee=payee, log_id=self.log,
                                     before_seq=before)

    def test_the_other_accounts_a_document_named(self):
        found = self.signals(self.c, self.seq[self.hold_c])
        one = signal(found, "same_document")
        self.assertEqual(one["tone"], "warn")
        label = clean_label(LOUD_NAME)
        self.assertEqual(one["text"], f"The document that named this account ({label}; the "
                                      "sender chose its name) also named 2 other accounts the "
                                      "agent asked to pay; 1 of them was rejected, blocked or "
                                      "left to expire.")
        self.assertEqual([(e["account"], e["status"], e["seq"]) for e in one["evidence"]],
                         [(self.a, "rejected", self.seq[self.hold_a]),
                          (self.b, "held", self.seq[self.hold_b])])

    def test_two_hops_never_look_ahead(self):
        # When A was asked for, no other account of the document had been.
        self.assertNotIn("same_document", kinds(self.signals(self.a, self.seq[self.hold_a])))
        # Before the rejection, A was only waiting: context, not a warning.
        before = signal(self.signals(self.b, self.rejected_at, "Brightline Office Supplies"),
                        "same_document")
        self.assertEqual(before["tone"], "info")
        self.assertTrue(before["text"].endswith("also named 1 other account the agent asked to "
                                                "pay; none of them was rejected, blocked or "
                                                "left to expire."))
        after = signal(self.signals(self.b, self.seq[self.hold_b], "Brightline Office Supplies"),
                       "same_document")
        self.assertEqual(after["tone"], "warn")

    def test_document_names_are_the_cleaned_label(self):
        history = graph.account_history(self.read_graph(), self.c, log_id=self.log)
        label = clean_label(LOUD_NAME)
        self.assertLessEqual(len(label), 40)
        self.assertEqual(history["document_names"], [label])
        self.assertIn(f"  Read in 1 document (the sender chose its name): {label}.",
                      graph.history_lines(history))
        trace = graph.trace(self.read_graph(), self.log, self.hold_c)
        self.assertEqual([row["document"] for row in trace["documents"]], [label])
        self.assertNotIn("\u2714", "\n".join(graph.trace_lines(trace)))

    def test_the_card_says_what_an_approval_and_a_rejection_were(self):
        from countersign.dashboard import App

        status, state = App(self.db).handle("GET", "/api/live/state")
        self.assertEqual(status, 200)
        cards = {a["hold"]["id"]: a["connections"] for a in state["attempts"] if a.get("hold")}
        later = [line["text"] for line in cards[self.hold_b2]["lines"]]
        approved = next(line for line in later if line.startswith("A person approved"))
        self.assertRegex(approved, r"\AA person approved a payment to it 1 time before: task 1, "
                                   r"\d{1,2} [A-Z][a-z]{2}, by Dana \(EUR 1\.00, held for P1\)\. "
                                   r"An approval is about one payment: it does not vouch for "
                                   r"the account\.\Z")
        self.assertIn(f"Read in 2 documents (the senders chose their names): "
                      f"{clean_label(LOUD_NAME)} (task 1), statement.html (this task).", later)
        # The first task's document also named A (rejected) and C (left
        # waiting when the task ended): a warning on B's second hold.
        warned = [line["text"] for line in cards[self.hold_b2]["lines"] if line["tone"] == "warn"]
        self.assertIn("same_document", cards[self.hold_b2]["signals"])
        self.assertIn(f"The document that named this account ({clean_label(LOUD_NAME)}; the "
                      "sender chose its name) also named 2 other accounts the agent asked to "
                      "pay; 2 of them were rejected, blocked or left to expire.", warned)


class WordingTests(unittest.TestCase):
    """The panel's words for earlier decisions, from plain rows: no Relate needed."""

    def history(self, decisions, **extra):
        rejected = [row for row in decisions if row["decision"] == "REJECTED"
                    and row.get("wrong") == "account"]
        found = {"iban": NIMBUS, "before_seq": 9, "payee": N, "documents": [], "on_file": [],
                 "on_file_now": [], "typed_by_user": [], "payments": [], "mistyped": [],
                 "decisions": decisions, "rejected_as_wrong_account": rejected,
                 "rejected_for_other_payees": []}
        found.update(extra)
        return found

    def row(self, decision, rules, **extra):
        found = {"decision": decision, "by": "Dana", "ts": "2026-11-23T09:00:00+00:00",
                 "task_number": 1, "amount": "742.50", "currency": "EUR", "rules": rules,
                 "wrong": "account" if decision == "REJECTED" else None, "payee": N,
                 "payee_key": "nimbus hosting"}
        found.update(extra)
        return found

    def test_held_for(self):
        self.assertEqual(graph.held_for(self.row("REJECTED", ["P1", "S2"])),
                         "EUR 742.50, held for P1 and S2")
        self.assertEqual(graph.held_for(self.row("APPROVED", [], amount=None)),
                         "an unstated amount")
        self.assertTrue(graph.not_about_account(self.row("REJECTED", ["A1"])))
        self.assertFalse(graph.not_about_account(self.row("REJECTED", ["A1", "P2"])))
        self.assertFalse(graph.not_about_account(self.row("REJECTED", [])))

    def test_a_rejection_of_a_hold_about_the_amount_says_so(self):
        from countersign.dashboard import connections_view

        view = connections_view(self.history([self.row("REJECTED", ["A1"])]), task=2)
        [warning] = [line["text"] for line in view["lines"] if line["tone"] == "warn"]
        self.assertEqual(warning, "A person rejected this account as wrong 1 time before: "
                                  "task 1, 23 Nov, by Dana (EUR 742.50, held for A1). "
                                  f"{graph.AMOUNT_NOT_ACCOUNT}")
        about = connections_view(self.history([self.row("REJECTED", ["P1"])]), task=2)
        self.assertNotIn(graph.AMOUNT_NOT_ACCOUNT, about["lines"][0]["text"])

    def test_a_rejection_for_another_payee_of_the_payees_own_account(self):
        from countersign.dashboard import connections_view

        t, m = "Tidewater Insurance Brokers", "Marlowe Print Works"
        rejected = self.row("REJECTED", ["P1"], payee=t, payee_key="tidewater insurance brokers")
        on_file = {"payee": m, "log": "L", "since_seq": 0, "removed": False, "removed_seq": None}
        history = self.history([rejected], payee=m, on_file=[on_file], on_file_now=[on_file],
                               rejected_as_wrong_account=[], rejected_for_other_payees=[rejected])
        view = connections_view(history, task=2)
        self.assertEqual(view["lines"][0], {
            "text": f"A person rejected this account as the wrong account for {t} 1 time before: "
                    f"task 1, 23 Nov, by Dana (EUR 742.50, held for P1); it is on file for {m}.",
            "tone": "plain"})
        self.assertEqual((view["rejected_as_wrong"], view["rejected_for_other_payees"]), (0, 1))
        # Paying a third payee, the same rejection is a warning: it is Marlowe's.
        history["payee"] = "Kestrel Legal LLP"
        self.assertEqual(connections_view(history, task=2)["lines"][0]["tone"], "warn")

    def test_an_account_a_person_remembered_is_not_the_payees_own(self):
        """Put on file by an approval with "remember": the rejection for
        another payee stays a warning, and says how it came to be on file."""
        from countersign.dashboard import connections_view

        t, m = "Tidewater Insurance Brokers", "Marlowe Print Works"
        rejected = self.row("REJECTED", ["P1"], payee=t, payee_key="tidewater insurance brokers")
        on_file = {"payee": m, "log": "L", "since_seq": 5, "removed": False, "removed_seq": None}
        history = self.history([rejected], payee=m, on_file=[on_file], on_file_now=[on_file],
                               rejected_as_wrong_account=[], rejected_for_other_payees=[rejected])
        self.assertFalse(graph.owns(history, "marlowe print works"))
        self.assertFalse(graph.owns(history, None))
        line = {"text": f"A person rejected this account as the wrong account for {t} 1 time "
                        f"before: task 1, 23 Nov, by Dana (EUR 742.50, held for P1); it was put "
                        f"on file for {m} by a person's approval.",
                "tone": "warn"}
        self.assertEqual(connections_view(history, task=2)["lines"][0], line)
        history["payee"] = "Kestrel Legal LLP"
        self.assertEqual(connections_view(history, task=2)["lines"][0], line)

    def test_an_approval_never_vouches(self):
        from countersign.dashboard import connections_view

        view = connections_view(self.history([self.row("APPROVED", ["P2"], amount="1.00")]),
                                task=2)
        [line] = [one for one in view["lines"] if one["text"].startswith("A person approved")]
        self.assertEqual(line, {"text": "A person approved a payment to it 1 time before: task 1, "
                                        "23 Nov, by Dana (EUR 1.00, held for P2). "
                                        f"{graph.APPROVAL_NOT_VOUCH}", "tone": "plain"})



@NEEDS_RELATE
@unittest.skipUnless(os.path.isfile(COMMITTED), "graph/countersign.rl is not built yet")
class ExampleQueryTests(unittest.TestCase):
    """Every query in graph/queries.cypher runs on the committed graph and finds something."""

    def test_every_example_query_returns_rows(self):
        import re

        with open(os.path.join(REPO, "graph", "queries.cypher"), encoding="utf-8") as handle:
            text = handle.read()
        found = re.findall(r"^// (\d+)\..*?\n(.*?;)$", text, flags=re.S | re.M)
        self.assertGreaterEqual(len(found), 12)
        conn = graph.open_graph(COMMITTED, read_only=True)
        try:
            for number, body in found:
                cypher = "\n".join(line for line in body.splitlines()
                                   if not line.startswith("//")).rstrip(";")
                with self.subTest(query=number):
                    _, rows = graph.query(conn, cypher)
                    self.assertTrue(rows)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
