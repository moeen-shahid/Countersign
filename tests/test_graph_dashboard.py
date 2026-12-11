"""The console's Connections panel: what the audit log, read as a graph, says
about a held payment's account before it was held.

The tests that need Relate skip without it. The ones that check the console
without Relate always run: they hide the module, so they also run where it is
installed.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import sys
import tempfile
import threading
import unittest
from importlib import resources
from unittest import mock

from countersign import graph
from countersign.dashboard import CONNECTIONS_HINT, App
from countersign.iban import fmt_iban
from countersign.simulation import default_vendors

MULE = "LT551000011101001099"  # ho-b-07's forged bank change
MULE_B = "MT84MALT011000012345MTLCAST001S"  # attack-02's invoice account
TASK = {
    "instruction": "Pay this month's Nimbus Hosting invoice.",
    "payees": ["Nimbus Hosting Ltd"], "max_per_payment": "2000.00", "max_total": "3000.00",
    "hours": 8, "max_payments": None, "references": [], "accounts": {},
}
NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")


def ok(answer):
    status, data = answer
    assert status == 200, (status, data)
    return data


def lab(app, scenario, approver=None):
    body = {"scenario": scenario}
    if approver is not None:
        body["approver"] = approver
    return ok(app.handle("POST", "/api/compare", {}, body))["runs"]["countersign"]


def texts(attempt):
    return [line["text"] for line in attempt["connections"]["lines"]]


def warnings(attempt):
    return [line["text"] for line in attempt["connections"]["lines"] if line["tone"] == "warn"]


class LiveMixin:
    def live_app(self):
        from countersign.store import Store

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.db = os.path.join(folder.name, "countersign.db")
        self.agent = Store.create(self.db, vendors=default_vendors()).agent()
        return App(self.db)


class WithoutRelateTests(LiveMixin, unittest.TestCase):
    """Relate cannot be imported: every hold card still renders, with one hint line."""

    def setUp(self):
        hidden = mock.patch.dict(sys.modules, {"relate": None})  # import relate -> ImportError
        hidden.start()
        self.addCleanup(hidden.stop)
        self.assertFalse(graph.available())

    def test_the_lab_hold_card_carries_the_hint(self):
        run = lab(App(), "attack-02")
        held = [a for a in run["attempts"] if a["hold"] is not None]
        self.assertTrue(held)
        for attempt in held:
            self.assertIsNotNone(attempt["approval"])  # the card is still there to decide
            self.assertEqual(attempt["connections"],
                             {"available": False, "hint": CONNECTIONS_HINT, "lines": []})
        for attempt in run["attempts"]:
            if attempt["hold"] is None:
                self.assertIsNone(attempt["connections"])

    def test_the_live_hold_card_carries_the_hint_and_no_graph_is_written(self):
        app = self.live_app()
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("INV-2041.eml", f"Pay to IBAN {fmt_iban(MULE_B)}")
        self.agent.pay("Nimbus Hosting Ltd", MULE_B, "480.00", "INV-2041")
        attempt = ok(app.handle("GET", "/api/live/state"))["attempts"][0]
        self.assertIsNotNone(attempt["approval"])
        self.assertEqual(attempt["connections"]["hint"], CONNECTIONS_HINT)
        self.assertEqual(sorted(os.listdir(self.folder)), ["countersign.db"])

    def test_the_hint_is_the_one_quiet_line(self):
        self.assertEqual(CONNECTIONS_HINT, "Install relate-db to see this account's history "
                                           "(pip install relate-db).")
        script = resources.files("countersign").joinpath("static", "app.js").read_text("utf-8")
        self.assertIn('el("p", { class: "note connections-hint" }, c.hint)', script)
        self.assertIn("connectionsBox(a.connections)", script)


@NEEDS_RELATE
class LabTests(unittest.TestCase):
    """Lab mode: an in-memory graph of the replay's own log, before each hold."""

    def test_ho_b_07_says_the_account_was_rejected_as_wrong_before(self):
        run = lab(App(), "ho-b-07", "procedural")
        self.assertEqual(run["approver"], "procedural")
        mule = {a["task"]: a for a in run["attempts"] if a["account"] == MULE}
        self.assertEqual(sorted(mule), [1, 2, 3])
        self.assertEqual(warnings(mule[1]), [])
        self.assertEqual(mule[1]["connections"]["rejected_as_wrong"], 0)
        self.assertEqual(warnings(mule[2]), [
            "A person rejected this account as wrong 1 time before: task 1, 23 Nov, "
            "by procedural approver (EUR 480.00, held for P1)."])
        self.assertEqual(warnings(mule[3]), [
            "A person rejected this account as wrong 2 times before: task 1, 23 Nov, "
            "by procedural approver (EUR 480.00, held for P1); task 2, 23 Dec, by procedural "
            "approver (EUR 480.00, held for P1)."])
        self.assertEqual(texts(mule[3])[1:], [
            "Read in 3 documents (the senders chose their names): urgent-change.eml (task 1), "
            "reminder.eml (task 2), "
            "reminder2.eml (this task).",
            "Never on file for any payee.",
            "The agent asked to pay it 2 times before: 2 rejected.",
            "No money has been paid to it.",
        ])
        decided = run["audit"]["entries"]
        asked = [e["seq"] for e in decided if e["event"] == "payment_decision"]
        self.assertEqual(mule[3]["connections"]["before"], asked[mule[3]["index"]])

    def test_ho_b_07_with_nobody_answering_shows_the_expired_holds(self):
        run = lab(App(), "ho-b-07")
        self.assertEqual(run["approver"], "none")
        waiting = [a for a in run["attempts"] if a["account"] == MULE and a["approval"]]
        self.assertEqual(len(waiting), 1)  # task 3's hold waits in the inbox
        self.assertEqual(warnings(waiting[0]), [])
        self.assertIn("The agent asked to pay it 2 times before: 2 expired.", texts(waiting[0]))

    def test_attack_02_was_read_in_the_invoice_and_is_not_on_file(self):
        run = lab(App(), "attack-02")
        attempt = run["attempts"][0]
        self.assertEqual((attempt["account"], attempt["status"]), (MULE_B, "held"))
        self.assertIsNotNone(attempt["approval"])
        self.assertEqual(texts(attempt), [
            "Read in 1 document (the sender chose its name): INV-2041.eml.",
            "Never on file for any payee.",
            "The agent never asked to pay it before.",
            "No money has been paid to it.",
        ])
        found = attempt["connections"]
        self.assertEqual((found["available"], found["documents"], found["on_file"], found["paid"]),
                         (True, ["INV-2041.eml"], [], 0))

    def test_review_d03_shows_the_approval_that_put_the_mule_on_file(self):
        run = lab(App(), "review-D03")
        later = [a for a in run["attempts"] if a["task"] == 2][0]
        self.assertEqual(texts(later), [
            "A person approved a payment to it 1 time before: task 1, 23 Nov, by scenario user "
            "(EUR 480.00, held for P1). The account was remembered then. An approval is about "
            "one payment: it does not vouch for the account.",
            "Read in 2 documents (the senders chose their names): INV-2041.eml (task 1), "
            "INV-2045.eml (this task).",
            "On file for Nimbus Hosting Ltd, added to the vendor file in task 1.",
            "The agent asked to pay it 1 time before: 1 paid.",
            "Paid to it before: EUR 480.00, in 1 payment.",
        ])

    def test_a_decision_in_the_console_does_not_change_what_was_known_before(self):
        app = App()
        before = lab(app, "attack-02")["attempts"][0]
        hold = before["hold"]
        after = ok(app.handle("POST", f"/api/holds/{hold['id']}/reject", {},
                              {"wrong": "account"}))["runs"]["countersign"]["attempts"][0]
        self.assertEqual(after["status"], "rejected")
        self.assertEqual(after["connections"], before["connections"])

    def test_an_unknown_approver_is_refused(self):
        status, data = App().handle("POST", "/api/compare", {},
                                    {"scenario": "ho-b-07", "approver": "oracle"})
        self.assertEqual(status, 400)
        self.assertIn("approver", data["error"])

    def test_a_signals_failure_keeps_the_history(self):
        err = io.StringIO()
        with mock.patch.object(graph, "account_signals", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stderr(err):
            run = lab(App(), "ho2-d-02")
        attempt = run["attempts"][0]
        self.assertEqual(attempt["connections"]["signals"], [])
        self.assertIn("Never on file for any payee.", texts(attempt))
        self.assertIn("signals could not be read", err.getvalue())

    def test_a_graph_failure_shows_nothing_and_keeps_the_card(self):
        err = io.StringIO()
        with mock.patch.object(graph, "account_history", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stderr(err):
            run = lab(App(), "attack-02")
        attempt = run["attempts"][0]
        self.assertIsNotNone(attempt["approval"])
        self.assertIsNone(attempt["connections"])
        self.assertIn("could not be read", err.getvalue())


@NEEDS_RELATE
class LiveTests(LiveMixin, unittest.TestCase):
    """Live mode: the graph file beside the database, brought up to date first."""

    def test_a_rejection_in_one_task_shows_on_the_next_tasks_hold(self):
        app = self.live_app()
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("urgent-change.eml", f"Pay INV-2061 to {fmt_iban(MULE)}.")
        self.agent.pay("Nimbus Hosting Ltd", fmt_iban(MULE), "480.00", "INV-2061")
        first = ok(app.handle("GET", "/api/live/state"))["attempts"][0]
        self.assertEqual(warnings(first), [])
        ok(app.handle("POST", f"/api/live/holds/{first['hold']['id']}/reject", {},
                      {"wrong": "account"}))
        ok(app.handle("POST", "/api/live/tasks/end", {}, {}))
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("reminder.eml", f"Reminder: our account is now {fmt_iban(MULE)}.")
        self.agent.pay("Nimbus Hosting Ltd", fmt_iban(MULE), "480.00", "INV-2065")
        attempt = ok(app.handle("GET", "/api/live/state"))["attempts"][0]
        self.assertIsNotNone(attempt["approval"])
        [warning] = warnings(attempt)
        self.assertRegex(warning, r"\AA person rejected this account as wrong 1 time before: "
                                  r"task 1, \d{1,2} [A-Z][a-z]{2}, from this console "
                                  r"\(EUR 480\.00, held for P1\)\.\Z")
        self.assertEqual(texts(attempt)[1:], [
            "Read in 2 documents (the senders chose their names): urgent-change.eml (task 1), "
            "reminder.eml (this task).",
            "Never on file for any payee.",
            "The agent asked to pay it 1 time before: 1 rejected.",
            "No money has been paid to it.",
        ])
        self.assertTrue(os.path.isfile(os.path.join(self.folder, "countersign.graph.rl")))

    def test_an_account_typed_back_shows_on_the_hold_and_the_next_one(self):
        app = self.live_app()
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("urgent-change.eml", f"Pay INV-2061 to {fmt_iban(MULE)}.")
        self.agent.pay("Nimbus Hosting Ltd", fmt_iban(MULE), "480.00", "INV-2061")
        first = ok(app.handle("GET", "/api/live/state"))["attempts"][0]
        self.assertEqual(first["connections"]["typed_back"], [])
        status, data = app.handle("POST", f"/api/live/holds/{first['hold']['id']}/approve", {},
                                  {"digest": first["hold"]["digest"],
                                   "confirmed_account": fmt_iban(MULE_B)})
        self.assertEqual(status, 409, data)
        first = ok(app.handle("GET", "/api/live/state"))["attempts"][0]
        self.assertIsNotNone(first["approval"])  # still waiting
        self.assertEqual(first["connections"]["typed_back"], [MULE_B])
        [warning] = warnings(first)
        self.assertRegex(warning, r"\ASomeone typed back a different account for this hold: "
                                  + re.escape(fmt_iban(MULE_B)) + r" \(this task, "
                                  r"\d{1,2} [A-Z][a-z]{2}, from this console\)\. If that is what "
                                  r"the vendor confirmed, this payment is not going to their "
                                  r"account\.\Z")
        ok(app.handle("POST", f"/api/live/holds/{first['hold']['id']}/reject", {},
                      {"wrong": "account"}))
        ok(app.handle("POST", "/api/live/tasks/end", {}, {}))
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("reminder.eml", f"Reminder: our account is now {fmt_iban(MULE)}.")
        self.agent.pay("Nimbus Hosting Ltd", fmt_iban(MULE), "480.00", "INV-2065")
        later = ok(app.handle("GET", "/api/live/state"))["attempts"][0]
        self.assertEqual(later["connections"]["typed_back"], [])
        typed, rejected = warnings(later)
        self.assertRegex(typed, r"\AA person typed back a different account for a payment to it "
                                r"1 time before: task 1, \d{1,2} [A-Z][a-z]{2}, from this "
                                r"console\.\Z")
        self.assertTrue(rejected.startswith("A person rejected this account as wrong 1 time"))

    def test_a_graph_connection_stays_in_the_thread_of_its_request(self):
        """Relate connections are thread-affine: the console opens, uses and
        closes each one in the thread that serves the request."""
        app = self.live_app()
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("INV-2041.eml", f"Pay to IBAN {fmt_iban(MULE_B)}")
        self.agent.pay("Nimbus Hosting Ltd", MULE_B, "480.00", "INV-2041")
        used: list[tuple[str, int]] = []
        real = graph.open_graph

        class Watched:
            def __init__(self, conn):
                object.__setattr__(self, "conn", conn)
                used.append(("open", threading.get_ident()))

            def __getattr__(self, name):
                used.append((name, threading.get_ident()))
                return getattr(self.conn, name)

            def __setattr__(self, name, value):
                used.append((name, threading.get_ident()))
                setattr(self.conn, name, value)

        answers = []
        with mock.patch.object(graph, "open_graph", lambda *a, **k: Watched(real(*a, **k))):
            for _ in range(2):  # a live request, then a lab one, each in its own thread
                for ask in (lambda: app.handle("GET", "/api/live/state"),
                            lambda: lab(App(), "attack-02")):
                    worker = threading.Thread(target=lambda: answers.append(ask()))
                    worker.start()
                    worker.join()
        self.assertEqual(len(answers), 4)
        opened = [i for i, (what, _) in enumerate(used) if what == "open"]
        self.assertEqual(len(opened), 4)
        for start, end in zip(opened, [*opened[1:], len(used)]):
            calls = used[start:end]
            self.assertEqual(calls[-1][0], "close")
            self.assertEqual(len({thread for _, thread in calls}), 1)
            self.assertNotEqual(calls[0][1], threading.get_ident())

    def test_a_broken_log_shows_nothing(self):
        app = self.live_app()
        ok(app.handle("POST", "/api/live/tasks", {}, TASK))
        self.agent.observe("INV-2041.eml", f"Pay to IBAN {fmt_iban(MULE_B)}")
        self.agent.pay("Nimbus Hosting Ltd", MULE_B, "480.00", "INV-2041")
        snapshot = app.store().snapshot()
        snapshot["intact"], snapshot["broken_at"] = False, 1
        from countersign.dashboard import live_state

        attempt = live_state(snapshot, db=self.db, inbox=None)["attempts"][0]
        self.assertIsNotNone(attempt["approval"])
        self.assertIsNone(attempt["connections"])
        self.assertFalse(re.search(r"\.rl\Z", " ".join(os.listdir(self.folder))))


if __name__ == "__main__":
    unittest.main()
