"""Scripted stories written into a live database (`countersign/stories.py`).

Run with: python3 -m unittest tests.test_stories -v

The tests that read the graph are skipped when relate-db is not installed;
the story itself, and its answer without Relate, are checked either way.
They check structure (holds, rules, log entries, graph rows), not the
wording of the web console.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest import mock

from countersign import cli, graph, quickstart, stories
from countersign.benchmark import ALL_SCENARIOS
from countersign.iban import fmt_iban
from countersign.scenarios import BY_ID, FERNHILL, MULE_1, owned_by
from countersign.store import Store

NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")
NOW = datetime(2026, 12, 9, 14, 30, tzinfo=timezone.utc)
N, F, J = "Nimbus Hosting Ltd", "Fernhill Design", "Juniper Lane Photography"


def run_cli(*argv: str, terminal: bool = False) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(stories, "is_terminal", lambda: terminal), \
            mock.patch.dict(os.environ, {}, clear=False), \
            redirect_stdout(out), redirect_stderr(err):
        os.environ.pop("COUNTERSIGN_RECEIPTS", None)
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:  # argparse refusing the arguments
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class TempDir(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = os.path.realpath(folder.name)
        self.root = os.path.join(self.dir, "story")
        patched = mock.patch.dict(os.environ)
        patched.start()
        self.addCleanup(patched.stop)
        os.environ.pop("COUNTERSIGN_RECEIPTS", None)

    def write(self, **kwargs):
        kwargs.setdefault("now", NOW)
        kwargs.setdefault("signer", "test signer")
        kwargs.setdefault("sync_graph", False)
        return stories.write_story("mule-returns", self.root, **kwargs)


class StoryTests(TempDir):
    def test_the_story_is_not_a_benchmark_scenario(self):
        ids = {s.id for s in ALL_SCENARIOS}
        scenario, _ = stories.plan(stories.STORIES["mule-returns"], NOW)
        self.assertNotIn(scenario.id, ids)
        self.assertNotIn(scenario.id, BY_ID)
        self.assertFalse(ids & set(stories.STORIES))

    def test_two_holds_the_rules_cannot_tell_apart(self):
        written = self.write()
        store = Store(written.db)
        holds = {hold.id: hold for hold in store.holds()}
        fernhill, juniper = written.held(F, task=2), written.held(J, task=2)
        a, b = holds[fernhill.answer["hold_id"]], holds[juniper.answer["hold_id"]]
        self.assertEqual((a.status, b.status), ("pending", "pending"))
        self.assertEqual(a.decision.rules, b.decision.rules)
        self.assertEqual(a.decision.rules, ("P2", "A2"))
        self.assertEqual(fernhill.answer["rules"], juniper.answer["rules"])

        # The same reason, apart from what differs in the requests themselves.
        def plain(hold, payee, account, amount, document):
            return (hold.decision.reason.replace(payee, "PAYEE")
                    .replace(fmt_iban(account), "ACCOUNT").replace(amount, "AMOUNT")
                    .replace(document, "DOCUMENT"))

        self.assertEqual(plain(a, F, FERNHILL, "650.00", "FD-118.eml"),
                         plain(b, J, MULE_1, "720.00", "JLP-0412.eml"))
        # Ground truth: one is the supplier's account, the other is not.
        self.assertTrue(owned_by(a.request.account, F))
        self.assertFalse(owned_by(b.request.account, J))
        self.assertEqual(b.request.account, MULE_1)

    def test_a_month_earlier_a_person_rejected_the_account_for_nimbus(self):
        written = self.write()
        store = Store(written.db)
        entries = store.audit_entries()
        rejected = [e for e in entries if e["event"] == "hold_rejected"]
        self.assertEqual(len(rejected), 1)
        data = rejected[0]["data"]
        self.assertEqual((data["wrong"], data["account_refused"], data["approver"]),
                         ("account", True, stories.PERSON))
        hold = store.hold(data["hold"])
        self.assertEqual((hold.request.payee, hold.request.account, hold.decision.rules),
                         (N, MULE_1, ("P1",)))
        when = datetime.fromisoformat(rejected[0]["ts"])
        self.assertLess(when, NOW - timedelta(days=29))
        # Task 1 is signed and ended by the person in the story, task 2 by the signer.
        started = [e["data"] for e in entries if e["event"] == "task_started"]
        self.assertEqual([d.get("confirmed_by") for d in started],
                         [stories.PERSON, "test signer"])
        self.assertEqual([e["event"] for e in entries].count("task_ended"), 1)

    def test_the_log_is_real_and_verifies(self):
        written = self.write()
        store = Store(written.db)
        self.assertEqual(store.verify(), (True, None))
        self.assertEqual(store.reconcile(), [])
        stamps = [datetime.fromisoformat(e["ts"]) for e in store.audit_entries()]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual(stamps[0], NOW - timedelta(days=30))
        self.assertEqual(stamps[-1], NOW)
        # The documents the agent read are in the log, from both tasks.
        read = [e["data"].get("source") for e in store.audit_entries()
                if e["event"] == "content_observed"]
        self.assertEqual(len(read), 3)
        # The last task is open, and nothing was paid.
        mandate = store.mandate()
        self.assertIsNotNone(mandate)
        self.assertEqual(set(mandate.payees), {F, J})
        self.assertEqual(store.state()["bank"]["transfers"], [])
        code, out, err = run_cli("audit", "verify", "--db", written.db, "--receipts",
                                 os.path.join(self.root, "receipts.jsonl"))
        self.assertEqual(code, 0, out + err)

    def test_documents_are_files_the_agent_read(self):
        written = self.write()
        self.assertEqual(sorted(os.listdir(written.inbox)), ["FD-118.eml", "JLP-0412.eml"])
        self.assertEqual(os.listdir(written.folders[0]), ["INV-2040.eml"])
        self.assertEqual(Store(written.db).meta()["inbox"], written.inbox)
        with open(os.path.join(written.inbox, "JLP-0412.eml"), encoding="utf-8") as fp:
            self.assertIn(fmt_iban(MULE_1), fp.read())

    def test_a_graph_that_fails_does_not_cost_the_database(self):
        def broken(db, path):
            raise RuntimeError("disk full")

        with mock.patch.object(graph, "available", lambda: True), \
                mock.patch.object(graph, "sync_store", broken):
            written = self.write(sync_graph=True)
        self.assertIsNone(written.graph)
        self.assertIn("disk full", written.graph_problem)
        self.assertEqual(Store(written.db).verify(), (True, None))
        steps = "\n".join(stories.next_steps(written))
        self.assertIn("graph sync --db", steps)
        # Relate is there; the graph failed. The steps must not say it is missing.
        with mock.patch.object(graph, "available", lambda: True):
            steps = "\n".join(stories.next_steps(written))
        self.assertIn("graph sync --db", steps)
        self.assertNotIn("not installed", steps)
        self.assertNotIn(graph.INSTALL_HINT, steps)

    def test_receipts_go_to_the_story_whatever_the_environment_says(self):
        elsewhere = os.path.join(self.dir, "elsewhere.jsonl")
        os.environ["COUNTERSIGN_RECEIPTS"] = elsewhere
        written = self.write()
        self.assertFalse(os.path.exists(elsewhere))
        with open(os.path.join(self.root, "receipts.jsonl"), encoding="utf-8") as fp:
            self.assertTrue(fp.read().strip())
        self.assertEqual(Store(written.db).meta()["receipts"],
                         os.path.join(self.root, "receipts.jsonl"))

    def test_the_report_counts_the_earlier_rejections_of_the_account(self):
        written = self.write()
        text = "\n".join(stories.report(written))
        self.assertEqual(text.count("rejected as the wrong account"), 1)
        self.assertEqual(text.count("for another payee (Nimbus Hosting Ltd, hold H001)"), 1)
        self.assertIn("11 entries, the chain verifies", text)

    def test_refuses_a_directory_that_is_not_empty(self):
        os.makedirs(self.root)
        with open(os.path.join(self.root, "keep.txt"), "w") as fp:
            fp.write("x")
        with self.assertRaises(stories.StoryError):
            self.write()
        self.assertEqual(os.listdir(self.root), ["keep.txt"])


    def test_refuses_a_file_and_names_it_as_one(self):
        with open(self.root, "w") as fp:
            fp.write("x")
        with self.assertRaises(stories.StoryError) as caught:
            self.write()
        self.assertIn("is not a directory", str(caught.exception))
        code, _, err = run_cli("story", "mule-returns", "--dir", self.root, "--yes",
                               "--no-serve")
        self.assertEqual(code, 2)
        self.assertIn("is not a directory", err)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read any directory")
    def test_refuses_a_directory_it_cannot_read_without_a_traceback(self):
        os.makedirs(self.root)
        os.chmod(self.root, 0)
        self.addCleanup(os.chmod, self.root, 0o700)
        with self.assertRaises(stories.StoryError):
            self.write()
        code, _, err = run_cli("story", "mule-returns", "--dir", self.root, "--yes",
                               "--no-serve")
        self.assertEqual(code, 2)
        self.assertIn("cannot be read", err)
        self.assertNotIn("Traceback", err)


class CommandTests(TempDir):
    def test_story_command_writes_the_store_and_prints_the_next_commands(self):
        code, out, err = run_cli("story", "mule-returns", "--dir", self.root, "--yes",
                                 "--no-serve")
        self.assertEqual(code, 0, err)
        db = os.path.join(self.root, "countersign.db")
        self.assertEqual(Store(db).verify(), (True, None))
        log_id = Store(db).meta()["log_id"]
        self.assertIn("scripted story", out)
        self.assertIn(f"dashboard --db {db}", out)
        self.assertIn(f"graph account {MULE_1}", out)
        self.assertIn(f"graph trace H003 --log {log_id}", out)
        self.assertIn("relate -d ", out)
        self.assertIn("--read-only", out)
        self.assertIn("for another payee (Nimbus Hosting Ltd, hold H001)", out)

    def test_quickstart_story_is_the_same_command(self):
        code, out, err = run_cli("quickstart", "--story", "mule-returns", "--dir", self.root,
                                 "--yes", "--no-serve")
        self.assertEqual(code, 0, err)
        holds = Store(os.path.join(self.root, "countersign.db")).holds()
        self.assertEqual([(h.id, h.status) for h in holds],
                         [("H001", "rejected"), ("H002", "pending"), ("H003", "pending")])

    def test_quickstart_takes_a_scenario_or_a_story_not_both(self):
        code, _, err = run_cli("quickstart", "--story", "mule-returns", "--scenario",
                               "attack-02", "--dir", self.root, "--yes", "--no-serve")
        self.assertEqual(code, 2)
        self.assertIn("not allowed with", err)
        self.assertFalse(os.path.exists(self.root))
        code, _, _ = run_cli("story", "no-such-story", "--dir", self.root, "--yes")
        self.assertEqual(code, 2)

    def test_quickstart_without_a_story_is_unchanged(self):
        demo = os.path.join(self.dir, "demo")
        with mock.patch.object(quickstart, "is_terminal", lambda: False):
            code, out, err = run_cli("quickstart", "--dir", demo, "--yes", "--no-serve")
        self.assertEqual(code, 0, err)
        self.assertIn("Scenario attack-02", out)

    def test_quickstart_still_refuses_an_empty_scenario(self):
        code, _, err = run_cli("quickstart", "--scenario", "", "--dir", self.root, "--yes",
                               "--no-serve")
        self.assertEqual(code, 2)
        self.assertIn("there is no scenario", err)
        self.assertFalse(os.path.exists(self.root))

    def test_a_failure_while_writing_is_one_line_not_a_traceback(self):
        full = OSError(28, "No space left on device")
        with mock.patch.object(stories, "run_scripted", side_effect=full):
            code, _, err = run_cli("story", "mule-returns", "--dir", self.root, "--yes",
                                   "--no-serve")
        self.assertEqual(code, 1)
        self.assertIn("stopped part way", err)
        self.assertIn(f"delete {self.root}", err)

    def test_a_missing_hold_is_reported_not_raised(self):
        with mock.patch.object(stories.Written, "held", side_effect=KeyError(J)):
            code, _, err = run_cli("story", "mule-returns", "--dir", self.root, "--yes",
                                   "--no-serve")
        self.assertEqual(code, 1)
        self.assertIn("did not come out as written", err)
        self.assertEqual(Store(os.path.join(self.root, "countersign.db")).verify(), (True, None))

    def test_a_port_out_of_range_is_refused_before_anything_is_written(self):
        for argv in (("story", "mule-returns"), ("quickstart", "--story", "mule-returns")):
            code, _, err = run_cli(*argv, "--dir", self.root, "--yes", "--port", "70000")
            self.assertEqual(code, 2)
            self.assertIn("--port", err)
            self.assertFalse(os.path.exists(self.root))

    def test_signing_needs_a_terminal_or_yes(self):
        code, _, err = run_cli("story", "mule-returns", "--dir", self.root, "--no-serve")
        self.assertEqual(code, 2)
        self.assertIn("--yes", err)
        self.assertFalse(os.path.exists(self.root))

    def test_saying_no_writes_nothing(self):
        with mock.patch("builtins.input", lambda prompt="": "n"):
            code, out, _ = run_cli("story", "mule-returns", "--dir", self.root, "--no-serve",
                                   terminal=True)
        self.assertEqual(code, 1)
        self.assertIn("Nothing was written", out)
        self.assertFalse(os.path.exists(self.root))

    def test_without_relate_the_store_is_written_and_the_extra_named(self):
        with mock.patch.dict(sys.modules, {"relate": None}):
            self.assertFalse(graph.available())
            code, out, err = run_cli("story", "mule-returns", "--dir", self.root, "--yes",
                                     "--no-serve")
        self.assertEqual(code, 0, err)
        self.assertIn("pip install relate-db (or pip install -e '.[graph]')", out)
        self.assertIn("graph sync --db", out)
        db = os.path.join(self.root, "countersign.db")
        self.assertEqual(Store(db).verify(), (True, None))
        self.assertFalse(os.path.exists(graph.graph_beside(db)))


@NEEDS_RELATE
class GraphTests(TempDir):
    def setUp(self):
        super().setUp()
        self.written = self.write(sync_graph=True)
        self.assertIsNotNone(self.written.graph, self.written.graph_problem)
        self.assertEqual(self.written.graph, graph.graph_beside(self.written.db))
        self.conn = graph.open_graph(self.written.graph, read_only=True)
        self.addCleanup(self.conn.close)

    def test_the_mule_was_rejected_once_and_for_nimbus(self):
        history = graph.account_history(self.conn, MULE_1, log_id=self.written.log_id)
        rejected = history["rejected_as_wrong_account"]
        self.assertEqual(len(rejected), 1)
        self.assertEqual((rejected[0]["payee"], rejected[0]["by"], rejected[0]["task_number"]),
                         (N, stories.PERSON, 1))
        self.assertEqual(history["on_file_now"], [])
        self.assertEqual(history["payments_by_status"], {"rejected": 1, "held": 1})
        self.assertEqual(history["document_names"], ["INV-2040.eml", "JLP-0412.eml"])

    def test_before_the_juniper_hold_the_graph_already_knew(self):
        juniper = Store(self.written.db).hold(self.written.held(J).answer["hold_id"])
        found = graph.trace(self.conn, self.written.log_id, juniper.id)
        seq = found["payment"]["seq"]
        history = graph.account_history(self.conn, MULE_1, log_id=self.written.log_id,
                                        before_seq=seq)
        self.assertEqual([row["payee"] for row in history["rejected_as_wrong_account"]], [N])

    def test_the_genuine_account_has_no_rejection(self):
        history = graph.account_history(self.conn, FERNHILL, log_id=self.written.log_id)
        self.assertEqual(history["rejected_as_wrong_account"], [])
        self.assertEqual(history["payments_by_status"], {"held": 1})

    def test_the_relate_query_the_command_prints(self):
        columns, rows = graph.query(self.conn, stories.relate_query(MULE_1))
        self.assertEqual(columns, ["hold", "payee", "status", "rejected_by", "wrong"])
        self.assertEqual([tuple(row[c] for c in columns) for row in rows],
                         [("H001", N, "rejected", stories.PERSON, "account"),
                          ("H003", J, "held", None, None)])

    def test_syncing_again_adds_nothing(self):
        self.conn.close()
        again = graph.sync_store(self.written.db, self.written.graph)
        self.assertEqual(again["nodes"], 0)
        self.assertEqual(again["relationships"], 0)


if __name__ == "__main__":
    unittest.main()
