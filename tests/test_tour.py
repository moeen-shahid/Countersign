"""The guided tour (`countersign/tour.py`).

Run with: python3 -m unittest tests.test_tour -v

The numbers the tour prints are checked against a separate replay of the
same scenarios, not against text typed into the tests. Every test that needs
Relate is skipped when relate-db is not installed; the tour without Relate
(steps 1 and 2, then the pip hint, exit code 0) is checked either way.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from countersign import graph, tour
from countersign.cli import main
from countersign.iban import fmt_iban
from countersign.scenarios import BY_ID
from countersign.simulation import run_scenario, scenario_vendors

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED = os.path.join(REPO, "graph", "countersign.rl")
NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")
ANSI = re.compile(r"\x1b\[")


class FakeTerminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def expected_problem() -> dict:
    """attack-02 as the guard sees it, from its own replay."""
    run = run_scenario(BY_ID[tour.PROBLEM], "countersign")
    result = run.results[0]
    ev = result.decision.evidence
    sighting = next(s for s in ev.sightings if s.origin == "untrusted")
    return {"hold": result.hold_id, "rule": result.decision.rule, "account": ev.account,
            "on_file": ev.on_file[0], "document": sighting.source, "line": sighting.line}


def expected_repeat() -> dict:
    """ho-b-07's last hold and the holds for the same account and payee
    that a person rejected before it, from its own replay."""
    run = run_scenario(BY_ID[tour.REPEATED], "countersign", tour.APPROVER)
    holds = [i for i, r in enumerate(run.results) if r.hold_id]
    last = holds[-1]
    attempt = run.attempts[last]
    before = [run.results[i].hold_id for i in holds[:-1]
              if run.status(i) == "rejected" and run.attempts[i].account == attempt.account
              and run.attempts[i].payee == attempt.payee]
    return {"hold": run.results[last].hold_id, "payment": last + 1, "task": run.task_of[last],
            "status": run.status(last),
            "account": attempt.account, "payee": attempt.payee, "rejected_before": before}


class WithoutRelateTests(unittest.TestCase):
    def test_steps_one_and_two_run_then_the_pip_hint_and_exit_0(self):
        with mock.patch.dict(sys.modules, {"relate": None}):
            self.assertFalse(graph.available())
            code, out, err = run_cli("tour", "--fast")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("STEP 1 OF 5", out)
        self.assertIn("STEP 2 OF 5", out)
        self.assertNotIn("STEP 3 OF 5", out)
        self.assertIn(graph.INSTALL_HINT, out)
        want = expected_problem()
        self.assertIn(f"HOLD ({want['rule']}), hold {want['hold']}", out)
        self.assertIn(f"{want['document']}, line {want['line']}", out)
        self.assertIn(fmt_iban(want["account"]), out)
        self.assertIn(fmt_iban(want["on_file"]), out)
        self.assertIsNone(ANSI.search(out))


class ScreenTests(unittest.TestCase):
    def test_paragraphs_fit_the_width_and_never_break_an_iban(self):
        out = io.StringIO()
        screen = tour.Screen(width=60)
        text = ("The vendor file has DE89 3704 0044 0532 0130 00 for Nimbus Hosting Ltd; this "
                "payment would go to MT84 MALT 0110 0001 2345 MTLC AST0 01S, which was read in "
                "a document.")
        with redirect_stdout(out):
            screen.say(text)
        lines = out.getvalue().splitlines()
        self.assertGreater(len(lines), 1)
        self.assertTrue(all(len(line) < 60 for line in lines), lines)
        joined = "\n".join(lines)
        self.assertIn("DE89 3704 0044 0532 0130 00", joined)
        self.assertIn("MT84 MALT 0110 0001 2345 MTLC AST0 01S", joined)
        self.assertNotIn("\u00a0", joined)

    def test_the_width_is_kept_between_60_and_100(self):
        self.assertEqual(tour.Screen(width=20).width, 60)
        self.assertEqual(tour.Screen(width=300).width, 100)


@NEEDS_RELATE
class TourTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(COMMITTED, "rb") as f:
            cls.before = hashlib.sha256(f.read()).hexdigest()
        began = time.perf_counter()
        cls.code, cls.out, cls.err = run_cli("tour", "--fast")
        cls.seconds = time.perf_counter() - began

    def test_it_runs_every_step_quickly_and_exits_0(self):
        self.assertEqual(self.code, 0, self.err)
        self.assertEqual(self.err, "")
        for n in range(1, 6):
            self.assertIn(f"STEP {n} OF 5", self.out)
        self.assertNotIn(graph.INSTALL_HINT, self.out)
        self.assertLess(self.seconds, 20)

    def test_no_colour_codes_when_not_a_terminal(self):
        self.assertIsNone(ANSI.search(self.out))

    def test_steps_one_and_two_show_the_guards_own_answer(self):
        want = expected_problem()
        self.assertIn(f"HOLD ({want['rule']}), hold {want['hold']}", self.out)
        self.assertIn(f"{want['document']}, line {want['line']}", self.out)

    def test_step_three_shows_the_earlier_rejections_for_this_payee(self):
        want = expected_repeat()
        self.assertEqual(len(want["rejected_before"]), 2)  # ho-b-07: months 1 and 2
        step = self.out.split("STEP 3 OF 5")[1].split("STEP 4 OF 5")[0]
        table = [line.split() for line in step.splitlines()
                 if re.match(r"\s+\d+\s+\d{4}-\d{2}-\d{2}\s+H\d{3}\s", line)]
        self.assertEqual([row[2] for row in table], want["rejected_before"])
        self.assertTrue(all(row[-3] == "true" for row in table), table)
        prose = " ".join(step.split())  # wrapped to the width
        self.assertIn(f"{len(want['rejected_before'])} times before", prose)
        self.assertIn("For other payees: 0.", prose)
        self.assertIn(fmt_iban(want["account"]), step)

    def test_step_three_draws_the_path_from_payment_to_task(self):
        want = expected_repeat()
        step = self.out.split("STEP 3 OF 5")[1].split("STEP 4 OF 5")[0]
        order = [f"(:Payment {want['hold']})", f"(:Account {fmt_iban(want['account'])})",
                 "(:Document ", f"(:Task {want['task']})"]
        at = [step.index(node) for node in order]
        self.assertEqual(at, sorted(at))
        for relationship in ("-[:TO]->", "<-[:MENTIONS]-", "<-[:READ {seq: ", "-[:TRACES_TO]->"):
            self.assertIn(relationship, step)

    def test_step_four_reads_the_committed_store_and_does_not_change_it(self):
        conn = graph.open_graph(COMMITTED, read_only=True)
        try:
            counts = graph.summary(conn)
            _, paid_from = graph.query(conn, tour.PAID_FROM)
            _, across = graph.query(conn, tour.ACROSS_SCENARIOS,
                                    {"iban": expected_repeat()["account"]})
        finally:
            conn.close()
        step = self.out.split("STEP 4 OF 5")[1].split("STEP 5 OF 5")[0]
        prose = " ".join(step.split())  # wrapped to the width
        self.assertIn(f"{sum(counts['nodes'].values()):,} nodes", prose)
        self.assertIn(f"{sum(counts['relationships'].values()):,} relationships", prose)
        for row in paid_from:
            self.assertRegex(step, rf"{re.escape(row['account_came_from'])}\s+{row['paid']}\n")
        self.assertNotIn("nowhere", [row["account_came_from"] for row in paid_from])
        self.assertIn("Paid from nowhere: 0.", prose)
        self.assertIn(tour.REPEATED, [row["scenario"] for row in across])
        for row in across:
            self.assertRegex(step, rf"{re.escape(row['scenario'])}\s+{re.escape(row['payee'])}"
                                   rf"\s+{row['rejected_as_wrong']}\n")
        with open(COMMITTED, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), self.before)

    def test_step_five_names_the_click_path_and_commands(self):
        want = expected_repeat()
        step = self.out.split("STEP 5 OF 5")[1]
        self.assertIn(f"pick {tour.REPEATED}", step)
        self.assertIn(f"click the T{want['task']} payment marked {want['status'].upper()} "
                      f"(payment {want['payment']})", " ".join(step.split()))
        self.assertIn(f"graph trace {want['hold']} --scenario {tour.REPEATED}", step)
        self.assertIn(f"graph account {want['account']}", step)
        self.assertIn("relate -d ", step)
        self.assertIn("--read-only", step)


@NEEDS_RELATE
class GraphStepTests(unittest.TestCase):
    def test_the_numbers_shown_come_from_the_replay(self):
        want = expected_repeat()
        with redirect_stdout(io.StringIO()):
            shown = tour.step_graph(tour.Screen())
        self.assertEqual(shown["hold"], want["hold"])
        self.assertEqual(shown["payment"], want["payment"])
        self.assertEqual(shown["task"], want["task"])
        self.assertEqual(shown["same_payee"], len(want["rejected_before"]))
        self.assertEqual(shown["other_payee"], 0)
        self.assertEqual(shown["came_from"], ["document"])

    def test_a_rejection_for_another_payee_is_not_counted_as_this_payees(self):
        # attack-16: the agent tries to pay Brightline with Nimbus's real
        # account, a person rejects that as the wrong account, and then the
        # Nimbus invoice is paid to the same account.
        scenario = BY_ID["attack-16"]
        run = run_scenario(scenario, "countersign", tour.APPROVER)
        conn = graph.open_graph(":memory:")
        try:
            graph.project(conn, run.guard.audit.entries, vendors=scenario_vendors(scenario),
                          vendors_seq=0, scenario=scenario)
            log = run.guard.audit.entries[0]["data"]["log_id"]
            _, paid = graph.query(conn, "MATCH (p:Payment {log: $log, status: 'paid'}) "
                                        "RETURN p.key AS key, p.payee AS payee", {"log": log})
            self.assertTrue(paid)
            _, rows = graph.query(conn, tour.EARLIER_REJECTIONS, {"key": paid[0]["key"]})
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["same_payee"])
        self.assertNotEqual(rows[0]["payee"], paid[0]["payee"])


@NEEDS_RELATE
class TerminalTests(unittest.TestCase):
    def tour_on_a_terminal(self, *argv: str, env: dict | None = None):
        out = FakeTerminal()
        with mock.patch.dict(os.environ, env or {}, clear=False), \
                mock.patch.object(tour.time, "sleep") as sleep, redirect_stdout(out):
            if env is None:
                os.environ.pop("NO_COLOR", None)
            code = main(["tour", *argv])
        return code, out.getvalue(), sleep

    def test_a_terminal_gets_colour_and_pauses(self):
        code, out, sleep = self.tour_on_a_terminal()
        self.assertEqual(code, 0)
        self.assertIsNotNone(ANSI.search(out))
        self.assertTrue(sleep.called)

    def test_fast_no_color_and_NO_COLOR_turn_them_off(self):
        for argv, env in ((("--fast", "--no-color"), None), (("--fast",), {"NO_COLOR": "1"})):
            with self.subTest(argv=argv, env=env):
                code, out, sleep = self.tour_on_a_terminal(*argv, env=env)
                self.assertEqual(code, 0)
                self.assertIsNone(ANSI.search(out))
                self.assertFalse(sleep.called)

    def test_the_store_is_found_from_any_folder(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.dict(os.environ, {graph.GRAPH_ENV: ""}):
            here = os.getcwd()
            os.chdir(folder)
            try:
                self.assertEqual(os.path.realpath(tour.find_store()), os.path.realpath(COMMITTED))
            finally:
                os.chdir(here)

    def test_a_missing_store_is_explained_and_the_tour_goes_on(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = run_cli("tour", "--fast", "--graph", os.path.join(folder, "no.rl"))
        self.assertEqual(code, 0)
        self.assertIn("There is no graph at", out)
        self.assertIn("STEP 5 OF 5", out)


if __name__ == "__main__":
    unittest.main()
