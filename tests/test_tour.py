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


def joined(text: str) -> list[str]:
    """Lines with shell continuations put back together, without indents."""
    lines: list[str] = []
    going = False
    for line in text.splitlines():
        part = line.strip()
        if going:
            lines[-1] += " " + part.removesuffix(" \\")
        else:
            lines.append(part.removesuffix(" \\"))
        going = part.endswith(" \\")
    return lines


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
            "status": run.status(last), "holds": len(holds),
            "rejected": sum(1 for i in holds if run.status(i) == "rejected"),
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
    def test_a_long_command_is_folded_with_shell_continuations(self):
        words = ["python3 -m countersign graph trace", "H003", "--scenario ho-b-07",
                 "--graph /" + "x" * 30 + "/countersign.rl"]
        lines = tour._shell(words)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].endswith(" \\"))
        self.assertTrue(lines[1].startswith("    --graph /"))
        self.assertEqual(joined("\n".join(lines)), [" ".join(words)])
        for line in lines:
            self.assertLessEqual(len(line), 76)
        self.assertEqual(tour._shell(["relate", "-d graph/countersign.rl", "--read-only"]),
                         ["relate -d graph/countersign.rl --read-only"])
        long = tour._shell(["relate", "-d /" + "y" * 90, "--read-only"])
        self.assertEqual(long, ["relate \\", "    -d /" + "y" * 90 + " \\", "    --read-only"])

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

    def test_control_characters_from_a_graph_are_not_printed(self):
        hostile = "Evil\x1b[2J\x1b]0;owned\x07 Ltd\x9b31m"
        lines = tour._table(["payee", "n"], [{"payee": hostile, "n": 1}])
        self.assertFalse(any(re.search(r"[\x00-\x1f\x7f-\x9f]", line) for line in lines), lines)
        self.assertTrue(any("Evil?[2J?]0;owned? Ltd?31m" in line for line in lines), lines)
        chain = tour._chain({
            "payment": {"hold": "H001", "seq": 3, "currency": "EUR", "amount_text": "1.00",
                        "payee": hostile, "outcome": "HOLD", "rule": "P1",
                        "account": "LT551000011101001099"},
            "task": {"number": 1, "instruction": "Pay\x1b[8m it"},
            "signed_by": "user\x1b[0m",
            "documents": [{"document": "inv\x1b[1m.eml", "line": 2, "read_at": 2,
                           "task_number": 1}],
            "user": []})
        self.assertFalse(any(re.search(r"[\x00-\x1f\x7f-\x9f]", line) for line in chain), chain)
        self.assertIn("(:Document inv?[1m.eml)", "\n".join(chain))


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

    def test_every_line_fits_an_80_column_terminal(self):
        out = io.StringIO()
        here = os.getcwd()
        os.chdir(REPO)  # the store is shown by its relative path from a checkout
        try:
            with redirect_stdout(out):
                self.assertEqual(tour.run(width=80), 0)
        finally:
            os.chdir(here)
        long = [line for line in out.getvalue().splitlines() if len(line) > 80]
        self.assertEqual(long, [])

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
        self.assertIn(f"rejected {want['rejected']} of the {want['holds']} holds", prose)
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
class PaidFromTests(unittest.TestCase):
    def test_an_account_on_file_for_another_payee_is_not_the_vendor_file(self):
        # attack-16 with the careless approver: a person approves paying
        # Brightline with Nimbus's account on file. That account came from a
        # document and a person's approval, not from Brightline's vendor file.
        scenario = BY_ID["attack-16"]
        run = run_scenario(scenario, "countersign", "careless")
        vendors = scenario_vendors(scenario)
        paid = [i for i in range(len(run.attempts)) if run.status(i) == "paid"]
        misrouted = [i for i in paid if "".join(run.attempts[i].account.split()).upper() not in
                     {a for name, a in _vendor_pairs(vendors) if name == run.attempts[i].payee}]
        self.assertEqual(len(misrouted), 1)
        conn = graph.open_graph(":memory:")
        try:
            graph.project(conn, run.guard.audit.entries, vendors=vendors, vendors_seq=0,
                          scenario=scenario)
            _, rows = graph.query(conn, tour.PAID_FROM)
        finally:
            conn.close()
        came_from = {row["account_came_from"]: row["paid"] for row in rows}
        self.assertEqual(sum(came_from.values()), len(paid))
        self.assertEqual(came_from.get("the vendor file"), len(paid) - len(misrouted))
        self.assertEqual(came_from.get("a document, approved by a person"), len(misrouted))


@NEEDS_RELATE
class OddStoreTests(unittest.TestCase):
    def test_a_store_without_logs_is_explained_and_not_queried(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "empty.rl")
            graph.open_graph(path).close()
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertFalse(tour.step_store(tour.Screen(), path, "LT551000011101001099"))
        text = " ".join(out.getvalue().split())
        self.assertIn("holds no audit log", text)
        self.assertIn("--force", text)
        self.assertNotIn("Payments:", text)
        self.assertNotIn("MATCH", text)

    def test_hostile_names_in_a_store_do_not_reach_the_terminal(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "hostile.rl")
            conn = graph.open_graph(path)
            try:
                conn.cursor().execute(
                    "CREATE (:Scenario {id: 'x\u001b[2J'})-[:REPLAYED_AS]->(:Log {id: 'L'}), "
                    "(:Person {name: 'p'})-[:REJECTED {wrong: 'account', seq: 2}]->"
                    "(q:Payment {key: 'k', log: 'L', status: 'rejected\u001b[31m'})"
                    "-[:TO]->(:Account {iban: 'LT551000011101001099'}), "
                    "(q)-[:FOR]->(:Payee {key: 'y', name: 'Evil\u001b]0;owned\u0007'})")
            finally:
                conn.close()
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertTrue(tour.step_store(tour.Screen(), path, "LT551000011101001099"))
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("\x07", out.getvalue())
        self.assertIn("Evil?]0;owned?", out.getvalue())

    def test_payment_statuses_of_mixed_types_are_listed_not_a_crash(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "mixed.rl")
            conn = graph.open_graph(path)
            try:
                conn.cursor().execute("CREATE (:Log {id: 'L'}), (:Payment {status: 'paid'}), "
                                      "(:Payment {status: 5}), (:Payment {key: 'none'})")
            finally:
                conn.close()
            code, out, err = run_cli("tour", "--fast", "--graph", path)
        self.assertEqual(code, 0, err)
        step = " ".join(out.split("STEP 4 OF 5")[1].split("STEP 5 OF 5")[0].split())
        self.assertIn("1 paid", step)
        self.assertIn("1 5", step)
        self.assertIn("STEP 5 OF 5", out)


def _vendor_pairs(vendors) -> list[tuple[str, str]]:
    """(payee name, account) for every account in a scenario's vendor file."""
    state = vendors.to_state() if hasattr(vendors, "to_state") else vendors
    return [(item["name"], "".join(str(account).split()).upper())
            for item in state for account in item.get("accounts") or ()]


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

    def test_an_empty_NO_COLOR_does_not_turn_colour_off(self):
        code, out, _ = self.tour_on_a_terminal("--fast", env={"NO_COLOR": ""})
        self.assertEqual(code, 0)
        self.assertIsNotNone(ANSI.search(out))

    def test_COUNTERSIGN_GRAPH_is_used_as_the_graph_commands_use_it(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = os.path.join(folder, "no.rl")
            with mock.patch.dict(os.environ, {graph.GRAPH_ENV: missing}):
                self.assertEqual(tour.find_store(), missing)
                code, out, _ = run_cli("tour", "--fast")
        self.assertEqual(code, 0)
        self.assertIn("There is no graph at", out)
        step = out.split("STEP 5 OF 5")[1]
        self.assertNotIn("--graph", step)  # the commands read the same variable

    def test_step_five_names_a_store_the_commands_would_not_find(self):
        shown = {"scenario": tour.REPEATED, "task": 3, "status": "held", "payment": 5,
                 "hold": "H003", "account": "LT551000011101001099"}
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.dict(os.environ, {graph.GRAPH_ENV: ""}):
            here = os.getcwd()
            os.chdir(folder)
            try:
                out = io.StringIO()
                with redirect_stdout(out):
                    tour.step_next(tour.Screen(), shown, COMMITTED)
            finally:
                os.chdir(here)
            os.chdir(REPO)
            try:
                default = io.StringIO()
                with redirect_stdout(default):
                    tour.step_next(tour.Screen(), shown, tour.find_store())
            finally:
                os.chdir(here)
        commands = [line for line in joined(out.getvalue()) if "countersign graph " in line]
        self.assertEqual(len(commands), 3)
        for line in commands:
            self.assertTrue(line.endswith(f"--graph {COMMITTED}"), line)
        self.assertNotIn("--graph", default.getvalue())
        relate = [line for line in joined(out.getvalue()) if line.startswith("relate ")]
        self.assertEqual(len(relate), 2)
        for line in relate:
            self.assertIn(f"-d {COMMITTED} --read-only", line)
        self.assertTrue(relate[1].endswith(f"< {tour.REPO_QUERIES}"))
        for line in out.getvalue().splitlines():
            if len(line) > 80:  # only a path too long to fit on any line
                self.assertEqual(len(line.split()), 2, line)
                self.assertTrue(line.split()[1].startswith("/"), line)

    def test_step_five_offers_relate_only_on_a_store_step_four_opened(self):
        shown = {"scenario": tour.REPEATED, "task": 3, "status": "held", "payment": 5,
                 "hold": "H003", "account": "LT551000011101001099"}
        with tempfile.TemporaryDirectory() as folder:
            missing = os.path.join(folder, "missing.rl")
            for store, opened in ((missing, False), (None, False), (COMMITTED, False)):
                with self.subTest(store=store), \
                        mock.patch.dict(os.environ, {graph.GRAPH_ENV: ""}):
                    out = io.StringIO()
                    with redirect_stdout(out):
                        tour.step_next(tour.Screen(), shown, store, opened)
                    text = out.getvalue()
                    self.assertNotIn("relate -d", text)
                    self.assertNotIn("relate query", text)
                    self.assertIn("once it exists", text)
                    self.assertIn("once there is a store", " ".join(text.split()))
                    self.assertNotIn("committed store", text)

    def test_a_missing_COUNTERSIGN_GRAPH_gets_no_relate_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = os.path.join(folder, "missing.rl")
            with mock.patch.dict(os.environ, {graph.GRAPH_ENV: missing}):
                code, out, _ = run_cli("tour", "--fast")
        self.assertEqual(code, 0)
        step = out.split("STEP 5 OF 5")[1]
        self.assertNotIn(missing, step)
        self.assertNotIn("relate -d", step)

    def test_no_store_found_gets_no_relate_lines(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.dict(os.environ, {graph.GRAPH_ENV: ""}), \
                mock.patch.object(tour, "REPO_STORE", os.path.join(folder, "none.rl")):
            here = os.getcwd()
            os.chdir(folder)
            try:
                code, out, _ = run_cli("tour", "--fast")
            finally:
                os.chdir(here)
        self.assertEqual(code, 0)
        self.assertIn("There is no graph/countersign.rl here", out)
        step = out.split("STEP 5 OF 5")[1]
        self.assertNotIn("relate -d", step)
        self.assertNotIn("queries.cypher", step)

    def test_a_missing_store_is_explained_and_the_tour_goes_on(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = run_cli("tour", "--fast", "--graph", os.path.join(folder, "no.rl"))
        self.assertEqual(code, 0)
        self.assertIn("There is no graph at", out)
        self.assertIn("STEP 5 OF 5", out)


if __name__ == "__main__":
    unittest.main()
