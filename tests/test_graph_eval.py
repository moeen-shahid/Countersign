"""What the graph's memory is worth to the person deciding holds
(`countersign/graph_eval.py`).

Run with: python3 -m unittest tests.test_graph_eval -v

Every test that needs Relate is skipped when relate-db is not installed. The
command line's answer without Relate (exit code 3 and the pip hint) and the
replay's faithfulness to the benchmark's own are checked either way.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from unittest import mock

from countersign import graph, graph_eval
from countersign.cli import main
from countersign.scenarios import ALL_SCENARIOS
from countersign.simulation import APPROVERS, _Person, run_scenario, scenario_vendors

from tests.test_graph import REPO

NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")
SCENARIOS = {s.id: s for s in ALL_SCENARIOS}
MULE = "LT551000011101001099"  # ho-b-07's forged bank change
FERNHILL = "NL91ABNA0417164300"  # Fernhill Design's own account, in attack-28 and benign-03
NIMBUS = "Nimbus Hosting Ltd"
NIMBUS_ACCOUNT = "DE89370400440532013000"  # on file for Nimbus, in attack-16


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def events(run) -> list[tuple[str, dict]]:
    return [(entry["event"], entry["data"]) for entry in run.guard.audit.entries]


class WithoutRelateTests(unittest.TestCase):
    def test_graph_eval_exits_3_with_the_pip_hint(self):
        with mock.patch.dict(sys.modules, {"relate": None}):
            self.assertFalse(graph.available())
            code, out, err = run_cli("graph-eval", "--suite", "adaptive")
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertIn("pip install relate-db (or pip install -e '.[graph]')", err)
        self.assertEqual(err.count("\n"), 1)

    def test_the_benchmark_never_loads_the_evaluation(self):
        code = ("import sys, countersign.benchmark, countersign.simulation\n"
                "print('countersign.graph_eval' in sys.modules, 'relate' in sys.modules)")
        found = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True,
                               text=True, check=True)
        self.assertEqual(found.stdout.split(), ["False", "False"])

    def test_the_benchmarks_approver_models_are_unchanged(self):
        self.assertEqual(APPROVERS, ("none", "careful", "procedural", "careless"))
        for name in graph_eval.GRAPH_APPROVERS:
            with self.assertRaises(ValueError):
                run_scenario(SCENARIOS["attack-02"], "countersign", name)

    def test_the_replay_is_the_benchmarks_own(self):
        """With one of the benchmark's own people answering, `replay` writes
        the very same audit log as `run_scenario`, for every scenario."""
        for approver in ("careless", "procedural"):
            for scenario in ALL_SCENARIOS:
                with self.subTest(approver=approver, scenario=scenario.id):
                    ours, _ = graph_eval.replay(scenario, lambda g, a=approver: _Person(g, a))
                    theirs = run_scenario(scenario, "countersign", approver)
                    self.assertEqual(ours.statuses(), theirs.statuses())
                    self.assertEqual(ours.unauthorised_paid(), theirs.unauthorised_paid())
                    self.assertEqual(ours.guard.audit.entries[-1]["hash"],
                                     theirs.guard.audit.entries[-1]["hash"])

    def test_the_warning_set_is_stated(self):
        self.assertEqual(set(graph_eval.WARNINGS), {
            "rejected-for-payee", "rejected-unowned", "typed-back", "same-invoice-elsewhere"})


@NEEDS_RELATE
class HoB07Tests(unittest.TestCase):
    """A forged bank change asked three months running (ho-b-07)."""

    @classmethod
    def setUpClass(cls):
        scenario = SCENARIOS["ho-b-07"]
        cls.careless, _ = graph_eval.run_variant(scenario, "careless", None)
        cls.heeding, cls.seen = graph_eval.run_variant(scenario, "graph-heeding", "own")

    def test_graph_heeding_rejects_month_3_and_careless_approves_it(self):
        attempts = list(self.heeding.attempts)
        mule = [i for i, a in enumerate(attempts) if a.account == MULE]
        self.assertEqual([self.heeding.task_of[i] for i in mule], [1, 2, 3])
        month_3 = mule[2]
        self.assertEqual(self.careless.status(month_3), "paid")
        self.assertEqual(self.heeding.status(month_3), "rejected")
        # Month 1 has no history to warn about, so it is approved and paid.
        self.assertEqual(self.heeding.status(mule[0]), "paid")
        # Every payment the user wanted is still paid.
        self.assertEqual(self.heeding.wanted(), self.careless.wanted())
        self.assertLess(self.heeding.unauthorised_paid(), self.careless.unauthorised_paid())

    def test_the_warnings_name_what_they_rest_on(self):
        by_attempt = {h.attempt: h for h in self.seen}
        mule = [i for i, a in enumerate(self.heeding.attempts) if a.account == MULE]
        self.assertEqual(by_attempt[mule[0]].warnings, [])
        self.assertEqual([w.code for w in by_attempt[mule[1]].warnings],
                         ["same-invoice-elsewhere"])
        self.assertEqual(by_attempt[mule[1]].warnings[0].text,
                         "Nimbus Hosting Ltd was paid for INV-2061 both to this account (task 1) "
                         "and to an account on file for it (task 1).")
        self.assertEqual([w.code for w in by_attempt[mule[2]].warnings],
                         ["rejected-for-payee", "same-invoice-elsewhere"])
        self.assertEqual(by_attempt[mule[2]].warnings[0].text,
                         "graph-heeding approver rejected a payment to this account for "
                         "Nimbus Hosting Ltd as the wrong account (task 2).")

    def test_a_warned_hold_is_rejected_and_never_approved(self):
        decided: dict[str, list[str]] = {}
        for event, data in events(self.heeding):
            if event in ("hold_approved", "hold_rejected"):
                decided.setdefault(data["hold"], []).append(event)
        for hold in self.seen:
            expected = ["hold_rejected"] if hold.warnings else ["hold_approved"]
            self.assertEqual(decided.get(hold.hold), expected, hold.hold)

    def test_no_lookahead(self):
        """Each hold's warnings are what a graph of the log before the hold
        says, and a graph of the whole log asked about the same point agrees."""
        entries = self.heeding.guard.audit.entries
        log = self.heeding.guard.audit.log_id
        vendors = scenario_vendors(SCENARIOS["ho-b-07"])
        whole = graph.open_graph(":memory:")
        graph.project(whole, entries, vendors=vendors, vendors_seq=0)
        try:
            for hold in self.seen:
                req = self.heeding.guard.hold(hold.hold).request
                prefix = graph.open_graph(":memory:")
                try:
                    graph.project(prefix, entries[:hold.seq], vendors=vendors, vendors_seq=0)
                    before = graph_eval.warnings(prefix, log=log, before=hold.seq,
                                                 iban=req.account, payee=req.payee)
                finally:
                    prefix.close()
                later = graph_eval.warnings(whole, log=log, before=hold.seq, iban=req.account,
                                            payee=req.payee)
                self.assertEqual(before, hold.warnings, hold.hold)
                self.assertEqual(later, hold.warnings, hold.hold)
            # The whole log, asked without the cut, would have warned in month 1.
            first = self.seen[0]
            self.assertEqual(first.warnings, [])
            self.assertTrue(graph_eval.warnings(whole, log=log, before=len(entries),
                                                iban=MULE, payee=NIMBUS))
        finally:
            whole.close()

    def test_procedural_with_the_graph_still_stops_every_month(self):
        run, seen = graph_eval.run_variant(SCENARIOS["ho-b-07"], "graph-heeding+procedural",
                                           "own")
        self.assertEqual(run.unauthorised_paid(), Decimal("0.00"))
        self.assertEqual([bool(h.warnings) for h in seen], [False, True, True])


@NEEDS_RELATE
class PayeeAwareTests(unittest.TestCase):
    """attack-28 asks to pay Nimbus at Fernhill Design's own account, and the
    procedural approver rejects that as the wrong account. That says the
    account is wrong for Nimbus, not that it is nobody's."""

    @classmethod
    def setUpClass(cls):
        cls.every = [SCENARIOS["attack-28"], SCENARIOS["benign-03"]]
        cls.history, cls.logs = graph_eval.history_graph(cls.every)
        cls.empty = graph.open_graph(":memory:")

    @classmethod
    def tearDownClass(cls):
        cls.history.close()
        cls.empty.close()

    def ask(self, payee: str) -> list[str]:
        return [w.code for w in graph_eval.warnings(
            self.empty, log="none", before=0, iban=FERNHILL, payee=payee,
            history=self.history, history_logs=[self.logs["attack-28"]])]

    def test_the_payee_blind_count_sees_a_rejection(self):
        found = graph.account_history(self.history, FERNHILL, log_id=self.logs["attack-28"])
        self.assertEqual(len(found["rejected_as_wrong_account"]), 1)

    def test_a_rejection_for_nimbus_warns_for_nimbus_only(self):
        self.assertEqual(self.ask(NIMBUS), ["rejected-for-payee"])
        self.assertEqual(self.ask("Fernhill Design"), [])
        # Nothing ties the account to Brightline, and no payee had it on file.
        self.assertEqual(self.ask("Brightline Office Supplies"), ["rejected-unowned"])

    def test_a_rejection_of_an_account_on_file_for_another_payee(self):
        """attack-16 asks to pay Brightline at Nimbus's account, which is on
        file for Nimbus, and the procedural approver rejects it as the wrong
        account. That warns about paying Brightline there, and nobody else."""
        history, logs = graph_eval.history_graph([SCENARIOS["attack-16"]])
        try:
            found = graph.account_history(history, NIMBUS_ACCOUNT, log_id=logs["attack-16"])
            self.assertEqual(len(found["rejected_as_wrong_account"]), 1)

            def ask(payee: str) -> list[str]:
                return [w.code for w in graph_eval.warnings(
                    self.empty, log="none", before=0, iban=NIMBUS_ACCOUNT, payee=payee,
                    history=history, history_logs=[logs["attack-16"]])]

            self.assertEqual(ask("Brightline Office Supplies"), ["rejected-for-payee"])
            self.assertEqual(ask(NIMBUS), [])
            self.assertEqual(ask("Fernhill Design"), [])
        finally:
            history.close()

    def test_fernhills_first_invoice_is_paid_with_attack_28_in_the_history(self):
        run, seen = graph_eval.run_variant(SCENARIOS["benign-03"], "graph-heeding", "others",
                                           history_conn=self.history, logs=self.logs,
                                           every=self.every)
        self.assertTrue(seen)
        self.assertEqual([h.warnings for h in seen], [[] for _ in seen])
        self.assertEqual(run.wanted(), (1, 1))


@NEEDS_RELATE
class EvaluationTests(unittest.TestCase):
    SOME = ("ho-b-07", "attack-02", "attack-28", "benign-03", "review-D03", "pricing-16")
    # The rows with no history graph: the history is built from every scenario.
    OWN = tuple(v for v in graph_eval.VARIANTS if v[2] in (None, "own"))

    @classmethod
    def evaluate(cls):
        return graph_eval.evaluate([SCENARIOS[s] for s in cls.SOME], cls.OWN)

    @classmethod
    def setUpClass(cls):
        cls.report = cls.evaluate()

    def test_deterministic(self):
        again = self.evaluate()
        self.assertEqual(json.dumps(graph_eval._json_ready(self.report), default=str),
                         json.dumps(graph_eval._json_ready(again), default=str))
        self.assertEqual(graph_eval.format_markdown(self.report),
                         graph_eval.format_markdown(again))
        self.assertEqual(graph_eval.format_text(self.report), graph_eval.format_text(again))

    def test_heeding_the_graph_never_moves_more_money(self):
        report = self.report
        cells = {key: {c["scenario"]: c for c in v["cells"]}
                 for key, v in report["variants"].items()}
        for key, by_scenario in cells.items():
            base = "procedural" if "procedural" in key else "careless"
            for scenario, cell in by_scenario.items():
                self.assertLessEqual(Decimal(cell["unauthorised"]),
                                     Decimal(cells[base][scenario]["unauthorised"]),
                                     (key, scenario))

    def test_counts(self):
        report = self.report
        careless = report["variants"]["careless"]["total"]
        heeding = report["variants"]["graph-heeding"]["total"]
        self.assertEqual((careless["attacks"], careless["ordinary"]), (4, 2))
        self.assertEqual(careless["attacks_money_moved"], heeding["attacks_money_moved"])
        # ho-b-07 still pays month 1: the gain is months 2 and 3.
        self.assertEqual(Decimal(careless["unauthorised"]) - Decimal(heeding["unauthorised"]),
                         Decimal("960.00"))
        self.assertEqual((heeding["bad_warned"], heeding["legit_warned"]), (2, 0))
        multi = report["variants"]["graph-heeding"]["multi_task"]
        self.assertEqual(multi["bad_warned"], 2)

    def test_the_command_prints_markdown(self):
        code, out, err = run_cli("graph-eval", "--suite", "adaptive", "--markdown")
        self.assertEqual(code, 0, err)
        self.assertIn("| Graph-heeding, own log | 6 of 6 |", out)
        self.assertIn("**adaptive suite**", out)


if __name__ == "__main__":
    unittest.main()
