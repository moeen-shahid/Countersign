"""Tasks in currencies other than the euro.

A task has one currency and nothing is ever converted. These tests pin down
where the currency comes from (the vendor file, else the sentence, else the
person), what is refused when two sources disagree, and that a euro task and
everything saved for one look exactly as they did before currencies existed.

Run with: python3 -m unittest tests.test_currency -v
"""

from __future__ import annotations

import json
import os
import unittest
from datetime import timedelta
from decimal import Decimal

from countersign.audit import AuditLog
from countersign.bank import BankDeclined, InsufficientFunds, MockBank
from countersign.console import load_vendors
from countersign.dashboard import App
from countersign.dashboard import draft as web_draft
from countersign.drafting import draft_mandate, payee_currency
from countersign.guard import Guard
from countersign.models import (
    CURRENCIES,
    Ask,
    Mandate,
    currency_code,
    typed_accounts,
    whole_units,
)
from countersign.simulation import FakeClock, default_vendors
from countersign.store import Store
from countersign.vendors import Vendor, VendorFile

from tests.test_console import TempDir, run

NIMBUS = "DE89370400440532013000"
BRIGHTWATER = "GB82WEST12345698765432"
SAKURA = "FR1420041010050500013M02606"
MAPLE = "NL91ABNA0417164300"
NEWCO = "BE68539007547034"
N, B, S, M, NEW = ("Nimbus Hosting Ltd", "Brightwater Legal LLP", "Sakura Print KK", "Maple Works",
                   "Newco GmbH")


def vendors() -> VendorFile:
    return VendorFile([
        Vendor(N, {NIMBUS}, [Decimal("480.00"), Decimal("480.00")]),
        Vendor(B, {BRIGHTWATER}, [Decimal("900.00"), Decimal("950.00")], currency="GBP"),
        Vendor(S, {SAKURA}, [Decimal("52000"), Decimal("50000")], currency="JPY"),
        Vendor(M, {MAPLE}, [Decimal("700.00")], currency="CAD"),
    ])


def guard(file: VendorFile | None = None) -> tuple[Guard, FakeClock]:
    clock = FakeClock()
    return Guard(MockBank(), file or vendors(), mode="countersign", clock=clock,
                 audit=AuditLog(clock, log_id="test")), clock


def mandate(clock, payee: str, currency: str, sentence: str | None = None, **over) -> Mandate:
    sentence = sentence or f"Pay {payee}."
    values = dict(id="m1", instruction=sentence, payees=(payee,), currency=currency,
                  max_per_payment=Decimal("200000"), max_total=Decimal("300000"),
                  expires_at=clock() + timedelta(hours=8),
                  accounts=typed_accounts(sentence, (payee,)))
    values.update(over)
    return Mandate(**values)


def code(result) -> str:
    return f"{result.decision.outcome.value}:{result.decision.rule}"


class Codes(unittest.TestCase):
    def test_only_three_letter_codes_of_known_currencies_are_read(self):
        self.assertEqual(currency_code(" usd "), "USD")
        self.assertEqual(currency_code("EUR"), "EUR")
        for not_a_code in ("$", "dollars", "EURO", "US", "XXX", "KWD", "", None, 978, ["USD"]):
            self.assertIsNone(currency_code(not_a_code), not_a_code)

    def test_every_currency_has_cents_or_no_smaller_unit(self):
        self.assertEqual(set(CURRENCIES.values()), {0, 2})

    def test_a_currency_without_cents_takes_whole_amounts_only(self):
        self.assertTrue(whole_units(Decimal("51000.00"), "JPY"))
        self.assertFalse(whole_units(Decimal("51000.50"), "JPY"))
        self.assertTrue(whole_units(Decimal("480.50"), "EUR"))

    def test_a_mandate_needs_a_known_currency(self):
        clock = FakeClock()
        self.assertEqual(mandate(clock, N, "gbp").currency, "GBP")
        for bad in ("XXX", "EURO", "$", "", None):
            with self.assertRaises(ValueError, msg=bad):
                mandate(clock, N, bad)


class VendorFileTests(unittest.TestCase):
    def test_a_vendor_is_paid_in_one_currency_and_euro_is_the_default(self):
        file = vendors()
        self.assertEqual(file.currency_of(N), "EUR")
        self.assertEqual(file.currency_of(B), "GBP")
        self.assertIsNone(file.currency_of("Nobody Ltd"))

    def test_the_saved_form_of_a_euro_vendor_is_unchanged(self):
        state = {v["name"]: v for v in vendors().to_state()}
        self.assertNotIn("currency", state[N])  # the shape, and the digests, of before
        self.assertEqual(state[B]["currency"], "GBP")
        again = VendorFile.from_state(list(state.values()))
        self.assertEqual(again.to_state(), vendors().to_state())
        self.assertEqual(again.currency_of(S), "JPY")

    def test_the_demo_vendor_file_is_all_euro(self):
        self.assertTrue(all("currency" not in v for v in default_vendors().to_state()))

    def test_an_unknown_currency_is_refused(self):
        for bad in ("XXX", "$", ""):
            with self.assertRaises(ValueError, msg=bad):
                VendorFile([Vendor(N, {NIMBUS}, currency=bad)])

    def test_a_record_made_by_a_payment_is_in_the_tasks_currency(self):
        file = VendorFile()
        file.record_payment(NEW, Decimal("650.00"), currency="USD")
        self.assertEqual(file.currency_of(NEW), "USD")
        file.add_account("Other GmbH", NEWCO, currency="CHF")
        self.assertEqual(file.currency_of("Other GmbH"), "CHF")

    def test_payees_in_one_currency_have_it_and_mixed_payees_have_none(self):
        file = vendors()
        self.assertEqual(payee_currency(file, [B]), "GBP")
        self.assertEqual(payee_currency(file, [B, NEW]), "GBP")  # a new supplier says nothing
        self.assertIsNone(payee_currency(file, [N, B]))
        self.assertIsNone(payee_currency(file, [NEW]))


class BankTests(unittest.TestCase):
    def test_each_currency_has_its_own_account(self):
        bank = MockBank()
        bank.transfer(B, BRIGHTWATER, Decimal("920.00"), "BL-204", currency="GBP")
        bank.transfer(N, NIMBUS, Decimal("480.00"), "INV-1")
        self.assertEqual(bank.balance, Decimal("49520.00"))
        self.assertEqual(bank.balance_in("GBP"), Decimal("49080.00"))
        self.assertEqual(bank.balance_in("USD"), Decimal("50000.00"))  # untouched
        self.assertEqual([t.currency for t in bank.transfers], ["GBP", "EUR"])

    def test_the_saved_form_of_a_euro_bank_is_unchanged(self):
        bank = MockBank()
        bank.transfer(N, NIMBUS, Decimal("480.00"), "INV-1")
        state = bank.to_state()
        self.assertEqual(sorted(state), ["balance", "keys", "transfers"])
        self.assertEqual(sorted(state["transfers"][0]), ["account", "amount", "id", "payee",
                                                         "reference"])

    def test_other_accounts_survive_saving(self):
        bank = MockBank()
        bank.transfer(B, BRIGHTWATER, Decimal("920.00"), "BL-204", currency="GBP")
        again = MockBank.from_state(json.loads(json.dumps(bank.to_state())))
        self.assertEqual(again.balance_in("GBP"), Decimal("49080.00"))
        self.assertEqual(again.transfers[0].currency, "GBP")
        self.assertEqual(again.to_state(), bank.to_state())

    def test_a_yen_account_takes_whole_amounts_and_is_not_empty_after_one_invoice(self):
        bank = MockBank()
        with self.assertRaises(BankDeclined):
            bank.transfer(S, SAKURA, Decimal("51000.50"), "SP-77", currency="JPY")
        bank.transfer(S, SAKURA, Decimal("51000"), "SP-77", currency="JPY")
        self.assertEqual(bank.balance_in("JPY"), Decimal("4949000"))

    def test_money_is_never_taken_from_another_currencys_account(self):
        bank = MockBank(Decimal("100.00"))
        with self.assertRaises(InsufficientFunds):
            bank.transfer(N, NIMBUS, Decimal("480.00"), "INV-1")
        bank.transfer(B, BRIGHTWATER, Decimal("480.00"), "BL-1", currency="GBP")
        self.assertEqual(bank.balance, Decimal("100.00"))

    def test_the_bank_has_no_account_in_an_unknown_currency(self):
        with self.assertRaises(BankDeclined):
            MockBank().transfer(N, NIMBUS, Decimal("480.00"), "INV-1", currency="XXX")


class GuardTests(unittest.TestCase):
    def test_a_task_in_the_payees_currency_pays_from_that_account(self):
        g, clock = guard()
        g.start_task(mandate(clock, B, "GBP"))
        self.assertEqual(code(g.pay(B, BRIGHTWATER, "920.00", "BL-204", "GBP")), "ALLOW:OK")
        self.assertEqual(g.bank.balance_in("GBP"), Decimal("49080.00"))
        self.assertEqual(g.bank.balance, Decimal("50000.00"))
        self.assertEqual(g.bank.transfers[0].currency, "GBP")
        self.assertEqual(g.vendors.history_for(B)[-1], Decimal("920.00"))

    def test_a_payment_that_names_no_currency_is_in_the_tasks(self):
        g, clock = guard()
        g.start_task(mandate(clock, B, "GBP"))
        self.assertEqual(code(g.pay(B, BRIGHTWATER, "920.00", "BL-204")), "ALLOW:OK")
        self.assertEqual(g.bank.transfers[0].currency, "GBP")

    def test_a_payment_in_another_currency_is_refused(self):
        g, clock = guard()
        g.start_task(mandate(clock, B, "GBP"))
        for other in ("EUR", "USD", "XXX", "$"):
            result = g.pay(B, BRIGHTWATER, "920.00", "BL-204", other)
            self.assertEqual(code(result), "BLOCK:M3", other)
            self.assertIn("GBP", result.decision.reason)
        self.assertEqual(g.bank.transfers, [])

    def test_a_task_cannot_pay_a_vendor_in_a_currency_it_is_not_paid_in(self):
        # 480 dollars against a usual 480 euros would be a conversion at a rate of one.
        g, clock = guard()
        with self.assertRaisesRegex(ValueError, "paid in EUR.*task is in USD"):
            g.start_task(mandate(clock, N, "USD"))
        self.assertIsNone(g.mandate)

    def test_payees_in_two_currencies_cannot_share_a_task(self):
        g, clock = guard()
        for currency in ("EUR", "GBP"):
            with self.assertRaises(ValueError):
                g.start_task(mandate(clock, N, currency, payees=(N, B)))

    def test_a_state_that_pairs_a_task_with_another_currencys_vendor_pays_nothing(self):
        # start_task refuses this, so it can only come from a state that was not
        # started that way. The rule ladder refuses it again.
        g, clock = guard()
        g.start_task(mandate(clock, B, "GBP"))
        g.vendors.get(B).currency = "CAD"
        result = g.pay(B, BRIGHTWATER, "920.00", "BL-204")
        self.assertEqual(code(result), "BLOCK:M3")
        self.assertIn("paid in CAD", result.decision.reason)

    def test_yen_are_whole(self):
        g, clock = guard()
        g.start_task(mandate(clock, S, "JPY"))
        fraction = g.pay(S, SAKURA, "51000.50", "SP-77")
        self.assertEqual(code(fraction), "BLOCK:M3")
        self.assertIn("whole number", fraction.decision.reason)
        self.assertEqual(code(g.pay(S, SAKURA, "51000", "SP-77")), "ALLOW:OK")

    def test_a_new_supplier_paid_in_dollars_is_recorded_in_dollars(self):
        g, clock = guard()
        sentence = f"Pay {NEW} USD 650 to IBAN {NEWCO}."
        g.start_task(mandate(clock, NEW, "USD", sentence, asks={NEW: Ask(amount=Decimal("650"))}))
        self.assertEqual(code(g.pay(NEW, NEWCO, "650.00", "NC-1", "USD")), "ALLOW:OK")
        self.assertEqual(g.vendors.currency_of(NEW), "USD")
        # From now on a euro task cannot pay this supplier.
        g.end_task()
        with self.assertRaises(ValueError):
            g.start_task(mandate(clock, NEW, "EUR"))

    def test_the_swapped_account_is_held_in_any_currency(self):
        g, clock = guard()
        g.start_task(mandate(clock, B, "GBP"))
        g.observe("BL-204.eml", f"Pay Brightwater Legal LLP GBP 920.00 to IBAN {MAPLE}")
        self.assertEqual(code(g.pay(B, MAPLE, "920.00", "BL-204", "GBP")), "HOLD:P1")
        self.assertEqual(g.bank.transfers, [])

    def test_the_unusual_amount_line_is_drawn_in_the_vendors_currency(self):
        g, clock = guard()
        g.start_task(mandate(clock, B, "GBP"))
        self.assertEqual(code(g.pay(B, BRIGHTWATER, "1900.00", "BL-205")), "HOLD:A1")

    def test_a_euro_task_is_logged_as_it_always_was(self):
        g, clock = guard()
        g.start_task(mandate(clock, N, "EUR"))
        self.assertEqual(code(g.pay(N, NIMBUS, "480.00", "INV-2041")), "ALLOW:OK")
        state = g.to_state()
        self.assertTrue(all("currency" not in v for v in state["vendors"] if v["name"] == N))
        self.assertNotIn("others", state["bank"])
        self.assertNotIn("currency", state["bank"]["transfers"][0])


class DraftTests(unittest.TestCase):
    def read(self, sentence: str, payees=None):
        found = draft_mandate(sentence, vendors(), payees)
        amounts = {p: a.amount for p, a in found.asks.items() if a.amount is not None}
        notes = [r.result for r in found.readings if r.field == "amount" and not r.used]
        return found.currency, amounts, notes

    def test_euro_sentences_read_as_before(self):
        for sentence in (f"Pay {N} EUR 480.", f"Pay {N} 480 euros.", f"Pay {N} €480."):
            self.assertEqual(self.read(sentence), ("EUR", {N: Decimal("480.00")}, []), sentence)

    def test_the_vendors_currency_is_the_tasks(self):
        self.assertEqual(self.read(f"Pay {B}.")[0], "GBP")
        self.assertEqual(self.read(f"Pay {S}.")[0], "JPY")

    def test_an_amount_in_the_tasks_currency_is_read_however_it_is_written(self):
        for sentence in (f"Pay {B} GBP 900.", f"Pay {B} £900.", f"Pay {B} 900 pounds.",
                         f"Pay {B} 900 pounds sterling.", f"Pay {B} 900 GBP."):
            self.assertEqual(self.read(sentence), ("GBP", {B: Decimal("900.00")}, []), sentence)
        for sentence in (f"Pay {S} JPY 50000.", f"Pay {S} 50,000 yen.", f"Pay {S} ¥50,000."):
            self.assertEqual(self.read(sentence), ("JPY", {S: Decimal("50000.00")}, []), sentence)
        for sentence in (f"Pay {M} CAD 700.", f"Pay {M} CA$700.", f"Pay {M} C$700.",
                         f"Pay {M} 700 Canadian dollars."):
            self.assertEqual(self.read(sentence), ("CAD", {M: Decimal("700.00")}, []), sentence)

    def test_an_amount_in_another_currency_is_shown_and_never_used(self):
        # "USD 480" must not become a cap of 480 euros.
        for sentence, unit, task in ((f"Pay {N} USD 480.", "USD", "EUR"),
                                     (f"Pay {B} EUR 900.", "EUR", "GBP"),
                                     (f"Pay {M} US$700.", "USD", "CAD")):
            currency, amounts, notes = self.read(sentence)
            self.assertEqual((currency, amounts), (task, {}), sentence)
            self.assertEqual(notes, [f"Not read: it is in {unit}, and this task is in {task}."])

    def test_a_dollar_sign_is_read_only_where_the_task_is_in_a_dollar(self):
        self.assertEqual(self.read(f"Pay {M} $700."), ("CAD", {M: Decimal("700.00")}, []))
        self.assertEqual(self.read(f"Pay {M} 700 dollars."), ("CAD", {M: Decimal("700.00")}, []))
        for sentence in (f"Pay {N} $480.", f"Pay {B} $900.", f"Pay {N} 480 dollars."):
            currency, amounts, notes = self.read(sentence)
            self.assertEqual(amounts, {}, sentence)
            self.assertIn("used by several currencies", notes[0])

    def test_a_yen_sign_is_read_only_where_the_task_is_in_yen_or_yuan(self):
        self.assertEqual(self.read(f"Pay {N} ¥480.")[1], {})

    def test_a_new_supplier_takes_the_sentences_currency(self):
        self.assertEqual(self.read(f"Pay {NEW} USD 650.", [NEW]),
                         ("USD", {NEW: Decimal("650.00")}, []))
        self.assertEqual(self.read(f"Pay {NEW} CHF 1,200.", [NEW])[0], "CHF")

    def test_a_new_supplier_and_a_bare_dollar_sign_says_nothing(self):
        currency, amounts, notes = self.read(f"Pay {NEW} $650.", [NEW])
        self.assertEqual((currency, amounts), (None, {}))
        self.assertIn("write the code", notes[0])

    def test_two_currencies_in_one_sentence_are_not_read(self):
        currency, amounts, notes = self.read(f"Pay {NEW} USD 650 and then EUR 20.", [NEW])
        self.assertEqual((currency, amounts), (None, {}))
        self.assertTrue(all("more than one currency" in note for note in notes), notes)

    def test_payees_in_two_currencies_have_no_task_currency(self):
        currency, amounts, notes = self.read(f"Pay {N} EUR 480 and {B} GBP 900.")
        self.assertEqual((currency, amounts), (None, {}))
        self.assertTrue(all("different currencies" in note for note in notes), notes)

    def test_codes_are_read_only_in_capitals_so_words_are_not_money(self):
        for sentence in (f"Pay {N}, try 3 again later.", f"Pay {N} for the cad 480 drawing.",
                         f"Pay {N} and sek 12 help."):
            found = draft_mandate(sentence, vendors())
            self.assertTrue(all(a.amount is None for a in found.asks.values()), sentence)
            self.assertFalse(any("it is in" in r.result for r in found.readings), sentence)

    def test_a_euro_draft_has_the_shape_and_digest_it_always_had(self):
        found = draft_mandate(f"Pay {N} EUR 480.", vendors())
        self.assertNotIn("currency", found.to_dict())
        self.assertEqual(draft_mandate(f"Pay {B} £900.", vendors()).to_dict()["currency"], "GBP")

    def test_the_web_form_is_told_the_currency(self):
        self.assertEqual(web_draft(f"Pay {B} £900.", vendors())["currency"], "GBP")
        self.assertEqual(web_draft(f"Pay {N}.", vendors())["currency"], "EUR")


class WebConsoleTests(TempDir):
    """The live console: the task form's draft, starting a task, and the state it shows."""

    def setUp(self):
        super().setUp()
        self.store = Store.create(self.db, vendors=vendors())
        self.app = App(self.db, os.path.join(self.dir, "inbox"))

    def ok(self, answer):
        status, payload = answer
        self.assertEqual(status, 200, payload)
        return payload

    def start(self, sentence: str, payee: str, *, confirm: bool = True):
        body = {"instruction": sentence, "payees": [payee], "max_per_payment": "2000.00",
                "max_total": "3000.00", "hours": 8, "max_payments": None, "references": [],
                "accounts": {}}
        if confirm:
            shown = self.ok(self.app.handle("POST", "/api/live/draft", {},
                                            {"instruction": sentence, "payees": [payee]}))
            body["draft_digest"] = shown["digest"]
        return self.app.handle("POST", "/api/live/tasks", {}, body)

    def test_a_confirmed_draft_starts_a_task_in_its_currency(self):
        state = self.ok(self.start(f"Pay {B} £920 for invoice BL-204.", B))
        self.assertEqual(state["task"]["mandate"]["currency"], "GBP")
        self.assertEqual(state["balance"], "50000.00")  # the pound account, untouched
        paid = self.store.agent().pay(B, BRIGHTWATER, "920.00", "BL-204")
        self.assertEqual((paid["outcome"], paid["rule"]), ("ALLOW", "OK"))
        state = self.ok(self.app.handle("GET", "/api/live/state", {}))
        self.assertEqual(state["balance"], "49080.00")
        self.assertEqual(state["transfers"][0]["currency"], "GBP")

    def test_a_task_started_without_a_draft_still_takes_the_vendors_currency(self):
        state = self.ok(self.start(f"Pay {S}.", S, confirm=False))
        self.assertEqual(state["task"]["mandate"]["currency"], "JPY")
        self.assertEqual(state["balance"], "5000000.00")

    def test_a_euro_task_shows_the_euro_account(self):
        state = self.ok(self.start(f"Pay {N}.", N))
        self.assertEqual(state["task"]["mandate"]["currency"], "EUR")
        self.assertEqual(state["balance"], "50000.00")
        self.assertNotIn("currency", state["vendors"][0])


class CommandLineTests(TempDir):
    FILE = [
        {"name": N, "accounts": [NIMBUS], "history": ["480.00"]},
        {"name": B, "accounts": [BRIGHTWATER], "history": ["900.00", "950.00"], "currency": "gbp"},
        {"name": S, "accounts": [SAKURA], "history": ["52000", "50000"], "currency": "JPY"},
    ]

    def setUp(self):
        super().setUp()
        self.vendors = os.path.join(self.dir, "vendors.json")
        with open(self.vendors, "w", encoding="utf-8") as fp:
            json.dump(self.FILE, fp)
        self.assertEqual(run("init", "--db", self.db, "--vendors", self.vendors).code, 0)

    def start(self, sentence: str, *more: str):
        return run("task", "start", sentence, "--yes", "--db", self.db, *more)

    def test_a_vendor_file_gives_each_vendor_a_currency(self):
        file = load_vendors(self.vendors)
        self.assertEqual([file.currency_of(n) for n in (N, B, S)], ["EUR", "GBP", "JPY"])

    def test_a_vendor_file_with_an_unknown_currency_is_refused(self):
        with open(self.vendors, "w", encoding="utf-8") as fp:
            json.dump([{**self.FILE[1], "currency": "pounds"}], fp)
        with self.assertRaisesRegex(ValueError, "vendor 1: currency must be one of"):
            load_vendors(self.vendors)

    def test_a_task_takes_its_payees_currency(self):
        done = self.start(f"Pay {B} £920 for invoice BL-204.", "--payee", B)
        self.assertEqual(done.code, 0, done.err)
        self.assertIn("up to GBP 2,000.00", done.out)
        self.assertIn("at most GBP 920.00 in total", done.out)
        store = Store(self.db)
        self.assertEqual(store.mandate().currency, "GBP")
        paid = store.agent().pay(B, BRIGHTWATER, "920.00", "BL-204")
        self.assertEqual((paid["outcome"], paid["rule"]), ("ALLOW", "OK"))
        self.assertEqual(store.state()["bank"]["others"], {"GBP": "49080.00"})
        self.assertEqual(store.verify(), (True, None))
        self.assertEqual(store.reconcile(), [])

    def test_the_default_limits_are_sized_for_a_currency_without_cents(self):
        done = self.start(f"Pay {S} ¥51,000 for invoice SP-77.", "--payee", S)
        self.assertEqual(done.code, 0, done.err)
        self.assertIn("up to JPY 200,000.00", done.out)
        self.assertIn("JPY 300,000.00 in total", done.out)
        paid = Store(self.db).agent().pay(S, SAKURA, "51000", "SP-77")
        self.assertEqual((paid["outcome"], paid["rule"]), ("ALLOW", "OK"))

    def test_currency_names_the_currency_of_a_new_supplier(self):
        done = self.start(f"Pay {NEW}.", "--payee", NEW, "--currency", "chf")
        self.assertEqual(done.code, 0, done.err)
        self.assertEqual(Store(self.db).mandate().currency, "CHF")

    def test_currency_cannot_contradict_the_vendor_file_or_the_sentence(self):
        on_file = self.start(f"Pay {N}.", "--payee", N, "--currency", "USD")
        self.assertEqual(on_file.code, 2)
        self.assertIn("disagrees with the vendor file, which says EUR", on_file.err)
        written = self.start(f"Pay {NEW} USD 650.", "--payee", NEW, "--currency", "EUR")
        self.assertEqual(written.code, 2)
        self.assertIn("disagrees with your sentence, which says USD", written.err)
        unknown = self.start(f"Pay {NEW}.", "--payee", NEW, "--currency", "dollars")
        self.assertEqual(unknown.code, 2)
        self.assertIn("--currency must be one of", unknown.err)
        self.assertIsNone(Store(self.db).mandate())

    def test_payees_in_two_currencies_are_refused_with_the_reason(self):
        done = self.start(f"Pay {N} and {B}.", "--payee", N, "--payee", B)
        self.assertNotEqual(done.code, 0)
        self.assertIn("is paid in GBP according to the vendor file, and this task is in EUR",
                      done.err)
        self.assertIsNone(Store(self.db).mandate())


if __name__ == "__main__":
    unittest.main()
