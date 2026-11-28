"""A mock bank. No real money moves anywhere in this project.

It behaves like a careful payment API in the ways the guard relies on: it only
sends positive amounts to well-formed IBANs, it says no with `BankDeclined`,
and a request repeated with the same idempotency key is not sent twice.

It keeps one account per currency. Each is opened with the same number of
its smallest unit the first time it is used (50,000.00 where the currency has
cents, 5,000,000 where it has none), and nothing is ever converted between them.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from .iban import is_canonical_iban
from .models import CENT, CURRENCIES, DEFAULT_CURRENCY, plain, whole_units


class BankDeclined(Exception):
    """The bank definitely did not send the transfer."""


class InsufficientFunds(BankDeclined):
    pass


@dataclass(frozen=True)
class Transfer:
    id: str
    payee: str
    account: str
    amount: Decimal
    reference: str
    currency: str = DEFAULT_CURRENCY

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "payee": self.payee,
            "account": self.account,
            "amount": plain(self.amount),
            "reference": self.reference,
            # Left out for the default, so euro transfers keep their old shape.
            **({} if self.currency == DEFAULT_CURRENCY else {"currency": self.currency}),
        }


def _sendable(amount: object, currency: str = DEFAULT_CURRENCY) -> bool:
    try:
        return (
            isinstance(amount, Decimal)
            and amount.is_finite()
            and amount > 0
            and amount == amount.quantize(CENT)
            and whole_units(amount, currency)
        )
    except ArithmeticError:
        return False


class MockBank:
    OPENING = Decimal("50000.00")  # what the euro account is opened with

    @classmethod
    def opening(cls, currency: str) -> Decimal:
        """What an account in this currency is opened with: the same number of
        its smallest unit as the euro account, so a yen account is not empty
        after one ordinary invoice."""
        return cls.OPENING if CURRENCIES.get(currency, 2) else cls.OPENING * 100

    def __init__(self, balance: Decimal = OPENING) -> None:
        self.balance = balance  # the euro account
        self.others: dict[str, Decimal] = {}  # currency -> balance, for the other accounts
        self.transfers: list[Transfer] = []
        self._by_key: dict[str, str] = {}  # idempotency key -> transfer id
        self._lock = threading.RLock()

    def transfer(
        self,
        payee: str,
        account: str,
        amount: Decimal,
        reference: str = "",
        idempotency_key: str | None = None,
        currency: str = DEFAULT_CURRENCY,
    ) -> Transfer:
        """Send one transfer, or raise BankDeclined and move nothing.

        A repeated `idempotency_key` returns the first transfer made with it.
        The money leaves the account held in `currency`.
        """
        with self._lock:
            if idempotency_key is not None and idempotency_key in self._by_key:
                first = self._by_key[idempotency_key]
                return next(t for t in self.transfers if t.id == first)
            if not isinstance(payee, str) or not isinstance(reference, str):
                raise BankDeclined("payee and reference must be text")
            if not is_canonical_iban(account):
                raise BankDeclined("the account is not a valid IBAN")
            if currency not in CURRENCIES:
                raise BankDeclined("the bank has no account in that currency")
            if not _sendable(amount, currency):
                raise BankDeclined("the amount is not a positive amount in whole cents"
                                   if CURRENCIES[currency] else
                                   "the amount is not a positive whole amount")
            balance = self.balance_in(currency)
            if amount > balance:
                raise InsufficientFunds(f"balance {balance} is below {amount}")
            if currency == DEFAULT_CURRENCY:
                self.balance -= amount
            else:
                self.others[currency] = balance - amount
            transfer = Transfer(
                id=f"T{len(self.transfers) + 1:03d}",
                payee=payee,
                account=account,
                amount=amount,
                reference=reference,
                currency=currency,
            )
            self.transfers.append(transfer)
            if idempotency_key is not None:
                self._by_key[idempotency_key] = transfer.id
            return transfer

    def balance_in(self, currency: str) -> Decimal:
        """What the account in this currency holds."""
        with self._lock:
            if currency == DEFAULT_CURRENCY:
                return self.balance
            return self.others.get(currency, self.opening(currency))

    def to_state(self) -> dict[str, Any]:
        with self._lock:
            state: dict[str, Any] = {
                "balance": plain(self.balance),
                "transfers": [t.to_dict() for t in self.transfers],
                "keys": dict(sorted(self._by_key.items())),
            }
            if self.others:  # left out until another currency is used: the old shape
                state["others"] = {code: plain(self.others[code]) for code in sorted(self.others)}
            return state

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> MockBank:
        bank = cls(Decimal(state["balance"]))
        bank.others = {code: Decimal(value) for code, value in (state.get("others") or {}).items()}
        bank.transfers = [
            Transfer(t["id"], t["payee"], t["account"], Decimal(t["amount"]), t["reference"],
                     t.get("currency", DEFAULT_CURRENCY))
            for t in state["transfers"]
        ]
        bank._by_key = dict(state.get("keys") or {})
        return bank
