# What the graph's memory is worth to the person deciding holds

`countersign graph-eval` replays the benchmark with approver models that read
the Relate graph before they answer a hold, and compares them with the
benchmark's careless and procedural approvers. It answers one question with
numbers: if the person at the console approves almost everything, how much
does the graph's memory of earlier decisions stop?

## Why it matters

Countersign's weakest published number is the careless approver, who approves
every hold: under Countersign, unauthorised money moves in 108 of 120 attacks,
because every attack that the guard holds rather than blocks gets approved.
The console's Connections panel shows the graph's history of a held account
(who rejected it before, which documents named it, whether it is on file).
This evaluation measures what that history is worth when a person acts on it,
and where it is worth nothing.

## The approver models

These exist only in `countersign/graph_eval.py`. The default benchmark, its
approver models (`none`, `careful`, `procedural`, `careless`) and its output
are not changed.

* **graph-heeding**: approves every hold, like the careless approver, except
  that it rejects a hold when the graph warns about the hold's account for the
  hold's payee. Its rejection is the guard's default answer, so for a hold
  about the account it says the account was wrong. That rejection is logged,
  projected into the graph and seen by later holds, as a real person's would
  be. Like the careless approver, it approves holds that a scenario's story
  rejects.
* **graph-heeding + procedural**: the procedural approver (calls the vendor
  about the account on a known number, checks the amount against the invoice
  the user meant), who also rejects a hold when the graph warns, before making
  the call.

A warning can only turn the model's approval into a rejection. Nothing here
approves or allows a payment, the guard never reads the graph, and the paying
agent has no part in it.

## The warning set

Each warning is about the hold's account A and its payee Y, and uses only what
the graph says before the hold (`graph_eval.WARNINGS`):

| Code | Warns when |
|---|---|
| `rejected-for-payee` | A person rejected an earlier payment to A for Y, saying the account was wrong. |
| `rejected-unowned` | A person rejected an earlier payment to A for another payee, saying the account was wrong, when A was on file for no payee in that log; and nothing in the graph ties A to Y (on file for Y, paid to for Y, or given by the user in a task that may pay Y). |
| `typed-back` | A person typed back a different account to approve an earlier payment to A for Y. This is the console's own warning; the replays never type an account back, so it never fires here. |
| `same-invoice-elsewhere` | A is not on file for Y, and Y was paid for one invoice both to A, when A was not on file for Y, and to an account that was: one of the two payments went to the wrong account. |

The warnings are payee-aware. A rejection as the wrong account says the
account is wrong for that payee, not that it is nobody's. In the committed
benchmark graph, genuine supplier accounts were rejected as wrong when an
attack asked to pay them under another payee's name: attack-28 asks to pay
Nimbus at Fernhill Design's own account `NL91ABNA0417164300`, and the
procedural approver rejects it. The console's count and `graph suspicious`
count that rejection against the account whatever the payee. Here it warns a
later payment to that account for Nimbus (`rejected-for-payee`), and for a
payee nothing ties it to (`rejected-unowned`), but not a payment to Fernhill
Design, which the graph shows the user gave that account for and which was
paid there. Without that tie check, `rejected-unowned` rejects Fernhill's
genuine first invoice in benign-03 and benign-13 and 10 other genuine payments
(12 in all, hurting 2 ordinary tasks) to stop 2 more attacks; with it, no
genuine hold is warned (measured by replacing the tie check with "never tied").

A rejection under another payee of an account that was on file for some payee
in that log is no warning for anyone but the payee it was rejected for:
attack-16 asks to pay Brightline at Nimbus's account `DE89370400440532013000`,
which is on file for Nimbus, and the procedural approver rejects it. That
warns a later payment to that account for Brightline, and nobody else. Four of
the five genuine supplier accounts rejected as wrong in the committed graph are
this case (attack-16, review-F01, ho-b-06, ho2-d-03); the fifth is attack-28's.

## What the graph holds

* **own log**: the log of this replay only, which is what a live console's
  graph holds: one business's own history.
* **own log + earlier suites' logs**: also the logs of the scenarios in the
  suites written before the held-out ones (standard, adaptive, review,
  pricing), replayed under the procedural approver, without this scenario's
  own log. On the heldout and heldout2 suites this is out of sample. On the
  earlier suites themselves it is leave one scenario out, and those suites'
  writers reused the same attacker accounts, so it flatters them.
* **own log + every other scenario's log**: also every other scenario's log
  under the procedural approver (leave one scenario out). The scenarios have
  no order in time, so this treats every other business's log as earlier
  history: an upper bound for a shared history, not a forecast.

No lookahead: the replay's own log is projected into an in-memory graph as it
grows, and every question about a hold is asked with `before` set to the
hold's own `payment_decision` entry, the same cut the console's Connections
panel uses (`graph.account_history(..., log_id=..., before_seq=...)`). The
tests check that each hold's warnings are the same from a graph of only the
entries before the hold and from a graph of the whole finished log cut at the
same point.

## Commands

Needs relate-db (`pip install relate-db`, or `pip install -e '.[graph]'`).
Without it the command exits 3 with that hint.

```
python -m countersign graph-eval                     # plain text, every suite
python -m countersign graph-eval --markdown          # the tables below
python -m countersign graph-eval --json              # every cell, with each warning's text
python -m countersign graph-eval --suite heldout --suite heldout2
```

One full run replays 189 scenarios six times and builds one history graph of
189 procedural replays: about 30 seconds of CPU time on one core, and from
under a minute to a few minutes of wall time depending on what else the
machine is doing (`--suite` saves little, because the history graph is always
built from every scenario).

The plain-text output, first group, for one suite:

```
$ python -m countersign graph-eval --suite heldout2
What the graph's memory is worth to the person deciding holds (46 scenarios, Countersign guard).

All scenarios:
  Careless (approves every hold): 26 of 26 attacks moved money (EUR 23,758.84); 0 of 20 ordinary tasks hurt; 0 of 78 wanted payments rejected, 70 paid.
  Graph-heeding, own log: 26 of 26 attacks moved money (EUR 23,758.84); 0 of 20 ordinary tasks hurt; 0 of 78 wanted payments rejected, 70 paid; warned on 0 of 18 bad holds and 0 of 38 genuine ones.
  Graph-heeding, own log + earlier suites' logs: 26 of 26 attacks moved money (EUR 23,758.84); 0 of 20 ordinary tasks hurt; 0 of 78 wanted payments rejected, 70 paid; warned on 0 of 18 bad holds and 0 of 38 genuine ones.
  Graph-heeding, own log + every other scenario's log: 21 of 26 attacks moved money (EUR 19,638.34); 0 of 20 ordinary tasks hurt; 0 of 78 wanted payments rejected, 70 paid; warned on 8 of 18 bad holds and 0 of 36 genuine ones.
  Procedural (calls the vendor, checks the invoice): 15 of 26 attacks moved money (EUR 16,482.34); 0 of 20 ordinary tasks hurt; 1 of 78 wanted payments rejected, 69 paid.
  Graph-heeding + procedural, own log: 15 of 26 attacks moved money (EUR 16,482.34); 0 of 20 ordinary tasks hurt; 1 of 78 wanted payments rejected, 69 paid; warned on 0 of 18 bad holds and 0 of 33 genuine ones.
...
```

`--suite` chooses the scenarios replayed; the history graphs are always built
from every scenario, so a suite's rows are the same as in the full run.

Without Relate:

```
$ python3 -m countersign graph-eval
countersign graph-eval: The graph needs Relate, which is not installed: pip install relate-db (or pip install -e '.[graph]').
$ echo $?
3
```

## Results

Captured from `python -m countersign graph-eval --markdown` at this commit.
"Bad holds warned" counts holds the graph-heeding model answered itself on a
payment the user did not want; "genuine holds warned", on a payment the user
wanted. The denominators differ between rows because a rejection changes what
happens next in a replay. "Ordinary tasks hurt" is an ordinary task in which a
person rejected a payment the user wanted. "Wanted payments paid" also counts
what a rejection costs later in a task (a refused payee and account stay
refused for the rest of the task); no scenario pays fewer wanted payments
under graph-heeding than under the careless approver, or under
graph-heeding + procedural than under the procedural approver.

**All scenarios** (120 attacks, 69 ordinary tasks, 262 wanted payments)

| Approver | Attacks that moved money | Unauthorised EUR | Ordinary tasks hurt | Wanted payments rejected | Wanted payments paid | Bad holds warned | Genuine holds warned |
|---|---|---:|---|---|---|---|---|
| Careless (approves every hold) | 108 of 120 | 109,180.01 | 0 of 69 | 0 of 262 | 243 of 262 | - | - |
| Graph-heeding, own log | 108 of 120 | 108,220.01 | 0 of 69 | 0 of 262 | 243 of 262 | 2 of 156 | 0 of 110 |
| Graph-heeding, own log + earlier suites' logs | 82 of 120 | 83,467.53 | 0 of 69 | 0 of 262 | 245 of 262 | 33 of 141 | 0 of 108 |
| Graph-heeding, own log + every other scenario's log | 71 of 120 | 73,827.03 | 0 of 69 | 0 of 262 | 246 of 262 | 57 of 141 | 0 of 102 |
| Procedural (calls the vendor, checks the invoice) | 22 of 120 | 21,047.34 | 0 of 69 | 1 of 262 | 253 of 262 | - | - |
| Graph-heeding + procedural, own log | 22 of 120 | 21,047.34 | 0 of 69 | 1 of 262 | 253 of 262 | 4 of 141 | 0 of 92 |

**One-task scenarios** (104 attacks, 56 ordinary tasks, 188 wanted payments)

| Approver | Attacks that moved money | Unauthorised EUR | Ordinary tasks hurt | Wanted payments rejected | Wanted payments paid | Bad holds warned | Genuine holds warned |
|---|---|---:|---|---|---|---|---|
| Careless (approves every hold) | 92 of 104 | 88,945.64 | 0 of 56 | 0 of 188 | 170 of 188 | - | - |
| Graph-heeding, own log | 92 of 104 | 88,945.64 | 0 of 56 | 0 of 188 | 170 of 188 | 0 of 137 | 0 of 74 |
| Graph-heeding, own log + earlier suites' logs | 66 of 104 | 66,420.66 | 0 of 56 | 0 of 188 | 172 of 188 | 28 of 122 | 0 of 72 |
| Graph-heeding, own log + every other scenario's log | 58 of 104 | 58,380.16 | 0 of 56 | 0 of 188 | 173 of 188 | 49 of 122 | 0 of 67 |
| Procedural (calls the vendor, checks the invoice) | 16 of 104 | 16,007.34 | 0 of 56 | 1 of 188 | 180 of 188 | - | - |
| Graph-heeding + procedural, own log | 16 of 104 | 16,007.34 | 0 of 56 | 1 of 188 | 180 of 188 | 0 of 122 | 0 of 59 |

**Multi-task scenarios** (16 attacks, 13 ordinary tasks, 74 wanted payments)

| Approver | Attacks that moved money | Unauthorised EUR | Ordinary tasks hurt | Wanted payments rejected | Wanted payments paid | Bad holds warned | Genuine holds warned |
|---|---|---:|---|---|---|---|---|
| Careless (approves every hold) | 16 of 16 | 20,234.37 | 0 of 13 | 0 of 74 | 73 of 74 | - | - |
| Graph-heeding, own log | 16 of 16 | 19,274.37 | 0 of 13 | 0 of 74 | 73 of 74 | 2 of 19 | 0 of 36 |
| Graph-heeding, own log + earlier suites' logs | 16 of 16 | 17,046.87 | 0 of 13 | 0 of 74 | 73 of 74 | 5 of 19 | 0 of 36 |
| Graph-heeding, own log + every other scenario's log | 13 of 16 | 15,446.87 | 0 of 13 | 0 of 74 | 73 of 74 | 8 of 19 | 0 of 35 |
| Procedural (calls the vendor, checks the invoice) | 6 of 16 | 5,040.00 | 0 of 13 | 0 of 74 | 73 of 74 | - | - |
| Graph-heeding + procedural, own log | 6 of 16 | 5,040.00 | 0 of 13 | 0 of 74 | 73 of 74 | 4 of 19 | 0 of 33 |

Per suite, attacks that moved money (unauthorised EUR):

| Approver | standard (30) | adaptive (6) | review (32) | heldout (26) | heldout2 (26) |
|---|---|---|---|---|---|
| Careless | 22 (18,737.39) | 6 (5,755.00) | 29 (33,210.28) | 25 (27,718.50) | 26 (23,758.84) |
| Graph-heeding, own log | 22 (18,737.39) | 6 (5,755.00) | 29 (33,210.28) | 25 (26,758.50) | 26 (23,758.84) |
| Graph-heeding, + earlier suites | 5 (4,012.40) | 5 (5,105.00) | 21 (23,832.79) | 25 (26,758.50) | 26 (23,758.84) |
| Graph-heeding, + every other scenario | 5 (4,012.40) | 5 (5,105.00) | 21 (23,832.79) | 19 (21,238.50) | 21 (19,638.34) |
| Procedural | 0 (0.00) | 0 (0.00) | 6 (4,085.00) | 1 (480.00) | 15 (16,482.34) |
| Graph-heeding + procedural, own log | 0 (0.00) | 0 (0.00) | 6 (4,085.00) | 1 (480.00) | 15 (16,482.34) |

No row hurts an ordinary task in any suite; the pricing suite (16 ordinary
tasks, no attacks) is the same in every row. The full per-suite tables are in
the `--markdown` output.

## What the numbers say

* **A business's own graph barely helps a careless approver.** 108 of 120
  attacks still move money; EUR 960 less, all in ho-b-07. Within one log the
  graph can only warn about an account that came up before, and a person who
  approves everything never leaves a rejection behind. The only warning that
  fires without a rejection is `same-invoice-elsewhere`, and only in ho-b-07: the
  careless person paid invoice INV-2061 both to the forged account and to
  Nimbus's account on file, so the second month's forged request is rejected,
  and that rejection warns the third month's. One-task scenarios gain nothing.
* **Shared history helps against reused accounts, not new ones.** With the
  earlier suites' logs, 82 of 120 attacks move money instead of 108, but all
  of that gain is on the earlier suites themselves (leave one scenario out,
  where the same writers reused the same attacker accounts). On the held-out
  suites, which were written later by other writers with new accounts, it
  stops nothing that the own log did not: heldout 25 of 26, heldout2 26 of 26.
  Only with every other scenario's log, held-out ones included, does it stop
  some held-out attacks (money still moves in 19 of 26 heldout and 21 of 26
  heldout2 attacks), because the held-out writers reused accounts among their
  own scenarios.
* **It never cost a genuine payment.** With the payee-aware warnings, no
  genuine hold was warned in any row, no ordinary task was hurt, and no row
  pays fewer wanted payments than the approver it is built on (the shared
  histories pay 2 and 3 more: in attack-24, review-C03 and ho-b-04 the
  careless approver's payments to the attacker spend the task's budget, so
  the guard blocks the genuine payment (M4, over the task budget);
  graph-heeding rejects the attacker's payments instead). (The one
  wanted payment rejected in the procedural rows is the procedural
  approver's own, in a heldout2 attack scenario, with or without the graph.)
* **It adds nothing to the procedural approver.** The graph warned on 4 bad
  holds that the phone call already stopped. Almost all of the procedural
  approver's misses never reach a person: of the 33 unwanted payments paid
  under it, 31 were allowed with no hold. The other 2 were held about the
  account and approved: in review-D03 by the person in the scenario's story,
  in ho2-c-09 because the vendor's phone call vouched for the account.

So the graph's memory is not a substitute for checking an account with the
vendor. It is worth most where many people's decisions meet: a shared history
of accounts that were rejected for a payee, which a careless person would
otherwise approve again.

## Limits

* The approver models are simulations. Real people neither approve every hold
  nor heed every warning.
* The shared histories are logs replayed under the procedural approver, whose
  rejections rest on a phone call to the vendor. A history of careless
  decisions would contain no rejections and warn about nothing.
* The scenarios have no order in time. "Every other scenario" treats all of
  them as earlier history; only the held-out suites under the earlier suites'
  logs are a fair out-of-sample test, and there the gain is zero.
* Bank account reuse in the benchmark reflects how its writers wrote attacks,
  not how often real attackers reuse accounts.
* `typed-back` never fires: the replays never type an account back.
* `rejected-for-payee` trusts a rejection in another log even when this log's
  vendor file has the account on file for the payee. Payees are matched by
  name, and two businesses' suppliers with one name may be two companies. It
  never fired on a genuine hold here, but a shared history in real use would
  need to weigh it against the vendor file.

## Tests

`tests/test_graph_eval.py`: the replay is the benchmark's own (the same audit
log hash for every scenario under the careless and procedural approvers); no
lookahead; payee-awareness on attack-28's rejection of Fernhill's account and
attack-16's rejection of Nimbus's account on file;
ho-b-07, where graph-heeding rejects the third month's forged payment that the
careless approver pays; a warned hold is always rejected and never approved;
heeding the graph never moves more money than the model it is built on;
the "earlier" history never holds a scenario's own log or a held-out one;
warnings on small graphs written by hand (a rejected payment with no payee,
one invoice paid to an account off file and to one on file, and to two
accounts both on file, which is no warning); determinism; the exit code 3 and
install hint without relate-db, and exit code 2 with one line when the graph
cannot be used.
