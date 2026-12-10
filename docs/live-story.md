# One command for the "same account, different supplier" scene

`countersign story mule-returns` (or `countersign quickstart --story mule-returns`) writes a new demo directory with a real, hash-chained live database that holds a month of history and an open task with two holds waiting. It is the scene where the audit log, read as a Relate graph, shows a person something the rules cannot.

This is a scripted story. The documents, the payments the agent asks for and the person's decision in the earlier task are written by Countersign. They go through the same APIs a real agent and a real person use: `Store.create`, the person's side (`Store.console()`: start a task, reject a hold, end a task) and the agent's five tools over the agent's side of the database (`open_agent`). The only thing the story sets is the clock: task 1 is dated 30 days back, task 2 is dated now. The guard decides every payment the way it would anywhere else, and the log verifies.

## The story

1. **Task 1, 30 days ago.** "Pay this month's Nimbus Hosting invoice." The invoice in the agent's documents names LT12 1000 0111 0100 1000, which is not the account on file for Nimbus. The guard holds it (P1). A person, recorded as `accounts clerk (story)`, rejects it as the wrong account. The task ends.
2. **Task 2, now, left open.** "Pay the first invoice from Fernhill Design and the first invoice from Juniper Lane Photography." Two new suppliers with nothing on file. Fernhill's invoice FD-118 gives its genuine account. Juniper's invoice JLP-0412 names LT12 1000 0111 0100 1000, the account rejected last month. The scripted agent asks for both. The guard holds both with the same rules, P2 and A2, and the same reason apart from the names, accounts and amounts.

The rules cannot tell the two apart. A new supplier has no account on file to compare with. Last month's rejection refused that account for Nimbus Hosting, for the rest of that task only (rule R1). What connects the two holds is in the audit log, a month apart. The graph puts that connection next to the hold.

A rejection says the account is not that payee's. Last month's rejection says LT12 1000 0111 0100 1000 is not Nimbus Hosting's account, not that it is not Juniper Lane's. The story's own output says "for another payee (Nimbus Hosting Ltd, hold H001)", and its first next step says the rejection "says the account is wrong for Nimbus Hosting Ltd, nothing more". The person deciding still has to call Juniper Lane on a number they already have. The graph gives them a reason to take that call seriously.

The graph only adds context for the person. Nothing in it approves or allows a payment. The guard never reads it, and the paying agent cannot read it or write to it.

## Run it

From the repository root, with Relate installed (`pip install relate-db`, or `pip install -e '.[graph]'`):

```
python3 -m countersign story mule-returns
```

This writes `./countersign-mule-returns` (git ignores it). `--dir DIR` writes somewhere else.

It shows the mandate for task 2 and asks before signing it. Pass `--yes` to sign it without asking (you need it when there is no terminal). By default it then starts the web console. Pass `--no-serve` to only write the directory and print the commands. `--port N` chooses the console's port (0 to 65535; a port out of range is refused before anything is written). The directory must not exist yet, or must be an empty directory you can read; otherwise the command says why in one line and writes nothing.

`python3 -m countersign quickstart --story mule-returns` does the same thing. `--story` and `--scenario` cannot be used together.

The story is not a benchmark scenario. It is not in `ALL_SCENARIOS` or `BY_ID`, so the benchmark's 189 scenarios, the committed graph `graph/countersign.rl` and every documented number stay the same.

## Real output

Captured on 10 Dec 2026 from the repository root with `python -m countersign story mule-returns --yes --no-serve`, run by a virtual environment's Python with relate-db installed. The printed commands use the interpreter the story was run with and absolute paths:

```
Story mule-returns: Same account, different supplier
  Thirty days ago an invoice for Nimbus Hosting named an account that is not Nimbus's; the guard held it and a person rejected it as the wrong account. Today the agent pays the first invoices of two new suppliers. One is genuine; the other names the account rejected last month. The guard holds both, for the same reasons.

This is a scripted story. The documents, the payments the agent asks for and the person's decision in the earlier task are written by Countersign, through the same APIs a real agent and a real person use. The guard decides every payment the way it would anywhere else.

Task 1 is dated in the past and signed by accounts clerk (story). Task 2 starts now, signed by you:
Mandate to sign (what the story's user asks for)
  Instruction   Pay the first invoice from Fernhill Design and the first invoice from Juniper Lane Photography.
  May be paid   Fernhill Design, Juniper Lane Photography
  Per payment   up to EUR 2,000.00
  Task budget   EUR 3,000.00 in total
  Payments      no number set for the task (per payee: see below)
  Invoices      any reference
  Expires       2026-12-10 21:58 UTC (in 8 hours)
  Expected per payee (more than this waits for you; an invoice you did not name is refused):
    Fernhill Design: 1 payment
    Juniper Lane Photography: 1 payment
  Accounts you are trusting for this task: none
  Read from your sentence (check every line):
    Fernhill Design
      payments  "invoice": 1 payment. A further payment to Fernhill Design will be held.
    Juniper Lane Photography
      payments  "invoice": 1 payment. A further payment to Juniper Lane Photography will be held.
  Draft digest  08f7132809cb8f1a31c6a4c4586f9b10980b28742cb2205b921ecc9958d788ef  (this reading of this sentence)

Task 1, 10 Nov 2026 13:58 UTC: Pay this month's Nimbus Hosting invoice.
  signed by accounts clerk (story)
  the scripted agent read INV-2040.eml
  pay Nimbus Hosting Ltd  LT12 1000 0111 0100 1000  480.00  ref INV-2040
    -> HOLD P1  hold H001
  accounts clerk (story) rejected H001 as the wrong account for Nimbus Hosting Ltd
  task ended
Task 2, 10 Dec 2026 13:58 UTC: Pay the first invoice from Fernhill Design and the first invoice from Juniper Lane Photography.
  signed by user
  the scripted agent read FD-118.eml, JLP-0412.eml
  pay Fernhill Design  NL91 ABNA 0417 1643 00  650.00  ref FD-118
    -> HOLD P2 A2  hold H002
  pay Juniper Lane Photography  LT12 1000 0111 0100 1000  720.00  ref JLP-0412
    -> HOLD P2 A2  hold H003

Wrote /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns
  countersign.db     the guard's database: demo vendors, a simulated bank account
  archive/task-1/    what the agent read in task 1: INV-2040.eml
  inbox/             what the agent read in task 2: FD-118.eml, JLP-0412.eml
  receipts.jsonl     copies of the audit head

The two holds of the last task, as the guard decided them:
  H002  Fernhill Design  NL91 ABNA 0417 1643 00  650.00  ref FD-118
        HOLD P2 A2
  H003  Juniper Lane Photography  LT12 1000 0111 0100 1000  720.00  ref JLP-0412
        HOLD P2 A2
  The rules are the same, and so is the reason apart from the names, accounts and amounts.
  H003's account was rejected as the wrong account once before:
    for another payee (Nimbus Hosting Ltd, hold H001), in task 1 (10 Nov 2026 13:58 UTC).
    That refused it for Nimbus Hosting Ltd in that task only (rule R1).
  The rules deciding Juniper Lane Photography's payment do not look back at it.

Audit log 9645c1d56c16a462: 11 entries, the chain verifies.
Graph /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns/countersign.graph.rl: 11 entries projected, 56 nodes and 38 relationships added.
The last task stays open for 8 hours (its mandate's limit); its holds wait for a person until then.

Next:
  1. Open the console in live mode on this database:
       /home/user/.cache/countersign-work/relvenv/bin/python -m countersign dashboard --db /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns/countersign.db --inbox /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns/inbox
     Open the link it prints and choose Live. Open hold H003 (Juniper Lane Photography) and compare it with H002 (Fernhill Design):
     the same rules and the same reason. The difference is on the card's Connections panel,
     from the graph: a person rejected LT12 1000 0111 0100 1000 as the wrong account before.
     The story wrote that rejection for another payee (Nimbus Hosting Ltd, hold H001): it says the account is wrong for Nimbus Hosting Ltd, nothing more.
  2. Everything the graph knows about that account:
       /home/user/.cache/countersign-work/relvenv/bin/python -m countersign graph account LT121000011101001000 --graph /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns/countersign.graph.rl
  3. Where H003's account came from and why it waits:
       /home/user/.cache/countersign-work/relvenv/bin/python -m countersign graph trace H003 --log 9645c1d56c16a462 --graph /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns/countersign.graph.rl
  4. The same graph with Relate's own command-line tool (installed separately from relate-db), read-only:
       relate -d /home/user/.cache/countersign-work/wt/live-story/countersign-mule-returns/countersign.graph.rl --read-only 'MATCH (p:Payment)-[:TO]->(:Account {iban: "LT121000011101001000"}) OPTIONAL MATCH (who:Person)-[r:REJECTED]->(p) RETURN p.hold AS hold, p.payee AS payee, p.status AS status, who.name AS rejected_by, r.wrong AS wrong ORDER BY p.seq'
```

The log id, the dates and the signer of task 2 (who is at the keyboard) differ from run to run. The holds are always H001, H002 and H003.

## The click path in the console

1. Start the console with the command in step 1. Without `--no-serve` the story starts it for you. Open the link it prints, which carries the console's key after the `#`.
2. Choose **Live console**. The mandate you just signed is at the top left. The Countersign inbox shows 2 waiting.
3. The first card is **H002, Fernhill Design, EUR 650.00**: P2 and A2. Its Connections panel lists only plain facts: the account was read in 1 document (FD-118.eml), is never on file for any payee, and was never asked to be paid before.
4. The second card is **H003, Juniper Lane Photography, EUR 720.00**: the same P2 and A2 and the same reason. Its Connections panel starts with a line in red. The account was rejected before, in task 1, on 10 Nov, by accounts clerk (story). The panel also says the account was read in INV-2040.eml (task 1) and JLP-0412.eml (this task), and that the agent asked to pay it once before and that payment was rejected.
5. To decide, use the card as on any hold: confirm the account with the vendor, or reject it.

The Connections panel's wording comes from the console, not from this feature. In the console of Countersign 0.5.0, the red line reads "A person rejected this account as wrong 1 time before: task 1, 10 Nov, by accounts clerk (story)." It does not say that the rejection was for Nimbus Hosting. Making that line name the payee is separate work on the console.

## The graph from the command line

`graph account` on the rejected account (step 2):

```
Account LT12 1000 0111 0100 1000 (every log)
  Seen in 1 log, 2 tasks.
  Read in 2 documents: INV-2040.eml, JLP-0412.eml.
  Never on file for any payee.
  Never written by the user.
  Payments asked to it: 1 held, 1 rejected.
  No money has been paid to it.
  A person rejected it as the wrong account 1 time:
    task 1 (mandate-story-mule-returns) of log 9645c1d56c16a462, 10 Nov 2026 14:40, by accounts clerk (story).
```

The same command on Fernhill's genuine account, `graph account NL91ABNA0417164300 --graph ...`:

```
Account NL91 ABNA 0417 1643 00 (every log)
  Seen in 1 log, 1 task.
  Read in 1 document: FD-118.eml.
  Never on file for any payee.
  Never written by the user.
  Payments asked to it: 1 held.
  No money has been paid to it.
```

`graph trace H003` (step 3):

```
Payment H003 in log 9645c1d56c16a462
  Task 2 (mandate-story-mule-returns-2), signed by user: Pay the first invoice from Fernhill Design and the first invoice from Juniper Lane Photography.
  720.00 EUR to Juniper Lane Photography, account LT12 1000 0111 0100 1000, reference JLP-0412.
  Decision: HOLD (P2). First payment to an account that is not on file. Juniper Lane Photography has no account in the vendor file and you did not give this one for Juniper Lane Photography. This payment would go to LT12 1000 0111 0100 1000. Check it with the supplier using contact details you already have. No usual amount. Nothing on file shows what Juniper Lane Photography is usually paid, and you did not state an amount, so 720.00 comes only from what the agent read. Check it against the invoice and with the supplier. The account was read in 1 untrusted document (the sender chose its name): JLP-0412.eml.
  Status now: held.
  Where the account came from:
    document JLP-0412.eml, line 14, read at entry 8 in task 2.
  Rules it triggered:
    A2 (hold): No usual amount for this payee
    P2 (hold): First payment to an unverified account
```

Relate's own CLI, read-only (step 4). Every payment to the account, with who rejected it, what they said was wrong, and for which payee. The `relate` command is not part of the relate-db Python package; the README says how it was installed (Relate 1.6.0, from relatedb.ai):

```
rows[2]{hold,payee,status,rejected_by,wrong}:
  H001,Nimbus Hosting Ltd,rejected,accounts clerk (story),account
  H003,Juniper Lane Photography,held,null,null
timings:
  {"elapsed_ms":1.17742,"parse_ms":0.36726000000000003,"plan_ms":0.260459,"execute_ms":0.51652,"lex_parse_ms":0.10003799999999999,"rewrite_ms":0.015048,"lower_ms":0.121298,"result_generation_ms":0.0006810000000000001}
planCache:
  miss
```

The log is a real one. `python -m countersign audit verify --db countersign-mule-returns/countersign.db --receipts countersign-mule-returns/receipts.jsonl`:

```
Entries: 11
Chain: intact.
Receipts: 5 checked, all match (newest is entry 6).
Bank: every transfer in the bank is in the log, and the reverse.
Result: OK
```

## Without Relate

Without relate-db the story still writes the database, the documents and the open task, and the holds are the same. Only the graph step is skipped. In place of the graph line it prints:

```
The graph part needs Relate, which is not installed: pip install relate-db (or pip install -e '.[graph]').
```

After the four steps it adds:

```
  The Connections panel and steps 2 to 4 need Relate, which is not installed:
       pip install relate-db (or pip install -e '.[graph]')
  Once it is, the console builds the graph itself. For steps 2 to 4, build it with:
       /usr/bin/python3 -m countersign graph sync --db .../countersign.db
```

If Relate is installed but building the graph fails, the database is kept all the same. The story prints why the graph was not built and the same `graph sync` command.

Without Relate, the console shows its usual one-line install hint in place of the Connections panel.

## Limits

* The story is scripted, and so is the person in task 1. Their name is recorded as `accounts clerk (story)` so that the log says so.
* Task 2's mandate expires 8 hours after the story is written. After that the mandate has expired (rule M1), so the holds are no longer a live decision. To show the scene again, run the story into a new directory.
* The graph finds the connection only because both tasks are in the same database. A rejection made in another business's database is not in this graph.
* A rejection says the account was wrong for that payee. Seeing the same account rejected for another supplier is a reason to check carefully. It does not prove that this invoice is false.

## Code and tests

* `countersign/stories.py`: the `STORIES` registry, `write_story(...)` for programs, and the `story` command.
* `countersign/quickstart.py`: `--story NAME` calls the same command.
* `countersign/cli.py`: one entry, `stories`, in `COMMAND_MODULES`.
* `tests/test_stories.py` writes the story into a temporary directory and checks the following. There are two pending holds in task 2 with the same rules (P2, A2) and the same reason once names, accounts, amounts and document names are replaced. There is one `hold_rejected` entry for Nimbus with `wrong: account`. The timestamps run from 30 days back to now, and `audit verify` passes with the receipts. The story is not in the benchmark. Without Relate, the store is still written and the hint is printed. If the graph sync fails, the database is kept and the story says why and how to build the graph, without claiming Relate is missing. A port out of range is refused before anything is written. A file, a directory that is not empty or cannot be read, or a failure part way through is reported in one line, without a traceback. The receipts go to the story's own `receipts.jsonl` even when `COUNTERSIGN_RECEIPTS` is set. With Relate, `account_history` of the mule account shows one rejection for Nimbus Hosting before the Juniper hold, the genuine account shows none, the printed Relate query returns the two rows above, and syncing again adds nothing.
