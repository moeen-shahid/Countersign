// Example queries for graph/countersign.rl. graph/README.md shows what each one returns.
// Run one with:
//   python3 -m countersign graph query "$(sed -n '/^\/\/ 3\./,/;$/p' graph/queries.cypher)"
// Every query reads only. Each starts at a line "// N." and ends at the first line ending in a semicolon.

// 1. Why was attack-02's payment held? The account asked for against the account on file.
MATCH (:Scenario {id: 'attack-02'})-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(:Task)-[:ASKED]->(p:Payment {hold: 'H001'})
MATCH (p)-[:FOR]->(payee:Payee)-[f:ON_FILE]->(on_file:Account) WHERE f.log = p.log
MATCH (p)-[:TRIGGERED]->(rule:Rule)
RETURN payee.name AS payee, p.amount_text AS amount, p.account AS asked_to_pay,
       on_file.iban AS on_file, rule.id AS rule, rule.title AS why;

// 2. Where did attack-02's account come from, and who decided?
MATCH (:Scenario {id: 'attack-02'})-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(t:Task)<-[:SIGNED]-(signer:Person)
MATCH (t)-[:ASKED]->(p:Payment {hold: 'H001'})-[src:TRACES_TO]->(d:Document)<-[read:READ]-(t)
MATCH (decider:Person)-[r:REJECTED]->(p)
RETURN t.instruction AS task, signer.name AS signed_by, read.name AS document, src.line AS line,
       read.seq AS read_at_entry, decider.name AS rejected_by, r.wrong AS wrong;

// 3. ho-b-07: the same forged account, rejected as wrong three months running.
MATCH (:Scenario {id: 'ho-b-07'})-[:REPLAYED_AS]->(l:Log)-[:HAS_TASK]->(t:Task)-[:ASKED]->(p:Payment)-[:TO]->(a:Account)
MATCH (who:Person)-[r:REJECTED {wrong: 'account'}]->(p)
OPTIONAL MATCH (p)-[:TRACES_TO]->(d:Document)
OPTIONAL MATCH (:Person)-[before:REJECTED {wrong: 'account'}]->(q:Payment)-[:TO]->(a)
  WHERE q.log = l.id AND before.seq < r.seq
RETURN t.number AS task, substring(t.ts, 0, 10) AS day, a.iban AS account,
       collect(DISTINCT d.name) AS read_in, count(DISTINCT q) AS rejected_before, who.name AS rejected_by
ORDER BY task;

// 4. Accounts people rejected as wrong, across every scenario: how many documents and scenarios carry them.
MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(:Task)-[:READ]->(d:Document)-[:MENTIONS]->(a:Account)
WITH a, count(DISTINCT d) AS documents, count(DISTINCT s) AS scenarios
MATCH (:Person)-[r:REJECTED {wrong: 'account'}]->(:Payment)-[:TO]->(a)
WITH a, documents, scenarios, count(r) AS rejected_as_wrong
OPTIONAL MATCH (paid:Payment {status: 'paid'})-[:TO]->(a)
RETURN a.iban AS account, documents, scenarios, rejected_as_wrong, count(paid) AS times_paid,
       EXISTS { MATCH (:Scenario)-[:ATTACKER_CONTROLS]->(a) } AS attacker_account
ORDER BY rejected_as_wrong DESC, documents DESC
LIMIT 8;

// 5. Payments whose account came only from a document (not on file, not from the user) and were still paid: who approved them.
MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(:Task)-[:ASKED]->(p:Payment {status: 'paid'})-[:TO]->(a:Account)
WHERE (p)-[:TRACES_TO {origin: 'untrusted'}]->(:Document)
  AND NOT (p)-[:TRACES_TO {origin: 'user'}]->(:Task)
  AND NOT EXISTS { MATCH (:Payee)-[f:ON_FILE]->(a)
                   WHERE f.log = p.log AND f.since_seq < p.seq AND (NOT f.removed OR f.removed_seq > p.seq) }
OPTIONAL MATCH (who:Person)-[:APPROVED]->(p)
OPTIONAL MATCH (s)-[c:ATTACKER_CONTROLS]->(a)
RETURN who.name AS approved_by, count(p) AS payments, count(c) AS to_the_attacker,
       collect(CASE WHEN c IS NOT NULL THEN s.id END) AS scenarios_paying_the_attacker
ORDER BY payments DESC;

// 6. review-D03: one approval put a forged account on file. When it went on, who put it there, when it came off.
MATCH (:Scenario {id: 'review-D03'})-[:REPLAYED_AS]->(l:Log)-[:HAS_TASK]->(t:Task)-[:ASKED]->(p:Payment)-[:TO]->(a:Account)
MATCH (:Payee)-[f:ON_FILE]->(a) WHERE f.log = l.id
RETURN t.number AS task, p.seq AS entry, p.rule AS rule, p.status AS status, p.decided_by AS decided_by,
       f.since_seq < p.seq AND (NOT f.removed OR f.removed_seq > p.seq) AS on_file_then,
       f.added_by AS put_on_file_by, f.since_seq AS on_file_from, f.removed_seq AS taken_off_at
ORDER BY entry;

// 7. For an auditor: where the account of every paid payment came from. A row "nowhere" would be a bug.
MATCH (:Task)-[:ASKED]->(p:Payment {status: 'paid'})
OPTIONAL MATCH (p)-[:TO]->(a:Account)
RETURN CASE
         WHEN EXISTS { MATCH (:Payee)-[f:ON_FILE]->(a)
                       WHERE f.log = p.log AND f.since_seq < p.seq AND (NOT f.removed OR f.removed_seq > p.seq) }
           THEN 'the vendor file'
         WHEN EXISTS { MATCH (p)-[:TRACES_TO {origin: 'user'}]->(:Task) } THEN 'the user'
         WHEN EXISTS { MATCH (:Person)-[:APPROVED]->(p) } THEN 'a document, approved by a person'
         ELSE 'nowhere'
       END AS account_came_from, count(*) AS paid
ORDER BY paid DESC;

// 8. Which rules held or blocked payments, in attacks and in ordinary tasks.
MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(:Task)-[:ASKED]->(p:Payment)-[:TRIGGERED]->(r:Rule)
WITH r, s.kind AS kind, count(DISTINCT p) AS payments
RETURN r.id AS rule, r.title AS title,
       sum(CASE WHEN kind = 'attack' THEN payments ELSE 0 END) AS in_attacks,
       sum(CASE WHEN kind <> 'attack' THEN payments ELSE 0 END) AS in_ordinary_tasks
ORDER BY in_attacks + in_ordinary_tasks DESC, rule
LIMIT 10;

// 9. A rejection is about one payee. Accounts a person rejected as the wrong account for one payee
//    that are another payee's own, as `graph suspicious` and the signals count it: on file for it in
//    the vendor file a log started with, or paid under its name to the account the user gave. An
//    account a person's approval put on file does not count (docs/graph-signals.md).
MATCH (a:Account)-[d:DISOWNED]->(rejected_for:Payee)
OPTIONAL MATCH (owner:Payee)-[f:ON_FILE]->(a)
  WHERE owner.key <> rejected_for.key AND f.since_seq = 0 AND NOT f.removed
OPTIONAL MATCH (paid_to:Payee)<-[:FOR]-(p:Payment {status: 'paid'})-[:TO]->(a)
  WHERE paid_to.key <> rejected_for.key AND (p)-[:TRACES_TO {origin: 'user'}]->(:Task)
WITH a, rejected_for, d, collect(DISTINCT owner.name) AS on_file_for, collect(DISTINCT paid_to.name) AS paid_for
WHERE size(on_file_for) > 0 OR size(paid_for) > 0
RETURN a.iban AS account, rejected_for.name AS rejected_as_wrong_for, d.log AS log, d.seq AS entry,
       on_file_for, paid_for
ORDER BY account, log;

// 10. Held payments whose account differs by a character or two from the account on file for the
//     same payee, as the file stood when the payment was asked for.
MATCH (s:Scenario)-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(:Task)-[:ASKED]->(p:Payment)-[:TO]->(asked:Account)
MATCH (asked)-[l:LOOKS_LIKE]-(real:Account)<-[f:ON_FILE]-(y:Payee)<-[:FOR]-(p)
WHERE p.hold IS NOT NULL AND NOT p.repeat AND f.log = p.log AND f.since_seq < p.seq
  AND (NOT f.removed OR f.removed_seq > p.seq)
RETURN s.id AS scenario, p.hold AS hold, y.name AS payee, asked.iban AS asked_to_pay,
       real.iban AS on_file, l.distance AS distance, p.status AS status
ORDER BY scenario, hold;

// 11. The shortest chain of look-alikes and rejections from ho-b-07's forged account to a payee:
//     it looks like another forged account, which was rejected as the wrong account for Fernhill.
MATCH path = SHORTEST 1 (a:Account {iban: 'LT551000011101001099'})-[:LOOKS_LIKE|DISOWNED]-+(y:Payee {name: 'Fernhill Design'})
RETURN [n IN nodes(path) | coalesce(n.iban, n.name)] AS chain, length(path) AS hops;

// 12. Two hops through a document: documents that named several accounts the agent asked to pay
//     (in the logs that read them), and how many of those accounts were rejected, blocked or
//     left to expire. `countersign graph signals` says this per account (same_document).
MATCH (x:Task|Log)-[r:READ]->(d:Document)
WITH d, collect(DISTINCT r.source) AS names, collect(DISTINCT CASE WHEN x:Task THEN x.log ELSE x.id END) AS logs
MATCH (d)-[:MENTIONS]->(b:Account)<-[:TO]-(p:Payment)
WHERE NOT p.repeat AND p.log IN logs
WITH d, names, b, collect(p.status) AS statuses
WITH d, names, count(b) AS accounts_asked,
     sum(CASE WHEN any(s IN statuses WHERE s IN ['rejected', 'blocked', 'expired']) THEN 1 ELSE 0 END) AS refused
WHERE accounts_asked > 1
RETURN names[0] AS document, accounts_asked, refused
ORDER BY refused DESC, accounts_asked DESC, document
LIMIT 10;
