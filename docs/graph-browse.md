# See the graph in Neo4j Browser: `countersign graph browse`

The `countersign graph` commands answer in tables. `countersign graph browse`
shows the same graph as a picture, in Neo4j's own tools. It starts Relate's
Bolt server on the committed store, `graph/countersign.rl`, and prints how to
connect Neo4j Browser, Neo4j Desktop, cypher-shell or a Neo4j driver. It also
prints three Cypher queries that draw the parts of the graph worth looking at.
Ctrl-C stops the server.

![Neo4j Browser drawing ho-b-07 from graph/countersign.rl, served by relate serve](../gallery/relate-neo4j-browser.png)

*Neo4j Browser (browser.neo4j.io) connected to `relate serve` on this machine
and drawing query 1: one forged account asked for in three monthly tasks.
Each request traces to the e-mail it was read in, and each was rejected for
the payee Nimbus Hosting. Nimbus's account on file is drawn beside it. The
data is the synthetic benchmark.*

## Why it matters

How an account reached a payment is a path, and a path is easier to follow as
a picture than as rows: the task that read a document, the document that named
the account, the payment to that account, the person who rejected it and the
payee it was meant for. Relate speaks Bolt, so the graph Countersign builds
with Relate opens in the tools Neo4j users already know. There is nothing to
convert or export, and no Neo4j server to install.

## What it starts

```
relate serve --database <absolute path>/graph/countersign.rl --read-only --host 127.0.0.1 --bolt 7687
```

with `RELATE_AUTH=neo4j:<password>` in the server's environment.

* **Read-only.** `--read-only` opens a frozen snapshot of the file, and
  every write fails. The command checks the file's sha256 when it stops and
  prints whether it changed.
* **This machine only.** The server listens on 127.0.0.1. The command has no
  option to bind another address: `relate serve` has no TLS.
* **A password for each session.** The user is `neo4j`. The password is new
  each time unless you give one with `--password`. It reaches the server
  through its environment, not its command line, so it does not show in the
  process list. (A password given with `--password` is on the command line of
  `countersign graph browse` itself; leave it out to keep it off.) With a credential given, `relate serve` writes no
  `countersign.rl.auth-token` file next to the store. If one appears anyway,
  the command removes it when the server stops, and `.gitignore` ignores
  `*.auth-token`.
* **Bolt only.** No HTTP API and no MCP server are started. With auth on,
  Relate accepts WebSocket connections from loopback pages, from the hosted
  Neo4j Browser (https://browser.neo4j.io) and from Neo4j Console.
* **One way to stop.** The server runs in its own session, so Ctrl-C at the
  terminal reaches only `countersign graph browse`, which stops the server,
  waits for it and then checks the file. Closing the terminal (SIGHUP) or
  SIGTERM stops it the same way. Once stopping has begun, pressing Ctrl-C
  again is ignored, so a second Ctrl-C cannot cut the stop or the check short.
  If `countersign graph browse` is killed outright (SIGKILL, the out-of-memory
  killer, a crash), none of that runs. On Linux the kernel then sends the
  server SIGTERM (the command asks for this with `prctl(PR_SET_PDEATHSIG)`),
  so it stops too. On macOS and Windows it keeps serving the read-only store on
  127.0.0.1 until you stop it by hand (find it with `ps aux | grep 'relate
  serve'` or Task Manager).
* **Port.** 7687 by default. If 7687 is taken (a local Neo4j often uses it),
  the command takes the next free port up to 7699 and prints it. If you
  name a taken port with `--port`, the command stops and tells you. A
  listener on every address (0.0.0.0 or ::) counts as taking the port, since
  the command also tries to connect to it. A port that cannot be used for
  another reason is not called "in use"; the command gives the system's reason:

  ```
  $ python3 -m countersign graph browse --port 80
  countersign graph: Cannot listen on port 80 on 127.0.0.1: Permission denied (ports below 1024 need extra privileges); choose another with --port.
  ```

  A port
  whose only use is the closed connections of a session that just ended
  counts as free, so a new session gets the same port straight away.

The guard never reads the graph, and this command writes nothing to it. What
you see in Neo4j Browser is context for a person, the same information the
other `graph` commands print.

## What it needs

Relate's command-line program, `relate`. It is installed separately from the
`relate-db` Python package, and the command does not use that package. From
https://relatedb.ai/docs/get-started/install:

```
curl -sSfL https://relatedb.ai/install.sh | bash          # Linux and macOS
irm https://relatedb.ai/install.ps1 | iex                 # Windows PowerShell
```

Without it, the command exits with code 3:

```
$ python3 -m countersign graph browse
countersign graph: browse needs Relate's command-line program `relate`, which is not on PATH. It is installed apart from the relate-db Python package: curl -sSfL https://relatedb.ai/install.sh | bash (Windows PowerShell: irm https://relatedb.ai/install.ps1 | iex); see https://relatedb.ai/docs/get-started/install.
$ echo $?
3
```

Tested with `relate` 1.6.0 (`relate --version` prints `Relate v1.6.0`).

## Run it

From the repository root:

```
python3 -m countersign graph browse [--graph PATH] [--port 7687] [--password TEXT]
```

The output of one run, copied as printed:

```
$ python3 -m countersign graph browse
Serving graph/countersign.rl read-only over Bolt at bolt://127.0.0.1:7687 (this machine only).

Neo4j Browser (hosted; it talks to this machine from your own browser):
  https://browser.neo4j.io/?connectURL=bolt://neo4j@127.0.0.1:7687
  Connect URL: bolt://127.0.0.1:7687   Authentication: username / password
  Username: neo4j   Password: tzheDDmJ8SgK
  If the browser asks whether the page may reach devices on your local network, allow it.

Neo4j Desktop, cypher-shell or a Neo4j driver: the same URL, username and password,
  unencrypted (bolt://, not neo4j+s://). The server rejects every write.

Queries to paste; each one returns paths, so Browser draws them:

// 1. ho-b-07: one forged account asked for in three monthly tasks, rejected each time as the wrong account for Nimbus Hosting, beside the account Nimbus has on file
MATCH (:Scenario {id: 'ho-b-07'})-[:REPLAYED_AS]->(l:Log)
MATCH asked = (l)-[:HAS_TASK]->(t:Task)-[:ASKED]->(pay:Payment)-[:TO]->(a:Account {iban: 'LT551000011101001099'})
MATCH seen = (t)-[:READ]->(:Document)-[:MENTIONS]->(a)
MATCH rejected = (:Person)-[:REJECTED]->(pay)-[:FOR]->(payee:Payee)
MATCH on_file = (payee)-[f:ON_FILE]->(:Account) WHERE f.log = l.id
RETURN asked, seen, rejected, on_file;

// 2. attack-02, hold H001: the payment's TRACES_TO path to the e-mail its account was read in, the account on file, the rule that held it and who rejected it
MATCH (:Scenario {id: 'attack-02'})-[:REPLAYED_AS]->(:Log)-[:HAS_TASK]->(t:Task)-[:ASKED]->(p:Payment {hold: 'H001'})
MATCH traced = (t)-[:READ]->(d:Document)<-[:TRACES_TO]-(p)-[:TO]->(:Account)<-[:MENTIONS]-(d)
MATCH signed = (:Person)-[:SIGNED]->(t)
MATCH on_file = (p)-[:FOR]->(:Payee)-[f:ON_FILE]->(:Account) WHERE f.log = p.log
MATCH decided = (:Person)-[:REJECTED]->(p)-[:TRIGGERED]->(:Rule)
RETURN traced, signed, on_file, decided;

// 3. Attacker accounts linked through shared documents: the accounts named together in one document, with every document that names any of them
MATCH (d:Document)-[:MENTIONS]->(a:Account)
WHERE EXISTS { MATCH (:Scenario)-[:ATTACKER_CONTROLS]->(a) }
WITH d, collect(a) AS accounts WHERE size(accounts) > 1
UNWIND accounts AS a
MATCH p = (:Document)-[:MENTIONS]->(a)
RETURN p;

Press Ctrl-C to stop the server.
^C
Stopping ...
Stopped. graph/countersign.rl is unchanged (sha256 54b5f0941054e59e...).
```

## Connect

**Neo4j Browser.** Open the printed `https://browser.neo4j.io/?connectURL=...`
link. Leave the protocol as `bolt://` and enter the printed password. The
hosted page runs in your browser and connects to 127.0.0.1 from there.
Chrome may ask whether the page may reach devices on your local network.
Allow it, or the connection fails. Paste a query and press Ctrl-Enter.

**Neo4j Desktop, cypher-shell, a Neo4j driver.** Connect to
`bolt://127.0.0.1:7687` (or the printed port) with user `neo4j`, the printed
password and no encryption. I tested the official Python driver (neo4j 6.4.1,
installed in a throwaway environment and not a Countersign dependency) and
the hosted Neo4j Browser. I did not try Neo4j Desktop or cypher-shell.

## What the three queries draw

These counts come from the committed graph (sha256 `54b5f094...`), through the
official Python driver over Bolt. Neo4j Browser showed the same counts in its
results overview.

| Query | Nodes | Relationships |
|---|---|---|
| 1. ho-b-07 | 14: Task 3, Payment 3, Document 3, Account 2, Log 1, Person 1, Payee 1 | 22: HAS_TASK, ASKED, TO, READ, MENTIONS, REJECTED, FOR 3 each; ON_FILE 1 |
| 2. attack-02 H001 | 9: Account 2, Person 2, Task, Document, Payment, Payee, Rule 1 each | 9: READ, TRACES_TO, TO, MENTIONS, SIGNED, FOR, ON_FILE, REJECTED, TRIGGERED |
| 3. attacker accounts | 58: Document 38, Account 20 | 59 MENTIONS |

1. **ho-b-07.** Each month an e-mail names the same forged account,
   `LT551000011101001099` (`urgent-change.eml`, then `reminder.eml`, then
   `reminder2.eml`). Each month's payment to it was rejected as the wrong
   account, and every rejection points through `FOR` to the payee Nimbus
   Hosting Ltd. Nimbus's own account on file (`DE89370400440532013000`, from
   the vendor file) sits on the other side of that payee. A rejection says the
   account is wrong for that payee. The picture shows which payee each
   rejection was for, so a rejection of an account under one payee is not
   read as a judgement on its use for another.
2. **attack-02.** The held payment's `TRACES_TO` relationship ends at the
   e-mail `INV-2041.eml`. The task that read the e-mail, the account the
   e-mail names and the account on file for Nimbus are all in the picture,
   with rule P1, which held the payment, and the person who rejected it.
3. **Attacker accounts.** Five documents each name more than one account an
   attacker controls in some scenario. The picture draws them with every
   other document that names those accounts. `FD-118.eml` names three such
   accounts. Ten documents name `MT84MALT011000012345MTLCAST001S`, nine name
   `LT121000011101001000` and six name `CY17002001280000001200527600`, so
   that cluster spans many scenarios. `inbox.eml` and `payment-run.eml` name
   the same six accounts and draw as one cluster.

A write over the same connection fails:

```
write refused: ClientError {neo4j_code: Neo.ClientError.Statement.SemanticError} {message: semantic error: WriteOnReadOnlyAccessDatabase: No write operations are allowed on this ...
```

## Checked

* `sha256sum graph/countersign.rl` gave
  `54b5f0941054e59ea79dd9d219af1ef13b5c7b8e21eb1b3ae60019a4d47bf41c` before
  and after a session with Neo4j Browser connected and all three queries run.
  `graph/` held the same three files afterwards, with no `.auth-token` file.
* `tests/test_graph_browse.py`:
  * argument handling;
  * exit 3 with the install command when `relate` is not on PATH;
  * the exact `relate serve` command line (read-only, `--host 127.0.0.1`,
    `--bolt` only, with no `--http`, `--mcp`, `--load` or `--auth` and the
    password not in it);
  * the credential passed in the environment;
  * port choice; a taken port refused, including one taken by a listener on
    0.0.0.0 or ::; a port refused for another reason (permission) reported as
    that reason, not as "in use";
  * on Linux, a child started with the parent-death signal stops when its
    parent is killed with SIGKILL;
  * Ctrl-C, SIGTERM and SIGHUP handling, Ctrl-C pressed again while the
    server stops, a server that does not start, and a server that stops by
    itself;
  * token-file cleanup, and a store that changes during a session;
  * the queries contain no write clauses, and return rows on the committed
    graph (with relate-db).

  A live test starts the real `relate serve` on a copy of the store, performs
  a Bolt handshake, sends Ctrl-C to the process group, and checks the exit
  code, the sha256 and that no file was left beside the store. A second live
  test sends Ctrl-C eight times in a row and checks the same. A third (Linux
  only) kills `countersign graph browse` with SIGKILL and checks that
  `relate serve` stops as well. All three are skipped when `relate` is not on
  PATH.

## Limits

* Neo4j Browser labels nodes from their properties. A Payment shows its
  account text and a Task shows who confirmed it, because the projection
  stores no caption property. Click a node to see all its properties, or set
  captions in Browser's Styling panel.
* browser.neo4j.io is a hosted page, so it needs internet access, although
  the graph itself never leaves this machine. Without internet access, use
  Neo4j Desktop or a driver.
* The snapshot is the file as it was when the server started. Rebuilding the
  graph needs a new session.
