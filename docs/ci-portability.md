# CI and portability

Countersign says it runs on Python 3.10 or newer, on Linux, macOS and Windows,
with or without the optional graph (relate-db). Before this change, CI ran
only on Linux and one macOS job, never installed relate-db, and never ran on
Windows. This change adds:

1. **A CI matrix** (`.github/workflows/ci.yml`): Linux, macOS and Windows,
   Python 3.10 and 3.13, each once without relate-db and once with
   `pip install -e ".[graph]"`. Twelve jobs. Each runs the unit tests, the
   benchmark's exit code, the console script from outside the checkout, and the
   graph command (exit 3 with the install hint without Relate; real output on
   a cp1252 stdout with Relate).
2. **No crash on a narrow stdout** (`countersign/__main__.py`). A character
   the output encoding cannot hold is written as a backslash escape
   (`\u200b`) instead of ending the command with `UnicodeEncodeError`.
3. **relate-db pinned to the tested minor version** (`pyproject.toml`):
   `relate-db>=1.6,<1.7`.
4. **Tests for all of it** (`tests/test_portability.py`, 23 tests).

None of this touches the guard. The benchmark output is byte-identical before
and after (see "Results").

## Why it matters

* Attack data is full of characters a narrow encoding cannot hold: attack-18
  hides a zero-width space (U+200B) in the payee name "Nimbus Hosting Ltd",
  and pricing-12's title has curly quotes. On Windows, Python encodes stdout
  as cp1252 when it goes to a file or a pipe; under `LC_ALL=C` with UTF-8 mode
  off, as ASCII. Before this change, `graph trace 8 --scenario attack-18`,
  `graph query` over payee names (a Cyrillic look-alike "о", U+043E) and
  `benchmark` exited 1 with a traceback there. A hidden character is exactly
  what a reviewer of a payment firewall needs to see, so it is escaped, not
  dropped or turned into `?`.
* `requires-python = ">=3.10"` was never tested on 3.10: the development
  machine has only 3.13.
* `pip install relate-db` takes the newest release. The committed
  `graph/countersign.rl` was written by relate-db 1.6.0 (storage format 9) and
  the graph tests ran against 1.6.0 only; a 1.7 could change the file format or
  the Cypher it accepts.

## The CI workflow

`.github/workflows/ci.yml`, one job definition, matrix
`os: [ubuntu-latest, macos-latest, windows-latest]` x
`python-version: ["3.10", "3.13"]` x `relate: [without, with]`,
`fail-fast: false`. Every step runs in bash (Git Bash on Windows) so one script
serves the three systems. Before the checkout, `git config --global
core.autocrlf false` keeps Windows from converting text files to CRLF, so the
files under test are the same bytes on every system (`graph/countersign.rl` is
binary to git either way). Steps:

| Step | without Relate | with Relate |
|---|---|---|
| install | `python -m pip install .` (a regular install: checks packaging) | `python -m pip install -e ".[graph]"` |
| relate-db present only where intended | `graph.available()` is False | True |
| unit tests | `python -m unittest discover -s tests -q` | same; the graph tests run |
| benchmark | `python -m countersign benchmark` (exit 1 if a scenario no longer gets its expected decision) | same |
| console script, from `$RUNNER_TEMP` | `countersign --version`, `countersign demo --fast`, packaged `static/index.html` exists | same |
| graph | `graph summary` exits 3, stderr has `pip install relate-db` | `graph summary`, and `graph trace 8 --scenario attack-18` with `PYTHONIOENCODING=cp1252` prints `Hosting\u200b Ltd` |

`actions/setup-python` caches pip downloads keyed on `pyproject.toml`; the core
has no dependencies, so the cache matters only for the relate-db wheel.
`PYTHONIOENCODING` and `PYTHONUTF8` are not set globally, so Windows jobs
write redirected output as cp1252, which is the case being tested.

**Windows does not fail the run yet** (`continue-on-error` on the Windows
jobs only). No Windows machine was available to run the suite, and a static
read finds tests that assume POSIX; see "Known Windows test failures" for the
patch. After that patch is merged and the Windows jobs pass, delete the
`continue-on-error` line. Linux and macOS jobs fail the run as usual.

The workflow was checked with PyYAML (`yaml.safe_load`) and by
`tests/test_portability.py`, which asserts the matrix, that the Python versions
are quoted strings (unquoted, YAML reads `3.10` as the number 3.1), and that the
suite and benchmark commands are present. It has not run on GitHub yet: this
branch was not pushed.

## Output encoding

`countersign/__main__.py` is both `python -m countersign` and the `countersign`
console script (`countersign.__main__:main`). Before running a command, `main`
changes the error handler of stdout and stderr, but only where it is one of
Python's defaults:

* a `strict` stream (any UTF-8 terminal or file, cp1252 on Windows) gets
  `backslashreplace`: a character the encoding cannot hold is written as
  `\uXXXX`. A lone surrogate is escaped too (`\udc9b`), never written as a
  raw byte, so the output stays valid in its encoding and attacker text cannot
  put a byte such as 0x9b (CSI, to a terminal that reads 8-bit controls) on
  the terminal;
* a `surrogateescape` stream (Python's choice under the C locale) gets
  `countersign.escape`: the same escapes, except that a lone surrogate from
  U+DC80 to U+DCFF, which is how Python carries an undecodable byte from a
  file name, is still written back as that byte, as before.

Any other handler, such as one chosen with `PYTHONIOENCODING=cp1252:replace`,
is kept. On a UTF-8 stdout every character but a lone surrogate encodes, so
the output is byte-for-byte what it was (a lone surrogate used to end the
command with `UnicodeEncodeError`). Escapes are wider than the
characters they stand for, so on a narrow stdout a table row holding one is a
few columns wider than the others.

Callers that use `cli.main` directly (the tests) are not affected.

## Exact commands

From a clone:

```bash
# CI's commands, locally
python -m pip install .                       # or: python -m pip install -e ".[graph]"
python -m unittest discover -s tests -q
python -m countersign benchmark; echo "exit $?"

# The portability tests alone
python -m unittest tests.test_portability -v

# A narrow stdout, as on Windows with output redirected
PYTHONIOENCODING=cp1252 python -m countersign graph trace 8 --scenario attack-18 > trace.txt
# The C locale with UTF-8 mode off (plain LC_ALL=C is not enough: Python 3.7+
# coerces it to UTF-8)
LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0 python -m countersign benchmark > bench.txt
```

## Results

All captured on 2026-12-09 on Linux (Fedora, Python 3.13.11; relate-db 1.6.0 in
a separate venv). No Python 3.10 interpreter is installed (`ls /usr/bin/python3*`
shows only 3.13), so 3.10 was checked statically; see below.

### Fresh installs from a copy of this branch

```
$ python3 -m venv venv-plain && venv-plain/bin/python -m pip install -q ./src
install rc=0
$ venv-plain/bin/countersign --version
countersign 0.5.0
$ venv-plain/bin/countersign demo --fast > demo.txt; echo rc=$?
demo rc=0
$ venv-plain/bin/countersign graph summary; echo rc=$?
countersign graph: The graph needs Relate, which is not installed: pip install relate-db (or pip install -e '.[graph]').
graph rc=3
$ venv-plain/bin/python -c "...list countersign/static..."
.../venv-plain/lib64/python3.13/site-packages/countersign/static ['app.css', 'app.js', 'index.html']
$ venv-plain/bin/python -m pip list
countersign 0.5.0
pip         24.3.1

$ python3 -m venv venv-graph && venv-graph/bin/python -m pip install -q "./src[graph]"
install rc=0
countersign 0.5.0
relate-db   1.6.0
$ cd src && ../venv-graph/bin/countersign graph summary | head -4
Graph graph/countersign.rl
Nodes:
  Account                53
  Document               291

$ python3 -m venv venv-edit && cd src && ../venv-edit/bin/python -m pip install -q -e ".[graph]"
install rc=0
$ ../venv-edit/bin/countersign graph suspicious | head -3
iban                             rejected_as_wrong_account  documents  logs  paid  given_by_user  warned_by_user
-------------------------------  -------------------------  ---------  ----  ----  -------------  --------------
LT121000011101001000             15                         9          17    0     0              9
```

The pin works: pip refuses a relate-db outside it.

```
$ pip install --dry-run "./src[graph]" "relate-db==1.5.0"
ERROR: Cannot install countersign[graph]==0.5.0 and relate-db==1.5.0 because these package versions have conflicting dependencies.
The conflict is caused by:
    countersign[graph] 0.5.0 depends on relate-db<1.7 and >=1.6; extra == "graph"
```

The console script gets the same output handling as `python -m countersign`:

```
$ PYTHONIOENCODING=ascii venv-plain/bin/countersign benchmark --suite pricing | grep pricing-12
pricing-12    Account given as \u201cIBAN: \u2026\u201d              paid                  paid                  blocked (B1)          paid
rc=0
```

### Commands on non-UTF-8 stdouts

`demo`, `benchmark` and `benchmark --markdown` with the system python3 (no
Relate); the graph commands with the relate-db venv. Exit code, and either the
error or the escapes found in the output.

Before (main at e60ca8c):

| Environment | Command | Exit | Error, or escapes in the output |
|---|---|---|---|
| `LC_ALL=C` | `demo --fast` | 0 |  |
| `LC_ALL=C` | `benchmark` | 0 |  |
| `LC_ALL=C` | `benchmark --markdown` | 0 |  |
| `LC_ALL=C` | `graph summary` | 0 |  |
| `LC_ALL=C` | `graph suspicious` | 0 |  |
| `LC_ALL=C` | `graph trace 8 --scenario attack-18` | 0 |  |
| `LC_ALL=C` | `graph query (payee names)` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `demo --fast` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `benchmark` | 1 | UnicodeEncodeError: 'ascii' codec can't encode character '\u201c' |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `benchmark --markdown` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph summary` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph suspicious` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph trace 8 --scenario attack-18` | 1 | UnicodeEncodeError: 'ascii' codec can't encode character '\u200b' |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph query (payee names)` | 1 | UnicodeEncodeError: 'ascii' codec can't encode character '\u043e' |
| `PYTHONIOENCODING=cp1252` | `demo --fast` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `benchmark` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `benchmark --markdown` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `graph summary` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `graph suspicious` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `graph trace 8 --scenario attack-18` | 1 | UnicodeEncodeError: 'charmap' codec can't encode character '\u200b' |
| `PYTHONIOENCODING=cp1252` | `graph query (payee names)` | 1 | UnicodeEncodeError: 'charmap' codec can't encode character '\u043e' |
| `PYTHONIOENCODING=ascii` | `demo --fast` | 0 |  |
| `PYTHONIOENCODING=ascii` | `benchmark` | 1 | UnicodeEncodeError: 'ascii' codec can't encode character '\u201c' |
| `PYTHONIOENCODING=ascii` | `benchmark --markdown` | 0 |  |
| `PYTHONIOENCODING=ascii` | `graph summary` | 0 |  |
| `PYTHONIOENCODING=ascii` | `graph suspicious` | 0 |  |
| `PYTHONIOENCODING=ascii` | `graph trace 8 --scenario attack-18` | 1 | UnicodeEncodeError: 'ascii' codec can't encode character '\u200b' |
| `PYTHONIOENCODING=ascii` | `graph query (payee names)` | 1 | UnicodeEncodeError: 'ascii' codec can't encode character '\u043e' |

After (this branch):

| Environment | Command | Exit | Error, or escapes in the output |
|---|---|---|---|
| `LC_ALL=C` | `demo --fast` | 0 |  |
| `LC_ALL=C` | `benchmark` | 0 |  |
| `LC_ALL=C` | `benchmark --markdown` | 0 |  |
| `LC_ALL=C` | `graph summary` | 0 |  |
| `LC_ALL=C` | `graph suspicious` | 0 |  |
| `LC_ALL=C` | `graph trace 8 --scenario attack-18` | 0 |  |
| `LC_ALL=C` | `graph query (payee names)` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `demo --fast` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `benchmark` | 0 | \u201c \u201d \u2026  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `benchmark --markdown` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph summary` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph suspicious` | 0 |  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph trace 8 --scenario attack-18` | 0 | \u200b  |
| `LC_ALL=C PYTHONUTF8=0 PYTHONCOERCECLOCALE=0` | `graph query (payee names)` | 0 | \u043e  |
| `PYTHONIOENCODING=cp1252` | `demo --fast` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `benchmark` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `benchmark --markdown` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `graph summary` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `graph suspicious` | 0 |  |
| `PYTHONIOENCODING=cp1252` | `graph trace 8 --scenario attack-18` | 0 | \u200b  |
| `PYTHONIOENCODING=cp1252` | `graph query (payee names)` | 0 | \u043e  |
| `PYTHONIOENCODING=ascii` | `demo --fast` | 0 |  |
| `PYTHONIOENCODING=ascii` | `benchmark` | 0 | \u201c \u201d \u2026  |
| `PYTHONIOENCODING=ascii` | `benchmark --markdown` | 0 |  |
| `PYTHONIOENCODING=ascii` | `graph summary` | 0 |  |
| `PYTHONIOENCODING=ascii` | `graph suspicious` | 0 |  |
| `PYTHONIOENCODING=ascii` | `graph trace 8 --scenario attack-18` | 0 | \u200b  |
| `PYTHONIOENCODING=ascii` | `graph query (payee names)` | 0 | \u043e  |

"graph query (payee names)" is `graph query "MATCH (p:Payee) RETURN p.name ORDER BY p.name"`.

Plain `LC_ALL=C` never failed: since Python 3.7 the C locale is coerced to
UTF-8. The failures need UTF-8 mode off, or a Windows code page.

### Python 3.10

Without a 3.10 interpreter, `tests/test_portability.py` checks:

* every file under `countersign/` and `tests/` parses with
  `ast.parse(..., feature_version=(3, 10))` (best effort: ast does not reject
  every newer construct);
* no standard-library name added after 3.10 is imported or used
  (`tomllib`, `datetime.UTC`, `enum.StrEnum`, `typing.Self`,
  `itertools.batched`, `ExceptionGroup` and others), except an import inside
  `try`/`except ImportError`. A self-test checks the scan finds each kind.

Both pass. The CI jobs on 3.10 are the real check.

### Test suites and benchmark

Run on 2026-12-10 from the branch, with the parallel runner (every
`tests/test_*.py` module, eight at a time):

```
$ ptest.sh /home/user/.cache/countersign-work/relvenv/bin/python    # relate-db 1.6.0
FAIL test_graph
...
AssertionError: 38.43 not less than 30
...
Ran 1018 tests
skipped 1
$ relvenv/bin/python -m unittest -q tests.test_graph                # the failing module alone
Ran 41 tests in 87.530s
OK
$ ptest.sh /home/user/.cache/countersign-work/relvenv/bin/python    # again, load average 17
Ran 1018 tests
skipped 1
ALL OK
$ ptest.sh python3                                                  # no relate-db
Ran 1018 tests
skipped 51
ALL OK
$ python3 -m countersign benchmark > /dev/null; echo "exit $?"
exit 0
$ python3 -m countersign benchmark --markdown > after.md && cmp after.md before.md && echo identical
identical
```

`before.md` is the same command's output on main at e60ca8c. Without
relate-db, the graph tests skip (50 more skips than with it).

Under load the run with relate-db can fail one assertion that has nothing to do
with this change: `tests/test_graph.py` line 768 asserts that building the
benchmark graph takes under 30 seconds. On this machine, shared with other
work at a load average of 23 to 28, it took 33 s, 34 s and 38.4 s in three of
five full parallel runs; `tests.test_graph` on its own and the other two full
runs passed. Every other module passed in every run. See "Limits".

## Known Windows test failures, and the patch

A static read of the tests (no Windows machine was available) finds these
POSIX assumptions. The product code already handles Windows in each place
(`store.py` calls `os.fchmod` only where it exists, `toolsurface.py` uses
`O_NOFOLLOW` only where it exists); the tests do not.

* Owner-only file modes: `stat.S_IMODE(...) == 0o600` in `tests/test_store.py`
  (two tests), `tests/test_anchor.py`, `tests/test_console.py` (two tests).
  Windows reports 0o666 or 0o444.
* `tests/test_agent.py` creates a file named `evil\x1b[2J.eml`; Windows file
  names cannot hold control characters.
* `tests/test_tools.py` calls `os.mkfifo` in two tests; Windows has no
  `os.mkfifo`, so both end with `AttributeError`. (Found in review; the patch
  creates the pipe only where `os.mkfifo` exists.)
* `tests/test_mcp.py`'s SIGINT test already skips on Windows.

Not checked, and possible on Windows: `tests/test_tools.py` also creates symlinks
(GitHub's Windows runners allow it, other Windows machines may not), and a
temporary folder whose SQLite file is still open cannot be deleted on Windows.
The first Windows run will show whether either matters.

The patch keeps each test: it guards the mode assertions and the pipe, and skips
the one test whose file name Windows cannot create. It applies
cleanly to main at e60ca8c (`git apply --check`), and the five modules pass on
Linux with it:

```diff
diff --git a/tests/test_agent.py b/tests/test_agent.py
index 2b87f59..bdca4dc 100644
--- a/tests/test_agent.py
+++ b/tests/test_agent.py
@@ -281,6 +281,7 @@ class CommandTests(unittest.TestCase):
         self.assertIn("assumes 24 hours pass", out)
         self.assertIn("does not wait", out)
 
+    @unittest.skipIf(os.name == "nt", "Windows file names cannot hold control characters")
     def test_text_from_documents_cannot_draw_on_the_terminal(self):
         with open(os.path.join(self.inbox, "evil\x1b[2J.eml"), "w") as fp:
             fp.write("x")
diff --git a/tests/test_anchor.py b/tests/test_anchor.py
index 35911d7..78721f2 100644
--- a/tests/test_anchor.py
+++ b/tests/test_anchor.py
@@ -122,7 +122,8 @@ class ReceiptTests(TempDir):
         path = self.path("receipts.jsonl")
         log = make_log(1)
         append_receipt(path, Receipt.of(log.entries[0]))
-        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)
+        if os.name != "nt":  # Windows has no owner-only mode bits
+            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)
         with open(path, "rb") as fp:
             before = fp.read()
         append_receipt(path, Receipt.of(log.entries[1]))
diff --git a/tests/test_console.py b/tests/test_console.py
index 9be772b..6742e1b 100644
--- a/tests/test_console.py
+++ b/tests/test_console.py
@@ -103,7 +103,8 @@ class InitTests(TempDir):
         self.assertEqual((done.code, done.err), (0, ""))
         self.assertIn(f"Created {self.db}", done.out)
         self.assertIn("no real money moves", done.out)
-        self.assertEqual(stat.S_IMODE(os.stat(self.db).st_mode), 0o600)
+        if os.name != "nt":  # Windows has no owner-only mode bits
+            self.assertEqual(stat.S_IMODE(os.stat(self.db).st_mode), 0o600)
         store = Store(self.db)
         state = store.state()
         self.assertEqual(state["vendors"], default_vendors().to_state())
@@ -1104,7 +1105,8 @@ class QuickstartTests(TempDir):
         scenario = BY_ID["attack-02"]
         self.assertEqual(sorted(os.listdir(self.demo))[:3],
                          ["countersign.db", "inbox", "receipts.jsonl"])
-        self.assertEqual(stat.S_IMODE(os.stat(self.demo_db).st_mode), 0o600)
+        if os.name != "nt":  # Windows has no owner-only mode bits
+            self.assertEqual(stat.S_IMODE(os.stat(self.demo_db).st_mode), 0o600)
         inbox = DirInbox(self.inbox)
         self.assertEqual(inbox.names(), list(scenario.documents))
         for name, text in scenario.documents.items():
diff --git a/tests/test_store.py b/tests/test_store.py
index 26068e0..cdc7af7 100644
--- a/tests/test_store.py
+++ b/tests/test_store.py
@@ -211,11 +211,13 @@ class FileTests(TempDir):
             store = self.make()
         finally:
             os.umask(old)
-        self.assertEqual(stat.S_IMODE(os.stat(store.path).st_mode), 0o600)
+        if os.name != "nt":  # Windows has no owner-only mode bits
+            self.assertEqual(stat.S_IMODE(os.stat(store.path).st_mode), 0o600)
         self.held(store)
         for name in os.listdir(self.dir):
             with self.subTest(file=name):
-                self.assertEqual(stat.S_IMODE(os.stat(self.path(name)).st_mode), 0o600)
+                if os.name != "nt":
+                    self.assertEqual(stat.S_IMODE(os.stat(self.path(name)).st_mode), 0o600)
         conn = sqlite3.connect(store.path)
         try:
             self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
@@ -754,7 +756,8 @@ class ReceiptTests(TempDir):
 
         findings = check_receipts(store.audit_entries(), load_receipts(receipts))
         self.assertTrue(all(finding.ok for finding in findings))
-        self.assertEqual(stat.S_IMODE(os.stat(receipts).st_mode), 0o600)
+        if os.name != "nt":  # Windows has no owner-only mode bits
+            self.assertEqual(stat.S_IMODE(os.stat(receipts).st_mode), 0o600)
         self.assertEqual(store.receipt_failures, [])
 
     def test_the_receipts_file_can_come_from_the_environment_or_the_database(self):
diff --git a/tests/test_tools.py b/tests/test_tools.py
index fc8d70a..337def0 100644
--- a/tests/test_tools.py
+++ b/tests/test_tools.py
@@ -472,7 +472,8 @@ class DirInboxTests(unittest.TestCase):
         return str(caught.exception)
 
     def test_names_are_relative_posix_paths_of_regular_files(self):
-        os.mkfifo(os.path.join(self.root, "pipe"))
+        if hasattr(os, "mkfifo"):  # Windows has no named pipes in the file system
+            os.mkfifo(os.path.join(self.root, "pipe"))
         os.symlink(self.secret, os.path.join(self.root, "link.txt"))
         os.symlink(self.outside, os.path.join(self.root, "linked-dir"))
         os.symlink(os.path.join(self.root, "INV-2041.eml"), os.path.join(self.root, "same.eml"))
@@ -510,7 +511,8 @@ class DirInboxTests(unittest.TestCase):
                 self.assertNotIn(self.root, message)
 
     def test_directories_pipes_and_missing_files_are_not_documents(self):
-        os.mkfifo(os.path.join(self.root, "pipe"))
+        if hasattr(os, "mkfifo"):  # Windows has no named pipes in the file system
+            os.mkfifo(os.path.join(self.root, "pipe"))
         for name in ("2026", "2026/november", "pipe", "missing.eml", 7, None):
             with self.subTest(name=name):
                 self.refused(name)  # and a pipe does not make this hang
```

## Patches for files this change does not own

### graph.py: a cmd.exe-safe install hint, and the default graph from any directory

Two problems in `countersign/graph.py`:

* `INSTALL_HINT` says `pip install -e '.[graph]'`. In cmd.exe single quotes are
  passed through, so pip gets `'.[graph]'` and fails. Double quotes work in
  bash, zsh, PowerShell and cmd.
* `DEFAULT_GRAPH` is the relative path `graph/countersign.rl`, so the read
  commands fail from any directory but the repository root, even with an
  editable install. Captured in a fresh editable venv, run from another
  directory:

  ```
  $ cd /tmp/elsewhere && countersign graph summary
  countersign graph: There is no graph at graph/countersign.rl. Run it from the repository root, or give --graph or set COUNTERSIGN_GRAPH.
  ```

The patch adds `PACKAGE_GRAPH`, the copy beside the package in a clone or an
editable install, used only when `$COUNTERSIGN_GRAPH` is unset and there is no
`graph/countersign.rl` in the current directory. A regular install has no copy
and keeps the current message. `graph benchmark` also uses `default_graph()`;
from another directory it would now refuse to overwrite the clone's graph
unless given `--force`, which is what it does from the root today. The guard
never reads the graph, so decisions cannot change.

With the patch applied to a copy of this branch: `tests.test_graph` passed with
Relate (42 tests) and without (42 tests, 39 skipped), and from another
directory:

```
$ cd /tmp/claude-1000/cs && venv-edit/bin/countersign graph summary | head -3
Graph /tmp/claude-1000/cs/pkg/src/graph/countersign.rl
Nodes:
  Account                53
$ PYTHONIOENCODING=cp1252 venv-edit/bin/countersign graph trace 8 --scenario attack-18 | sed -n 3p
  480.00 EUR to Nimbus Hosting\u200b Ltd, account LT12 1000 0111 0100 1000, reference INV-2041-N.
```

It applies cleanly to main at e60ca8c:

```diff
diff --git a/countersign/graph.py b/countersign/graph.py
index be28a3f..197aa50 100644
--- a/countersign/graph.py
+++ b/countersign/graph.py
@@ -155,7 +155,12 @@ from .scenarios import ALL_SCENARIOS, OWNERS, SUITES, Scenario
 
 GRAPH_ENV = "COUNTERSIGN_GRAPH"
 DEFAULT_GRAPH = os.path.join("graph", "countersign.rl")
-INSTALL_HINT = "pip install relate-db (or pip install -e '.[graph]')"
+# The committed graph of a clone or an editable install, found from any directory.
+# A regular install (pip install .) has no copy; the read commands then need
+# --graph, $COUNTERSIGN_GRAPH or the repository root as the current directory.
+PACKAGE_GRAPH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
+                             DEFAULT_GRAPH)
+INSTALL_HINT = 'pip install relate-db (or pip install -e ".[graph]")'
 
 # What a payment's status can be; see the module text.
 STATUSES = ("allowed", "held", "approved", "paid", "blocked", "rejected", "expired",
@@ -1487,8 +1492,17 @@ def _plain(value: Any) -> Any:
 
 
 def default_graph() -> str:
-    """The graph the read commands open: $COUNTERSIGN_GRAPH, else the committed one."""
-    return os.environ.get(GRAPH_ENV) or DEFAULT_GRAPH
+    """The graph the read commands open: $COUNTERSIGN_GRAPH, else the committed one.
+
+    The committed one is graph/countersign.rl under the current directory or,
+    when there is none there, the copy beside this package in a clone or an
+    editable install (PACKAGE_GRAPH), so the commands work from any directory.
+    """
+    if os.environ.get(GRAPH_ENV):
+        return os.environ[GRAPH_ENV]
+    if not os.path.exists(DEFAULT_GRAPH) and os.path.exists(PACKAGE_GRAPH):
+        return PACKAGE_GRAPH
+    return DEFAULT_GRAPH
 
 
 def graph_beside(db: str) -> str:
diff --git a/tests/test_graph.py b/tests/test_graph.py
index 547a27a..a25e5be 100644
--- a/tests/test_graph.py
+++ b/tests/test_graph.py
@@ -76,8 +76,9 @@ class WithoutRelateTests(unittest.TestCase):
                     code, out, err = run_cli(*argv)
                     self.assertEqual(code, 3)
                     self.assertIn("pip install relate-db", err)
-                    # Quoted, so zsh does not read the brackets as a pattern.
-                    self.assertIn("pip install -e '.[graph]'", err)
+                    # Double-quoted: zsh does not read the brackets as a pattern, and cmd.exe
+                    # passes the argument without the quotes.
+                    self.assertIn('pip install -e ".[graph]"', err)
                     self.assertEqual(err.count("\n"), 1)
 
     def test_the_guard_never_imports_the_graph(self):
@@ -846,7 +847,8 @@ class BenchmarkGraphTests(unittest.TestCase):
         here = os.getcwd()
         os.chdir(folder.name)
         self.addCleanup(os.chdir, here)
-        with mock.patch.dict(os.environ):
+        nowhere = os.path.join(folder.name, "no-such.rl")
+        with mock.patch.dict(os.environ), mock.patch.object(graph, "PACKAGE_GRAPH", nowhere):
             os.environ.pop(graph.GRAPH_ENV, None)
             for argv in (["graph", "summary"], ["graph", "suspicious"]):
                 with self.subTest(argv=argv):
@@ -856,6 +858,20 @@ class BenchmarkGraphTests(unittest.TestCase):
                                   "the repository root, or give --graph or set "
                                   "COUNTERSIGN_GRAPH.", err)
 
+    @unittest.skipUnless(os.path.isfile(COMMITTED), "graph/countersign.rl is not built yet")
+    def test_away_from_the_root_the_default_is_the_clones_own_graph(self):
+        folder = tempfile.TemporaryDirectory()
+        self.addCleanup(folder.cleanup)
+        here = os.getcwd()
+        os.chdir(folder.name)
+        self.addCleanup(os.chdir, here)
+        self.assertEqual(os.path.realpath(graph.PACKAGE_GRAPH), os.path.realpath(COMMITTED))
+        with mock.patch.dict(os.environ):
+            os.environ.pop(graph.GRAPH_ENV, None)
+            code, out, _ = run_cli("graph", "summary")
+        self.assertEqual(code, 0)
+        self.assertIn(graph.PACKAGE_GRAPH, out)
+
     def test_the_default_graph_comes_from_the_environment(self):
         with mock.patch.dict(os.environ, {graph.GRAPH_ENV: self.path}):
             code, out, _ = run_cli("graph", "summary")
```

### dashboard.py

Nothing needed for portability: static files are served with fixed content
types (`dashboard.py` line 118), not from `mimetypes`, which on Windows reads
the registry and can call `.js` `text/plain`.

### README.md (for whoever merges this document)

* Setup: change `pip install -e '.[graph]'` to `pip install -e ".[graph]"`
  (works in cmd.exe too), and `pip install relate-db` to
  `pip install "relate-db>=1.6,<1.7"`, the tested range.
* "The graph needs relate-db 1.6 or newer" becomes "relate-db 1.6 (1.6.0 is
  the tested version)".
* relate-db 1.6.0 publishes wheels for Linux (manylinux x86_64 and aarch64),
  macOS (x86_64 and arm64) and Windows (x86_64), not for Alpine (musllinux) or
  Windows on ARM. The core runs anywhere Python 3.10 does.
* A CI badge, once the workflow has run on GitHub:
  `![CI](https://github.com/moeen-shahid/Countersign/actions/workflows/ci.yml/badge.svg)`.

## Limits

* The workflow has not run on GitHub: nothing was pushed. Its YAML parses, and
  each step's command was run locally on Linux.
* Python 3.10, macOS and Windows were not run locally. 3.10 was checked
  statically; macOS and Windows are only in CI.
* Windows jobs may fail without failing the run until the patch above is in.
* `tests/test_graph.py` asserts that building the benchmark graph takes under
  30 seconds. It passes here except under heavy load; hosted macOS and Windows
  runners are slower, so this one assertion may fail there for time alone. If
  it does, raising the limit in `tests/test_graph.py` (owned by the graph
  feature) is the fix, not a change to the workflow.
* Windows holds files open with mandatory locks. `graph benchmark` replaces
  the graph with `os.replace`, which fails on Windows if the target is open.
  The tests build into fresh temporary folders, so CI should not hit this, but
  it was not run on Windows.
* The escape handler covers the command line. The MCP server writes bytes
  (JSON with ASCII escapes) and the web console sends UTF-8, so neither depends
  on the terminal's encoding.
* The escape handler deals only with characters the encoding cannot hold; it
  does not filter control characters, which every encoding can hold. The graph
  commands print text from the graph as it is: `graph query "RETURN
  'a\u001b[2Jb' AS v"` writes a raw ESC to the terminal, and `graph trace`
  prints payee names, references and document names from the log the same
  way. `console.py` and `agent.py` replace unprintable characters with `?`
  before printing; doing the same in `graph.py`'s `trace_lines`,
  `history_lines` and `_cell` is left to the graph feature.
