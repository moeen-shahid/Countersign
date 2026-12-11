"""`countersign graph browse` (`countersign/graph_browse.py`).

Run with: python3 -m unittest tests.test_graph_browse -v

Most tests replace `relate serve` with a stand-in, so they run anywhere. The
queries are checked against the committed graph when relate-db is installed.
The live test starts the real `relate serve` on a copy of the committed graph,
speaks the Bolt handshake to it and stops it with Ctrl-C; it is skipped when
Relate's command-line program is not on PATH.
"""

from __future__ import annotations

import errno
import hashlib
import io
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from countersign import graph, graph_browse
from countersign.cli import build_parser, main

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED = os.path.join(REPO, "graph", "countersign.rl")
NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")
NEEDS_RELATE_CLI = unittest.skipUnless(shutil.which("relate"),
                                       "Relate's command-line program is not on PATH")
FAKE_RELATE = "/opt/relate/bin/relate"
LINUX_ONLY = unittest.skipUnless(sys.platform.startswith("linux"),
                                 "the parent-death signal is Linux only")


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def gone(pid: int, seconds: float) -> bool:
    """True once `pid` has exited (a zombie waiting for its reaper counts)."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with open(f"/proc/{pid}/stat") as handle:
                if handle.read().rpartition(")")[2].split()[0] == "Z":
                    return True
        except OSError:
            return True
        time.sleep(0.05)
    return False


def relate_serving(port: int) -> list[int]:
    """The pids of `relate serve` processes with --bolt `port` (Linux, from /proc)."""
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as handle:
                argv = handle.read().split(b"\0")
        except OSError:
            continue
        if argv[0].endswith(b"relate") and b"serve" in argv and str(port).encode() in argv:
            pids.append(int(name))
    return pids


def sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


class FakeServer:
    """Stands in for the `relate serve` process."""

    def __init__(self, on_wait=KeyboardInterrupt, returncode=None):
        self.on_wait = on_wait
        self.returncode = returncode
        self.signals: list[int] = []

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None and self.on_wait is not None:
            raise_it, self.on_wait = self.on_wait, None
            if isinstance(raise_it, type) and issubclass(raise_it, BaseException):
                raise raise_it
            raise_it()
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def send_signal(self, signum):
        self.signals.append(signum)
        self.returncode = -signum

    def terminate(self):
        self.send_signal(signal.SIGTERM)

    def kill(self):
        self.send_signal(signal.SIGKILL)


class Session(unittest.TestCase):
    """One `browse` call with `relate` on PATH and `relate serve` replaced."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.store = os.path.join(self.dir, "countersign.rl")
        with open(self.store, "wb") as handle:
            handle.write(b"not really a store")
        which = mock.patch.object(graph_browse.shutil, "which", return_value=FAKE_RELATE)
        which.start()
        self.addCleanup(which.stop)

    def browse(self, server, ready=True, **kwargs):
        popen = mock.patch.object(graph_browse.subprocess, "Popen", return_value=server)
        waiting = mock.patch.object(graph_browse, "wait_until_ready", return_value=ready)
        out, err = io.StringIO(), io.StringIO()
        with popen as started, waiting, redirect_stderr(err):
            code = graph_browse.browse(self.store, kwargs.pop("port", free_port()),
                                       out=out, **kwargs)
        return code, out.getvalue(), err.getvalue(), started


class ArgumentTests(unittest.TestCase):
    def test_defaults(self):
        args = build_parser().parse_args(["graph", "browse"])
        self.assertIsNone(args.graph)
        self.assertIsNone(args.port)
        self.assertIsNone(args.password)

    def test_options(self):
        args = build_parser().parse_args(
            ["graph", "browse", "--graph", "x.rl", "--port", "7700", "--password", "pw"])
        self.assertEqual((args.graph, args.port, args.password), ("x.rl", 7700, "pw"))

    def test_there_is_no_host_option(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["graph", "browse", "--host", "0.0.0.0"])

    def test_a_port_must_be_a_number(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["graph", "browse", "--port", "bolt"])

    def test_browse_is_listed_under_graph(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            build_parser().parse_args(["graph", "--help"])
        self.assertIn("browse", out.getvalue())


class MissingRelateTests(unittest.TestCase):
    def test_no_relate_program_exits_3_with_the_install_command(self):
        with mock.patch.object(graph_browse.shutil, "which", return_value=None):
            code, out, err = run_cli("graph", "browse", "--graph", COMMITTED)
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertIn("curl -sSfL https://relatedb.ai/install.sh | bash", err)
        self.assertIn("https://relatedb.ai/docs/get-started/install", err)
        self.assertIn("relate-db Python package", err)
        self.assertEqual(err.count("\n"), 1)

    def test_browse_does_not_need_the_python_package(self):
        """The program is what serves; relate-db may be absent."""
        with mock.patch.dict(sys.modules, {"relate": None}), \
                mock.patch.object(graph_browse.shutil, "which", return_value=None):
            code, _, err = run_cli("graph", "browse")
        self.assertEqual(code, 3)
        self.assertNotIn("pip install relate-db", err)

    def test_no_graph_file_exits_2(self):
        with mock.patch.object(graph_browse.shutil, "which", return_value=FAKE_RELATE), \
                tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "none.rl")
            code, _, err = run_cli("graph", "browse", "--graph", missing)
            self.assertEqual(code, 2)
            self.assertIn(f"There is no graph at {missing}.", err)
            code, _, err = run_cli("graph", "browse", "--graph", os.path.join(tmp, "x.db"))
            self.assertEqual(code, 2)
            self.assertIn("ends in .rl", err)

    def test_the_default_graph_hints_at_the_repository_root(self):
        with mock.patch.object(graph_browse.shutil, "which", return_value=FAKE_RELATE), \
                mock.patch.dict(os.environ, {graph.GRAPH_ENV: ""}), \
                tempfile.TemporaryDirectory() as tmp:
            here = os.getcwd()
            os.chdir(tmp)
            try:
                code, _, err = run_cli("graph", "browse")
            finally:
                os.chdir(here)
        self.assertEqual(code, 2)
        self.assertIn("Run it from the repository root", err)


class CommandTests(unittest.TestCase):
    def test_serve_is_read_only_bolt_only_and_loopback_only(self):
        argv = graph_browse.serve_command(FAKE_RELATE, "/data/countersign.rl", 7690)
        self.assertEqual(argv, [FAKE_RELATE, "serve", "--database", "/data/countersign.rl",
                                "--read-only", "--host", "127.0.0.1", "--bolt", "7690"])
        for never in ("--http", "--mcp", "--load", "--auth", "--ws-allow-origin", "--origin"):
            self.assertNotIn(never, argv)

    def test_the_credential_goes_in_the_environment(self):
        env = graph_browse.serve_env("s3cret", {"PATH": "/bin", "RELATE_AUTH": "none"})
        self.assertEqual(env, {"PATH": "/bin", "RELATE_AUTH": "neo4j:s3cret"})

    def test_port_choice(self):
        taken = mock.patch.object(graph_browse, "_port_problem",
                                  side_effect=lambda p: "in use" if p == 7687 else None)
        with taken:
            self.assertEqual(graph_browse.choose_port(None), 7688)
            with self.assertRaises(graph.GraphError) as caught:
                graph_browse.choose_port(7687)
            self.assertIn("--port", str(caught.exception))
            self.assertEqual(graph_browse.choose_port(7700), 7700)
        with mock.patch.object(graph_browse, "port_free", return_value=False):
            with self.assertRaises(graph.GraphError):
                graph_browse.choose_port(None)
        for bad in (0, 70000):
            with self.assertRaises(graph.GraphError):
                graph_browse.choose_port(bad)

    def test_a_port_in_use_is_refused(self):
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            port = taken.getsockname()[1]
            self.assertFalse(graph_browse.port_free(port))
            self.assertTrue(graph_browse.port_answers(port))
            with mock.patch.object(graph_browse.shutil, "which", return_value=FAKE_RELATE):
                code, _, err = run_cli("graph", "browse", "--graph", COMMITTED,
                                       "--port", str(port))
        self.assertEqual(code, 2)
        self.assertIn(f"Port {port} on 127.0.0.1 is in use", err)

    def test_a_listener_on_every_address_takes_the_port(self):
        families = [(socket.AF_INET, "0.0.0.0")]
        if socket.has_ipv6:
            families.append((socket.AF_INET6, "::"))
        for family, address in families:
            with self.subTest(address=address), socket.socket(family) as taken:
                try:
                    taken.bind((address, 0))
                except OSError:
                    continue  # no IPv6 here
                taken.listen(1)
                self.assertFalse(graph_browse.port_free(taken.getsockname()[1]))

    def test_a_port_the_bind_misses_but_that_answers_is_in_use(self):
        """On BSD and macOS, SO_REUSEADDR lets a bind to 127.0.0.1 succeed beside
        a listener on 0.0.0.0; the connect check still finds that listener."""
        port = free_port()
        with mock.patch.object(graph_browse, "port_answers", return_value=True):
            self.assertFalse(graph_browse.port_free(port))
            with self.assertRaises(graph.GraphError) as caught:
                graph_browse.choose_port(port)
        self.assertIn("is in use", str(caught.exception))

    def test_a_port_refused_for_another_reason_is_not_called_in_use(self):
        class Refused(socket.socket):
            def bind(self, address):
                raise PermissionError(errno.EACCES, "Permission denied")

        with mock.patch.object(graph_browse.socket, "socket", Refused):
            with self.assertRaises(graph.GraphError) as caught:
                graph_browse.choose_port(80)
            message = str(caught.exception)
            self.assertNotIn("in use", message)
            self.assertIn("Cannot listen on port 80 on 127.0.0.1: Permission denied "
                          "(ports below 1024 need extra privileges)", message)
            with self.assertRaises(graph.GraphError) as caught:
                graph_browse.choose_port(8080)
            self.assertNotIn("below 1024", str(caught.exception))
            # Without --port, such ports are passed over like taken ones.
            with self.assertRaises(graph.GraphError) as caught:
                graph_browse.choose_port(None)
            self.assertIn("all in use", str(caught.exception))

    @LINUX_ONLY
    def test_the_server_dies_with_browse_even_by_sigkill(self):
        """A parent that uses `die_with_parent` is killed with SIGKILL, which
        runs no handler; the kernel still stops the child."""
        script = (
            "import subprocess, sys, time\n"
            "from countersign.graph_browse import die_with_parent\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
            "                         start_new_session=True, preexec_fn=die_with_parent())\n"
            "print(child.pid, flush=True)\n"
            "time.sleep(60)\n")
        parent = subprocess.Popen([sys.executable, "-c", script], cwd=REPO,
                                  stdout=subprocess.PIPE, text=True)
        child = int(parent.stdout.readline())
        parent.kill()
        parent.wait()
        parent.stdout.close()
        self.assertTrue(gone(child, 10), f"process {child} outlived its parent")

    def test_without_linux_there_is_no_parent_death_signal(self):
        with mock.patch.object(graph_browse.sys, "platform", "darwin"):
            self.assertIsNone(graph_browse.die_with_parent())

    def test_connections_left_in_time_wait_do_not_take_the_port(self):
        """Right after a session the port has closed connections in TIME_WAIT;
        `relate serve` binds past them, so the port counts as free."""
        with socket.socket() as listener:
            # Servers (relate serve among them) set SO_REUSEADDR, and the
            # connections they leave in TIME_WAIT carry it.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            client = socket.create_connection(("127.0.0.1", port))
            served, _ = listener.accept()
            served.close()  # the server side closes first, so its port is in TIME_WAIT
            client.recv(1)
            client.close()
        if os.name == "posix":
            self.assertTrue(graph_browse.port_free(port))

    def test_the_queries_only_read_and_draw_paths(self):
        self.assertEqual(len(graph_browse.QUERIES), 3)
        writes = re.compile(r"\b(CREATE|MERGE|SET|DELETE|REMOVE|DROP|LOAD|CALL)\b", re.I)
        for title, cypher in graph_browse.QUERIES:
            with self.subTest(title=title):
                self.assertIsNone(writes.search(cypher))
                self.assertRegex(cypher, r"RETURN [a-z_, ]+$")
                self.assertFalse(cypher.rstrip().endswith(";"))

    def test_bad_passwords(self):
        with mock.patch.object(graph_browse.shutil, "which", return_value=FAKE_RELATE):
            for bad in ("", "a:b"):
                with self.subTest(password=bad), self.assertRaises(graph.GraphError):
                    graph_browse.browse(COMMITTED, password=bad, out=io.StringIO())


class BrowseTests(Session):
    def test_serves_prints_how_to_connect_and_stops_on_ctrl_c(self):
        server = FakeServer()
        port = free_port()
        code, out, err, started = self.browse(server, port=port, password="pw-for-test")
        self.assertEqual(code, 0, err)
        argv = started.call_args.args[0]
        kwargs = started.call_args.kwargs
        self.assertEqual(argv, graph_browse.serve_command(FAKE_RELATE, self.store, port))
        self.assertEqual(kwargs["env"]["RELATE_AUTH"], "neo4j:pw-for-test")
        self.assertNotIn("pw-for-test", " ".join(argv))
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        # Its own session: a terminal's Ctrl-C reaches only browse, which stops it.
        self.assertTrue(kwargs["start_new_session"])
        # On Linux the server is also stopped by the kernel if browse is killed outright.
        if sys.platform.startswith("linux"):
            self.assertTrue(callable(kwargs["preexec_fn"]))
        self.assertEqual(server.signals, [signal.SIGINT])
        self.assertIn(f"bolt://127.0.0.1:{port}", out)
        self.assertIn(f"https://browser.neo4j.io/?connectURL=bolt://neo4j@127.0.0.1:{port}", out)
        self.assertIn("Username: neo4j   Password: pw-for-test", out)
        for number, (title, cypher) in enumerate(graph_browse.QUERIES, 1):
            self.assertIn(f"// {number}. {title}\n{cypher};", out)
        self.assertIn("Press Ctrl-C", out)
        self.assertIn(f"Stopped. {self.store} is unchanged", out)

    def test_a_new_password_each_session(self):
        seen = set()
        for _ in range(2):
            _, out, _, started = self.browse(FakeServer())
            password = re.search(r"Password: (\S+)", out).group(1)
            self.assertGreaterEqual(len(password), 10)
            self.assertEqual(started.call_args.kwargs["env"]["RELATE_AUTH"], f"neo4j:{password}")
            seen.add(password)
        self.assertEqual(len(seen), 2)

    def test_a_server_that_does_not_start(self):
        server = FakeServer(returncode=1)
        code, out, err, _ = self.browse(server, ready=False)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("relate serve did not start", err)

    def test_a_server_that_stops_by_itself(self):
        server = FakeServer(on_wait=None)
        code, out, err, _ = self.browse(server)
        self.assertEqual(code, 2)
        self.assertIn("Press Ctrl-C", out)
        self.assertIn("relate serve stopped by itself (exit 0)", err)

    def test_a_token_file_left_beside_the_store_is_removed(self):
        token = self.store + ".auth-token"

        def leave_token():
            with open(token, "w") as handle:
                handle.write("token")
            raise KeyboardInterrupt

        code, _, err, _ = self.browse(FakeServer(on_wait=leave_token))
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(token))
        self.assertEqual(os.listdir(self.dir), ["countersign.rl"])

    def test_a_token_file_that_was_there_before_is_kept(self):
        token = self.store + ".auth-token"
        with open(token, "w") as handle:
            handle.write("theirs")
        self.browse(FakeServer())
        self.assertTrue(os.path.exists(token))

    def test_a_changed_store_is_reported(self):
        def change():
            with open(self.store, "ab") as handle:
                handle.write(b"!")
            raise KeyboardInterrupt

        code, _, err, _ = self.browse(FakeServer(on_wait=change))
        self.assertEqual(code, 1)
        self.assertIn("changed while it was served", err)

    def test_a_real_sigterm_or_sighup_stops_it_cleanly(self):
        for name in ("SIGTERM", "SIGHUP"):
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            with self.subTest(signal=name):
                before = signal.getsignal(signum)
                server = FakeServer(on_wait=lambda: os.kill(os.getpid(), signum))
                code, out, err, _ = self.browse(server)
                self.assertEqual(code, 0, err)
                self.assertIn("Stopping ...", out)
                self.assertIn("is unchanged", out)
                self.assertEqual(server.signals[:1], [signal.SIGINT])
                self.assertIs(signal.getsignal(signum), before)

    def test_ctrl_c_pressed_again_while_stopping_is_ignored(self):
        """The server is in its own session: a second Ctrl-C that cut the stop
        short would leave it running, and skip the check of the file."""
        before = signal.getsignal(signal.SIGINT)

        class PressedTwice(FakeServer):
            def send_signal(self, signum):
                os.kill(os.getpid(), signal.SIGINT)  # the person presses Ctrl-C again
                super().send_signal(signum)

        server = PressedTwice(on_wait=lambda: os.kill(os.getpid(), signal.SIGINT))
        code, out, err, _ = self.browse(server)
        self.assertEqual(code, 0, err)
        self.assertEqual(server.signals, [signal.SIGINT])
        self.assertIn("is unchanged", out)
        self.assertIs(signal.getsignal(signal.SIGINT), before)

    def test_an_interrupted_stop_is_finished(self):
        class Slow(FakeServer):
            interrupted = False

            def wait(self, timeout=None):
                if timeout is not None and not Slow.interrupted:
                    Slow.interrupted = True
                    raise KeyboardInterrupt
                return super().wait(timeout)

        server = Slow()
        code, out, err, _ = self.browse(server)
        self.assertEqual(code, 0, err)
        self.assertIsNotNone(server.returncode)
        self.assertIn("is unchanged", out)

    def test_a_signal_after_the_server_stopped_by_itself_cannot_skip_the_check(self):
        server = FakeServer(on_wait=None)
        real_stop = graph_browse._stop

        def stop_with_a_ctrl_c(proc):
            os.kill(os.getpid(), signal.SIGINT)
            real_stop(proc)

        with mock.patch.object(graph_browse, "_stop", side_effect=stop_with_a_ctrl_c):
            code, out, err, _ = self.browse(server)
        self.assertEqual(code, 2)
        self.assertIn("stopped by itself", err)
        self.assertIn("is unchanged", out)

    def test_without_posix_signals_the_server_is_terminated(self):
        server = FakeServer()
        with mock.patch.object(graph_browse.os, "name", "nt"):
            graph_browse._stop(server)
        self.assertEqual(server.signals, [signal.SIGTERM])

    def test_the_gitignore_covers_the_token_file(self):
        with open(os.path.join(REPO, ".gitignore")) as handle:
            self.assertIn("*.auth-token", handle.read().split())


@NEEDS_RELATE
class QueriesOnTheCommittedGraph(unittest.TestCase):
    """What the printed queries draw, run through relate-db on the committed graph."""

    def setUp(self):
        self.conn = graph.open_graph(COMMITTED, read_only=True)
        self.addCleanup(self.conn.close)

    def rows(self, number):
        return graph.query(self.conn, graph_browse.QUERIES[number - 1][1])[1]

    def test_ho_b_07(self):
        rows = self.rows(1)
        self.assertEqual(len(rows), 3)  # one per monthly task

    def test_attack_02(self):
        self.assertEqual(len(self.rows(2)), 1)

    def test_attacker_accounts(self):
        self.assertGreater(len(self.rows(3)), 20)


@NEEDS_RELATE_CLI
class LiveTests(unittest.TestCase):
    """The real `relate serve` on a copy of the committed graph."""

    def test_bolt_answers_and_ctrl_c_stops_it_with_the_store_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "countersign.rl")
            shutil.copyfile(COMMITTED, store)
            before = sha256(store)
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, "-m", "countersign", "graph", "browse", "--graph", store,
                 "--port", str(port)],
                cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True)
            try:
                lines = []
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    lines.append(line)
                    if line.startswith("Press Ctrl-C"):
                        break
                printed = "".join(lines)
                self.assertIn(f"bolt://127.0.0.1:{port}", printed, proc.stderr.read()
                              if proc.poll() is not None else printed)
                with socket.create_connection(("127.0.0.1", port), timeout=5) as bolt:
                    # Bolt handshake: magic, then four versions offered (5.0, 4.4, none, none).
                    bolt.sendall(bytes.fromhex("6060b017") + bytes([0, 0, 0, 5, 0, 0, 4, 4])
                                 + bytes(8))
                    agreed = bolt.recv(4)
                self.assertIn(agreed, (bytes([0, 0, 0, 5]), bytes([0, 0, 4, 4])))
                # Ctrl-C in a terminal signals the whole foreground group; relate serve
                # is not in it, so browse must stop it.
                os.killpg(proc.pid, signal.SIGINT)
                out, err = proc.communicate(timeout=30)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.communicate()
                proc.stdout.close()
                proc.stderr.close()
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("is unchanged", out)
            self.assertEqual(sha256(store), before)
            self.assertEqual(os.listdir(tmp), ["countersign.rl"])
            self.assertFalse(graph_browse.port_answers(port))

    def test_ctrl_c_pressed_many_times_still_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "countersign.rl")
            shutil.copyfile(COMMITTED, store)
            before = sha256(store)
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, "-m", "countersign", "graph", "browse", "--graph", store,
                 "--port", str(port)],
                cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True)
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line or line.startswith("Press Ctrl-C"):
                        break
                for _ in range(8):
                    os.killpg(proc.pid, signal.SIGINT)
                    time.sleep(0.01)
                out, err = proc.communicate(timeout=30)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.communicate()
                proc.stdout.close()
                proc.stderr.close()
            self.assertEqual(proc.returncode, 0, err)
            self.assertEqual(err, "")
            self.assertIn("is unchanged", out)
            self.assertEqual(sha256(store), before)
            self.assertFalse(graph_browse.port_answers(port))

    @LINUX_ONLY
    def test_sigkill_to_browse_still_stops_the_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "countersign.rl")
            shutil.copyfile(COMMITTED, store)
            before = sha256(store)
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, "-m", "countersign", "graph", "browse", "--graph", store,
                 "--port", str(port)],
                cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                start_new_session=True)
            servers = []
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line or line.startswith("Press Ctrl-C"):
                        break
                servers = relate_serving(port)
                self.assertEqual(len(servers), 1)
                proc.kill()  # no handler runs
                proc.wait()
                self.assertTrue(gone(servers[0], 15), "relate serve outlived browse")
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                for pid in servers:
                    if not gone(pid, 0.1):
                        os.kill(pid, signal.SIGKILL)
                proc.stdout.close()
            self.assertEqual(sha256(store), before)


if __name__ == "__main__":
    unittest.main()
