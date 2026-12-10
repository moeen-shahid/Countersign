"""Portability: output encodings, package metadata, Python 3.10 syntax and CI.

Run with: python3 -m unittest tests.test_portability -v

These tests stand in, locally, for what .github/workflows/ci.yml checks on
Linux, macOS and Windows with Python 3.10 and 3.13:

* Every command survives a stdout that cannot encode its output (cp1252 on
  Windows, ASCII under LC_ALL=C with UTF-8 mode off). Characters the encoding
  cannot hold come out as backslash escapes (countersign/__main__.py).
* pyproject.toml keeps the core free of dependencies, pins relate-db to the
  tested minor version, packages the console's static files and points the
  `countersign` script at a function that exists.
* The source parses as Python 3.10 and uses no standard-library name added
  later (best effort: ast's feature_version does not catch everything, which
  is why CI also runs 3.10 itself).
* The workflow covers the matrix it claims, and its Python versions are quoted
  strings (an unquoted 3.10 in YAML is the number 3.1).

The test that needs Relate is skipped when relate-db is not installed, as in
tests/test_graph.py.
"""

from __future__ import annotations

import ast
import codecs
import importlib
import io
import os
import re
import subprocess
import sys
import unittest

from countersign import __main__ as entry
from countersign import graph

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYPROJECT = os.path.join(REPO, "pyproject.toml")
WORKFLOW = os.path.join(REPO, ".github", "workflows", "ci.yml")
NEEDS_RELATE = unittest.skipUnless(graph.available(), "relate-db is not installed")

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # 3.10: the metadata tests skip there, CI runs them on 3.13
    tomllib = None

try:
    import yaml  # PyYAML, if this machine happens to have it; never a dependency
except ModuleNotFoundError:
    yaml = None


def wrapped(encoding: str, errors: str = "strict") -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors=errors, newline="\n")


def written(stream: io.TextIOWrapper, text: str) -> bytes:
    stream.write(text)
    stream.flush()
    return stream.buffer.getvalue()


def run_cli(*args: str, encoding: str, python: str = sys.executable) -> subprocess.CompletedProcess:
    """Run `python -m countersign ARGS` from the repository root with stdout in `encoding`."""
    env = dict(os.environ, PYTHONIOENCODING=encoding)
    env.pop("PYTHONUTF8", None)
    return subprocess.run([python, "-m", "countersign", *args], cwd=REPO, env=env,
                          capture_output=True, timeout=300)


class OutputEncodingTest(unittest.TestCase):
    """countersign/__main__.py: no UnicodeEncodeError on a narrow stdout."""

    def test_cp1252_escapes_what_it_cannot_hold_and_keeps_the_rest(self):
        stream = wrapped("cp1252")
        entry.safe_output(stream)
        self.assertEqual(stream.errors, "backslashreplace")
        self.assertEqual(written(stream, "Nimbus Hosting\u200b Ltd, caf\u00e9"),
                         b"Nimbus Hosting\\u200b Ltd, caf\xe9")

    def test_a_strict_stream_never_writes_a_raw_byte_for_a_lone_surrogate(self):
        # JSON can carry "\udc9b" in attacker text. On a strict UTF-8 stdout it
        # must come out as the text \udc9b, not as the byte 0x9b (8-bit CSI),
        # and the output must stay valid UTF-8.
        for encoding in ("utf-8", "cp1252", "ascii"):
            with self.subTest(encoding=encoding):
                stream = wrapped(encoding)
                entry.safe_output(stream)
                out = written(stream, "payee \udc9b\ud800 end")
                self.assertEqual(out, b"payee \\udc9b\\ud800 end")
                self.assertNotIn(b"\x9b", out)
                out.decode("utf-8")

    def test_a_c_locale_stream_gets_the_surrogate_passing_handler(self):
        stream = wrapped("ascii", "surrogateescape")
        entry.safe_output(stream)
        self.assertEqual(stream.errors, entry.ERRORS)

    def test_c_locale_stream_escapes_text_and_keeps_undecodable_bytes(self):
        # Under LC_ALL=C (UTF-8 mode off) Python opens stdout as ASCII with
        # surrogateescape: bytes that came in undecodable must go out as they came.
        stream = wrapped("ascii", "surrogateescape")
        entry.safe_output(stream)
        self.assertEqual(written(stream, "\u201cIBAN\u201d file-\udcff"),
                         b"\\u201cIBAN\\u201d file-\xff")

    def test_utf8_output_is_unchanged(self):
        text = "Nimbus Hosting\u200b Ltd \u201cIBAN: \u2026\u201d \u2192 \u0410"
        stream = wrapped("utf-8")
        entry.safe_output(stream)
        self.assertEqual(written(stream, text), text.encode("utf-8"))

    def test_a_handler_someone_chose_is_kept(self):
        stream = wrapped("cp1252", "replace")
        entry.safe_output(stream)
        self.assertEqual(stream.errors, "replace")

    def test_streams_without_reconfigure_are_left_alone(self):
        entry.safe_output(None)
        buffer = io.StringIO()
        entry.safe_output(buffer)
        buffer.write("\u200b")
        self.assertEqual(buffer.getvalue(), "\u200b")

    def test_the_handler_is_registered(self):
        self.assertIs(codecs.lookup_error(entry.ERRORS), entry._escape)

    def test_benchmark_on_an_ascii_stdout_exits_cleanly(self):
        # pricing-12's title holds curly quotes and an ellipsis; before the fix
        # this exited 1 with UnicodeEncodeError.
        done = run_cli("benchmark", "--suite", "pricing", encoding="ascii")
        self.assertEqual(done.returncode, 0, done.stderr.decode("ascii", "replace"))
        self.assertIn(b"Account given as \\u201cIBAN: \\u2026\\u201d", done.stdout)
        self.assertNotIn(b"Traceback", done.stderr)

    def test_the_console_script_function_gets_the_same_handling(self):
        # `countersign` (the console script) calls countersign.__main__:main,
        # not cli.main, so it must reconfigure too.
        code = ("import sys; from countersign.__main__ import main; "
                "sys.exit(main(['benchmark', '--suite', 'pricing']))")
        env = dict(os.environ, PYTHONIOENCODING="ascii")
        done = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env,
                              capture_output=True, timeout=300)
        self.assertEqual(done.returncode, 0, done.stderr.decode("ascii", "replace"))
        self.assertIn(b"\\u201cIBAN", done.stdout)

    @NEEDS_RELATE
    def test_graph_trace_with_a_zero_width_space_on_cp1252(self):
        # attack-18's payee hides U+200B, which cp1252 has no byte for. Before
        # the fix: exit 1, "'charmap' codec can't encode character '\\u200b'".
        done = run_cli("graph", "trace", "8", "--scenario", "attack-18", encoding="cp1252")
        self.assertEqual(done.returncode, 0, done.stderr.decode("cp1252", "replace"))
        self.assertIn(b"Nimbus Hosting\\u200b Ltd", done.stdout)


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


@unittest.skipIf(tomllib is None, "tomllib needs Python 3.11 or later")
class PackageMetadataTest(unittest.TestCase):
    """pyproject.toml: what `pip install .` and `pip install ".[graph]"` get."""

    @classmethod
    def setUpClass(cls):
        with open(PYPROJECT, "rb") as fh:
            cls.meta = tomllib.load(fh)
        cls.project = cls.meta["project"]

    def test_core_has_no_dependencies(self):
        self.assertEqual(self.project["dependencies"], [])

    def test_python_floor_is_the_one_ci_tests(self):
        self.assertEqual(self.project["requires-python"], ">=3.10")

    def test_relate_db_is_pinned_to_the_tested_minor_version(self):
        self.assertEqual(self.project["optional-dependencies"]["graph"], ["relate-db>=1.6,<1.7"])

    def test_installed_relate_db_is_in_the_pinned_range(self):
        from importlib import metadata
        try:
            installed = metadata.version("relate-db")
        except metadata.PackageNotFoundError:
            self.skipTest("relate-db is not installed")
        self.assertGreaterEqual(version_tuple(installed), (1, 6))
        self.assertLess(version_tuple(installed), (1, 7))

    def test_console_script_points_at_a_function(self):
        target = self.project["scripts"]["countersign"]
        module, _, name = target.partition(":")
        self.assertEqual(target, "countersign.__main__:main")
        self.assertTrue(callable(getattr(importlib.import_module(module), name)))

    def test_every_static_file_is_packaged(self):
        # package-data "static/*" matches files, not subfolders: a file in a
        # subfolder would be missing from `pip install .` and the console break.
        patterns = self.meta["tool"]["setuptools"]["package-data"]["countersign"]
        self.assertEqual(patterns, ["static/*"])
        static = os.path.join(REPO, "countersign", "static")
        entries = os.listdir(static)
        self.assertIn("index.html", entries)
        for name in entries:
            self.assertTrue(os.path.isfile(os.path.join(static, name)),
                            f"countersign/static/{name} is a folder; static/* will not package it")


# Standard-library names added after Python 3.10, by module. Importing one,
# or reaching it as module.name, fails on 3.10.
NEWER_STDLIB = {
    "tomllib": None,  # the whole module (3.11)
    "datetime": {"UTC"},  # 3.11
    "enum": {"StrEnum", "ReprEnum", "verify", "member", "nonmember", "global_enum"},  # 3.11
    "typing": {"Self", "LiteralString", "Never", "assert_never", "assert_type",
               "reveal_type", "Required", "NotRequired", "TypeVarTuple", "Unpack",
               "dataclass_transform", "override", "TypeAliasType", "ReadOnly",
               "TypeIs", "NoDefault"},
    "itertools": {"batched"},  # 3.12
    "hashlib": {"file_digest"},  # 3.11
    "asyncio": {"TaskGroup", "timeout", "Runner"},  # 3.11
    "contextlib": {"chdir"},  # 3.11
    "operator": {"call"},  # 3.11
    "math": {"cbrt", "exp2", "sumprod", "fma"},  # 3.11 to 3.13
}
NEWER_BUILTINS = {"ExceptionGroup", "BaseExceptionGroup"}


def python_files():
    for folder in ("countersign", "tests"):
        root = os.path.join(REPO, folder)
        for name in sorted(os.listdir(root)):
            if name.endswith(".py"):
                yield os.path.join(folder, name), os.path.join(root, name)


def guarded_imports(tree: ast.AST) -> set[int]:
    """Line numbers of imports inside `try: ... except (ModuleNotFound|Import)Error`."""
    lines = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        caught = set()
        for handler in node.handlers:
            for name in ast.walk(handler.type) if handler.type else ():
                if isinstance(name, ast.Name):
                    caught.add(name.id)
        if caught & {"ImportError", "ModuleNotFoundError"}:
            for stmt in node.body:
                for inner in ast.walk(stmt):
                    if isinstance(inner, (ast.Import, ast.ImportFrom)):
                        lines.add(inner.lineno)
    return lines


def newer_than_310(tree: ast.AST) -> list[str]:
    found = []
    guarded = guarded_imports(tree)
    aliases = {}  # local name -> module, for `import datetime as dt`
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                aliases[alias.asname or top] = alias.name
                if NEWER_STDLIB.get(alias.name, ()) is None and node.lineno not in guarded:
                    found.append(f"{node.lineno}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module in NEWER_STDLIB:
            names = NEWER_STDLIB[node.module]
            if node.lineno in guarded:
                continue
            for alias in node.names:
                if names is None or alias.name in names:
                    found.append(f"{node.lineno}: from {node.module} import {alias.name}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = aliases.get(node.value.id)
            names = NEWER_STDLIB.get(module or "", ())
            if names and node.attr in names:
                found.append(f"{node.lineno}: {module}.{node.attr}")
        elif isinstance(node, ast.Name) and node.id in NEWER_BUILTINS:
            found.append(f"{node.lineno}: {node.id}")
    return found


class Python310Test(unittest.TestCase):
    """requires-python says 3.10; check the source against it without a 3.10."""

    def test_source_parses_as_python_3_10(self):
        for rel, path in python_files():
            with self.subTest(file=rel), open(path, encoding="utf-8") as fh:
                ast.parse(fh.read(), filename=rel, feature_version=(3, 10))

    def test_no_standard_library_names_newer_than_3_10(self):
        for rel, path in python_files():
            with self.subTest(file=rel), open(path, encoding="utf-8") as fh:
                self.assertEqual(newer_than_310(ast.parse(fh.read(), filename=rel)), [])

    def test_the_scan_finds_what_it_looks_for(self):
        source = ("import tomllib\nfrom datetime import UTC\nimport itertools as it\n"
                  "it.batched([], 2)\nraise ExceptionGroup('x', [])\n"
                  "try:\n    import tomllib\nexcept ModuleNotFoundError:\n    pass\n")
        self.assertEqual(newer_than_310(ast.parse(source)), [
            "1: import tomllib", "2: from datetime import UTC",
            "4: itertools.batched", "5: ExceptionGroup"])


class WorkflowTest(unittest.TestCase):
    """.github/workflows/ci.yml covers the matrix the docs promise."""

    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_python_versions_are_quoted(self):
        # In YAML, 3.10 unquoted is the float 3.1, and setup-python installs 3.1.
        self.assertRegex(self.text, r"python-version:\s*\[\s*\"3\.10\"\s*,\s*\"3\.13\"\s*\]")

    def test_it_runs_the_suite_and_the_benchmark(self):
        self.assertIn("python -m unittest discover -s tests -q", self.text)
        self.assertIn("python -m countersign benchmark", self.text)

    @unittest.skipIf(yaml is None, "PyYAML is not installed")
    def test_matrix(self):
        workflow = yaml.safe_load(self.text)
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"test"})
        matrix = jobs["test"]["strategy"]["matrix"]
        self.assertEqual(matrix["os"], ["ubuntu-latest", "macos-latest", "windows-latest"])
        self.assertEqual(matrix["python-version"], ["3.10", "3.13"])
        self.assertEqual(matrix["relate"], ["without", "with"])
        self.assertIs(jobs["test"]["strategy"]["fail-fast"], False)
        # Only Windows may fail without failing the run (see the workflow).
        self.assertEqual(jobs["test"]["continue-on-error"],
                         "${{ matrix.os == 'windows-latest' }}")
        # PyYAML reads the bare key `on` as True.
        triggers = workflow.get("on", workflow.get(True))
        self.assertIn("push", triggers)
        self.assertIn("pull_request", triggers)


if __name__ == "__main__":
    unittest.main()
