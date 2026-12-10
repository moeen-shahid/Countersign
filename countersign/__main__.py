"""Command line entry point: python -m countersign <command>. See cli.py.

The `countersign` console script calls `main` here too, so both ways in get
the same output handling.

Output that cannot be encoded does not crash a command. Attack data is full of
characters a narrow encoding cannot hold: zero-width spaces and look-alike
letters in payee names, curly quotes in invoice text. When stdout goes to a
file or a pipe, Python encodes it with the locale's encoding (cp1252 on most
Windows machines, ASCII under LC_ALL=C with UTF-8 mode off), and one such
character used to end the command with a UnicodeEncodeError. `main` therefore
switches stdout and stderr to an escaping error handler first: a character
the encoding has no room for is written as its escape (`\\u200b`), so the
reader still sees that something hidden is there. Where the encoding
can hold every character (any UTF-8 terminal or file), the output is
byte-for-byte what it was.
"""

from __future__ import annotations

import codecs
import sys
from typing import Sequence

from . import cli

# The error handler for characters the output encoding cannot hold. Python's
# own choices are "strict" (raise) and, under the C or POSIX locale,
# "surrogateescape", which handles only bytes that came in undecodable and
# raises on everything else.
ERRORS = "countersign.escape"
_REPLACEABLE = ("strict", "surrogateescape")


def _escape(exc: UnicodeError):
    """Write what the encoding cannot hold as an escape such as \\u200b.

    A lone surrogate from U+DC80 to U+DCFF stands for an undecodable byte (for
    example from a file name); it is written back as that byte, as
    "surrogateescape" would. Everything else is written as a backslash escape,
    not "?", so a hidden character in attack data stays visible and searchable.
    """
    if isinstance(exc, UnicodeEncodeError):
        chunk = exc.object[exc.start:exc.end]
        if all("\udc80" <= ch <= "\udcff" for ch in chunk):
            return codecs.lookup_error("surrogateescape")(exc)
    return codecs.backslashreplace_errors(exc)


codecs.register_error(ERRORS, _escape)


def safe_output(stream) -> None:
    """Make `stream` escape characters it cannot encode instead of raising.

    Only a stream with one of Python's default handlers ("strict", or
    "surrogateescape" under the C locale) is changed; any other handler, such
    as one set with PYTHONIOENCODING=cp1252:replace, is kept. Streams without `reconfigure`,
    such as io.StringIO under tests or None under pythonw, are left alone.
    """
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is None or getattr(stream, "errors", None) not in _REPLACEABLE:
        return
    try:
        reconfigure(errors=ERRORS)
    except (ValueError, OSError):  # closed or detached stream: nothing to fix
        pass


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command (see cli.main) with encoding-safe stdout and stderr."""
    safe_output(sys.stdout)
    safe_output(sys.stderr)
    return cli.main(argv)


if __name__ == "__main__":
    sys.exit(main())
