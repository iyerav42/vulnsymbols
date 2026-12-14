"""CLI entry point.

Each feature module exposes ``register(subparsers)`` and is listed in ``COMMAND_MODULES``.
"""

from __future__ import annotations

import argparse
import importlib
from collections.abc import Sequence

from vulnsymbols import __version__

COMMAND_MODULES: list[str] = [
    "vulnsymbols.commands.validate",
    "vulnsymbols.commands.curate",
    "vulnsymbols.commands.import_ghsa",
]


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser.

    Imports every module in ``COMMAND_MODULES`` and lets each register its own
    subcommand.
    """
    parser = argparse.ArgumentParser(
        prog="vulnsymbols",
        description="Vulnerable function symbols for npm and PyPI advisories.",
    )
    parser.add_argument("--version", action="version", version=f"vulnsymbols {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    for name in COMMAND_MODULES:
        importlib.import_module(name).register(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI with ``argv`` (or ``sys.argv[1:]`` when ``None``).

    Prints help and returns 0 when no subcommand is given; otherwise returns the
    subcommand's exit code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return int(args.func(args) or 0)
