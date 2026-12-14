"""``vulnsymbols curate``: write a hand-curated record.

Example:
    vulnsymbols curate GHSA-abcd-efgh-ijkl --ecosystem npm --package example-lib \\
        --import "example-lib/lib/parse.js=parseHeader,Parser.readChunk" \\
        --reviewer John Doe
"""

from __future__ import annotations

import argparse
from pathlib import Path

from vulnsymbols.naming import ECOSYSTEMS
from vulnsymbols.record import Affected, ImportEntry, Provenance, Record, validate_record
from vulnsymbols.store import record_path, write_record


def parse_import(value: str) -> ImportEntry:
    """Parse one ``--import`` value of the form ``PATH=SYMBOL[,SYMBOL...]``.

    Whitespace around the path and each symbol is stripped, and empty symbols
    are dropped. Raises ``argparse.ArgumentTypeError`` when the ``=`` is missing,
    the path is empty, or no symbols remain, so argparse reports a usage error.
    """
    path, sep, symbols = value.partition("=")
    names = [s.strip() for s in symbols.split(",") if s.strip()]
    if not sep or not path.strip() or not names:
        raise argparse.ArgumentTypeError(
            f"[CURATE] expected PATH=SYMBOL[,SYMBOL...], got {value!r}"
        )
    return ImportEntry(path.strip(), names)


def run_curate(args: argparse.Namespace) -> int:
    """Build a curated record from the parsed arguments and write it to the feed.

    The record is validated first; any errors are printed and nothing is written.
    An existing record at the target path is only replaced when ``--force`` is set.
    Returns the process exit code: 0 on success, 1 on a validation error or an
    existing file.
    """
    record = Record(
        id=args.id,
        aliases=args.alias or [],
        affected=[
            Affected(
                ecosystem=args.ecosystem,
                package=args.package,
                imports=args.imports,
                provenance=Provenance(
                    method="curated", reviewed_by=args.reviewer, notes=args.notes
                ),
            )
        ],
    )
    data = record.to_dict()
    errors = validate_record(data)
    if errors:
        for idx, message in enumerate(errors):
            print(f"[CURATE][validate_record] {idx + 1}. error: {message}")
        return 1

    root = Path(args.root)
    target = record_path(root, data)
    if target.exists() and not args.force:
        print(f"[CURATE] error: {target} already exists; use --force to replace it")
        return 1
    print(f"[CURATE] Wrote {write_record(root, data)}")
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    """Add the ``curate`` subcommand and its options, dispatching to ``run_curate``."""
    parser = subparsers.add_parser("curate", help="write a hand-curated record")
    parser.add_argument("id", help="upstream advisory ID, e.g. GHSA-xxxx-xxxx-xxxx")
    parser.add_argument("--ecosystem", required=True, choices=ECOSYSTEMS)
    parser.add_argument("--package", required=True, help="package name in its registry")
    parser.add_argument(
        "--import",
        dest="imports",
        action="append",
        required=True,
        type=parse_import,
        metavar="PATH=SYMBOLS",
        help="module or file path and comma-separated symbols; repeat for several paths",
    )
    parser.add_argument("--reviewer", required=True, help="handle of the person vouching for it")
    parser.add_argument("--alias", action="append", help="other IDs for the same advisory")
    parser.add_argument("--notes", help="optional free-text notes for reviewers")
    parser.add_argument("--root", default=".", help="feed root (default: .)")
    parser.add_argument("--force", action="store_true", help="replace an existing record")
    parser.set_defaults(func=run_curate)
