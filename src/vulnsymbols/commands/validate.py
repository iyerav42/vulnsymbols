"""``vulnsymbols validate`` and ``vulnsymbols fmt``: check and normalize feed files."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vulnsymbols.record import validate_record
from vulnsymbols.store import dumps, iter_record_files, record_path


def check_file(root: Path, path: Path, *, published: bool) -> list[str]:
    """Return every problem with one record file (empty list when it is fine).

    Checks that the file is readable JSON, passes ``validate_record``, sits at its
    expected path under ``root`` and is in canonical format.
    """
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot read JSON: {exc}"]

    errors = validate_record(data, published=published)
    if errors:
        return errors
    try:
        expected_path = record_path(root, data)
    except ValueError as exc:
        return [str(exc)]
    if path.resolve() != expected_path.resolve():
        errors.append(f"should live at {expected_path.relative_to(root)}")
    if text != dumps(data):
        errors.append("not in canonical format; run 'vulnsymbols fmt'")
    return errors


def run_validate(args: argparse.Namespace) -> int:
    """Check every record in the feed and print each problem.

    With ``--drafts``, unreviewed records are accepted. Returns 1 if any file has a
    problem, else 0.
    """
    root = Path(args.root)
    files = list(iter_record_files(root))
    failed = 0
    for path in files:
        errors = check_file(root, path, published=not args.drafts)
        if errors:
            failed += 1
            for message in errors:
                print(f"{path.relative_to(root)}: {message}")
    print(f"{len(files)} records checked, {failed} with problems")
    return 1 if failed else 0


def run_fmt(args: argparse.Namespace) -> int:
    """Rewrite every record that is not in canonical format. Always returns 0."""
    root = Path(args.root)
    changed = 0
    for path in iter_record_files(root):
        data = json.loads(path.read_text(encoding="utf-8"))
        text = dumps(data)
        if path.read_text(encoding="utf-8") != text:
            path.write_text(text, encoding="utf-8")
            changed += 1
    print(f"{changed} records reformatted")
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    """Add the ``validate`` and ``fmt`` subcommands, dispatching to ``run_validate`` and
    ``run_fmt``.
    """
    validate = subparsers.add_parser("validate", help="check every record in a feed directory")
    validate.add_argument("root", nargs="?", default=".", help="feed root (default: .)")
    validate.add_argument(
        "--drafts", action="store_true", help="allow records that are not reviewed yet"
    )
    validate.set_defaults(func=run_validate)

    fmt = subparsers.add_parser("fmt", help="rewrite records in canonical format")
    fmt.add_argument("root", nargs="?", default=".", help="feed root (default: .)")
    fmt.set_defaults(func=run_fmt)
