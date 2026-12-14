"""``vulnsymbols import-ghsa``: seed the feed from GitHub's curated vulnerable functions.

Existing curated or extracted records are not replaced because a person's review is more
important over an import. Existing ``ghsa`` records are refreshed.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from vulnsymbols.naming import ECOSYSTEMS
from vulnsymbols.record import validate_record
from vulnsymbols.sources.ghsa import convert, fetch_advisories
from vulnsymbols.store import read_record, record_path, write_record


def run_import_ghsa(args: argparse.Namespace) -> int:
    """Import GHSA advisories into the feed.

    Reads advisories from ``--from-file`` or fetches them from the GitHub API, converts
    them, and writes each valid record. An existing record is replaced only when every
    entry in it came from GHSA. Returns 1 if any converted record was invalid, else 0.
    """
    if args.from_file:
        advisories = json.loads(Path(args.from_file).read_text(encoding="utf-8"))
    else:
        import requests

        with requests.Session() as session:
            advisories = list(
                fetch_advisories(
                    session,
                    args.ecosystem,
                    token=os.environ.get(args.token_env),
                    max_pages=args.max_pages,
                )
            )

    result = convert(advisories, args.ecosystem)
    root = Path(args.root)
    written = kept = invalid = 0
    for record in result.records:
        data = record.to_dict()
        errors = validate_record(data)
        if errors:
            invalid += 1
            print(f"skipped {record.id}: {'; '.join(errors)}")
            continue
        target = record_path(root, data)
        if target.exists():
            existing = read_record(target)
            methods = {
                a["database_specific"]["vulnsymbols"]["method"] for a in existing["affected"]
            }
            if methods != {"ghsa"}:
                kept += 1
                continue
        write_record(root, data)
        written += 1

    if args.unmapped_report:
        Path(args.unmapped_report).write_text(
            json.dumps(result.unmapped, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"{written} written, {kept} kept (already reviewed), {invalid} invalid, "
        f"{len(result.unmapped)} advisories with entries to curate by hand"
    )
    return 1 if invalid else 0


def register(subparsers: argparse._SubParsersAction) -> None:
    """Add the ``import-ghsa`` subcommand and its options, dispatching to
    ``run_import_ghsa``.
    """
    parser = subparsers.add_parser(
        "import-ghsa", help="Import vulnerable functions from the GitHub Advisory Database"
    )
    parser.add_argument("--ecosystem", required=True, choices=ECOSYSTEMS)
    parser.add_argument("--from-file", help="read advisories from a saved API response instead")
    parser.add_argument(
        "--token-env",
        default="GITHUB_TOKEN",
        help="environment variable holding a GitHub token (raises the rate limit)",
    )
    parser.add_argument("--max-pages", type=int, default=50, help="pages of 100 to fetch")
    parser.add_argument("--unmapped-report", help="write entries needing curation to this file")
    parser.add_argument("--root", default=".", help="feed root (default: .)")
    parser.set_defaults(func=run_import_ghsa)
