"""Feed layout: one canonical JSON file per advisory.

    <root>/advisories/npm/GHSA-xxxx-xxxx-xxxx.json
    <root>/advisories/pypi/PYSEC-2026-12.json

Files are written in one canonical format (2-space indent, fixed key order, trailing newline).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from vulnsymbols.naming import NPM, PYPI
from vulnsymbols.record import Record

ADVISORIES_DIR = "advisories"
_DIR_FOR = {NPM: "npm", PYPI: "pypi"}


def ecosystem_dir(data: dict[str, Any]) -> str:
    """Return the ``advisories/`` subdirectory for a record's ecosystem.

    Raises ``ValueError`` when the record spans several ecosystems or uses an
    unsupported one.
    """
    ecosystems = {item["package"]["ecosystem"] for item in data["affected"]}
    if len(ecosystems) != 1:
        raise ValueError(f"{data['id']}: records spanning several ecosystems aren't supported yet")
    (ecosystem,) = ecosystems
    try:
        return _DIR_FOR[ecosystem]
    except KeyError:
        raise ValueError(f"{data['id']}: unsupported ecosystem {ecosystem!r}") from None


def record_path(root: Path, data: dict[str, Any]) -> Path:
    """Return where a record belongs under the feed ``root``."""
    return root / ADVISORIES_DIR / ecosystem_dir(data) / f"{data['id']}.json"


def dumps(data: dict[str, Any]) -> str:
    """Canonical text for a record: fields in schema order, 2-space indent, final newline."""
    canonical = Record.from_dict(data).to_dict()
    return json.dumps(canonical, indent=2, ensure_ascii=False) + "\n"


def write_record(root: Path, data: dict[str, Any]) -> Path:
    """Write a record to its canonical path in canonical format and return that path.

    Parent directories are created as needed; an existing file is overwritten.
    """
    path = record_path(root, data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(data), encoding="utf-8")
    return path


def read_record(path: Path) -> dict[str, Any]:
    """Read and parse a record file without validating it."""
    return json.loads(path.read_text(encoding="utf-8"))


def iter_record_files(root: Path) -> Iterator[Path]:
    """Yield every record file under ``root/advisories``, sorted by path.

    Yields nothing when the advisories directory does not exist.
    """
    base = root / ADVISORIES_DIR
    if base.is_dir():
        yield from sorted(base.glob("*/*.json"))
