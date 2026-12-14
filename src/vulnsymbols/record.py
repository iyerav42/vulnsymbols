"""The vulnsymbols record: an OSV overlay that adds vulnerable function symbols to an advisory."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

from vulnsymbols.naming import validate_import

METHODS = ("curated", "ghsa", "extracted")


@dataclass
class ImportEntry:
    """One ``imports[]`` entry: a module or file path and the symbols in it."""

    path: str
    symbols: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return the entry as the JSON object stored in a record."""
        return {"path": self.path, "symbols": list(self.symbols)}


@dataclass
class Provenance:
    """Where an ``affected`` entry's symbols came from and who reviewed them.

    ``method`` is one of ``METHODS``; the other fields are optional and are left out of
    the JSON when ``None``.
    """

    method: str
    confidence: float | None = None
    fix: str | None = None
    reviewed_by: str | None = None
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the ``database_specific.vulnsymbols`` object, omitting unset fields."""
        out: dict[str, Any] = {"method": self.method}
        for key in ("confidence", "fix", "reviewed_by", "notes"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        return out


@dataclass
class Affected:
    """One affected package with its vulnerable imports and their provenance."""

    ecosystem: str
    package: str
    imports: list[ImportEntry]
    provenance: Provenance

    def to_dict(self) -> dict[str, Any]:
        """Return the OSV ``affected[]`` object for this package."""
        return {
            "package": {"ecosystem": self.ecosystem, "name": self.package},
            "ecosystem_specific": {"imports": [i.to_dict() for i in self.imports]},
            "database_specific": {"vulnsymbols": self.provenance.to_dict()},
        }


@dataclass
class Record:
    """A vulnsymbols record for one advisory.

    ``modified`` defaults to the current UTC time.
    """

    id: str
    affected: list[Affected]
    modified: str = field(default_factory=lambda: utc_now())
    aliases: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the record as JSON-ready data, with keys in schema order."""
        out: dict[str, Any] = {"id": self.id, "modified": self.modified}
        if self.aliases:
            out["aliases"] = list(self.aliases)
        out["affected"] = [a.to_dict() for a in self.affected]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Record:
        """Build a record from parsed JSON data.

        Expects data that already passes the schema; missing required keys raise
        ``KeyError``.
        """
        affected = []
        for item in data["affected"]:
            prov = item["database_specific"]["vulnsymbols"]
            affected.append(
                Affected(
                    ecosystem=item["package"]["ecosystem"],
                    package=item["package"]["name"],
                    imports=[
                        ImportEntry(i["path"], list(i["symbols"]))
                        for i in item["ecosystem_specific"]["imports"]
                    ],
                    provenance=Provenance(
                        method=prov["method"],
                        confidence=prov.get("confidence"),
                        fix=prov.get("fix"),
                        reviewed_by=prov.get("reviewed_by"),
                        notes=prov.get("notes"),
                    ),
                )
            )
        return cls(
            id=data["id"],
            affected=affected,
            modified=data["modified"],
            aliases=list(data.get("aliases", [])),
        )


def utc_now() -> str:
    """Return the current UTC time as an RFC 3339 string with a ``Z`` suffix."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_utc_timestamp(value: str) -> bool:
    """Return whether ``value`` is an ISO 8601 timestamp that ends in ``Z``."""
    if not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def validate_record(data: dict[str, Any], *, published: bool = True) -> list[str]:
    """Return every problem with a record as readable strings (empty list when valid).

    ``published=True`` applies the feed's extra rule: curated and extracted records must
    name the reviewer who approved them. Drafts awaiting review use ``published=False``.
    """

    schema_text = (
        resources.files("vulnsymbols.schema").joinpath("record.schema.json").read_text("utf-8")
    )
    validator = Draft202012Validator(json.loads(schema_text))

    errors = [
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path))
    ]
    if errors:
        return errors

    if not _is_utc_timestamp(data["modified"]):
        errors.append(f"modified: {data['modified']!r} is not an RFC 3339 UTC timestamp")

    for n, item in enumerate(data["affected"]):
        ecosystem = item["package"]["ecosystem"]
        package = item["package"]["name"]
        for entry in item["ecosystem_specific"]["imports"]:
            errors += [
                f"affected/{n}: {msg}"
                for msg in validate_import(ecosystem, package, entry["path"], entry["symbols"])
            ]
        prov = item["database_specific"]["vulnsymbols"]
        if published and prov["method"] != "ghsa" and not prov.get("reviewed_by"):
            errors.append(f"affected/{n}: {prov['method']} records need reviewed_by")
    return errors
