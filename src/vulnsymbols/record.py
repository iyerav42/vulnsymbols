"""The vulnsymbols record: an OSV overlay that adds vulnerable function symbols to an advisory."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

METHODS = ("curated", "ghsa", "extracted")


@dataclass
class ImportEntry:
    path: str
    symbols: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "symbols": list(self.symbols)}


@dataclass
class Provenance:
    method: str
    confidence: float | None = None
    fix: str | None = None
    reviewed_by: str | None = None
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"method": self.method}
        for key in ("confidence", "fix", "reviewed_by", "notes"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        return out


@dataclass
class Affected:
    ecosystem: str
    package: str
    imports: list[ImportEntry]
    provenance: Provenance

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": {"ecosystem": self.ecosystem, "name": self.package},
            "ecosystem_specific": {"imports": [i.to_dict() for i in self.imports]},
            "database_specific": {"vulnsymbols": self.provenance.to_dict()},
        }


@dataclass
class Record:
    id: str
    affected: list[Affected]
    modified: str = field(default_factory=lambda: utc_now())
    aliases: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "modified": self.modified}
        if self.aliases:
            out["aliases"] = list(self.aliases)
        out["affected"] = [a.to_dict() for a in self.affected]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Record:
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
    return datetime.now(UTC).replace(microsecond=0).isoformat()