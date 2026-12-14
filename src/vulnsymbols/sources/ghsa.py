"""Import GitHub Advisory Database ``vulnerable_functions`` as vulnsymbols records.

GitHub curates vulnerable functions on some advisories (for Python since 2022). This module
turns them into ``method: ghsa`` records. Entries it can't map with confidence are returned as
"unmapped" for a person to curate, rather than guessed.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol

from vulnsymbols.naming import NPM, PYPI, is_js_file_path, is_js_symbol, split_python_dotted
from vulnsymbols.record import Affected, ImportEntry, Provenance, Record

API_URL = "https://api.github.com/advisories"
GHSA_ECOSYSTEM = {NPM: "npm", PYPI: "pip"}
_FROM_GHSA = {v: k for k, v in GHSA_ECOSYSTEM.items()}
HEURISTIC_NOTE = "module/qualified-name split guessed from GHSA's dotted names"


class _Response(Protocol):
    """The parts of a ``requests.Response`` that ``fetch_advisories`` uses."""

    links: dict[str, dict[str, str]]

    def raise_for_status(self) -> None:
        """Raise if the response has an HTTP error status."""

    def json(self) -> Any:
        """Return the parsed JSON body."""


class _Session(Protocol):
    """The parts of a ``requests.Session`` that ``fetch_advisories`` uses."""

    def get(self, url: str, **kwargs: Any) -> _Response:
        """Send a GET request to ``url``."""


@dataclass
class Conversion:
    """The result of ``convert``.

    ``records`` are the records built; ``unmapped`` lists, per advisory and package,
    the function names that could not be mapped and need curating by hand.
    """

    records: list[Record] = field(default_factory=list)
    unmapped: list[dict[str, Any]] = field(default_factory=list)


def fetch_advisories(
    session: _Session, ecosystem: str, *, token: str | None = None, max_pages: int = 50
) -> Iterator[dict[str, Any]]:
    """Yield reviewed advisories for one ecosystem, following GitHub's pagination links."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url: str | None = API_URL
    params: dict[str, Any] | None = {
        "ecosystem": GHSA_ECOSYSTEM[ecosystem],
        "type": "reviewed",
        "per_page": 100,
    }
    for _ in range(max_pages):
        if not url:
            return
        response = session.get(url, headers=headers, params=params, timeout=30)
        response.raise_for_status()
        yield from response.json()
        url = response.links.get("next", {}).get("url")
        params = None  # the "next" link already carries the query string


def _timestamp(advisory: dict[str, Any]) -> str:
    """Return the advisory's ``updated_at`` (or ``published_at``) with a ``Z`` suffix.

    Returns an empty string when neither is set.
    """
    value = advisory.get("updated_at") or advisory.get("published_at")
    return value.replace("+00:00", "Z") if value else ""


def _aliases(advisory: dict[str, Any]) -> list[str]:
    """Return the advisory's other IDs (such as CVEs), sorted, without its own GHSA ID."""
    ghsa_id = advisory["ghsa_id"]
    values = [i.get("value") for i in advisory.get("identifiers", [])]
    values.append(advisory.get("cve_id"))
    return sorted({v for v in values if v and v != ghsa_id})


def _python_imports(functions: list[str]) -> tuple[list[ImportEntry], list[str]]:
    """Group dotted Python names into ``ImportEntry`` objects by module.

    Returns the entries, sorted by module, and the names that could not be split.
    """
    grouped: dict[str, list[str]] = defaultdict(list)
    bad: list[str] = []
    for name in functions:
        try:
            module, qualname = split_python_dotted(name)
        except ValueError:
            bad.append(name)
            continue
        if qualname not in grouped[module]:
            grouped[module].append(qualname)
    return [ImportEntry(m, s) for m, s in sorted(grouped.items())], bad


def _npm_imports(package: str, functions: list[str]) -> tuple[list[ImportEntry], list[str]]:
    """Accept only ``<file>:<symbol>`` entries whose file is inside the package."""
    grouped: dict[str, list[str]] = defaultdict(list)
    bad: list[str] = []
    for name in functions:
        file, sep, symbol = name.rpartition(":")
        file = file.removeprefix("./")
        path = file if file.startswith(package + "/") else f"{package}/{file}"
        if not sep or not is_js_file_path(path, package) or not is_js_symbol(symbol):
            bad.append(name)
            continue
        if symbol not in grouped[path]:
            grouped[path].append(symbol)
    return [ImportEntry(p, s) for p, s in sorted(grouped.items())], bad


def convert(advisories: Iterable[dict[str, Any]], ecosystem: str | None = None) -> Conversion:
    """Convert GHSA advisories; with ``ecosystem`` set, keep only that ecosystem's packages."""
    out = Conversion()
    for advisory in advisories:
        if advisory.get("withdrawn_at"):
            continue
        affected: list[Affected] = []
        for vuln in advisory.get("vulnerabilities") or []:
            functions = vuln.get("vulnerable_functions") or []
            found = _FROM_GHSA.get((vuln.get("package") or {}).get("ecosystem", ""))
            if not functions or not found or (ecosystem and found != ecosystem):
                continue
            package = vuln["package"]["name"]
            if found == PYPI:
                imports, bad = _python_imports(functions)
                note = HEURISTIC_NOTE
            else:
                imports, bad = _npm_imports(package, functions)
                note = None
            if bad:
                out.unmapped.append(
                    {"id": advisory["ghsa_id"], "package": package, "functions": bad}
                )
            if imports:
                affected.append(
                    Affected(found, package, imports, Provenance(method="ghsa", notes=note))
                )
        if affected:
            out.records.append(
                Record(
                    id=advisory["ghsa_id"],
                    modified=_timestamp(advisory),
                    aliases=_aliases(advisory),
                    affected=affected,
                )
            )
    return out
