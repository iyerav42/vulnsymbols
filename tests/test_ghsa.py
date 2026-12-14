"""Tests for the GHSA source and ``vulnsymbols import-ghsa``."""

import json

from vulnsymbols.cli import main
from vulnsymbols.sources.ghsa import HEURISTIC_NOTE, convert, fetch_advisories
from vulnsymbols.store import read_record, write_record

PY_ADVISORY = {
    "ghsa_id": "GHSA-aaaa-bbbb-cccc",
    "cve_id": "CVE-2026-1111",
    "identifiers": [
        {"type": "GHSA", "value": "GHSA-aaaa-bbbb-cccc"},
        {"type": "CVE", "value": "CVE-2026-1111"},
    ],
    "updated_at": "2026-10-01T10:00:00Z",
    "withdrawn_at": None,
    "vulnerabilities": [
        {
            "package": {"ecosystem": "pip", "name": "jinja2"},
            "vulnerable_version_range": "< 3.1.5",
            "first_patched_version": "3.1.5",
            "vulnerable_functions": [
                "jinja2.sandbox.SandboxedEnvironment.call",
                "jinja2.sandbox.SandboxedEnvironment.getattr",
                "jinja2.utils.urlize",
                "not-a-name",
            ],
        }
    ],
}

NPM_ADVISORY = {
    "ghsa_id": "GHSA-dddd-eeee-ffff",
    "updated_at": "2026-10-02T10:00:00Z",
    "vulnerabilities": [
        {
            "package": {"ecosystem": "npm", "name": "example-lib"},
            "vulnerable_functions": ["lib/parse.js:parseHeader", "parseHeader", "../x.js:f"],
        }
    ],
}

NO_FUNCTIONS = {
    "ghsa_id": "GHSA-gggg-hhhh-iiii",
    "updated_at": "2026-10-03T10:00:00Z",
    "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "x"}}],
}

WITHDRAWN = {
    **PY_ADVISORY,
    "ghsa_id": "GHSA-zzzz-zzzz-zzzz",
    "withdrawn_at": "2026-10-05T00:00:00Z",
}


def test_convert_python():
    """Python functions are grouped by module, aliases are kept, and bad names are
    reported as unmapped.
    """
    result = convert([PY_ADVISORY])
    (record,) = result.records
    data = record.to_dict()
    assert data["aliases"] == ["CVE-2026-1111"]
    affected = data["affected"][0]
    assert affected["ecosystem_specific"]["imports"] == [
        {
            "path": "jinja2.sandbox",
            "symbols": ["SandboxedEnvironment.call", "SandboxedEnvironment.getattr"],
        },
        {"path": "jinja2.utils", "symbols": ["urlize"]},
    ]
    assert affected["database_specific"]["vulnsymbols"] == {
        "method": "ghsa",
        "notes": HEURISTIC_NOTE,
    }
    assert result.unmapped == [
        {"id": "GHSA-aaaa-bbbb-cccc", "package": "jinja2", "functions": ["not-a-name"]}
    ]


def test_convert_npm_only_accepts_file_qualified_entries():
    """npm entries need a ``file:symbol`` form inside the package; others are unmapped."""
    result = convert([NPM_ADVISORY])
    (record,) = result.records
    imports = record.to_dict()["affected"][0]["ecosystem_specific"]["imports"]
    assert imports == [{"path": "example-lib/lib/parse.js", "symbols": ["parseHeader"]}]
    assert result.unmapped[0]["functions"] == ["parseHeader", "../x.js:f"]


def test_convert_skips_withdrawn_and_empty():
    """Withdrawn advisories and those without vulnerable functions produce no records."""
    assert convert([NO_FUNCTIONS, WITHDRAWN]).records == []


class FakeResponse:
    """Stand-in for ``requests.Response`` returning a fixed page."""

    def __init__(self, payload, next_url=None):
        """Store the page payload and an optional ``next`` link."""
        self.payload = payload
        self.links = {"next": {"url": next_url}} if next_url else {}

    def raise_for_status(self):
        """Never raise: every fake response succeeds."""
        pass

    def json(self):
        """Return the stored payload."""
        return self.payload


class FakeSession:
    """Stand-in for ``requests.Session`` that serves pages in order."""

    def __init__(self, pages):
        """Store the pages to serve and start an empty call log."""
        self.pages = pages
        self.calls = []

    def get(self, url, **kwargs):
        """Record the call and return the next page."""
        self.calls.append((url, kwargs))
        return self.pages[len(self.calls) - 1]


def test_fetch_follows_pagination():
    """``fetch_advisories`` sends the token and filters, then follows ``next`` links."""
    session = FakeSession(
        [
            FakeResponse([PY_ADVISORY], next_url="https://api.github.com/advisories?after=x"),
            FakeResponse([NO_FUNCTIONS]),
        ]
    )
    items = list(fetch_advisories(session, "PyPI", token="t"))
    assert [i["ghsa_id"] for i in items] == ["GHSA-aaaa-bbbb-cccc", "GHSA-gggg-hhhh-iiii"]
    first_url, first_kwargs = session.calls[0]
    assert first_kwargs["params"]["ecosystem"] == "pip"
    assert first_kwargs["headers"]["Authorization"] == "Bearer t"
    assert session.calls[1][0].endswith("after=x")
    assert session.calls[1][1]["params"] is None


def test_convert_filters_by_ecosystem():
    """``convert`` with an ecosystem drops other ecosystems' packages."""
    assert [r.id for r in convert([PY_ADVISORY, NPM_ADVISORY], "PyPI").records] == [
        "GHSA-aaaa-bbbb-cccc"
    ]


def test_import_command(tmp_path, capsys):
    """``import-ghsa`` writes valid records and the unmapped report from a saved file."""
    saved = tmp_path / "ghsa.json"
    saved.write_text(json.dumps([PY_ADVISORY, NPM_ADVISORY]))
    report = tmp_path / "unmapped.json"
    args = ["import-ghsa", "--ecosystem", "PyPI", "--from-file", str(saved)]
    assert main([*args, "--root", str(tmp_path), "--unmapped-report", str(report)]) == 0
    assert "1 written, 0 kept" in capsys.readouterr().out
    assert read_record(tmp_path / "advisories/pypi/GHSA-aaaa-bbbb-cccc.json")["id"]
    assert len(json.loads(report.read_text())) == 1
    assert main(["validate", str(tmp_path)]) == 0


def test_import_command_keeps_reviewed_records(tmp_path, npm_record, capsys):
    """``import-ghsa`` does not overwrite a record that a person reviewed."""
    saved = tmp_path / "ghsa.json"
    saved.write_text(json.dumps([NPM_ADVISORY]))
    npm_record["id"] = "GHSA-dddd-eeee-ffff"
    write_record(tmp_path, npm_record)  # an extracted, reviewed record already exists

    args = ["import-ghsa", "--ecosystem", "npm", "--from-file", str(saved)]
    assert main([*args, "--root", str(tmp_path)]) == 0
    assert "0 written, 1 kept (already reviewed)" in capsys.readouterr().out
    kept = read_record(tmp_path / "advisories/npm/GHSA-dddd-eeee-ffff.json")
    assert kept["affected"][0]["database_specific"]["vulnsymbols"]["method"] == "extracted"
