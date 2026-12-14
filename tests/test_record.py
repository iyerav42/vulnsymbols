"""Tests for the record model and ``validate_record``."""

import copy

import pytest

from vulnsymbols.record import Affected, ImportEntry, Provenance, Record, validate_record

VALID = {
    "id": "GHSA-abcd-efgh-ijkl",
    "modified": "2026-11-28T12:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "example-lib"},
            "ecosystem_specific": {
                "imports": [
                    {
                        "path": "example-lib/lib/parse.js",
                        "symbols": ["parseHeader", "Parser.readChunk"],
                    }
                ]
            },
            "database_specific": {
                "vulnsymbols": {
                    "method": "extracted",
                    "confidence": 0.82,
                    "fix": "registry-diff 4.2.0..4.2.1",
                    "reviewed_by": "maintainer-handle",
                }
            },
        }
    ],
}


def test_valid_record():
    """The sample record passes validation."""
    assert validate_record(VALID) == []


def test_round_trip():
    """``from_dict`` then ``to_dict`` reproduces the original data."""
    assert Record.from_dict(VALID).to_dict() == VALID


def test_built_record_is_valid():
    """A record built from the dataclasses passes validation."""
    record = Record(
        id="PYSEC-2026-12",
        modified="2026-11-28T00:00:00Z",
        affected=[
            Affected(
                ecosystem="PyPI",
                package="jinja2",
                imports=[ImportEntry("jinja2.sandbox", ["SandboxedEnvironment.call"])],
                provenance=Provenance(method="curated", reviewed_by="alice"),
            )
        ],
    )
    assert validate_record(record.to_dict()) == []


def _mutate(path_fn):
    """Return a deep copy of ``VALID`` after applying ``path_fn`` to it."""
    data = copy.deepcopy(VALID)
    path_fn(data)
    return data


@pytest.mark.parametrize(
    ("mutation", "fragment"),
    [
        (lambda d: d["affected"][0]["package"].update(ecosystem="Go"), "'Go' is not one of"),
        (
            lambda d: d["affected"][0]["database_specific"]["vulnsymbols"].pop("confidence"),
            "confidence",
        ),
        (lambda d: d.update(modified="2026-11-28 12:00"), "RFC 3339"),
        (lambda d: d.update(id="not an id"), "does not match"),
        (
            lambda d: d["affected"][0]["ecosystem_specific"]["imports"][0].update(path="parse.js"),
            "inside the package",
        ),
        (lambda d: d.update(extra=1), "Additional properties"),
    ],
)
def test_invalid_records(mutation, fragment):
    """Each broken record yields an error containing ``fragment``."""
    errors = validate_record(_mutate(mutation))
    assert any(fragment in e for e in errors), errors


def test_review_required_only_when_published():
    """Missing ``reviewed_by`` is an error for published records but not for drafts."""
    draft = _mutate(
        lambda d: d["affected"][0]["database_specific"]["vulnsymbols"].pop("reviewed_by")
    )
    assert any("reviewed_by" in e for e in validate_record(draft))
    assert validate_record(draft, published=False) == []


def test_ghsa_records_do_not_need_reviewer():
    """``ghsa`` records pass without a reviewer."""
    data = _mutate(
        lambda d: d["affected"][0]["database_specific"].update(vulnsymbols={"method": "ghsa"})
    )
    assert validate_record(data) == []
