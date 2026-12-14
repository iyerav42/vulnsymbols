"""Shared pytest fixtures."""

import copy

import pytest


@pytest.fixture
def npm_record():
    """Return a fresh copy of a valid, reviewed npm record."""
    return copy.deepcopy(
        {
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
    )
