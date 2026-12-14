"""Tests for ``vulnsymbols curate``."""

import argparse

import pytest

from vulnsymbols.cli import main
from vulnsymbols.commands.curate import parse_import
from vulnsymbols.store import read_record

ARGS = [
    "curate",
    "GHSA-abcd-efgh-ijkl",
    "--ecosystem",
    "npm",
    "--package",
    "example-lib",
    "--import",
    "example-lib/lib/parse.js=parseHeader, Parser.readChunk",
    "--reviewer",
    "alice",
]


def test_parse_import():
    """``parse_import`` splits and trims symbols and rejects a missing ``=``."""
    entry = parse_import("pkg.mod=f, Cls.m")
    assert (entry.path, entry.symbols) == ("pkg.mod", ["f", "Cls.m"])
    with pytest.raises(argparse.ArgumentTypeError):
        parse_import("pkg.mod")


def test_curate_writes_valid_record(tmp_path):
    """``curate`` writes a reviewed record that ``validate`` accepts."""
    assert main([*ARGS, "--root", str(tmp_path)]) == 0
    data = read_record(tmp_path / "advisories" / "npm" / "GHSA-abcd-efgh-ijkl.json")
    affected = data["affected"][0]
    assert affected["database_specific"]["vulnsymbols"] == {
        "method": "curated",
        "reviewed_by": "alice",
    }
    assert affected["ecosystem_specific"]["imports"][0]["symbols"] == [
        "parseHeader",
        "Parser.readChunk",
    ]
    assert main(["validate", str(tmp_path)]) == 0


def test_curate_refuses_overwrite(tmp_path, capsys):
    """``curate`` replaces an existing record only with ``--force``."""
    assert main([*ARGS, "--root", str(tmp_path)]) == 0
    assert main([*ARGS, "--root", str(tmp_path)]) == 1
    assert "already exists" in capsys.readouterr().out
    assert main([*ARGS, "--root", str(tmp_path), "--force"]) == 0


def test_curate_rejects_bad_names(tmp_path, capsys):
    """``curate`` writes nothing when an npm path is outside the package."""
    bad = [
        a if a != "example-lib/lib/parse.js=parseHeader, Parser.readChunk" else "parse.js=f"
        for a in ARGS
    ]
    assert main([*bad, "--root", str(tmp_path)]) == 1
    assert "inside the package" in capsys.readouterr().out
    assert not (tmp_path / "advisories").exists()
