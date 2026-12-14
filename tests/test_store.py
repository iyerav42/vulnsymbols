"""Tests for the feed layout and the ``validate`` and ``fmt`` commands."""

import json

from vulnsymbols.cli import main
from vulnsymbols.store import dumps, iter_record_files, read_record, write_record


def test_write_and_read(tmp_path, npm_record):
    """A written record lands at its canonical path and reads back unchanged."""
    path = write_record(tmp_path, npm_record)
    assert path == tmp_path / "advisories" / "npm" / "GHSA-abcd-efgh-ijkl.json"
    assert read_record(path) == npm_record
    assert path.read_text().endswith("}\n")
    assert list(iter_record_files(tmp_path)) == [path]


def test_dumps_is_canonical(npm_record):
    """``dumps`` output does not depend on key order."""
    shuffled = dict(reversed(list(npm_record.items())))
    assert dumps(shuffled) == dumps(npm_record)


def test_validate_command_ok(tmp_path, npm_record, capsys):
    """``validate`` passes a feed with one good record."""
    write_record(tmp_path, npm_record)
    assert main(["validate", str(tmp_path)]) == 0
    assert "1 records checked, 0 with problems" in capsys.readouterr().out


def test_validate_command_reports_problems(tmp_path, npm_record, capsys):
    """``validate`` reports a missing reviewer, and non-canonical format even with
    ``--drafts``.
    """
    path = write_record(tmp_path, npm_record)
    npm_record["affected"][0]["database_specific"]["vulnsymbols"].pop("reviewed_by")
    path.write_text(json.dumps(npm_record))
    assert main(["validate", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "reviewed_by" in out
    assert main(["validate", "--drafts", str(tmp_path)]) == 1
    assert "canonical format" in capsys.readouterr().out


def test_validate_catches_wrong_location(tmp_path, npm_record, capsys):
    """``validate`` flags a record stored under the wrong ecosystem directory."""
    wrong = tmp_path / "advisories" / "pypi" / "GHSA-abcd-efgh-ijkl.json"
    wrong.parent.mkdir(parents=True)
    wrong.write_text(dumps(npm_record))
    assert main(["validate", str(tmp_path)]) == 1
    assert "should live at advisories/npm" in capsys.readouterr().out


def test_fmt_command(tmp_path, npm_record):
    """``fmt`` rewrites a record into canonical format."""
    path = write_record(tmp_path, npm_record)
    path.write_text(json.dumps(npm_record))
    assert main(["fmt", str(tmp_path)]) == 0
    assert path.read_text() == dumps(npm_record)
