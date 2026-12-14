"""Tests for the top-level CLI."""

import pytest

from vulnsymbols import __version__
from vulnsymbols.cli import main


def test_version_flag(capsys):
    """``--version`` prints the package version and exits with 0."""
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help(capsys):
    """Running with no subcommand prints usage and returns 0."""
    assert main([]) == 0
    assert "usage: vulnsymbols" in capsys.readouterr().out
