"""Tests for the symbol naming rules."""

import pytest

from vulnsymbols.naming import (
    NPM,
    PYPI,
    is_js_file_path,
    is_js_symbol,
    is_python_symbol,
    split_python_dotted,
    validate_import,
)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (
            "jinja2.sandbox.SandboxedEnvironment.call",
            ("jinja2.sandbox", "SandboxedEnvironment.call"),
        ),
        ("requests.sessions.merge_setting", ("requests.sessions", "merge_setting")),
        ("yaml.load", ("yaml", "load")),
        ("pkg.Thing", ("pkg", "Thing")),
    ],
)
def test_split_python_dotted(name, expected):
    """Dotted names split at the first capitalised segment."""
    assert split_python_dotted(name) == expected


@pytest.mark.parametrize("bad", ["load", "pkg..mod", "pkg.class.x", "pkg.1mod.f"])
def test_split_python_dotted_rejects(bad):
    """Undotted names, empty segments and non-identifiers are rejected."""
    with pytest.raises(ValueError):
        split_python_dotted(bad)


def test_python_symbol_rules():
    """Python symbols must be dotted, non-keyword identifiers."""
    assert is_python_symbol("Parser.read")
    assert not is_python_symbol("Parser.")
    assert not is_python_symbol("def")


def test_js_path_rules():
    """npm paths must be script files inside the package, scoped packages included."""
    assert is_js_file_path("example-lib/lib/parse.js", "example-lib")
    assert is_js_file_path("@scope/pkg/dist/index.mjs", "@scope/pkg")
    assert not is_js_file_path("lib/parse.js", "example-lib")
    assert not is_js_file_path("example-lib/../evil.js", "example-lib")
    assert not is_js_file_path("example-lib/README.md", "example-lib")


def test_js_symbol_rules():
    """JavaScript symbols must be dotted identifiers."""
    assert is_js_symbol("Parser.readChunk")
    assert is_js_symbol("$helper")
    assert not is_js_symbol("Parser..readChunk")
    assert not is_js_symbol("1st")


def test_validate_import_ok():
    """Well-formed PyPI and npm entries have no problems."""
    assert validate_import(PYPI, "jinja2", "jinja2.sandbox", ["SandboxedEnvironment.call"]) == []
    assert validate_import(NPM, "example-lib", "example-lib/lib/parse.js", ["parseHeader"]) == []


def test_validate_import_problems():
    """Empty or duplicate symbols, bad paths and unknown ecosystems are reported."""
    errors = validate_import(PYPI, "jinja2", "jinja2/sandbox.py", [])
    assert any("no symbols" in e for e in errors)
    assert any("module path" in e for e in errors)
    assert validate_import("Go", "x", "x", ["F"])
    assert validate_import(NPM, "lib", "lib/a.js", ["f", "f"])
