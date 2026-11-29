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
    assert split_python_dotted(name) == expected


@pytest.mark.parametrize("bad", ["load", "pkg..mod", "pkg.class.x", "pkg.1mod.f"])
def test_split_python_dotted_rejects(bad):
    with pytest.raises(ValueError):
        split_python_dotted(bad)


def test_python_symbol_rules():
    assert is_python_symbol("Parser.read")
    assert not is_python_symbol("Parser.")
    assert not is_python_symbol("def")


def test_js_path_rules():
    assert is_js_file_path("example-lib/lib/parse.js", "example-lib")
    assert is_js_file_path("@scope/pkg/dist/index.mjs", "@scope/pkg")
    assert not is_js_file_path("lib/parse.js", "example-lib")
    assert not is_js_file_path("example-lib/../evil.js", "example-lib")
    assert not is_js_file_path("example-lib/README.md", "example-lib")


def test_js_symbol_rules():
    assert is_js_symbol("Parser.readChunk")
    assert is_js_symbol("$helper")
    assert not is_js_symbol("Parser..readChunk")
    assert not is_js_symbol("1st")


def test_validate_import_ok():
    assert validate_import(PYPI, "jinja2", "jinja2.sandbox", ["SandboxedEnvironment.call"]) == []
    assert validate_import(NPM, "example-lib", "example-lib/lib/parse.js", ["parseHeader"]) == []


def test_validate_import_problems():
    errors = validate_import(PYPI, "jinja2", "jinja2/sandbox.py", [])
    assert any("no symbols" in e for e in errors)
    assert any("module path" in e for e in errors)
    assert validate_import("Go", "x", "x", ["F"])
    assert validate_import(NPM, "lib", "lib/a.js", ["f", "f"])
