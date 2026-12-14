"""Symbol naming rules for vulnsymbols records.

A record lists vulnerable functions as ``imports[]`` entries, each with a ``path`` and a list
of ``symbols``.

Python
    ``path`` uses the dotted module path (``jinja2.sandbox``) and each symbol is the qualified name
    inside that module (``SandboxedEnvironment.call``).

npm
    ``path`` is the file inside the package, prefixed with the package name
    (``example-lib/lib/parse.js``), because one npm package often exposes the same name from
    several files. Each symbol is the qualified name inside that file (``Parser.readChunk``).
"""

from __future__ import annotations

import keyword
import re

NPM = "npm"
PYPI = "PyPI"
ECOSYSTEMS = (NPM, PYPI)

_JS_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_JS_EXTENSIONS = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")


def _is_python_ident(part: str) -> bool:
    """Return whether ``part`` is a Python identifier that is not a keyword."""
    return part.isidentifier() and not keyword.iskeyword(part)


def is_python_module_path(path: str) -> bool:
    """Return whether ``path`` is a dotted module path such as ``jinja2.sandbox``."""
    return bool(path) and all(_is_python_ident(p) for p in path.split("."))


def is_python_symbol(symbol: str) -> bool:
    """Return whether ``symbol`` is a dotted qualified name such as
    ``SandboxedEnvironment.call``.
    """
    return bool(symbol) and all(_is_python_ident(p) for p in symbol.split("."))


def is_js_file_path(path: str, package: str) -> bool:
    """Return whether ``path`` names a JavaScript or TypeScript file inside ``package``.

    The path must start with ``<package>/``, have no empty, ``.`` or ``..`` segments,
    and end in one of the recognised script extensions.
    """
    if not path.startswith(package + "/"):
        return False
    inner = path[len(package) + 1 :]
    parts = inner.split("/")
    if not inner or any(p in ("", ".", "..") for p in parts):
        return False
    return inner.endswith(_JS_EXTENSIONS)


def is_js_symbol(symbol: str) -> bool:
    """Return whether ``symbol`` is a dotted JavaScript name such as ``Parser.readChunk``."""
    return bool(symbol) and all(_JS_IDENT.match(p) for p in symbol.split("."))


def split_python_dotted(name: str) -> tuple[str, str]:
    """Split ``pkg.mod.Class.method`` into ``("pkg.mod", "Class.method")``.

    Sources such as GHSA give one dotted string, so the module/qualname boundary has to be guessed:
    the first segment that starts with an uppercase letter starts the qualified name (a class),
    otherwise the last segment is treated as a module-level function. Records built this way
    should still go through review.
    """
    parts = name.split(".")
    if len(parts) < 2 or not all(_is_python_ident(p) for p in parts):
        raise ValueError(f"not a dotted Python name: {name!r}")
    for i, part in enumerate(parts[1:], start=1):
        if part[0].isupper():
            return ".".join(parts[:i]), ".".join(parts[i:])
    return ".".join(parts[:-1]), parts[-1]


def validate_import(ecosystem: str, package: str, path: str, symbols: list[str]) -> list[str]:
    """Return a list of problems with one ``imports[]`` entry (empty when valid)."""
    errors: list[str] = []
    if not symbols:
        errors.append(f"{path}: no symbols listed")
    if len(set(symbols)) != len(symbols):
        errors.append(f"{path}: duplicate symbols")
    if ecosystem == PYPI:
        if not is_python_module_path(path):
            errors.append(f"{path}: not a dotted Python module path")
        errors += [f"{path}: bad Python symbol {s!r}" for s in symbols if not is_python_symbol(s)]
    elif ecosystem == NPM:
        if not is_js_file_path(path, package):
            errors.append(f"{path}: must be '{package}/<file>.js' inside the package")
        errors += [f"{path}: bad JavaScript symbol {s!r}" for s in symbols if not is_js_symbol(s)]
    else:
        errors.append(f"unsupported ecosystem {ecosystem!r}; expected one of {ECOSYSTEMS}")
    return errors
