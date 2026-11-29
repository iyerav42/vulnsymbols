# vulnsymbols

vulnsymbols publishes **which function is broken** for known npm and PyPI vulnerabilities.

Most advisories usually say "package X versions below 2.1 are vulnerable" but not _where_ in the
package the flaw lives. Without that, scanners can't tell whether your code actually calls
the broken part, and as a result, every app that installs the package gets an alert. vulnsymbols fills that gap
with an open, reviewed list of vulnerable functions, written in
[OSV](https://ossf.github.io/osv-schema/) schema.

vulnsymbols can be thought of as an **overlay**, i.e., it doesn't replace existing vulnerability advisories but adds a key for every record of an existing advisory ID (GHSA, PYSEC, CVE) and only adds function symbols.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## License

Code: Apache-2.0. Feed data: CC-BY-4.0, matching the GitHub Advisory Database data it builds on.
