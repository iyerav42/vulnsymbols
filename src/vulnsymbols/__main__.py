"""Allow ``python -m vulnsymbols`` to run the CLI."""

from vulnsymbols.cli import main

raise SystemExit(main())
