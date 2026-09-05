"""Allow ``python -m traceir`` to invoke the public CLI."""
from traceir.cli import main

raise SystemExit(main())
