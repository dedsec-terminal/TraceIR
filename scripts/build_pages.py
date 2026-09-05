"""Build the dependency-free static site tree used by GitHub Pages."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def build(output: Path) -> None:
    """Copy only reviewed public site and generated case content into output."""
    if output.exists():
        if output.is_file() or output.is_symlink():
            raise ValueError(f"Pages output must be a directory: {output}")
        shutil.rmtree(output)
    output.mkdir(parents=True)
    shutil.copytree(ROOT / "docs", output, dirs_exist_ok=True)
    examples = output / "examples"
    examples.mkdir()
    shutil.copytree(ROOT / "examples" / "sample-incident", examples / "sample-incident")
    shutil.copytree(ROOT / "examples" / "demo-cases", examples / "demo-cases")
    required = (
        output / "index.html",
        output / "site.css",
        output / "site.js",
        output / "case-explorer" / "index.html",
        output / "case-explorer" / "app.js",
        output / "examples" / "demo-cases" / "catalog.json",
    )
    missing = [str(path.relative_to(output)) for path in required if not path.is_file()]
    if missing:
        raise ValueError(f"Pages build missing required files: {', '.join(missing)}")
    print(f"Built static TraceIR site at {output}.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
