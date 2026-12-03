"""Command-line entry point for converting a local Plum rule."""

import argparse
from pathlib import Path
import sys
from urllib.parse import urlencode

from . import ENGINES, convert


def _shodan_url(query: str) -> str:
    """Encode a rendered query as a single parameter in a Shodan search URL."""
    return ENGINES["shodan"].url + "search?" + urlencode({"query": query})


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    """Parse list or conversion mode, requiring a local input for conversion."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command = (
        f"{parser.prog} -in ../Plum-Antibodies/tags/wordpress.yaml -type shodan -nowarn"
    )
    query = (
        '"x-redirect-by: wordpress" OR "x-powered-by: wordpress" OR '
        "http.favicon.hash:530492348 OR http.favicon.hash:1198047028"
    )
    parser.epilog = (
        "WordPress examples (with a neighboring Plum-Antibodies checkout)\n"
        f"$ {command}\n{query}\n\n$ {command} --link\n{_shodan_url(query)}"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "-type",
        dest="target",
        choices=[name for name, engine in ENGINES.items() if engine.renderer],
        help="Convert the rule for this engine.",
    )
    mode.add_argument(
        "-typelist", action="store_true", help="List engines, availability and URLs."
    )
    parser.add_argument(
        "-in",
        type=Path,
        dest="source",
        metavar="RULE.yaml",
        help="Read this local Plum rule.",
    )
    parser.add_argument(
        "--link", action="store_true", help="Print a Shodan search URL."
    )
    parser.add_argument(
        "-nowarn", action="store_true", help="Suppress conversion warnings on stderr."
    )
    args = parser.parse_args(argv)
    if args.link and args.target != "shodan":
        parser.error("--link requires -type shodan")
    if args.target and args.source is None:
        parser.error("-type requires -in RULE.yaml")
    if args.typelist and args.source:
        parser.error("-in requires -type")
    return args


def main(argv: list[str] | None = None) -> int:
    """List engines or print a query or link. Return 1 for no output, 2 for errors."""
    args = _arguments(argv)
    if args.typelist:
        for name, engine in ENGINES.items():
            status = "available" if engine.renderer else "planned"
            print(f"{name}\t{status}\t{engine.url}")
        return 0
    try:
        result = convert(args.source.read_text(encoding="utf-8-sig"), args.target)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if not args.nowarn:
        for warning in result.warnings:
            print(
                f"warning: {warning.rule!r} ({warning.target}) "
                f"{warning.predicate!r}: {warning.reason}",
                file=sys.stderr,
            )
    if result.artifact is None:
        return 1
    output = result.artifact
    if args.link:
        output = _shodan_url(output)
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
