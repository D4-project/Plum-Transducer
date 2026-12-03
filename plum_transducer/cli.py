"""Command-line entry point for converting a local Plum rule."""

import argparse
from pathlib import Path
import sys

from . import ENGINES, convert, search_url


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    """Parse list or conversion mode, requiring a local input for conversion."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command = f"{parser.prog} -in ../Plum-Antibodies/tags/wordpress.yaml"
    query = (
        '"x-redirect-by: wordpress" OR "x-powered-by: wordpress" OR '
        "http.favicon.hash:530492348 OR http.favicon.hash:1198047028"
    )
    modat_query = (
        'http.headers: (key = "x-redirect-by" and value =~ "^wordpress") or '
        'http.headers: (key = "x-powered-by" and value =~ "^wordpress") or '
        "http.favicon.mmh3=530492348 or "
        "http.favicon.sha256=c965a500f698483526faf92ac286047cecd825608cd1d83276de392b30a13a83 or "
        "http.favicon.mmh3=1198047028 or "
        "http.favicon.sha256=6bdb369337ac2496761c6f063bffea0aa6a91d4662279c399071a468251f51f0"
    )
    parser.epilog = (
        "WordPress examples (with a neighboring Plum-Antibodies checkout)\n"
        f"Paste this query into Shodan.\n$ {command} -type shodan -nowarn\n{query}\n\n"
        f"Open this URL in Modat Magnify.\n$ {command} -type modat -link -nowarn\n"
        f"{search_url('modat', modat_query)}"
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
        "-link",
        "--link",
        action="store_true",
        help="Print a Shodan or Modat search URL.",
    )
    parser.add_argument(
        "-nowarn", action="store_true", help="Suppress conversion warnings on stderr."
    )
    args = parser.parse_args(argv)
    if args.link and args.typelist:
        parser.error("-link requires -type")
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
        result = convert(
            args.source.read_text(encoding="utf-8-sig"), args.target, link=args.link
        )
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
    print(result.artifact)
    return 0


if __name__ == "__main__":
    sys.exit(main())
