"""Shared result contract, literal validation and Boolean translation for search engines."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from itertools import product
from math import prod
import re

from .query import Expression, Predicate


@dataclass(frozen=True)
class ConversionWarning:
    """Identify a conversion caveat by source rule, target and original predicate."""

    rule: str
    target: str
    predicate: str
    reason: str


@dataclass(frozen=True)
class ConversionResult:
    """Generated query, if any, and all warnings raised during translation."""

    artifact: str | None
    warnings: tuple[ConversionWarning, ...]


@dataclass(frozen=True)
class Atom:
    """A positive target expression with the original polarity and observation scope."""

    term: Predicate
    text: str
    level: int = 0


@dataclass(frozen=True)
class Junction:
    """An AND or OR group of translated operands."""

    operator: str
    children: tuple[Atom | Junction, ...]


Tree = Atom | Junction
Warn = Callable[[Predicate, str], None]


def predicates(expr: Expression) -> Iterator[Predicate]:
    """Yield the original predicates of an expression in input order."""
    if isinstance(expr, Predicate):
        yield expr
    else:
        for child in expr.children:
            yield from predicates(child)


def _source(expr: Expression) -> str:
    """Reconstruct the original predicate text and grouping for a query-wide warning."""
    if isinstance(expr, Predicate):
        return expr.source
    return "(" + f" {expr.operator} ".join(map(_source, expr.children)) + ")"


def normal_form(tree: Tree, outer: str) -> list[list[Atom]]:
    """Build DNF or CNF rows, bounding only products that expand alternative groups."""
    if isinstance(tree, Atom):
        return [[tree]]
    parts = [normal_form(child, outer) for child in tree.children]
    if tree.operator == outer:
        return [row for part in parts for row in part]
    if sum(len(part) > 1 for part in parts) > 1 and prod(map(len, parts)) > 256:
        raise ValueError(
            "Preserving Boolean scope would expand more than 256 combinations"
        )
    return [
        [atom for row in combination for atom in row] for combination in product(*parts)
    ]


def compile_query(
    rule: str,
    target: str,
    expr: Expression,
    translate: Callable[[Predicate, Warn], Atom],
    format_query: Callable[[Tree, Warn], str],
) -> ConversionResult:
    """Translate a tree, dropping only complete unusable alternatives and retaining diagnostics."""
    warnings = []

    def warn(term: Predicate, reason: str) -> None:
        """Attach a diagnostic to its original predicate and destination."""
        warnings.append(ConversionWarning(rule, target, term.source, reason))

    def visit(node: Expression) -> Tree | None:
        """Retain representable leaves and require every operand of an AND."""
        if isinstance(node, Predicate):
            try:
                if node.modifier not in {"", "prefix", "contains"}:
                    raise ValueError(f"Unknown Plum modifier {node.modifier!r}")
                if not node.value.isprintable():
                    raise ValueError(
                        "Control characters cannot be rendered as a single query line"
                    )
                return translate(node, warn)
            except ValueError as error:
                warn(node, f"{error}. The branch requiring this predicate was omitted.")
                return None
        parts = [visit(child) for child in node.children]
        if node.operator == "AND" and None in parts:
            return None
        usable = tuple(part for part in parts if part is not None)
        if len(usable) < 2:
            return next(iter(usable), None)
        return Junction(node.operator, usable)

    tree = visit(expr)
    artifact = None
    if tree is not None:
        try:
            artifact = format_query(tree, warn)
        except ValueError as error:
            warnings.append(ConversionWarning(rule, target, _source(expr), str(error)))
    return ConversionResult(artifact, tuple(dict.fromkeys(warnings)))


def scalar(term: Predicate) -> str:
    """Validate an exact port, signed favicon hash, address, CIDR or hexadecimal digest."""
    if term.modifier:
        raise ValueError(f"{term.field} requires an exact value")
    if term.field in {"ip", "net"}:
        if "%" in term.value:
            raise ValueError("Scoped IPv6 addresses cannot be searched")
        parse = ip_address if term.field == "ip" else ip_network
        return str(parse(term.value))
    if term.field in {"port", "http_favicon_mmhash"}:
        low, high = (0, 65535) if term.field == "port" else (-(2**31), 2**31 - 1)
        if (
            re.fullmatch(r"-?[0-9]{1,10}", term.value)
            and low <= int(term.value) <= high
        ):
            return str(int(term.value))
        raise ValueError(f"Invalid numeric value for {term.field}")
    size = {"md5": 32, "sha1": 40, "sha256": 64}[term.field.rsplit("_", 1)[1]]
    if len(term.value) != size or not re.fullmatch(r"[a-fA-F0-9]+", term.value):
        raise ValueError(f"Invalid hexadecimal digest for {term.field}")
    return term.value.lower()


def regex_literal(value: str) -> str:
    """Escape regex metacharacters in a literal without changing spaces or punctuation."""
    return re.sub(r"([.$^*+?{}\[\]\\|()])", r"\\\1", value)


def header_test(term: Predicate) -> tuple[str, str | None]:
    """Return a response header name and its value, or None for a presence test."""
    if term.field == "http_header":
        return term.value, None
    if term.field == "http_headval":
        return term.scope, term.value
    name = {
        "http_server": "Server",
        "http_etag": "ETag",
        "http_cookiename": "Set-Cookie",
    }[term.field]
    return name, term.value


HEADER_FIELDS = {
    "http_header",
    "http_headval",
    "http_server",
    "http_etag",
    "http_cookiename",
}


def cookie_pattern(term: Predicate) -> str:
    """Match only the cookie name preceding the first equals sign of a Set-Cookie value."""
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", term.value):
        raise ValueError("A cookie name must contain only HTTP token characters")
    value = regex_literal(term.value)
    if term.modifier == "contains":
        return "^[^=]*" + value + "[^=]*="
    return "^" + value + ("[^=]*=" if term.modifier else "=")
