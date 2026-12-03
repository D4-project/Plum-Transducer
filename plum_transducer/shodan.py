"""Render Plum expressions as pasteable Shodan search strings."""

import re
from dataclasses import dataclass
from ipaddress import ip_address, ip_network

from .query import Expression, Group, Predicate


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
class _Clause:
    """A rendered fragment with grouping and numeric-list information."""

    text: str
    operator: str = ""
    list_field: str = ""


_NUMERIC = {
    "port": ("port", 0, 65535),
    "http_favicon_mmhash": ("http.favicon.hash", -(2**31), 2**31 - 1),
}
_TEXT = {
    "http_title": "http.title",
    "x509_subject_cn": "ssl.cert.subject.cn",
    "x509_issuer_cn": "ssl.cert.issuer.cn",
}
_HEADER_PREFIX = {
    "http_server": "Server: ",
    "http_etag": "ETag: ",
    "http_cookiename": "Set-Cookie: ",
}


def _numeric(term: Predicate) -> _Clause:
    """Validate an exact numeric predicate and format its Shodan filter."""
    field, low, high = _NUMERIC[term.field]
    if term.modifier or not re.fullmatch(r"-?[0-9]+", term.value):
        raise ValueError(f"{field} requires an exact decimal integer")
    number = int(term.value)
    if not low <= number <= high:
        raise ValueError(f"{field} value is outside its supported range")
    prefix = "-" if term.negated else ""
    return _Clause(f"{prefix}{field}:{number}", list_field="" if prefix else field)


def _text(term: Predicate) -> tuple[_Clause, str]:
    """Render a quoted search phrase and describe differences in text matching."""
    value = term.value
    field = _TEXT.get(term.field, "")
    if term.field == "http_headval":
        value = f"{term.scope}: {value}"
    elif term.field in _HEADER_PREFIX:
        value = _HEADER_PREFIX[term.field] + value
        if term.field == "http_cookiename" and not term.modifier:
            value += "="
    elif term.field == "http_header":
        value += ":"
    elif term.field != "banner" and not field:
        raise ValueError(f"No verified Shodan filter for {term.field}")
    if not value.isprintable() or any(char in value for char in ('"', "\\")):
        raise ValueError("No verified Shodan quoting for this literal")
    if field and "," in value:
        raise ValueError("Comma in filter value may be interpreted as alternatives")
    if term.negated and not field:
        raise ValueError("No verified Shodan exclusion for this banner phrase")
    selector = f"{field}:" if field else ""
    prefix = "-" if term.negated else ""
    mode = term.modifier or "exact"
    scope = "field text" if field else "banner text"
    return _Clause(f'{prefix}{selector}"{value}"'), (
        f"Shodan searches {scope} as a phrase. Plum {mode} matching can give different results."
    )


def _translate(term: Predicate) -> tuple[_Clause, str]:
    """Translate a predicate, raising ValueError when no usable expression exists."""
    if term.modifier not in {"", "prefix", "contains"}:
        raise ValueError(f"Unknown Plum match modifier {term.modifier!r}")
    if term.field in _NUMERIC:
        return _numeric(term), ""
    if term.field in {"ip", "net"}:
        if term.modifier:
            raise ValueError("Address filters require exact address or CIDR operands")
        parse = ip_address if term.field == "ip" else ip_network
        address = parse(term.value)
        if "%" in str(address):
            raise ValueError("Scoped IPv6 addresses cannot be searched in Shodan")
        prefix = "-" if term.negated else ""
        return _Clause(f"{prefix}{term.field}:{address}"), ""
    return _text(term)


def _join(operator: str, clauses: list[_Clause]) -> _Clause:
    """Group mixed operators explicitly and compact numeric alternatives on one filter."""
    if len(clauses) == 1:
        return clauses[0]
    field = clauses[0].list_field
    if operator == "OR" and field and all(c.list_field == field for c in clauses):
        values = ",".join(c.text.partition(":")[2] for c in clauses)
        return _Clause(f"{field}:{values}", list_field=field)
    separator = " OR " if operator == "OR" else " "
    parts = [
        f"({c.text})" if c.operator and c.operator != operator else c.text
        for c in clauses
    ]
    return _Clause(separator.join(parts), operator)


def _source(expr: Expression) -> str:
    """Reconstruct a grouped Plum expression for an operator-level diagnostic."""
    if isinstance(expr, Predicate):
        return expr.source
    separator = f" {expr.operator} "
    return "(" + separator.join(_source(child) for child in expr.children) + ")"


def render(rule: str, expr: Expression) -> ConversionResult:
    """Render a Shodan query, skipping unusable alternatives and reporting all losses."""
    warnings = []

    def warn(source: str, reason: str) -> None:
        """Associate a conversion warning with this rule and the original source."""
        warnings.append(ConversionWarning(rule, "shodan", source, reason))

    def visit(node: Expression) -> _Clause | None:
        """Render a subtree while preserving all required predicates in a conjunction."""
        if isinstance(node, Group):
            children = [visit(child) for child in node.children]
            if node.operator == "AND" and None in children:
                return None
            usable = [child for child in children if child is not None]
            if not usable:
                return None
            result = _join(node.operator, usable)
            if result.operator == "OR" and len(usable) > 1:
                warn(
                    _source(node),
                    "Explicit Shodan OR requires a Corporate or Enterprise plan.",
                )
            return result
        try:
            clause, reason = _translate(node)
        except ValueError as error:
            warn(
                node.source,
                f"{error}. The branch requiring this predicate cannot be emitted.",
            )
            return None
        if reason:
            warn(node.source, reason)
        return clause

    clause = visit(expr)
    return ConversionResult(clause.text if clause else None, tuple(warnings))
