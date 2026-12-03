"""Translate Plum evidence into service-level Modat Magnify MQL."""

from functools import partial

from .query import Expression, Predicate
from .rendering import (
    HEADER_FIELDS,
    Atom,
    ConversionResult,
    Tree,
    Warn,
    compile_query,
    cookie_pattern,
    header_test,
    regex_literal,
    scalar,
)

_SCALARS = {
    "port": "port",
    "ip": "ip",
    "http_favicon_mmhash": "http.favicon.mmh3",
    "http_favicon_sha256": "http.favicon.sha256",
    "x509_sha1": "tls.fingerprint_sha1",
    "x509_sha256": "tls.fingerprint_sha256",
}
_TEXT = {
    "http_title": "http.title",
    "x509_subject_cn": "tls.subject.common_name",
    "x509_issuer_cn": "tls.issuer.common_name",
    "x509_subject": "tls.raw_subject",
    "x509_issuer": "tls.raw_issuer",
}


def _literal(value: str) -> str:
    """Return printable MQL literal content or reject unverified quote/escape sequences."""
    if '"' in value or "\\" in value:
        raise ValueError("No verified MQL quoting for an embedded quote or backslash")
    return value


def _comparison(field: str, value: str, mode: str, term: Predicate, warn: Warn) -> str:
    """Select a field-supported case-insensitive exact, substring or regex comparison."""
    literal = _literal(value)
    if mode == "prefix":
        warn(term, "Prefix matching uses the Magnify regex entitlement.")
        return f'{field} =~ "^{regex_literal(literal)}"'
    operator = "~" if mode == "contains" else "="
    return f'{field} {operator} "{literal}"'


def _http_header(term: Predicate, warn: Warn) -> str:
    """Keep the HTTP key and value in one MQL map entry, including Set-Cookie names."""
    name, value = header_test(term)
    if value is None and term.modifier:
        raise ValueError("Only exact MQL header-key matching is verified")
    tests = [f'key = "{_literal(name)}"']
    if term.field == "http_cookiename":
        _literal(term.value)
        warn(term, "A cookie-name comparison uses the Magnify regex entitlement.")
        tests.append(f'value =~ "{cookie_pattern(term)}"')
    elif value is not None:
        tests.append(_comparison("value", value, term.modifier, term, warn))
    return "http.headers: (" + " and ".join(tests) + ")"


def _translate(term: Predicate, warn: Warn) -> Atom:
    """Render a service predicate using only operators in the field catalogue."""
    field = term.field
    if field in _SCALARS:
        return Atom(term, f"{_SCALARS[field]}={scalar(term)}")
    if field in HEADER_FIELDS:
        return Atom(term, _http_header(term, warn))
    if field in _TEXT:
        if field == "http_title":
            warn(
                term, "Magnify indexes the parsed title. Plum can append redirect text."
            )
        if field in {"x509_subject", "x509_issuer"}:
            warn(
                term,
                "Distinguished-name attribute ordering and serialization may differ.",
            )
        return Atom(
            term, _comparison(_TEXT[field], term.value, term.modifier, term, warn)
        )
    if field == "banner":
        if term.modifier != "contains":
            warn(
                term,
                "MQL banner substring matching can also match elsewhere in the banner.",
            )
        return Atom(term, _comparison("banner", term.value, "contains", term, warn))
    if (
        field == "service"
        and not term.modifier
        and term.value.lower()
        in {
            "http",
            "ssh",
            "ftp",
            "smtp",
            "imap",
            "pop3",
            "rdp",
        }
    ):
        warn(
            term,
            "Protocol classification and access to the protocol filter depend on Magnify.",
        )
        return Atom(term, "protocol=" + term.value.lower())
    raise ValueError(f"No verified service-level MQL mapping for {field}")


def _format(tree: Tree, warn: Warn, *, host_view: bool) -> str:
    """Serialize MQL and flag service conjunctions displayed at host level."""

    def visit(node: Tree, combined: bool = False) -> str:
        """Parenthesize Boolean children so AND/OR precedence survives translation."""
        if isinstance(node, Atom):
            if host_view and combined and node.term.field != "ip":
                warn(
                    node.term,
                    "The link groups results by host. Check the service for this conjunction.",
                )
            return f"not ({node.text})" if node.term.negated else node.text
        parts = [
            visit(child, combined or node.operator == "AND") for child in node.children
        ]
        return "(" + f" {node.operator.lower()} ".join(parts) + ")"

    text = visit(tree)
    return text if isinstance(tree, Atom) else text[1:-1]


def render(rule: str, expr: Expression, *, host_view: bool = False) -> ConversionResult:
    """Return MQL and diagnostics, including host grouping when used in a host-view link."""
    return compile_query(
        rule, "modat", expr, _translate, partial(_format, host_view=host_view)
    )
