"""Translate Plum evidence into host-dataset Censys Platform CenQL."""

import json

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
    normal_form,
    regex_literal,
    scalar,
)

_HASHES = {
    "http_favicon_md5": "hash_md5",
    "http_favicon_sha256": "hash_sha256",
    "http_favicon_mmhash": "hash_shodan",
}
_TEXT = {
    "banner": "banner",
    "x509_subject_cn": "cert.parsed.subject.common_name",
    "x509_issuer_cn": "cert.parsed.issuer.common_name",
    "x509_subject": "cert.parsed.subject_dn",
    "x509_issuer": "cert.parsed.issuer_dn",
}


def _regex(value: str, mode: str) -> str:
    """Return a quoted, case-insensitive CenQL regex for the specified Plum match."""
    literal = regex_literal(value)
    pattern = {"": "^" + literal + "$", "prefix": "^" + literal, "contains": literal}[
        mode
    ]
    return json.dumps("(?i)" + pattern, ensure_ascii=False)


def _http_header(term: Predicate) -> str:
    """Bind the normalized header key and optional value to one nested header entry."""
    name, value = header_test(term)
    tests = ["key=~" + _regex(name, term.modifier if value is None else "")]
    if value is not None:
        pattern = (
            json.dumps("(?i)" + cookie_pattern(term), ensure_ascii=False)
            if term.field == "http_cookiename"
            else _regex(value, term.modifier)
        )
        tests.append("value=~" + pattern)
    return "http.headers:(" + " and ".join(tests) + ")"


def _endpoint(term: Predicate, warn: Warn) -> Atom:
    """Translate a header, title or favicon at the HTTP endpoint that supplied it."""
    field = term.field
    if field in _HASHES:
        value = scalar(term)
        if field != "http_favicon_mmhash":
            value = json.dumps(value)
        warn(term, "Censys hashes at most the first 384 KiB of a favicon.")
        return Atom(term, f"http.favicons.{_HASHES[field]}={value}", 2)
    if field in HEADER_FIELDS:
        warn(
            term, "CenQL regex access and indexing of the first 2 KiB of headers apply."
        )
        return Atom(term, _http_header(term), 2)
    if field == "http_title":
        warn(
            term,
            "The parsed HTML title needs advanced regex access and can omit Plum's redirect text.",
        )
        return Atom(term, "http.html_title=~" + _regex(term.value, term.modifier), 2)
    raise ValueError(f"No verified Censys mapping for {field}")


def _translate(term: Predicate, warn: Warn) -> Atom:
    """Select the native field and retain its host, service or HTTP endpoint scope."""
    field = term.field
    if field.startswith("http_"):
        return _endpoint(term, warn)
    if field in {"ip", "net"}:
        operator = ":" if field == "net" else "="
        return Atom(term, "host.ip" + operator + json.dumps(scalar(term)))
    if field == "port":
        return Atom(term, "port=" + scalar(term), 1)
    if field == "x509_sha256":
        return Atom(term, "cert.fingerprint_sha256=" + json.dumps(scalar(term)), 1)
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
        warn(term, "Protocol classification depends on each scanner's observations.")
        return Atom(term, "protocol=" + json.dumps(term.value.upper()), 1)
    if field in _TEXT:
        warn(
            term,
            "Advanced CenQL regex and scanner-specific text or DN serialization apply.",
        )
        return Atom(term, _TEXT[field] + "=~" + _regex(term.value, term.modifier), 1)
    raise ValueError(f"No verified Censys mapping for {field}")


def _signed(parts: list[tuple[str, bool]]) -> str:
    """Join requirements with negation on the complete scoped expression."""
    return " and ".join(("not " if negative else "") + text for text, negative in parts)


def _bind(scope: str, parts: list[tuple[str, bool]]) -> list[tuple[str, bool]]:
    """Share a nested record for positive evidence and keep unbound exclusions outside it."""
    if len(parts) > 1 and any(not negative for _, negative in parts):
        return [(f"{scope}:({_signed(parts)})", False)]
    return [(f"{scope}.{text}", negative) for text, negative in parts]


def _branch(row: list[Atom], warn: Warn) -> str:
    """Bind an entire conjunction to one host service and one observed HTTP endpoint."""
    levels = [
        [(a.text, a.term.negated) for a in row if a.level == level]
        for level in range(3)
    ]
    for level, scope in ((2, "endpoints"), (1, "host.services")):
        if levels[level] and all(negative for _, negative in levels[level]):
            for atom in row:
                if atom.level >= level:
                    warn(
                        atom.term,
                        f"Exclusion on {scope} also tests absence across its observations.",
                    )
        levels[level - 1].extend(_bind(scope, levels[level]))
    return _signed(levels[0])


def _format(tree: Tree, warn: Warn) -> str:
    """Distribute OR paths only into separately correlated service/endpoint conjunctions."""
    branches = [_branch(row, warn) for row in normal_form(tree, "OR")]
    if len(branches) == 1:
        return branches[0]
    return " or ".join(f"({branch})" for branch in branches)


def render(rule: str, expr: Expression) -> ConversionResult:
    """Return an offline host-scoped CenQL query and diagnostics for a Plum expression."""
    return compile_query(rule, "censys", expr, _translate, _format)
