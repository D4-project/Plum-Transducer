"""Generate informational Nuclei templates for Plum HTTP and leaf-certificate evidence."""

from enum import IntEnum
from functools import partial
from hashlib import sha256
import re

import yaml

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


class _Scope(IntEnum):
    """Distinguish the three responses that can supply an observation."""

    PAGE = 1
    ICON = 2
    TLS = 3


_TLS_PARTS = {
    "x509_subject_cn": "subject_cn",
    "x509_issuer_cn": "issuer_cn",
    "x509_subject": "subject_dn",
    "x509_issuer": "issuer_dn",
}
_ICON_HASHES = {
    "http_favicon_md5": "md5({body})",
    "http_favicon_sha256": "sha256({body})",
    "http_favicon_mmhash": "mmh3(base64_py({body}))",
}
_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]"
_PAGE_URL = "{{BaseURL}}"
_ICON_URL = "{{RootURL}}/favicon.ico"


def _value_pattern(value: str, mode: str) -> str:
    """Match literal text with the requested boundary and optional outer whitespace."""
    literal = regex_literal(value)
    if mode == "contains":
        return literal
    return r"^\s*" + literal + (r"\s*$" if not mode else "")


def _header_pattern(term: Predicate) -> str:
    """Match only the named header line, including empty and repeated header values."""
    name, value = header_test(term)
    if not re.fullmatch(_TOKEN + "+", name):
        raise ValueError("Invalid literal HTTP header name")
    key = regex_literal(name)
    if value is None:
        before = _TOKEN + "*" if term.modifier == "contains" else ""
        after = _TOKEN + "*" if term.modifier else ""
        return "(?im)^" + before + key + after + ":"
    if term.field == "http_cookiename":
        pattern = cookie_pattern(term)[1:].replace("[^=]", r"[^=;\r\n]")
    else:
        before = r"[^\r\n]*" if term.modifier == "contains" else ""
        after = "" if term.modifier else r"[ \t]*\r?$"
        pattern = before + regex_literal(value) + after
    return "(?im)^" + key + r":[ \t]*" + pattern


def _translate(term: Predicate, warn: Warn) -> Atom:
    """Choose one response source per predicate and report observation differences."""
    field = term.field
    if field in HEADER_FIELDS or field == "http_title":
        if field == "http_title":
            pattern = _value_pattern(term.value, term.modifier).replace("'", r"\x27")
            text = f"/html/head/title[matches(string(.), '(?i){pattern}')]"
            warn(term, "The HTML title can omit redirect annotations recorded by Plum.")
        else:
            text = _header_pattern(term)
        warn(
            term,
            "The input URL is read without redirects and may differ from Plum's response.",
        )
        return Atom(term, text, _Scope.PAGE)
    if field in _ICON_HASHES:
        if term.negated:
            raise ValueError(
                "A single favicon cannot establish digest absence across all discovered icons"
            )
        value = scalar(term)
        warn(
            term,
            "Icon discovery is unresolved. Only a nonempty HTTP 200 at /favicon.ico is hashed.",
        )
        return Atom(term, value, _Scope.ICON)
    if field in _TLS_PARTS:
        if term.negated:
            raise ValueError(
                "A missing TLS field cannot reliably satisfy this negated matcher"
            )
        warn(
            term,
            "The input port and SNI may select a different leaf certificate than Plum observed.",
        )
        if field in {"x509_subject", "x509_issuer"}:
            warn(term, "Distinguished-name attribute ordering and escaping may differ.")
        return Atom(
            term, "(?i)" + _value_pattern(term.value, term.modifier), _Scope.TLS
        )
    if field == "http_favicon_path":
        raise ValueError(
            "The scanner-discovered favicon path cannot be inferred from a fixed request"
        )
    raise ValueError(f"No verified Nuclei response matcher for {field}")


def _matcher(atom: Atom, paired: bool) -> dict:
    """Build a native matcher, qualifying page and icon parts in a two-response request."""
    field = atom.term.field
    page_part = "_1" if paired else ""
    if atom.level == _Scope.ICON:
        suffix = "_2" if paired else ""
        body = "body" + suffix
        digest = _ICON_HASHES[field].format(body=body)
        expression = f"status_code{suffix} == 200 && len({body}) > 0 && {digest} == '{atom.text}'"
        return {"type": "dsl", "dsl": [expression]}
    if field == "http_title":
        matcher = {"type": "xpath", "part": "body" + page_part, "xpath": [atom.text]}
    else:
        part = _TLS_PARTS.get(field, "all_headers" + page_part)
        matcher = {"type": "regex", "part": part, "regex": [atom.text]}
    if atom.term.negated:
        matcher["negative"] = True
    return matcher


def _request(atoms: list[Atom], operator: str) -> tuple[str, dict]:
    """Attach a Boolean group to one handshake, one GET, or an ordered page/icon pair."""
    scopes = {atom.level for atom in atoms}
    paired = scopes == {_Scope.PAGE, _Scope.ICON}
    if _Scope.TLS in scopes:
        protocol = "ssl"
        request = {"address": "{{Host}}:{{Port}}"}
    else:
        protocol = "http"
        urls = [
            url
            for scope, url in ((_Scope.PAGE, _PAGE_URL), (_Scope.ICON, _ICON_URL))
            if scope in scopes
        ]
        request = {"method": "GET", "path": urls}
    request["matchers-condition"] = operator
    request["matchers"] = [_matcher(atom, paired) for atom in atoms]
    return protocol, request


def _template(tree: Tree, warn: Warn, *, template_id: str) -> str:
    """Emit complete AND branches as alternative requests and share single-scope ORs."""
    singles = {}
    branches = []
    for row in normal_form(tree, "OR"):
        scopes = {atom.level for atom in row}
        if _Scope.TLS in scopes and len(scopes) > 1:
            for atom in row:
                warn(
                    atom.term,
                    "This AND branch needs correlated TLS and HTTP observations and was omitted.",
                )
        elif len(row) == 1:
            singles.setdefault(row[0].level, []).append(row[0])
        else:
            branches.append(_request(row, "and"))
    requests = [_request(singles[scope], "or") for scope in sorted(singles)] + branches
    if not requests:
        raise ValueError("No complete Nuclei detection branch could be generated.")
    document = {
        "id": template_id,
        "info": {"name": template_id, "author": "plum-transducer", "severity": "info"},
    }
    for protocol, request in requests:
        document.setdefault(protocol, []).append(request)
    return yaml.safe_dump(document, sort_keys=False, allow_unicode=True).rstrip("\n")


def render(rule: str, expr: Expression) -> ConversionResult:
    """Return one offline-generated YAML template and predicate-specific warnings."""
    label = (
        re.sub(r"[^a-z0-9]+", "-", rule.lower()).strip("-")[:60].rstrip("-") or "rule"
    )
    digest = sha256(f"{rule}\n{expr!r}".encode("utf-8", "surrogatepass")).hexdigest()[
        :12
    ]
    return compile_query(
        rule,
        "nuclei",
        expr,
        _translate,
        partial(_template, template_id=f"plum-{label}-{digest}"),
    )
