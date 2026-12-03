"""Translate Plum evidence into category-specific ONYPHE Query Language."""

from functools import partial
import re

from .query import Expression, Predicate
from .rendering import (
    Atom,
    ConversionResult,
    Tree,
    Warn,
    compile_query,
    normal_form,
    predicates,
    scalar,
)

# Each pair is ordered Datascan, Ctiscan. Empty entries have no verified field.
_SCALARS = {
    "port": ("port", "tcp.dest"),
    "ip": ("ip", "ip.dest"),
    "http_favicon_mmhash": ("app.favicon.imagemmh3", "favicon.data.mmh3"),
    "http_favicon_md5": ("app.favicon.imagemd5", "favicon.data.md5"),
    "http_favicon_sha256": ("", "favicon.data.sha256"),
    "x509_md5": ("fingerprint.md5", "cert.fingerprint.md5"),
    "x509_sha1": ("fingerprint.sha1", "cert.fingerprint.sha1"),
    "x509_sha256": ("fingerprint.sha256", "cert.fingerprint.sha256"),
}
_TEXT = {
    "http_title": ("app.http.title", "html.title.raw"),
    "banner": ("data", "app.data.text"),
    "http_header": ("app.http.header.name", ""),
    "x509_subject_cn": ("subject.commonname", "cert.subject.cn"),
    "x509_issuer_cn": ("issuer.commonname", "cert.issuer.cn"),
    "x509_subject": ("", "cert.subject.dn"),
    "x509_issuer": ("", "cert.issuer.dn"),
    "x509_san": ("subject.altname", "cert.subject.an"),
    "http_server": ("", "http.header.server"),
    "http_etag": ("", "http.header.etag"),
}


def _literal(value: str) -> str:
    """Quote OQL filter or function values and reject unverified escaping."""
    if '"' in value or "\\" in value:
        raise ValueError("No verified OQL encoding for an embedded quote or backslash")
    return value if re.fullmatch(r"[a-zA-Z0-9._/-]+", value) else f'"{value}"'


def _text(term: Predicate, field: str, analyzed: bool, warn: Warn) -> str:
    """Choose exact, analyzed or wildcard OQL matching for a single field."""
    if analyzed:
        warn(
            term,
            "ONYPHE searches analyzed words. Literal boundaries may differ from Plum.",
        )
    if not term.modifier or analyzed:
        return f"{field}:{_literal(term.value)}"
    if any(char in term.value for char in "*?,"):
        raise ValueError(
            "Wildcard/function metacharacters in this literal cannot be preserved"
        )
    pattern = ("*" if term.modifier == "contains" else "") + term.value + "*"
    warn(term, "Wildcard matching requires the ONYPHE search-function entitlement.")
    return f"-wildcard:{field},{_literal(pattern)}"


def _translate(term: Predicate, warn: Warn, *, cti: bool) -> Atom:
    """Render within exactly one category and preserve algorithm and header-name scope."""
    field = term.field
    category = "ctiscan" if cti else "datascan"
    if field in _SCALARS and (name := _SCALARS[field][cti]):
        if cti and field == "port":
            warn(term, "Ctiscan tcp.dest describes TCP observations.")
        return Atom(term, f"{name}:{_literal(scalar(term))}")
    if field == "net" and not cti:
        value = scalar(term)
        if int(value.rsplit("/", 1)[1]) < 16:
            raise ValueError("ONYPHE limits CIDR search to /16 or smaller networks")
        return Atom(term, "ip:" + _literal(value))
    if field == "service" and not term.modifier:
        warn(term, "Protocol classification depends on the collector's vocabulary.")
        return Atom(
            term, ("app.protocol:" if cti else "protocol:") + _literal(term.value)
        )
    if field == "http_headval":
        field = {"server": "http_server", "etag": "http_etag"}.get(term.scope, "")
        if not field or not cti:
            raise ValueError(
                f"No verified same-entry OQL header-value filter in {category}"
            )
    if field in _TEXT and (name := _TEXT[field][cti]):
        if field == "http_title":
            warn(term, "The parsed HTML title can differ from Plum's annotated title.")
        if field in {"x509_subject", "x509_issuer"}:
            warn(
                term,
                "The serialized distinguished name may use a different attribute order.",
            )
        analyzed = field == "banner" or (field == "http_title" and not cti)
        return Atom(term, _text(term, name, analyzed, warn))
    raise ValueError(f"No verified {category} filter for {term.field}")


def _filter(atom: Atom, alternative: bool) -> str:
    """Encode documented OQL OR, NOT and wildcard function spellings."""
    text = atom.text
    prefix, function = "", "wildcard"
    if alternative:
        prefix, function = "?", "orwildcard"
    elif atom.term.negated:
        prefix, function = "!", "notwildcard"
    if text.startswith("-wildcard:"):
        return "-" + function + text[len("-wildcard") :]
    return prefix + text


def _format(tree: Tree, warn: Warn, *, cti: bool) -> str:
    """Render OQL's AND of OR groups without crossing datasets or losing precedence."""
    rows = normal_form(tree, "AND")
    parts = ["category:ctiscan" if cti else "category:datascan"]
    if cti:
        warn(
            rows[0][0].term,
            "This query uses the Ctiscan dataset and requires Ctiscan access.",
        )
    for row in rows:
        alternative = len(row) > 1
        if alternative:
            for atom in row:
                if atom.term.negated:
                    warn(
                        atom.term,
                        "OQL has no verified spelling for a negated OR alternative.",
                    )
                    raise ValueError(
                        "The complete OQL Boolean expression cannot be preserved."
                    )
            warn(row[0].term, "OQL OR requires Lion Views or an eligible subscription.")
        text = " ".join(_filter(atom, alternative) for atom in row)
        if alternative and len(rows) > 1:
            warn(row[0].term, "Condition groups require OQLv2 access.")
            text = f"( {text} )"
        parts.append(text)
    return " ".join(parts)


def _prefers_cti(term: Predicate) -> bool:
    """Identify predicates with a more specific or exclusive field in Ctiscan."""
    return term.field in {
        "http_title",
        "http_favicon_sha256",
        "x509_subject",
        "x509_issuer",
        "http_server",
        "http_etag",
    } or (term.field == "http_headval" and term.scope in {"etag", "server"})


def render(rule: str, expr: Expression) -> ConversionResult:
    """Translate into one OQL category, retrying Datascan if Ctiscan yields no artifact."""

    def attempt(cti: bool) -> ConversionResult:
        """Compile every predicate against the same category for this attempt."""
        return compile_query(
            rule,
            "onyphe",
            expr,
            partial(_translate, cti=cti),
            partial(_format, cti=cti),
        )

    if any(_prefers_cti(term) for term in predicates(expr)):
        result = attempt(True)
        if result.artifact:
            return result
        fallback = attempt(False)
        return fallback if fallback.artifact else result
    return attempt(False)
