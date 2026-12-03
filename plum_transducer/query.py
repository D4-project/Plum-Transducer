"""Parse the Plum query language while retaining original predicates for diagnostics."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class Predicate:
    """A source term, its decoded operand and its optional match modifier."""

    source: str
    field: str
    value: str
    modifier: str
    negated: bool
    scope: str = ""


@dataclass(frozen=True)
class Group:
    """A conjunction or disjunction of at least two source expressions."""

    operator: str
    children: tuple[Predicate | Group, ...]


Expression = Predicate | Group
_WORD = re.compile(r"""(?:[^\s()'"\\]+|\\.|"(?:[^"\\]|\\.)*"|'[^']*')+""")
_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+", re.ASCII)
_MODIFIERS = {"bg": "prefix", "begin": "prefix", "lk": "contains", "like": "contains"}


def _tokens(query: str) -> list[str]:
    """Split unquoted groups and words, reporting the position of invalid quoting."""
    tokens = []
    pos = 0
    while pos < len(query):
        char = query[pos]
        if char.isspace():
            pos += 1
        elif char in "()":
            tokens.append(char)
            pos += 1
        else:
            match = _WORD.match(query, pos)
            if not match:
                raise ValueError(f"Invalid quoting or escape at character {pos + 1}")
            tokens.append(match[0])
            pos = match.end()
    return tokens


def _scoped_value(field: str, operand: str) -> tuple[str, str, str]:
    """Split a named header or NSE script operand into scope, modifier and literal."""
    name, sep, value = operand.partition(":")
    scope, dot, suffix = name.lower().rpartition(".")
    if not dot or suffix not in _MODIFIERS:
        scope, suffix = name.lower(), ""
    valid = (
        _HEADER.fullmatch(scope)
        if field == "http_headval"
        else re.fullmatch(r"[a-z0-9_-]+", scope)
    )
    if not sep or not value.strip() or not valid:
        raise ValueError(f"Expected {field}:name:value in {operand!r}")
    return scope, suffix, value


def _predicate(raw: str, negated: bool) -> Predicate:
    """Decode a field term, including scoped header or NSE value-matching modifiers."""
    source = f"NOT {raw}" if negated else raw
    key, sep, value = shlex.split(raw)[0].partition(":")
    if not sep or not key or not value.strip():
        raise ValueError(f"Expected field:value in {source!r}")
    key = key.lower()
    field, _, suffix = key.partition(".")
    if key == "nse.body" or key.startswith("nse.body."):
        field, suffix = "nse.body", key[len("nse.body") :].lstrip(".")
    scope = ""
    if field == "http_headval" and key != field:
        raise ValueError(
            f"Place the match modifier after the header name in {source!r}"
        )
    if key == "http_headval" or (key == "nse.body" and ":" in value):
        scope, suffix, value = _scoped_value(field, value)
    if suffix in {"nt", "not"}:
        if negated:
            raise ValueError(f"Double negation in {source!r}")
        negated, suffix = True, ""
    mode = _MODIFIERS.get(suffix, "." + suffix) if suffix else ""
    return Predicate(source, field, value.strip(), mode, negated, scope)


def _combine(operator: str, children: list[Expression]) -> Expression:
    """Build a Boolean group, returning its single child when grouping is redundant."""
    return children[0] if len(children) == 1 else Group(operator, tuple(children))


def _bounded(expr: Expression) -> bool:
    """Return whether every OR path contains a positive predicate."""
    if isinstance(expr, Predicate):
        return not expr.negated
    combine = all if expr.operator == "OR" else any
    return combine(_bounded(child) for child in expr.children)


def parse_query(query: str) -> Expression:
    """Parse Plum AND/OR groups and term negation or raise ValueError for invalid input."""
    tokens = iter(_tokens(query))
    token = next(tokens, "")

    def take() -> str:
        """Consume the current token and advance the shared cursor."""
        nonlocal token
        previous, token = token, next(tokens, "")
        return previous

    def term(grouped: bool) -> Expression:
        """Consume one predicate or a single level of parentheses."""
        if token == "(":
            if grouped:
                raise ValueError("Nested Plum groups are unsupported")
            take()
            result = disjunction(True)
            if take() != ")":
                raise ValueError("Missing closing parenthesis")
            return result
        negated = token.upper() == "NOT"
        if negated:
            take()
        if token.upper() in {"", "AND", "OR", "NOT", "(", ")"}:
            raise ValueError(
                f"Expected a field:value predicate before {token or 'end'!r}"
            )
        return _predicate(take(), negated)

    def disjunction(grouped: bool) -> Expression:
        """Consume alternatives, giving explicit and implicit conjunctions priority."""
        alternatives = []
        while True:
            required = [term(grouped)]
            while token.upper() not in {"OR", ")", ""}:
                if token.upper() == "AND":
                    take()
                required.append(term(grouped))
            alternatives.append(_combine("AND", required))
            if token.upper() != "OR":
                return _combine("OR", alternatives)
            take()

    expression = disjunction(False)
    if token:
        raise ValueError(f"Unexpected token {token!r}")
    if not _bounded(expression):
        raise ValueError("Each Plum OR path needs a positive predicate")
    return expression
