"""Public, offline API for translating a Plum-Antibodies YAML rule."""

from collections.abc import Callable, Mapping
from typing import NamedTuple

import yaml

from .query import Expression, parse_query
from . import censys, modat, onyphe
from .rendering import ConversionResult, ConversionWarning
from .shodan import render

__all__ = ["ConversionResult", "ConversionWarning", "ENGINES", "convert"]


class _Engine(NamedTuple):
    """Official product URL and the renderer available in this installation."""

    url: str
    renderer: Callable[[str, Expression], ConversionResult] | None = None


ENGINES = {
    "shodan": _Engine("https://www.shodan.io/", render),
    "censys": _Engine("https://platform.censys.io/", censys.render),
    "modat": _Engine("https://magnify.modat.io/", modat.render),
    "onyphe": _Engine("https://search.onyphe.io/", onyphe.render),
    "nuclei": _Engine("https://github.com/projectdiscovery/nuclei"),
}


def convert(rule: str | Mapping, target: str = "shodan") -> ConversionResult:
    """Convert YAML text or a decoded rule using the named target.

    Return an artifact and structured conversion warnings. Raise ValueError for
    malformed input or an unknown target. Rule versions are metadata.
    """
    engine = ENGINES.get(target)
    if engine is None or engine.renderer is None:
        raise ValueError(f"Unsupported output type {target!r}")
    if isinstance(rule, str):
        try:
            rule = yaml.safe_load(rule)
        except yaml.YAMLError as error:
            raise ValueError(f"Invalid YAML: {error}") from error
    if not isinstance(rule, Mapping) or not isinstance(rule.get("query"), str):
        raise ValueError("Expected one Plum rule with a string 'query' field")
    identity = rule.get("uuid") or rule.get("name") or "<unnamed>"
    if not isinstance(identity, str):
        raise ValueError("Rule identity must be a string")
    return engine.renderer(identity, parse_query(rule["query"]))
