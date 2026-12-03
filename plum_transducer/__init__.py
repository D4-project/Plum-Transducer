"""Public, offline API for translating a Plum-Antibodies YAML rule."""

from collections.abc import Callable, Mapping
from typing import NamedTuple
from urllib.parse import urlencode

import yaml

from .query import Expression, parse_query
from . import censys, modat, nuclei, onyphe
from .rendering import ConversionResult, ConversionWarning
from .shodan import render

__all__ = ["ConversionResult", "ConversionWarning", "ENGINES", "convert", "search_url"]


class _Engine(NamedTuple):
    """Official product URL and the renderer available in this installation."""

    url: str
    renderer: Callable[[str, Expression], ConversionResult] | None = None


ENGINES = {
    "shodan": _Engine("https://www.shodan.io/", render),
    "censys": _Engine("https://platform.censys.io/", censys.render),
    "modat": _Engine("https://magnify.modat.io/", modat.render),
    "onyphe": _Engine("https://search.onyphe.io/", onyphe.render),
    "nuclei": _Engine("https://github.com/projectdiscovery/nuclei", nuclei.render),
}


_LINK_PARAMS = {"shodan": {}, "modat": {"page": 1, "page_size": 10, "level": "hosts"}}


def search_url(target: str, query: str) -> str:
    """Encode a rendered query for the target's search page or raise ValueError."""
    if target not in _LINK_PARAMS:
        raise ValueError("Search links are available for Shodan and Modat")
    params = {"query": query, **_LINK_PARAMS[target]}
    if target == "modat":
        # Match the browser's URLSearchParams serialization used by Magnify.
        encoded = urlencode(params, safe="*").replace("~", "%7E")
    else:
        encoded = urlencode(params)
    return ENGINES[target].url + "search?" + encoded


def convert(
    rule: str | Mapping, target: str = "shodan", *, link: bool = False
) -> ConversionResult:
    """Convert YAML text or a decoded rule using the named target.

    Return an artifact and structured conversion warnings. Raise ValueError for
    malformed input or an unsupported target or link. Set link=True to return
    a browser URL with any warnings about the scope of the linked search.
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
    if link and target not in _LINK_PARAMS:
        raise ValueError("Search links are available for Shodan and Modat")
    expr = parse_query(rule["query"])
    if link and target == "modat":
        result = modat.render(identity, expr, host_view=True)
    else:
        result = engine.renderer(identity, expr)
    if link and result.artifact is not None:
        return ConversionResult(search_url(target, result.artifact), result.warnings)
    return result
