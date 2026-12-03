# Plum-Transducer

Plum-Transducer converts Plum detection dorks into queries for Shodan, ONYPHE,
Modat Magnify, and Censys. Start with one rule from the
[Plum-Antibodies collection](https://github.com/D4-project/Plum-Antibodies)
and reuse its service fingerprints in the search tool you already use.
Nuclei detection templates are also planned.

The source rule's `query` field defines what must match. A conversion should
preserve the rule's conditions and report any condition the target cannot
express. For example, when a rule requires both a favicon hash and an HTTP
title, emitting a query for the title alone would broaden the detection.

## Find WordPress in Shodan

Install the package from the project directory with Python 3.10+. These
examples read the WordPress rule from a neighboring Plum-Antibodies checkout.
Conversion runs offline. [WordPress rule used in the examples](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/wordpress.yaml)

```sh
python -m pip install .
```

Print the query to paste into Shodan. Omit `-nowarn` to see which predicates
were approximated or omitted.

```console
$ plum-tranducer -in ../Plum-Antibodies/tags/wordpress.yaml -type shodan -nowarn
"x-redirect-by: wordpress" OR "x-powered-by: wordpress" OR http.favicon.hash:530492348 OR http.favicon.hash:1198047028
```

Print the direct URL for the same search.

```console
$ plum-tranducer -in ../Plum-Antibodies/tags/wordpress.yaml -type shodan -nowarn --link
https://www.shodan.io/search?query=%22x-redirect-by%3A+wordpress%22+OR+%22x-powered-by%3A+wordpress%22+OR+http.favicon.hash%3A530492348+OR+http.favicon.hash%3A1198047028
```

List the engines with their availability and official URLs, or show the CLI
help with the WordPress example.

```sh
plum-tranducer -typelist
plum-tranducer -h
```

The CLI writes one query or URL to stdout. By default, warnings on stderr
identify the rule, affected predicate and reason. Add `-nowarn` to silence
those warnings. Input errors still appear on stderr. An approximate query still exits with
code 0. Code 1 means no usable query and code 2 means invalid input or
arguments. Both error cases leave stdout empty. `plum-transducer` is an
alternative spelling of the same command.

## Use another search engine

Select `censys`, `modat`, or `onyphe` to print a query for Censys Platform,
Modat Magnify service search, or ONYPHE. For example, reuse the WordPress rule
in Magnify with this command.

```sh
plum-tranducer -in ../Plum-Antibodies/tags/wordpress.yaml -type modat
```

The same engine names work with the Python API. The `--link` option generates
a search URL for Shodan.

## Use the library

```python
from plum_transducer import convert

result = convert({"query": "port:8443 AND http_favicon_mmhash:-12345"}, "shodan")
assert result.artifact == "port:8443 http.favicon.hash:-12345"
assert result.warnings == ()
```

`convert` also accepts YAML text. Each warning exposes `rule`, `target`,
`predicate` and `reason`. If translating a required condition is impossible,
the library skips its AND branch. Other usable OR alternatives can still
produce a query. An entirely untranslatable rule returns `artifact=None`.
Invalid YAML or query syntax raises `ValueError`. The reference revision
documents the examples used in tests. [Source contract and fixtures](documentation/plum.md)

## Target references

Plum compares text case-insensitively. A bare field comparison matches the
whole value, `.bg` or `.begin` matches a prefix, and `.lk` or `.like` matches
a substring. An absent value passes a negated predicate. These distinctions
apply to each branch of a compound rule. [Plum query syntax](https://github.com/D4-project/Plum-Antibodies/blob/main/documentation/query-syntax.md)

- [Shodan](documentation/shodan.md)
- [Censys](documentation/censys.md)
- [Modat](documentation/modat.md)
- [ONYPHE](documentation/onyphe.md)
- [Nuclei](documentation/nuclei.md)

The [GitHub issues](https://github.com/D4-project/Plum-Transducer/issues)
track implementation from these references to the first stable release.
