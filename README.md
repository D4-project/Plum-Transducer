# Plum-Transducer

Plum-Transducer converts Plum detection dorks into queries for Shodan, ONYPHE,
Modat Magnify, and Censys. Start with one rule from the
[Plum-Antibodies collection](https://github.com/D4-project/Plum-Antibodies)
and reuse its service fingerprints in the search tool you already use.
The same rule can also become a Nuclei detection template for HTTP or TLS.

The source rule's `query` field defines what must match. A conversion should
preserve the rule's conditions and report any condition the target cannot
express. For example, when a rule requires both a favicon hash and an HTTP
title, emitting a query for the title alone would broaden the detection.

## Find WordPress with Shodan and Modat

Install the package from the project directory with Python 3.10+. These
examples read the WordPress rule from a neighboring Plum-Antibodies checkout.
Conversion runs offline. [WordPress rule used in the examples](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/wordpress.yaml)

```sh
python -m pip install .
```

**Shodan query.** Paste the output into Shodan to find services with either
WordPress header phrase or either favicon hash. Omit `-nowarn` to see which
predicates were approximated or omitted.

```console
$ plum-tranducer -in ../Plum-Antibodies/tags/wordpress.yaml -type shodan -nowarn
"x-redirect-by: wordpress" OR "x-powered-by: wordpress" OR http.favicon.hash:530492348 OR http.favicon.hash:1198047028
```

**Modat link.** Pass `-link` to print a URL you can open in Magnify. The same
rule searches two named response headers and both MMH3 and SHA-256 favicon
hashes. The link opens the first page of host results, ten hosts per page.

```console
$ plum-tranducer -in ../Plum-Antibodies/tags/wordpress.yaml -type modat -link -nowarn
https://magnify.modat.io/search?query=http.headers%3A+%28key+%3D+%22x-redirect-by%22+and+value+%3D%7E+%22%5Ewordpress%22%29+or+http.headers%3A+%28key+%3D+%22x-powered-by%22+and+value+%3D%7E+%22%5Ewordpress%22%29+or+http.favicon.mmh3%3D530492348+or+http.favicon.sha256%3Dc965a500f698483526faf92ac286047cecd825608cd1d83276de392b30a13a83+or+http.favicon.mmh3%3D1198047028+or+http.favicon.sha256%3D6bdb369337ac2496761c6f063bffea0aa6a91d4662279c399071a468251f51f0&page=1&page_size=10&level=hosts
```

List the engines with their availability and official URLs, or show the CLI
help with the WordPress example.

```sh
plum-tranducer -typelist
plum-tranducer -h
```

The CLI writes one query, search URL or YAML template to stdout. By default, warnings on stderr
identify the rule, affected predicate and reason. Add `-nowarn` to silence
those warnings. Input errors still appear on stderr. An approximate query still exits with
code 0. Code 1 means no usable output and code 2 means invalid input or
arguments. Both error cases leave stdout empty. `plum-transducer` is an
alternative spelling of the same command.

## Use another search engine

Select `censys`, `modat`, or `onyphe` to print a query for Censys Platform,
Modat Magnify service search, or ONYPHE. Shodan and Modat also support
`-link` and its alias `--link`. The same engine names work with the Python API.

## Generate a Nuclei template

Write the WordPress template to a file and validate it with Nuclei. Generation
runs offline. Warnings go to stderr, so the file contains only YAML.

```sh
plum-tranducer -in ../Plum-Antibodies/tags/wordpress.yaml -type nuclei > wordpress.yaml
nuclei -validate -t wordpress.yaml
```

In the Python API, `convert(rule, "nuclei").artifact` contains the same YAML.
Header matchers inspect the supplied URL. Favicon matchers hash the response
from `/favicon.ico`. A site can declare its icon elsewhere. [Supported fields and limitations](documentation/nuclei.md)

## Use the library

```python
from plum_transducer import convert

result = convert({"query": "port:8443 AND http_favicon_mmhash:-12345"}, "shodan")
assert result.artifact == "port:8443 http.favicon.hash:-12345"
assert result.warnings == ()
```

`convert` also accepts YAML text. Pass `link=True` to return a Shodan or
Modat URL in `result.artifact`. Each warning exposes `rule`, `target`,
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
