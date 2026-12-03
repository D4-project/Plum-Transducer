# Plum-Transducer

Sigma makes log detection rules portable across tools. Plum-Transducer applies
the same idea to network scanning. Write a detection rule once in the Plum YAML
format, then translate it into a search query for Shodan, Censys, Modat Magnify,
or ONYPHE, or an HTTP or TLS detection template for Nuclei.
[Sigma](https://sigmahq.io/) · [Plum-Antibodies rule collection](https://github.com/D4-project/Plum-Antibodies)

The CLI and Python library convert rules offline. Both report when a target
can express a condition only approximately or cannot express it at all. For
example, if a rule requires both a favicon hash and an HTTP title, emitting
the title alone would broaden the detection.

## Install

Plum-Transducer requires Python 3.10 or later. Run the commands from the root
of your Plum-Transducer checkout, where `pyproject.toml` is located. Choose pip
or uv to install both the `plum-transducer` command and the `plum_transducer`
Python library.

### With pip

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

### With uv

```sh
uv venv
source .venv/bin/activate
uv pip install .
```

If you already activated the virtual environment you want to use, run just the
install command. In Windows PowerShell, use `py -3 -m venv .venv` for the pip
setup and `.\.venv\Scripts\Activate.ps1` to activate either environment.

### With uv as a standalone command

If you only need the CLI, install it in an environment managed by uv.

```sh
uv tool install .
```

If your shell cannot find the command after installation, run
`uv tool update-shell` and open a new shell.

### Verify the installation

Check that the CLI can list its conversion targets.

```sh
plum-transducer --list-targets
```

If you installed the library, keep the virtual environment active and run this
from outside the checkout to check that Python can import the installed package.

```sh
python -c "from plum_transducer import convert"
```

With the same interpreter, you can invoke the CLI as `python -m plum_transducer`.

The earlier `plum-tranducer` command and the `-in`, `-type`, `-typelist`,
`-link`, and `-nowarn` options are still accepted.

## Find WordPress with Shodan and Modat

These examples read the WordPress rule from a neighboring Plum-Antibodies
checkout. Conversion runs offline. [WordPress rule used in the examples](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/wordpress.yaml)

**Shodan query.** Paste the output into Shodan to find services with either
WordPress header phrase or either favicon hash. Omit `--no-warnings` to see which
predicates were approximated or omitted.

```console
$ plum-transducer --input ../Plum-Antibodies/tags/wordpress.yaml --target shodan --no-warnings
"x-redirect-by: wordpress" OR "x-powered-by: wordpress" OR http.favicon.hash:530492348 OR http.favicon.hash:1198047028
```

**Modat link.** Pass `--link` to print a URL you can open in Magnify. The same
rule searches two named response headers and both MMH3 and SHA-256 favicon
hashes. The link opens the first page of host results, ten hosts per page.

```console
$ plum-transducer --input ../Plum-Antibodies/tags/wordpress.yaml --target modat --link --no-warnings
https://magnify.modat.io/search?query=http.headers%3A+%28key+%3D+%22x-redirect-by%22+and+value+%3D%7E+%22%5Ewordpress%22%29+or+http.headers%3A+%28key+%3D+%22x-powered-by%22+and+value+%3D%7E+%22%5Ewordpress%22%29+or+http.favicon.mmh3%3D530492348+or+http.favicon.sha256%3Dc965a500f698483526faf92ac286047cecd825608cd1d83276de392b30a13a83+or+http.favicon.mmh3%3D1198047028+or+http.favicon.sha256%3D6bdb369337ac2496761c6f063bffea0aa6a91d4662279c399071a468251f51f0&page=1&page_size=10&level=hosts
```

Show the CLI help with the WordPress example.

```sh
plum-transducer --help
```

The CLI writes one query, search URL or YAML template to stdout. By default, warnings on stderr
identify the rule, affected predicate and reason. Add `--no-warnings` to silence
those warnings. Input errors still appear on stderr. An approximate query still exits with
code 0. Code 1 means no usable output and code 2 means invalid input or
arguments. Both error cases leave stdout empty.

## Use another search engine

Use `--target censys`, `--target modat`, or `--target onyphe` to print a query for Censys Platform,
Modat Magnify service search, or ONYPHE. Shodan and Modat also support
`--link`. The same engine names work with the Python API.

## Generate a Nuclei template

Write the WordPress template to a file and validate it with Nuclei. Generation
runs offline. Warnings go to stderr, so the file contains only YAML.

```sh
plum-transducer --input ../Plum-Antibodies/tags/wordpress.yaml --target nuclei > wordpress.yaml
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

### Compare CLI and library results

Try these three Shodan conversions from the reference Plum-Antibodies checkout.

```sh
rules=../Plum-Antibodies/tags
plum-transducer --input "$rules/redmine.yaml" --target shodan
plum-transducer --input "$rules/caddy.yaml" --target shodan
plum-transducer --input "$rules/xoops.yaml" --target shodan
```

An application can read the same files and inspect each warning directly.

```python
from pathlib import Path
from plum_transducer import convert

rules = Path("../Plum-Antibodies/tags")
for name in ("redmine", "caddy", "xoops"):
    result = convert((rules / f"{name}.yaml").read_text(encoding="utf-8"), "shodan")
    print(name, result.artifact)
    for warning in result.warnings:
        print(warning.rule, warning.target, warning.predicate, warning.reason)
```

| Plum rule | Library artifact and CLI stdout | Diagnostics | CLI exit |
| --- | --- | --- | --- |
| Redmine | `http.favicon.hash:603314` | None. The signed favicon hash is preserved. | 0 |
| Caddy | `"Server: caddy"` | Warns that a Shodan banner phrase can also match text outside the exact Server header value. | 0 |
| XOOPS | `None` in Python, empty stdout | Warns that Shodan has no verified favicon MD5 filter. | 1 |

Malformed input raises `ValueError` in Python. The CLI writes the error to
stderr and exits with code 2, including when `--no-warnings` is set.

To verify a wheel installation, run
`python -I /path/to/Plum-Transducer/test/installed_package.py` with that
environment's interpreter. The check compares the installed CLI entry points
with the API for all five engines and verifies the wheel's license metadata.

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

Find the outcome for any of the 1,326 pinned Plum rules, the most common
warnings for each engine, and the commands to reproduce the results in the
[corpus coverage report](documentation/corpus-coverage.md).

## License

The Plum-Transducer library and CLI are available under the BSD 2-Clause
license. [License text](LICENSE)

The vendored Plum-Antibodies regression fixtures are available in the Git
checkout under their upstream license and are omitted from Python distributions.
[Fixture license](https://github.com/D4-project/Plum-Transducer/blob/dev/test/fixtures/plum-antibodies/LICENSE)
