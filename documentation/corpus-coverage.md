# Conversion coverage for the pinned Plum corpus

On 2026-12-03, the converter processed 1,326 Plum-Antibodies rules for each
of its five engines. It produced 5,703 queries or templates from 6,630
conversions. The audit reads the committed YAML files from Git, so local
changes to a rule cannot affect the result. [Upstream rule tree](https://github.com/D4-project/Plum-Antibodies/tree/5f350775236865a0a2f6eed107851947bfa56cf5/tags) · [Tested converter and audit](https://github.com/D4-project/Plum-Transducer/commit/ad7ce3e20ee718b197547e5ac5915b25f2acbd5b)

| Engine | Output without warnings | Output with warnings | No output | Rules checked |
| --- | ---: | ---: | ---: | ---: |
| Shodan | 333 | 615 | 378 | 1,326 |
| Censys | 0 | 1,323 | 3 | 1,326 |
| Modat | 435 | 538 | 353 | 1,326 |
| ONYPHE | 655 | 559 | 112 | 1,326 |
| Nuclei | 0 | 1,245 | 81 | 1,326 |
| **All conversions** | **1,423** | **4,280** | **927** | **6,630** |

**Output without warnings** means the converter considers the expression
equivalent when both engines observe comparable data. **Output with warnings**
includes approximations, omitted OR alternatives, differences in how evidence
is collected, and operators that require a subscription. **No output** means
the converter could not preserve the required conditions of any alternative.
The audit measures translation offline. Whether two live indexes return the
same services remains untested. [Outcome and warning counts for every engine, with per-rule results](corpus-coverage.json)

## What accounts for the gaps?

Each count below is the number of rules that raised the specified warning
for one engine. A rule can raise several warnings.

| Engine | Coverage gap |
| --- | --- |
| Shodan | Of 378 rules with no output, 355 required a branch with a favicon MD5 predicate that the renderer could not translate. Among generated queries, 201 warned about access to explicit `OR` and 192 about using a banner phrase for an exact Plum value. |
| Censys | All 1,323 generated queries carried a warning. Of these, 829 flagged the 384 KiB favicon hashing limit, 298 flagged regex access and header indexing limits, and 297 flagged regex access and the difference between a parsed and a Plum-annotated title. |
| Modat | Of 353 rules with no output, 345 used a favicon MD5 predicate without a verified service-level mapping. Among generated queries, 295 warned about parsed titles and 274 about regex access for prefix matches. |
| ONYPHE | Among generated queries, 412 required Ctiscan access, 296 used a wildcard requiring search-function access, and 269 used `OR` requiring Lion Views or an eligible subscription. Of 112 rules with no output, 40 required a header name and value to match the same Datascan entry without a verified filter for that condition. |
| Nuclei | Of 1,245 generated templates, 829 check `/favicon.ico` and can miss an icon declared elsewhere. Another warning, raised by 512 templates, concerns reading the supplied URL without following redirects. Of 81 rules with no template, 78 used a raw banner predicate without a verified response matcher. |

Two rules produced no output on any engine. The NordVPN rule requires both
a domain and a port. A port-only query would drop the domain restriction.
The Apache server-info rule relies on a specific Plum NSE script observation.
Censys also produced no output for the TLS rule, which identifies the service
as either `ssl` or `tls`. [NordVPN rule](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/nordvpn.yaml) · [Apache server-info rule](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/server-info.yaml) · [TLS rule](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/tls.yaml)

## Reproduce the results

Run these commands from the Plum-Transducer checkout or the root of its
unpacked source distribution. Both include the audit inventory. The audit needs a
local Plum-Antibodies Git repository containing the pinned commit. The
optional `--validate-nuclei` flag requires the Nuclei executable on your
path. Omitting it produces the same JSON and skips native template validation.
Ordinary CLI and library conversions only need the input rule.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python -I test/corpus_coverage.py ../Plum-Antibodies --validate-nuclei > coverage.json
cmp coverage.json documentation/corpus-coverage.json
python -I -m unittest discover -s test -p test_corpus_coverage.py
python -I test/installed_package.py
```

Run the full suite from the Plum-Transducer Git checkout, where the 83 frozen
rule fixtures and their expected outputs are available.

```sh
python -I -m unittest discover -s test
```

The reference JSON has SHA-256
`a0a29982615119287613a96d55e9fbf356ac4207b26a79c72bea19600a3d9815`.
Look up a rule by its YAML filename under `rule_outcomes`. To inspect its
individual diagnostics, run the CLI on the pinned rule with warnings enabled.
For example, after checking out the upstream revision, run
`plum-tranducer -in ../Plum-Antibodies/tags/caddy.yaml -type shodan`.

## Checks run for peer review

- All 49 unit tests passed, including the 83 frozen rules across five engines
  and native Nuclei replay against recorded HTTP responses with matches and
  near misses. Nuclei 3.4.10 also validated all 1,245 generated templates.
- A wheel built from the source distribution was installed into a clean
  environment. All four installation tests passed. They cover the public
  Python API, both CLI spellings, warning streams and exit codes.
  The installed wheel reproduced the reference JSON byte for byte.
- Black 26.10.1 and Python compilation passed for all 16 Python files.
  Pylint 4.1.5 scored each file 10.00/10. The project checks used Python
  3.14.4 and PyYAML 6.0.3. The clean wheel installation used PyYAML 6.0.2.

To repeat the per-file checks in the activated environment, run the following
in the project root.

```sh
python -m pip install 'black==26.10.1' 'pylint==4.1.5'
(
  set -e
  for file in plum_transducer/*.py test/*.py; do
    python -m black --check "$file"
    python -m py_compile "$file"
    python -m pylint --score=y "$file"
  done
)
```
