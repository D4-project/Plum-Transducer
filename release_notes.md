# Release notes

## Unreleased

Plum-Transducer reads a local Plum detection rule and prints a query for
Shodan, Censys Platform, Modat Magnify service search, or ONYPHE. Choose the
engine with `-type shodan`, `-type censys`, `-type modat`, or `-type onyphe`.
The Python API returns the same text and structured warnings for approximate
matches, omitted predicates, and subscription-dependent operators.

Use `-link` or `--link` with Shodan or Modat to print a search URL and
`-nowarn` to silence CLI conversion warnings. Run `-typelist` to list engines
and their URLs. CLI help includes a WordPress example.

Select `-type nuclei` or call `convert(rule, "nuclei")` to generate an
informational HTTP or TLS detection template. Conversion warns about icon
discovery and unsupported conditions. Nuclei can validate the resulting YAML
with `nuclei -validate -t template.yaml`.

The README compares CLI output, warnings and exit codes to the library results
for the Redmine, Caddy and XOOPS rules.

The regression suite now checks 83 frozen upstream rules against all five
targets. It reports changes to generated artifacts and predicate-specific
warnings. [Corpus inventory and test command](documentation/plum.md#frozen-regression-corpus)

The full-corpus audit covered 1,326 rules for each of the five engines.
It produced 1,423 outputs without warnings and 4,280 with warnings. The
remaining 927 conversions returned diagnostics without an output. Nuclei
validated all 1,245 generated templates. [Per-engine results and reproduction commands](documentation/corpus-coverage.md)
