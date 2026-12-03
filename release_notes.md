# Release notes

The initial Shodan converter reads a local Plum rule and prints one query
for the Shodan search bar. The Python API also returns structured warnings
for approximations and untranslatable predicates.

Use `-type shodan` to select Shodan, `--link` to print the search URL and
`-nowarn` to silence CLI conversion warnings. Run `-typelist` to list engines
and their URLs. CLI help includes a WordPress example.
