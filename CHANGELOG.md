# Changelog

## Unreleased

### Added

- Added `-typelist` to list engine URLs and availability, `--link` to print
  an encoded Shodan search URL, and `-nowarn` to suppress CLI conversion warnings.
- Included the upstream WordPress rule in the README and CLI help examples,
  with copyable Shodan query and search URL output.
- Added an offline Python conversion API and CLI for Shodan. The CLI
  prints pasteable queries and reports conversion warnings on stderr.
- Added a pinned Plum-Antibodies field inventory and representative
  conversion tests.
- Documented the source rule format and the five planned conversion targets.
- Added field and syntax references for Shodan, Censys, Modat, ONYPHE and
  Nuclei.
- Recorded the library and CLI boundaries, conversion warning requirements
  and implementation milestones.
- Added commit attribution for AI-assisted changes and a local-only
  implementation plan with progress tracked in GitHub issues.

### Changed

- Renamed the CLI conversion option from `-outtype` to `-type`.
