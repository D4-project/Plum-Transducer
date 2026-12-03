# Changelog

## Unreleased

### Added

- Added standard CLI options, `python -m plum_transducer`, and installation
  instructions for pip and uv.
- Licensed the library and CLI under BSD 2-Clause and included the license
  in the wheel and source distribution.

- Added an offline corpus audit that records conversion outcomes for each rule
  and engine, counts warning causes and can validate the generated Nuclei templates.
  The [coverage report](documentation/corpus-coverage.md) records all 6,630
  conversions and how to reproduce them.
- Added 83 frozen Plum-Antibodies rules covering all 21 fields and 139
  predicate forms in the pinned corpus, with offline regression checks for
  all five conversion targets.
- Documented equivalent, approximate and untranslatable results with three
  upstream rules. Added an installed-package check for the Python API and
  both CLI commands. Source distributions include the standalone CLI fixture and
  product memos.
- Added Nuclei YAML output to the library and CLI for HTTP headers, cookie
  names, titles, favicon hashes and leaf certificate names. Templates keep
  page and icon evidence on their respective responses.
- Added Modat Magnify search links to the CLI and Python API. Both
  `-link` and `--link` work for Modat and Shodan.
- Added offline Censys, Modat Magnify and ONYPHE query generation to the
  library and CLI, with warnings for missing fields, differences in matching
  and operators that require a subscription.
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

- Kept the separately licensed Plum-Antibodies regression corpus in the Git
  checkout for development and excluded it from the source distribution.
- Renamed the CLI conversion option from `-outtype` to `-type`.

### Fixed

- Restored the pinned inventory in source distributions so the packaged
  corpus audit can reproduce the published coverage report.
