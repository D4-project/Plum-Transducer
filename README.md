# Plum-Transducer

Plum-Transducer aims to convert YAML detection rules from
[Plum-Antibodies](https://github.com/D4-project/Plum-Antibodies/tree/main/tags)
into Shodan, Censys, Modat, and ONYPHE search queries and Nuclei detection
templates.

The source rule's `query` field defines what must match. A conversion should
preserve the rule's conditions and report any condition the target cannot
express. For example, when a rule requires both a favicon hash and an HTTP
title, emitting a query for the title alone would broaden the detection.

## Library and CLI

The planned Python library will accept a rule and target, and return the
generated query or template together with structured warnings. A consuming
application will be able to use that API directly. The independent CLI
will call the same API, write the artifact to stdout and warnings to stderr.

Every lossy or unverified translation will produce a warning identifying the
rule, target, affected predicate and reason. For example, translating a Plum
title prefix to a token search can both miss matches and introduce new ones.
If the library cannot produce a usable translation, the caller will receive
the diagnostic and an empty result.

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
