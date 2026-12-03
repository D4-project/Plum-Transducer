# Plum source rules and test corpus

The reference for these examples is Plum-Antibodies commit
[`5f350775236865a0a2f6eed107851947bfa56cf5`](https://github.com/D4-project/Plum-Antibodies/tree/5f350775236865a0a2f6eed107851947bfa56cf5).
This identifies the data used to reproduce the tests. The library accepts a
local rule, including later rules, and reads its `query`. The UUID or name
identifies that rule in diagnostics. Its timestamp and tags are metadata.

## Inventory

To reproduce the inventory, check out that commit and parse each of the
1,326 YAML files directly under `tags/`. Count each field once per file,
even when multiple OR branches use it. Treat `http_headval` header names
and `nse.body` script names as scopes inside those fields.

| Fields in the pinned rules | Rules using each field |
| --- | --- |
| `http_favicon_md5`, `http_favicon_mmhash`, `http_favicon_sha256`, `http_favicon_path` | 470, 445, 97, 4 |
| `http_title`, `http_server`, `http_cookiename`, `http_etag` | 297, 121, 97, 1 |
| `http_headval`, `http_header` | 70, 44 |
| `banner`, `service`, `nse.body` | 91, 8, 3 |
| `x509_subject`, `x509_issuer`, `x509_issuer_cn`, `x509_subject_cn`, `x509_san` | 16, 16, 15, 7, 4 |
| `host`, `port`, `domain` | 1 each |

## Frozen regression corpus

The test suite includes 83 complete YAML files copied byte for byte from the
pinned `tags/` directory. Together they exercise all 21 source fields and
139 predicate forms found across the 1,326 rules. A form retains the field
spelling, modifier and negation. For header presence it also retains the
header name, and for scoped comparisons it retains the header or NSE script
name. The sample covers all 71 names used by `http_header`. It includes
explicit and implicit AND, OR, NOT, parentheses, quoted operands, escapes,
and positive and negative MMH3 values. The inventory records the Git blob ID
of each source file. [Inventory](../test/fixtures/plum-antibodies/inventory.yaml)
· [Original license](../test/fixtures/plum-antibodies/LICENSE)

Each rule has a readable baseline for Shodan, Censys, Modat, ONYPHE and
Nuclei, captured from Plum-Transducer revision
[`e0a543b`](https://github.com/D4-project/Plum-Transducer/commit/e0a543bab4da10cdbfc6a053a46288480adf90c0).
The 415 comparisons check the generated queries, parsed template YAML and
warnings, including the predicate and reason. A `null` artifact records
an unsupported conversion. For example, Redmine's favicon becomes
`http.favicon.hash:603314` in Shodan, while the Apache server-info rule
depends on NSE script output and currently returns diagnostics on all five
targets. [Redmine baseline](../test/fixtures/plum-antibodies/expected/redmine.yaml)
· [Apache server-info baseline](../test/fixtures/plum-antibodies/expected/server-info.yaml)

Run the corpus checks offline from this repository with Python and PyYAML.

```sh
python -m unittest discover -s test -p test_plum_corpus.py -v
```

Failures identify the rule and engine. When changing a renderer intentionally,
review its query or template and the affected warnings before updating that
rule's baseline. The frozen inputs stay tied to their upstream revision.

## Matching contract

Plain comparisons test the entire normalized value. `.bg` and `.begin`
test a prefix. `.lk` and `.like` test a substring. Comparisons ignore case
and surrounding whitespace, while internal spaces are significant. Quoting
preserves spaces and literal parentheses. Adjacent terms form a conjunction.
AND binds more tightly than OR. Plum supports one level of parenthesized
groups. A negated term passes when its field is absent. Each OR path needs
a positive predicate. [Pinned source syntax](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/documentation/query-syntax.md)

| Representative operand | Expected meaning |
| --- | --- |
| `http_favicon_mmhash:-1255347784` | Signed favicon fingerprint from the upstream Angular rule. The checked-in example yields `http.favicon.hash:-1255347784`. |
| `http_headval:x-app.id.lk:Acme` | Look for a substring in that header's value. Each header name can contain literal dots. |
| `http_header:X-Example` | Header presence also matches an empty value. |
| `http_cookiename:session` | Match the response cookie name irrespective of its value. |
| `x509_issuer_cn:"Project CA"` | Compare the certificate issuer's common name as one value. |
| `banner.like:"Example  Product"` | Match a banner substring containing two literal spaces. |
| `(port:80 OR port:443) AND NOT http_header:X-Debug` | Either port qualifies when the header is absent. A Shodan banner phrase cannot guarantee that absence. |
| `port:81 AND http_favicon_md5:76af9e63e845ed38cc673928811e9f15 OR port:443` | The MD5 is required only on the first branch. Shodan output can retain port 443 with a warning that the first branch was omitted. |

The sample uses the fingerprint recorded in the upstream [Angular rule](https://github.com/D4-project/Plum-Antibodies/blob/5f350775236865a0a2f6eed107851947bfa56cf5/tags/angular-io-anglularjs.yaml).
The [CLI fixture](../test/fixtures/toto.yaml) and [unit tests](../test/test_conversion.py)
run locally with `python -m unittest discover -s test`.
