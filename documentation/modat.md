# Modat Magnify

Use MQL at **service** level for a Plum observation. Each result refers to
one service on one port. A host-level query can satisfy separate clauses on
different ports. The API publishes field names, types, permitted operators
and entitlements through `GET /search/spec/v1`. Its MCP exposes the same
information through `search_help(level="service")`.
[Magnify API](https://api.magnify.modat.io/)
· [Query specification and release notes](https://magnify.modat.io/release-notes)

## Fields and operators

| Plum evidence | MQL field or expression | Conversion notes |
| --- | --- | --- |
| `ip`, `port`, `service` | `ip`, `port`, `protocol` | Port accepts equality and ranges. Check protocol names and account access. `transport` holds TCP or UDP. |
| `http_title` | `http.title` | Supports case-insensitive equality, substring and regex. Match only the title portion shared with Plum's scanner output. |
| `http_favicon_mmhash`, `http_favicon_sha256` | `http.favicon.mmh3`, `http.favicon.sha256` | Exact comparisons. Preserve the signed integer for MMH3 and the hex string for SHA-256. |
| `http_favicon_md5`, `http_favicon_path` | No verified service field | The catalogue lists favicon SHA-1, SHA-256 and MMH3. A file hash for an arbitrary HTTP resource has a different scope. |
| `http_header` | `http.headers: (key = "X-Example")` | Presence of a header with that name. Empty values can still satisfy presence. |
| `http_headval`, `http_server`, `http_etag` | `http.headers: (key = "Server" and value ~ "Example")` | The group keeps name and value on the same entry. Choose the value operator from the Plum modifier. |
| `http_cookiename` | Group on `Set-Cookie` and its value | Match the cookie-name token through the first equals sign. Searching the whole response can match another cookie's value. |
| `banner` | `banner` | Its listed operators are `==` and `~`. Only `~` provides Plum's case-insensitive substring behavior. No case-insensitive exact or prefix operator is listed for this field. |
| `x509_subject_cn`, `x509_issuer_cn` | `tls.subject.common_name`, `tls.issuer.common_name` | Structured leaf certificate attributes. Both support exact, substring and regex. |
| `x509_subject`, `x509_issuer`, `x509_san` | `tls.raw_subject`, `tls.raw_issuer`, `tls.extensions.subject_alt_name.dns` | Check DN serialization. For SANs select the appropriate type, such as DNS or IP. |
| `x509_sha1`, `x509_sha256` | `tls.fingerprint_sha1`, `tls.fingerprint_sha256` | Compare the certificate digest using `=`. |

Other searchable HTTP fields include `http.status_code`, `http.body`,
`http.headers_hex` and `http.headers_order`. The available operators vary
by field. For example, the service specification permits regex on
`http.title` and only equality or substring on the entire `http.headers`
text. Individual header entries have their own key/value query grammar.
[Modat resource center](https://magnify.modat.io/docs)
· [Live MQL specification](https://api.magnify.modat.io/search/spec/v1)

## Query syntax

- `=` (alias `:`) tests case-insensitive equality and `~` searches for a
  case-insensitive substring. The case-sensitive forms are `==` and `~~`.
- `=~` applies a case-insensitive regex. For `.bg`, anchor an escaped literal
  at the beginning. Regex access depends on the subscription.
- Use `and`, `or`, `not` and parentheses. Quote values containing whitespace
  or parentheses. Some fields allow lists, for example `port={80,443}`.
  [MQL specification](https://api.magnify.modat.io/search/spec/v1)

| Plum rule fragment | Service-level MQL |
| --- | --- |
| `port:8443 AND http_favicon_mmhash:-12345` | `port=8443 and http.favicon.mmh3=-12345` |
| `http_headval:x-example.bg:"Acme/"` | `http.headers: (key = "x-example" and value =~ "^Acme/")` |
| `http_header:x-example AND NOT http_header:x-debug` | `http.headers: (key = "x-example") and not (http.headers: (key = "x-debug"))` |

Use the resulting query in service search. The converter emits a warning
when a prefix or cookie name requires regex access, when a banner comparison
becomes a substring search, or when the field has no verified mapping.
This includes untyped Plum SAN values and literals containing an embedded
double quote or backslash.

## Search links

`-type modat -link` prints a Magnify URL with the MQL in the `query`
parameter and `page=1&page_size=10&level=hosts`. The host view groups
services by host. For a rule combining service predicates, check that the
same service supplies all required observations. The library includes this
warning when returning a host link. [WordPress example](../README.md#find-wordpress-with-shodan-and-modat)
