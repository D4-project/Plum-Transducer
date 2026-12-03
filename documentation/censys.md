# Censys

This memo uses **Censys Platform CenQL**, on host records. A host contains
multiple services and a service can contain multiple HTTP endpoints.
`host.services:(...)` binds conditions to one service.
`host.services.endpoints:(...)` binds conditions to one endpoint. Without
that scope, port 8443 on one service and a favicon on another can satisfy a
host-level conjunction. [CenQL](https://docs.censys.com/docs/censys-query-language)

## Host fields

The paths below are relative to `host.services`, except for `host.ip`.
Prefix a relative path with `host.services.` when using it at the top level.
[Searchable data definitions](https://platform.censys.io/search/definitions)

| Plum evidence | Censys field | Conversion notes |
| --- | --- | --- |
| `ip`, `port`, `service` | `host.ip`, `port`, `protocol` | Numeric port. Translate service names through the Censys protocol vocabulary. `transport_protocol` identifies TCP or UDP. |
| `http_title` | `endpoints.http.html_title` | Parsed HTML title. Plum's scanner can append a redirect message. |
| `http_favicon_mmhash` | `endpoints.http.favicons.hash_shodan` | Signed integer explicitly provided for compatibility with Shodan. |
| `http_favicon_md5`, `http_favicon_sha256` | `endpoints.http.favicons.hash_md5`, `endpoints.http.favicons.hash_sha256` | Hex digest. Censys hashes up to the first 384 KiB of favicon data. |
| `http_favicon_path` | `endpoints.http.favicons.name` | Stores the retrieval URI. A path-only comparison needs the URI path component. |
| `http_header`, `http_headval`, `http_server`, `http_etag` | `endpoints.http.headers.key`, `endpoints.http.headers.value` | Bind key and value in one header object. Use the key alone for presence, including empty-valued headers. |
| `http_cookiename` | `endpoints.http.headers` | Match the name at the start of one `Set-Cookie` value up to the first equals sign. |
| `banner` | `banner`, `banner_hex` | Check the field representation for text, binary data and line endings. |
| `x509_subject_cn`, `x509_issuer_cn` | `cert.parsed.subject.common_name`, `cert.parsed.issuer.common_name` | Parsed certificate attributes on the service. |
| `x509_subject`, `x509_issuer` | `cert.parsed.subject_dn`, `cert.parsed.issuer_dn` | Verify attribute ordering and escaping before comparing serialized DNs. |
| `x509_sha256` | `cert.fingerprint_sha256` | Leaf certificate fingerprint. Favicon and body hashes use separate fields. |

HTTP endpoints also expose `endpoints.http.status_code` and
`endpoints.http.body`. The searchable HTTP response is bounded by the
platform's indexing limits, including 64 KiB of body and 2 KiB of headers.
[Host dataset and indexing limits](https://docs.censys.com/docs/platform-host-dataset)

## Operators and examples

- `=` compares a whole value and is case-sensitive for strings. `:` uses the
  field's search analyzer. On text fields it can match tokens.
- `=~` applies a case-sensitive regex. Use `(?i)` for case-insensitive text.
  For a literal Plum value, escape regex metacharacters first. Use both
  anchors for equality, a leading anchor for `.bg`, and neither for `.lk`.
  Raw strings use backticks. Quoted regex strings add a string-escaping layer.
- Combine with `and`, `or`, `not` and parentheses. Negate a nested match
  when the source means “no matching header.” Looking for a header whose
  value differs would also accept a response with both values.
  [CenQL operators](https://docs.censys.com/docs/censys-query-language)
  · [Regex grammar](https://docs.censys.com/docs/platform-regex-cenql)

Plum `port:8443 AND http_favicon_mmhash:-12345` requires one service to match
both conditions.

```text
host.services:(port=8443 and endpoints.http.favicons.hash_shodan=-12345)
```

Plum `http_headval:x-example.bg:"Acme/"` requires the value prefix on the
named response header.

```text
host.services.endpoints.http.headers:(key=~"(?i)^x-example$" and value=~"(?i)^Acme/")
```

The converter warns about regex access, indexing limits and differences in
title or certificate text. A lone endpoint exclusion applies across all
endpoints on the selected service, which can miss a service with mixed
responses. A favicon URL has no verified path-only comparison in the
converter, so a rule that requires its path produces a warning.
