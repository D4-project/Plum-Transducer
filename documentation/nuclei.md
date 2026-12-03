# Nuclei

The output is a YAML **detection template**. A matcher evaluates evidence
from the response to a particular request. A Plum rule evaluates a stored
scanner observation. Differences in URL, redirect policy, protocol and
scanner parsing can change what a matcher sees.
[HTTP requests](https://docs.projectdiscovery.io/templates/protocols/http/basic-http)
· [Template and protocol fields](https://github.com/projectdiscovery/nuclei/blob/dev/SYNTAX-REFERENCE.md)

## Fields and matcher parts

| Plum evidence | Nuclei input | Conversion notes |
| --- | --- | --- |
| `http_header`, `http_headval`, `http_server`, `http_etag` | HTTP `part: header` or a named DSL header such as `server` | Anchor a regex at the header-name boundary. Presence includes an empty header value. Named DSL fields use lowercase and replace hyphens with underscores. |
| `http_cookiename` | One `Set-Cookie` header line | Bind to the cookie name preceding the first equals sign. Searching the whole line can match a cookie value or attribute. |
| `http_title` | `type: xpath` on HTTP `part: body` | Scope to the HTML title element. Account for text normalization, case and Plum's possible redirect annotation. |
| `http_favicon_md5`, `http_favicon_sha256` | DSL `md5(body)` or `sha256(body)` on the icon response | Compare the computed hex digest to the source value. This requires the response containing the icon bytes. |
| `http_favicon_mmhash` | DSL `mmh3(base64_py(body))` on the icon response | For Shodan-style MMH3, the Base64 line breaks are part of the hash input. The helper returns a string, so compare to a quoted signed decimal value. |
| `http_favicon_path` | Icon URL identified by the page or scanner | Preserve how the source discovered the path. Fetching a fixed `/favicon.ico` can miss icons declared elsewhere. |
| `x509_subject_cn`, `x509_issuer_cn`, `x509_san` | `ssl:` response parts `subject_cn`, `issuer_cn`, `subject_an` | Preserve which certificate and alternative name the source tested. For full DNs, check the serialization of `subject_dn` or `issuer_dn`. |
| `port`, `service`, `banner` | Input port and protocol-specific observation | An HTTP template sees an HTTP response. Other banners require a suitable protocol and comparable bytes. A default port cannot establish a service identity. |

Other HTTP inputs include `status_code`, `body`, `all_headers` and `raw`.
Available matcher types include `status`, `size`, `word`, `regex`, `binary`,
`dsl` and `xpath`. [Matchers and response parts](https://docs.projectdiscovery.io/templates/reference/matchers)
· [DSL helper functions and return types](https://docs.projectdiscovery.io/templates/reference/helper-functions)

## Logic and example

`condition` combines alternatives within a matcher. `matchers-condition`
combines matchers on a request. Both default to OR. Use `negative: true`
to invert a matcher. In a regex over a header block, `(?im)` enables
case-insensitive matching and line anchors. Escape the Plum literal before
inserting it into a regex. DSL permits grouped boolean expressions with
`&&`, `||` and `!`. [Matcher conditions](https://docs.projectdiscovery.io/templates/reference/matchers)

This template illustrates Plum `http_headval:x-example.bg:"Acme/"` on the
response to the input URL. Its prefix starts at the beginning of the named
header's value, allowing HTTP whitespace after the colon.

```yaml
id: plum-example-header
info:
  name: Detect the example response header
  author: plum-transducer
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: regex
        part: header
        regex:
          - '(?im)^x-example:[ \t]*acme/'
```

For compound rules, keep the evidence attached to its response. A title
and an icon digest usually require different response bodies. When the icon
location or request sequence cannot be derived, the library should return
a warning identifying the unresolved predicate. Template validation checks
syntax. Positive and negative fixtures are needed to check the detection.

## Converter behavior

`plum-tranducer -in rule.yaml -type nuclei` writes one informational
template to stdout. The library returns the same YAML in `result.artifact`.
Warnings identify each predicate affected by a change in evidence.

| Evidence | Generated behavior |
| --- | --- |
| HTTP header names, named values and cookie names | GET the supplied URL without following redirects. Match complete header lines. An empty value satisfies a presence test. |
| HTML title | Match the parsed title element on the page. A scanner redirect annotation can differ. |
| Favicon MD5, SHA-256 or signed MMH3 | GET `{{RootURL}}/favicon.ico` and hash a nonempty HTTP 200 body. An icon discovered at another URL can be missed. A required path predicate or negated icon digest produces a warning and omits that branch. |
| Certificate subject and issuer CN or DN | Match the leaf certificate on the input host and port. SNI and DN serialization can change the observed value. Missing-field behavior prevents translating a negated certificate predicate. SANs and other unmapped fields also generate warnings. |
| Compound expressions | For page AND icon evidence, use the page response for title and headers and the second response for the digest. A required combination of TLS and HTTP observations is omitted with a warning. Usable OR alternatives remain in the template. |

The test suite validates representative templates and replays positive and
near-miss HTTP recordings when the Nuclei executable is available. The
page-and-icon matcher uses Nuclei's indexed response fields.
[HTTP request conditions](https://docs.projectdiscovery.io/templates/protocols/http/basic-http#request-condition)
