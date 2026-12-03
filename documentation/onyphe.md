# ONYPHE

Choose an OQL **category** before translating fields. `category:datascan`
selects application-service observations. `category:ctiscan` uses a different
schema and exposes additional fields. A category change also changes the
set of observations searched. [Datascan schema](https://search.onyphe.io/docs/data-models/datascan-vulnscan-riskscan)
· [Ctiscan schema](https://search.onyphe.io/docs/data-models/ctiscan)

## Fields by category

| Plum evidence | Datascan | Ctiscan or conversion limit |
| --- | --- | --- |
| `ip`, `port`, `service` | `ip`, `port`, `protocol` | `transport` in Datascan describes TCP or UDP. Verify the vocabulary when translating an application protocol. |
| `http_favicon_mmhash`, `http_favicon_md5` | `app.favicon.imagemmh3`, `app.favicon.imagemd5` | `favicon.data.mmh3`, `favicon.data.md5`. Preserve the algorithm and the sign of the MMH3 value. |
| `http_favicon_sha256`, `http_favicon_path` | `app.favicon.url` contains the retrieval URL | Ctiscan documents `favicon.data.sha256` and `favicon.url`. A path comparison must account for the URL's scheme and authority. |
| `http_title` | `app.http.title` is full-text | `html.title.raw` is the Ctiscan exact field, `html.title.text` the analyzed field. Check scanner redirect text when comparing to Plum. |
| `http_header`, `http_headval` | `app.http.header.name`, `app.http.header.value` | Datascan documents an array of nested header objects. Independent name and value filters can select different entries. Emit a pair only with verified same-entry syntax. |
| `http_server`, `http_etag` | Values of the corresponding HTTP headers | Ctiscan documents `http.header.server` and `http.header.etag` for direct field comparisons. |
| `http_cookiename` | Derived from a `Set-Cookie` response entry | Ctiscan describes `http.header.cookie` as the HTTP Cookie header. Translating a response cookie-name test requires evidence from `Set-Cookie`. |
| `banner` | `data` searches collected response text | This is an analyzed field. A phrase search cannot guarantee a literal prefix or whole-banner match. |
| `x509_subject_cn`, `x509_issuer_cn`, `x509_san` | `subject.commonname`, `issuer.commonname`, `subject.altname` | A full Plum issuer or subject DN needs all constituent attributes in the correct serialization. |
| `x509_md5`, `x509_sha1`, `x509_sha256` | `fingerprint.md5`, `fingerprint.sha1`, `fingerprint.sha256` | Certificate fingerprints. The favicon fields refer to a separate object. |

## OQL syntax

- Write `field:value` and quote values containing spaces. OQL field names are
  lowercase and values are case-insensitive. Most Datascan fields use exact
  values. Exceptions include `data` and `app.http.title`.
- Adjacent filters mean AND. Prefix a filter with `!` for exclusion and
  each alternative with `?` for OR. ONYPHE documents OR from Lion Views.
- OQLv2 supports parenthesized condition groups on eligible plans. Preserve
  the spaces inside `( ... )`. For prefix or substring on an exact field,
  `-wildcard:field,value*` or `-wildcard:field,*value*` can express the
  boundary when the literal has no wildcard metacharacters. Confirm function
  access. Regex functions also require an eligible plan and an exact field.
  [OQL grammar, examples and plan limits](https://search.onyphe.io/docs/onyphe-query-language)

| Plum rule fragment | OQL example |
| --- | --- |
| `port:8443 AND http_favicon_mmhash:-12345` | `category:datascan port:8443 app.favicon.imagemmh3:-12345` |
| `(port:80 OR port:443) AND http_header:x-example` | `category:datascan ( ?port:80 ?port:443 ) app.http.header.name:x-example` (OQLv2) |
| `http_title.bg:"Example Portal"` | `category:ctiscan -wildcard:html.title.raw,"Example Portal*"` targets a parsed title prefix. Review Plum's title representation before claiming equivalence. |

The converter uses one category throughout each query. It prefers Ctiscan
for evidence such as favicon SHA-256, exact titles and named Server or ETag
values. If Ctiscan cannot produce a query, it tries Datascan. Warnings
identify category-specific omissions, subscription requirements and
comparisons on analyzed text. A generic name/value header condition requires
same-entry matching. An OR group containing a negated alternative requires a
verified spelling for that combination. The converter reports these limits.
