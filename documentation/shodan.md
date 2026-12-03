# Shodan

Shodan searches one service banner at a time. An unqualified word searches the
banner's `data`. Named filters select indexed properties. A JSON property
visible in a banner needs a documented search filter before a converter can
emit it. [Search syntax](https://book.shodan.io/getting-started/query-syntax/)
· [Filter catalogue](https://www.shodan.io/search/filters)

## Fields used by detection rules

| Plum evidence | Shodan spelling | Conversion notes |
| --- | --- | --- |
| `port` | `port:8443` | Numeric service port. |
| `http_favicon_mmhash` | `http.favicon.hash:-12345` | Signed decimal Shodan-compatible favicon hash. Preserve the sign. |
| `http_favicon_md5`, `http_favicon_sha256`, `http_favicon_path` | No corresponding favicon filter in the public catalogue | A digest alone cannot be converted to another algorithm. |
| `http_title` | `http.title:"Example Portal"` | Title search. Quoting a phrase does not establish case-insensitive whole-title equality, prefix or arbitrary substring semantics. Plum can append redirect text to the title. |
| `banner` | `"Example Service"` | Searches indexed banner text. Tokenization matters for punctuation and short fragments. |
| `http_header`, `http_headval`, `http_server`, `http_etag`, `http_cookiename` | Banner text can contain HTTP headers | A phrase such as `"Server: Example"` cannot guarantee a particular header name, value boundary or cookie name. |
| `x509_subject_cn`, `x509_issuer_cn` | `ssl.cert.subject.cn`, `ssl.cert.issuer.cn` | Filters select the named CN. Verify the required text operator before treating a match as equivalent. |
| `x509_subject`, `x509_issuer`, `x509_san` | No verified whole-DN or typed SAN equivalent here | A CN is only one part of a distinguished name. |
| IP and network scope | `ip`, `net`, `hostname`, `domain` | Preserve the origin of a DNS name. Plum can derive names during certificate enrichment. |

Other useful filters include `http.status`, `http.html`, `has_ssl`,
`ssl.version`, `product` and `version`. Shodan also indexes computed values
such as `http.title_hash`, `http.server_hash`, `http.headers_hash` and
`http.html_hash`. Each describes a particular input and algorithm. A server
hash cannot express a server-name prefix. [Filter reference](https://www.shodan.io/search/filters)
· [Shodan hash utility](https://book.shodan.io/command-line-tools/shodan-hash/)

## Query syntax

| Intent | Example | Behavior |
| --- | --- | --- |
| All filters | `port:8443 http.favicon.hash:-12345` | A space joins filters with AND. Keep the colon adjacent to its value. |
| Alternatives in one field | `port:80,443` | Comma-separated values are alternatives. |
| Exclusion | `port:8443 -http.status:404` | A leading minus excludes a filter. A minus after the colon belongs to a signed value. |
| Alternatives across fields | `(port:80 http.status:200) OR (port:443 http.status:301)` | Use uppercase operators and explicit groups. Shodan gives OR higher precedence than implicit AND. Its book documents Corporate or Enterprise access for boolean operators on filters or phrases. |

For example, Plum `port:8443 AND http_favicon_mmhash:-12345` can be written
as `port:8443 http.favicon.hash:-12345`. Adding `AND http_title.bg:Example`
introduces a prefix requirement. Emitting `http.title:Example` would change
that condition. [Plum query syntax](https://github.com/D4-project/Plum-Antibodies/blob/main/documentation/query-syntax.md)
· [Shodan boolean syntax](https://book.shodan.io/getting-started/query-syntax/)
· [Exclusion example](https://help.shodan.io/mastery/property-hashes)

The API lists filters at `GET /shodan/host/search/filters` and parses a query
at `GET /shodan/host/search/tokens`. The latter can check how quoting and
negation were interpreted without retrieving matching banners.
[Shodan API reference](https://developer.shodan.io/api)
