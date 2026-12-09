![Crawlsmith banner](banner.png)

# Crawlsmith

Crawlsmith is a lightweight, async-first Python library for secure-by-default
web fetching. It uses `curl_cffi` for Chrome impersonation without requiring
an external browser, and returns page content, Markdown, and metadata.

## Features

- Async-first `CurlCffiScraper` API and structured `FetchResult`
- Chrome impersonation by default, provided by `curl_cffi` without an external
  browser
- SSRF protection enabled by default, including DNS pinning and redirect and
  discovery validation
- Bounded response downloads and decompression
- Optional proxy rotation in compatibility mode
- Markdown conversion and document, Open Graph, Twitter, and HTTP metadata
- Detection and classification of common anti-bot interstitials
- Command-line interface for fetching and inspecting pages

## Installation

```bash
pip install crawlsmith
```

Requirements:

- Python `>=3.11.5,<3.15` (CI tests Python 3.11–3.14).
- `click>=8.1`
- `curl_cffi>=0.17.1`
- `domdown>=0.3.11`

## Quick Start

```python
import asyncio

from crawlsmith import CurlCffiScraper


async def main() -> None:
    scraper = CurlCffiScraper()
    result = await scraper.fetch("https://example.com")

    if not result.ok:
        print(result.error_type, result.error)
        return

    print("Status:", result.status)
    print("Final URL:", result.final_url)
    print("Markdown:", (result.markdown or "")[:300])
    print("Title:", (result.metadata or {}).get("document", {}).get("title"))


asyncio.run(main())
```

Ordinary request and response failures are returned as `FetchResult` values.
Invalid or incompatible constructor options, such as combining `secure=True`
with explicit proxies or `verify=False`, raise `ValueError`; an invalid type
for `secure` raises `TypeError`.

## Browser Impersonation

The default profile is the generic `chrome` alias. You can select a generic
browser family, a concrete profile supported by your installed `curl_cffi`, or
disable impersonation with `None`:

```python
scraper = CurlCffiScraper()  # chrome
firefox_scraper = CurlCffiScraper(impersonate="firefox")
safari_scraper = CurlCffiScraper(impersonate="safari")
specific_scraper = CurlCffiScraper(impersonate="chrome120")
plain_scraper = CurlCffiScraper(impersonate=None)
```

`curl_cffi` also supports other generic targets, including Edge, Android
Chrome, iOS Safari, Safari beta, and Tor. Available aliases and versioned
profiles depend on the installed `curl_cffi` release; see its
[impersonation target documentation](https://curl-cffi.readthedocs.io/en/stable/impersonate/targets.html).
Crawlsmith does not maintain a browser-version catalog or generate its own
fingerprints.

The same selected profile is used for the initial request, redirects, and
discovery requests. `None` skips browser impersonation and uses the ordinary
`curl_cffi` request behavior.

## Proxies

Secure mode (`secure=True`, the default) rejects explicitly configured proxies
and ignores proxy environment variables. This keeps destination resolution
and DNS pinning local to the validated request. To use proxies, opt into
compatibility mode explicitly:

```python
async def fetch_with_proxy():
    scraper = CurlCffiScraper(
        proxies=["http://proxy.example:8080"],
        secure=False,
    )
    return await scraper.fetch("https://example.com")
```

Compatibility mode honors environment proxies when no explicit proxy is
selected. It delegates target name resolution to libcurl or the proxy and does
not perform SSRF address validation or DNS pinning. Crawlsmith rotates through
up to three unique explicit proxy entries and stops at the first successful
response that meets `min_content_length` (HTTP 404 and 410 stop retries).

`FetchResult.via_proxy` and `proxy_url` describe an explicitly selected proxy;
they do not report an environment proxy.

## Security and Resource Limits

With `secure=True`, Crawlsmith accepts only HTTP and HTTPS URLs without URL
credentials. It blocks loopback, private, link-local, multicast, unspecified,
and reserved IP destinations, including IPv4-mapped IPv6 addresses. It
validates the initial URL, each redirect, and URLs requested during supported
JavaScript app-shell discovery, then pins DNS to the validated addresses for
the connection. TLS certificate verification is enabled and cannot be disabled
in this mode.

The bounded transport applies these limits to each HTTP response, including
redirect and discovery responses:

- At most 10 MiB of transferred response-body bytes per response.
- At most 50 MiB of decoded body bytes per response.
- At most five redirects for a fetched URL.
- One total deadline per fetch, including DNS lookup, connection, response
  transfer, redirects, and app-shell discovery. The default is 20 seconds
  (`connect_timeout=5` plus `read_timeout=15`).

The byte limits are per response, not an aggregate budget across a page,
redirects, or discovery requests. App-shell discovery also inspects at most
three script responses and requests at most 20 distinct candidate API URLs;
these requests share the fetch deadline and transport policy. Gzip and deflate
are decoded incrementally. Brotli and Zstandard response encodings are
rejected. Exceeding a byte limit does not return a successful partial result.

`secure=False` is a compatibility mode for trusted private services and proxy
use. It disables destination validation and DNS pinning, but retains HTTP/HTTPS
scheme restrictions, manual redirect handling, response limits, and the total
deadline. It allows URL credentials and permits `verify=False`; TLS
verification remains enabled unless explicitly disabled. Do not use this mode
for untrusted URLs.

These controls reduce SSRF risk; they are not a guarantee against every network
or resolver configuration. They do not replace outbound network controls, and
they do not bound all CPU or memory used by HTML parsing, Markdown conversion,
or metadata extraction.

## Errors

Common `error_type` values include:

- `TIMEOUT`, `DNS`, `CONNECTION`, `SSL`, and `INVALID_URL` for request failures.
- `SECURITY` when Crawlsmith's transport policy blocks a request, redirect, or
  response. `security_block_reason` provides a machine-readable reason, such
  as `PRIVATE_NETWORK`, `PROXY_NOT_ALLOWED`, or `RESPONSE_TOO_LARGE`.
- `BLOCKED` when the response classifier detects a CAPTCHA or anti-bot
  challenge. Detection is heuristic. Ordinary HTTP 403 and 429 responses use
  `HTTP_403` and `HTTP_429`, with `is_blocked` false unless their body also
  matches the challenge detector.
  This classifies a received response; it is distinct from a `SECURITY` policy
  block.
- `HTTP_4XX` and `HTTP_5XX` for other HTTP status failures, and `UNKNOWN` for
  otherwise unclassified failures.

`error_code` is a derived, stable identifier for a failed result. It uses
`security_block_reason` for transport policy blocks, `BLOCKED` for detected
challenges, the specific HTTP status where available (for example `HTTP_503`),
or `error_type` for transport failures. It is `None` when `ok` is true. Every
failed result has a non-empty `error_code`, including `UNKNOWN` when no better
detail is available. `error` is human-readable only; applications should use
`error_code`, `error_type`, `status`, and `security_block_reason` for logic.

`ok` is true for any completed 2xx response. A 204 has no representation, and
a 206 response is partial by definition; both return `ok=True` with `content`,
`content_bytes`, and `markdown` set to `None`. Other successful 2xx responses
return their complete body. `truncated` means a configured download or
decompression limit stopped the response; it is not a general marker for all
invalid or incomplete bodies. Failed results never expose `content_bytes` as a
valid complete body.

See [INGESTRA_ERROR_CONTRACT.md](INGESTRA_ERROR_CONTRACT.md) for the complete
consumer contract, error table, examples, and known limitations.

## CLI

Fetch a page; the command prints the result as JSON:

```bash
crawlsmith fetch https://example.com
```

Print Markdown or select a concrete impersonation profile:

```bash
crawlsmith fetch --url https://example.com --print-markdown
crawlsmith fetch --url https://example.com --impersonate chrome120
```

Print the response body or use a proxy. Proxy use requires explicitly opting
out of secure transport:

```bash
crawlsmith fetch --url https://example.com --print-content
crawlsmith fetch --url https://example.com \
  --proxy http://proxy.example:8080 \
  --insecure-transport
```

The CLI uses `chrome` by default. `--insecure` disables TLS verification and is
incompatible with secure transport by itself. To use it, explicitly disable
transport protection as well:

```bash
crawlsmith fetch --url https://example.com --insecure --insecure-transport
```

Proxy options also require `--insecure-transport`. The CLI's `--timeout` option
sets `read_timeout`; the default `connect_timeout` remains five seconds.

Show command help:

```bash
crawlsmith --help
crawlsmith fetch --help
```

The fetch command exits with code `0` when the result succeeds and `1` when it
returns an unsuccessful result.

## API Reference

### `CurlCffiScraper`

```python
from typing import Optional


class CurlCffiScraper:
    def __init__(
        self,
        proxies: Optional[list[str]] = None,
        impersonate: Optional[str] = "chrome",
        verify: bool = True,
        min_content_length: int = 5000,
        connect_timeout: int = 5,
        read_timeout: int = 15,
        secure: bool = True,
        max_response_bytes: int = 10 * 1024 * 1024,
        max_decompressed_bytes: int = 50 * 1024 * 1024,
        max_redirects: int = 5,
    ) -> None: ...
```

- `proxies`: optional proxy URLs, tried in shuffled order; requires
  `secure=False`.
- `impersonate`: a `curl_cffi` alias or supported concrete profile; defaults
  to `chrome`. `None` disables impersonation.
- `verify`: verify TLS certificates; defaults to `True`. `False` requires
  `secure=False`.
- `min_content_length`: minimum response-body length in bytes required for a
  proxy attempt to count as successful; defaults to 5000.
- `connect_timeout`: connection timeout in seconds; defaults to 5.
- `read_timeout`: per-response read timeout and part of the total fetch
  deadline; defaults to 15 seconds.
- `secure`: enable destination validation, DNS pinning, and the secure-mode
  proxy/TLS restrictions; defaults to `True`. `secure=False` opts out of SSRF
  protection while retaining the transport resource limits.
- `max_response_bytes`: maximum transferred body size; defaults to 10 MiB.
- `max_decompressed_bytes`: maximum body size after decompression; defaults to
  50 MiB.
- `max_redirects`: maximum redirects followed; defaults to 5. All three values
  must be positive integers and remain enforced with `secure=False`.

The total fetch deadline is `connect_timeout + read_timeout`. Constructor
combinations that conflict with secure mode raise an exception; Crawlsmith does
not silently change modes.

### `FetchResult`

`fetch(url)` returns a `FetchResult`. Its public fields are:

| Field | Meaning |
| --- | --- |
| `ok` | Whether the fetch produced a successful result. |
| `url` | URL supplied to `fetch`. |
| `status` | HTTP status code, when a response was received. |
| `content` | Decoded response text for a successful page fetch; otherwise usually `None`. |
| `content_bytes` | Exact decompressed response body bytes, before charset decoding; `None` unless a complete successful HTTP body was returned. Omitted from `repr` and `to_dict()` by default; use `to_dict(include_content_bytes=True)` to include it. |
| `markdown` | Markdown converted from a successful HTML response; otherwise usually `None`. |
| `metadata` | Extracted document, Open Graph, Twitter, and HTTP metadata when available. |
| `error_type` | Normalized error category; `None` when no error was reported. |
| `error` | Human-readable error summary; `None` when no error was reported. |
| `error_code` | Derived stable specific code for a failed result; `None` on success. |
| `via_proxy` | Whether this attempt used a proxy explicitly selected through `proxies`. Environment proxies are not reported here. |
| `proxy_url` | Explicit proxy selected for the final attempt, if any. |
| `content_length` | Byte length of the returned body after decompression. |
| `markdown_length` | Character length of the returned Markdown text. |
| `is_blocked` | Whether the response body was heuristically classified as a challenge. |
| `requested_url` | Original URL passed to the transport. |
| `final_url` | URL of the final response, when available. |
| `mime_type` | Content-Type value from the final response, when available. |
| `bytes_received` | Transferred response-body bytes reported by the transport; not decompressed bytes or an aggregate across discovery. It remains at its default in synthesized SPA discovery results. |
| `redirect_count` | Number of redirects followed by the transport, when available. |
| `redirect_chain` | URLs visited by the transport, in order, when available. |
| `truncated` | Whether a configured byte limit stopped the response. Such a result is failed and has no valid `content_bytes`. |
| `security_block_reason` | Machine-readable reason when a security policy blocked the operation; otherwise `None`. |
| `elapsed_ms` | Elapsed transport time in milliseconds, when available. |

Use `result.to_dict()` to get a dictionary containing these fields.

When a page is replaced with data from SPA discovery, transport-only fields
such as `final_url`, `mime_type`, redirect details, and `elapsed_ms` may retain
their default values; the discovered response URL is available in
`metadata["http"]["final_url"]`.

## Migration from 0.3.0

- Python 3.10 is no longer supported; the minimum is Python 3.11.5.
- Minimum dependencies are now `curl_cffi>=0.17.1` and `domdown>=0.3.11`
  (`click>=8.1` remains required).
- Impersonation now uses the generic `chrome` alias by default instead of
  selecting profiles randomly. Explicit aliases and supported profiles remain
  available.
- Destination validation, DNS pinning, redirect validation, and response
  limits are enabled by default. Private and reserved destinations are blocked.
- Explicit proxies and `verify=False` cannot be combined with the default
  secure mode; pass `secure=False` to opt into compatibility behavior.

## Support

- [Crawlsmith on GitHub](https://github.com/juanmcristobal/crawlsmith)
- [Domdown on GitHub](https://github.com/juanmcristobal/domdown)
- [curl_cffi documentation](https://curl-cffi.readthedocs.io/)
- [Support the project](https://buymeacoffee.com/juanmcristobal)
- [LinkedIn](https://www.linkedin.com/in/jmcristobal/)
