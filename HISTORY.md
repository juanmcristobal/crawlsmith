# History


## 0.5.2 (2026-12-09)

* Improve transport and content-decoding test coverage so all tox environments,
  including the 95% coverage gate, pass consistently


## 0.5.1 (2026-12-09)

* Add derived `FetchResult.error_code` and include it in `to_dict()`
* Distinguish DNS resolution failures from SSRF policy blocks
* Classify ordinary HTTP 403/429 separately from heuristically detected
  challenges; keep `BLOCKED` for detected challenges
* Preserve HTTP status on body processing errors and define consistent 2xx
  semantics, including no exposed body for 204 and partial 206 responses
* Document the consumer contract in `INGESTRA_ERROR_CONTRACT.md`


## 0.5.0 (2026-12-09)

* Expose complete decompressed response bodies as `FetchResult.content_bytes`;
  keep binary payloads out of `repr` and default dictionary serialization
* Allow configuring downloaded and decompressed response limits and redirect
  count through `CurlCffiScraper`, retaining the existing defaults

## 0.4.0 (2026-12-09)

* Enable SSRF protection, DNS pinning, validated redirects/discovery, bounded
  streaming downloads, and TLS verification by default
* Add `secure=False` as an explicit compatibility option for proxy and private
  destination use; resource limits remain active
* Keep the scraper configuration small and use its connection and read timeout
  options as the single source for the total fetch deadline
* **Behavior change from 0.3.0:** private/reserved destinations are blocked by
  default; explicit proxies and `verify=False` require `secure=False`.
  Environment proxies are ignored in secure mode; TLS verification remains on
  by default
* Pin all validated addresses for one host/port in a single `CURLOPT_RESOLVE`
  entry; enforce proxy/TLS restrictions again inside the secure transport
* Bound decompression incrementally, support concatenated gzip members, and
  reject truncated or malformed encoded responses
* Refresh dependency floors and development tooling; remove obsolete
  `pytest-runner` configuration and the incorrect universal-wheel setting;
  align isort with Black so repeated `make lint` runs are stable
* Replace random browser profile selection with `curl_cffi`'s generic `chrome`
  alias by default; retain generic aliases and concrete profiles. An explicit
  `impersonate=None` delegates to curl_cffi without browser impersonation
* Temporarily support Python 3.11.5–3.14; defer Python 3.15 until its test
  environment is stable.
* **Behavior change from 0.3.0:** require Python 3.11.5+ (Python 3.10 is
  end-of-life); require `click>=8.1`, `curl_cffi>=0.17.1`, and
  `domdown>=0.3.11`


## 0.3.0 (2026-10-27)

* Cap gzip decompression at 50 MB and SPA API discovery at 20 requests
* Fix quadratic regexes in block detection and script URL extraction
* Document SSRF/egress considerations in README
* Require `domdown>=0.3.7`, `curl_cffi>=0.15`; relax `click` to `>=8.1,<9`
* Update dev dependencies with known vulnerabilities


## 0.2.2 (2026-07-01)

* Detect SPA shells and discover JSON APIs from linked bundles
* Normalize GitHub `blob` URLs to `raw.githubusercontent.com` before fetching


## 0.2.1 (2026-06-30)

* Bump `domdown` to `0.3.1`
* Add `frontmatter_opts` fallbacks for `canonical_url` and `source`


## 0.2.0 (2026-06-04)

* Switch from `markdownify` to [`domdown`](https://github.com/juanmcristobal/domdown) for HTML-to-Markdown conversion
  - YAML frontmatter with extracted metadata (title, author, tags, etc.)
  - Article body extraction and image/table/code block preservation
* Add `--print-markdown` CLI flag for printing Markdown output
* Restructure CLI: `@click.group()` with `fetch` subcommand
* Add `markdown_length` field to `FetchResult`
* Update README examples to use `crawlsmith fetch --url ...`
* Update tests for CLI and [`domdown`](https://github.com/juanmcristobal/domdown) changes


## 0.1.0 (2026-04-07)

* First release.
