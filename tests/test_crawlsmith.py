#!/usr/bin/env python

import asyncio
import gzip
import ssl
import warnings

from click.testing import CliRunner

import crawlsmith.crawlsmith as crawlsmith_module
from crawlsmith import cli
from crawlsmith.crawlsmith import (
    ERROR_TYPE_BLOCKED,
    ERROR_TYPE_HTTP_403,
    ERROR_TYPE_HTTP_429,
    BlockDetector,
    CurlCffiScraper,
    FetchResult,
    _classify_exception,
    _classify_status,
    _convert_html_to_markdown,
    _extract_response_text,
    _header_map,
    _is_gzip_payload,
    _looks_like_spa_shell,
    _looks_like_xml_document,
    _normalize_github_blob_url,
)
from crawlsmith.security import _FetchPolicy, _SecureTransport


class DummyResponse:
    def __init__(self, *, content=None, text=None, headers=None):
        self.content = content
        self.text = text
        self.headers = headers or {}


class DummyCurlError(Exception):
    pass


def use_fake_transport(scraper, fake_get):
    """Adapt legacy response fakes to the bounded async transport."""

    async def resolve_fake_host(host, port):
        return ["93.184.216.34"]

    class StreamResponse:
        def __init__(self, response):
            self.status_code = response.status_code
            self.headers = response.headers
            self.body = getattr(response, "content", None)
            if self.body is None:
                self.body = getattr(response, "text", "").encode("utf-8")
            self.body = (
                self.body.encode("utf-8") if isinstance(self.body, str) else self.body
            )

        async def aiter_content(self):
            if self.body:
                yield self.body

    class FakeSession:
        async def request(self, method, url, **kwargs):
            return StreamResponse(fake_get(url, **kwargs))

        async def aclose(self):
            pass

    scraper._request.secure_transport = _SecureTransport(
        _FetchPolicy(),
        secure=False,
        resolver=resolve_fake_host,
        session_factory=lambda **kwargs: FakeSession(),
    )


def test_impersonation_defaults_to_curl_chrome_alias_and_accepts_profiles():
    assert CurlCffiScraper()._request.impersonate == "chrome"
    assert CurlCffiScraper(impersonate="chrome")._request.impersonate == "chrome"
    assert CurlCffiScraper(impersonate="chrome120")._request.impersonate == "chrome120"
    assert CurlCffiScraper(impersonate="safari")._request.impersonate == "safari"
    assert CurlCffiScraper(impersonate="firefox")._request.impersonate == "firefox"
    assert CurlCffiScraper(impersonate=None)._request.impersonate is None


def test_fetch_result_to_dict_preserves_fields():
    result = FetchResult(
        ok=True,
        url="https://example.com",
        status=200,
        content="payload",
        markdown=None,
        metadata=None,
        content_length=7,
        markdown_length=0,
    )

    # New secure-http-fetch fields are additive; original fields must be
    # preserved exactly in to_dict().
    expected = {
        "ok": True,
        "url": "https://example.com",
        "status": 200,
        "content": "payload",
        "markdown": None,
        "metadata": None,
        "error_type": None,
        "error": None,
        "via_proxy": False,
        "proxy_url": None,
        "content_length": 7,
        "markdown_length": 0,
        "is_blocked": False,
    }
    result_dict = result.to_dict()
    for key, value in expected.items():
        assert result_dict[key] == value


def test_fetch_result_binary_body_is_opt_in_for_diagnostics():
    result = FetchResult(ok=True, url="https://example.com", content_bytes=b"\x00pdf")
    assert "content_bytes" not in result.to_dict()
    assert result.to_dict(include_content_bytes=True)["content_bytes"] == b"\x00pdf"
    assert "pdf" not in repr(result)


def test_error_code_is_derived_and_present_for_failed_results():
    result = FetchResult(
        ok=False,
        url="https://example.com",
        error_type="HTTP_5XX",
        status=503,
    )
    assert result.error_code == "HTTP_503"
    assert result.to_dict()["error_code"] == "HTTP_503"
    assert FetchResult(ok=False, url="https://example.com").error_code == "UNKNOWN"
    assert (
        FetchResult(
            ok=False,
            url="https://example.com",
            error_type="SECURITY",
            security_block_reason="PRIVATE_NETWORK",
        ).error_code
        == "PRIVATE_NETWORK"
    )


def test_classify_status_maps_http_families():
    assert _classify_status(403) == ERROR_TYPE_HTTP_403
    assert _classify_status(429) == ERROR_TYPE_HTTP_429
    assert _classify_status(404) == crawlsmith_module.ERROR_TYPE_HTTP_4XX
    assert _classify_status(503) == crawlsmith_module.ERROR_TYPE_HTTP_5XX
    assert _classify_status(302) == crawlsmith_module.ERROR_TYPE_UNKNOWN


def test_block_detector_flags_known_interstitial():
    response_text = "<html><title>Attention Required! | Cloudflare</title></html>"

    assert BlockDetector.is_blocked(response_text, 200) is True
    assert BlockDetector.get_block_reason(response_text) is not None


def test_block_detector_does_not_flag_xml_feeds():
    response_text = (
        """<?xml version="1.0"?><rss><channel><title>Feed</title></channel></rss>"""
    )

    assert BlockDetector.is_blocked(response_text, 200) is False


def test_block_detector_handles_empty_and_soft_signals():
    assert BlockDetector.is_blocked("", 403) is False
    assert BlockDetector.is_blocked("", None) is False
    assert BlockDetector.is_blocked("<html>cf-turnstile</html>", 520) is False
    assert BlockDetector.is_blocked("<html>cf-turnstile</html>", 200) is True
    assert BlockDetector.get_block_reason("") is None
    assert BlockDetector.get_block_reason("<html><body>plain</body></html>") is None


def test_extract_response_text_decompresses_gzip_payloads():
    payload = gzip.compress(b"compressed text")
    response = DummyResponse(
        content=payload,
        headers={"content-type": "application/x-gzip"},
    )

    assert (
        _extract_response_text(response, "https://example.com/feed.xml.gz")
        == "compressed text"
    )


def test_extract_response_text_handles_bytearray_plain_bytes_and_empty():
    bytearray_response = DummyResponse(content=bytearray(b"plain text"), headers={})
    bytes_response = DummyResponse(content=b"plain bytes", headers={})
    empty_response = DummyResponse(content=None, text=None, headers={})

    assert (
        _extract_response_text(bytearray_response, "https://example.com")
        == "plain text"
    )
    assert (
        _extract_response_text(bytes_response, "https://example.com") == "plain bytes"
    )
    assert _extract_response_text(empty_response, "https://example.com") == ""


def test_extract_response_text_falls_back_when_invalid_gzip():
    response = DummyResponse(
        content=b"\x1f\x8bnot-really-gzip",
        text="fallback text",
        headers={"content-type": "application/x-gzip"},
    )

    assert (
        _extract_response_text(response, "https://example.com/file.gz")
        == "fallback text"
    )


def test_helper_gzip_detection_covers_content_type_and_extension():
    assert (
        _is_gzip_payload(
            "https://example.com/file",
            {"content-type": "application/gzip"},
            b"payload",
        )
        is True
    )
    assert (
        _is_gzip_payload(
            "https://example.com/file.gz",
            {},
            b"payload",
        )
        is True
    )


def test_convert_html_to_markdown_extracts_readable_text():
    html = (
        "<html><body><h1>Title</h1><p>Hello <strong>world</strong>.</p></body></html>"
    )

    markdown = _convert_html_to_markdown(html)

    assert "# Title" in markdown
    assert "Hello **world**." in markdown


def test_convert_html_to_markdown_adds_frontmatter_fallbacks(monkeypatch):
    html = "<html><body><p>Body</p></body></html>"
    captured = {}

    class FakeOptions:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    def fake_html_to_markdown(content, options):
        assert content == html
        assert options is not None
        return "---\n---\nBody"

    monkeypatch.setattr(crawlsmith_module, "DomdownOptions", FakeOptions)
    monkeypatch.setattr(crawlsmith_module, "html_to_markdown", fake_html_to_markdown)

    markdown = _convert_html_to_markdown(
        html,
        base_url="https://t.me/SBUkr/17916",
    )

    assert markdown == "---\n---\nBody"
    assert captured["base_url"] == "https://t.me/SBUkr/17916"
    assert captured["frontmatter_opts"] == {
        "canonical_url": "https://t.me/SBUkr/17916",
        "source": "https://t.me/SBUkr/17916",
    }
    assert captured["emit_frontmatter"] is True
    assert captured["extract_metadata"] is True


def test_convert_html_to_markdown_falls_back_when_domdown_raises(monkeypatch):
    html = "<html><body><h1>Title</h1><p>Body</p></body></html>"

    def fake_html_to_markdown(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(crawlsmith_module, "html_to_markdown", fake_html_to_markdown)
    markdown = _convert_html_to_markdown(html)

    assert "# Title" in markdown
    assert "Body" in markdown


def test_convert_html_to_markdown_skips_xml_warning_path():
    xml = """<?xml version="1.0"?><rss><channel><title>Feed Title</title></channel></rss>"""
    original = crawlsmith_module.html_to_markdown

    def should_not_be_called(*args, **kwargs):
        raise AssertionError("markdownify should not be called for XML content")

    crawlsmith_module.html_to_markdown = should_not_be_called

    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            markdown = _convert_html_to_markdown(xml)
    finally:
        crawlsmith_module.html_to_markdown = original

    assert "Feed Title" in markdown
    assert caught == []


def test_looks_like_spa_shell_detects_common_shells():
    shell = """
    <!DOCTYPE html>
    <html lang="en">
      <body>
        <noscript>
          <strong>We're sorry but the website doesn't work properly without JavaScript enabled.</strong>
        </noscript>
        <div id="app"></div>
      </body>
    </html>
    """

    assert _looks_like_spa_shell(shell) is True
    assert _looks_like_spa_shell("<html><body><h1>Hello</h1></body></html>") is False


def test_normalize_github_blob_url_maps_to_raw():
    assert _normalize_github_blob_url(
        "https://github.com/PaloAltoNetworks/"
        "Unit42-timely-threat-intel/blob/main/README.md"
    ) == (
        "https://raw.githubusercontent.com/PaloAltoNetworks/"
        "Unit42-timely-threat-intel/main/README.md"
    )
    assert _normalize_github_blob_url(
        "https://example.com/PaloAltoNetworks/"
        "Unit42-timely-threat-intel/blob/main/README.md"
    ) == (
        "https://example.com/PaloAltoNetworks/"
        "Unit42-timely-threat-intel/blob/main/README.md"
    )


def test_helper_functions_cover_headers_gzip_and_xml():
    response = DummyResponse(headers={"Content-Type": "text/plain", "X-Test": 1})
    headers = _header_map(response)

    assert headers == {"content-type": "text/plain", "x-test": "1"}
    assert (
        _is_gzip_payload(
            "https://example.com",
            {"content-disposition": "attachment; filename=data.gz"},
            b"abc",
        )
        is True
    )
    assert _looks_like_xml_document("<?xml version='1.0'?><feed></feed>") is True
    assert _looks_like_xml_document("<html></html>") is False


def test_extract_page_identifiers_and_api_normalization():
    assert crawlsmith_module._extract_page_identifiers(
        "https://example.com/items/foo/bar"
    ) == ["bar"]
    assert (
        crawlsmith_module._normalize_api_candidate_url(
            "/api/cve/",
            "https://example.com/items?id=ABC-123",
        )
        == "https://example.com/api/cve/ABC-123"
    )


def test_json_to_markdown_handles_invalid_and_scalar_json():
    assert "```text" in crawlsmith_module._json_to_markdown("{")
    scalar = crawlsmith_module._json_to_markdown("123")
    assert "123" in scalar


def test_extract_metadata_collects_document_social_and_http_fields():
    html = """
    <html lang="en">
      <head>
        <title>Example Title</title>
        <meta name="description" content="Example description" />
        <meta name="author" content="Alice" />
        <meta name="keywords" content="security,news" />
        <meta property="og:title" content="OG Title" />
        <meta property="og:image" content="https://example.com/og.png" />
        <meta name="twitter:card" content="summary_large_image"/>
        <meta name="twitter:title" content="Twitter Title" />
        <link rel="canonical" href="https://example.com/post" />
      </head>
      <body><h1>Title</h1></body>
    </html>
    """
    response = DummyResponse(
        headers={
            "content-type": "text/html; charset=utf-8",
            "server": "example",
        }
    )

    metadata = crawlsmith_module._extract_metadata(
        response,
        html,
        requested_url="https://example.com/source",
        final_url="https://example.com/post",
        status=200,
    )

    assert metadata["document"]["title"] == "Example Title"
    assert metadata["document"]["description"] == "Example description"
    assert metadata["document"]["author"] == "Alice"
    assert metadata["document"]["canonical_url"] == "https://example.com/post"
    assert metadata["document"]["lang"] == "en"
    assert metadata["open_graph"]["title"] == "OG Title"
    assert metadata["open_graph"]["image"] == "https://example.com/og.png"
    assert metadata["twitter"]["card"] == "summary_large_image"
    assert metadata["twitter"]["title"] == "Twitter Title"
    assert metadata["http"]["status"] == 200
    assert metadata["http"]["final_url"] == "https://example.com/post"
    assert metadata["http"]["requested_url"] == "https://example.com/source"
    assert metadata["http"]["headers"]["content-type"] == "text/html; charset=utf-8"


def test_extract_metadata_ignores_empty_meta_content():
    html = """
    <html>
      <head>
        <meta name="description" content="" />
        <meta property="og:title" content="" />
        <meta name="twitter:title" content="" />
      </head>
    </html>
    """

    metadata = crawlsmith_module._extract_metadata(
        DummyResponse(headers={"content-type": "text/html"}),
        html,
        requested_url="https://example.com/source",
        final_url=None,
        status=200,
    )

    assert metadata["document"] == {}
    assert metadata["open_graph"] == {}
    assert metadata["twitter"] == {}


def test_fetch_discovers_json_api_from_spa_shell(monkeypatch):
    class HtmlResponse:
        status_code = 200
        url = "https://www.cve.org/cverecord?id=CVE-2026-12958"
        headers = {"content-type": "text/html; charset=utf-8"}
        content = (
            b'<!DOCTYPE html><html lang="en"><body><noscript>'
            b"We're sorry but the website doesn't work properly without JavaScript enabled."
            b'</noscript><div id="app"></div><script type="module" src="/assets/index.js"></script></body></html>'
        )
        text = content.decode("utf-8")

    class JsResponse:
        status_code = 200
        url = "https://www.cve.org/assets/index.js"
        headers = {"content-type": "application/javascript"}
        content = (
            b"const apiBase='https://cveawg.mitre.org/api/cve/';"
            b"const search='https://cveawg.mitre.org/restapiv1/search';"
        )
        text = content.decode("utf-8")

    class ApiResponse:
        status_code = 200
        url = "https://cveawg.mitre.org/api/cve/CVE-2026-12958"
        headers = {"content-type": "application/json"}
        content = (
            b'{"cveMetadata":{"cveId":"CVE-2026-12958","state":"PUBLISHED"},'
            b'"containers":{"cna":{"title":"Arbitrary file write",'
            b'"descriptions":[{"lang":"en","value":"CVE description."}]}}}'
        )
        text = content.decode("utf-8")

    def fake_get(url, **kwargs):
        if url == "https://www.cve.org/cverecord?id=CVE-2026-12958":
            return HtmlResponse()
        if url == "https://www.cve.org/assets/index.js":
            return JsResponse()
        if url == "https://cveawg.mitre.org/api/cve/CVE-2026-12958":
            return ApiResponse()
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )

    scraper = CurlCffiScraper()
    use_fake_transport(scraper, fake_get)
    result = asyncio.run(
        scraper.fetch("https://www.cve.org/cverecord?id=CVE-2026-12958")
    )

    assert result.ok is True
    assert result.content is not None
    assert "CVE-2026-12958" in result.content
    assert "Arbitrary file write" in result.markdown
    assert result.metadata["discovery"]["type"] == "spa_api"
    assert (
        result.metadata["discovery"]["candidate_url"]
        == "https://cveawg.mitre.org/api/cve/CVE-2026-12958"
    )


def test_discover_spa_data_handles_failures_and_returns_none(monkeypatch):
    class HtmlResponse:
        status_code = 200
        url = "https://example.com/page"
        headers = {"content-type": "text/html; charset=utf-8"}
        content = (
            b'<html><body><script src="/one.js"></script>'
            b'<script src="/two.js"></script></body></html>'
        )
        text = content.decode("utf-8")

    class JsResponse:
        status_code = 200
        url = "https://example.com/one.js"
        headers = {"content-type": "application/javascript"}
        content = (
            b"const a = '/api/'; const b = '/api/';"
            b"const c = 'https://example.com/api/';"
        )
        text = content.decode("utf-8")

    class TextResponse:
        status_code = 200
        url = "https://example.com/api/ABC-123"
        headers = {"content-type": "text/html"}
        content = b"<html><body>not json</body></html>"
        text = content.decode("utf-8")

    class JsonResponse:
        status_code = 200
        url = "https://example.com/api/ABC-123"
        headers = {"content-type": "application/json"}
        content = b'{"id":"ABC-123"}'
        text = content.decode("utf-8")

    def fake_get(url, **kwargs):
        if url == "https://example.com/one.js":
            raise DummyCurlError("boom")
        if url == "https://example.com/two.js":
            return JsResponse()
        if url == "https://example.com/api/ABC-123":
            return TextResponse()
        if url == "https://example.com/api/ABC-123/":
            return TextResponse()
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )
    scraper = CurlCffiScraper()
    use_fake_transport(scraper, fake_get)
    result = asyncio.run(
        scraper._request._discover_spa_data(
            page_url="https://example.com/page?id=ABC-123",
            html=HtmlResponse().text,
            proxy=None,
            proxy_url=None,
        )
    )

    assert result is None


def test_fetch_normalizes_github_blob_url_before_request(monkeypatch):
    class Response:
        status_code = 200
        url = (
            "https://raw.githubusercontent.com/PaloAltoNetworks/"
            "Unit42-timely-threat-intel/main/README.md"
        )
        headers = {"content-type": "text/plain; charset=utf-8"}
        content = b"# Title\n\nBody"
        text = content.decode("utf-8")

    expected = (
        "https://raw.githubusercontent.com/PaloAltoNetworks/"
        "Unit42-timely-threat-intel/main/README.md"
    )

    def fake_get(url, **kwargs):
        assert url == expected
        return Response()

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )

    scraper = CurlCffiScraper()
    use_fake_transport(scraper, fake_get)
    result = asyncio.run(
        scraper.fetch(
            "https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/README.md"
        )
    )

    assert result.ok is True
    assert result.url == (
        "https://github.com/PaloAltoNetworks/"
        "Unit42-timely-threat-intel/blob/main/README.md"
    )
    assert result.metadata["http"]["requested_url"] == result.url
    assert result.metadata["http"]["final_url"] == expected


def test_extract_metadata_tolerates_parser_failure(monkeypatch):
    class BrokenParser:
        document = {}
        open_graph = {}
        twitter = {}

        def feed(self, html):
            raise ValueError("boom")

    monkeypatch.setattr(crawlsmith_module, "_MetadataHTMLParser", BrokenParser)

    metadata = crawlsmith_module._extract_metadata(
        DummyResponse(headers={}),
        "<html></html>",
        requested_url="https://example.com/source",
        final_url=None,
        status=200,
    )

    assert metadata["http"]["final_url"] == "https://example.com/source"


def test_cli_help_renders():
    runner = CliRunner()

    result = runner.invoke(cli.main, ["fetch", "--help"])

    assert result.exit_code == 0
    assert "URL to fetch" in result.output
    assert "default: chrome" in result.output


def test_cli_without_url_prints_help():
    runner = CliRunner()

    result = runner.invoke(cli.main, ["fetch"])

    assert result.exit_code == 0
    assert "URL to fetch" in result.output


def test_cli_prints_json_and_optional_content(monkeypatch):
    class FakeScraper:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        async def fetch(self, url):
            return FetchResult(
                ok=True,
                url=url,
                status=200,
                content="body",
                markdown="body",
                metadata={"http": {"status": 200}},
            )

    monkeypatch.setattr(cli, "CurlCffiScraper", FakeScraper)
    runner = CliRunner()

    result = runner.invoke(
        cli.main, ["fetch", "https://example.com", "--print-content"]
    )

    assert result.exit_code == 0
    assert '"status": 200' in result.output
    assert "body" in result.output


def test_cli_returns_non_zero_for_failed_fetch(monkeypatch):
    captured = {}

    class FakeScraper:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def fetch(self, url):
            return FetchResult(ok=False, url=url, error_type="CONNECTION", error="nope")

    monkeypatch.setattr(cli, "CurlCffiScraper", FakeScraper)
    runner = CliRunner()

    result = runner.invoke(cli.main, ["fetch", "https://example.com"])

    assert result.exit_code == 1
    assert captured["impersonate"] == "chrome"


def test_library_exports_public_api():
    from inspect import signature

    import crawlsmith
    from crawlsmith import CurlCffiScraper, FetchResult

    assert CurlCffiScraper is not None
    assert FetchResult is not None
    assert crawlsmith.__all__ == ["CurlCffiScraper", "FetchResult"]
    assert not hasattr(crawlsmith, "FetchPolicy")
    assert not hasattr(crawlsmith, "SecureTransport")
    assert signature(CurlCffiScraper).parameters["impersonate"].default == "chrome"
    assert list(signature(CurlCffiScraper).parameters) == [
        "proxies",
        "impersonate",
        "verify",
        "min_content_length",
        "connect_timeout",
        "read_timeout",
        "secure",
        "max_response_bytes",
        "max_decompressed_bytes",
        "max_redirects",
    ]


def test_error_type_blocked_constant_is_publicly_usable():
    assert ERROR_TYPE_BLOCKED == "BLOCKED"


def test_fetch_returns_markdown_by_default(monkeypatch):
    class Response:
        status_code = 200
        url = "https://example.com/final"
        headers = {"content-type": "text/html; charset=utf-8"}
        content = b"<html><body><h1>Title</h1><p>Hello <strong>world</strong>.</p></body></html>"
        text = "<html><body><h1>Title</h1><p>Hello <strong>world</strong>.</p></body></html>"

    def fake_get(*args, **kwargs):
        return Response()

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )

    scraper = CurlCffiScraper()
    use_fake_transport(scraper, fake_get)
    result = asyncio.run(scraper.fetch("https://example.com"))

    assert result.ok is True
    assert result.content is not None
    assert result.markdown is not None
    assert result.metadata is not None
    assert result.metadata["http"]["status"] == 200
    assert result.metadata["http"]["final_url"] == "https://example.com"
    assert "# Title" in result.markdown


def test_scraper_does_not_expose_fetch_markdown_alias():
    scraper = CurlCffiScraper()

    assert not hasattr(scraper, "fetch_markdown")
    assert not hasattr(scraper, "stealth_request")


def test_fetch_handles_missing_dependency(monkeypatch):
    monkeypatch.setattr(crawlsmith_module, "curl_requests", None)

    scraper = CurlCffiScraper()
    result = asyncio.run(scraper.fetch("https://example.com"))

    assert result.ok is False
    assert result.error == "curl_cffi is not installed"


def test_classify_exception_branches(monkeypatch):
    timeout_error = _classify_exception(asyncio.TimeoutError())
    unknown_error = _classify_exception(RuntimeError("boom"))

    monkeypatch.setattr(crawlsmith_module, "_CURL_INVALID_URL", DummyCurlError)
    monkeypatch.setattr(crawlsmith_module, "_CURL_SSL_ERROR", DummyCurlError)
    monkeypatch.setattr(crawlsmith_module, "_CURL_PROXY_ERROR", DummyCurlError)
    monkeypatch.setattr(crawlsmith_module, "_CURL_CONNECTION_ERROR", DummyCurlError)
    monkeypatch.setattr(crawlsmith_module, "_CURL_REQUESTS_ERROR", (DummyCurlError,))

    invalid_url = _classify_exception(DummyCurlError("invalid"))
    ssl_error = _classify_exception(ssl.SSLError("ssl"))

    assert timeout_error == (crawlsmith_module.ERROR_TYPE_TIMEOUT, "Request timed out")
    assert unknown_error == (crawlsmith_module.ERROR_TYPE_UNKNOWN, "Unknown error")
    assert invalid_url == (crawlsmith_module.ERROR_TYPE_INVALID_URL, "Invalid URL")
    assert ssl_error == (crawlsmith_module.ERROR_TYPE_SSL, "TLS/SSL error")


def test_fetch_handles_blocked_http_error_and_exception_paths(monkeypatch):
    class BlockedResponse:
        status_code = 403
        url = "https://example.com/final"
        headers = {"content-type": "text/html"}
        content = b"<html><title>Access Denied</title></html>"
        text = "<html><title>Access Denied</title></html>"

    class ErrorResponse:
        status_code = 503
        url = "https://example.com/final"
        headers = {"content-type": "text/html"}
        content = b"<html><body>down</body></html>"
        text = "<html><body>down</body></html>"

    responses = [BlockedResponse(), ErrorResponse()]

    def fake_get(*args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )

    scraper = CurlCffiScraper()
    use_fake_transport(scraper, fake_get)
    blocked = asyncio.run(scraper.fetch("https://example.com/blocked"))
    errored = asyncio.run(scraper.fetch("https://example.com/error"))

    assert blocked.error_type == crawlsmith_module.ERROR_TYPE_BLOCKED
    assert blocked.is_blocked is True
    assert errored.error_type == crawlsmith_module.ERROR_TYPE_HTTP_5XX

    def raising_get(*args, **kwargs):
        raise DummyCurlError("boom")

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(raising_get)})(),
    )
    monkeypatch.setattr(
        crawlsmith_module,
        "_classify_exception",
        lambda exc: (crawlsmith_module.ERROR_TYPE_CONNECTION, "HTTP client error"),
    )

    exception_result = asyncio.run(scraper.fetch("https://example.com/exception"))

    assert exception_result.ok is False
    assert exception_result.error == "HTTP client error"


def test_fetch_with_proxies_returns_non_retryable_result(monkeypatch):
    class Response:
        def __init__(self, status_code, text, url="https://example.com/final"):
            self.status_code = status_code
            self.text = text
            self.content = text.encode("utf-8")
            self.headers = {"content-type": "text/html; charset=utf-8"}
            self.url = url

    responses = [
        Response(200, "<html><body>short</body></html>"),
        Response(404, "<html><body>missing</body></html>"),
        Response(404, "<html><body>missing</body></html>"),
    ]

    def fake_get(*args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )
    monkeypatch.setattr(crawlsmith_module.random, "shuffle", lambda items: None)

    short_scraper = CurlCffiScraper(
        proxies=["p1", "p2"], min_content_length=100, secure=False
    )
    use_fake_transport(short_scraper, fake_get)
    short_result = asyncio.run(short_scraper.fetch("https://example.com/short"))

    non_retryable_scraper = CurlCffiScraper(proxies=["p1", "p2"], secure=False)
    use_fake_transport(non_retryable_scraper, fake_get)
    non_retryable_result = asyncio.run(
        non_retryable_scraper.fetch("https://example.com/missing")
    )

    assert short_result.status == 404
    assert short_result.proxy_url == "p2"
    assert non_retryable_result.status == 404


def test_fetch_with_proxies_returns_last_result_when_all_attempts_fail(monkeypatch):
    class Response:
        def __init__(self, status_code, text, url="https://example.com/final"):
            self.status_code = status_code
            self.text = text
            self.content = text.encode("utf-8")
            self.headers = {"content-type": "text/html; charset=utf-8"}
            self.url = url

    responses = [
        Response(500, "<html><body>server-1</body></html>"),
        Response(500, "<html><body>server-2</body></html>"),
    ]

    def fake_get(*args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )
    monkeypatch.setattr(crawlsmith_module.random, "shuffle", lambda items: None)

    scraper = CurlCffiScraper(proxies=["p1", "p2"], secure=False)
    use_fake_transport(scraper, fake_get)
    result = asyncio.run(scraper.fetch("https://example.com/server"))

    assert result.status == 500
    assert result.proxy_url == "p2"


def test_extract_response_text_handles_multi_member_gzip():
    payload = gzip.compress(b"part one ") + gzip.compress(b"part two")
    response = DummyResponse(content=payload, headers={})

    assert (
        _extract_response_text(response, "https://example.com") == "part one part two"
    )


def test_extract_response_text_refuses_gzip_bomb(monkeypatch):
    monkeypatch.setattr(crawlsmith_module, "MAX_DECOMPRESSED_BYTES", 1024)
    response = DummyResponse(
        content=gzip.compress(b"A" * 4096), text="fallback text", headers={}
    )

    assert _extract_response_text(response, "https://example.com") == "fallback text"


def test_regexes_on_hostile_bodies_run_in_linear_time():
    import time

    hostile_bodies = [
        "window.location.href=" * 20000,
        "document.cookie=" * 20000,
        "<" * 400000,
        "<link " * 60000,
    ]
    for body in hostile_bodies:
        start = time.perf_counter()
        BlockDetector.is_blocked(body, 200)
        crawlsmith_module._extract_script_urls_from_html(body, "https://example.com")
        _looks_like_spa_shell(body)
        # Quadratic versions took minutes on these inputs.
        assert time.perf_counter() - start < 2, body[:30]


def test_discover_spa_data_caps_candidate_requests(monkeypatch):
    requested = []
    html = '<script src="/a.js"></script>' + "".join(
        f"https://host{i}.example/x " for i in range(500)
    )

    def fake_get(url, **kwargs):
        requested.append(url)
        raise DummyCurlError("down")

    monkeypatch.setattr(
        crawlsmith_module,
        "curl_requests",
        type("Requests", (), {"get": staticmethod(fake_get)})(),
    )
    scraper = CurlCffiScraper(secure=False)
    use_fake_transport(scraper, fake_get)
    result = asyncio.run(
        scraper._request._discover_spa_data(
            page_url="https://example.com/page",
            html=html,
            proxy=None,
            proxy_url=None,
        )
    )

    assert result is None
    # 1 script fetch + capped candidate fetches.
    assert len(requested) == 1 + crawlsmith_module.MAX_DISCOVERY_CANDIDATES
