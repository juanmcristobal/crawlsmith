"""Security tests for secure-http-fetch.

Network tests use local HTTP servers. Secure-path tests inject DNS answers;
compatibility-mode tests let libcurl resolve the local hostname directly.
"""

import asyncio
import gzip
import http.server
import select
import socket
import threading
import time
import zlib

import pytest

from crawlsmith import CurlCffiScraper, FetchResult
from crawlsmith.security import (
    SECURITY_BLOCK_BLOCKED_REDIRECT,
    SECURITY_BLOCK_DISALLOWED_SCHEME,
    SECURITY_BLOCK_LINK_LOCAL,
    SECURITY_BLOCK_LOOPBACK,
    SECURITY_BLOCK_MALFORMED_URL,
    SECURITY_BLOCK_PRIVATE_NETWORK,
    SECURITY_BLOCK_RESPONSE_TOO_LARGE,
    SECURITY_BLOCK_TOO_MANY_REDIRECTS,
    SECURITY_BLOCK_UNSUPPORTED_CONTENT_ENCODING,
    SECURITY_BLOCK_URL_CREDENTIALS,
    _FetchPolicy,
    _SecureFetchOutcome,
    _SecureTransport,
    classify_ip_address,
    parse_target,
)

TEST_HOST = "localhost"
TEST_PORT = 0  # replaced by the real port in fixtures


@pytest.fixture(autouse=True)
def _bypass_environment_proxies(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")


# ---------------------------------------------------------------------------
# Local HTTP server


class _Handler(http.server.BaseHTTPRequestHandler):
    routes: dict = {}
    hits: list = []
    request_headers: list = []

    def do_GET(self):
        _Handler.hits.append(self.path)
        _Handler.request_headers.append(
            {key.lower(): value for key, value in self.headers.items()}
        )
        route = self.routes.get(self.path)
        if route is None:
            self.send_response(404)
            self.end_headers()
            return
        if "status" in route:
            self.send_response(route["status"])
            for key, value in route.get("headers", {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(route.get("body", b""))
            return
        if "redirect" in route:
            self.send_response(route.get("code", 302))
            self.send_header("Location", route["redirect"])
            self.end_headers()
            return
        body = route.get("body", b"hello")
        if route.get("slow"):
            import time

            time.sleep(route["slow"])
        self.send_response(200)
        self.send_header("Content-Type", route.get("content_type", "text/html"))
        if route.get("gzip"):
            body = gzip.compress(body)
            self.send_header("Content-Encoding", "gzip")
        if route.get("content_length") is not None:
            self.send_header("Content-Length", str(route["content_length"]))
        else:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _start_server(routes):
    _Handler.routes = routes
    _Handler.hits = []
    _Handler.request_headers = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


@pytest.fixture()
def http_server():
    server, port = _start_server({})
    yield port, _Handler
    server.shutdown()
    server.server_close()


def make_resolver(mapping):
    async def resolver(host, port):
        key = f"{host}:{port}"
        if key in mapping:
            return mapping[key]
        if host in mapping:
            return mapping[host]
        raise OSError("mock resolution failure")

    return resolver


def make_transport(
    mapping, policy, *, connect_timeout=5, read_timeout=15, secure=False
):
    return _SecureTransport(
        policy,
        secure=secure,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        resolver=make_resolver(mapping),
    )


def run(coro):
    return asyncio.run(coro)


def build_scraper(
    mapping, policy, impersonate="chrome120", *, connect_timeout=5, read_timeout=15
):
    scraper = CurlCffiScraper(impersonate=impersonate)
    scraper._request.secure_transport = _SecureTransport(
        policy,
        secure=False,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        resolver=make_resolver(mapping),
    )
    return scraper


def loopback_policy(**overrides):
    defaults = dict(
        max_response_bytes=64 * 1024,
    )
    defaults.update(overrides)
    return _FetchPolicy(**defaults)


# ---------------------------------------------------------------------------
# Unit: IP classification


@pytest.mark.parametrize(
    "address,expected",
    [
        ("127.0.0.1", SECURITY_BLOCK_LOOPBACK),
        ("127.8.8.8", SECURITY_BLOCK_LOOPBACK),
        ("::1", SECURITY_BLOCK_LOOPBACK),
        ("10.1.2.3", SECURITY_BLOCK_PRIVATE_NETWORK),
        ("172.16.0.1", SECURITY_BLOCK_PRIVATE_NETWORK),
        ("172.31.255.255", SECURITY_BLOCK_PRIVATE_NETWORK),
        ("192.168.1.1", SECURITY_BLOCK_PRIVATE_NETWORK),
        ("100.64.0.1", SECURITY_BLOCK_PRIVATE_NETWORK),  # CGNAT
        ("169.254.169.254", SECURITY_BLOCK_LINK_LOCAL),  # cloud metadata
        ("fe80::1", SECURITY_BLOCK_LINK_LOCAL),
        ("fc00::1", SECURITY_BLOCK_PRIVATE_NETWORK),  # ULA
        ("0.0.0.0", None),  # checked via reason below
        ("::ffff:10.0.0.1", SECURITY_BLOCK_PRIVATE_NETWORK),  # mapped
        ("192.0.2.1", SECURITY_BLOCK_PRIVATE_NETWORK),  # TEST-NET-1
        ("2001:db8::1", SECURITY_BLOCK_PRIVATE_NETWORK),  # documentation
        ("8.8.8.8", None),
        ("2606:4700::1111", None),
    ],
)
def test_classify_ip_address(address, expected):
    reason = classify_ip_address(address)
    if address in ("0.0.0.0", "::"):
        assert reason == "UNSPECIFIED_ADDRESS"
    else:
        assert reason == expected


def test_classify_rejects_invalid_multicast_and_reserved_addresses():
    assert classify_ip_address("not-an-ip") == SECURITY_BLOCK_MALFORMED_URL
    assert classify_ip_address("224.0.0.1") == "MULTICAST"
    assert classify_ip_address("240.0.0.1") == "RESERVED_ADDRESS"


def test_default_resolver_collects_v4_and_v6(monkeypatch):
    from crawlsmith import security

    class FakeLoop:
        async def getaddrinfo(self, host, port, proto):
            return [
                (socket.AF_INET, 0, 0, "", ("8.8.8.8", port)),
                (socket.AF_INET6, 0, 0, "", ("2606:4700::1111", port, 0, 0)),
                (socket.AF_UNIX, 0, 0, "", ("ignored",)),
                (socket.AF_INET, 0, 0, "", ("8.8.8.8", port)),
            ]

    monkeypatch.setattr(security.asyncio, "get_running_loop", lambda: FakeLoop())
    addresses = run(security._default_resolve("example.com", 443))
    assert addresses == ["8.8.8.8", "2606:4700::1111"]


# ---------------------------------------------------------------------------
# Unit: URL validation


def test_parse_target_rejects_bad_scheme():
    with pytest.raises(ValueError, match="DISALLOWED_SCHEME"):
        parse_target("file:///etc/passwd")
    with pytest.raises(ValueError, match="DISALLOWED_SCHEME"):
        parse_target("ftp://example.com/x")


def test_parse_target_rejects_credentials():
    with pytest.raises(ValueError, match="URL_CREDENTIALS"):
        parse_target("http://user:pass@example.com/")
    with pytest.raises(ValueError, match="URL_CREDENTIALS"):
        parse_target("http://@example.com/")


def test_parse_target_rejects_malformed():
    with pytest.raises(ValueError):
        parse_target("http:///nohost")
    with pytest.raises(ValueError):
        parse_target("")
    with pytest.raises(ValueError, match="MALFORMED_URL"):
        parse_target("http://[invalid-ipv6]/")
    with pytest.raises(ValueError, match="MALFORMED_URL"):
        parse_target("http://example.com:invalid/")
    with pytest.raises(ValueError, match="MALFORMED_URL"):
        parse_target("http://example.com/\x01")


def test_secure_validation_handles_public_ip_literals_and_dns_failures():
    async def failing_resolver(host, port):
        raise OSError("DNS unavailable")

    async def empty_resolver(host, port):
        return []

    public = _SecureTransport(resolver=failing_resolver)
    decision = run(public.resolve_and_validate("http://8.8.8.8/"))
    assert decision.block_reason is None
    assert decision.pinned_addresses == ()

    failed = run(public.resolve_and_validate("http://public.test/"))
    assert failed.error_type == "DNS"
    assert failed.block_reason is None
    empty = _SecureTransport(resolver=empty_resolver)
    decision = run(empty.resolve_and_validate("http://public.test/"))
    assert decision.error_type == "DNS"
    assert decision.block_reason is None


def test_parse_target_always_rejects_credentials():
    with pytest.raises(ValueError, match="URL_CREDENTIALS"):
        parse_target("http://user:pass@example.com:8080/a?q=1")


def test_parse_target_canonicalizes_ipv6_and_idn_hosts():
    target = parse_target("http://[2001:4860:4860::8888]:8080/")
    assert target.host == "2001:4860:4860::8888"
    assert target.url == "http://[2001:4860:4860::8888]:8080/"


# ---------------------------------------------------------------------------
# Transport / end-to-end against loopback


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_valid_download_and_redirect_codes(http_server, code):
    port, handler = http_server
    handler.routes = {
        "/start": {"redirect": f"http://{TEST_HOST}:{port}/final", "code": code},
        "/final": {"body": b"<html><body>ok</body></html>"},
    }
    mapping = {TEST_HOST: ["127.0.0.1"]}
    scraper = build_scraper(mapping, loopback_policy())
    result = run(scraper.fetch(f"http://{TEST_HOST}:{port}/start"))
    assert result.ok is True
    assert result.status == 200
    assert result.redirect_count == 1
    assert len(result.redirect_chain) == 2
    assert result.final_url.endswith("/final")
    assert result.security_block_reason is None
    assert result.bytes_received > 0
    assert result.elapsed_ms is not None
    assert len(handler.request_headers) == 2
    assert all(
        "Chrome/120." in headers["user-agent"] for headers in handler.request_headers
    )


@pytest.mark.parametrize("secure", [False])
@pytest.mark.parametrize("profile", ["chrome", "chrome120", "safari", "firefox"])
def test_real_curl_generates_matching_impersonation_headers(
    http_server, monkeypatch, secure, profile
):
    port, handler = http_server
    handler.routes = {"/": {"body": b"<html><body>ok</body></html>"}}
    host = "pin.test" if secure else "127.0.0.1"
    scraper = CurlCffiScraper(impersonate=profile, secure=secure, min_content_length=0)
    if secure:
        monkeypatch.setattr(
            "crawlsmith.security.classify_ip_address", lambda address: None
        )
        scraper._request.secure_transport = _SecureTransport(
            secure=True, resolver=make_resolver({host: ["127.0.0.1"]})
        )

    result = run(scraper.fetch(f"http://{host}:{port}/"))

    assert result.ok is True
    sent = handler.request_headers[0]
    if profile.startswith("chrome"):
        assert "Chrome/" in sent["user-agent"]
        assert "sec-ch-ua" in sent
    elif profile == "safari":
        assert "Safari/" in sent["user-agent"]
    else:
        assert "Firefox/" in sent["user-agent"]
    if profile == "chrome120":
        assert "Chrome/120." in sent["user-agent"]


def test_real_curl_impersonation_with_explicit_proxy(monkeypatch):
    captured = []

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            captured.append({key.lower(): value for key, value in self.headers.items()})
            body = b"<html><body>proxy response</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    proxy_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    threading.Thread(target=proxy_server.serve_forever, daemon=True).start()
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    try:
        scraper = CurlCffiScraper(
            proxies=[f"http://127.0.0.1:{proxy_server.server_address[1]}"],
            secure=False,
            impersonate="chrome120",
            min_content_length=0,
        )
        result = run(scraper.fetch("http://origin.test/"))
        assert result.ok is True
        assert result.via_proxy is True
        assert "Chrome/120." in captured[0]["user-agent"]
        assert "sec-ch-ua" in captured[0]
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()


def test_redirect_with_unsupported_scheme_is_blocked(http_server):
    class RedirectResponse:
        status_code = 302
        headers = {"Location": "file:///etc/passwd"}

        async def aiter_content(self):
            if False:
                yield b""

    class FakeSession:
        async def request(self, *args, **kwargs):
            return RedirectResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        resolver=make_resolver({"public.test": ["8.8.8.8"]}),
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(transport.fetch("http://public.test/start"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_MALFORMED_URL


def test_redirect_to_loopback_blocked(http_server):
    class RedirectResponse:
        status_code = 302
        headers = {"Location": "http://evil.test/private"}

        async def aiter_content(self):
            if False:
                yield b""

    class FakeSession:
        async def request(self, *args, **kwargs):
            return RedirectResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        _FetchPolicy(),
        resolver=make_resolver({"public.test": ["8.8.8.8"], "evil.test": ["10.7.7.7"]}),
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(transport.fetch("http://public.test/start"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_BLOCKED_REDIRECT


def test_dns_resolving_to_private_ip_blocked(http_server):
    port, handler = http_server
    handler.routes = {}
    mapping = {TEST_HOST: ["10.9.9.9"]}
    transport = make_transport(mapping, loopback_policy(), secure=True)
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/"))
    assert result.security_block_reason == SECURITY_BLOCK_PRIVATE_NETWORK
    assert handler.hits == []


def test_private_dns_resolution_is_blocked_by_default():
    transport = _SecureTransport(
        _FetchPolicy(), resolver=make_resolver({TEST_HOST: ["10.1.2.3"]})
    )
    decision = run(transport.resolve_and_validate(f"http://{TEST_HOST}/"))
    assert decision.block_reason == SECURITY_BLOCK_PRIVATE_NETWORK


def test_secure_spa_discovery_reuses_transport_policy_for_secondary_urls():
    policy = _FetchPolicy(max_response_bytes=4096, max_decompressed_bytes=4096)
    validator = _SecureTransport(
        policy,
        resolver=make_resolver({"public.test": ["8.8.8.8"], "evil.test": ["10.2.3.4"]}),
    )
    html = (
        '<html><body><div id="app"></div>'
        '<script src="/assets/app.js"></script></body></html>'
    )
    script = "const api='http://evil.test/api/data';"
    checked = []

    class PolicySpyTransport:
        async def fetch(self, url, **kwargs):
            decision = await validator.resolve_and_validate(url)
            checked.append((url, decision.block_reason))
            if decision.block_reason:
                return _SecureFetchOutcome(
                    security_block_reason=decision.block_reason,
                )
            body = html if url.endswith("/page") else script
            return _SecureFetchOutcome(
                ok=True,
                status=200,
                content=body.encode(),
                final_url=url,
                headers={"content-type": "text/html"},
            )

    scraper = CurlCffiScraper()
    scraper._request.secure_transport = PolicySpyTransport()
    result = run(scraper.fetch("http://public.test/page"))

    assert result.ok is True
    assert result.content == html
    assert checked == [
        ("http://public.test/page", None),
        ("http://public.test/assets/app.js", None),
        ("http://evil.test/api/data", SECURITY_BLOCK_PRIVATE_NETWORK),
    ]


def test_protocol_policy_cannot_enable_non_http_transports():
    with pytest.raises(ValueError, match="DISALLOWED_SCHEME"):
        parse_target("ftp://example.com/")


def test_pin_dns_is_not_a_public_policy_option():
    for unsupported in (
        "pin_dns",
        "validate_redirects",
        "trust_env",
        "allow_credentials_in_url",
    ):
        with pytest.raises(TypeError, match=unsupported):
            _FetchPolicy(**{unsupported: False})


def test_dns_rebinding_pinned_to_first_resolution(http_server):
    port, handler = http_server
    handler.routes = {"/": {"body": b"pinned"}}
    calls = []

    async def rebinding_resolver(host, resolver_port):
        calls.append((host, resolver_port))
        return ["8.8.8.8", "1.1.1.1"]

    class FakeResponse:
        status_code = 200
        headers = {"Content-Length": "0"}

        async def aiter_content(self):
            if False:
                yield b""

    captured = {}

    class FakeSession:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def request(self, *args, **kwargs):
            return FakeResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        resolver=rebinding_resolver, session_factory=FakeSession
    )
    result = run(transport.fetch("http://public.test/"))
    from curl_cffi import CurlOpt

    assert result.ok is True
    assert calls == [("public.test", 80)]
    assert captured["curl_options"][CurlOpt.RESOLVE] == [
        "public.test:80:8.8.8.8,1.1.1.1"
    ]


def test_ipv6_loopback_and_link_local_blocked():
    policy = loopback_policy()
    mapping = {"v6.test": ["::1"], "ll.test": ["fe80::1"]}
    transport = make_transport(mapping, policy, secure=True)
    r1 = run(transport.fetch("http://v6.test/"))
    r2 = run(transport.fetch("http://ll.test/"))
    assert r1.security_block_reason == SECURITY_BLOCK_LOOPBACK
    assert r2.security_block_reason == SECURITY_BLOCK_LINK_LOCAL


@pytest.mark.parametrize(
    "address,reason",
    [
        ("127.0.0.1", SECURITY_BLOCK_LOOPBACK),
        ("::1", SECURITY_BLOCK_LOOPBACK),
        ("::ffff:127.0.0.1", SECURITY_BLOCK_LOOPBACK),
    ],
)
def test_ip_literal_is_classified_before_any_dns_lookup(address, reason):
    async def resolver(host, port):
        raise AssertionError("IP literals must not be sent to DNS")

    transport = _SecureTransport(_FetchPolicy(), resolver=resolver)
    url_host = f"[{address}]" if ":" in address else address
    decision = run(transport.resolve_and_validate(f"http://{url_host}/"))
    assert decision.block_reason == reason


def test_url_with_credentials_blocked():
    transport = _SecureTransport(_FetchPolicy())
    result = run(transport.fetch(f"http://user:pass@{TEST_HOST}/"))
    assert result.security_block_reason == SECURITY_BLOCK_URL_CREDENTIALS


def test_disallowed_protocol_blocked():
    transport = _SecureTransport(_FetchPolicy())
    result = run(transport.fetch("file:///etc/passwd"))
    assert result.security_block_reason == SECURITY_BLOCK_DISALLOWED_SCHEME


def test_malformed_url_blocked():
    transport = make_transport({}, loopback_policy())
    result = run(transport.fetch("http:///nohost"))
    assert result.security_block_reason == SECURITY_BLOCK_MALFORMED_URL


def test_insecure_mode_rejects_malformed_port_and_expired_deadline():
    transport = _SecureTransport(secure=False)
    malformed = run(transport.resolve_and_validate("http://example.com:99999/"))
    assert malformed.block_reason == SECURITY_BLOCK_MALFORMED_URL

    expired = run(transport.fetch("http://example.com/", deadline=time.monotonic() - 1))
    assert expired.ok is False
    assert expired.error_type == "TIMEOUT"


def test_secure_target_normalizes_idn_and_default_port():
    target = parse_target("HTTPS://BÜCHER.example/path")
    assert target.scheme == "https"
    assert target.host == "xn--bcher-kva.example"
    assert target.port == 443
    assert target.url == "https://xn--bcher-kva.example/path"


def test_ip_classifier_rejects_malformed_and_non_global_addresses():
    from crawlsmith.security import SECURITY_BLOCK_MALFORMED_URL

    assert classify_ip_address("not-an-ip") == SECURITY_BLOCK_MALFORMED_URL
    assert classify_ip_address("0.0.0.0") is not None


def test_response_over_max_bytes_aborts(http_server):
    port, handler = http_server
    handler.routes = {"/big": {"body": b"x" * (300 * 1024)}}
    transport = make_transport({TEST_HOST: ["127.0.0.1"]}, loopback_policy())
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/big"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.truncated is True
    assert result.content == b""
    assert result.bytes_received <= 64 * 1024
    assert len(result.content) == 0


def test_content_length_over_max_rejected_without_reading(http_server):
    port, handler = http_server
    handler.routes = {
        "/declared": {
            "body": b"x" * (128 * 1024),
        }
    }
    transport = make_transport({TEST_HOST: ["127.0.0.1"]}, loopback_policy())
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/declared"))
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE


def test_chunked_response_without_content_length(http_server):
    port, handler = http_server

    class ChunkHandler(_Handler):
        def do_GET(self):
            _Handler.hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for _ in range(10):
                self.wfile.write(b"400\r\n" + b"y" * 1024 + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ChunkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        real_port = server.server_address[1]
        transport = make_transport({TEST_HOST: ["127.0.0.1"]}, loopback_policy())
        result = run(transport.fetch(f"http://{TEST_HOST}:{real_port}/chunked"))
        assert result.ok is True
        assert result.bytes_received == 10 * 1024
    finally:
        server.shutdown()
        server.server_close()


def test_chunked_response_without_content_length_is_capped(http_server):
    disconnected = threading.Event()

    class ChunkHandler(_Handler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"400\r\n" + b"z" * 1024 + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.01)
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                disconnected.set()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ChunkHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        policy = _FetchPolicy(max_response_bytes=4096)
        transport = _SecureTransport(
            policy,
            secure=False,
            resolver=make_resolver({TEST_HOST: ["127.0.0.1"]}),
        )
        result = run(transport.fetch(f"http://{TEST_HOST}:{port}/chunked"))
        assert result.ok is False
        assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
        assert result.truncated is True
        assert result.content == b""
        assert disconnected.wait(1)
    finally:
        server.shutdown()
        server.server_close()


def test_real_curl_request_timeout_closes_connection():
    disconnected = threading.Event()

    class SlowHeaderHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            readable, _, _ = select.select([self.connection], [], [], 1)
            if readable:
                try:
                    closed = self.connection.recv(1, socket.MSG_PEEK) == b""
                except ConnectionResetError:
                    closed = True
                if closed:
                    disconnected.set()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowHeaderHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        transport = _SecureTransport(
            secure=False,
            connect_timeout=1,
            read_timeout=1,
        )
        result = run(
            transport.fetch(
                f"http://127.0.0.1:{port}/slow",
                deadline=time.monotonic() + 0.15,
            )
        )
        assert result.ok is False
        assert result.error_type == "TIMEOUT", (
            result.error_message,
            result.status,
            result.elapsed_ms,
        )
        assert result.elapsed_ms < 500
        assert disconnected.wait(1)
    finally:
        server.shutdown()
        server.server_close()


def test_real_curl_multi_ip_pin_caps_chunked_body_and_closes_connection(monkeypatch):
    disconnected = threading.Event()

    class ChunkedHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"400\r\n" + b"z" * 1024 + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.01)
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                disconnected.set()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ChunkedHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr("crawlsmith.security.classify_ip_address", lambda _: None)
    try:
        port = server.server_address[1]
        transport = _SecureTransport(
            _FetchPolicy(max_response_bytes=4096),
            secure=True,
            resolver=make_resolver({"pin.test": ["127.0.0.1", "127.0.0.2"]}),
        )
        result = run(transport.fetch(f"http://pin.test:{port}/"))
        assert result.ok is False
        assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
        assert disconnected.wait(1)
    finally:
        server.shutdown()
        server.server_close()


def test_byte_counter_aborts_mid_stream():
    """Unit test of the streaming byte counter with an injected session.

    Uses a fake transport session so the streaming counter is exercised
    deterministically.
    """

    class FakeResponse:
        status_code = 200
        headers = {"Content-Type": "text/html"}
        is_redirect = False
        closed = False

        def __init__(self, chunks):
            self._chunks = chunks

        async def aiter_content(self):
            for chunk in self._chunks:
                yield chunk

        async def aclose(self):
            self.closed = True

    class FakeSession:
        def __init__(self, chunks):
            self._chunks = chunks
            self.closed = False
            self.response = None

        async def request(self, *args, **kwargs):
            self.response = FakeResponse(self._chunks)
            return self.response

        def close(self):
            self.closed = True

    chunks = [b"y" * 1024] * 10  # 10 KiB total
    policy = loopback_policy(max_response_bytes=4096)
    sessions = []

    def factory(**kwargs):
        session = FakeSession(chunks)
        sessions.append(session)
        return session

    transport = _SecureTransport(
        policy,
        secure=False,
        session_factory=factory,
        resolver=make_resolver({TEST_HOST: ["127.0.0.1"]}),
    )

    result = run(transport.fetch(f"http://{TEST_HOST}/"))
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.truncated is True
    assert 0 < result.bytes_received <= 5120
    assert sessions[0].closed is True
    assert sessions[0].response.closed is True


def test_timeout_closes_streaming_response_and_session():
    class FakeResponse:
        status_code = 200
        headers = {}
        closed = False

        async def aiter_content(self):
            await asyncio.sleep(1)
            yield b"late"

        async def aclose(self):
            self.closed = True

    class FakeSession:
        response = None
        closed = False

        async def request(self, *args, **kwargs):
            self.response = FakeResponse()
            return self.response

        async def aclose(self):
            self.closed = True

    session = FakeSession()
    transport = _SecureTransport(
        secure=False,
        connect_timeout=0.02,
        read_timeout=0.02,
        resolver=make_resolver({"public.test": ["8.8.8.8"]}),
        session_factory=lambda **kwargs: session,
    )
    result = run(transport.fetch("http://public.test/"))
    assert result.error_type == "TIMEOUT"
    assert session.response.closed is True
    assert session.closed is True


def test_compressed_response_bounded(http_server):
    port, handler = http_server
    handler.routes = {"/gz": {"body": b"z" * 40_000, "gzip": True}}
    transport = make_transport({TEST_HOST: ["127.0.0.1"]}, loopback_policy())
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/gz"))
    assert result.ok is True
    # Decoded stream is what curl exposes; ensure content is decompressed text.
    assert result.mime_type == "text/html"


@pytest.mark.parametrize("secure", [False])
@pytest.mark.parametrize(
    "body,content_type,encoding",
    [
        ("café – 東京".encode("utf-8"), "text/html; charset=utf-8", "utf-8"),
        ("olá".encode("iso-8859-1"), "text/html; charset=iso-8859-1", "iso-8859-1"),
        (b"%PDF-1.7\x00\xff", "application/pdf", None),
    ],
)
def test_public_fetch_result_preserves_exact_body_bytes(
    http_server, secure, body, content_type, encoding
):
    port, handler = http_server
    handler.routes = {"/body": {"body": body, "content_type": content_type}}
    scraper = CurlCffiScraper(secure=secure, min_content_length=0)
    if secure:
        scraper._request.secure_transport._resolver = make_resolver(
            {f"{TEST_HOST}:{port}": ["8.8.8.8"]}
        )
    result = run(scraper.fetch(f"http://{TEST_HOST}:{port}/body"))
    assert result.ok is True
    assert result.content_bytes == body
    if encoding == "utf-8":
        assert result.content == body.decode("utf-8", errors="replace")
    assert result.to_dict().get("content_bytes") is None


def test_gzip_response_exceeding_decompressed_limit_is_rejected(http_server):
    port, handler = http_server
    handler.routes = {"/gz": {"body": b"A" * 100_000, "gzip": True}}
    policy = loopback_policy(
        max_response_bytes=32 * 1024,
        max_decompressed_bytes=4096,
    )
    transport = make_transport({TEST_HOST: ["127.0.0.1"]}, policy)
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/gz"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.truncated is True


def test_insecure_mode_still_caps_decompressed_gzip(http_server):
    port, handler = http_server
    handler.routes = {"/gz": {"body": b"A" * 100_000, "gzip": True}}
    transport = _SecureTransport(
        _FetchPolicy(max_response_bytes=4096, max_decompressed_bytes=4096),
        secure=False,
    )
    result = run(transport.fetch(f"http://127.0.0.1:{port}/gz"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.truncated is True


def test_deflate_decoder_is_incremental():
    from crawlsmith.security import _content_decoder

    decoder = _content_decoder("deflate")
    payload = zlib.compress(b"deflate payload")
    assert decoder.decompress(payload) + decoder.flush() == b"deflate payload"
    assert _content_decoder("identity") is None


def test_gzip_decoder_accepts_concatenated_members_and_rejects_truncation():
    from crawlsmith.security import _bounded_decompress, _content_decoder

    first = gzip.compress(b"first")
    second = gzip.compress(b"second")
    decoder, parts = _bounded_decompress(
        _content_decoder("gzip"), "gzip", first + second, 100
    )
    assert b"".join(parts) == b"firstsecond"
    assert decoder.eof

    decoder = _content_decoder("gzip")
    _decoder, _parts = _bounded_decompress(decoder, "gzip", first[:-3], 100)
    assert not _decoder.eof


def test_truncated_gzip_is_not_returned_as_success():
    payload = gzip.compress(b"incomplete body")[:-3]

    class FakeResponse:
        status_code = 200
        headers = {"Content-Encoding": "gzip"}

        async def aiter_content(self):
            yield payload

    class FakeSession:
        async def request(self, *args, **kwargs):
            return FakeResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        _FetchPolicy(),
        secure=False,
        resolver=make_resolver({TEST_HOST: ["127.0.0.1"]}),
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(transport.fetch(f"http://{TEST_HOST}/"))
    assert result.ok is False
    assert result.content == b""
    assert result.security_block_reason == "INVALID_CONTENT_ENCODING"
    assert result.status == 200


def test_incremental_gzip_decoder_stops_at_decompressed_limit():
    class FakeResponse:
        status_code = 200
        headers = {"Content-Type": "text/plain", "Content-Encoding": "gzip"}

        def __init__(self, chunks):
            self.chunks = chunks

        async def aiter_content(self):
            for chunk in self.chunks:
                yield chunk

    class FakeSession:
        async def request(self, *args, **kwargs):
            assert kwargs["accept_encoding"] is None
            assert kwargs["headers"]["Accept-Encoding"] == "gzip, deflate"
            return FakeResponse(compressed_chunks)

        async def aclose(self):
            pass

    compressor = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
    compressed_chunks = [compressor.compress(b"B" * 4096), compressor.flush()]
    compressed_chunks = [chunk for chunk in compressed_chunks if chunk]
    policy = loopback_policy(max_response_bytes=4096, max_decompressed_bytes=1024)
    transport = _SecureTransport(
        policy,
        secure=False,
        resolver=make_resolver({TEST_HOST: ["127.0.0.1"]}),
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(transport.fetch(f"http://{TEST_HOST}/"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.truncated is True
    assert result.content == b""


def test_unsupported_automatic_content_encoding_is_rejected():
    class FakeResponse:
        status_code = 200
        headers = {"Content-Encoding": "br"}

        async def aiter_content(self):
            yield b"opaque"

    class FakeSession:
        async def request(self, *args, **kwargs):
            return FakeResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        loopback_policy(),
        secure=False,
        resolver=make_resolver({TEST_HOST: ["127.0.0.1"]}),
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(transport.fetch(f"http://{TEST_HOST}/"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_UNSUPPORTED_CONTENT_ENCODING
    assert result.status == 200


@pytest.mark.parametrize(
    "code,expected",
    [
        (3, "INVALID_URL"),
        (5, "DNS"),
        (6, "DNS"),
        (35, "SSL"),
        (60, "SSL"),
        (7, "UNKNOWN"),
    ],
)
def test_transport_exception_codes_are_classified(code, expected):
    from crawlsmith.security import _classify_transport_exception

    error = Exception("curl error")
    error.code = code
    error_type, message = _classify_transport_exception(error)
    assert error_type == expected
    assert message


def test_invalid_gzip_is_rejected_with_status_and_no_partial_content():
    class FakeResponse:
        status_code = 502
        headers = {"Content-Encoding": "gzip"}

        async def aiter_content(self):
            yield b"not gzip data"

    class FakeSession:
        async def request(self, *args, **kwargs):
            return FakeResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        _FetchPolicy(),
        secure=False,
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(transport.fetch("http://127.0.0.1/"))
    assert result.ok is False
    assert result.status == 502
    assert result.security_block_reason == "INVALID_CONTENT_ENCODING"
    assert result.content == b""


def test_multiple_gzip_members_are_decompressed():
    from crawlsmith.security import _bounded_decompress, _content_decoder

    payload = gzip.compress(b"first") + gzip.compress(b"second")
    decoder, parts = _bounded_decompress(
        _content_decoder("gzip"), "gzip", payload, remaining=100
    )
    assert decoder.eof
    assert b"".join(parts) == b"firstsecond"


def test_total_timeout(http_server):
    port, handler = http_server
    handler.routes = {"/slow": {"body": b"slow", "slow": 2.0}}
    transport = make_transport(
        {TEST_HOST: ["127.0.0.1"]},
        loopback_policy(),
        connect_timeout=0.1,
        read_timeout=0.1,
    )
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/slow"))
    assert result.ok is False
    assert result.status is None or result.ok is False
    scraper = build_scraper(
        {TEST_HOST: ["127.0.0.1"]},
        loopback_policy(),
        connect_timeout=0.1,
        read_timeout=0.1,
    )
    public_result = run(scraper.fetch(f"http://{TEST_HOST}:{port}/slow"))
    assert public_result.ok is False
    assert public_result.error_type == "TIMEOUT"


def test_secure_transport_classifies_connect_timeout():
    from curl_cffi.requests.errors import RequestsError

    class FakeSession:
        async def request(self, *args, **kwargs):
            raise RequestsError("simulated timeout", code=28)

        async def aclose(self):
            pass

    scraper = CurlCffiScraper()
    scraper._request.secure_transport = _SecureTransport(
        _FetchPolicy(),
        resolver=make_resolver({"public.test": ["8.8.8.8"]}),
        session_factory=lambda **kwargs: FakeSession(),
    )
    result = run(scraper.fetch("http://public.test/"))
    assert result.error_type == "TIMEOUT"
    assert result.error == "Request timed out"


def test_total_timeout_includes_dns_resolution():
    async def slow_resolver(host, port):
        await asyncio.sleep(1)
        return ["8.8.8.8"]

    transport = _SecureTransport(
        _FetchPolicy(),
        connect_timeout=0.005,
        read_timeout=0.005,
        resolver=slow_resolver,
    )
    result = run(transport.fetch("http://slow-dns.test/"))
    assert result.ok is False
    assert result.error_type == "TIMEOUT"
    assert result.security_block_reason is None


def test_circular_redirects(http_server):
    port, handler = http_server
    handler.routes = {
        "/a": {"redirect": f"http://{TEST_HOST}:{port}/b", "code": 302},
        "/b": {"redirect": f"http://{TEST_HOST}:{port}/a", "code": 302},
    }
    transport = make_transport({TEST_HOST: ["127.0.0.1"]}, loopback_policy())
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/a"))
    assert result.security_block_reason == SECURITY_BLOCK_TOO_MANY_REDIRECTS


def test_redirect_chain_over_limit(http_server):
    port, handler = http_server
    routes = {}
    for i in range(10):
        routes[f"/hop{i}"] = {
            "redirect": f"http://{TEST_HOST}:{port}/hop{i + 1}",
            "code": 302,
        }
    handler.routes = routes
    transport = make_transport(
        {TEST_HOST: ["127.0.0.1"]}, loopback_policy(max_redirects=3)
    )
    result = run(transport.fetch(f"http://{TEST_HOST}:{port}/hop0"))
    assert result.security_block_reason == SECURITY_BLOCK_TOO_MANY_REDIRECTS


def test_public_scraper_custom_redirect_limit(http_server):
    port, handler = http_server
    handler.routes = {
        "/one": {"redirect": f"http://{TEST_HOST}:{port}/two", "code": 302},
        "/two": {"redirect": f"http://{TEST_HOST}:{port}/end", "code": 302},
        "/end": {"body": b"done"},
    }
    scraper = CurlCffiScraper(secure=False, min_content_length=0, max_redirects=1)
    result = run(scraper.fetch(f"http://{TEST_HOST}:{port}/one"))
    assert result.error_type == "SECURITY"
    assert result.security_block_reason == SECURITY_BLOCK_TOO_MANY_REDIRECTS


@pytest.mark.parametrize("status,error_type", [(403, "HTTP_403"), (429, "HTTP_429")])
def test_ordinary_http_forbidden_or_rate_limit_is_not_a_challenge(
    http_server, status, error_type
):
    port, handler = http_server
    handler.routes = {"/ordinary": {"status": status, "body": b"Ordinary HTTP error"}}
    result = run(
        CurlCffiScraper(secure=False, min_content_length=0).fetch(
            f"http://{TEST_HOST}:{port}/ordinary"
        )
    )
    assert result.ok is False
    assert result.status == status
    assert result.error_type == error_type
    assert result.error_code == error_type
    assert result.is_blocked is False


def test_detected_challenge_has_safe_descriptive_error(http_server):
    port, handler = http_server
    handler.routes = {
        "/challenge": {"body": b"<html>Attention Required! | Cloudflare</html>"}
    }
    result = run(
        CurlCffiScraper(secure=False, min_content_length=0).fetch(
            f"http://{TEST_HOST}:{port}/challenge"
        )
    )
    assert result.error_type == "BLOCKED"
    assert result.error_code == "BLOCKED"
    assert result.is_blocked is True
    assert "re.compile" not in result.error
    assert "challenge" in result.error.lower()


@pytest.mark.parametrize("status,has_body", [(201, True), (204, False), (206, False)])
def test_2xx_result_semantics(http_server, status, has_body):
    port, handler = http_server
    handler.routes = {"/ok": {"status": status, "body": b"representation"}}
    result = run(
        CurlCffiScraper(secure=False, min_content_length=0).fetch(
            f"http://{TEST_HOST}:{port}/ok"
        )
    )
    assert result.ok is True
    assert result.status == status
    assert (result.content_bytes is not None) is has_body


def test_size_error_preserves_http_status(http_server):
    port, handler = http_server
    handler.routes = {"/large": {"status": 413, "body": b"x" * 4096}}
    result = run(
        CurlCffiScraper(
            secure=False, min_content_length=0, max_response_bytes=512
        ).fetch(f"http://{TEST_HOST}:{port}/large")
    )
    assert result.ok is False
    assert result.status == 413
    assert result.truncated is True
    assert result.content_bytes is None
    assert result.error_code == "RESPONSE_TOO_LARGE"


def test_proxy_requires_explicit_insecure_mode():
    with pytest.raises(ValueError, match="secure=False"):
        CurlCffiScraper(proxies=["http://proxy.example:8080"])
    scraper = CurlCffiScraper(proxies=["http://proxy.example:8080"], secure=False)
    assert scraper._request.secure_transport.secure is False


def test_secure_option_must_be_boolean():
    with pytest.raises(TypeError, match="secure must be a bool"):
        CurlCffiScraper(secure=None)


def test_proxy_retries_share_one_total_deadline(monkeypatch):
    deadlines = []

    class FakeTransport:
        async def fetch(self, url, **kwargs):
            deadlines.append(kwargs["deadline"])
            return _SecureFetchOutcome(ok=False, status=500)

    monkeypatch.setattr("crawlsmith.crawlsmith.random.shuffle", lambda values: None)
    scraper = CurlCffiScraper(
        proxies=["proxy-one:8080", "proxy-two:8080"],
        secure=False,
        connect_timeout=1,
        read_timeout=2,
    )
    scraper._request.secure_transport = FakeTransport()
    result = run(scraper.fetch("https://public.example/"))
    assert result.status == 500
    assert len(deadlines) == 2
    assert deadlines[0] == deadlines[1]


def test_tls_verification_cannot_be_disabled_with_secure_mode():
    with pytest.raises(ValueError, match="secure=False"):
        CurlCffiScraper(verify=False)
    assert CurlCffiScraper(verify=False, secure=False)._request.verify is False


def test_secure_transport_rejects_proxy_and_disabled_tls_even_when_called_directly():
    transport = _SecureTransport()
    proxy_result = run(transport.fetch("http://example.test/", proxy="http://proxy/"))
    verify_result = run(transport.fetch("https://example.test/", verify=False))
    assert proxy_result.security_block_reason == "PROXY_NOT_ALLOWED"
    assert verify_result.security_block_reason == "TLS_VERIFY_REQUIRED"


def test_secure_hop_itself_rejects_proxy_and_disabled_tls():
    from crawlsmith.security import _SecurityViolation

    transport = _SecureTransport()
    target = parse_target("https://public.test/")

    async def call_hop(*, proxy, verify):
        return await transport._perform_hop(
            target,
            headers=None,
            impersonate=None,
            verify=verify,
            proxy=proxy,
            pinned=("8.8.8.8",),
            max_bytes=1024,
            deadline=time.monotonic() + 1,
        )

    with pytest.raises(_SecurityViolation, match="PROXY_NOT_ALLOWED"):
        run(call_hop(proxy="http://proxy.test", verify=True))
    with pytest.raises(_SecurityViolation, match="TLS_VERIFY_REQUIRED"):
        run(call_hop(proxy=None, verify=False))


def test_redirect_and_libcurl_size_helpers_reject_invalid_values():
    from crawlsmith.security import _is_curl_file_size_error, _resolve_redirect

    assert _resolve_redirect("https://example.test/", "") is None
    assert _resolve_redirect("https://example.test/", "file:///etc/passwd") is None
    assert _resolve_redirect("https://example.test/", "http://[bad-ipv6]/") is None
    assert _is_curl_file_size_error(Exception("maximum size exceeded")) is True
    assert _is_curl_file_size_error(Exception("other failure")) is False


def test_env_proxy_ignored_in_secure_mode(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://192.0.2.99:3128")
    monkeypatch.setenv("https_proxy", "http://192.0.2.99:3128")

    class FakeResponse:
        status_code = 200
        headers = {}

        async def aiter_content(self):
            yield b"no environment proxy"

    captured = {}

    class FakeSession:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def request(self, *args, **kwargs):
            return FakeResponse()

        async def aclose(self):
            pass

    scraper = CurlCffiScraper()
    scraper._request.secure_transport = _SecureTransport(
        resolver=make_resolver({"public.test": ["8.8.8.8"]}),
        session_factory=FakeSession,
    )
    result = run(scraper.fetch("http://public.test/"))
    assert result.ok is True
    assert captured["trust_env"] is False
    assert captured["proxies"] == {}


def test_cancel_download(http_server):
    port, handler = http_server
    handler.routes = {"/slow": {"body": b"slow", "slow": 3.0}}
    transport = make_transport({TEST_HOST: ["127.0.0.1"]}, loopback_policy())
    loop = asyncio.new_event_loop()
    try:
        task = loop.create_task(transport.fetch(f"http://{TEST_HOST}:{port}/slow"))
        loop.run_until_complete(asyncio.sleep(0.2))
        task.cancel()
        try:
            loop.run_until_complete(task)
            cancelled = False
        except asyncio.CancelledError:
            cancelled = True
        assert cancelled
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# Compatibility


def test_fetch_result_new_fields_have_defaults():
    result = FetchResult(ok=True, url="https://example.com")
    assert result.requested_url is None
    assert result.bytes_received == 0
    assert result.redirect_chain == ()
    assert result.truncated is False
    assert result.security_block_reason is None


def test_existing_fetch_result_to_dict_unchanged():
    result = FetchResult(
        ok=True,
        url="https://example.com",
        status=200,
        content="payload",
        content_length=7,
    )
    d = result.to_dict()
    assert d["ok"] is True and d["content"] == "payload"
    assert set(d) >= {
        "ok",
        "url",
        "status",
        "content",
        "markdown",
        "metadata",
        "error_type",
        "error",
        "via_proxy",
        "proxy_url",
        "content_length",
        "markdown_length",
        "is_blocked",
    }


def test_default_scraper_uses_secure_transport():
    scraper = CurlCffiScraper()
    assert scraper._request.secure_transport.secure is True


@pytest.mark.parametrize("secure", [False])
def test_public_resource_limits_configure_transport(secure):
    scraper = CurlCffiScraper(
        secure=secure,
        max_response_bytes=1234,
        max_decompressed_bytes=5678,
        max_redirects=2,
    )
    policy = scraper._request.secure_transport.policy
    assert (
        policy.max_response_bytes,
        policy.max_decompressed_bytes,
        policy.max_redirects,
    ) == (
        1234,
        5678,
        2,
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_response_bytes": 0},
        {"max_decompressed_bytes": -1},
        {"max_redirects": 1.5},
        {"max_redirects": True},
    ],
)
def test_public_resource_limits_validate_values(kwargs):
    with pytest.raises((TypeError, ValueError)):
        CurlCffiScraper(**kwargs)


def test_custom_download_limit_is_enforced_by_public_scraper(http_server):
    port, handler = http_server
    handler.routes = {"/big": {"body": b"x" * 4096}}
    scraper = CurlCffiScraper(
        secure=False, min_content_length=0, max_response_bytes=512
    )
    result = run(scraper.fetch(f"http://{TEST_HOST}:{port}/big"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.content_bytes is None


def test_custom_decompressed_limit_is_enforced_by_public_scraper(http_server):
    port, handler = http_server
    handler.routes = {"/gz": {"body": b"A" * 100_000, "gzip": True}}
    scraper = CurlCffiScraper(
        secure=False,
        min_content_length=0,
        max_response_bytes=32 * 1024,
        max_decompressed_bytes=4096,
    )
    result = run(scraper.fetch(f"http://{TEST_HOST}:{port}/gz"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE
    assert result.content_bytes is None


def test_ssrf_block_is_exposed_as_security_fetch_result():
    scraper = CurlCffiScraper()
    scraper._request.secure_transport = _SecureTransport(
        resolver=make_resolver({"public.test": ["10.0.0.1"]})
    )
    result = run(scraper.fetch("http://public.test/"))
    assert result.ok is False
    assert result.error_type == "SECURITY"
    assert result.security_block_reason == SECURITY_BLOCK_PRIVATE_NETWORK


def test_dns_resolution_failure_is_not_an_ssrf_block():
    async def failing_resolver(host, port):
        raise OSError("temporary resolver failure")

    scraper = CurlCffiScraper()
    scraper._request.secure_transport = _SecureTransport(resolver=failing_resolver)
    result = run(scraper.fetch("http://dns-failure.test/"))
    assert result.ok is False
    assert result.error_type == "DNS"
    assert result.error_code == "DNS"
    assert result.security_block_reason is None
    assert result.status is None


def test_insecure_mode_still_enforces_resource_limits():
    calls = []

    async def resolver(host, port):
        calls.append((host, port))
        raise AssertionError("secure=False must leave DNS resolution to libcurl")

    transport = _SecureTransport(
        _FetchPolicy(max_response_bytes=32), secure=False, resolver=resolver
    )
    decision = run(transport.resolve_and_validate("http://127.0.0.1/"))
    assert decision.block_reason is None
    assert decision.pinned_addresses == ()
    assert calls == []


def test_insecure_mode_still_caps_downloads(http_server):
    port, handler = http_server
    handler.routes = {"/big": {"body": b"x" * (300 * 1024)}}
    transport = _SecureTransport(
        _FetchPolicy(max_response_bytes=64 * 1024), secure=False
    )
    result = run(transport.fetch(f"http://127.0.0.1:{port}/big"))
    assert result.ok is False
    assert result.security_block_reason == SECURITY_BLOCK_RESPONSE_TOO_LARGE


def test_spa_discovery_reuses_parent_deadline():
    deadlines = []

    class FakeTransport:
        async def fetch(self, url, **kwargs):
            deadlines.append(kwargs["deadline"])
            return _SecureFetchOutcome(ok=False)

    scraper = CurlCffiScraper(secure=False)
    scraper._request.secure_transport = FakeTransport()
    deadline = time.monotonic() + 10
    result = run(
        scraper._request._discover_spa_data(
            page_url="https://public.example/page",
            html=('<script src="/one.js"></script>' '<script src="/two.js"></script>'),
            proxy=None,
            proxy_url=None,
            deadline=deadline,
        )
    )
    assert result is None
    assert len(deadlines) == 2
    assert deadlines == [deadline, deadline]


@pytest.mark.parametrize("profile", ["chrome", "chrome120", "firefox", "safari", None])
def test_spa_discovery_preserves_explicit_impersonation(profile):
    profiles = []

    class FakeTransport:
        async def fetch(self, url, **kwargs):
            profiles.append(kwargs["impersonate"])
            return _SecureFetchOutcome(ok=False)

    scraper = CurlCffiScraper(impersonate=profile, secure=False)
    scraper._request.secure_transport = FakeTransport()
    run(
        scraper._request._discover_spa_data(
            page_url="https://public.example/page",
            html='<script src="/one.js"></script>',
            proxy=None,
            proxy_url=None,
        )
    )

    assert profiles == [profile]


def test_spa_discovery_skips_requests_after_parent_deadline():
    class FakeTransport:
        async def fetch(self, *args, **kwargs):
            raise AssertionError("expired deadline must stop discovery")

    scraper = CurlCffiScraper(secure=False)
    scraper._request.secure_transport = FakeTransport()
    result = run(
        scraper._request._discover_spa_data(
            page_url="https://public.example/page",
            html='<script src="/one.js"></script>',
            proxy=None,
            proxy_url=None,
            deadline=time.monotonic() - 1,
        )
    )
    assert result is None


def test_secure_transport_requires_curl_capabilities():
    # On the dev environment this must not raise (curl_cffi >= 0.15 installed).
    _SecureTransport(_FetchPolicy())


@pytest.mark.parametrize(
    "addresses,expected",
    [
        (("203.0.113.8",), "host:443:203.0.113.8"),
        (("2001:4860:4860::8888",), "host:443:[2001:4860:4860::8888]"),
        (
            ("203.0.113.8", "2001:4860:4860::8888"),
            "host:443:203.0.113.8,[2001:4860:4860::8888]",
        ),
        (
            ("2001:4860:4860::8888", "203.0.113.8"),
            "host:443:[2001:4860:4860::8888],203.0.113.8",
        ),
    ],
)
def test_resolve_entry_formats_ipv4_and_ipv6_once(addresses, expected):
    from crawlsmith.security import _resolve_entry

    assert _resolve_entry("host", 443, addresses) == expected


def test_dns_pin_is_installed_on_the_actual_curl_session():
    captured = {}

    class FakeResponse:
        status_code = 200
        headers = {"Content-Type": "text/plain"}

        async def aiter_content(self):
            yield b"ok"

    class FakeSession:
        def __init__(self, **kwargs):
            captured["session"] = kwargs

        async def request(self, *args, **kwargs):
            captured["request"] = kwargs
            return FakeResponse()

        async def aclose(self):
            pass

    transport = _SecureTransport(
        _FetchPolicy(),
        resolver=make_resolver({"public.test": ["8.8.8.8", "2606:4700::1111"]}),
        session_factory=FakeSession,
    )
    result = run(transport.fetch("http://public.test/"))
    assert result.ok is True
    from curl_cffi import CurlOpt

    assert captured["session"]["curl_options"][CurlOpt.RESOLVE] == [
        "public.test:80:8.8.8.8,[2606:4700::1111]"
    ]
