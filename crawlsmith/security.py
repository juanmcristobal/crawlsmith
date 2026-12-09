"""Internal HTTP transport with optional destination validation."""

# flake8: noqa: E501

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunparse

SECURITY_ERROR_TYPE = "SECURITY"

SECURITY_BLOCK_MALFORMED_URL = "MALFORMED_URL"
SECURITY_BLOCK_DISALLOWED_SCHEME = "DISALLOWED_SCHEME"
SECURITY_BLOCK_URL_CREDENTIALS = "URL_CREDENTIALS"
SECURITY_BLOCK_LOOPBACK = "LOOPBACK"
SECURITY_BLOCK_PRIVATE_NETWORK = "PRIVATE_NETWORK"
SECURITY_BLOCK_LINK_LOCAL = "LINK_LOCAL"
SECURITY_BLOCK_RESERVED = "RESERVED_ADDRESS"
SECURITY_BLOCK_MULTICAST = "MULTICAST"
SECURITY_BLOCK_UNSPECIFIED = "UNSPECIFIED_ADDRESS"
SECURITY_BLOCK_BLOCKED_REDIRECT = "BLOCKED_REDIRECT"
SECURITY_BLOCK_TOO_MANY_REDIRECTS = "TOO_MANY_REDIRECTS"
SECURITY_BLOCK_RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
SECURITY_BLOCK_UNSUPPORTED_CONTENT_ENCODING = "UNSUPPORTED_CONTENT_ENCODING"
SECURITY_BLOCK_PROXY_NOT_ALLOWED = "PROXY_NOT_ALLOWED"
SECURITY_BLOCK_TLS_VERIFY_REQUIRED = "TLS_VERIFY_REQUIRED"
SECURITY_BLOCK_INVALID_CONTENT_ENCODING = "INVALID_CONTENT_ENCODING"

DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024
DEFAULT_CONNECT_TIMEOUT_SECONDS = 5

ALLOWED_PROTOCOLS = ("http", "https")


@dataclass(frozen=True)
class _FetchPolicy:
    """Internal security/resource settings, not part of Crawlsmith's API."""

    max_redirects: int = DEFAULT_MAX_REDIRECTS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES


# Explicit network blocks complement ``ipaddress`` properties so behaviour is
# identical across Python versions.
_BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("169.254.0.0/16"),  # link-local (incl. cloud metadata)
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("192.88.99.0/24"),  # 6to4 relay anycast (deprecated)
)
_BLOCKED_V6_NETWORKS = (
    ipaddress.ip_network("fe80::/10"),  # link-local
    ipaddress.ip_network("fc00::/7"),  # unique local
    ipaddress.ip_network("::ffff:0:0/96"),  # IPv4-mapped (normalized first)
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64 (translates to v4 space)
    ipaddress.ip_network("100::/8"),  # discard-only
    ipaddress.ip_network("2001:db8::/32"),  # documentation
    ipaddress.ip_network("2002::/16"),  # 6to4
)


def classify_ip_address(address: str) -> str | None:
    """Classify an IP address string.

    Returns a ``SECURITY_BLOCK_*`` reason when the address must not be
    contacted, or ``None`` when it is a regular global (public) address.
    IPv4-mapped IPv6 addresses are normalized before classification so the
    same restrictions apply to both families.
    """
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return SECURITY_BLOCK_MALFORMED_URL

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_unspecified:
        return SECURITY_BLOCK_UNSPECIFIED
    if addr.is_loopback:
        return SECURITY_BLOCK_LOOPBACK
    if addr.is_link_local:
        return SECURITY_BLOCK_LINK_LOCAL
    if addr.is_multicast:
        return SECURITY_BLOCK_MULTICAST
    if addr.is_reserved:
        return SECURITY_BLOCK_RESERVED
    if addr.is_private:
        return SECURITY_BLOCK_PRIVATE_NETWORK

    networks = _BLOCKED_V4_NETWORKS if addr.version == 4 else _BLOCKED_V6_NETWORKS
    for network in networks:
        if addr in network:
            return SECURITY_BLOCK_PRIVATE_NETWORK
    if not addr.is_global:
        return SECURITY_BLOCK_RESERVED
    return None


def _has_control_characters(url: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url)


@dataclass(frozen=True)
class _Target:
    scheme: str
    host: str
    port: int
    url: str


def parse_target(url: str) -> _Target:
    """Parse a secure HTTP(S) destination; raise ``ValueError`` if invalid."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(SECURITY_BLOCK_MALFORMED_URL)
    if _has_control_characters(url):
        raise ValueError(SECURITY_BLOCK_MALFORMED_URL)

    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise ValueError(SECURITY_BLOCK_MALFORMED_URL) from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_PROTOCOLS:
        raise ValueError(SECURITY_BLOCK_DISALLOWED_SCHEME)

    if "@" in parsed.netloc:
        raise ValueError(SECURITY_BLOCK_URL_CREDENTIALS)

    try:
        host = parsed.hostname
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(SECURITY_BLOCK_MALFORMED_URL) from exc
    if not host:
        raise ValueError(SECURITY_BLOCK_MALFORMED_URL)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = _normalize_hostname(host)
        except UnicodeError as exc:
            raise ValueError(SECURITY_BLOCK_MALFORMED_URL) from exc
    else:
        host = host.lower()

    if parsed_port is not None and not (0 < parsed_port <= 65535):
        raise ValueError(SECURITY_BLOCK_MALFORMED_URL)
    port = parsed_port or (443 if scheme == "https" else 80)

    # Rebuild the URL without userinfo so credentials never reach the wire.
    clean = urlunparse(
        (
            scheme,
            f"{_url_host(host)}:{port}" if parsed_port else _url_host(host),
            parsed.path or "/",
            parsed.params,
            parsed.query,
            "",
        )
    )
    return _Target(scheme=scheme, host=host, port=port, url=clean)


async def _default_resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    results = await loop.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    addresses: list[str] = []
    for family, _type, _proto, _canonname, sockaddr in results:
        if family == socket.AF_INET:
            addresses.append(str(sockaddr[0]))
        elif family == socket.AF_INET6:
            addresses.append(str(sockaddr[0]))
    # De-duplicate preserving order.
    return list(dict.fromkeys(addresses))


def _normalize_hostname(host: str) -> str:
    return host.rstrip(".").encode("idna").decode("ascii").lower()


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


@dataclass(frozen=True)
class _HopDecision:
    """Result of validating one destination before connecting."""

    target: _Target
    pinned_addresses: tuple[str, ...] = ()
    block_reason: str | None = None
    error_type: str | None = None
    error_message: str | None = None


@dataclass
class _SecureFetchOutcome:
    ok: bool = False
    status: int | None = None
    content: bytes = b""
    mime_type: str | None = None
    final_url: str | None = None
    bytes_received: int = 0
    redirect_count: int = 0
    redirect_chain: tuple[str, ...] = ()
    truncated: bool = False
    security_block_reason: str | None = None
    elapsed_ms: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    error_type: str | None = None
    error_message: str | None = None


class _SecureTransport:
    """Bounded async HTTP transport with optional SSRF protection.

    Guarantees implemented here (verified by tests, see
    ``tests/test_secure_fetch.py``):

    - In secure mode, every URL (initial and each redirect hop) is parsed,
      resolved and classified before any connection is made.
    - Secure connections are pinned to validated addresses via
      ``CURLOPT_RESOLVE``. Compatibility mode leaves resolution to libcurl or
      the configured proxy.
    - Redirects are followed manually (``allow_redirects=False``) and each
      hop repeats the full validation cycle with a per-hop pin.
    - Response bodies are streamed with a hard byte cap; the transfer is
      aborted as soon as the cap is exceeded.
    - In secure mode explicit and environment proxies are disabled because the
      proxy, not Crawlsmith, would resolve DNS.
    """

    def __init__(
        self,
        policy: _FetchPolicy | None = None,
        *,
        secure: bool = True,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout: float = 15,
        resolver=None,
        session_factory=None,
    ) -> None:
        """``resolver`` and ``session_factory`` are internal injection points
        for tests (fixtures); they are not public API."""
        _require_curl_capabilities()
        self.policy = policy or _FetchPolicy()
        self.secure = secure
        self.connect_timeout = max(0.001, connect_timeout)
        self.read_timeout = max(0.001, read_timeout)
        self._resolver = resolver or _default_resolve
        self._session_factory = session_factory

    async def resolve_and_validate(self, url: str) -> _HopDecision:
        if not self.secure:
            try:
                parsed = urlparse(url)
                scheme = parsed.scheme.lower()
                host = parsed.hostname
                if scheme not in ALLOWED_PROTOCOLS or not host:
                    raise ValueError(SECURITY_BLOCK_MALFORMED_URL)
                port = parsed.port or (443 if scheme == "https" else 80)
                target = _Target(scheme, host, port, url)
                return _HopDecision(target=target)
            except ValueError:
                return _HopDecision(
                    target=_Target(scheme="", host="", port=0, url=url),
                    block_reason=SECURITY_BLOCK_MALFORMED_URL,
                )
        try:
            target = parse_target(url)
        except ValueError as exc:
            return _HopDecision(
                target=_Target(scheme="", host="", port=0, url=url),
                block_reason=str(exc),
            )

        literal_reason = None
        try:
            literal_address = ipaddress.ip_address(target.host)
        except ValueError:
            literal_address = None
        else:
            literal_reason = classify_ip_address(target.host)
        if literal_reason is not None:
            return _HopDecision(target=target, block_reason=literal_reason)
        if literal_address is not None:
            return _HopDecision(target=target)

        try:
            addresses = await self._resolver(target.host, target.port)
        except Exception:
            return _HopDecision(
                target=target,
                error_type="DNS",
                error_message="DNS resolution failed",
            )
        if not addresses:
            return _HopDecision(
                target=target,
                error_type="DNS",
                error_message="DNS resolution returned no addresses",
            )

        for address in addresses:
            reason = classify_ip_address(address)
            if reason is not None:
                return _HopDecision(target=target, block_reason=reason)

        # Pin every validated public destination so libcurl cannot resolve it
        # again between validation and connection.
        return _HopDecision(target=target, pinned_addresses=tuple(addresses))

    async def fetch(
        self,
        url: str,
        *,
        headers: dict | None = None,
        impersonate: str | None = None,
        verify: bool = True,
        proxy: str | None = None,
        deadline: float | None = None,
    ) -> _SecureFetchOutcome:
        if self.secure and proxy:
            start = time.monotonic()
            return self._blocked(
                _SecureFetchOutcome(), SECURITY_BLOCK_PROXY_NOT_ALLOWED, start
            )
        if self.secure and not verify:
            start = time.monotonic()
            return self._blocked(
                _SecureFetchOutcome(), SECURITY_BLOCK_TLS_VERIFY_REQUIRED, start
            )
        policy = self.policy
        started = time.monotonic()
        outcome = _SecureFetchOutcome()
        if deadline is None:
            deadline = started + self.connect_timeout + self.read_timeout

        current_url = url
        visited: set[str] = set()
        chain: list[str] = []

        for _hop in range(policy.max_redirects + 1):
            if current_url in visited:
                return self._blocked(
                    outcome,
                    SECURITY_BLOCK_TOO_MANY_REDIRECTS,
                    started,
                    redirect_chain=tuple(chain),
                    redirect_count=len(chain),
                )
            visited.add(current_url)
            chain.append(current_url)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                outcome.error_type = "TIMEOUT"
                outcome.error_message = "Request timed out"
                return self._finish(outcome, started)
            try:
                decision = await asyncio.wait_for(
                    self.resolve_and_validate(current_url), timeout=remaining
                )
            except asyncio.TimeoutError:
                outcome.error_type = "TIMEOUT"
                outcome.error_message = "Request timed out"
                return self._finish(outcome, started)
            if decision.block_reason is not None:
                reason = decision.block_reason
                if (
                    chain
                    and len(chain) > 1
                    and reason
                    in {
                        SECURITY_BLOCK_LOOPBACK,
                        SECURITY_BLOCK_PRIVATE_NETWORK,
                        SECURITY_BLOCK_LINK_LOCAL,
                        SECURITY_BLOCK_RESERVED,
                        SECURITY_BLOCK_MULTICAST,
                        SECURITY_BLOCK_UNSPECIFIED,
                        SECURITY_BLOCK_DISALLOWED_SCHEME,
                        SECURITY_BLOCK_URL_CREDENTIALS,
                        SECURITY_BLOCK_MALFORMED_URL,
                    }
                ):
                    reason = SECURITY_BLOCK_BLOCKED_REDIRECT
                return self._blocked(
                    outcome,
                    reason,
                    started,
                    redirect_chain=tuple(chain[:-1]) or tuple(chain),
                    redirect_count=max(len(chain) - 1, 0),
                )
            if decision.error_type is not None:
                outcome.error_type = decision.error_type
                outcome.error_message = decision.error_message
                outcome.redirect_chain = tuple(chain)
                outcome.redirect_count = len(chain) - 1
                return self._finish(outcome, started)

            try:
                hop = await self._perform_hop(
                    decision.target,
                    headers=headers,
                    impersonate=impersonate,
                    verify=verify,
                    proxy=proxy,
                    # A secure policy always pins DNS to prevent rebinding.
                    pinned=decision.pinned_addresses,
                    max_bytes=policy.max_response_bytes,
                    deadline=deadline,
                )
            except _SecurityViolation as exc:
                return self._blocked(outcome, exc.reason, started)
            except (_InvalidContentEncoding, _UnsupportedContentEncoding) as exc:
                outcome.status = getattr(exc, "status", outcome.status)
                outcome.headers = getattr(exc, "headers", outcome.headers)
                outcome.mime_type = outcome.headers.get("content-type")
                outcome.final_url = decision.target.url
                outcome.redirect_chain = tuple(chain)
                outcome.redirect_count = len(chain) - 1
                return self._blocked(
                    outcome,
                    getattr(
                        exc,
                        "reason",
                        SECURITY_BLOCK_INVALID_CONTENT_ENCODING,
                    ),
                    started,
                )
            except _TooLarge as exc:
                outcome.bytes_received = exc.bytes_received
                outcome.truncated = True
                outcome.status = exc.status
                outcome.headers = exc.headers
                outcome.mime_type = outcome.headers.get("content-type")
                outcome.final_url = decision.target.url
                outcome.redirect_chain = tuple(chain)
                outcome.redirect_count = len(chain) - 1
                return self._blocked(
                    outcome, SECURITY_BLOCK_RESPONSE_TOO_LARGE, started
                )
            except _UnsupportedContentEncoding:
                return self._blocked(
                    outcome, SECURITY_BLOCK_UNSUPPORTED_CONTENT_ENCODING, started
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                outcome.status = getattr(exc, "_crawlsmith_status", None)
                outcome.headers = getattr(exc, "_crawlsmith_headers", {})
                outcome.mime_type = outcome.headers.get("content-type")
                if outcome.status is not None:
                    outcome.final_url = decision.target.url
                # Transport-level failure (connection, TLS, timeout). Not a
                # security block; surfaced as a generic error to the caller.
                outcome.redirect_chain = tuple(chain)
                outcome.redirect_count = len(chain) - 1
                outcome.ok = False
                outcome.error_type, outcome.error_message = (
                    _classify_transport_exception(exc)
                )
                outcome.elapsed_ms = int((time.monotonic() - started) * 1000)
                return outcome

            outcome.status = hop.status
            outcome.headers = hop.headers
            outcome.bytes_received = hop.bytes_received
            outcome.mime_type = hop.headers.get("content-type")

            if hop.is_redirect and hop.location:
                outcome.redirect_count = len(chain)
                next_url = _resolve_redirect(decision.target.url, hop.location)
                if next_url is None:
                    return self._blocked(outcome, SECURITY_BLOCK_MALFORMED_URL, started)
                current_url = next_url
                continue

            outcome.ok = 200 <= (hop.status or 0) < 300
            outcome.content = hop.content
            outcome.final_url = decision.target.url
            outcome.redirect_chain = tuple(chain)
            outcome.redirect_count = len(chain) - 1
            outcome.elapsed_ms = int((time.monotonic() - started) * 1000)
            return outcome

        return self._blocked(
            outcome,
            SECURITY_BLOCK_TOO_MANY_REDIRECTS,
            started,
            redirect_chain=tuple(chain),
            redirect_count=len(chain),
        )

    async def _perform_hop(
        self,
        target: _Target,
        *,
        headers: dict | None,
        impersonate: str | None,
        verify: bool,
        proxy: str | None,
        pinned: tuple[str, ...],
        max_bytes: int,
        deadline: float,
    ) -> "_HopResult":
        from curl_cffi import CurlOpt
        from curl_cffi.requests import AsyncSession

        if self.secure and proxy:
            raise _SecurityViolation(SECURITY_BLOCK_PROXY_NOT_ALLOWED)
        if self.secure and not verify:
            raise _SecurityViolation(SECURITY_BLOCK_TLS_VERIFY_REQUIRED)

        session_kwargs: dict = {"trust_env": not self.secure, "verify": verify}
        if self.secure:
            session_kwargs["proxies"] = {}
        if impersonate:
            session_kwargs["impersonate"] = impersonate
        curl_options: dict = {}
        if self.secure:
            curl_options[CurlOpt.PROXY] = ""
        if pinned:
            curl_options[CurlOpt.RESOLVE] = [
                _resolve_entry(target.host, target.port, pinned)
            ]
        # Size limits are enforced immediately from Content-Length and while
        # consuming the stream below. Keeping this check here preserves the
        # received status and headers on rejected bodies.
        if proxy:
            proxy_url = proxy if "://" in proxy else f"http://{proxy}"
            proxies = {"http": proxy_url, "https": proxy_url}
        else:
            proxies = {} if self.secure else None
        session_kwargs["curl_options"] = curl_options
        if self._session_factory is not None:
            session = self._session_factory(**session_kwargs)
        else:
            session = AsyncSession(**session_kwargs)

        hop = _HopResult()
        response = None
        try:
            remaining = max(0.001, deadline - time.monotonic())
            response = await asyncio.wait_for(
                session.request(
                    "GET",
                    target.url,
                    headers={**(headers or {}), "Accept-Encoding": "gzip, deflate"},
                    timeout=(self.connect_timeout, min(self.read_timeout, remaining)),
                    proxies=proxies,
                    allow_redirects=False,
                    stream=True,
                    # Disable curl's automatic decompression: we need raw bytes so
                    # both compressed and expanded limits are enforced here.
                    accept_encoding=None,
                ),
                timeout=remaining,
            )
            if time.monotonic() > deadline:
                raise _DeadlineExceeded()
            hop.status = int(getattr(response, "status_code", 0) or 0)
            raw_headers = getattr(response, "headers", {}) or {}
            hop.headers = {str(k).lower(): str(v) for k, v in dict(raw_headers).items()}
            hop.location = hop.headers.get("location")
            hop.is_redirect = hop.status in {301, 302, 303, 307, 308} and bool(
                hop.location
            )

            content_length = hop.headers.get("content-length")
            if content_length and content_length.isdigit():
                if int(content_length) > max_bytes:
                    raise _TooLarge(0, hop.status, hop.headers)
            encoding = hop.headers.get("content-encoding", "identity").lower().strip()
            if encoding not in {"", "identity", "gzip", "x-gzip", "deflate"}:
                raise _UnsupportedContentEncoding(encoding, hop.status, hop.headers)

            received = 0
            decoded_received = 0
            chunks: list[bytes] = []
            decoder = _content_decoder(encoding)
            content_iterator = response.aiter_content().__aiter__()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _DeadlineExceeded()
                try:
                    chunk = await asyncio.wait_for(
                        content_iterator.__anext__(), timeout=remaining
                    )
                except StopAsyncIteration:
                    break
                if time.monotonic() > deadline:
                    raise _DeadlineExceeded()
                received += len(chunk)
                if received > max_bytes:
                    raise _TooLarge(received - len(chunk), hop.status, hop.headers)
                if decoder:
                    try:
                        decoder, decoded_parts = _bounded_decompress(
                            decoder,
                            encoding,
                            chunk,
                            self.policy.max_decompressed_bytes - decoded_received,
                        )
                    except _TooLarge as exc:
                        raise _TooLarge(received, hop.status, hop.headers) from exc
                    except _InvalidContentEncoding as exc:
                        exc.status, exc.headers = hop.status, hop.headers
                        raise
                else:
                    decoded_parts = [chunk]
                for decoded in decoded_parts:
                    decoded_received += len(decoded)
                    if decoded_received > self.policy.max_decompressed_bytes:
                        raise _TooLarge(received, hop.status, hop.headers)
                    chunks.append(decoded)
                if time.monotonic() > deadline:
                    raise _DeadlineExceeded()
            if decoder and not decoder.eof:
                exc = _InvalidContentEncoding()
                exc.status, exc.headers = hop.status, hop.headers
                raise exc
            # Keep the decompressed byte chunks as the canonical body. The
            # consumer joins them once; successful results can share that bytes
            # object between internal processing and the public API.
            hop.content = b"".join(chunks)
            hop.bytes_received = received
        except (_TooLarge, _InvalidContentEncoding):
            raise
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            try:
                exc._crawlsmith_status = hop.status
                exc._crawlsmith_headers = hop.headers
            except Exception:
                pass
            if _is_curl_file_size_error(exc):
                raise _TooLarge(0, hop.status, hop.headers) from exc
            raise
        finally:
            try:
                if response is not None:
                    stop_stream = getattr(response, "quit_now", None)
                    if stop_stream is not None:
                        stop_stream.set()
                    response_closer = getattr(response, "aclose", None) or getattr(
                        response, "close", None
                    )
                    if response_closer is not None:
                        response_result = response_closer()
                        if asyncio.iscoroutine(response_result):
                            await response_result
            finally:
                closer = getattr(session, "aclose", None) or getattr(
                    session, "close", None
                )
                if closer is not None:
                    result = closer()
                    if asyncio.iscoroutine(result):
                        await result
        return hop

    def _blocked(
        self,
        outcome: _SecureFetchOutcome,
        reason: str,
        started: float,
        *,
        redirect_chain: tuple[str, ...] = (),
        redirect_count: int = 0,
    ) -> _SecureFetchOutcome:
        outcome.ok = False
        outcome.security_block_reason = reason
        outcome.error_type = SECURITY_ERROR_TYPE
        outcome.error_message = f"Blocked by security policy: {reason}"
        outcome.redirect_chain = redirect_chain or outcome.redirect_chain
        outcome.redirect_count = redirect_count or outcome.redirect_count
        outcome.elapsed_ms = int((time.monotonic() - started) * 1000)
        return outcome

    @staticmethod
    def _finish(outcome: _SecureFetchOutcome, started: float) -> _SecureFetchOutcome:
        outcome.ok = False
        outcome.elapsed_ms = int((time.monotonic() - started) * 1000)
        return outcome


class _TooLarge(Exception):
    def __init__(
        self,
        bytes_received: int,
        status: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__("response exceeds max_response_bytes")
        self.bytes_received = bytes_received
        self.status = status
        self.headers = headers or {}


class _DeadlineExceeded(Exception):
    pass


class _UnsupportedContentEncoding(Exception):
    def __init__(self, encoding: str, status: int, headers: dict[str, str]) -> None:
        super().__init__(encoding)
        self.reason = SECURITY_BLOCK_UNSUPPORTED_CONTENT_ENCODING
        self.status = status
        self.headers = headers


class _InvalidContentEncoding(Exception):
    pass


class _SecurityViolation(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _content_decoder(encoding: str):
    if encoding in {"gzip", "x-gzip"}:
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if encoding == "deflate":
        return zlib.decompressobj()
    return None


def _bounded_decompress(decoder, encoding: str, data: bytes, remaining: int):
    """Expand a chunk with a strict output cap; accept concatenated gzip only."""
    parts = []
    pending = data
    while pending:
        if decoder.eof:
            if encoding not in {"gzip", "x-gzip"}:
                raise _InvalidContentEncoding()
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            piece = decoder.decompress(pending, max(1, remaining + 1))
        except zlib.error as exc:
            raise _InvalidContentEncoding() from exc
        remaining -= len(piece)
        parts.append(piece)
        if remaining < 0:
            raise _TooLarge(0)
        if decoder.unconsumed_tail:
            pending = decoder.unconsumed_tail
        elif decoder.unused_data:
            if encoding not in {"gzip", "x-gzip"}:
                raise _InvalidContentEncoding()
            pending = decoder.unused_data
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        else:
            pending = b""
    return decoder, parts


def _classify_transport_exception(exc: BaseException) -> tuple[str, str]:
    from crawlsmith.crawlsmith import _classify_exception

    if isinstance(exc, _DeadlineExceeded):
        return "TIMEOUT", "Request timed out"
    code = getattr(exc, "code", None)
    try:
        code = int(code)
    except (TypeError, ValueError):
        pass
    if code == 28 or "timed out" in str(exc).lower() or "timeout" in str(exc).lower():
        return "TIMEOUT", "Request timed out"
    if code == 3:
        return "INVALID_URL", "Invalid URL"
    # libcurl: couldn't resolve host / proxy. Do not infer NXDOMAIN here;
    # curl's result does not reliably distinguish absent names from transient
    # resolver failures.
    if code in {5, 6}:
        return "DNS", "DNS resolution failed"
    if code in {35, 51, 58, 60, 64, 66, 77, 80, 82, 83, 90, 91}:
        return "SSL", "TLS/SSL error"
    return _classify_exception(exc)


@dataclass
class _HopResult:
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    location: str | None = None
    is_redirect: bool = False
    content: bytes = b""
    bytes_received: int = 0


def _resolve_redirect(base_url: str, location: str) -> str | None:
    from urllib.parse import urljoin

    if not location:
        return None
    try:
        joined = urljoin(base_url, location.strip())
        parsed = urlparse(joined)
        host = parsed.hostname
    except ValueError:
        return None
    if parsed.scheme.lower() not in ALLOWED_PROTOCOLS or not host:
        return None
    return joined


def _is_curl_file_size_error(exc: BaseException) -> bool:
    """Detect libcurl CURLE_FILESIZE_EXCEEDED (63) across exception shapes."""
    code = getattr(exc, "code", None)
    if code == 63:
        return True
    text = str(exc).lower()
    return "file size" in text or "maximum size" in text


def _resolve_entry(host: str, port: int, addresses: tuple[str, ...]) -> str:
    formatted = ",".join(_format_resolve_address(address) for address in addresses)
    return f"{host}:{port}:{formatted}"


def _format_resolve_address(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _require_curl_capabilities() -> None:
    """Fail explicitly when the installed curl_cffi cannot provide the
    guarantees of the secure transport (no unsafe degradation)."""
    try:
        from curl_cffi import CurlOpt  # noqa: F401
        from curl_cffi.requests import AsyncSession
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "curl_cffi is not installed; secure fetch requires curl_cffi >= 0.15"
        ) from exc

    missing = []
    if not hasattr(AsyncSession, "stream") and not hasattr(AsyncSession, "request"):
        missing.append("async request API")
    for option in ("RESOLVE", "PROXY"):
        if not hasattr(CurlOpt, option):
            missing.append(f"CURLOPT_{option} support")
    if missing:
        raise RuntimeError(
            "Installed curl_cffi lacks required capabilities: "
            + ", ".join(missing)
            + ". Secure fetch requires curl_cffi >= 0.15."
        )
