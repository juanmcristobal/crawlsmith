"""Public scraping library built on top of curl_cffi."""

# flake8: noqa: E501

from __future__ import annotations

import asyncio
import json
import random
import re
import ssl
import time
import zlib
from dataclasses import asdict, dataclass, field
from html import unescape
from html.parser import HTMLParser
from typing import Any, Optional, cast
from urllib.parse import parse_qs, urljoin, urlparse

try:
    from curl_cffi import requests as curl_requests
    from curl_cffi.requests import errors as curl_errors
except ImportError:  # pragma: no cover - exercised only without dependency installed
    curl_requests = None
    curl_errors = None

from crawlsmith.security import SECURITY_ERROR_TYPE, _SecureTransport  # noqa: E402

try:
    from domdown import DomdownOptions, html_to_markdown
except ImportError:  # pragma: no cover - exercised only without dependency installed
    html_to_markdown = None
    DomdownOptions = None


ERROR_TYPE_TIMEOUT = "TIMEOUT"
ERROR_TYPE_CONNECTION = "CONNECTION"
ERROR_TYPE_DNS = "DNS"
ERROR_TYPE_SSL = "SSL"
ERROR_TYPE_INVALID_URL = "INVALID_URL"
ERROR_TYPE_BLOCKED = "BLOCKED"
ERROR_TYPE_SECURITY = SECURITY_ERROR_TYPE
ERROR_TYPE_HTTP_403 = "HTTP_403"
ERROR_TYPE_HTTP_429 = "HTTP_429"
ERROR_TYPE_HTTP_4XX = "HTTP_4XX"
ERROR_TYPE_HTTP_5XX = "HTTP_5XX"
ERROR_TYPE_UNKNOWN = "UNKNOWN"
NON_RETRYABLE_HTTP_STATUSES = {404, 410}

DEFAULT_CONNECT_TIMEOUT_SECONDS = 5
DEFAULT_READ_TIMEOUT_SECONDS = 15
MIN_CONTENT_LENGTH = 5000
MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024
MAX_DISCOVERY_CANDIDATES = 20

_CURL_TIMEOUT_TYPES = tuple(
    t
    for t in (
        getattr(curl_errors, "Timeout", None),
        getattr(curl_errors, "TimeoutError", None),
        getattr(curl_errors, "ConnectTimeout", None),
        getattr(curl_errors, "ReadTimeout", None),
        getattr(curl_errors, "RequestsTimeout", None),
    )
    if t
)
_CURL_INVALID_URL = getattr(curl_errors, "InvalidURL", None)
_CURL_SSL_ERROR = getattr(curl_errors, "SSLError", None)
_CURL_PROXY_ERROR = getattr(curl_errors, "ProxyError", None)
_CURL_CONNECTION_ERROR = getattr(curl_errors, "ConnectionError", None)
_CURL_REQUESTS_ERROR = tuple(
    t
    for t in (
        getattr(curl_errors, "RequestsError", None),
        getattr(curl_errors, "RequestError", None),
    )
    if t
)


@dataclass(frozen=True)
class FetchResult:
    ok: bool
    url: str
    status: int | None = None
    content: str | None = None
    content_bytes: bytes | None = field(default=None, repr=False)
    markdown: str | None = None
    metadata: dict[str, Any] | None = None
    error_type: str | None = None
    error: str | None = None
    via_proxy: bool = False
    proxy_url: str | None = None
    content_length: int = 0
    markdown_length: int = 0
    is_blocked: bool = False
    # Fields added by secure-http-fetch; all default for compatibility.
    requested_url: str | None = None
    final_url: str | None = None
    mime_type: str | None = None
    bytes_received: int = 0
    redirect_count: int = 0
    redirect_chain: tuple[str, ...] = ()
    truncated: bool = False
    security_block_reason: str | None = None
    elapsed_ms: int | None = None

    @property
    def error_code(self) -> str | None:
        """Stable specific code derived from existing structured fields."""
        if self.ok:
            return None
        if self.security_block_reason:
            return self.security_block_reason
        if self.error_type == ERROR_TYPE_BLOCKED:
            return ERROR_TYPE_BLOCKED
        if self.status is not None and self.error_type == ERROR_TYPE_UNKNOWN:
            return f"HTTP_{self.status}"
        if self.error_type in {ERROR_TYPE_HTTP_403, ERROR_TYPE_HTTP_429}:
            return self.error_type
        if self.error_type == ERROR_TYPE_HTTP_4XX and self.status is not None:
            return f"HTTP_{self.status}"
        if self.error_type == ERROR_TYPE_HTTP_5XX and self.status is not None:
            return f"HTTP_{self.status}"
        return self.error_type or ERROR_TYPE_UNKNOWN

    def to_dict(self, *, include_content_bytes: bool = False) -> dict[str, Any]:
        """Return a JSON-friendly mapping; binary bodies are opt-in."""
        result = asdict(self)
        result["error_code"] = self.error_code
        if not include_content_bytes:
            result.pop("content_bytes", None)
        return result


class BlockDetector:
    # (pattern, reason) for interstitials that are never real content.
    STRONG_PATTERNS = [
        re.compile(r"Attention Required!\s*\|\s*Cloudflare", re.I),
        re.compile(r"Checking your browser", re.I),
        re.compile(r"Just a moment\.\.\.", re.I),
        re.compile(r"cf-chl-", re.I),
        re.compile(r"access\.denied\.\.DDoS\.Guard", re.I),
        re.compile(r"px-captcha", re.I),
        re.compile(r"distil_r_captcha", re.I),
        re.compile(r"distilnetworks", re.I),
        re.compile(r"whoa there, pardner!", re.I),
        re.compile(r"blocked due to a network policy", re.I),
    ]
    SOFT_PATTERNS = [
        re.compile(r"cf_challenge", re.I),
        re.compile(r"cf-turnstile", re.I),
        re.compile(r"g-recaptcha", re.I),
        re.compile(r"www\.google\.com/recaptcha", re.I),
        re.compile(r"recaptcha/api\.js", re.I),
        re.compile(r"hcaptcha\.com/1/api\.js", re.I),
        re.compile(r"hcaptcha", re.I),
    ]
    JS_CHALLENGE_PATTERNS = [
        re.compile(r"window\.location\.href\s*=.{0,200}challenge", re.I),
        re.compile(r"document\.cookie\s*=.{0,200}challenge", re.I),
        re.compile(r"challenge-platform", re.I),
        re.compile(r"challenge-form", re.I),
        re.compile(r"jschal-answer", re.I),
        re.compile(r"captcha-solution", re.I),
        re.compile(r"verification-token", re.I),
    ]
    SUSPICIOUS_PATTERNS = [
        re.compile(r"<title>Access Denied", re.I),
        re.compile(r"<title>403 Forbidden", re.I),
        re.compile(r"<title>429 Too Many Requests", re.I),
        re.compile(r"<title>You don't have permission", re.I),
        re.compile(r"please verify you are human", re.I),
        re.compile(r"please complete the security check", re.I),
    ]

    @classmethod
    def is_blocked(cls, response_text: str, status_code: Optional[int] = None) -> bool:
        if not response_text:
            return False

        if status_code in (520, 521, 522, 523, 524, 525, 526, 527):
            return False

        head = response_text.lstrip()[:500].lower()
        looks_like_xml = (
            head.startswith("<?xml")
            or head.startswith("<rss")
            or head.startswith("<feed")
            or head.startswith("<rdf:rdf")
            or head.startswith("<sitemapindex")
            or head.startswith("<urlset")
        )
        if looks_like_xml:
            return False

        text_only = re.sub(r"<[^<>]+>", " ", response_text)
        text_only = re.sub(r"\s+", " ", text_only).strip()
        text_len = len(text_only)
        text_ratio = text_len / max(len(response_text), 1)
        looks_like_real_content = (text_len >= 1500) or (
            (text_len >= 800) and (text_ratio >= 0.01)
        )
        looks_like_interstitial = (text_len < 600) or (text_ratio < 0.008)

        for pattern in cls.STRONG_PATTERNS:
            if pattern.search(response_text):
                return True

        for pattern in (
            cls.SOFT_PATTERNS + cls.JS_CHALLENGE_PATTERNS + cls.SUSPICIOUS_PATTERNS
        ):
            if pattern.search(response_text):
                return looks_like_interstitial and not looks_like_real_content

        return False

    @classmethod
    def get_block_reason(cls, response_text: str) -> str | None:
        if not response_text:
            return None
        for pattern in (
            cls.STRONG_PATTERNS + cls.JS_CHALLENGE_PATTERNS + cls.SUSPICIOUS_PATTERNS
        ):
            if pattern.search(response_text):
                return "A CAPTCHA or anti-bot challenge pattern was detected"
        return None


def _classify_status(status: int) -> str:
    if status == 403:
        return ERROR_TYPE_HTTP_403
    if status == 429:
        return ERROR_TYPE_HTTP_429
    if 400 <= status <= 499:
        return ERROR_TYPE_HTTP_4XX
    if 500 <= status <= 599:
        return ERROR_TYPE_HTTP_5XX
    return ERROR_TYPE_UNKNOWN


def _header_map(response: Any) -> dict[str, str]:
    headers = getattr(response, "headers", {}) or {}
    return {str(k).lower(): str(v) for k, v in dict(headers).items()}


def _is_gzip_payload(url: str, headers: dict[str, str], body: bytes) -> bool:
    if body.startswith(b"\x1f\x8b"):
        return True
    if "gzip" in headers.get("content-type", "").lower():
        return True
    if ".gz" in headers.get("content-disposition", "").lower():
        return True
    if url.lower().endswith(".gz"):
        return True
    return False


def _bounded_gunzip(body: bytes) -> bytes | None:
    """Decompress (multi-member) gzip, or None if invalid or over MAX_DECOMPRESSED_BYTES."""
    out = bytearray()
    data = body
    try:
        while data:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            # +1 so hitting the cap exactly is distinguishable from exceeding it.
            out += decompressor.decompress(data, MAX_DECOMPRESSED_BYTES - len(out) + 1)
            if len(out) > MAX_DECOMPRESSED_BYTES or not decompressor.eof:
                return None
            data = decompressor.unused_data.lstrip(b"\x00")
    except zlib.error:
        return None
    return bytes(out)


def _extract_response_text(response: Any, url: str) -> str:
    body = getattr(response, "content", None)
    if isinstance(body, bytearray):
        body = bytes(body)

    if isinstance(body, bytes) and body:
        headers = _header_map(response)
        if _is_gzip_payload(url, headers, body):
            data = _bounded_gunzip(body)
            if data is not None:
                return data.decode("utf-8", errors="replace")

    text = getattr(response, "text", None)
    if isinstance(text, str):
        return text

    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")

    return ""


def _looks_like_xml_document(content: str) -> bool:
    head = content.lstrip()[:500].lower()
    return (
        head.startswith("<?xml")
        or head.startswith("<rss")
        or head.startswith("<feed")
        or head.startswith("<rdf:rdf")
        or head.startswith("<sitemapindex")
        or head.startswith("<urlset")
    )


def _normalize_github_blob_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.netloc.lower() != "github.com":
        return url

    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 5 or parts[2] != "blob":
        return url

    owner, repo, _, ref, *path_parts = parts
    if not path_parts:
        return url

    raw_path = "/".join([owner, repo, ref, *path_parts])
    normalized = "https://raw.githubusercontent.com/" f"{raw_path}"
    if parsed.query:
        normalized = f"{normalized}?{parsed.query}"
    if parsed.fragment:
        normalized = f"{normalized}#{parsed.fragment}"
    return normalized


def _looks_like_spa_shell(content: str) -> bool:
    if not content:
        return False

    lowered = content.lower()
    markers = (
        "doesn't work properly without javascript enabled",
        "enable javascript to continue",
        "please enable javascript to continue",
        'id="app"',
        'id="root"',
        "window.__initial_state__",
        "window.__next_data__",
        "window.__nuxt__",
    )
    if any(marker in lowered for marker in markers):
        return True

    text_only = re.sub(r"<[^<>]+>", " ", content)
    text_only = re.sub(r"\s+", " ", text_only).strip()
    return (
        len(text_only) < 120
        and "<script" in lowered
        and ("src=" in lowered or 'type="module"' in lowered)
    )


def _extract_script_urls_from_html(html: str, base_url: str) -> list[str]:
    urls: list[str] = []
    for match in re.finditer(
        r"""(?is)<(?:script|link)\b[^<>]*(?:src|href)=["']([^"']+)["'][^<>]*>""",
        html,
    ):
        candidate = match.group(1).strip()
        if candidate:
            urls.append(urljoin(base_url, candidate))
    return list(dict.fromkeys(urls))


def _extract_candidate_urls_from_text(
    text: str, base_url: str | None = None
) -> list[str]:
    candidates: list[str] = []
    absolute_urls = re.findall(r"""https?://[^"'`\s<>()]+""", text)
    candidates.extend(absolute_urls)

    if base_url:
        relative_urls = re.findall(
            r"""(?<![A-Za-z0-9_])/(?:api|restapi|graphql|v\d+/api|cveawg)[^"'`\s<>()]*""",
            text,
            flags=re.I,
        )
        candidates.extend(urljoin(base_url, value) for value in relative_urls)

    return list(dict.fromkeys(candidates))


def _extract_page_identifiers(page_url: str) -> list[str]:
    parsed = urlparse(page_url)
    identifiers: list[str] = []
    query = parse_qs(parsed.query)
    for key in ("id", "cve_id", "cve", "slug", "query", "q", "name"):
        value = query.get(key, [""])[0].strip()
        if value:
            identifiers.append(value)

    if not identifiers:
        path_parts = [part for part in parsed.path.split("/") if part]
        for part in reversed(path_parts):
            if part and len(part) <= 120:
                identifiers.append(part)
                break

    return list(dict.fromkeys(identifiers))


def _normalize_api_candidate_url(candidate: str, page_url: str) -> str:
    parsed = urlparse(candidate)
    if not parsed.scheme:
        candidate = urljoin(page_url, candidate)
        parsed = urlparse(candidate)

    if parsed.path.endswith("/") and any(
        part in parsed.path.lower() for part in ("/api/", "/restapi/", "/graphql")
    ):
        identifiers = _extract_page_identifiers(page_url)
        if identifiers:
            candidate = candidate + identifiers[0]

    return candidate


def _json_to_markdown_payload(value: Any, *, indent: int = 0) -> list[str]:
    prefix = "  " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                lines.append(f"{prefix}- {key}:")
                lines.extend(_json_to_markdown_payload(item, indent=indent + 1))
            else:
                lines.append(f"{prefix}- {key}: {item}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{prefix}-")
                lines.extend(_json_to_markdown_payload(item, indent=indent + 1))
            else:
                lines.append(f"{prefix}- {item}")
    else:
        lines.append(f"{prefix}{value}")
    return lines


def _json_to_markdown(text: str) -> str:
    try:
        value = json.loads(text)
    except Exception:
        return f"```text\n{text.strip()}\n```"

    lines = _json_to_markdown_payload(value)
    content = "\n".join(line for line in lines if line is not None).strip()
    if not content:
        return f"```json\n{text.strip()}\n```"
    return content


def _convert_html_to_markdown(content: str, base_url: str | None = None) -> str:
    """Convert HTML to Markdown using domdown."""
    if html_to_markdown is not None and not _looks_like_xml_document(content):
        try:
            # Use domdown with sensible defaults
            frontmatter_opts: dict[str, object] = {}
            if base_url:
                frontmatter_opts = {
                    "canonical_url": base_url,
                    "source": base_url,
                }
            options = DomdownOptions(
                base_url=base_url,
                frontmatter_opts=frontmatter_opts,
                emit_frontmatter=True,
                extract_metadata=True,
                prefer_article_body=True,
                preserve_images=True,
                preserve_tables=True,
                preserve_code_blocks=True,
            )
            return html_to_markdown(content, options).strip()
        except Exception:
            # Fallback to basic conversion on error
            pass

    # Fallback regex conversion (when domdown unavailable or fails)
    text = content
    replacements = (
        (r"<h1[^>]*>(.*?)</h1>", r"# \1\n\n"),
        (r"<h2[^>]*>(.*?)</h2>", r"## \1\n\n"),
        (r"<strong[^>]*>(.*?)</strong>", r"**\1**"),
        (r"<b[^>]*>(.*?)</b>", r"**\1**"),
        (r"<em[^>]*>(.*?)</em>", r"*\1*"),
        (r"<i[^>]*>(.*?)</i>", r"*\1*"),
        (r"<p[^>]*>(.*?)</p>", r"\1\n\n"),
        (r"<br\s*/?>", "\n"),
    )
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text, flags=re.I | re.S)
    text = re.sub(r"<[^<>]+>", "", text)
    text = unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    return text.strip()


class _MetadataHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.document: dict[str, Any] = {}
        self.open_graph: dict[str, Any] = {}
        self.twitter: dict[str, Any] = {}
        self._in_title = False
        self._title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): (value or "") for key, value in attrs}

        if tag == "html" and attr_map.get("lang"):
            self.document["lang"] = attr_map["lang"]

        if tag == "title":
            self._in_title = True

        if tag == "meta":
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if not content:
                return
            if name in {
                "description",
                "author",
                "keywords",
                "published_time",
                "modified_time",
            }:
                self.document[name] = content
            elif name.startswith("twitter:"):
                self.twitter[name.removeprefix("twitter:")] = content
            elif prop.startswith("og:"):
                self.open_graph[prop.removeprefix("og:")] = content

        if tag == "link":
            rel = attr_map.get("rel", "").strip().lower()
            href = attr_map.get("href", "").strip()
            if rel == "canonical" and href:
                self.document["canonical_url"] = href

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
            title = "".join(self._title_parts).strip()
            if title:
                self.document["title"] = unescape(title)
            self._title_parts.clear()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)


def _extract_metadata(
    response: Any,
    html: str,
    *,
    requested_url: str,
    final_url: str | None,
    status: int | None,
) -> dict[str, Any]:
    parser = _MetadataHTMLParser()
    try:
        parser.feed(html)
    except Exception:
        pass

    headers = _header_map(response)
    return {
        "document": parser.document,
        "open_graph": parser.open_graph,
        "twitter": parser.twitter,
        "http": {
            "status": status,
            "requested_url": requested_url,
            "final_url": final_url or requested_url,
            "content_type": headers.get("content-type"),
            "content_encoding": headers.get("content-encoding"),
            "headers": headers,
        },
    }


def _classify_exception(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, asyncio.TimeoutError) or (
        _CURL_TIMEOUT_TYPES and isinstance(exc, _CURL_TIMEOUT_TYPES)
    ):
        return ERROR_TYPE_TIMEOUT, "Request timed out"
    if _CURL_INVALID_URL and isinstance(exc, _CURL_INVALID_URL):
        return ERROR_TYPE_INVALID_URL, "Invalid URL"
    if isinstance(exc, ssl.SSLError) or (
        _CURL_SSL_ERROR and isinstance(exc, _CURL_SSL_ERROR)
    ):
        return ERROR_TYPE_SSL, "TLS/SSL error"
    if _CURL_PROXY_ERROR and isinstance(exc, _CURL_PROXY_ERROR):
        return ERROR_TYPE_CONNECTION, "Proxy connection failed"
    if _CURL_CONNECTION_ERROR and isinstance(exc, _CURL_CONNECTION_ERROR):
        return ERROR_TYPE_CONNECTION, "Connection failed"
    if _CURL_REQUESTS_ERROR and isinstance(exc, _CURL_REQUESTS_ERROR):
        return ERROR_TYPE_CONNECTION, "HTTP client error"
    return ERROR_TYPE_UNKNOWN, "Unknown error"


class _StealthRequest:
    def __init__(
        self,
        proxies: Optional[list[str]] = None,
        verify: bool = True,
        impersonate: Optional[str] = "chrome",
        min_content_length: int = MIN_CONTENT_LENGTH,
        connect_timeout: int = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout: int = DEFAULT_READ_TIMEOUT_SECONDS,
        secure_transport: Optional[Any] = None,
    ) -> None:
        self.proxies = list(proxies or [])
        self.verify = verify
        self.impersonate = impersonate
        self.min_content_length = min_content_length
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.secure_transport = secure_transport

    async def fetch(self, url: str) -> FetchResult:
        if curl_requests is None:
            return FetchResult(
                ok=False,
                url=url,
                error_type=ERROR_TYPE_CONNECTION,
                error="curl_cffi is not installed",
            )
        if self.secure_transport is None:
            return FetchResult(
                ok=False,
                url=url,
                error_type=ERROR_TYPE_CONNECTION,
                error="HTTP transport is unavailable",
            )

        if self.proxies:
            to_try = list(dict.fromkeys(self.proxies))
            random.shuffle(to_try)
            deadline = time.monotonic() + self.connect_timeout + self.read_timeout
            last_result: FetchResult | None = None
            for proxy_url in to_try[: min(3, len(to_try))]:
                result = await self._secure_fetch(
                    url, proxy_url=proxy_url, deadline=deadline
                )
                last_result = result
                if result.status in NON_RETRYABLE_HTTP_STATUSES:
                    return result
                if (
                    result.ok
                    and not result.is_blocked
                    and result.content_length >= self.min_content_length
                ):
                    return result
            return last_result or FetchResult(
                ok=False,
                url=url,
                error_type=ERROR_TYPE_CONNECTION,
                error="All proxy attempts failed",
                via_proxy=True,
                proxy_url=to_try[0] if to_try else None,
            )

        return await self._secure_fetch(url)

    async def _secure_fetch(
        self,
        url: str,
        *,
        proxy_url: str | None = None,
        deadline: float | None = None,
    ) -> FetchResult:
        """Fetch through the bounded transport used in both security modes."""
        transport_url = _normalize_github_blob_url(url)
        if deadline is None:
            deadline = time.monotonic() + self.connect_timeout + self.read_timeout
        outcome = await self.secure_transport.fetch(
            transport_url,
            impersonate=self.impersonate,
            verify=self.verify,
            proxy=proxy_url,
            deadline=deadline,
        )

        common = dict(
            url=url,
            requested_url=url,
            final_url=outcome.final_url,
            mime_type=outcome.mime_type,
            bytes_received=outcome.bytes_received,
            redirect_count=outcome.redirect_count,
            redirect_chain=outcome.redirect_chain,
            truncated=outcome.truncated,
            security_block_reason=outcome.security_block_reason,
            elapsed_ms=outcome.elapsed_ms,
            content_length=len(outcome.content),
            via_proxy=proxy_url is not None,
            proxy_url=proxy_url,
        )

        if outcome.security_block_reason is not None:
            return FetchResult(
                ok=False,
                status=outcome.status,
                error_type=outcome.error_type or ERROR_TYPE_SECURITY,
                error=f"Blocked by security policy: {outcome.security_block_reason}",
                **common,
            )
        if outcome.ok is False and outcome.status is None:
            return FetchResult(
                ok=False,
                status=None,
                error_type=outcome.error_type or ERROR_TYPE_UNKNOWN,
                error=outcome.error_message or "Secure request failed",
                **common,
            )

        text = outcome.content.decode("utf-8", errors="replace")
        if outcome.ok and outcome.status == 200 and _looks_like_spa_shell(text):
            discovered = await self._discover_spa_data(
                page_url=url,
                html=text,
                proxy=(
                    f"http://{proxy_url}"
                    if proxy_url and "://" not in proxy_url
                    else proxy_url
                ),
                proxy_url=proxy_url,
                deadline=deadline,
            )
            if discovered is not None:
                return discovered

        metadata = _extract_metadata(
            _OutcomeResponseShim(outcome),
            text,
            requested_url=url,
            final_url=outcome.final_url,
            status=outcome.status,
        )

        if outcome.status is not None and BlockDetector.is_blocked(
            text, outcome.status
        ):
            return FetchResult(
                ok=False,
                status=outcome.status,
                error_type=ERROR_TYPE_BLOCKED,
                error=BlockDetector.get_block_reason(text)
                or "A CAPTCHA or anti-bot challenge was detected",
                metadata=metadata,
                is_blocked=True,
                **common,
            )

        if outcome.ok and outcome.status is not None and 200 <= outcome.status < 300:
            # 204 has no representation; 206 is partial by definition and is
            # not exposed as a complete document body.
            if outcome.status == 204 or outcome.status == 206:
                return FetchResult(
                    ok=True,
                    status=outcome.status,
                    content=None,
                    content_bytes=None,
                    markdown=None,
                    metadata=metadata,
                    **{**common, "content_length": 0},
                )
            markdown_text = _convert_html_to_markdown(text, base_url=url)
            return FetchResult(
                ok=True,
                status=outcome.status,
                content=text,
                content_bytes=outcome.content,
                markdown=markdown_text,
                metadata=metadata,
                markdown_length=len(markdown_text),
                **common,
            )

        return FetchResult(
            ok=False,
            status=outcome.status,
            error_type=_classify_status(outcome.status or 0),
            error=f"HTTP {outcome.status}",
            metadata=metadata,
            **common,
        )

    async def _discover_spa_data(
        self,
        *,
        page_url: str,
        html: str,
        proxy: str | None,
        proxy_url: str | None,
        deadline: float | None = None,
    ) -> FetchResult | None:
        script_urls = _extract_script_urls_from_html(html, page_url)
        if not script_urls:
            return None

        seen: set[str] = set()
        candidate_urls: list[str] = []

        async def _fetch_text(
            target_url: str,
        ) -> tuple[int, str, str | None, bytes] | None:
            if self.secure_transport is None:
                return None
            if deadline is not None and time.monotonic() >= deadline:
                return None
            outcome = await self.secure_transport.fetch(
                target_url,
                impersonate=self.impersonate,
                verify=self.verify,
                proxy=proxy_url,
                deadline=deadline,
            )
            if not outcome.ok or outcome.security_block_reason is not None:
                return None
            text = outcome.content.decode("utf-8", errors="replace")
            return outcome.status, text, outcome.final_url, outcome.content

        for script_url in script_urls[:3]:
            if deadline is not None and time.monotonic() >= deadline:
                break
            fetched = await _fetch_text(script_url)
            if not fetched:
                continue
            status, script_text, _, _body_bytes = fetched
            if status != 200 or not script_text:
                continue
            candidate_urls.extend(_extract_candidate_urls_from_text(script_text))
            candidate_urls.extend(
                _extract_candidate_urls_from_text(script_text, base_url=script_url)
            )

        candidate_urls.extend(
            _extract_candidate_urls_from_text(html, base_url=page_url)
        )

        for candidate_url in candidate_urls:
            if deadline is not None and time.monotonic() >= deadline:
                break
            normalized = _normalize_api_candidate_url(candidate_url, page_url)
            if normalized in seen:
                continue
            # Bound fan-out: a hostile page could otherwise list thousands of URLs.
            if len(seen) >= MAX_DISCOVERY_CANDIDATES:
                break
            seen.add(normalized)

            fetched = await _fetch_text(normalized)
            if not fetched:
                continue

            status, body_text, final_url, body_bytes = fetched
            if status != 200 or not body_text:
                continue

            if not body_text.lstrip().startswith(("{", "[")):
                continue

            markdown_text = _json_to_markdown(body_text)
            content_length = len(body_text.encode("utf-8"))
            metadata = {
                "document": {},
                "open_graph": {},
                "twitter": {},
                "http": {
                    "status": status,
                    "requested_url": page_url,
                    "final_url": final_url or normalized,
                    "content_type": "application/json",
                    "content_encoding": None,
                    "headers": {},
                },
                "discovery": {
                    "type": "spa_api",
                    "source_url": page_url,
                    "candidate_url": normalized,
                    "script_urls": script_urls,
                },
            }
            return FetchResult(
                ok=True,
                url=page_url,
                status=status,
                content=body_text,
                content_bytes=body_bytes,
                markdown=markdown_text,
                metadata=metadata,
                via_proxy=proxy is not None,
                proxy_url=proxy_url,
                content_length=content_length,
                markdown_length=len(markdown_text),
                is_blocked=False,
            )

        return None


class _OutcomeResponseShim:
    """Minimal response-like object for metadata extraction from secure outcomes."""

    def __init__(self, outcome: Any) -> None:
        self.headers = outcome.headers
        self.content = outcome.content

    @property
    def text(self) -> str:
        body = self.content
        if isinstance(body, bytes):
            return body.decode("utf-8", errors="replace")
        return ""


class CurlCffiScraper:
    def __init__(
        self,
        proxies: Optional[list[str]] = None,
        impersonate: Optional[str] = "chrome",
        verify: bool = True,
        min_content_length: int = MIN_CONTENT_LENGTH,
        connect_timeout: int = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout: int = DEFAULT_READ_TIMEOUT_SECONDS,
        secure: bool = True,
        max_response_bytes: int = 10 * 1024 * 1024,
        max_decompressed_bytes: int = 50 * 1024 * 1024,
        max_redirects: int = 5,
    ) -> None:
        from crawlsmith.security import _FetchPolicy

        for name, value in (
            ("max_response_bytes", max_response_bytes),
            ("max_decompressed_bytes", max_decompressed_bytes),
            ("max_redirects", max_redirects),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
            if value <= 0:
                raise ValueError(f"{name} must be greater than zero")
        if not isinstance(secure, bool):
            raise TypeError("secure must be a bool")
        if secure and proxies:
            raise ValueError(
                "proxies cannot be used with secure=True; set secure=False "
                "to use a proxy without SSRF protection"
            )
        if secure and not verify:
            raise ValueError(
                "TLS verification cannot be disabled with secure=True; "
                "set secure=False to disable it"
            )
        self._request = _StealthRequest(
            proxies=proxies,
            verify=verify,
            impersonate=impersonate,
            min_content_length=min_content_length,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            secure_transport=_SecureTransport(
                policy=_FetchPolicy(
                    max_response_bytes=max_response_bytes,
                    max_decompressed_bytes=max_decompressed_bytes,
                    max_redirects=max_redirects,
                ),
                secure=secure,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
            ),
        )

    async def fetch(self, url: str) -> FetchResult:
        return await self._request.fetch(url)
