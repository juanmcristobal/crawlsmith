# CrawlSmith 0.5.1: contrato de errores para Ingestra

Este documento define el contrato de `FetchResult` para una aplicación
consumidora. CrawlSmith devuelve fallos de fetch como resultados; no es
necesario capturar excepciones para errores ordinarios de red, HTTP o política.

## Contrato de `FetchResult`

```python
@dataclass(frozen=True)
class FetchResult:
    ok: bool
    url: str
    status: int | None = None
    content: str | None = None
    content_bytes: bytes | None = None
    markdown: str | None = None
    metadata: dict | None = None
    error_type: str | None = None
    error: str | None = None
    error_code: str | None = None  # propiedad derivada; incluida por to_dict()
    via_proxy: bool = False
    proxy_url: str | None = None
    content_length: int = 0
    markdown_length: int = 0
    is_blocked: bool = False
    requested_url: str | None = None
    final_url: str | None = None
    mime_type: str | None = None
    bytes_received: int = 0
    redirect_count: int = 0
    redirect_chain: tuple[str, ...] = ()
    truncated: bool = False
    security_block_reason: str | None = None
    elapsed_ms: int | None = None
```

`error_code` es una propiedad calculada, no un campo almacenado aparte. Es
`None` en resultados exitosos y siempre tiene un valor en resultados fallidos.
`to_dict()` incluye `error_code`; `content_bytes` se omite por defecto para no
añadir grandes cuerpos binarios a JSON o logs. Se puede solicitar con
`to_dict(include_content_bytes=True)`.

## Categorías y códigos

| Situación | `error_type` | `error_code` | `status` / `security_block_reason` | Recuperabilidad orientativa |
| --- | --- | --- | --- | --- |
| Deadline agotado | `TIMEOUT` | `TIMEOUT` | `status=None` normalmente | Reintento con backoff puede ayudar. |
| Resolución DNS fallida | `DNS` | `DNS` | No es bloqueo SSRF; no se conecta | Puede ser transitorio. CrawlSmith no distingue NXDOMAIN de fallo temporal sin evidencia fiable. |
| Fallo de conexión | `CONNECTION` | `CONNECTION` | `status=None` normalmente | Puede ser transitorio o requerir cambiar el proxy. |
| TLS | `SSL` | `SSL` | `status=None` normalmente | Revisar certificado/configuración; reintento sin cambios no suele ayudar. |
| URL inválida de curl | `INVALID_URL` | `INVALID_URL` | `status=None` | Corregir URL. |
| Bloqueo de destino/política | `SECURITY` | motivo, por ejemplo `PRIVATE_NETWORK` | `security_block_reason` lleva el mismo motivo | Corregir destino/configuración; no reintentar sin cambios. |
| Política de proxy/TLS | `SECURITY` | `PROXY_NOT_ALLOWED` o `TLS_VERIFY_REQUIRED` | Motivo en `security_block_reason` | Corregir configuración. |
| Challenge detectado | `BLOCKED` | `BLOCKED` | `is_blocked=True`; conserva el status recibido | Puede ser persistente. El detector es heurístico. |
| HTTP 403 ordinario | `HTTP_403` | `HTTP_403` | `status=403`, `is_blocked=False` salvo detección por cuerpo | Depende del servicio. |
| HTTP 429 ordinario | `HTTP_429` | `HTTP_429` | `status=429`, `is_blocked=False` salvo detección por cuerpo | Esperar/backoff puede ayudar. |
| Otro HTTP 4xx | `HTTP_4XX` | `HTTP_<status>` (p. ej. `HTTP_404`) | Status recibido | Depende del status; 404 suele ser permanente. |
| HTTP 5xx | `HTTP_5XX` | `HTTP_<status>` (p. ej. `HTTP_503`) | Status recibido | A menudo transitorio. |
| Otro status HTTP fallido | `UNKNOWN` | `HTTP_<status>` | Status recibido | Consultar status; no asumir que es transitorio. |
| Límite de cuerpo | `SECURITY` | `RESPONSE_TOO_LARGE` | `security_block_reason=RESPONSE_TOO_LARGE`, `truncated=True`; conserva status si fue recibido | No reintentar con los mismos límites. |
| Encoding inválido/truncado | `SECURITY` | `INVALID_CONTENT_ENCODING` | Motivo estructurado; conserva status si fue recibido; `truncated=False` | Depende del servidor. |
| Encoding no soportado | `SECURITY` | `UNSUPPORTED_CONTENT_ENCODING` | Motivo estructurado; conserva status | Cambiar negociación o servidor. |
| Error sin clasificación más precisa | `UNKNOWN` | `UNKNOWN` | Status puede ser `None` | Diagnosticar; no analizar `error`. |

Los motivos de política incluyen `MALFORMED_URL`, `DISALLOWED_SCHEME`,
`URL_CREDENTIALS`, `LOOPBACK`, `PRIVATE_NETWORK`, `LINK_LOCAL`,
`RESERVED_ADDRESS`, `MULTICAST`, `UNSPECIFIED_ADDRESS`, `BLOCKED_REDIRECT`,
`TOO_MANY_REDIRECTS`, `RESPONSE_TOO_LARGE`, `UNSUPPORTED_CONTENT_ENCODING`,
`INVALID_CONTENT_ENCODING`, `PROXY_NOT_ALLOWED` y `TLS_VERIFY_REQUIRED`.
`DNS_FAILURE` ya no es un motivo de bloqueo SSRF: un fallo DNS se informa como
`error_type="DNS"`.

## Semántica de campos

- `ok`: verdadero para una respuesta HTTP completa con cualquier status 2xx.
  `204` no contiene representación y `206` representa contenido parcial; ambos
  conservan `ok=True` pero devuelven `content`, `content_bytes` y `markdown`
  como `None`. Otros 2xx exponen el cuerpo completo.
- `error_type`: categoría gruesa para agrupar fallos.
- `error_code`: código específico derivado de `security_block_reason`, tipo de
  error o status HTTP. Los consumidores deben clasificar con este campo, no con
  `error`.
- `error`: texto descriptivo para humanos. No contiene regex internas ni debe
  analizarse como protocolo.
- `status`: último status HTTP recibido, incluso cuando después falla la
  descarga/descompresión del cuerpo. Puede ser `None` si el servidor no llegó a
  enviar encabezados.
- `security_block_reason`: solo para una decisión de política del transporte;
  un fallo DNS no significa que se haya detectado un destino prohibido.
- `is_blocked`: indica detección heurística de CAPTCHA/challenge en el cuerpo.
  Un 403/429 ordinario no basta para activarlo.
- `truncated`: exclusivamente indica que un límite de bytes detuvo el stream o
  la descompresión. Un cuerpo con encoding inválido puede fallar con
  `truncated=False`.
- `content_bytes`: solo se expone para resultados exitosos con cuerpo completo;
  nunca representa un cuerpo parcial/rechazado como válido.

## Ejemplos de fallos

```python
# Respuesta HTTP ordinaria
FetchResult(
    ok=False, url="https://service.test/item", status=429,
    error_type="HTTP_429", error="HTTP 429", error_code="HTTP_429",
    is_blocked=False,
)

# Destino rechazado por SSRF
FetchResult(
    ok=False, url="http://127.0.0.1/", error_type="SECURITY",
    error="Blocked by security policy: LOOPBACK",
    error_code="LOOPBACK", security_block_reason="LOOPBACK",
)

# Límite excedido después de recibir encabezados
FetchResult(
    ok=False, url="https://service.test/file", status=200,
    error_type="SECURITY", error="Blocked by security policy: RESPONSE_TOO_LARGE",
    error_code="RESPONSE_TOO_LARGE", security_block_reason="RESPONSE_TOO_LARGE",
    truncated=True, content_bytes=None,
)
```

## Consumo mínimo

```python
result = await scraper.fetch(url)

if result.ok:
    if result.content_bytes is not None:
        store(result.content_bytes)
else:
    match result.error_code:
        case "TIMEOUT" | "DNS" | "CONNECTION" | "HTTP_500" | "HTTP_502" | "HTTP_503":
            schedule_retry_with_backoff()
        case "BLOCKED":
            record_challenge(result.status)
        case "RESPONSE_TOO_LARGE":
            reject_or_raise_size_budget()
        case "UNKNOWN":
            record_diagnostic(result.error_type, result.status)
        case code:
            record_failure(code, result.status)
```

CrawlSmith no devuelve `retryable` ni ejecuta nuevos reintentos generales. La
política de reintentos, idempotencia y límites de intentos pertenece a la
aplicación consumidora. Los reintentos existentes de proxies siguen siendo
internos cuando el consumidor configura varios proxies.

## Cambios de 0.5.1 respecto a 0.5.0

- `error_code` ofrece un código derivado estable; `DNS` separa errores de
  resolución de rechazos SSRF.
- Los 403/429 ordinarios se devuelven como `HTTP_403`/`HTTP_429`; `BLOCKED` e
  `is_blocked` quedan para challenges detectados heurísticamente.
- `ok` cubre respuestas completas 2xx. Los estados 204/206 no ofrecen cuerpo
  de documento. Los errores posteriores a encabezados conservan `status`.
- `truncated` identifica solo la detención por límites de bytes.
- Se conserva la API de 0.5.0: `content_bytes`, límites de descarga y
  descompresión configurables, límite de redirecciones y transporte seguro por
  defecto.

## Limitaciones conocidas

- La detección CAPTCHA/challenge es heurística: puede producir falsos positivos
  o no reconocer un challenge nuevo.
- DNS no diferencia NXDOMAIN de fallos temporales porque el transporte no
  entrega esa distinción de forma fiable en todos los entornos.
- `CONNECTION` agrupa errores de conexión que curl no identifica mejor; `error`
  aporta una descripción humana, no un subcódigo adicional.
- `206` se acepta como status 2xx pero su representación parcial no se expone
  como cuerpo de documento completo.
- `error_code` es derivado del contrato existente y no promete códigos de
  reintento. Los consumidores deben usar status y políticas propias.
