# Secure HTTP fetch

## Objetivo y API

Crawlsmith protege las descargas frente a SSRF por defecto sin pedir al usuario
que conozca detalles de transporte:

```python
scraper = CurlCffiScraper()
result = await scraper.fetch(url)
```

`FetchPolicy` y el transporte seguro son componentes internos. Los límites de
descarga y timeout son valores del proyecto, no parámetros públicos.

La firma pública del constructor conserva las opciones históricas y añade un
único escape hatch explícito:

```python
CurlCffiScraper(
    proxies=None,
    impersonate=None,
    verify=True,
    min_content_length=5000,
    connect_timeout=5,
    read_timeout=15,
    secure=True,
)
```

## Modo seguro (predeterminado)

- Solo se admiten URLs HTTP y HTTPS, sin credenciales.
- Se rechazan loopback, redes privadas, link-local, multicast, no especificadas
  y reservadas en IPv4 e IPv6, incluidas IPv4 mapeadas en IPv6.
- Cada hostname se resuelve antes de conectar y la conexión queda fijada a la
  IP validada con `CURLOPT_RESOLVE`. Si DNS devuelve varias IP públicas,
  todas se entregan en una única entrada para ese hostname y puerto.
- Los redirects se siguen manualmente y cada destino se valida y resuelve de
  nuevo. Las URLs extraídas durante discovery usan el mismo transporte.
- TLS se verifica. Los proxies explícitos generan un error y los proxies del
  entorno se ignoran, porque una resolución hecha por un proxy no se puede
  validar ni fijar localmente.
- La respuesta se consume en streaming, con techo de bytes transferidos y
  descomprimidos. Gzip y deflate se expanden incrementalmente con salida
  acotada; se admiten miembros gzip concatenados y se rechazan cuerpos
  comprimidos truncados o malformados. Brotli y Zstandard se rechazan. Hay un
  máximo de cinco redirects.
- El timeout global del fetch incluye resolución DNS, conexión, transferencia,
  redirects y discovery SPA. Los parámetros existentes
  `connect_timeout`/`read_timeout` alimentan este límite; no hay una segunda
  fuente de timeout en una política.

## Compatibilidad explícita

Para proxies, destinos internos o TLS sin verificación:

```python
scraper = CurlCffiScraper(
    proxies=["http://proxy.example:8080"],
    secure=False,
)
```

No se cambia de modo automáticamente. `secure=True` combinado con `proxies`
o `verify=False` produce un error explicativo. `secure=False` conserva el uso
de proxies (incluida la rotación hasta tres entradas), permite destinos
privados y credenciales en URLs, y acepta `verify=False`. En este modo no hay
validación SSRF ni pin DNS validado; el proxy o el resolver del sistema
determinan el destino efectivo. Se mantienen los límites de transferencia/descompresión,
redirects y tiempo, así como HTTP/HTTPS como únicos esquemas y discovery
acotado.

Esta excepción no ofrece protección contra SSRF y requiere que el llamador
confíe en las URLs, el proxy y la configuración de red.

## Cambio respecto a 0.3.0

En 0.3.0 el scraper predeterminado seguía redirects y podía hacer discovery
sin validación de destinos ni límite general de bytes. Desde esta feature, la
instancia predeterminada usa el transporte protegido y bloquea direcciones no
públicas. Los casos con proxies, destinos privados o `verify=False` deben
pasar `secure=False` explícitamente. Se conservan las opciones históricas del
constructor; `FetchPolicy` deja de ser API pública y se elimina la duplicidad
de timeouts.

## Garantías y límites

La protección depende de la capacidad de `curl_cffi`/libcurl para aplicar
`CURLOPT_RESOLVE`, streaming y los límites de transferencia. Si esas
capacidades no están disponibles, la construcción del scraper falla; no hay
fallback silencioso al transporte legado. Los límites acotan el cuerpo HTTP,
pero no controlan el consumo total de CPU/memoria de parsing HTML, conversión a
Markdown, extracción de metadatos o las estructuras internas de libcurl. El
modo `secure=False` confía en la red externa para el control de egreso.
