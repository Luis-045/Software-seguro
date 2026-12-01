# DAST · ZAP baseline contra la SPA desplegada (dev)

Evidencia de la prueba dinámica pasiva antes y después de las correcciones. Los reportes originales están en [`antes/`](antes/) y [`despues/`](despues/) (ver [Después de la corrección](#después-de-la-corrección)):

- [`zap-baseline.html`](antes/zap-baseline.html)
- [`zap-baseline.xml`](antes/zap-baseline.xml)
- [`zap-baseline.md`](antes/zap-baseline.md)

Modelo de amenazas relacionado: [`docs/modelo-amenazas.md`](../../modelo-amenazas.md).

## Ejecución

| Campo | Valor |
| --- | --- |
| Herramienta | OWASP ZAP, script `zap-baseline.py` (escaneo baseline: spider + reglas pasivas) |
| Versión | ZAP 2.17.1 (atributo `version` de `antes/zap-baseline.xml`) |
| Imagen | `ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` |
| Objetivo | `https://d19t42cs5it98.cloudfront.net` (`SiteUrl` del despliegue `Chat-dev`) |
| Fecha | 1 de diciembre de 2026, 17:39:20 UTC (atributo `created` del XML) |
| Resultado | **0 FAIL, 7 WARN, 61 PASS** (salida de consola de `zap-baseline.py`; los archivos del reporte no incluyen los PASS) |

Comando ejecutado dentro de la imagen indicada:

```sh
zap-baseline.py -t https://d19t42cs5it98.cloudfront.net -r zap-baseline.html -x zap-baseline.xml -w zap-baseline.md -I
```

- `-r`, `-x` y `-w` generan los reportes HTML, XML y Markdown.
- `-I` evita que las advertencias (WARN) hagan fallar el comando; solo los FAIL devuelven un código de error.

## Alcance

- **Incluido:** solo la SPA estática que sirve CloudFront desde S3 con OAC.
- **Tipo:** escaneo **pasivo** (sin reglas activas ni payloads de ataque) y **no autenticado** (sin sesión de Cognito).
- **Excluido**, queda para el pentest:
  - La API HTTP (`https://*.execute-api.us-east-1.amazonaws.com`, con JWT de Cognito).
  - La API WebSocket (`wss://…/dev`, con ticket).
  - Managed Login de Cognito.
  - Las Lambdas.

  El spider no encuentra enlaces en una SPA de Angular (alerta 10109), así que solo visitó la raíz, `robots.txt` y `sitemap.xml`: 2 endpoints y 4 respuestas, 25 % 2xx y 75 % 4xx según la sección *Insights*.
- Un resultado limpio aquí **no** dice nada sobre autorización, IDOR, XSS almacenado ni rate limiting. Esos aspectos se modelan en T-01 a T-13 de [`docs/modelo-amenazas.md`](../../modelo-amenazas.md).

## Interpretación por alerta

Las 7 WARN corresponden a 7 reglas (plugin ID). Algunas reglas agrupan varios tipos de alerta.

| Plugin ID | Alerta(s) en el reporte | Riesgo ZAP (confianza) | Instancias | Decisión | Justificación y relación con el modelo de amenazas |
| --- | --- | --- | --- | --- | --- |
| 10055 | CSP: Failure to Define Directive with No Fallback · CSP: Wildcard Directive · CSP: style-src unsafe-inline | Medium (High) | 3 + 3 + 3 | **Real, riesgo bajo. Se corregirá.** | La CSP observada coincide con `infra/app.ts:225-230`. Las tres alertas señalan: (1) **falta `form-action`**, una directiva que no hereda de `default-src`; (2) **`img-src 'self' https: data:`** admite cualquier host HTTPS; (3) **`style-src 'unsafe-inline'`**. `frame-ancestors 'none'` **sí está presente**. El riesgo es bajo porque `script-src 'self'` impide ejecutar scripts inyectados y Angular escapa la salida. Relación: **T-06 / H-23** (endurecer la CSP: añadir `form-action 'self'` y quitar `'unsafe-inline'`) y **T-07 / H-15** (`img-src https:` permite que un avatar externo rastree a quien lo ve). |
| 10063 | Permissions Policy Header Not Set | Low (Medium) | 3 | **Real, riesgo bajo. Se corregirá.** | La `ResponseHeadersPolicy` (`infra/app.ts:223-236`) no define `Permissions-Policy`. La SPA no usa cámara, micrófono, geolocalización ni pagos, así que se pueden denegar todos, por ejemplo `camera=(), microphone=(), geolocation=(), payment=()`, como cabecera personalizada de la política. Corresponde a RS-18 (cabeceras de seguridad). |
| 10036 | Server Leaks Version Information via "Server" HTTP Response Header Field | Low (High) | 1 | **Aceptado** | La evidencia es `Server: AmazonS3`, **sin número de versión**. Solo revela el producto, algo que ya se deduce del dominio `*.cloudfront.net` y que no tiene versiones parcheables por el cliente. No aporta información explotable. |
| 10015 | Re-examine Cache-control Directives | Informational (Low) | 1 | **Aceptado** | La respuesta de la raíz es la SPA pública (`index.html`), sin datos de usuario. Las respuestas con datos personales salen de la API con `cache-control: no-store` (`server/http.ts:380,384`), fuera de este alcance. El PDF de arquitectura (§3.1) recomienda `Cache-Control` inmutable para los assets con hash, una mejora de rendimiento y no de seguridad. |
| 10049 | Non-Storable Content · Storable and Cacheable Content | Informational (Medium) | 3 + 1 | **Aceptado** | Informativa: describe si cada respuesta se puede cachear. El contenido es público y estático, así que cachearlo no expone datos de otro usuario. Las respuestas no almacenables son los 403 (ver abajo). |
| 90004 | Cross-Origin-Embedder-Policy · Cross-Origin-Opener-Policy · Cross-Origin-Resource-Policy Header Missing or Invalid | Low (Medium) | 1 + 1 + 1 | **Aceptado** | La SPA no necesita aislamiento entre orígenes (`SharedArrayBuffer` ni temporizadores de alta precisión). Además, `COEP: require-corp` bloquearía los avatares HTTPS externos que hoy se admiten. La protección contra enmarcado ya la dan `frame-ancestors 'none'` y `X-Frame-Options: DENY` (`infra/app.ts:227,234`). Si se resuelve H-15 (avatares servidos desde el propio dominio), conviene reevaluarlo; `COOP: same-origin` tendría bajo costo. |
| 10109 | Modern Web Application | Informational (Medium) | 1 | **Aceptado** | Informativa: detecta una SPA (`<script src="main-MPDL2PNB.js" type="module">`) y sugiere el spider AJAX. Confirma la limitación de cobertura descrita en *Alcance*. |

### Respuestas 403 en `robots.txt` y `sitemap.xml`

Las dos rutas devuelven **403** porque el bucket no contiene esos objetos. Es el comportamiento de S3 detrás de CloudFront con OAC: la política del bucket concede `s3:GetObject` a la distribución, pero no `s3:ListBucket`, así que S3 responde *AccessDenied* (403) en lugar de 404 a las claves inexistentes (`infra/app.ts:38,50`). No expone contenido ni el listado del bucket. Si se quisiera un 404 o el `index.html` para rutas de la SPA, haría falta una respuesta de error personalizada en CloudFront, lo que se puede valorar junto con el enrutamiento de Angular.

**403 en la raíz: cerrado.** La alerta 10049 (*Non-Storable Content*) también registraba una respuesta **403 en la raíz** (`https://d19t42cs5it98.cloudfront.net`), mientras que otra respuesta de la raíz sí fue cacheable. El 1 de diciembre de 2026, el equipo comprobó con `curl -sI` que las tres variantes devuelven **200**:

- `https://d19t42cs5it98.cloudfront.net/`
- `https://d19t42cs5it98.cloudfront.net` (sin barra final)
- `https://d19t42cs5it98.cloudfront.net/index.html`

La raíz sirve `index.html` como `defaultRootObject` (`infra/app.ts:49`). Por tanto, el 403 de 10049 vino de una petición generada por el spider de ZAP hacia una clave inexistente en el bucket, el mismo comportamiento de S3 con OAC descrito arriba, y no de la página principal.

## Prueba local de la CSP sin `'unsafe-inline'`

Esta prueba sirvió para decidir si se podía quitar `'unsafe-inline'` de `style-src` (seguimiento de 10055 · T-06 / H-23) sin romper Angular. Se hizo el 1 de diciembre de 2026 sobre el build de producción (`npm run build`, bundle `main-MPDL2PNB.js`, el mismo hash que el desplegado).

**Análisis estático del build**

- `dist/chat/browser/index.html` no contiene `<style>` ni atributos `style=`, y carga los estilos solo con `<link rel="stylesheet" href="styles-….css">`. `angular.json` desactiva `inlineCritical`.
- El único componente (`src/main.ts`, con `templateUrl: './chat.html'`) se compila con `encapsulation: 2` (`ViewEncapsulation.None`) y sin array `styles`. En el bundle no hay ninguna definición de componente con `styles: [...]`, así que Angular no inserta elementos `<style>` en tiempo de ejecución.
- `src/chat.html` no usa `style=`, `[style]` ni `ngStyle`. Los estilos dinámicos de Angular (`Renderer2.setStyle`) van por CSSOM (`element.style`), que la CSP no restringe.

**Prueba en navegador**

- Un servidor Node local en `127.0.0.1` sirvió `dist/chat/browser` con la CSP propuesta (`style-src 'self'`, `form-action 'self'` y el resto de directivas de `infra/app.ts`). `connect-src` se dejó en `'self'` y se añadió `report-uri` hacia el propio servidor para registrar violaciones. Se usó un `config.json` de prueba.
- Chromium headless (`--headless=new --dump-dom`) cargó la SPA. Se renderizó completa (cabecera, bienvenida y botones de inicio de sesión) y el servidor registró **0 violaciones de CSP**.
- **Control positivo:** una página con `<style>` inline y un atributo `style=`, servida con la misma CSP, generó **2 violaciones** (`style-src-elem` y `style-src-attr`). Esto confirma que el mecanismo detecta estilos inline.

**Límites.** Solo se renderizó la vista sin sesión. Las vistas autenticadas usan el mismo componente y la misma plantilla, sin estilos inline según el análisis estático, pero no se recorrieron en el navegador. El script del servidor no está versionado en el repo. Si en el futuro se añaden `styles`/`styleUrl` a un componente o atributos `style=`, la CSP los bloqueará (lo advierte un comentario en `infra/app.ts`). En ese caso habría que mover los estilos a `src/styles.css` o adoptar un nonce.

## Después de la corrección

El commit `2b17136` (rama `fix/cabeceras-seguridad`) se desplegó en `Chat-dev` el 1 de diciembre de 2026 a las 20:26 UTC. Ese commit añade `form-action 'self'`, quita `'unsafe-inline'` de `style-src` y añade `Permissions-Policy`.

Después se repitió el baseline:

| Campo | Valor |
| --- | --- |
| Imagen | La misma: `ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` (ZAP 2.17.1) |
| Comando | El mismo comando y el mismo objetivo que en [Ejecución](#ejecución) |
| Fecha | 1 de diciembre de 2026, 20:33:48 UTC (atributo `created` de `despues/zap-baseline.xml`) |
| Reportes | [`despues/zap-baseline.html`](despues/zap-baseline.html), [`despues/zap-baseline.xml`](despues/zap-baseline.xml), [`despues/zap-baseline.md`](despues/zap-baseline.md) |

CSP observada después del despliegue (evidencia de 10055 en `despues/zap-baseline.md`):

```
default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; worker-src 'self'; img-src 'self' https: data:; connect-src 'self' https://*.execute-api.us-east-1.amazonaws.com wss://k9zt4db0z7.execute-api.us-east-1.amazonaws.com/dev https://softseg-chat-dev.auth.us-east-1.amazoncognito.com
```

| Concepto | Antes | Después |
| --- | --- | --- |
| Resultado de `zap-baseline.py` (consola) | 0 FAIL, 7 WARN, 61 PASS | 0 FAIL, 6 WARN, 62 PASS |
| 10063 · Permissions Policy Header Not Set | WARN (3 instancias) | **Resuelta**: ya no aparece en el reporte |
| 10055 · CSP: Failure to Define Directive with No Fallback (`form-action`) | WARN (3) | **Resuelta** |
| 10055 · CSP: style-src unsafe-inline | WARN (3) | **Resuelta** |
| 10055 · CSP: Wildcard Directive (`img-src https:`) | WARN (3) | Se mantiene: **riesgo aceptado** mientras los avatares sean URL HTTPS externas (H-15 / T-07) |
| 10036, 10015, 10049, 90004, 10109 | WARN, aceptadas | Sin cambios, aceptadas con la misma justificación |

10055 sigue contando como WARN, pero solo por el comodín de `img-src`. Los totales de PASS y WARN proceden de la salida de consola, porque los reportes no incluyen las reglas que pasan. La lista de alertas de `despues/zap-baseline.xml` (6 reglas) es coherente con 6 WARN.

## Seguimiento

| Acción | Origen | Estado |
| --- | --- | --- |
| Añadir `form-action 'self'` y quitar `'unsafe-inline'` de `style-src` en `infra/app.ts:225-230` | 10055 · T-06 / H-23 | Desplegado y verificado con ZAP (commit `2b17136`, 1 de diciembre de 2026) |
| Restringir `img-src` a `'self'` cuando los avatares se sirvan desde el propio dominio | 10055 · T-07 / H-15 | Pendiente (riesgo aceptado hasta entonces) |
| Añadir `Permissions-Policy` (`camera=(), microphone=(), geolocation=(), payment=(), usb=()`) a la `ResponseHeadersPolicy` | 10063 · RS-18 | Desplegado y verificado con ZAP (commit `2b17136`, 1 de diciembre de 2026) |
| Repetir el baseline tras desplegar y guardar el resultado en `docs/security-tests/dast/despues/` | — | Desplegado y verificado con ZAP ([Después de la corrección](#después-de-la-corrección)) |
| Escaneo autenticado de la API HTTP y del WebSocket | Alcance | Pentest |
