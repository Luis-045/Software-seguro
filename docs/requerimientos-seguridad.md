# Requerimientos de seguridad del chat en AWS

**Base** · commit `59d1a40` (rama `main`, tras el merge de `seguridad/revision-vulnerabilidades`) · 1 de diciembre de 2026

**Fuentes**
- Código: `infra/app.ts`, `server/`, `src/` y `.github/workflows/deploy-chat.yml`.
- Documentación de seguridad del repo: `seguridad/README.md` (H-01 a H-13), `seguridad/antes-y-despues.md`, `seguridad/correcciones-de-seguridad.md` y `seguridad/pruebas-de-seguridad.md`.
- Diseño: `docs/referencia/arquitectura-chat-aws.pdf` (en adelante, "el PDF") y `docs/referencia/modelado-amenazas-v1.pdf`.

El modelo de amenazas que deriva de estos requerimientos está en [modelo-amenazas.md](modelo-amenazas.md).

## Convenciones

- **ASVS** se refiere a OWASP ASVS 4.0.3, con el formato `Vcapítulo.sección.requisito`, por ejemplo `V4.2.1`. Cada ID se contrastó con el CSV oficial `4.0/docs_en/OWASP Application Security Verification Standard 4.0.3-en.csv` del repositorio `OWASP/ASVS` (tag `v4.0.3`).
- **Top 10** se refiere a OWASP Top 10 2021: A01 Broken Access Control, A02 Cryptographic Failures, A03 Injection, A04 Insecure Design, A05 Security Misconfiguration, A06 Vulnerable and Outdated Components, A07 Identification and Authentication Failures, A08 Software and Data Integrity Failures y A09 Security Logging and Monitoring Failures.
- **Estado** toma uno de estos valores:
  - **Cumple**: el control está en el código y tiene una prueba local o una inspección.
  - **Cumple · verificar en AWS**: el control está en el código, pero depende del comportamiento del servicio gestionado.
  - **Parcial**: una parte del requisito no está en el código.
  - **No cumple**: el código no lo implementa.
  - **Propuesta**: el control no se puede expresar en este repositorio y se propone como proceso u organización.
- Las referencias `archivo:línea` apuntan al commit base. Lo que no aparece en el código se marca como **propuesta** y no se presenta como mitigación existente.
- Los hallazgos H-01 a H-13 vienen de `seguridad/README.md`. Los hallazgos H-14 a H-23 se identifican en [modelo-amenazas.md](modelo-amenazas.md#4-hallazgos-nuevos-h-14-a-h-23) y todavía no tienen corrección en el código.

## Requerimientos

### Identidad y autenticación

| ID | Requerimiento | ASVS 4.0.3 | Top 10 | Dónde se cumple (archivo:línea) | Estado |
| --- | --- | --- | --- | --- | --- |
| RS-01 | Toda identidad la emite un único proveedor (Cognito User Pool). La API solo admite cuentas con correo verificado (F1). | V1.2.3, V1.2.4 | A07 | `infra/app.ts:56-60` (User Pool con `autoVerify` de correo y protección contra borrado); `server/http.ts:12` (rechaza `email_verified != true`); `server/http.ts:372` (lo exige también para borrar); `server/http.ts:433-437` (trigger post-confirmación solo con correo verificado) | Cumple |
| RS-02 | La contraseña debe tener al menos 12 caracteres y se comprueba contra contraseñas filtradas. | V2.1.1, V2.1.7 | A07 | `infra/app.ts:56-60` no declara `passwordPolicy`, así que rige el mínimo de 8 caracteres de Cognito. `featurePlan: ESSENTIALS` (`infra/app.ts:59`) no incluye detección de credenciales comprometidas. | **No cumple** (H-22) |
| RS-03 | Hay un segundo factor TOTP disponible y no se usa SMS. | V2.2.4, V2.2.2 | A07 | `infra/app.ts:58` (`mfa: OPTIONAL`, `otp: true`, `sms: false`) | Cumple (opcional para el usuario) |
| RS-04 | La federación (F2) solo admite correos acreditados por un atributo firmado del IdP. Las cuentas federadas no se enlazan automáticamente por correo. | V1.2.4, V3.5.3 | A07 | `infra/app.ts:72-87` (proveedores opcionales con secretos en Secrets Manager); `infra/app.ts:79-81` (sin atributo de verificación, Facebook y SAML hacen fallar la síntesis); `infra/app.ts:84` (mapeo de `email_verified`); `server/http.ts:357` (la identidad es el `sub` de Cognito y no hay enlace por correo); `server/http.ts:110` (el directorio solo muestra perfiles verificados) | **Parcial**: un mismo correo puede producir varios perfiles y el emisor OIDC no está restringido a un tenant (H-17) |
| RS-05 | El inicio de sesión usa Authorization Code con PKCE S256 y `state`, sin secreto de cliente en el navegador. | V3.2.1, V3.5.3 | A07 | `infra/app.ts:88-90` (`generateSecret:false`, solo `authorizationCodeGrant`, callbacks fijos); `src/session.ts:40-46` (verificador de 48 bytes, `state`, `code_challenge_method=S256`); `src/session.ts:64` (valida `state`) | Cumple |
| RS-06 | Cada solicitud HTTP valida la firma, el emisor, la audiencia y el tipo del JWT. | V3.5.3, V1.4.1 | A07, A01 | `infra/app.ts:204` (`HttpJwtAuthorizer` con emisor del pool y audiencia del cliente); `server/http.ts:356` (`token_use === 'id'`); `server/http.ts:357` (`sub` acotado) | Cumple |
| RS-07 | Los tokens son de vida corta y no se persisten en almacenamiento web. | V3.2.3, V8.2.2, V3.3.2 | A07 | `infra/app.ts:91` (ID y access de 15 min, refresh de 30 días); `src/session.ts:22` (tokens en campo privado en memoria); `src/session.ts:26-28` (borra los tokens que versiones anteriores dejaron en `sessionStorage`) | **Parcial**: los tokens siguen al alcance de JavaScript del mismo origen y no hay cookies `HttpOnly` (residual que reconoce `seguridad/correcciones-de-seguridad.md`) |
| RS-08 | El cierre de sesión invalida la sesión en el servidor para HTTP, WebSocket y Web Push, y revoca el refresh token. | V3.3.1, V3.5.1 | A07 | `server/http.ts:366-370` (logout y comprobación de revocación en cada solicitud); `server/security.ts:11-30` (marca `REVOKED#` y `RevokeToken`); `server/realtime.ts:38,56,66` (WebSocket: entrega, conexión y cada orden); `src/main.ts:124-145` (revoca y limpia el cliente) | Cumple · verificar en AWS |
| RS-09 | El WebSocket se autentica con un ticket de un solo uso, de vida corta, de alta entropía y ligado a la sesión. El JWT no viaja en la URL. | V3.2.2, V8.3.1, V13.1.3 | A07 | `server/http.ts:217-221` (ticket `randomUUID`, TTL de 45 s, cuota de 12/min); `server/realtime.ts:48-58` (consumo transaccional del ticket, perfil activo y sesión no revocada); `src/main.ts:158-162` (pide el ticket y cierra antes de que expire el JWT); `infra/app.ts:196-200` (los access logs no registran la query string) | **Parcial**: el ticket viaja en la query string y `$connect` no tiene autorizador en API Gateway, por lo que conexiones anónimas invocan la Lambda (H-16) |
| RS-10 | Las acciones sensibles sobre la cuenta exigen una autenticación reciente ligada a la acción. | V3.7.1 | A07, A04 | Borrado: `server/deletion.ts:11-39` (desafío de 5 min, `nonce`, `auth_time` posterior al desafío); `src/session.ts:47-50` (`prompt=login` y `nonce`); `src/session.ts:74` (el `sub` y el `nonce` deben coincidir) | **Parcial**: la exportación (`server/http.ts:197-211`) no pide reautenticación (H-18) |

### Autorización y lógica de negocio

| ID | Requerimiento | ASVS 4.0.3 | Top 10 | Dónde se cumple (archivo:línea) | Estado |
| --- | --- | --- | --- | --- | --- |
| RS-11 | Toda operación sobre una conversación comprueba la membresía `MEMBER#<uid>` en el servidor. No se confía en el `conversationId` del cliente (anti-IDOR). | V4.1.1, V4.2.1, V1.4.1 | A01 | `server/data.ts:72-76` (`membership`); `server/http.ts:261` (se aplica antes de cualquier sub-ruta de `/conversations/{id}`); `server/data.ts:117,129` (envío, con condición transaccional); `server/realtime.ts:81` (`typing`); `server/http.ts:162` (reportes); `server/http.ts:295` (lectura y entrega sobre el ítem propio); `server/http.ts:200-205` (exportación acotada a `USER#<uid>` y `senderId`); `server/data.ts:156-162` (cursor de bandeja validado y `pk` fijo) | Cumple |
| RS-12 | Los roles owner/admin/member y el límite de 100 miembros se aplican de forma atómica y sin carreras (F6). | V4.1.2, V11.1.6, V1.11.2 | A01, A04 | `server/http.ts:315-325` (solo owner o admin, `memberCount < 100`, rol leído condicionado); `server/http.ts:328-339` (transferencia); `server/http.ts:69-87` (salida condicionada al rol leído); `server/http.ts:340-343` (borrado de grupo solo por owner) | Cumple |
| RS-13 | Un miembro solo ve mensajes desde su incorporación. Los bloqueos ocultan el contenido en el historial y en la entrega. | V4.2.1 | A01 | `server/data.ts:77-82` (`canReadMessage`); `server/http.ts:55-57` (`firstVisibleSeq`); `server/http.ts:275-288` (historial); `server/realtime.ts:133-143` (fan-out) | Cumple |
| RS-14 | Un chat directo requiere contacto aceptado por ambas partes y sin bloqueo, al crearlo y en cada envío (F5, F14). | V4.1.1, V11.1.5 | A01, A04 | `server/http.ts:239,251` (creación); `server/data.ts:130` (envío); `server/http.ts:132-137` (invitación transaccional con bloqueos) | Cumple |
| RS-15 | Las Lambdas operan con mínimo privilegio: acciones y prefijos de clave por función. | V1.2.2, V4.1.3 | A01, A05 | `infra/app.ts:149-154` (condición `dynamodb:LeadingKeys`); `infra/app.ts:155-179` (matriz por función); `infra/app.ts:166` (`AdminDeleteUser` solo en `PrivacyHandler`); `infra/app.ts:185` (solo `Fanout` lee el secreto VAPID); `infra/app.ts:190` (SES limitado a una identidad) | **Parcial**: `USER#*` abarca a todos los usuarios y `Digest` conserva `Scan` sobre toda la tabla (`infra/app.ts:188`) (H-03) |

### Validación, codificación y cabeceras

| ID | Requerimiento | ASVS 4.0.3 | Top 10 | Dónde se cumple (archivo:línea) | Estado |
| --- | --- | --- | --- | --- | --- |
| RS-16 | Toda entrada se valida por tipo, longitud y formato en el servidor. | V5.1.3, V5.1.4 | A03 | `server/data.ts:62-70` (`field`, `integer`); `server/http.ts:94-97` (perfil y avatar solo HTTPS); `server/http.ts:184-186` (endpoint push en lista de permitidos); `server/http.ts:361-362` y `server/realtime.ts:69-70` (cuerpo JSON de tipo objeto); `server/security.ts:5-7` (`identifier`) | Cumple |
| RS-17 | El contenido de usuarios (mensajes, nombre, estado, avatar) se renderiza con codificación de salida, sin `innerHTML`, y la CSP impide scripts en línea (anti-XSS almacenado). | V5.3.3, V14.4.3 | A03 | `src/chat.html:128` (`{{m.text}}`, interpolación con escape de Angular); `src/chat.html:91` (`[src]` con el saneamiento de URL de Angular y `referrerpolicy="no-referrer"`); `server/http.ts:97` (solo `https:`); `infra/app.ts:225-230` (CSP con `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`). No hay `innerHTML` ni `bypassSecurityTrust*` en `src/`. | **Cumple**: corregido en PR #3 (`2b17136`), desplegado y verificado con ZAP el 1 de diciembre; queda el comodín de `img-src` (H-15, riesgo aceptado). Siguen como propuesta Trusted Types y la sanitización en el servidor (`server/data.ts:111`) |
| RS-18 | Las respuestas incluyen las cabeceras de seguridad (HSTS, nosniff, frame, referrer) y las de la API llevan `no-store`. | V14.4.4–V14.4.7, V8.2.1 | A05 | `infra/app.ts:231-234`; `infra/app.ts:237`; `server/http.ts:380,384` | **Cumple**: corregido en PR #3 (`2b17136`), desplegado y verificado con ZAP el 1 de diciembre; queda el comodín de `img-src` (H-15, riesgo aceptado) |
| RS-19 | CORS solo admite el origen del sitio. No hay credenciales en cookies, así que no aplica CSRF. | V14.5.3, V4.2.2 | A05 | `infra/app.ts:205` (`allowOrigins:[site]`); `src/session.ts` (el token viaja en `Authorization`, no en cookies) | Cumple |
| RS-20 | Los errores son genéricos y no exponen trazas ni nombres internos. | V7.4.1 | A05 | `server/http.ts:382-384`; `server/realtime.ts:98-101` | Cumple |

### Protección de datos y criptografía

| ID | Requerimiento | ASVS 4.0.3 | Top 10 | Dónde se cumple (archivo:línea) | Estado |
| --- | --- | --- | --- | --- | --- |
| RS-21 | TLS en todo el tránsito: cliente, colas y caché. | V9.1.1, V9.2.2 | A02 | `infra/app.ts:50` (`REDIRECT_TO_HTTPS`); `infra/app.ts:38` y `infra/app.ts:128-131` (`enforceSSL` en S3 y SQS); `infra/app.ts:232` (HSTS de 365 días); `server/presence.ts:6` (`tls:{}` hacia Valkey) | Cumple |
| RS-22 | Cifrado en reposo con claves gestionadas (el PDF pide una CMK de KMS). | V6.1.1, V1.6.1 | A02 | `infra/app.ts:103,115` (DynamoDB con clave gestionada por AWS). S3 y SQS no declaran cifrado en CDK y dependen del valor por defecto del servicio. | **Parcial**: no hay CMK |
| RS-23 | Los secretos viven en Secrets Manager, no en código ni en variables de entorno en claro. | V2.10.4, V6.4.1 | A02, A05 | `infra/app.ts:73-75` (secretos de los IdP como referencia dinámica); `infra/app.ts:178,185` (la Lambda solo recibe el **nombre** del secreto VAPID); `server/realtime.ts:113-116` (lectura en tiempo de ejecución); `.github/workflows/deploy-chat.yml:87-94` (CI sin secretos, solo OIDC) | Cumple. El escaneo de secretos no está automatizado (H-19). |
| RS-24 | Exportación y borrado de datos bajo demanda (F15). El borrado sobrevive a una restauración. | V8.3.2, V8.3.8, V8.1.5 | A04 | Exportación: `server/http.ts:197-211`, `src/main.ts:495-508`. Borrado: `server/deletion.ts:11-80`, `server/http.ts:390-429`, `server/realtime.ts:167-185`. Infraestructura: `infra/app.ts:111-117,129-131,163-173`. Reconciliación: `server/reconcile-privacy.ts:1-39`. | **Parcial**: falta la reautenticación de la exportación (H-18) y no se ha ensayado la restauración |
| RS-25 | El cliente no conserva datos de otra sesión: limpia historial, pendientes, push y tokens al cerrar sesión, y los pendientes caducan. | V8.2.3, V8.2.2 | A04 | `src/main.ts:134-153`; `src/session.ts:150-163` (caducidad de 24 h); `src/session.ts:113-115` | **Parcial**: el historial en IndexedDB (`src/history.ts`) persiste si se cierra la pestaña sin cerrar sesión (H-10) |
| RS-26 | Las notificaciones fuera de sesión no llevan contenido y solo llegan al dispositivo y la sesión vigentes (F13). | V3.3.1, V8.3.4 (ASVS 4.0.3 no tiene un requisito específico de Web Push) | A01, A04 | `server/realtime.ts:120` (payload `'{}'`); `src/sw.js:1-6` (aviso genérico); `server/security.ts:34-49` (vínculo endpoint ↔ usuario ↔ sesión); `server/realtime.ts:195` (el digest no incluye texto) | Cumple |
| RS-27 | Los recursos públicos no exponen identificadores internos (como el ID de cuenta AWS). | V8.3.4, V1.8.1 (ASVS 4.0.3 no tiene un requisito específico) | A05 | `infra/app.ts:61` permite sobrescribir `domainPrefix`, pero por defecto lo forma con `ACCOUNT_ID`. `.github/workflows/deploy-chat.yml:94` enmascara el ID en los logs de CI. En el despliegue dev se usó `-c domainPrefix=softseg-chat-dev`: la salida `FederationCallback` es `https://softseg-chat-dev.auth.us-east-1.amazoncognito.com/oauth2/idpresponse` y `SiteUrl` es `https://d19t42cs5it98.cloudfront.net` (según la salida del despliegue que informó el equipo). | **Mitigado en el despliegue dev por configuración; el valor por defecto del código sigue exponiendo el ID** (H-14) |

### Anti-automatización, registro y operación

| ID | Requerimiento | ASVS 4.0.3 | Top 10 | Dónde se cumple (archivo:línea) | Estado |
| --- | --- | --- | --- | --- | --- |
| RS-28 | Rate limiting en dos niveles: perímetro por IP y cuota por usuario y operación. | V11.1.3, V11.1.4, V2.2.1 | A04 | Por usuario: `server/data.ts:94-108`, aplicado en `server/http.ts:102,125,160,182,198,218,234,267,302,314`, `server/data.ts:115,123`, `server/realtime.ts:72` y `server/deletion.ts:12`. Escritura: `server/presence.ts:36-38`, `server/realtime.ts:87`. Perímetro: WAF solo en CloudFront (`infra/app.ts:39-46`), throttling de etapa (`infra/app.ts:208,220`). | **Parcial**: el WAF no protege las API ni Cognito, y faltan cuotas en `PATCH /users/me`, `blocks`, `read`/`delivered` y `$connect` (H-16) |
| RS-29 | Se registran eventos de auditoría de las acciones sensibles con actor, acción, objetivo, resultado y correlación, sin cuerpos ni credenciales. | V7.1.1, V7.1.3, V7.1.4 | A09 | `server/http.ts:386`; `server/security.ts:51-69`; `server/realtime.ts:177`; `infra/app.ts:134-142` (JSON y 30 días); `infra/app.ts:194-201,209,222` (access logs de API Gateway) | **Parcial**: `SocketHandler` no audita, CloudTrail no está declarado en la IaC y la retención es de 30 días (H-11) |
| RS-30 | Las alarmas de seguridad y operación avisan a alguien. | V11.1.8, V8.1.4 | A09 | `infra/app.ts:239-246` crea alarmas de latencia, IteratorAge, DLQ y 5xx | **No cumple**: ninguna alarma tiene `addAlarmAction` ni tema SNS (H-21) |
| RS-31 | Los datos tienen respaldo y la recuperación es posible. | V8.1.5, V8.1.6 | A04 | `infra/app.ts:102,104-105,114,116` (PITR, `RETAIN`, protección de borrado, réplica opcional); `infra/app.ts:128-131` (DLQs de 14 días) | Cumple · falta el ensayo de restauración |

### Cadena de suministro y operación humana

| ID | Requerimiento | ASVS 4.0.3 | Top 10 | Dónde se cumple (archivo:línea) | Estado |
| --- | --- | --- | --- | --- | --- |
| RS-32 | El pipeline construye y despliega de forma reproducible: sin secretos estáticos, con credenciales de despliegue efímeras, acciones fijadas por SHA, separación entre verificación y despliegue e integridad del artefacto. | V14.1.1, V14.1.5, V1.14.4, V10.3.2 | A08 | `.github/workflows/deploy-chat.yml:10-11` (`contents: read`); `:21-23` (SHA y `persist-credentials:false`); `:31-37` (check, test, build, synth); `:54` (solo `main` y no en PR); `:61-63` (`id-token` solo en `deploy`); `:77` (`--ignore-scripts`); `:78-82` (artefacto por ID y `digest-mismatch: error`); `:87-94` (OIDC y sesión de 30 min) | **Parcial**: el job `verify` ejecuta scripts de instalación y produce el artefacto que se despliega. No hay `environment` con revisores y se usa `--require-approval never` (`:112`) (H-06, H-19). |
| RS-33 | Las dependencias se analizan en el pipeline (SCA), junto con SAST y escaneo de secretos. | V14.2.1, V1.14.3, V14.2.5, V10.2.3 | A06, A08 | `package.json` (`overrides` corrige los tres avisos); `seguridad/pruebas-de-seguridad.md` documenta `npm audit`, Semgrep y `git grep` **ejecutados a mano** | **Cumple**: PR #2 (`ci-security.yml`) |
| RS-34 | Las personas operan AWS con credenciales temporales y MFA, nunca con access keys de larga duración. | V4.3.1, V2.10.1 (ASVS 4.0.3 no cubre explícitamente a operadores humanos de la nube) | A07, A05 | No se puede expresar en el repo. `README.md:32-37,47` y `seguridad/antes-y-despues.md:51` usan `--profile` / `AWS_PROFILE` sin exigir SSO. | **Propuesta** (H-20) |

## Diseño (PDF de arquitectura) vs implementación

Cada fila es un componente o decisión del PDF, con la sección entre paréntesis. "Implementado" significa que está en el código del commit base.

| Componente del PDF | Estado | Evidencia y por qué |
| --- | --- | --- |
| SPA servida desde S3 + CloudFront con OAC y bucket privado, HTTP/2-3 (3.1) | Implementado | `infra/app.ts:38,48-51`. La SPA es Angular y no React: el PDF solo menciona React/TS como ejemplo. Se usa `CACHING_DISABLED` (`infra/app.ts:50`) en lugar de `Cache-Control` inmutable para los assets con hash, así que cada petición llega a S3. |
| AWS WAF en CloudFront: managed rules OWASP, rate-based por IP y bot control (3.1) | Parcial | `infra/app.ts:39-47` tiene `AWSManagedRulesCommonRuleSet` y un límite de 3000 por IP. **Falta Bot Control.** La ACL se retira con `SitePaused` (`infra/app.ts:31-37,54`). |
| Route 53 con health checks y failover DNS (3.1, 3.8) | No implementado | No hay recursos de Route 53. El sitio usa el dominio `*.cloudfront.net` (`infra/app.ts:55`). |
| Cognito User Pool: verificación de correo, política de contraseñas, MFA TOTP y detección de credenciales comprometidas (3.2) | Parcial | Verificación y MFA en `infra/app.ts:56-60`. La política de contraseñas es la de Cognito por defecto (8 caracteres) y el plan Essentials no detecta credenciales comprometidas (RS-02). |
| Federación Google, Apple, Microsoft (OIDC) y SAML con un `sub` único por usuario (3.2) | Parcial | `infra/app.ts:65-87`, cada proveedor opcional mediante contexto CDK; se añade Facebook. **No se unifican identidades:** cada IdP produce un usuario y un `sub` distintos en Cognito y no hay trigger pre-sign-up ni `AdminLinkProviderForUser` (RS-04, H-17). |
| Tokens: access 1 h y refresh 30 d (3.2) | Implementado (más estricto) | `infra/app.ts:91`: 15 min y 30 días. La API usa el **ID token** (`server/http.ts:356`) en lugar del access token. |
| JWT authorizer en API Gateway HTTP (3.2) | Implementado | `infra/app.ts:204`. |
| Lambda authorizer en `$connect` y token como query param firmado o cookie HttpOnly (3.2) | Parcial (alternativa) | No hay authorizer en API Gateway (`infra/app.ts:216`). En su lugar hay un ticket opaco de un solo uso emitido por la API HTTP autenticada y validado en la Lambda (`server/http.ts:217-221`, `server/realtime.ts:48-58`). Cumple la autenticación, pero `$connect` es invocable sin credenciales. |
| Revalidar la expiración en cada mensaje para forzar reconexión (3.2) | Implementado | `server/realtime.ts:66`; el cliente cierra antes de expirar (`src/main.ts:162`). |
| Trigger post-confirmation que crea el perfil de forma idempotente (3.2) | Implementado | `infra/app.ts:160-162`, `server/http.ts:433-437`, `server/http.ts:19-28` (transacción condicional). |
| API HTTP REST: conversaciones, miembros, mensajes, read, users/me (3.3) | Implementado (ampliado) | `server/http.ts:89-346`, con rutas adicionales para contactos, bloqueos, reportes, dispositivos, cuenta y socket. |
| Límite de 100 miembros con `ADD memberCount` + `ConditionExpression` (3.3) | Implementado | `server/http.ts:322`. |
| API Gateway WebSocket + Lambda: `$connect`, `$disconnect` y `sendMessage` con seq y clientMessageId (3.4) | Implementado | `infra/app.ts:214-222`, `server/realtime.ts:43-103`, `server/data.ts:110-150`. La idempotencia usa el ítem `DEDUP#` en la misma transacción en lugar de un GSI2. |
| ACK al emisor con `{seq, serverTs}` después de persistir (3.4, 5.1) | Implementado | `server/realtime.ts:78-79`. |
| DynamoDB Streams → fan-out, `GoneException` → borrar conexión, fallos → SQS DLQ (3.4, 5.2) | Implementado | `infra/app.ts:180-184` (filtro `MSG#`, bisect, 5 reintentos, DLQ `FanoutFailures`); `server/realtime.ts:14-23,150-166`. |
| Destinatarios offline → SNS/Web Push (VAPID) y digest SES (3.4) | Implementado (sin SNS) | Web Push directo con `web-push` (`server/realtime.ts:106-127`) y digest diario con EventBridge + SES (`infra/app.ts:186-192`). Ambos opcionales. |
| Presencia y typing en Redis con TTL (3.4, 3.6) | Parcial | Valkey Serverless opcional con `-c redis=true` (`infra/app.ts:118-127`, `server/presence.ts`). Sin caché, la presencia usa `CONN#` en DynamoDB. |
| Catch-up `afterSeq` y detección de huecos (3.4, 4.2) | Implementado | `server/http.ts:266-289`, `src/main.ts:298-311` (`afterSeq`) y `src/main.ts:189-197` (detección de huecos). |
| Single-table: USER, CONV#META, MEMBER, inbox, MSG, CONN, DEVICE (3.5) | Implementado | `server/data.ts`, `server/http.ts`. Se añaden `NAME#`, `EMAIL#`, `TICKET#`, `PUSH#`, `LIMIT#`, `REVOKED#` y `DEDUP#`. |
| GSI1 inbox por `lastMessageAt` (3.5) | Implementado | `infra/app.ts:107-110` (`Inbox`, `KEYS_ONLY`). |
| GSI2 por `clientMessageId` (3.5) | No implementado (sustituido) | La deduplicación usa `DEDUP#<uid>#<id>` (`server/data.ts:114,133`). |
| TTL de mensajes + Streams → Firehose → S3 Parquet/Athena (3.5, 6.3) | No implementado | `ttl` existe en la tabla (`infra/app.ts:101`) pero los mensajes no lo usan. No hay Firehose ni bucket de archivo (`README.md`, "Diferencias"). |
| ElastiCache Redis cluster Multi-AZ, rate limiting en Redis y caché de miembros (3.6) | Parcial | Valkey Serverless opcional. El rate limiting usa contadores en DynamoDB (`server/data.ts:94-108`) y no hay caché de miembros. |
| DAX (3.6) | No implementado | Opcional en el PDF. |
| Concurrencia reservada y provisionada (3.7) | No implementado | Ninguna función declara `reservedConcurrentExecutions` (`infra/app.ts:132-147`). |
| Multi-AZ, DynamoDB Global Tables a la región DR, export de Cognito (3.8) | Parcial | Réplica opcional con `-c replicaRegion` (`infra/app.ts:98,105`). El resto de la pila y el export de Cognito no se implementan. |
| PITR 35 días; versionado y Object Lock en el bucket de archivo (3.8) | Parcial | PITR en `infra/app.ts:102,114`; el bucket del sitio está versionado (`infra/app.ts:38`). No hay bucket de archivo ni Object Lock. |
| IAM mínimo por función (3.9) | Implementado (con matices) | `infra/app.ts:149-190` (RS-15). |
| KMS CMK para DynamoDB, S3, SQS y Redis (3.9) | Parcial | Clave gestionada por AWS en DynamoDB (`infra/app.ts:103,115`). Sin CMK (RS-22). |
| Autorización por `MEMBER#<uid>` sin confiar en el `conversationId` (3.9) | Implementado | RS-11. |
| Sanitización del texto en el servidor y render como texto plano (3.9) | Parcial | El cliente renderiza como texto (`src/chat.html:128`). El servidor solo valida la longitud (`server/data.ts:111`). |
| Rate limiting en dos niveles: WAF/API Gateway por IP y Redis por usuario (3.9) | Parcial | RS-28. El WAF no cubre las API (las HTTP API y WebSocket API no admiten WAF directamente) y la cuota por usuario está en DynamoDB. |
| Secretos en Secrets Manager / SSM, nada en variables de entorno en claro (3.9) | Implementado | RS-23. |
| CloudTrail, GuardDuty y Security Hub (3.9) | No implementado | No aparecen en `infra/app.ts`. Pueden existir a nivel de organización, pero eso no se puede verificar desde el repo. |
| CloudWatch con métricas custom, alarmas → SNS → on-call (3.10, 5.8) | Parcial | Métrica `DeliveryLatency` (`server/realtime.ts:147`) y alarmas en `infra/app.ts:239-246`. **Sin SNS ni acciones** (RS-30). No hay métricas de conexiones ni de reconexión. |
| X-Ray y logs JSON con correlationId (3.10) | Parcial | `tracing: ACTIVE` en todas las Lambdas (`infra/app.ts:139`). JSON solo en `HttpHandler` y `PrivacyHandler` (`infra/app.ts:134,139`), con `requestId` como correlación. |
| CDK TypeScript como IaC; CI/CD con GitHub Actions (3.10) | Implementado | `infra/app.ts`, `.github/workflows/deploy-chat.yml`. |
| Despliegues canary con Lambda aliases + CodeDeploy (3.10, 5.6) | No implementado | Se usa `cdk deploy` directo (`.github/workflows/deploy-chat.yml:111-112`). |
| Entornos dev/stage/prod aislados por cuenta (AWS Organizations) (3.10) | No implementado | Solo se despliega `Chat-dev` (`.github/workflows/deploy-chat.yml:67`). `stage` es un parámetro de contexto (`infra/app.ts:27-28`). |
| `ReportBatchItemFailures` + `BisectBatchOnFunctionError` + OnFailure SQS (5.2) | Implementado | `infra/app.ts:170-173,180-184`; `server/realtime.ts:150-166`; `server/deletion.ts:64-80`. |
| Reconexión con backoff exponencial y jitter completo (5.5) | Implementado | `src/main.ts:206`. |
| `Retry-After` en `$connect` ante saturación (5.5) | No implementado | `server/realtime.ts:48-60` no lo emite. Solo la API HTTP devuelve `retry-after` en 429 (`server/http.ts:384`). |
| Cola de salida en IndexedDB (5.3) | Implementado | `src/session.ts:129-163`, `src/main.ts:372-408`. Caduca a las 24 h. |
| Fallback a polling cada 5–10 s si no hay WebSocket (5.4) | Implementado | `src/main.ts:105` (cada 8 s). |
| Versión de protocolo `v` en el payload WebSocket (5.6) | No implementado | Los payloads no llevan versión (`server/realtime.ts:79,144`). |
| Feature flags con AppConfig (5.6) | No implementado | — |
| CloudWatch Synthetics, AWS FIS, simulacro de PITR y DR (5.7) | No implementado | El script de reconciliación (`server/reconcile-privacy.ts`) prepara la restauración, pero no hay ensayo automatizado. |
| Graviton arm64 y retención de logs de 7–14 días (6.3) | Implementado | `infra/app.ts:137` (ARM_64) y `infra/app.ts:140-142` (14 o 30 días). |
| TTL en `CONN#` y `DEVICE#` (6.3) | Implementado | `server/realtime.ts:52` (`ttl(7200)`), `server/http.ts:188` (30 días). |
| AWS Budgets y Cost Anomaly Detection (6.5) | No implementado | No aparecen en la IaC. Es relevante para el abuso de costos (T-11). |
| Fuera de alcance: adjuntos, búsqueda full-text, E2EE, voz y video (7) | No implementado (por diseño) | — |
| Modelado de amenazas v1: proxy/balanceador, Redis, "Archivos" con URLs firmadas, worker de eventos (`modelado-amenazas-v1.pdf`) | Parcial | El "proxy" son CloudFront y API Gateway. El "worker de eventos" son `Fanout` y `PrivacyDispatch`. **"Archivos" y las URLs firmadas no existen**, porque los adjuntos quedan fuera de alcance. El cliente desktop no existe. |
