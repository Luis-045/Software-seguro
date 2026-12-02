# Modelo de amenazas del chat en AWS (STRIDE)

**Base** · commit `59d1a40` · 1 de diciembre de 2026 · Requerimientos: [requerimientos-seguridad.md](requerimientos-seguridad.md)

Este documento actualiza el diagrama de `docs/referencia/modelado-amenazas-v1.pdf`. Ese diagrama era genérico (proxy, servidor de tiempo real, worker, Redis, archivos). Aquí se reemplaza por los componentes reales que declara `infra/app.ts`. Se conservan los hallazgos H-01 a H-13 de `seguridad/README.md` y su estado según `seguridad/antes-y-despues.md`. Los hallazgos H-14 a H-23 son nuevos.

**Regla de este documento.** Una mitigación aparece como "existente" solo si tiene una referencia `archivo:línea` en el commit base. Todo lo demás es una **propuesta**.

## 1. Diagrama de flujo de datos (DFD)

```mermaid
flowchart LR
    subgraph TB0["TB-0 · Dispositivo del usuario (no confiable)"]
        U(["Usuario o atacante"])
        SPA["SPA Angular<br/>tokens en memoria"]
        IDB[("IndexedDB<br/>chat-outbox · chat-history")]
        SW["Service Worker sw.js"]
        U --> SPA
        SPA <--> IDB
        SW --> SPA
    end

    subgraph TB5["TB-5 · Estación de trabajo del operador"]
        WS_OP["AWS CLI / CDK<br/>perfil local"]
    end

    subgraph TB4["TB-4 · GitHub"]
        GH["GitHub Actions<br/>verify → deploy"]
        ART[("Artefacto cdk.out<br/>1 día")]
        GH --> ART
    end

    subgraph EXT["TB-3 · Terceros"]
        IDP["IdPs federados<br/>Google · Facebook · Apple<br/>Microsoft OIDC · SAML"]
        PUSHP["Proveedores Web Push<br/>FCM · Mozilla · APNs · WNS"]
        MAIL["Buzón del usuario"]
    end

    subgraph AWS["Cuenta AWS · us-east-1"]
        subgraph TB1["TB-1 · Borde público"]
            CF["CloudFront + WAF<br/>Common + Rate 3000/IP"]
            HTTPAPI["API Gateway HTTP<br/>JWT authorizer · 800 rps"]
            WSAPI["API Gateway WebSocket<br/>connect · disconnect · default"]
            COG["Cognito User Pool<br/>Managed Login · dominio por defecto chat-stage-ACCOUNT_ID<br/>dev: softseg-chat-dev"]
        end

        S3[("S3 Site<br/>BLOCK_ALL · OAC")]

        subgraph TB2["TB-2 · Cómputo (roles IAM por función)"]
            HH["Lambda HttpHandler"]
            SH["Lambda SocketHandler"]
            FO["Lambda Fanout"]
            CO["Lambda Confirmed"]
            PH["Lambda PrivacyHandler"]
            PD["Lambda PrivacyDispatch"]
            DG["Lambda Digest<br/>opcional"]
        end

        subgraph TB3D["TB-2d · Datos"]
            CT[("DynamoDB ChatTable<br/>Stream NEW_AND_OLD · PITR")]
            DL[("DynamoDB DeletionLedger<br/>Stream NEW_IMAGE · PITR")]
            PQ[["SQS PrivacyQueue"]]
            DLQ1[["SQS FanoutFailures DLQ"]]
            DLQ2[["SQS PrivacyFailures DLQ"]]
            DLQ3[["SQS PrivacyDispatchFailures DLQ"]]
            SM[("Secrets Manager<br/>VAPID · secretos IdP")]
            VK[("Valkey Serverless<br/>opcional · VPC")]
        end

        SES["SES SendEmail"]
        EB["EventBridge diario"]
        CW["CloudWatch Logs + Alarmas<br/>sin acciones SNS"]
        CFN["CloudFormation<br/>despliega toda la pila"]
    end

    SPA -->|"HTTPS GET estáticos"| CF
    CF -->|"OAC firmado"| S3
    SPA <-->|"OAuth code + PKCE + state"| COG
    COG <-->|"OIDC / SAML"| IDP
    COG -->|"PostConfirmation"| CO
    SPA -->|"HTTPS + Bearer ID token"| HTTPAPI
    HTTPAPI --> HH
    SPA <-->|"WSS ?ticket= un solo uso"| WSAPI
    WSAPI --> SH
    HH <--> CT
    HH -->|"Put solicitud de borrado"| DL
    HH -->|"RevokeToken"| COG
    SH <--> CT
    CO <--> CT
    CT -->|"Stream filtro MSG"| FO
    FO <--> CT
    FO -->|"postToConnection"| WSAPI
    FO -->|"GetSecretValue"| SM
    FO -->|"VAPID push vacío"| PUSHP
    PUSHP --> SW
    FO -.->|"fallo agotado"| DLQ1
    DL -->|"Stream INSERT"| PD
    PD --> PQ
    PD -.-> DLQ3
    PQ --> PH
    PQ -.-> DLQ2
    PH <--> CT
    PH <--> DL
    PH -->|"AdminDeleteUser"| COG
    HH <-.-> VK
    SH <-.-> VK
    EB --> DG
    DG -->|"Scan"| CT
    DG --> SES
    SES --> MAIL
    HH & SH & FO & PH & PD --> CW
    GH -->|"OIDC AssumeRoleWithWebIdentity"| CFN
    WS_OP -->|"credenciales del perfil local"| CFN
```

### Fronteras de confianza

| Frontera | Qué la cruza | Control existente (archivo:línea) |
| --- | --- | --- |
| TB-0 → TB-1 (Internet → borde) | Estáticos, tokens, tickets, mensajes, acciones | TLS y HSTS (`infra/app.ts:50,232`), WAF solo en CloudFront (`infra/app.ts:39-47,54`), JWT authorizer HTTP (`infra/app.ts:204`), throttling de etapa (`infra/app.ts:208,220`), CORS (`infra/app.ts:205`), CSP (`infra/app.ts:225-230`) |
| TB-1 → TB-2 (API Gateway → Lambda) | Claims del JWT, cuerpo JSON, `connectionId` | `token_use` y `sub` (`server/http.ts:355-357`), revocación (`server/http.ts:370`), ticket (`server/realtime.ts:48-58`), validación (`server/data.ts:62-70`) |
| TB-2 → TB-2d (Lambda → datos) | Lecturas y escrituras por usuario y conversación | IAM con `LeadingKeys` (`infra/app.ts:149-179`), transacciones condicionales (`server/data.ts:127-135`), cifrado (`infra/app.ts:103,115`) |
| TB-2 ↔ TB-3 (AWS ↔ terceros) | Assertions de IdP, notificaciones push, correo | Mapeo `email_verified` (`infra/app.ts:79-84`), endpoints push permitidos (`server/http.ts:185-186`), payload vacío (`server/realtime.ts:120`), digest sin contenido (`server/realtime.ts:195`) |
| TB-4 → AWS (CI → plano de control) | Plantilla CloudFormation y assets | OIDC, SHA fijados, separación de jobs, integridad del artefacto (`.github/workflows/deploy-chat.yml:10-94`) |
| TB-5 → AWS (estación → plano de control) | Bootstrap, deploy manual, reconciliación PITR | **Ninguno en el repo** (`README.md:32-37`) |
| VPC (Lambdas ↔ Valkey) | Presencia y typing | Security group solo desde las Lambdas (`infra/app.ts:121-123`), TLS (`server/presence.ts:6`) |

## 2. Escala de riesgo

Se usa la misma escala que `seguridad/README.md`. **Probabilidad (P)** vale 1 si requiere condiciones poco habituales, 2 si requiere contexto o acceso concreto y 3 si es fácil para el actor descrito. **Impacto (I)** vale 1 si es limitado, 2 si afecta a una cuenta, grupo o proceso acotado y 3 si supone pérdida de control de una cuenta, exposición masiva de datos o caída del servicio. **Riesgo = P × I**: alto de 6 a 9, medio de 3 a 4 y bajo de 1 a 2. Los valores corresponden al **riesgo residual** con los controles del commit base.

El **estado** toma uno de estos valores: *Mitigado* (control en el código y probado), *Mitigado · verificar en AWS*, *Parcial* o *Abierto* (solo hay propuesta).

## 3. Tabla STRIDE por elemento

| ID | Componente | STRIDE | Amenaza concreta | P | I | Riesgo | Mitigación existente (archivo:línea) | Mitigación propuesta | Estado | Hallazgo |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T-01 | HttpHandler · ChatTable | I, E | **IDOR por `conversationId`.** Un usuario autenticado cambia `{id}` en `/v1/conversations/{id}/messages`, `/members`, `/read` u `/owner`, o el `cid` de `/reports`. El `cid` de un chat directo es predecible: `sha256(uidA:uidB)` (`server/http.ts:241`). | 1 | 3 | 3 Medio | `membership()` (`server/data.ts:72-76`) se aplica antes de cualquier sub-ruta (`server/http.ts:261`). Reportes: `server/http.ts:162`. `read`/`delivered` solo escriben `MEMBER#<uid>` propio (`server/http.ts:295`). La exportación fija `pk=USER#uid` y comprueba `senderId` (`server/http.ts:200-205`). El cursor de bandeja se valida (`server/data.ts:159-162`). Prueba D-04 (`seguridad/pruebas/http-local.cjs:95`). | Matriz automatizada ruta × rol (no miembro, member, admin, owner, ex-miembro) ejecutada en CI. Añadir `http-local.cjs` al workflow. | Mitigado | H-05 (relacionado) |
| T-02 | SocketHandler | I, E | **IDOR por `cid` en WebSocket.** Se envían `sendMessage` o `typing` con el `cid` de una conversación ajena. | 1 | 3 | 3 Medio | `saveMessage`: membresía y condición transaccional `MEMBER#` (`server/data.ts:117,129`). `typing`: `membership` (`server/realtime.ts:81`). | Prueba de regresión WebSocket para `typing` y `sendMessage` con `cid` ajeno (hoy no existe). | Mitigado | — |
| T-03 | API GW WebSocket `$connect` | S, D | **`$connect` sin autenticación en API Gateway.** Cualquiera abre WSS sin credenciales y cada intento invoca la Lambda y una lectura de DynamoDB. | 3 | 1 | 3 Medio | Sin ticket válido devuelve 401 (`server/realtime.ts:49-51`), así que no hay suplantación. Throttling de etapa de 3000/1000 (`infra/app.ts:220`). | Lambda o request authorizer con caché que rechace sin `ticket` antes de invocar el handler. Límite de conexiones por usuario. | Parcial | H-16 |
| T-04 | TICKET del WebSocket | S, I | **Robo o reutilización del TICKET.** El ticket viaja en la query string (`src/main.ts:160`) y puede quedar en el historial, en un proxy corporativo o en logs. | 1 | 2 | 2 Bajo | Un solo uso, con borrado transaccional (`server/realtime.ts:53-54`). TTL de 45 s (`server/http.ts:220`). 122 bits (`randomUUID`). Ligado a `sessionId` y a la revocación (`server/realtime.ts:51,56`). Cuota de 12/min (`server/http.ts:218`). Los access logs no registran la query (`infra/app.ts:196-200`). Prueba `server/security.test.ts:73`. | Enviar el ticket en `Sec-WebSocket-Protocol` en lugar de la query. Ligarlo a la IP de origen (`requestContext.identity.sourceIp`). | Mitigado | H-04 |
| T-05 | SocketHandler · Fanout | S, E | **Conexión WebSocket viva tras logout o expiración.** La conexión sigue abierta hasta 2 h (`ttl(7200)`). | 1 | 2 | 2 Bajo | Cada orden comprueba `tokenExp` y revocación (`server/realtime.ts:66`). La entrega comprueba lo mismo (`server/realtime.ts:38`). El cliente cierra antes de expirar (`src/main.ts:162`). Prueba `server/security.test.ts:73`. | `DeleteConnection` (`@connections` DELETE) al revocar la sesión. | Mitigado | H-04 |
| T-06 | SPA · mensajes y perfil | T, I | **XSS almacenado en mensajes** (hasta 4000 caracteres), `displayName` o `status` que se ejecuta en el navegador de otros miembros y roba tokens de memoria. | 1 | 3 | 3 Medio | Interpolación de Angular con escape (`src/chat.html:128,92,94`). No hay `innerHTML` ni `bypassSecurityTrust*` en `src/`. CSP `script-src 'self'`, `object-src 'none'` y `base-uri 'self'` (`infra/app.ts:226-227`). Push y digest no llevan texto (`server/realtime.ts:120,195`). DAST: [ZAP baseline](security-tests/dast/README.md) 10055 detectó `style-src 'unsafe-inline'` y la falta de `form-action`. El commit `2b17136` (rama `fix/cabeceras-seguridad`, pendiente de merge a `main`) añade `form-action 'self'` y deja `style-src 'self'`. Desplegado en dev, ZAP ya no reporta esas dos alertas. | Regla Semgrep en CI que falle ante `innerHTML`, `[innerHTML]` o `bypassSecurityTrust`. Añadir `require-trusted-types-for 'script'`. Sanitizar o normalizar en el servidor, como pide el PDF (§3.9). | Mitigado (verificado con ZAP el 1 de diciembre) | H-23 |
| T-07 | SPA · avatar | I, T | **Avatar como vector.** (a) `javascript:` o `data:` para XSS. (b) URL HTTPS de un servidor del atacante que registra IP, User-Agent y hora de cada miembro que abre la lista de miembros (rastreo y desanonimización). | 3 | 1 | 3 Medio | (a) El servidor solo acepta `https:` de hasta 2048 caracteres (`server/http.ts:97`) y Angular sanea `[src]` (`src/chat.html:91`). (b) Solo `referrerpolicy="no-referrer"` (`src/chat.html:91`). La CSP `img-src 'self' https: data:` (`infra/app.ts:229`) permite cualquier host; [ZAP baseline](security-tests/dast/README.md) 10055 (*Wildcard Directive*) lo confirma en el sitio desplegado. | Subir el avatar a S3 con URL prefirmada y servirlo desde el propio dominio (alineado con "Adjuntos" del PDF §7). Restringir `img-src` a `'self'`. Mientras tanto, mostrar el avatar externo solo tras una acción del usuario. | Abierto (b) / Mitigado (a) | H-15 |
| T-08 | Cognito · federación | S | **Enlace de cuentas federadas.** (a) Toma de cuenta: un atacante registra en un IdP el correo de la víctima sin verificarlo y espera un enlace automático por correo. (b) Duplicados: el mismo correo produce un perfil nativo y otro federado (o uno por IdP), y ambos aparecen en la búsqueda por correo. (c) Un emisor Microsoft `common`/`organizations` o un SAML corporativo que afirma `email_verified` para dominios ajenos. | 2 | 2 | 4 Medio | No hay enlace automático: la identidad es el `sub` de Cognito (`server/http.ts:357`) y no existe un trigger pre-sign-up. `email_verified` mapeado desde un claim firmado y obligatorio para Facebook y SAML (`infra/app.ts:79-84`). La API rechaza correos sin verificar (`server/http.ts:12`). El directorio solo muestra perfiles verificados cuyo correo coincide (`server/http.ts:110`). El índice `EMAIL#` no es único (`server/http.ts:24,105`). Prueba `server/security.test.ts:204`. | Trigger PreSignUp con política explícita: rechazar el alta federada si ya existe el correo, o enlazar con `AdminLinkProviderForUser` solo tras probar el control de ambas cuentas. Mostrar el proveedor de origen en los resultados. Fallar la síntesis si `oidc_issuer` termina en `/common` u `/organizations`. | Parcial | H-13, H-17 |
| T-09 | Cognito User Pool | S, D | **Credential stuffing, fuerza bruta y registro masivo** contra Managed Login y `/oauth2/token`. La contraseña mínima es de 8 caracteres y no se comprueban contraseñas filtradas. | 2 | 3 | 6 Alto | `preventUserExistenceErrors` (`infra/app.ts:89`). MFA TOTP opcional (`infra/app.ts:58`). Verificación de correo (`infra/app.ts:57`). El bloqueo progresivo es comportamiento del servicio Cognito, no del repo. | `passwordPolicy` con `minLength: 12`. Web ACL **regional** asociada al User Pool con límite por IP y Bot Control. Evaluar el plan Plus para detectar credenciales comprometidas. MFA obligatorio para cuentas con roles owner/admin de grupos grandes. | Abierto | H-22 |
| T-10 | HTTP API · WS API · Lambdas · DynamoDB | D | **Abuso, spam y agotamiento de costos.** (a) Un usuario consume el límite **global** de la etapa (800 rps HTTP, 3000 WS), compartido con todos. (b) Rutas sin cuota: `PATCH /users/me`, `POST`/`DELETE /blocks/{id}` (cada cambio rota `historyPrivacyVersion` del otro y le invalida la caché, `server/http.ts:151-156`), `read`/`delivered`, `GET /conversations` y `$connect`. (c) `typing` sin Valkey queda limitado por conexión y no por usuario. (d) `CACHING_DISABLED` hace que cada GET del sitio llegue a S3. | 3 | 2 | 6 Alto | Cuotas atómicas por usuario y conversación (`server/data.ts:94-108`) en búsqueda, contactos, reportes, dispositivos, exportación, ticket, alta de conversación, historial, miembros, envío (40/min por usuario y 240/min por conversación) y heartbeat (`server/http.ts:102,125,160,182,198,218,234,267,302,314`; `server/data.ts:115,123`; `server/realtime.ts:72`). Typing con un evento cada 3 s (`server/presence.ts:36-38`, `server/realtime.ts:87`). WAF 3000/IP en CloudFront (`infra/app.ts:44`). Throttling de etapa (`infra/app.ts:208,220`). Prueba `server/security.test.ts:97` y D-07. | Cuotas en las rutas de (b). Máximo de conexiones por usuario en `$connect`. Poner las API detrás de CloudFront con WAF y una cabecera secreta de origen (las HTTP/WS API no admiten WAF), o migrar a REST API con usage plans. Concurrencia reservada en `Fanout`/`SocketHandler` (PDF §3.7). AWS Budgets y Cost Anomaly Detection. Cachear assets con hash. | Parcial | H-02, H-16 |
| T-11 | HttpHandler · búsqueda y contactos | I, D | **Enumeración del directorio y spam de invitaciones.** 20 búsquedas por minuto por cuenta (unas 28.800 al día) confirman qué correos tienen cuenta. 20 invitaciones por minuto permiten acosar. | 2 | 2 | 4 Medio | Cuotas de búsqueda y contacto (`server/http.ts:102,125`). Búsqueda por correo exacto, sin prefijos (`server/http.ts:105,110`). Bloqueos (`server/http.ts:108,134`). | Cuota diaria además de la por minuto. Opción de privacidad "no ser encontrable por correo". Las invitaciones pendientes no notifican hasta aceptarse. | Parcial | H-08, H-16 |
| T-12 | HttpHandler · PrivacyHandler · DeletionLedger | T, D | **Borrado de cuenta (F15) con una sesión robada o sin consentimiento.** | 1 | 3 | 3 Medio | Desafío de 5 min, `nonce` y `auth_time` estrictamente posterior (`server/deletion.ts:11-39`). `prompt=login` (`src/session.ts:47-50`). El cliente comprueba `sub` y `nonce` (`src/session.ts:74`). Cuota de 3/min (`server/deletion.ts:12`). Pruebas `server/security.test.ts:36` y `server/session.test.ts:106`. | Comprobar en AWS que cada IdP federado respeta `prompt=login` (si no, `auth_time` es el de Cognito). Notificar el borrado por correo con una ventana de cancelación. | Mitigado · verificar en AWS | H-01 |
| T-13 | HttpHandler `/account/export` | I | **Exfiltración por exportación (F15).** Con un token robado (por ejemplo, tras un XSS), se descarga perfil, contactos, bloqueos, reportes, dispositivos y todos los mensajes escritos, sin reautenticación. | 2 | 2 | 4 Medio | Cuota de 120 páginas de 50 por minuto (`server/http.ts:198`). Auditoría `account.export` (`server/security.ts:56`, `server/http.ts:386`). Excluye `CONN#`, `REVOKED#`, `LIMIT#` y `DELETE_CHALLENGE#` (`server/http.ts:208`). | Exigir el mismo desafío `nonce`/`auth_time` que el borrado, o generar la exportación de forma asíncrona y enviarla por correo verificado con un enlace firmado de un solo uso. Alarma sobre `account.export`. | Abierto | H-18 |
| T-14 | PrivacyDispatch · PrivacyQueue · DLQs · PITR | T, R | **Borrado incompleto o reaparición de datos** por un fallo silencioso de la cola, una restauración PITR o logs que conservan el `uid`. | 1 | 3 | 3 Medio | Ledger independiente con PITR y protección de borrado (`infra/app.ts:111-117`). Stream con bisect, reintentos y DLQ (`infra/app.ts:170-173`). PrivacyQueue con DLQ y `maxReceiveCount` 5 (`infra/app.ts:131`). Idempotencia (`server/deletion.ts:41-62`). Anonimización (`server/http.ts:395-404`). Reconciliación (`server/reconcile-privacy.ts:1-39`). Alarmas de DLQ (`infra/app.ts:243-244`). | Acciones SNS en las alarmas (ver T-26). Simulacro de PITR trimestral (PDF §5.7). Política de retención de 35 días de PITR documentada al usuario. | Parcial | H-12, H-21 |
| T-15 | GitHub Actions · pipeline | T, E | **Compromiso del pipeline.** (a) Una dependency confusion o un paquete npm comprometido ejecuta `postinstall` en el job `verify` (`npm ci` con scripts, `:33`) y **altera `cdk.out`** antes de subirlo. `deploy` confía en ese artefacto. (b) Una acción de terceros comprometida. (c) Un merge a `main` sin revisión despliega con `--require-approval never`. (d) Una política de confianza OIDC demasiado amplia. | 2 | 3 | 6 Alto | `permissions: contents: read` (`:10-11`). `id-token: write` solo en `deploy` (`:61-63`). `deploy` no corre en PR (`:54`). Acciones fijadas por SHA (`:21,26,46,69,72,79,88`). `persist-credentials: false` (`:22-23,70-71`). `npm ci --ignore-scripts` en deploy (`:77`). Artefacto por ID con `digest-mismatch: error` (`:78-82`). Sesión STS de 30 min (`:93`). Comprobación de `SitePaused` (`:96-119`). **PR #2 (en main):** `.github/workflows/ci-security.yml` corre gitleaks, Semgrep, CodeQL, `npm audit --audit-level=high` y Syft/Grype como bloqueantes en cada PR y push (jobs en `ci-security.yml:29,47,64,84,97`), y OSV-Scanner y Checkov en modo reporte (`:144,185`). `verify` comprueba con `jq` el dominio de Cognito antes de empaquetar el ensamblado (`deploy-chat.yml:41-44` en `origin/main`). **Rol `github-oidc-deploy`** (creado en AWS, fuera del repo; política descrita en `docs/ci-security.md:106-109`): el `sub` del token OIDC se limita a `main` y la política de confianza acepta los dos formatos del `sub` de `main`, el clásico y el inmutable (verificado con `aws iam get-role --role-name github-oidc-deploy` el 1 de diciembre de 2026: la condición `sub` lista `repo:Luis-045/Software-seguro:ref:refs/heads/main` y `repo:Luis-045@206563033/Software-seguro@1476169127:ref:refs/heads/main`). La política de permisos es mínima: `cloudformation:DescribeStacks` sobre `Chat-dev` y `sts:AssumeRole` sobre los roles `deploy` y `file-publishing` del bootstrap de CDK. **Riesgo aceptado** (`docs/ci-security.md:105-111`): el `cfn-exec-role` del bootstrap conserva `AdministratorAccess` (valor por defecto de `cdk bootstrap`). A través del rol `deploy`, CloudFormation ejecuta los cambios con él, así que cualquier cambio que llegue a `main` puede crear o modificar cualquier recurso de la cuenta. Lo acotan: despliegue solo desde `main` (`if:` del job en `deploy-chat.yml:61` y `sub` OIDC), ensamblado verificado en `verify` y pipeline de seguridad en cada PR. | Repetir `cdk bootstrap` con `--cloudformation-execution-policies` limitada a los servicios del stack (Cognito, Lambda, DynamoDB, API Gateway v2, CloudFront, WAF, S3, CloudWatch Logs, SQS, ElastiCache, roles IAM propios y lectura de Secrets Manager; `docs/ci-security.md:112`). `environment: production` con revisores obligatorios en `deploy` (cambia el `sub`: habría que actualizar la política de confianza). `npm ci --ignore-scripts` también en `verify` (o `npm rebuild` solo de los paquetes permitidos). `cdk diff` publicado y aprobado. `npm audit signatures`. CODEOWNERS en `.github/` e `infra/`. | Parcial: (d) mitigado por el rol `github-oidc-deploy`; (a) y (c) abiertos; `cfn-exec-role` con `AdministratorAccess` como riesgo aceptado | H-06, H-19 |
| T-16 | GitHub Actions · repo | I | **Secretos en CI o en el código**, por ejemplo claves de IdP o VAPID commiteadas, o logs que imprimen credenciales. | 1 | 3 | 3 Medio | El workflow no usa `secrets.*`, solo `vars.AWS_DEPLOY_ROLE_ARN` (`:91`) y OIDC. `mask-aws-account-id` (`:94`). Los secretos de los IdP se pasan como referencia dinámica de Secrets Manager (`infra/app.ts:75`). VAPID se lee en tiempo de ejecución (`server/realtime.ts:113-116`). `git grep` manual de patrones (`seguridad/pruebas-de-seguridad.md`). **PR #2 (en main):** gitleaks 8.30.1 sobre **todo** el historial, bloqueante, en `.github/workflows/ci-security.yml` (job en `ci-security.yml:29`) y como hook de pre-commit (`.pre-commit-config.yaml:7-10`). | GitHub secret scanning con push protection. Fallar el workflow si el template sintetizado contiene `-----BEGIN` o `AKIA`. Seguir el procedimiento `.gitleaksignore` con revocación previa que documenta `docs/ci-security.md`. | Mitigado con el PR #2 (en main) | H-19 |
| T-17 | Estación de trabajo del operador | S, E | **Credenciales de larga duración.** Access keys en `~/.aws/credentials` usadas para `cdk bootstrap`, `cdk deploy` y `privacy:reconcile` (`README.md:32-37,47`; `seguridad/antes-y-despues.md:51`). Un infostealer o un repo malicioso clonado obtiene control de la cuenta, incluido el borrado de datos y Cognito. | 2 | 3 | 6 Alto | **Ninguna en el repo.** El CI no las necesita gracias a OIDC (`.github/workflows/deploy-chat.yml:87-94`). | IAM Identity Center (`aws sso login`) con MFA y sesiones de 1 a 4 h. SCP que deniegue `iam:CreateAccessKey` a usuarios humanos. Regla de AWS Config `access-keys-rotated` / `iam-user-unused-credentials-check`. Documentar en el README el uso de `--profile` con SSO. Deploy manual solo como break-glass. | Abierto (propuesta) | H-20 |
| T-18 | Cognito · dominio de Managed Login | I | **Exposición del ID de cuenta AWS.** `domainPrefix` = `chat-<stage>-<ACCOUNT_ID>` (`infra/app.ts:61`) aparece en la URL pública de login, en `/config.json` (`infra/app.ts:251`), en la CSP `connect-src` de cada respuesta (`infra/app.ts:229`) y en los callbacks registrados en los IdP (`infra/app.ts:257-258`). Facilita reconocimiento dirigido (enumeración de roles y recursos entre cuentas, phishing con contexto) y contradice el enmascarado del CI. | 3 | 1 | 3 Medio | Se puede sobrescribir con `-c domainPrefix` (`infra/app.ts:61`, `README.md:40`). El CI enmascara el ID en logs (`.github/workflows/deploy-chat.yml:94`). En el despliegue dev se usó `-c domainPrefix=softseg-chat-dev`: la salida `FederationCallback` es `https://softseg-chat-dev.auth.us-east-1.amazoncognito.com/oauth2/idpresponse` y `SiteUrl` es `https://d19t42cs5it98.cloudfront.net` (según la salida del despliegue que informó el equipo). **PR #2 (en main):** la configuración pasa a estar versionada: `cdk.json:5-9` define `context.stages.dev.domainPrefix = softseg-chat-dev`, `infra/app.ts:30-32` lo lee por stage (un `-c` explícito sigue teniendo prioridad), `infra/app.ts:63` mantiene `ACCOUNT_ID` como respaldo, y `verify` falla si la plantilla no tiene exactamente `Domain: softseg-chat-dev` (`deploy-chat.yml:41-44`). Líneas en `origin/main`. | Prefijo por defecto no derivable (por ejemplo, un hash con sal del stage) o dominio personalizado con ACM. Test de síntesis que falle si `AWS::Cognito::UserPoolDomain.Domain` contiene `AWS::AccountId`. Volver a registrar callbacks en los IdP al cambiarlo. | Mitigado en dev por configuración versionada (`cdk.json`, PR #2, en main); los demás stages siguen exponiendo el ID por defecto | H-14 |
| T-19 | CloudFront · S3 | T | **Desfiguración o inyección en la SPA** mediante escritura en el bucket. | 1 | 3 | 3 Medio | `BLOCK_ALL`, `enforceSSL`, versionado (`infra/app.ts:38`). OAC (`infra/app.ts:50`). Solo `BucketDeployment` escribe (`infra/app.ts:249-255`). | CloudTrail data events sobre el bucket y alarma ante `PutObject` fuera del rol de despliegue. | Mitigado | — |
| T-20 | CloudFront · WAF | D | **DoS o scraping en el borde.** | 2 | 1 | 2 Bajo | WAF Common + Rate (`infra/app.ts:43-44`). | Bot Control (PDF §3.1). Caché para los assets con hash. | Parcial | — |
| T-21 | Fanout | I | **Entrega a no-miembros, a bloqueados o a sesiones revocadas.** | 1 | 3 | 3 Medio | `canReadMessage` doble (`server/realtime.ts:133,137`). Bloqueos (`server/realtime.ts:139-143`). Sesión activa y `tokenExp` (`server/realtime.ts:38`). Perfil en borrado (`server/realtime.ts:137`). Prueba `server/security.test.ts:115`. | Prueba unitaria del propio `distribute` (hoy se prueba la regla, no la Lambda). | Mitigado | H-05 |
| T-22 | Fanout · FanoutFailures DLQ | D, R | **Poison pill o fallo de entrega** que congela la conversación. | 1 | 2 | 2 Bajo | Bisect, `reportBatchItemFailures`, 5 reintentos, DLQ (`infra/app.ts:180-184`; `server/realtime.ts:150-166`). Catch-up `afterSeq` (`server/http.ts:266-289`). Alarmas de IteratorAge y DLQ (`infra/app.ts:241-242`). | Acciones en las alarmas (T-26). | Mitigado | H-21 |
| T-23 | Web Push · Service Worker | I | **Notificación de otra cuenta en un navegador compartido**, o push a un endpoint arbitrario (SSRF hacia hosts internos). | 1 | 1 | 1 Bajo | Vínculo endpoint ↔ uid ↔ sesión (`server/security.ts:34-49`). Payload `'{}'` (`server/realtime.ts:120`). Aviso genérico (`src/sw.js:1-6`). Limpieza al cambiar de cuenta (`src/main.ts:146-153`). Hosts permitidos sin puerto ni credenciales (`server/http.ts:185-186`). Prueba `server/security.test.ts:187`. | — | Mitigado | H-09 |
| T-24 | ChatTable · roles IAM | E, T | **Una Lambda comprometida lee o escribe fuera de su ámbito.** | 1 | 3 | 3 Medio | `LeadingKeys` por función (`infra/app.ts:149-179`). `Confirmed` limitado a `USER#`, `NAME#` y `EMAIL#` (`infra/app.ts:161`). | IAM Access Analyzer `validate-policy` o checkov sobre `cdk.out` en CI. Sustituir el `Scan` de `Digest` (`infra/app.ts:188`) por un GSI de suscriptores. | Parcial | H-03 |
| T-25 | Logs y auditoría | R | **Repudio de acciones sensibles** (transferencia, borrado de grupo, bloqueo, exportación, borrado de cuenta). | 2 | 2 | 4 Medio | Evento `security_audit` con acción, objetivo, actor, estado y `requestId` (`server/http.ts:386`; `server/security.ts:51-69`). Fin de borrado (`server/realtime.ts:177`). JSON y 30 días (`infra/app.ts:134-142`). Access logs de API Gateway (`infra/app.ts:194-201`). Prueba `server/security.test.ts:221`. | Auditar `SocketHandler` (conexiones, envíos rechazados). CloudTrail organizacional con validación de integridad. Retención de 1 año en un grupo de solo lectura para operadores. | Parcial | H-11 |
| T-26 | CloudWatch · alarmas | R, D | **Detección sin respuesta.** Las alarmas de DLQ, IteratorAge, latencia y 5xx no tienen acciones, así que un borrado fallido o un abuso pasan inadvertidos. | 2 | 2 | 4 Medio | Las alarmas existen (`infra/app.ts:239-246`). | Tema SNS con suscripción on-call y `alarm.addAlarmAction(new SnsAction(topic))`. Test de síntesis que exija `AlarmActions` no vacío. | Abierto | H-21 |
| T-27 | SPA · almacenamiento local | I | **Rastros en un navegador compartido** (historial en IndexedDB, pendientes) o **robo de tokens** por un script del mismo origen. | 2 | 2 | 4 Medio | Tokens solo en memoria (`src/session.ts:22`). Migración de `sessionStorage` (`src/session.ts:26-28`). Limpieza al cerrar sesión (`src/main.ts:134-145`). Pendientes con caducidad de 24 h (`src/session.ts:150-163`). Pruebas `server/session.test.ts:48,84,131`. | Caducidad del historial cacheado en `chat-history`. Opción "dispositivo compartido" sin caché. BFF con cookie `HttpOnly` (residual de `seguridad/correcciones-de-seguridad.md`). | Parcial | H-04, H-10 |
| T-28 | Valkey (opcional) | T, I | **Manipulación de la presencia** desde otro recurso de la VPC. | 1 | 1 | 1 Bajo | Security group solo desde las Lambdas (`infra/app.ts:121-123`). TLS (`server/presence.ts:6`). Fail-open (`server/presence.ts:10-17`). | Autenticación IAM o RBAC de usuario en ElastiCache. | Mitigado | — |
| T-29 | Digest · SES | S, I | **Correo de resumen** usado para filtrar contenido o como canal de phishing. | 1 | 1 | 1 Bajo | Texto fijo sin contenido (`server/realtime.ts:195`). Solo perfiles verificados con opt-in (`server/realtime.ts:189`). `ses:SendEmail` limitado a una identidad (`infra/app.ts:190`). | DKIM/DMARC en el dominio remitente (fuera del repo). | Mitigado | — |
| T-30 | HttpHandler · tipo de token | S | **Uso de un token de otro cliente o de otro tipo** (por ejemplo, un access token de otra app del mismo pool). | 1 | 2 | 2 Bajo | Audiencia = client ID (`infra/app.ts:204`). `token_use === 'id'` (`server/http.ts:356`). `origin_jti` obligatorio (`server/security.ts:71-75`). | Migrar a access token con scopes propios (las buenas prácticas de OAuth reservan el ID token para el cliente). | Mitigado | — |

## 4. Hallazgos nuevos (H-14 a H-23)

Estos hallazgos complementan H-01 a H-13 de `seguridad/README.md`. La evidencia es estática (código e IaC del commit base). Ninguno se ha verificado en una cuenta AWS, salvo el estado de H-14 en dev, que procede de la salida del despliegue que informó el equipo.

| ID | Hallazgo | Amenazas | Riesgo | Evidencia |
| --- | --- | --- | --- | --- |
| H-14 | El ID de cuenta AWS queda expuesto en el dominio de Cognito, en `config.json` y en la CSP. Mitigado en dev por configuración versionada: `cdk.json` con `stages.dev.domainPrefix = softseg-chat-dev` y comprobación `jq` en `verify` (PR #2, en main). Los demás stages siguen exponiendo el ID por defecto. | T-18 | Medio · 3×1 (valor por defecto) | `infra/app.ts:61,229,251` (base `59d1a40`); `origin/main`: `cdk.json:5-9`, `infra/app.ts:30-32,63`, `deploy-chat.yml:41-44` |
| H-15 | El avatar con URL HTTPS arbitraria sirve como píxel de rastreo de los miembros | T-07 | Medio · 3×1 | `server/http.ts:97`, `src/chat.html:91`, `infra/app.ts:229` |
| H-16 | Hay rutas y conexiones sin cuota y límites de etapa compartidos por todos los usuarios | T-03, T-10, T-11 | Alto · 3×2 | `server/http.ts:93-99,148-158,291-300`; `infra/app.ts:208,216,220` |
| H-17 | Las identidades federadas no se unifican: hay perfiles duplicados por correo y el emisor OIDC no está acotado a un tenant | T-08 | Medio · 2×2 | `server/http.ts:24,105`; `infra/app.ts:69,72-87` |
| H-18 | La exportación de datos personales no exige reautenticación | T-13 | Medio · 2×2 | `server/http.ts:197-211` |
| H-19 | El artefacto desplegado sale de un job que ejecuta scripts de instalación. No hay aprobación de despliegue, ni SAST, SCA o escaneo de secretos en CI. **SAST, SCA y escaneo de secretos: corregidos en el PR #2 (en main)** con `ci-security.yml`. Siguen abiertos los scripts de instalación en `verify` y la falta de `environment` con revisores. El `cfn-exec-role` con `AdministratorAccess` queda como riesgo aceptado (T-15). | T-15, T-16 | Alto · 2×3 | `.github/workflows/deploy-chat.yml:31-37,53-63,111-112` (base `59d1a40`); `origin/main`: `.github/workflows/ci-security.yml`, `docs/ci-security.md:105-112` |
| H-20 | Operar AWS con credenciales de larga duración en estaciones de trabajo | T-17 | Alto · 2×3 | `README.md:32-37,47`; `seguridad/antes-y-despues.md:51` |
| H-21 | Las alarmas no tienen acciones de notificación | T-14, T-22, T-26 | Medio · 2×2 | `infra/app.ts:239-246` |
| H-22 | La política de contraseñas es la de Cognito por defecto (8) y no hay protección anti-automatización en Cognito | T-09 | Alto · 2×3 | `infra/app.ts:56-60` |
| H-23 | La CSP permite `style-src 'unsafe-inline'`, no define `form-action` y no hay Trusted Types. **Mitigado (verificado con ZAP el 1 de diciembre)**: commit `2b17136`, desplegado en dev. Quedan como propuesta Trusted Types y la regla Semgrep (T-06). | T-06 | Bajo · 1×2 | `infra/app.ts:225-230`; [ZAP baseline](security-tests/dast/README.md) alerta 10055: antes y después (1 de diciembre de 2026) |

## 5. Top 5 de riesgos

Ordenados por riesgo residual y, a igual puntuación, por impacto:

1. **T-17 · Credenciales de larga duración en estaciones de trabajo (H-20), 6 Alto.** Es el único camino al plano de control que no pasa por OIDC ni por revisión. Afecta a toda la cuenta, incluido `AdminDeleteUser` y las tablas con `RETAIN`. *Primera acción:* Identity Center con MFA y una SCP contra access keys.
2. **T-15 · Compromiso del pipeline (H-06, H-19), 6 Alto.** La separación verify/deploy protege el token OIDC pero no la integridad de `cdk.out`: un `postinstall` malicioso en `verify` decide qué se despliega, y se despliega sin aprobación. El PR #2 (en main) limita el rol OIDC (`github-oidc-deploy`, `sub` solo de `main`, política mínima) y añade el pipeline de seguridad, pero el `cfn-exec-role` del bootstrap sigue con `AdministratorAccess` (riesgo aceptado). *Primera acción:* `environment` con revisores y `--ignore-scripts` también en `verify`; después, bootstrap con `--cloudformation-execution-policies` limitadas.
3. **T-09 · Credential stuffing y registro masivo en Cognito (H-22), 6 Alto.** Contraseñas de 8 caracteres, sin detección de credenciales filtradas, sin WAF en el User Pool y con MFA opcional. *Primera acción:* `minLength: 12` y una Web ACL regional asociada al pool.
4. **T-10 · Abuso, spam y costos (H-02, H-16), 6 Alto.** Las cuotas por usuario cubren las rutas caras, pero el WAF no protege las API, los límites de etapa son globales y quedan rutas y `$connect` sin cuota. *Primera acción:* cuotas en las rutas restantes, límite de conexiones por usuario y AWS Budgets.
5. **T-13 · Exfiltración por exportación sin reautenticación (H-18), 4 Medio.** Convierte cualquier robo de token (T-06, T-27) en una exportación completa de los datos personales. *Primera acción:* reutilizar el desafío `nonce`/`auth_time` del borrado.

Vigilancia cercana: **T-08** (enlace de cuentas federadas, 4) y **T-26** (alarmas sin acción, 4). Sin T-26, la detección de T-10 y T-14 no llega a nadie.

## 6. Matriz de trazabilidad

`Requerimiento → amenaza → prueba → hallazgo → corrección → control en el pipeline`. Las pruebas `server/*.test.ts` se ejecutan en CI mediante `npm test` (`.github/workflows/deploy-chat.yml:35`). `seguridad/pruebas/http-local.cjs` (D-01 a D-11) **solo se ejecuta a mano**. Semgrep, `npm audit` y el escaneo de secretos se ejecutan en CI con `.github/workflows/ci-security.yml` (PR #2, en main).

| Requerimiento | Amenaza | Prueba | Hallazgo | Corrección (archivo:línea) | Control en el pipeline |
| --- | --- | --- | --- | --- | --- |
| RS-11 Autorización por membresía | T-01, T-02 | D-04 (`seguridad/pruebas/http-local.cjs:95`, manual); `server/security.test.ts:115` | H-05 | `server/data.ts:72-82`; `server/http.ts:55-57,261,275-281` | `npm test` (`deploy-chat.yml:35`). **Propuesta:** ejecutar `http-local.cjs` en `verify` y añadir pruebas WS de `cid` ajeno. |
| RS-13 Visibilidad del historial | T-21 | `server/security.test.ts:115`; `server/history.test.ts:6`; D-05, D-06 (`http-local.cjs:96,99`) | H-05 | `server/realtime.ts:133-143`; `server/http.ts:272-288` | `npm test` |
| RS-12 Roles atómicos | T-01 | `server/security.test.ts:141` | H-07 | `server/http.ts:69,320,335` | `npm test` |
| RS-14 Contacto mutuo | T-11 | `server/security.test.ts:161` | H-08 | `server/http.ts:239,251`; `server/data.ts:130` | `npm test` |
| RS-08 Revocación de sesión | T-05, T-27 | `server/security.test.ts:73`; `server/session.test.ts:48,84,106,131`; D-02 (`http-local.cjs:93`) | H-04 | `server/security.ts:11-30`; `server/http.ts:366-370`; `server/realtime.ts:38,56,66`; `src/session.ts:22` | `npm test` |
| RS-09 Ticket del WebSocket | T-03, T-04 | `server/security.test.ts:73` (revocación en WS) | H-04, H-16 | `server/http.ts:217-221`; `server/realtime.ts:48-58` | `npm test`. **Propuesta:** prueba de ticket reutilizado y expirado. |
| RS-17 Anti-XSS y CSP | T-06, T-07 | D-11 (`http-local.cjs:112`, solo comprueba un módulo JS local); Semgrep manual con 0 alertas; [ZAP baseline](security-tests/dast/README.md) alerta 10055 (pasivo, manual) | H-15, H-23 | `src/chat.html:91,128`; `server/http.ts:97`; `infra/app.ts:225-230` | **Ninguno. Propuesta:** Semgrep con regla `innerHTML`/`bypassSecurityTrust` y un test de síntesis que compruebe la CSP. |
| RS-04 Federación | T-08 | `server/security.test.ts:204`; D-03 (`http-local.cjs:94`) | H-13, H-17 | `server/http.ts:12,110`; `infra/app.ts:79-84` | `npm test`, más `npm run synth` (`deploy-chat.yml:37`), que falla si falta `VerifiedEmailClaim` (`infra/app.ts:81`). **Propuesta:** validar `oidc_issuer`. |
| RS-02 / RS-03 Contraseñas y MFA | T-09 | Ninguna | H-22 | — (propuesta) | **Propuesta:** aserción CDK `PasswordPolicy.MinimumLength >= 12`. |
| RS-28 Rate limiting | T-10, T-11 | `server/security.test.ts:97`; D-07 (`http-local.cjs:102`) | H-02, H-16 | `server/data.ts:94-108`; `infra/app.ts:208,220` | `npm test`. **Propuesta:** test que recorra todas las rutas y exija `limitOperation`. |
| RS-10 Reautenticación | T-12, T-13 | `server/security.test.ts:36`; `server/session.test.ts:106` | H-01, H-18 | `server/deletion.ts:11-39`; `src/session.ts:47-50,74` (la exportación queda pendiente) | `npm test` |
| RS-24 Exportación y borrado (F15) | T-12, T-13, T-14 | `server/security.test.ts:36`; prueba de argumentos del script (`seguridad/antes-y-despues.md`) | H-01, H-12, H-18 | `server/deletion.ts:11-80`; `server/http.ts:390-429`; `server/reconcile-privacy.ts:1-39`; `infra/app.ts:111-117,163-173` | `npm test`, `npm run check` (`:34`). **Propuesta:** simulacro de PITR programado (fuera del pipeline). |
| RS-26 Push aislado | T-23 | `server/security.test.ts:187` | H-09 | `server/security.ts:34-49`; `server/realtime.ts:120`; `src/sw.js:1-6` | `npm test` |
| RS-15 Mínimo privilegio | T-24 | Inspección manual del template | H-03 | `infra/app.ts:149-190` | `npm run synth` (`:37`). **Propuesta:** IAM Access Analyzer `validate-policy` o checkov sobre `cdk.out`. |
| RS-29 Auditoría | T-25 | `server/security.test.ts:221` | H-11 | `server/security.ts:51-69`; `server/http.ts:386`; `infra/app.ts:134-142,194-201` | `npm test` |
| RS-30 Alarmas con respuesta | T-14, T-22, T-26 | Ninguna | H-21 | — (propuesta) | **Propuesta:** aserción de síntesis `AlarmActions` no vacío. |
| RS-32 Integridad del pipeline | T-15 | Revisión manual del workflow (`seguridad/antes-y-despues.md`, H-06) | H-06, H-19 | `.github/workflows/deploy-chat.yml:10-94` | Separación verify/deploy, SHA fijados y `digest-mismatch: error`. **Propuesta:** `environment` con revisores y `--ignore-scripts` en verify. |
| RS-33 SCA, SAST y secretos | T-15, T-16 | `npm audit`, Semgrep y `git grep` manuales (`seguridad/pruebas-de-seguridad.md`); evidencia antes y después en `docs/security-tests/antes/` y `docs/security-tests/despues/` (PR #2) | H-19 | `package.json` (`overrides`, incluido `cross-spawn` 7.1.0 del PR #2) | **`.github/workflows/ci-security.yml` (PR #2, en main):** gitleaks, Semgrep, CodeQL, `npm audit --audit-level=high` y Syft/Grype (`--only-fixed --fail-on critical`) bloqueantes; OSV-Scanner y Checkov en modo reporte (bloqueantes con `strict`). |
| RS-23 Secretos en Secrets Manager | T-16 | Ninguna automatizada | H-19 | `infra/app.ts:73-75,178,185`; `server/realtime.ts:113-116` | OIDC sin secretos (`deploy-chat.yml:87-94`). gitleaks en `ci-security.yml:29` y en pre-commit (PR #2, en main). |
| RS-34 Credenciales humanas temporales | T-17 | Ninguna | H-20 | — (propuesta organizativa) | No aplica al pipeline. **Propuesta:** SCP y regla de AWS Config. |
| RS-27 Sin identificadores de cuenta | T-18 | Ninguna | H-14 | `cdk.json:5-9` (`stages.dev.domainPrefix = softseg-chat-dev`) e `infra/app.ts:30-32` (PR #2, en main); los demás stages conservan el valor por defecto con `ACCOUNT_ID` (`infra/app.ts:63`) | Comprobación `jq` del dominio en `verify` (`deploy-chat.yml:41-44`, PR #2, en main). **Propuesta:** test de síntesis que falle si cualquier stage usa `AWS::AccountId` en `UserPoolDomain`. |
| RS-18 / RS-19 Cabeceras y CORS | T-06, T-19 | D-01 a D-10 comprueban `no-store` (`http-local.cjs:90-111`); [ZAP baseline](security-tests/dast/README.md) alertas 10063 (sin `Permissions-Policy`) y 90004 (aceptada) | — | `infra/app.ts:205,223-237`; `server/http.ts:380,384` | `npm run synth`. **Propuesta:** aserción de la `ResponseHeadersPolicy`. |

## 7. Supuestos y límites

- No se inspeccionó la configuración efectiva de AWS ni de GitHub: la política de confianza del rol, la protección de rama, los IdP habilitados, CloudTrail organizacional y GuardDuty. Donde el riesgo depende de ella, se indica "verificar en AWS".
- Los comportamientos propios de los servicios gestionados (bloqueo de Cognito tras intentos fallidos, cifrado SSE-SQS por defecto, Shield Standard) no se cuentan como mitigación del repo.
- `modelado-amenazas-v1.pdf` incluía un componente "Archivos" con URLs firmadas y un cliente desktop. Ninguno existe en el código, así que no se modelan; se registran en [requerimientos-seguridad.md](requerimientos-seguridad.md#diseño-pdf-de-arquitectura-vs-implementación).
