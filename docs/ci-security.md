# Pipeline de seguridad (`.github/workflows/ci-security.yml`)

Se ejecuta en `push` a `main` y a `ci/**`, en `pull_request` y a mano (`workflow_dispatch`). No usa credenciales de AWS, no pide `id-token` y no despliega. El permiso por defecto es `contents: read`. Solo el job `codeql` añade `security-events: write` para publicar en *code scanning*. Todos los `checkout` usan `persist-credentials: false`.

## Jobs

| Job | Herramienta | Qué revisa | ¿Bloquea? |
|---|---|---|---|
| `gitleaks` | gitleaks 8.30.1 | Secretos en **todo** el historial de git | Sí |
| `semgrep` | Semgrep CE 1.187.0, `p/default` + `p/typescript` | SAST sobre `src`, `server` e `infra` (lo mismo que la prueba manual) | Sí |
| `codeql` | CodeQL `javascript-typescript`, `security-extended` | SAST con análisis de flujo de datos | Sí |
| `npm-audit` | `npm audit --audit-level=high` | Avisos altos y críticos del lockfile | Sí |
| `sbom-grype` | Syft 1.57.2 → Grype 0.122.1 | SBOM CycloneDX (artefacto) y compuerta `--only-fixed --fail-on critical` | Sí |
| `osv-scanner` | OSV-Scanner 2.7.1 | Vulnerabilidades del lockfile según OSV.dev (cualquier severidad) | Solo reporte (se vuelve bloqueante con `strict`) |
| `iac` | `npm run build` → `cdk synth` → Checkov 3.4.12 | Plantilla CloudFormation de `Chat-dev` | Solo reporte (se vuelve bloqueante con `strict`) |

### Modo reporte y `strict`

OSV-Scanner y Checkov no bloquean todavía porque fallan con el código actual. Que no bloqueen no significa que pasen en silencio. En cada ejecución:
- el resultado aparece en el **resumen del job**,
- el reporte se sube como **artefacto** (`osv-scanner-report`, `checkov-report`),
- y si hay hallazgos se emite una anotación `::warning::`.

Para hacerlos bloqueantes sin editar el archivo: *Actions → CI security → Run workflow → strict = true*. Las correcciones de la rama de seguridad ya están integradas (`59d1a40`), pero los dos siguen fallando por hallazgos que esa rama no cubre (ver la tabla y la recomendación).

## Antes (`5aba311`) y después (`59d1a40`)

Ambos se ejecutaron con los bloques `run:` del workflow, sin cambios, y en local. Los reportes completos y la versión de cada herramienta están en [`security-tests/antes/`](security-tests/antes/README.md) y [`security-tests/despues/`](security-tests/despues/README.md).

| Escáner | Antes · `5aba311` (2026-11-30) | Después · `59d1a40` (2026-12-01) |
|---|---|---|
| gitleaks | 3 commits, sin fugas · ✅ | 5 commits, sin fugas · ✅ |
| Semgrep | 0 hallazgos en 14 archivos · ✅ | 0 hallazgos en 19 archivos · ✅ |
| npm audit `--audit-level=high` | 11 moderados y 1 bajo, sin altos · ✅ | **1 crítico** (cross-spawn 7.0.6) y 3 moderados · ❌ |
| Syft (SBOM) | 633 componentes | 608 componentes |
| Grype `--only-fixed --fail-on critical` | glob y minimatch (Medium), esbuild (Low) · ✅ | Ninguno · ✅ |
| OSV-Scanner (solo reporte) | 4 vulnerabilidades: esbuild, glob ×2, minimatch · exit 1 | 2 vulnerabilidades: cross-spawn (Critical), glob 14.0.2 (Medium) · exit 1 |
| Checkov (solo reporte) | 130 superados, 39 fallidos, 67 recursos · exit 1 | 154 superados, 45 fallidos, 81 recursos · exit 1 |

**Cómo leer la tabla:**
- **Dependencias.** La rama de seguridad corrigió los tres avisos originales: esbuild 0.28.1, minimatch 11.0.8 por `overrides` y glob 14.0.2. El crítico nuevo, GHSA-ghv9-86vm-4v8m en `cross-spawn` ≤ 7.0.6, se publicó entre las dos ejecuciones y está en **ambos** lockfiles. Si se vuelve a ejecutar hoy sobre `5aba311`, `npm audit` también falla. Entra como dependencia de desarrollo por `@angular/cli` → `@modelcontextprotocol/sdk` y se corrige en 7.1.0.
- **Grype contra OSV/npm.** El mismo día, Grype no tenía todavía el aviso de cross-spawn y OSV.dev y npm sí. Esto confirma que conviene usar más de una fuente.
- **Checkov.** `CKV_AWS_95` (logs de acceso de API Gateway) pasó de 2 a 0. Los fallos subieron de 39 a 45 porque la corrección añadió recursos, y algunos de ellos traen hallazgos propios:
  - los grupos de logs `HttpAccessLogs`, `SocketAccessLogs` y `PrivacyDispatchLogs` no tienen KMS (`CKV_AWS_158`, de 5 a 8),
  - la cola `PrivacyDispatchFailures` (`CKV_AWS_27`),
  - la Lambda `PrivacyDispatch` (`CKV_AWS_115`, `CKV_AWS_116`, `CKV_AWS_117` y `CKV_AWS_173`).

  Los demás fallos ya estaban antes:
  - Lambdas fuera de VPC, sin límite de concurrencia, sin DLQ y sin KMS en variables,
  - logs de S3 y CloudFront (`CKV_AWS_18`, `CKV_AWS_86`),
  - TLS de CloudFront (`CKV_AWS_174`),
  - la regla Log4j del WAF (`CKV_AWS_192`),
  - la política de `BucketDeployment` (`CKV_AWS_111`).

  Varios vienen de la Lambda auxiliar de CDK (`CustomCDKBucketDeployment…`).

### Recomendación: OSV y Checkov

- **OSV-Scanner: sigue en modo reporte.** No tiene umbral de severidad, así que bloquearía por cualquier aviso moderado de una herramienta de desarrollo. Los críticos ya los bloquean `npm-audit` y Grype. OSV queda como segunda fuente, visible en el resumen.
- **Checkov: sigue en modo reporte por ahora, con un paso siguiente concreto.** Revisar los 45 fallos y:
  1. corregir lo barato (KMS en logs y SQS, DLQ, concurrencia),
  2. añadir los aceptados a `--skip-check` en el propio workflow, con su justificación en este documento (por ejemplo `CKV_AWS_117` VPC, que no aplica a este diseño, y los de `CustomCDKBucketDeployment`),
  3. entonces quitar la compuerta `STRICT` para que Checkov bloquee.

  Así detecta regresiones en recursos nuevos, que es justo lo que pasó en este cambio.

## Ciclo completo: hallazgo → bloqueo → corrección

### Caso 1: cross-spawn (aviso existente, detectado en el primer push)

| Paso | Qué pasó | Evidencia |
|---|---|---|
| 1. Hallazgo | Se publica GHSA-ghv9-86vm-4v8m (crítico, inyección de comandos en Windows al lanzar archivos *batch*) para `cross-spawn` ≤ 7.0.6. El lockfile tiene 7.0.6 como dependencia de desarrollo por `@angular/cli` → `@modelcontextprotocol/sdk`. | `security-tests/despues/osv-scanner.md` (OSV, CVSS 9.2) y `npm audit` local sobre `59d1a40` |
| 2. Bloqueo | En el primer push del workflow (`cc6bf5a`), el job `npm-audit` falla con exit 1 y la corrida queda en rojo. Los otros 6 jobs pasan; Checkov y OSV quedan en modo reporte, con sus avisos. Grype no lo detectó porque su base aún no tenía el aviso. | [Corrida 46713761612](https://github.com/Luis-045/Software-seguro/actions/runs/46713761612) |
| 3. Corrección | Se añade el override `"cross-spawn@>=7.0.0 <7.1.0": "7.1.0"` en `package.json`, con el mismo estilo que los de glob y minimatch, y se regenera el lockfile con `npm install --package-lock-only`. | Commit `fix(deps): override cross-spawn to 7.1.0 (GHSA-ghv9-86vm-4v8m)` |
| 4. Verificación local | `npm ls cross-spawn` muestra `7.1.0 overridden`. `npm audit --audit-level=high` sale con 0 (quedan 3 moderados de glob). `npm run check` sale con 0, `npm test` da 15/15 y `npm run build` compila. | Ejecución local del 2026-12-01 |
| 5. Cierre | La corrida siguiente del workflow, sobre el commit de la corrección (`2ae9565`), sale en verde: los 7 jobs pasan, `npm-audit` incluido. | [Corrida 46716237966](https://github.com/Luis-045/Software-seguro/actions/runs/46716237966) |

Efecto secundario del lockfile regenerado: npm marcó como `dev: true` las copias de primer nivel de `minimatch`, `semver`, `brace-expansion`, `balanced-match` y `@isaacs/nonrecursive-glob-match`. Es correcto. La única dependencia de producción que las usa, `aws-cdk-lib`, trae sus propias copias empaquetadas (`bundleDependencies`), así que las de primer nivel solo las usan herramientas de desarrollo.

### Caso 2: tar (aviso publicado después del merge, detectado en `main`)

Este caso muestra por qué el workflow también corre en cada push a `main` y no solo en los PR. El código no cambió: lo que cambió fue la base de avisos.

| Paso | Qué pasó | Evidencia |
|---|---|---|
| 1. Hallazgo | El 2026-12-01 a las 19:27 UTC se publica GHSA-25mm-r35j-6hgm (alto: `UnpackSync` nunca termina la extracción síncrona después de una entrada que falla). Afecta a `tar` `>= 7.5.22, < 8.0.0`, y la primera versión corregida es 8.0.0: no hay corrección en 7.x. El lockfile tiene `tar@7.5.22`, que es **solo de desarrollo**: `@angular/cli` → `pacote@21.5.1` → `tar`, y también `pacote` → `@npmcli/run-script` → `node-gyp@12.4.0` → `tar` (la misma copia, deduplicada). No llega al código de producción ni a las Lambdas. | `gh api /advisories/GHSA-25mm-r35j-6hgm`, `npm view tar versions --json`, `npm ls tar --package-lock-only` |
| 2. Bloqueo | La corrida de `main` tras el merge (`bb40fca`) queda en rojo: falla `SCA (npm audit, high+)`, con `tar >=7.5.22 <8.0.0, Severity: high` en el log, y los otros 6 jobs pasan. | [Corrida 46768479926](https://github.com/Luis-045/Software-seguro/actions/runs/46768479926) |
| 3. Corrección | Se añade el override `"tar@>=7.5.22 <8.0.0": "8.0.4"` en `package.json` y se regenera el lockfile con `npm install --package-lock-only`. Se usa 8.0.4, la última 8.x publicada, en lugar de 8.0.0 (la primera corregida), para incluir los parches posteriores. | Commit `fix(deps): override tar (GHSA-25mm-r35j-6hgm)` |
| 4. Verificación local | `npm ls tar` muestra `8.0.4 overridden` en las dos rutas. `npm ci` sale con 0. `npm audit --audit-level=high` sale con 0 (quedan los 3 moderados de glob). `npm run check` sale con 0, `npm test` da 15/15, `npm run build` compila, `npm run synth -- --quiet -c stage=dev` sintetiza y `npx ng version` carga Angular CLI 21.2.29 con tar 8.0.4 instalado. | Ejecución local del 2026-12-01 (Node 24.22.3, npm 11.19.1) |
| 5. Cierre | La corrida del workflow en el PR #4, sobre el commit de la corrección (`e3e9f97`), sale en verde: los 7 jobs pasan, `npm-audit` incluido. | [Corrida 46813604060](https://github.com/Luis-045/Software-seguro/actions/runs/46813604060) |

**Riesgo aceptado: salto de versión mayor.** `pacote` pide `tar@^7.4.3` y `node-gyp` pide `tar@^7.5.4`. El override les entrega un 8.x, fuera del rango semver que declaran, así que una API que cambió en tar 8 podría romperlos. Se acepta porque:

- es solo de desarrollo: no se empaqueta en el frontend ni en las Lambdas;
- tar 8 exige Node `>=22`, y tanto el CI como el entorno local usan Node 24;
- la alternativa que no cruza de versión mayor (bajar a 7.5.21, fuera del rango afectado) deja una versión sin los parches posteriores.

Lo que la verificación **no** cubre: `npx ng version` solo comprueba que el CLI carga. Ni `build`, ni `test`, ni `synth` extraen paquetes con `pacote`, que es donde se usa tar (`ng add`, `ng update`, y `node-gyp` al compilar módulos nativos). Si alguno de esos comandos falla, el primer sospechoso es este override. Hay que quitarlo cuando `pacote` y `node-gyp` declaren `tar@^8`.

## Decisiones y limitaciones conocidas

- **Dependencias de desarrollo en el SBOM.** Syft las omite por defecto (`javascript.include-dev-dependencies: false`). Se activa `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true` (opción confirmada en el código de syft v1.57.2: `cmd/syft/internal/options/javascript.go`) porque esbuild, Angular CLI y la cadena de `cdk synth` corren en el pipeline. Sin la opción, el SBOM tenía 95 componentes y no incluía esbuild, `@angular/cli` ni glob. Con ella tiene 633.
- **Datos no fijados.** Los binarios están fijados por digest, pero:
  - Grype descarga su base de vulnerabilidades en cada ejecución,
  - Semgrep descarga `p/default` y `p/typescript` de semgrep.dev,
  - OSV-Scanner consulta la API de OSV.dev,
  - `npm audit` consulta el registro de npm.

  Por eso un job puede pasar a rojo sin que cambie el código. Es lo que se busca (detectar avisos nuevos), pero implica que una ejecución solo se reproduce exactamente si se guarda la fecha. Los artefactos sirven de evidencia de cada ejecución.
- **gitleaks sobre todo el historial con `--exit-code 1`.** Si aparece un secreto antiguo, el job bloquea aunque la credencial ya esté revocada, porque reescribir el historial no siempre es viable. El procedimiento sería:
  1. revocar o rotar la credencial,
  2. añadir su *fingerprint* (lo da gitleaks en el reporte) a un `.gitleaksignore` en la raíz, con un comentario que diga qué era, cuándo se revocó y quién lo aprobó.

  Hoy no existe ese archivo porque no hay hallazgos.
- **Contenedores con `--user`.** Todos los `docker run` usan `--user "$(id -u):$(id -g)"` para que `reports/` no quede con dueño root. Syft y Grype montan además un `tmpfs` en `/tmp` (`XDG_CACHE_HOME=/tmp/cache`), porque la imagen no tiene un directorio escribible para ese usuario. Sin eso, Grype no puede descargar su base de datos y falla cerrado (exit 1).
- **`safe.directory` en gitleaks.** La imagen ya lo configura globalmente para root. Igual se pasa explícito por variables `GIT_CONFIG_*`, para no depender de eso al correr con otro usuario.
- **`npm run build` antes de `cdk synth`.** `infra/app.ts` aborta si no existe `dist/chat/index.html`.
- **Forks.** En los PR que vienen de forks, GitHub rebaja `security-events` a lectura y la subida de CodeQL puede fallar.

## Despliegue (`deploy-chat.yml`) y riesgos aceptados

- **Dominio de Cognito fijado por stage.** `cdk.json` define `context.stages.dev.domainPrefix = softseg-chat-dev`, y `infra/app.ts` lee primero `-c clave=valor` y después `context.stages.<stage>`.
  - Sin esto, el synth de CI (sin credenciales y sin `-c domainPrefix`) generaba `chat-dev-<ACCOUNT_ID>`. Como el job `deploy` reutiliza ese ensamblado (`--app cdk.out`), habría intentado reemplazar el dominio del user pool.
  - Los demás stages no cambian: siguen con `chat-<stage>-<ACCOUNT_ID>` salvo que tengan su propia entrada.
  - El job `verify` comprueba con `jq` que la plantilla tenga exactamente `Domain: softseg-chat-dev` antes de empaquetar el ensamblado.
- **Riesgo aceptado: el `cfn-exec-role` del bootstrap de CDK tiene `AdministratorAccess`.** Es la configuración por defecto de `cdk bootstrap`.
  - El rol OIDC de GitHub (`github-oidc-deploy`) tiene una política mínima: `cloudformation:DescribeStacks` sobre `Chat-dev` y `sts:AssumeRole` sobre los roles `deploy` y `file-publishing` del bootstrap.
  - Aun así, a través del rol `deploy`, CloudFormation ejecuta los cambios con el `cfn-exec-role`. En la práctica, cualquier cambio que llegue a `main` puede crear o modificar cualquier recurso de la cuenta.
  - Lo mitigan:
    - el despliegue solo corre desde `main` (`if:` del job y `sub` del token OIDC),
    - el ensamblado se verifica y se sintetiza en `verify`,
    - el pipeline de seguridad corre sobre cada PR.
  - **Mejora futura:** hacer de nuevo el bootstrap con `--cloudformation-execution-policies`, usando una política administrada limitada a los servicios del stack: Cognito, Lambda, DynamoDB, API Gateway v2, CloudFront, WAF, S3, CloudWatch Logs, SQS, ElastiCache, los roles IAM propios del stack y la lectura de Secrets Manager. Opcionalmente, añadir `environment:` con revisores obligatorios. Eso cambia el `sub` del token, así que habría que actualizar la política de confianza del rol.

## Herramientas vistas en clase y equivalentes aquí

| Herramienta de clase | Usada aquí | Por qué |
|---|---|---|
| Safety (SCA para Python) | `npm audit` + OSV-Scanner (+ Grype) | El proyecto es Node/TypeScript con `package-lock.json` y no tiene dependencias Python. `npm audit` usa la base de GitHub Advisories y OSV-Scanner agrega OSV.dev. |
| Bandit (SAST para Python) | Semgrep + CodeQL | No hay código Python. Semgrep repite la prueba manual (mismas reglas) y CodeQL añade análisis de flujo de datos para TS/JS. |
| trufflehog (secretos) | gitleaks (CI y pre-commit) | Escanea todo el historial, tiene hook oficial de pre-commit (`.pre-commit-config.yaml`) y una imagen oficial fijable por digest. |
| Syft + Grype | Syft + Grype | La misma herramienta y la misma compuerta de clase: `grype sbom:<archivo> --only-fixed --fail-on critical`. |

## Pines y cómo se verificaron (2026-11-30)

**Acciones** (por commit SHA). Comando: `git ls-remote --tags https://github.com/<repo>.git refs/tags/<tag> refs/tags/<tag>^{}`. En las etiquetas anotadas se usa el commit desreferenciado (`^{}`). Además se clonaron a poca profundidad y se comprobó `git rev-parse HEAD`.

| Acción | Etiqueta | Commit |
|---|---|---|
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-node | v7.1.0 | `949feb2413d6458794dcd2491c4babbbce0c15c1` |
| actions/upload-artifact | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| github/codeql-action (`init`, `analyze`) | v4.39.5 (anotada) | `915412ff23e8b7659517e607487dbeae018f2934` |

**Imágenes** (por digest). Se tomó el header `docker-content-digest` del manifiesto, consultado con un token anónimo del registro. La versión de cada herramienta se cruzó con `git ls-remote` de su repositorio. Las imágenes de Anchore dan el mismo digest en Docker Hub y en ghcr.io.

| Imagen | Etiqueta | Digest |
|---|---|---|
| ghcr.io/gitleaks/gitleaks | v8.30.1 | `sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| semgrep/semgrep | 1.187.0 | `sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062` |
| ghcr.io/google/osv-scanner | v2.7.1 | `sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` |
| ghcr.io/bridgecrewio/checkov | 3.4.12 | `sha256:a1953c4c33200d97bc71f740048cae5a5afa8a38fdd8f8fb82842e1e3071e3fb` |
| anchore/syft | v1.57.2 | `sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` |
| anchore/grype | v0.122.1 | `sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c` |

**pre-commit:** gitleaks `v8.30.1` es una etiqueta ligera y apunta al commit `83d9cd684c87d95d656c1458ef04895a7f1cbd8e`. El id del hook (`gitleaks`) se leyó de `.pre-commit-hooks.yaml` en esa etiqueta.

**Descartadas:**
- `gitleaks/gitleaks-action`: en push y PR solo escanea el rango del evento y pide `pull-requests: write`.
- `google/osv-scanner-action` y `bridgecrewio/checkov-action`: descargan su imagen por etiqueta mutable y no permiten controlar el código de salida que necesita el modo reporte/`strict`.

## Repetir en local

Desde una copia del repo, con Docker y sin variables de AWS:

```bash
npm ci && npm run build
AWS_EC2_METADATA_DISABLED=true npx --no-install cdk synth Chat-dev -c stage=dev --quiet
mkdir -p reports
# Después, los mismos `docker run` del workflow, sustituyendo $GITHUB_WORKSPACE por $PWD.
```
