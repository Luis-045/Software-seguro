# Reportes de seguridad: antes

- **Commit evaluado:** `5aba311` (ci: deploy Chat-dev to AWS on main)
- **Fecha de ejecución:** 2026-12-01 (UTC; marca del SBOM `2026-12-01T02:50:45Z`)
- **Cómo:** los bloques `run:` de `.github/workflows/ci-security.yml` ejecutados tal cual, con Docker en local, sobre un clon limpio del commit. Sin credenciales de AWS, `npm ci` + `npm run build` + `cdk synth Chat-dev -c stage=dev`.

## Herramientas

| Herramienta | Versión | Imagen (digest) |
|---|---|---|
| gitleaks | 8.30.1 | `ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| Semgrep CE | 1.187.0 | `semgrep/semgrep@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062` |
| npm | 11.19.1 (Node 24.22.3) | – |
| Syft | 1.57.2 | `anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` |
| Grype | 0.122.1 | `anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c` |
| OSV-Scanner | 2.7.1 | `ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` |
| Checkov | 3.4.12 | `ghcr.io/bridgecrewio/checkov@sha256:a1953c4c33200d97bc71f740048cae5a5afa8a38fdd8f8fb82842e1e3071e3fb` |

La base de Grype, las reglas de Semgrep y los datos de OSV.dev y de npm se descargan en cada ejecución. Por eso los resultados dependen de la fecha.

## Resultados

| Escáner | Resultado | Exit | Archivo |
|---|---|---|---|
| gitleaks (historial completo) | 3 commits, sin fugas | 0 | (solo log) |
| Semgrep | 225 reglas, 14 archivos, 0 hallazgos | 0 | (solo log) |
| npm audit `--audit-level=high` | 0 altos/críticos (11 moderados, 1 bajo) | 0 | (solo log) |
| Syft | SBOM CycloneDX 1.7, 633 componentes (incluye dependencias de desarrollo) | 0 | `sbom.cdx.json` |
| Grype `--only-fixed --fail-on critical` | glob y minimatch (Medium), esbuild (Low); sin críticos | 0 | `grype.txt` |
| OSV-Scanner | 4 vulnerabilidades en 3 paquetes (3 Medium, 1 Low) | 1 | `osv-scanner.md` |
| Checkov (CloudFormation) | 130 superados, 39 fallidos | 1 | `checkov.md`, `checkov.json` |

Nota del 2026-12-01: después de esta ejecución se publicó el aviso crítico GHSA-ghv9-86vm-4v8m (`cross-spawn` ≤ 7.0.6). Si se vuelve a ejecutar `npm audit --audit-level=high` sobre este mismo lockfile, ahora falla (exit 1). Los reportes de esta carpeta se dejaron tal como salieron en la primera ejecución.
