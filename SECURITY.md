# Política de seguridad

## Versión soportada

| Rama | Soportada |
| --- | --- |
| `main` | ✅ |
| Otras ramas y forks | ❌ |

Solo se atienden reportes que afecten al estado actual de `main`.

## Cómo reportar una vulnerabilidad

No abras un *issue* público ni un *pull request* que exponga el problema.

Reporta en privado mediante GitHub Security Advisories del repositorio: pestaña **Security → Advisories → Report a vulnerability** (o directamente en `https://github.com/Luis-045/Software-seguro/security/advisories/new`). Solo los mantenedores verán el reporte.

## Qué incluir en el reporte

- Descripción del problema y su impacto esperado.
- Componente afectado (SPA Angular, Lambda, API HTTP o WebSocket, infraestructura CDK, workflow de GitHub Actions, etc.) y archivo o commit, si lo conoces.
- Pasos para reproducirlo o prueba de concepto mínima.
- Condiciones necesarias (cuenta autenticada, rol, configuración de CDK, proveedor federado).
- Propuesta de mitigación, si la tienes.

No incluyas datos personales reales, credenciales ni secretos. Si los encontraste durante la prueba, indica dónde están sin copiarlos.

## Tiempos de respuesta

Este es un proyecto académico mantenido por un equipo de estudiantes, por lo que los plazos son orientativos:

| Etapa | Plazo |
| --- | --- |
| Acuse de recibo | hasta 5 días hábiles |
| Evaluación inicial y severidad | hasta 10 días hábiles |
| Corrección o mitigación de hallazgos críticos y altos | hasta 30 días |
| Hallazgos medios y bajos | según disponibilidad del equipo |

Se te avisará en el mismo advisory cuando haya una corrección y, si lo deseas, se te dará crédito al publicarlo.

## Alcance

**Dentro del alcance**

- El código de este repositorio en `main`.
- El entorno `dev` desplegado por el propio equipo desde este repositorio.

**Fuera del alcance**

- Cualquier otro entorno, cuenta de AWS o despliegue de terceros basado en este código.
- Servicios de AWS, GitHub, proveedores de identidad o de Web Push en sí mismos.
- Ataques de denegación de servicio, pruebas de carga, ingeniería social y ataques físicos.
- Pruebas que accedan, modifiquen o borren datos de otros usuarios.
