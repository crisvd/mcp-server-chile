# mcp-server-chile — Servidor MCP de mínimo privilegio para tareas de negocio en Chile

Un servidor [MCP](https://modelcontextprotocol.io) que entrega a los agentes de IA **herramientas exactas y auditables** (validar RUT, calcular IVA, indicadores económicos, consulta de pedidos y *solicitudes* de reembolso) en vez de dejar que el modelo adivine. Está hecho desde cero sobre el protocolo (sin SDK ni dependencias) y diseñado con **mínimo privilegio**: solo lectura por defecto, escritura solo si se habilita, y aun así el agente *propone* y una persona *decide*.

## Herramientas
`validate_rut`, `calculate_iva`, `check_invoice_totals`, `get_economic_indicator`, `convert_uf_to_clp`, `get_order_status` (solo lectura) y `request_refund` (escritura, requiere `--allow-write`; crea una **solicitud** pendiente de aprobación humana, nunca mueve dinero).

## Protocolo de doble era
Implementa la especificación vigente **2026-07-28** (sin `initialize`; `server/discover` y `_meta` en cada solicitud) y es compatible con clientes de 2025 (`initialize`). Verifiqué los detalles contra la especificación; ver [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Seguridad
Validación estricta de argumentos antes de ejecutar, errores accionables para que el modelo se corrija, límites de tasa, claves de idempotencia, verificación de propiedad del pedido (un pedido ajeno y uno inexistente dan el mismo error), URLs construidas desde listas blancas (sin SSRF), registro de auditoría con datos personales enmascarados, errores internos sin filtrar detalles y anotaciones honestas de las herramientas. Modelo de amenazas: [docs/SECURITY.md](docs/SECURITY.md).

```bash
python examples/client_demo.py --allow-write
python examples/http_demo.py                  # OAuth 2.1 + HTTP de punta a punta, con los ataques que frena
python -m unittest discover -s tests -t .     # 144 pruebas (55 núcleo/stdio, 36 unitarias OAuth, 53 por HTTP real)
```

## Uso remoto: HTTP + OAuth 2.1 (cierra el riesgo R3)
Por stdio, quien lanza el proceso es la identidad, y `get_order_status` confiaba en el e-mail que **escribía el modelo** (riesgo **R3**, suplantación de identidad mediante argumentos, que estaba documentado como no resuelto). Ahora el servidor también habla Streamable HTTP como **servidor de recursos OAuth 2.1**, y **el cliente es el sujeto autenticado, nunca un argumento**:
- El token se valida en **cada** petición: firma, emisor, **audiencia = este servidor** (RFC 8707; sin *token passthrough*), expiración, vida máxima y alcance. Token inválido → 401; alcance insuficiente → 403; ambos con `WWW-Authenticate` y metadatos del recurso protegido (RFC 9728).
- El token dice *quién* es (`sub`); un directorio del lado del servidor dice *qué cliente* es. Las herramientas **no tienen argumento de identidad** en una sesión autenticada, y si alguno llegara al manejador se sobrescribe con el del token (dos capas independientes). Un pedido ajeno devuelve el mismo error que uno inexistente, también en los recursos.
- `Origin` y `Host` se validan contra listas (rebinding de DNS → 403); la revisión 2026-07-28 **eliminó las sesiones de protocolo**, así que en esa era no hay `Mcp-Session-Id`; en la era 2025 la sesión queda **ligada al usuario**. Límites de tasa **por usuario** y auditoría con sujeto y cliente (nunca el token).
- Incluye recursos (`chile://reference/*`, `chile://me/orders`, `chile://orders/{n}`) y prompts (`review_invoice`, `order_status_reply`).
- **Verificado por mutación**: desactivé 19 defensas una a una (audiencia, algoritmo, firma, expiración, ambas capas de identidad, sesión, Origin, Host, alcance, PKCE, reutilización de código, URIs de redirección exactas...) y la suite falló cada vez en las pruebas previstas. La primera pasada detectó 17; una mutación sobrevivió (un hueco real: la segunda capa de identidad no tenía prueba propia) y otra era un patrón mal escrito en mi script. Corregido, se detectaron las 19.

**Lo que NO es**: el servidor de autorización es un **demo local**, no un proveedor de identidad (cuentas en un JSON, sin refresh tokens, sin registro dinámico); los tokens son **HS256 con secreto compartido** (en producción se verificaría RS256/ES256 contra el JWKS de un IdP; el verificador es enchufable pero **no escribí el de JWKS**); **sin revocación ni introspección** (un token robado sirve hasta que expira: 5 min por defecto); **sin TLS** (el servidor se niega a arrancar con `http://` fuera de loopback); un único cerrojo serializa las llamadas; **no lo probé con un cliente MCP de terceros**, solo con mi propio cliente HTTP.

**Costo $0 y cero dependencias.** Los indicadores sin conexión son **datos sintéticos** (`is_sample: true`); `--online` usa mindicador.cl (verifica sus términos). Limitaciones: stdio sigue sin autenticación (R3 se cierra para el transporte HTTP), pedidos de ejemplo, sin muestreo/tareas/suscripciones.

Docs: [PRD](docs/PRD.md) · [Arquitectura](docs/architecture.md) · [Protocolo](docs/PROTOCOL.md) · [Seguridad](docs/SECURITY.md) · [Configuración](docs/CONFIGURATION.md) · [Preguntas de empresas](docs/enterprise-qa.md) · [Riesgos](docs/risk-matrix.md)
