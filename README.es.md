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
python -m unittest discover -s tests -t .     # 55 tests, incluye un subproceso real por stdio
```

**Costo $0 y cero dependencias.** Los indicadores sin conexión son **datos sintéticos** (`is_sample: true`); `--online` usa mindicador.cl (verifica sus términos). Limitaciones: solo herramientas (sin recursos/prompts), solo stdio, pedidos de ejemplo.

Docs: [PRD](docs/PRD.md) · [Arquitectura](docs/architecture.md) · [Protocolo](docs/PROTOCOL.md) · [Seguridad](docs/SECURITY.md) · [Configuración](docs/CONFIGURATION.md) · [Preguntas de empresas](docs/enterprise-qa.md) · [Riesgos](docs/risk-matrix.md)
