# Changelog

## 0.1.0

Primera versión. Tres capas:

### Batería de pruebas negativas (CI)
- 8 baterías: `alg_none`, `alg_confusion`, `empty_key`, `unknown_alg`,
  `claim_types`, `timing`, `audience`, `header_inject`.
- Tres modos: corpus (JSON), comando (código de salida) y HTTP (contra endpoint
  propio, con salvaguarda de host).
- Firmante para las baterías de claims (`--privkey` RS256 / `--secret` HS256).

### Honeytokens (detección en producción)
- `honey keygen`, `honey mint`, `honey check` (con rotación de claves).
- Función `is_honeytoken()` y ejemplo de middleware Flask.

### Inspección de higiene (auditoría en producción)
- `inspect`: datos personales en el payload, vida útil excesiva, falta de
  `exp`/`aud`/`iss`, algoritmos débiles.

### Servidor MCP
- `clpip mcp`: expone inspect, decode, generate_corpus y honeytokens como
  herramientas MCP (JSON-RPC por stdio, sin dependencias extra).

### Extras
- Workflow de GitHub Actions y prueba de integración contra PyJWT real.
