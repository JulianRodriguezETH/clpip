# Changelog

## 0.1.0

First release. Three layers:

### Negative test battery (CI)
- 8 batteries: `alg_none`, `alg_confusion`, `empty_key`, `unknown_alg`,
  `claim_types`, `timing`, `audience`, `header_inject`.
- Three modes: corpus (JSON), command (exit code) and HTTP (against your own
  endpoint, with a host safeguard).
- Signer for the claim batteries (`--privkey` RS256 / `--secret` HS256).

### Honeytokens (production detection)
- `honey keygen`, `honey mint`, `honey check` (with key rotation).
- `is_honeytoken()` function and a Flask middleware example.

### Hygiene inspection (production audit)
- `inspect`: personal data in the payload, excessive lifetime, missing
  `exp`/`aud`/`iss`, weak algorithms.

### MCP server
- `clpip mcp`: exposes inspect, decode, generate_corpus and honeytokens as MCP
  tools (JSON-RPC over stdio, no extra dependencies).

### Extras
- GitHub Actions workflow and an integration test against real PyJWT.
