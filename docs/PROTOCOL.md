# Protocol Notes (what is implemented and how it was verified)

**Verified on 2026-11-29** (stdio, tools, versions) and, for HTTP and OAuth, **on 2026-12-25** (see section 7) against <https://modelcontextprotocol.io/specification/2026-07-28/> (changelog, `basic/transports/stdio`, `basic/versioning`, `server/discover`, `server/tools`) and the 2025-06-18 lifecycle page. The 2025-11-25 tools page was **not** read; its details come from the changelog. The spec moves quickly: re-verify before depending on this.

## 1. Transport: stdio

| Rule (from the spec) | Where enforced / tested |
|----------------------|--------------------------|
| Messages are newline-delimited and MUST NOT contain embedded newlines | `Server._dump` uses compact `json.dumps` (newlines inside strings are escaped); `test_responses_never_contain_raw_newlines`; subprocess test checks exact `\n` framing on Windows |
| stdout carries only valid MCP messages | Logs go to stderr (`print(..., file=sys.stderr)`); `test_modern_session` asserts the log text is on stderr |
| UTF-8 | `sys.stdin/stdout.reconfigure(encoding="utf-8", newline="\n")`; test reads `"Dólar observado"` through the pipe |
| Server SHOULD exit when stdin closes | `serve()` loop ends on EOF; test asserts exit code 0 |
| Server MUST NOT send requests to the client | Server never initiates messages |

## 2. Modern era (2026-07-28)

No handshake. Each request carries:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
  "io.modelcontextprotocol/protocolVersion":"2026-07-28",
  "io.modelcontextprotocol/clientCapabilities":{}}}}
```

| Method | Implemented | Notes |
|--------|:-----------:|-------|
| `server/discover` | ✅ | `supportedVersions`, `capabilities`, `instructions`, `_meta[serverInfo]`, `ttlMs`, `cacheScope`, `resultType` |
| `tools/list` | ✅ | Deterministic (sorted) order; `ttlMs`, `cacheScope`, `resultType: "complete"` |
| `tools/call` | ✅ | `content` (text) + `structuredContent` + `isError`; outputs validated against each tool's `outputSchema` in tests |
| `ping`, `initialize` (in modern flow), `notifications/initialized` | ❌ removed by the spec | `ping` returns `-32601` for modern clients |
| `notifications/cancelled` | accepted, no-op | Calls are synchronous and short |
| `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get` | ✅ (0.2) | Read from `server/resources` and `server/prompts` on 2026-12-25. Not found → `-32602`; never an empty `contents` array |
| subscriptions / tasks / MRTR / completion / pagination | ❌ not implemented | `-32601` |

Errors:

| Situation | Response |
|-----------|----------|
| Missing `_meta` version (and no legacy handshake) | `-32602` |
| Missing `clientCapabilities` | `-32602` |
| Unsupported version in `_meta` | `-32022` `{"supported": [...], "requested": "..."}` |
| Unknown tool | `-32602` `Unknown tool: x` (per spec) |
| **Invalid arguments** | **Not** a protocol error: `result.isError = true` with a message the model can act on (per spec, so models can self-correct) |
| Unknown method | `-32601` |
| Malformed JSON | `-32700`, `id: null` |
| Batch array | `-32600` (batching is not supported) |
| Unexpected crash | `-32603` generic; details on stderr |

## 3. Legacy era (2025-06-18 / 2025-11-25)

A client that opens with `initialize` selects legacy semantics for the process:

```text
→ initialize {protocolVersion: "2025-06-18", ...}
← {protocolVersion: "2025-06-18", capabilities: {tools: {listChanged: false}}, serverInfo, instructions}
→ notifications/initialized          (no response)
→ tools/list | tools/call | ping     (no _meta required; no resultType in results)
```

If the client asks for a version the server doesn't support, it receives the newest legacy version it does support (client decides whether to continue). Requests without `_meta` before `initialize` are rejected with `-32602`. Modern requests (with `_meta`) keep working even after a legacy handshake (tested).

## 4. How a client chooses (implemented in `examples/client_demo.py`)

Per the 2026 spec: send `server/discover` first. A modern result ⇒ stay modern. A recognised modern error (`-32022`) ⇒ pick a version from `supported`. Any other error or timeout ⇒ fall back to `initialize`. The fallback must not depend on one specific error code.

## 5. Tool definition fields used

`name`, `title`, `description`, `inputSchema` (always `type: object`, `additionalProperties: false`), `outputSchema`, `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`). Annotations are hints; clients must not trust them from untrusted servers, so the real controls live in the server code, not in the labels.

## 6. Known gaps / things to re-verify

- Exact `CallToolResult`/`CallToolRequest` schema was read through examples, not the full `schema.ts`.
- The 2025-11-25 tools page was not read.
- (Closed in 0.2) HTTP and OAuth are implemented; see section 7 for what was and was not verified.
- `ttlMs`/`cacheScope` values are my choices (60 s for the tool list: it depends on `--allow-write`, which is fixed per process).

## 7. Streamable HTTP and authorization (added in 0.2; read on 2026-12-25)

Pages read in full from `modelcontextprotocol.io/specification/2026-07-28/`: `basic/transports/streamable-http`, `basic/authorization`, `basic/authorization/authorization-server-discovery`, `basic/authorization/security-considerations`, `server/resources`, `server/prompts`. **Not read:** `client-registration`, the 2025-06-18 and 2025-11-25 transport and authorization pages, the schema reference. The 2025-era HTTP behaviour (session id minted at `initialize`, DELETE to end it, 404 for an unknown session) is implemented from the spec's *Backward Compatibility* section plus my prior knowledge, **not from the 2025 pages**.

| Rule (2026-07-28) | Where enforced / tested |
|---|---|
| One MCP endpoint accepting POST; every message is its own POST; GET opens the 2025 standalone stream, which this revision removed | `POST /mcp`; GET and DELETE-without-session answer **405** |
| `Origin` present and invalid → **403** (MUST); bind to localhost | Origin allow-list (empty by default), plus a Host allow-list; loopback default; `TestTransportAttacks` |
| `MCP-Protocol-Version` on every POST and equal to `_meta`; unsupported → 400 with the supported list | `-32022` |
| `Mcp-Method` on all requests, `Mcp-Name` for `tools/call`, `resources/read`, `prompts/get` (Base64 sentinel `=?base64?…?=` decoded); mismatch → **400 `-32020`** | `test_header_body_mismatch_is_rejected` |
| Unimplemented method → **404** with JSON-RPC `-32601` | `test_unknown_method_is_404…` |
| Notification accepted → **202**, no body | legacy `notifications/initialized` |
| Reply is a JSON object or an SSE stream | always a single JSON object (the spec allows either) |
| Protocol-level sessions removed; an incoming `Mcp-Session-Id` is ignored and none is minted | `test_modern_era_is_stateless` |
| Authorization optional for HTTP; if supported: RFC 9728 metadata (`authorization_servers` required) via `WWW-Authenticate: resource_metadata` and/or well-known URI | both: `test_unauthenticated_request_gets_401…`, `test_protected_resource_metadata_rfc9728` |
| 401 for missing/invalid/expired token; 403 `insufficient_scope` with `scope` and `resource_metadata` | `TestTokenAttacks` |
| Token only in the `Authorization` header; audience bound (RFC 8707); no passthrough | see SECURITY.md T17, T21 |
| Authorization server: RFC 8414 metadata, PKCE `S256` advertised in `code_challenge_methods_supported`, exact redirect URIs, `iss` in responses (RFC 9207), `resource` required | `authserver.py`, `TestAuthorizationServer*` |

Deliberately **not** implemented: SSE responses and `subscriptions/listen`, multi round-trip requests, `x-mcp-header` / `Mcp-Param-*` (no tool declares one), Dynamic Client Registration and Client ID Metadata Documents (clients are pre-registered), refresh tokens, `offline_access`. Interoperability with a third-party client or SDK is **untested**.
