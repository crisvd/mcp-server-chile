# Protocol Notes (what is implemented and how it was verified)

**Verified on 2026-11-29** against <https://modelcontextprotocol.io/specification/2026-07-28/> (changelog, `basic/transports/stdio`, `basic/versioning`, `server/discover`, `server/tools`) and the 2025-06-18 lifecycle page. The 2025-11-25 tools page was **not** read; its details come from the changelog. The spec moves quickly: re-verify before depending on this.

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
| resources / prompts / subscriptions / tasks / MRTR | ❌ not implemented | Out of scope (tools only) |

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
- HTTP transports and authorization (OAuth-based) are not implemented.
- `ttlMs`/`cacheScope` values are my choices (60 s for the tool list: it depends on `--allow-write`, which is fixed per process).
